param(
    [string]$Out               = 'C:\LabVerify\ace_report.json',
    [string]$Txt               = 'C:\LabVerify\ace_report.txt',
    [string]$CpuidExe          = 'C:\LabVerify\cpuid_probe.exe',
    [string]$HwidVerifyTxt     = 'C:\LabVerify\hwid_verify.txt',
    [string]$DeviceLink        = '',
    [string]$DriverNamePattern = '',
    [string]$ReplayTaskName    = '',
    [string]$ReplayLogPath     = '',
    [string]$DriverNameFile    = ''
)
# Anti-cheat perspective consistency & surface check.
# Walks CPUID, SMBIOS (RSMB + WMI + mssmbios cache), PCI, ACPI, disk/GPU
# identity, MAC, volume serial, driver surface, and boot config.
# Levels: PASS = clean, WARN = suspicious/optional, FAIL = contradiction or VM artifact.
# Pure ASCII: guest scripts travel through WinRM without encoding loss.
$ErrorActionPreference = 'SilentlyContinue'

foreach ($p in @($Out, $Txt)) {
    $d = Split-Path -Path $p -Parent
    if ($d -and -not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

$checks = New-Object System.Collections.ArrayList
function Add([string]$id, [string]$grp, [string]$level, [string]$detail, [bool]$image = $false) {
    [void]$checks.Add([pscustomobject]@{ id = $id; group = $grp; level = $level; detail = $detail; image = $image })
}
function Cim1([string]$cls, [string]$prop) {
    $v = (Get-CimInstance $cls | Select-Object -First 1).$prop
    if ($null -eq $v) { return '' }
    return ([string]$v).TrimEnd(' ')
}
function RegStr([string]$path, [string]$name) {
    $v = (Get-ItemProperty -Path $path -Name $name).$name
    if ($null -eq $v) { return '' }
    return ([string]$v)
}
function Tokens([string]$s, [string[]]$list) {
    $hit = @()
    if (-not $s) { return $hit }
    foreach ($t in $list) { if ($s.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit += $t } }
    return $hit
}
function Norm([string]$s) {
    if (-not $s) { return '' }
    return ($s -replace '\s+', ' ').Trim().ToUpperInvariant()
}

$VMTOK = @('VMware', 'Virtual Machine', 'Virtual', 'VBOX', 'VirtualBox', 'QEMU', 'Bochs', 'innotek', 'MS_VM_CERT', 'PTLTD')

# ---------------------------------------------------------------- Native Win32 helpers
if (-not ('AceVerify.Native' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AceVerify {
  public static class Native {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern uint GetSystemFirmwareTable(uint provider, uint table, byte[] buf, uint size);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr hObject);

    public static byte[] Rsmb() {
      uint len = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
      if (len == 0) return null;
      byte[] b = new byte[len];
      if (GetSystemFirmwareTable(0x52534D42, 0, b, len) != len) return null;
      return b;
    }

    public static bool CanOpenDevice(string path) {
      if (string.IsNullOrEmpty(path)) return false;
      IntPtr h = CreateFileW(path, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
      if (h != IntPtr.Zero && h.ToInt64() != -1) {
        CloseHandle(h);
        return true;
      }
      return false;
    }
  }
}
'@
}

function SmbTableStart([byte[]]$b) {
    if ($null -eq $b -or $b.Length -lt 32) { return -1 }
    if ($b[0] -eq 0 -and $b[1] -ge 0x12) { return 0 }
    if ($b.Length -gt 9 -and $b[8] -eq 0 -and $b[9] -ge 0x12) { return 8 }
    for ($i = 0; $i -lt [Math]::Min(64, $b.Length - 4); $i++) {
        if ($b[$i] -eq 0 -and $b[$i + 1] -ge 0x12 -and $b[$i + 2] -le 0x30) { return $i }
    }
    return -1
}

function SmbStructs([byte[]]$b, [int]$start) {
    $map = @{}
    if ($start -lt 0) { return $map }
    $off = $start
    for ($n = 0; $n -lt 128 -and $off + 4 -lt $b.Length; $n++) {
        $t = [int]$b[$off]
        if ($t -eq 127) { break }
        $len = $b[$off + 1]
        if ($len -lt 4) { break }
        if (-not $map.ContainsKey($t)) { $map[$t] = @{ off = $off; len = $len } }
        $p = $off + $len
        while ($p + 1 -lt $b.Length -and -not ($b[$p] -eq 0 -and $b[$p + 1] -eq 0)) { $p++ }
        $off = $p + 2
    }
    return $map
}

function SmbStrings([byte[]]$b, $st) {
    $s = @()
    if ($null -eq $st) { return $s }
    $p = $st.off + $st.len
    $cur = New-Object System.Text.StringBuilder
    while ($p -lt $b.Length) {
        if ($b[$p] -eq 0) {
            if ($cur.Length -gt 0) { $s += $cur.ToString(); [void]$cur.Clear() }
            if (($p + 1) -lt $b.Length -and $b[$p + 1] -eq 0) { break }
        } else { [void]$cur.Append([char]$b[$p]) }
        $p++
    }
    return $s
}

function SmbGuid([byte[]]$b, $st) {
    if ($null -eq $st) { return '' }
    $o = $st.off + 8
    if ($o + 16 -gt $b.Length) { return '' }
    return ('{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}' -f `
        $b[$o + 3], $b[$o + 2], $b[$o + 1], $b[$o], $b[$o + 5], $b[$o + 4], $b[$o + 7], $b[$o + 6],
        $b[$o + 8], $b[$o + 9], $b[$o + 10], $b[$o + 11], $b[$o + 12], $b[$o + 13], $b[$o + 14], $b[$o + 15])
}

$rsmb = $null
try { $rsmb = [AceVerify.Native]::Rsmb() } catch { }
$regBlob = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data' -Name SMBiosData).SMBiosData
$rsmbStart = SmbTableStart $rsmb
$regStart  = SmbTableStart $regBlob
$rsmbMap   = SmbStructs $rsmb $rsmbStart
$regMap    = SmbStructs $regBlob $regStart

# ============================================================ G1 identity
Add 'HY-01' 'identity' 'INFO' ('RSMB bytes={0} table@{1}; mssmbios cache bytes={2} table@{3}' -f `
    $(if ($rsmb) { $rsmb.Length } else { 0 }), $rsmbStart, $regBlob.Length, $regStart)

$hvBit = $null; $hvVendor = ''; $cpuBrand = ''
if (Test-Path $CpuidExe) {
    $cpuOut = & $CpuidExe
    foreach ($line in $cpuOut) {
        if ($line -match '^HYPERVISOR_BIT = (\d)') { $hvBit = [int]$Matches[1] }
        if ($line -match '^HV_VENDOR = \[(.*?)\]') { $hvVendor = $Matches[1] }
        if ($line -match '^BRAND = \[(.*?)\]') { $cpuBrand = $Matches[1].Trim() }
    }
    if ($hvBit -eq 0) { Add 'HY-02' 'identity' 'PASS' 'CPUID.1.ECX[31] hypervisor-present = 0' }
    else { Add 'HY-02' 'identity' 'FAIL' ('CPUID.1.ECX[31] hypervisor-present = {0}' -f $hvBit) }
    if ([string]::IsNullOrEmpty($hvVendor)) { Add 'HY-03' 'identity' 'PASS' 'CPUID.40000000 vendor leaf = empty' }
    elseif ((Tokens $hvVendor @('VMware', 'Microsoft', 'KVM', 'VBox', 'Xen')).Count -gt 0) {
        Add 'HY-03' 'identity' 'FAIL' ('hypervisor vendor leaf = "{0}"' -f $hvVendor) }
    else { Add 'HY-03' 'identity' 'WARN' ('hypervisor vendor leaf = "{0}"' -f $hvVendor) }
} else {
    Add 'HY-02' 'identity' 'WARN' 'cpuid_probe.exe not found - CPUID hypervisor leaves not measured'
}

$hvPresent = Cim1 'Win32_ComputerSystem' 'HypervisorPresent'
if ($hvPresent -eq 'False' -or $hvPresent -eq '') { Add 'HY-04' 'identity' 'PASS' 'Win32_ComputerSystem.HypervisorPresent = False' }
else { Add 'HY-04' 'identity' 'FAIL' ('Win32_ComputerSystem.HypervisorPresent = {0}' -f $hvPresent) }

$pnp = Get-CimInstance Win32_PnPEntity
$vmPci = @($pnp | Where-Object { $_.DeviceID -match 'VEN_15AD' })
if ($vmPci.Count -eq 0) { Add 'HY-05' 'identity' 'PASS' 'no PCI vendor 15AD (VMware) devices' }
else {
    $names = ($vmPci | Select-Object -First 3 | ForEach-Object { $_.Name }) -join '; '
    Add 'HY-05' 'identity' 'FAIL' ('{0} PCI device(s) with VMware vendor 15AD: {1}' -f $vmPci.Count, $names) $true
}
$otherVm = @($pnp | Where-Object { $_.DeviceID -match 'VEN_(80EE|1234|1AF4|0BAB|2001)' })
if ($otherVm.Count -gt 0) { Add 'HY-06' 'identity' 'FAIL' ('{0} virtual PCI vendor device(s)' -f $otherVm.Count) $true }
else { Add 'HY-06' 'identity' 'PASS' 'no VirtualBox/QEMU/virtio PCI vendor' }

$disks = @(Get-CimInstance Win32_DiskDrive)
$diskModel = ($disks | ForEach-Object { $_.Model }) -join ' | '
$dtok = Tokens $diskModel $VMTOK
if ($dtok.Count -gt 0) { Add 'HY-07' 'identity' 'FAIL' ('disk model carries VM token [{0}]: {1}' -f ($dtok -join ','), $diskModel) $true }
else { Add 'HY-07' 'identity' 'PASS' ('disk model: {0}' -f $diskModel) }

$gpu = @(Get-CimInstance Win32_VideoController)
$gpuBad = @($gpu | Where-Object { $_.PNPDeviceID -match 'VEN_15AD|VEN_80EE|VEN_1234' })
if ($gpuBad.Count -gt 0) { Add 'HY-08' 'identity' 'FAIL' ('GPU on virtual bus: {0} [{1}]' -f $gpuBad[0].Name, $gpuBad[0].PNPDeviceID) $true }
else { Add 'HY-08' 'identity' 'PASS' ('GPU: {0}' -f (($gpu | ForEach-Object { $_.Name }) -join '; ')) }

$acpiKeys = @(Get-ChildItem 'HKLM:\HARDWARE\ACPI\DSDT', 'HKLM:\HARDWARE\ACPI\FADT' | ForEach-Object { $_.PSChildName })
$acpiHit = Tokens ($acpiKeys -join ' ') $VMTOK
if ($acpiHit.Count -gt 0) { Add 'HY-09' 'identity' 'FAIL' ('ACPI OEM ID carries VM token [{0}]: {1}' -f ($acpiHit -join ','), ($acpiKeys -join ',')) $true }
else { Add 'HY-09' 'identity' 'PASS' ('ACPI OEM IDs: {0}' -f ($acpiKeys -join ',')) }

$csModel = Cim1 'Win32_ComputerSystem' 'Model'
$csMfg = Cim1 'Win32_ComputerSystem' 'Manufacturer'
$csTok = Tokens ($csModel + ' ' + $csMfg) $VMTOK
if ($csTok.Count -gt 0) { Add 'HY-10' 'identity' 'FAIL' ('ComputerSystem carries VM token [{0}]: {1} / {2}' -f ($csTok -join ','), $csMfg, $csModel) }
else { Add 'HY-10' 'identity' 'PASS' ('ComputerSystem: {0} / {1}' -f $csMfg, $csModel) }

if (Test-Path 'HKLM:\SOFTWARE\VMware, Inc.') { Add 'HY-11' 'identity' 'FAIL' 'HKLM\SOFTWARE\VMware, Inc. present' }
else { Add 'HY-11' 'identity' 'PASS' 'no VMware registry hive' }

$vmDrv = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match '^(vmci|vmgid|vmmouse|vmscsi|vm3dmp|vmrawdsk|vmusbmouse|vmbus|VMBusHID|hyperkbd)$' })
if ($vmDrv.Count -gt 0) { Add 'HY-12' 'identity' 'WARN' ('VM/hypervisor drivers present: {0}' -f (($vmDrv | ForEach-Object { $_.Name }) -join ',')) }
else { Add 'HY-12' 'identity' 'PASS' 'no VMware guest drivers' }

# ======================================================= G2 SMBIOS vs WMI
if ($rsmb) { Add 'SM-01' 'smbios' 'PASS' ('GetSystemFirmwareTable(RSMB) = {0} bytes' -f $rsmb.Length) }
else { Add 'SM-01' 'smbios' 'FAIL' 'GetSystemFirmwareTable(RSMB) returned nothing' }

if ($rsmb) {
    $rsmbAscii = [System.Text.Encoding]::ASCII.GetString($rsmb)
    $hits = @()
    foreach ($t in $VMTOK) {
        $i = 0
        while ($true) {
            $i = $rsmbAscii.IndexOf($t, $i, [StringComparison]::OrdinalIgnoreCase)
            if ($i -lt 0) { break }
            $s = [Math]::Max(0, $i - 16); $l = [Math]::Min(48, $rsmbAscii.Length - $s)
            $ctx = ($rsmbAscii.Substring($s, $l) -replace '[^\x20-\x7E]', '.')
            $hits += ('{0}@0x{1:X} [{2}]' -f $t, $i, $ctx)
            $i++
            if ($hits.Count -ge 8) { break }
        }
    }
    if ($hits.Count -eq 0) { Add 'SM-02' 'smbios' 'PASS' 'RSMB string area contains no VM token' }
    else { Add 'SM-02' 'smbios' 'FAIL' ('RSMB string area still carries VM markers: ' + ($hits -join ' ; ')) }
}

$t0 = SmbStrings $regBlob $regMap[0]
$t1 = SmbStrings $regBlob $regMap[1]
$t2 = SmbStrings $regBlob $regMap[2]
$biosMfg = Cim1 'Win32_BIOS' 'Manufacturer'
$biosVer = Cim1 'Win32_BIOS' 'SMBIOSBIOSVersion'
$biosSn  = Cim1 'Win32_BIOS' 'SerialNumber'
$biosDate = ([string](Get-CimInstance Win32_BIOS | Select-Object -First 1).ReleaseDate)
$sysMfg  = Cim1 'Win32_ComputerSystemProduct' 'Vendor'
$sysProd = Cim1 'Win32_ComputerSystemProduct' 'Name'
$sysUuid = Cim1 'Win32_ComputerSystemProduct' 'UUID'
$brdMfg  = Cim1 'Win32_BaseBoard' 'Manufacturer'
$brdProd = Cim1 'Win32_BaseBoard' 'Product'
$brdSn   = Cim1 'Win32_BaseBoard' 'SerialNumber'

function Compare-Field([string]$id, [string]$what, [string]$smb, [string]$wmi) {
    $a = Norm $smb
    $b = Norm $wmi
    if ($a -eq '' -and $b -eq '') { Add $id 'smbios' 'PASS' ('{0}: both empty' -f $what); return }
    if ($a -eq '') { Add $id 'smbios' 'WARN' ('{0}: SMBIOS empty, WMI="{1}"' -f $what, $wmi); return }
    if ($b -eq '') { Add $id 'smbios' 'WARN' ('{0}: WMI empty, SMBIOS="{1}"' -f $what, $smb); return }
    if ($a -eq $b) { Add $id 'smbios' 'PASS' ('{0}: "{1}"' -f $what, $wmi) }
    elseif ($b.StartsWith($a) -or $a.StartsWith($b)) { Add $id 'smbios' 'PASS' ('{0}: SMBIOS="{1}" / WMI="{2}" (prefix)' -f $what, $smb, $wmi) }
    else { Add $id 'smbios' 'FAIL' ('{0}: SMBIOS="{1}" != WMI="{2}"' -f $what, $smb, $wmi) }
}

if ($t0.Count -ge 3) {
    Compare-Field 'SM-03' 'BIOS.Vendor'      $t0[0] $biosMfg
    Compare-Field 'SM-04' 'BIOS.Version'     $t0[1] $biosVer
    Compare-Field 'SM-05' 'BIOS.ReleaseDate' $t0[2] ($biosDate -replace ' 00:00:00', '')
} else { Add 'SM-03' 'smbios' 'FAIL' 'Type0 not found/parsed in mssmbios cache' }

if ($t1.Count -ge 4) {
    Compare-Field 'SM-06' 'System.Manufacturer' $t1[0] $sysMfg
    Compare-Field 'SM-07' 'System.Product'      $t1[1] $sysProd
    Compare-Field 'SM-08' 'System.Serial'       $t1[3] $biosSn
} else { Add 'SM-06' 'smbios' 'FAIL' 'Type1 not found/parsed in mssmbios cache' }

$smbUuid = SmbGuid $regBlob $regMap[1]
if ($smbUuid -eq '' -or $sysUuid -eq '') { Add 'SM-09' 'smbios' 'WARN' 'UUID missing on one side' }
elseif ($smbUuid -eq $sysUuid.ToUpperInvariant()) { Add 'SM-09' 'smbios' 'PASS' ('UUID SMBIOS=WMI= {0}' -f $sysUuid) }
else { Add 'SM-09' 'smbios' 'FAIL' ('UUID mismatch: SMBIOS={0} WMI={1}' -f $smbUuid, $sysUuid) }

if ($t2.Count -ge 4) {
    Compare-Field 'SM-10' 'Board.Manufacturer' $t2[0] $brdMfg
    Compare-Field 'SM-11' 'Board.Product'      $t2[1] $brdProd
    Compare-Field 'SM-12' 'Board.Serial'       $t2[3] $brdSn
} else { Add 'SM-10' 'smbios' 'FAIL' 'Type2 not found/parsed in mssmbios cache' }

$hbVendor  = RegStr 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' 'BIOSVendor'
$hbSysMfg  = RegStr 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' 'SystemManufacturer'
$hbSysProd = RegStr 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' 'SystemProductName'
Compare-Field 'SM-13' 'HARDWARE.BIOSVendor'         $hbVendor $biosMfg
Compare-Field 'SM-14' 'HARDWARE.SystemManufacturer' $hbSysMfg $sysMfg
Compare-Field 'SM-15' 'HARDWARE.SystemProductName'  $hbSysProd $sysProd

$dateOk = $false
if ($biosDate -match '^(\d{2})/(\d{2})/(\d{4})') {
    if ([int]$Matches[3] -ge 2000 -and [int]$Matches[3] -le 2030) { $dateOk = $true }
}
if ($dateOk) { Add 'SM-16' 'smbios' 'PASS' ('BIOS date plausible: {0}' -f $biosDate) }
else { Add 'SM-16' 'smbios' 'WARN' ('BIOS date odd: {0}' -f $biosDate) }

# ======================================================== G3 value sanity
$cpuName = Cim1 'Win32_Processor' 'Name'
$cpuPid  = Cim1 'Win32_Processor' 'ProcessorId'
if ($cpuBrand -ne '') {
    if ((Norm $cpuBrand) -eq (Norm $cpuName)) { Add 'V-01' 'values' 'PASS' ('CPUID brand == Win32_Processor.Name == "{0}"' -f $cpuName) }
    elseif ((Norm $cpuName).StartsWith((Norm $cpuBrand)) -or (Norm $cpuBrand).StartsWith((Norm $cpuName))) {
        Add 'V-01' 'values' 'PASS' ('CPUID brand / WMI name are prefixes: "{0}" vs "{1}"' -f $cpuBrand, $cpuName) }
    else { Add 'V-01' 'values' 'FAIL' ('CPUID brand "{0}" != Win32_Processor.Name "{1}"' -f $cpuBrand, $cpuName) }
} else { Add 'V-01' 'values' 'WARN' 'CPUID brand not measured' }

$genM = [regex]::Match($cpuName, '(\d+)(?:th|st|nd|rd)\s+Gen')
$pidM = [regex]::Match($cpuPid, '^([0-9A-F]{8})([0-9A-F]{8})$')
if ($genM.Success -and $pidM.Success) {
    $eax = [Convert]::ToUInt32($pidM.Groups[2].Value, 16)
    $ext = ($eax -shr 16) -band 0xF
    $fam = ($eax -shr 8) -band 0xF
    $model = (($ext -shl 4) -bor (($eax -shr 4) -band 0xF))
    $gen = [int]$genM.Groups[1].Value
    $okGen = $false
    if ($gen -eq 13 -and $model -ge 0xB0 -and $model -le 0xBF) { $okGen = $true }
    if ($gen -eq 12 -and $model -ge 0x90 -and $model -le 0x9F) { $okGen = $true }
    if ($gen -eq 11 -and $model -ge 0x50 -and $model -le 0x7F) { $okGen = $true }
    if ($okGen) { Add 'V-02' 'values' 'PASS' ('name says {0}th Gen, ProcessorId model 0x{1:X} agrees' -f $gen, $model) }
    else { Add 'V-02' 'values' 'FAIL' ('name says {0}th Gen but ProcessorId model=0x{1:X} (family {2})' -f $gen, $model, $fam) }
}

if ($sysUuid -match '^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$') {
    Add 'V-03' 'values' 'PASS' ('UUID is version 4: {0}' -f $sysUuid) }
elseif ($sysUuid -match '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$') {
    Add 'V-03' 'values' 'WARN' ('UUID valid but not v4: {0}' -f $sysUuid) }
else { Add 'V-03' 'values' 'FAIL' ('UUID malformed: {0}' -f $sysUuid) }

$mg = RegStr 'HKLM:\SOFTWARE\Microsoft\Cryptography' 'MachineGuid'
if ($mg -match '^\{?[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}?$') {
    Add 'V-04' 'values' 'PASS' ('MachineGuid v4: {0}' -f $mg) }
elseif ($mg) { Add 'V-04' 'values' 'WARN' ('MachineGuid not v4: {0}' -f $mg) }
else { Add 'V-04' 'values' 'FAIL' 'MachineGuid missing' }

$clsGuid = 'SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
$live = @()
foreach ($c in (Get-ChildItem "HKLM:\$clsGuid")) {
    $p = Get-ItemProperty $c.PSPath
    if ($p.NetworkAddress) { $live += [pscustomobject]@{ key = $c.PSChildName; na = $p.NetworkAddress; inst = $p.NetCfgInstanceId } }
}
$adapters = @(Get-NetAdapter -Physical)
$eff = ''
$effDesc = ''
foreach ($a in $adapters) {
    if ($a.Status -eq 'Up') { $eff = ($a.MacAddress -replace '-', ''); $effDesc = $a.InterfaceDescription }
}
if ($eff -eq '') { Add 'V-05' 'values' 'WARN' 'no Up physical adapter to sample' }
elseif ($live.Count -eq 0) { Add 'V-05' 'values' 'WARN' 'no NetworkAddress override in any NIC class key' }
else {
    $applied = $false
    foreach ($l in $live) { if ($l.na.ToUpperInvariant() -eq $eff) { $applied = $true } }
    $naList = ($live | ForEach-Object { $_.na }) -join ','
    if ($applied) { Add 'V-05' 'values' 'PASS' ('effective MAC {0} == override' -f $eff) }
    else { Add 'V-05' 'values' 'WARN' ('override {0} not live yet; adapter shows {1} (applies at next boot)' -f $naList, $eff) }
}
if ($eff -match '^(00|08|0C|12|16|1A|1E|24|28|2C|30|34|38|3C|40|44|48|4C|50|54|58|5C|60|64|68|6C|70|74|78|7C|80|84|88|8C|90|94|98|9C|A0|A4|A8|AC|B0|B4|B8|BC|C0|C4|C8|CC|D0|D4|D8|DC|E0|E4|E8|EC|F0|F4|F8|FC)') {
    Add 'V-06' 'values' 'PASS' ('MAC {0} is a unicast, IEEE-assigned address' -f $eff) }
elseif ($eff) { Add 'V-06' 'values' 'WARN' ('MAC {0} has the locally-administered bit set' -f $eff) }

$intelOui = @('001B21', '001517', '3C970E', 'A4BB6D', '0021CC', '0050C2')
if ($eff -and $effDesc -match 'Intel') {
    $oui = $eff.Substring(0, 6)
    if ($intelOui -contains $oui) { Add 'V-07' 'values' 'PASS' ('MAC OUI {0} matches Intel adapter "{1}"' -f $oui, $effDesc) }
    else { Add 'V-07' 'values' 'WARN' ('MAC OUI {0} does not match Intel adapter "{1}"' -f $oui, $effDesc) }
} elseif ($eff) { Add 'V-07' 'values' 'INFO' ('adapter "{0}" not Intel; OUI check skipped' -f $effDesc) }

if ($biosSn -match '^[A-Za-z0-9 .\-]{1,64}$') { Add 'V-08' 'values' 'PASS' ('BIOS serial charset ok ({0} chars)' -f $biosSn.Length) }
else { Add 'V-08' 'values' 'WARN' ('BIOS serial has odd characters: {0}' -f $biosSn) }

$vol = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'").VolumeSerialNumber
Add 'V-09' 'values' 'INFO' ('C: volume serial = {0}' -f $vol)
if ($biosSn.Length -eq 54) { Add 'V-10' 'values' 'WARN' 'BIOS serial is 54 chars (VMware SMBIOS field width)' }
else { Add 'V-10' 'values' 'PASS' ('BIOS serial length {0}' -f $biosSn.Length) }

# ==================================================== G4 driver & boot surface
$tmpDrv = @(Get-CimInstance Win32_SystemDriver | Where-Object {
    $_.PathName -match 'TEMP.*\.sys' -or ($DriverNamePattern -and $_.PathName -match $DriverNamePattern)
})
if ($tmpDrv.Count -gt 0) {
    Add 'C-01' 'surface' 'WARN' ('driver loaded from TEMP/pattern: ' + (($tmpDrv | ForEach-Object { $_.Name + '=' + $_.PathName }) -join '; '))
} else { Add 'C-01' 'surface' 'PASS' 'no driver service pointing at a TEMP image' }

if ($DeviceLink) {
    $devOpen = [AceVerify.Native]::CanOpenDevice($DeviceLink)
    if ($devOpen) { Add 'C-02' 'surface' 'WARN' ('{0} openable via CreateFileW' -f $DeviceLink) }
    else { Add 'C-02' 'surface' 'PASS' ('{0} not openable' -f $DeviceLink) }
} else {
    Add 'C-02' 'surface' 'INFO' 'DeviceLink parameter not provided; skipped'
}

$vuln = RegStr 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
$dgVuln = RegStr 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVulnerableDriverBlocklist'
if ($vuln -eq '0' -or $dgVuln -eq '0') { Add 'C-03' 'surface' 'WARN' ('vulnerable-driver blocklist disabled (CI={0} DG={1})' -f $vuln, $dgVuln) }
else { Add 'C-03' 'surface' 'PASS' ('vulnerable-driver blocklist enabled (CI={0})' -f $vuln) }

$lua = RegStr 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
if ($lua -eq '0') { Add 'C-04' 'surface' 'WARN' 'EnableLUA=0 (UAC off)' }
else { Add 'C-04' 'surface' 'PASS' ('EnableLUA={0}' -f $lua) }

$bcd = ''
try { $bcd = (& bcdedit /enum '{current}') -join ' ' } catch { }
if ($bcd -match 'debug\s+Yes') { Add 'C-05' 'surface' 'FAIL' 'bcdedit debug = Yes (kernel debugger enabled)' }
elseif ($bcd) { Add 'C-05' 'surface' 'PASS' 'bcdedit debug = No' }
else { Add 'C-05' 'surface' 'WARN' 'bcdedit unreadable' }
if ($bcd -match 'testsigning\s+Yes') { Add 'C-06' 'surface' 'WARN' 'testsigning enabled (driver signature enforcement relaxed)' }
else { Add 'C-06' 'surface' 'PASS' 'testsigning not enabled' }
if ($bcd -match 'nointegritychecks\s+Yes') { Add 'C-07' 'surface' 'WARN' 'nointegritychecks enabled' }
else { Add 'C-07' 'surface' 'PASS' 'nointegritychecks not enabled' }

$kd = @(Get-Process -Name kd, windbg -ErrorAction SilentlyContinue)
if ($kd.Count -gt 0) { Add 'C-08' 'surface' 'FAIL' 'debugger process running on the guest' }
else { Add 'C-08' 'surface' 'PASS' 'no debugger process' }

# ======================================================== G5 optional replay checks
if ($ReplayTaskName) {
    $tip = $null
    try { $tip = Get-ScheduledTaskInfo -TaskName $ReplayTaskName } catch { }
    if ($tip) {
        if ($tip.LastTaskResult -eq 0) { Add 'R-01' 'replay' 'PASS' ('{0} LastTaskResult=0 at {1}' -f $ReplayTaskName, $tip.LastRunTime) }
        else { Add 'R-01' 'replay' 'FAIL' ('{0} LastTaskResult={1}' -f $ReplayTaskName, $tip.LastTaskResult) }
    } else { Add 'R-01' 'replay' 'FAIL' ('{0} task not registered' -f $ReplayTaskName) }
} else {
    Add 'R-01' 'replay' 'INFO' 'ReplayTaskName not provided; skipped'
}

if ($ReplayLogPath -and (Test-Path $ReplayLogPath)) {
    $bl = Get-Content $ReplayLogPath
    $lastEnd = @($bl | Select-Object -Last 80 | Where-Object { $_ -match 'boot replay end' })
    if ($lastEnd.Count -gt 0) { Add 'R-02' 'replay' 'PASS' ('boot replay completed: {0}' -f $lastEnd[-1].Trim()) }
    else { Add 'R-02' 'replay' 'FAIL' ('no completed boot replay in {0}' -f $ReplayLogPath) }
    $dirty = @($bl | Select-Object -Last 80 | Where-Object { $_ -match 'FAIL|failed|error' })
    if ($dirty.Count -gt 0) { Add 'R-03' 'replay' 'WARN' ('boot log carries failures: ' + (($dirty | Select-Object -Last 3) -join ' ; ')) }
    else { Add 'R-03' 'replay' 'PASS' 'boot log clean' }
} else {
    Add 'R-02' 'replay' 'INFO' 'ReplayLogPath not provided or missing; skipped'
    Add 'R-03' 'replay' 'INFO' 'ReplayLogPath not provided or missing; skipped'
}

if ($DriverNameFile -and (Test-Path $DriverNameFile)) {
    $ln = (Get-Content $DriverNameFile -Raw).Trim()
    Add 'R-04' 'replay' 'PASS' ('driver service name rotation active: {0}' -f $ln)
} else {
    Add 'R-04' 'replay' 'INFO' 'DriverNameFile not provided or missing; skipped'
}

if ($HwidVerifyTxt -and (Test-Path $HwidVerifyTxt)) {
    $vline = (Get-Content $HwidVerifyTxt | Where-Object { $_ -match '^VERDICT' })
    if ($vline -match 'PASS') { Add 'R-05' 'replay' 'PASS' ('hwid_verify: {0}' -f $vline) }
    else { Add 'R-05' 'replay' 'WARN' ('hwid_verify: {0}' -f $vline) }
} else { Add 'R-05' 'replay' 'WARN' 'hwid_verify.txt missing' }

# ============================================================ report
$failAll  = @($checks | Where-Object { $_.level -eq 'FAIL' })
$failTool = @($failAll | Where-Object { -not $_.image })
$failImg  = @($failAll | Where-Object { $_.image })
$warn     = @($checks | Where-Object { $_.level -eq 'WARN' })
$pass     = @($checks | Where-Object { $_.level -eq 'PASS' })
$tool = 'PASS'; $verdict = 'PASS'
if ($failTool.Count -gt 0) { $tool = 'FAIL'; $verdict = 'FAIL' }
elseif ($failImg.Count -gt 0) { $verdict = 'FAIL (image-level)' }

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add(('=== Consistency verify {0} ===' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
$lines.Add(('host: {0}' -f $env:COMPUTERNAME))
$lines.Add(('TOOL-LEVEL: {0}   IMAGE-LEVEL FAIL: {1}   pass={2} warn={3} fail={4}' -f `
    $tool, $failImg.Count, $pass.Count, $warn.Count, $failAll.Count))
$lines.Add('')
$lines.Add(('{0,-7} {1,-9} {2,-6} {3}' -f 'ID', 'GROUP', 'LEVEL', 'DETAIL'))
$lines.Add(('-' * 110))
foreach ($c in $checks) {
    $tag = ''
    if ($c.image) { $tag = ' [image]' }
    $lines.Add(('{0,-7} {1,-9} {2,-6} {3}{4}' -f $c.id, $c.group, $c.level, $c.detail, $tag))
}
$lines.Add('')
$lines.Add('--- FAIL (tool) ---')
if ($failTool.Count -eq 0) { $lines.Add('(none)') } else { foreach ($c in $failTool) { $lines.Add(('  {0}: {1}' -f $c.id, $c.detail)) } }
$lines.Add('--- FAIL (image, not fixable from inside the guest) ---')
if ($failImg.Count -eq 0) { $lines.Add('(none)') } else { foreach ($c in $failImg) { $lines.Add(('  {0}: {1}' -f $c.id, $c.detail)) } }
$lines.Add('--- WARN ---')
if ($warn.Count -eq 0) { $lines.Add('(none)') } else { foreach ($c in $warn) { $lines.Add(('  {0}: {1}' -f $c.id, $c.detail)) } }
$lines.Add('')
$lines.Add(('VERDICT: {0}' -f $verdict))

$text = $lines -join "`r`n"
$text | Set-Content $Txt -Encoding UTF8
$checks | ConvertTo-Json -Depth 4 | Set-Content $Out -Encoding UTF8
Write-Output $text
if ($tool -eq 'FAIL') { exit 2 }
if ($failImg.Count -gt 0) { exit 3 }
exit 0
