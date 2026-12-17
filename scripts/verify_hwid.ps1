param(
    [string]$Baseline     = 'C:\LabVerify\hwid_baseline.json',
    [string]$Out          = 'C:\LabVerify\hwid_verify.txt',
    [string[]]$IgnoreFields = @('Disk.SerialNumber'),
    [switch]$Capture
)
# HWID acceptance check: snapshot identifiers, diff vs baseline, flag VM defaults.
# Pure ASCII: guest scripts travel through WinRM without encoding loss.
$ErrorActionPreference = 'SilentlyContinue'

foreach ($p in @($Baseline, $Out)) {
    $d = Split-Path -Path $p -Parent
    if ($d -and -not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

function Get-Field([string]$cim, [string]$prop) {
    $v = (Get-CimInstance $cim | Select-Object -First 1).$prop
    if ($null -eq $v) { return '' }
    return ([string]$v).TrimEnd()
}

function Get-NicOverride {
    $g = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
    $ids = @()
    foreach ($a in (Get-NetAdapter -Physical)) {
        $ids += ([string]$a.InterfaceGuid).Trim('{', '}').ToUpperInvariant()
    }
    foreach ($c in (Get-ChildItem $g -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty $c.PSPath -ErrorAction SilentlyContinue
        if (-not $p.NetworkAddress) { continue }
        $inst = ([string]$p.NetCfgInstanceId).Trim('{', '}').ToUpperInvariant()
        if ($ids -contains $inst) { return [string]$p.NetworkAddress }
    }
    return ''
}

function Snapshot {
    $o = [ordered]@{}
    $o['BIOS.Manufacturer']  = Get-Field 'Win32_BIOS' 'Manufacturer'
    $o['BIOS.SerialNumber']  = Get-Field 'Win32_BIOS' 'SerialNumber'
    $o['BIOS.ReleaseDate']   = ([string](Get-CimInstance Win32_BIOS | Select-Object -First 1).ReleaseDate)
    $o['System.UUID']        = Get-Field 'Win32_ComputerSystemProduct' 'UUID'
    $o['System.Version']     = Get-Field 'Win32_ComputerSystemProduct' 'Version'
    $o['Board.Manufacturer'] = Get-Field 'Win32_BaseBoard' 'Manufacturer'
    $o['Board.Product']      = Get-Field 'Win32_BaseBoard' 'Product'
    $o['Board.SerialNumber'] = Get-Field 'Win32_BaseBoard' 'SerialNumber'
    $o['Chassis.AssetTag']   = Get-Field 'Win32_SystemEnclosure' 'SMBIOSAssetTag'
    $o['CPU.Name']           = Get-Field 'Win32_Processor' 'Name'
    $o['CPU.ProcessorId']    = Get-Field 'Win32_Processor' 'ProcessorId'
    $o['Disk.SerialNumber']  = Get-Field 'Win32_DiskDrive' 'SerialNumber'
    $o['OS.SerialNumber']    = Get-Field 'Win32_OperatingSystem' 'SerialNumber'
    $o['MachineGuid']        = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
    $o['NIC.NetworkAddress'] = (Get-NicOverride)
    $o['Volume.Serial']      = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'").VolumeSerialNumber
    return $o
}

$now = Snapshot
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("=== HWID verify $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ===")
$lines.Add("host: $env:COMPUTERNAME")

if ($Capture -or -not (Test-Path $Baseline)) {
    $now | ConvertTo-Json | Set-Content $Baseline -Encoding UTF8
    $lines.Add("baseline captured -> $Baseline")
    foreach ($k in $now.Keys) { $lines.Add(("  {0,-22} = {1}" -f $k, $now[$k])) }
    $lines -join "`r`n" | Set-Content $Out -Encoding UTF8
    Write-Output ($lines -join "`r`n")
    exit 0
}

$base = Get-Content $Baseline -Raw | ConvertFrom-Json
$changed = 0; $same = 0
$lines.Add('')
$lines.Add(("{0,-22} {1,-10} {2}" -f 'FIELD', 'RESULT', 'VALUE'))
$lines.Add(('-' * 90))
foreach ($k in $now.Keys) {
    $old = [string]$base.$k
    $new = [string]$now[$k]
    if ($old -ne $new) { $changed++; $mark = 'CHANGED' } else { $same++; $mark = 'same' }
    $lines.Add(("{0,-22} {1,-10} {2}" -f $k, $mark, $new))
    if ($mark -eq 'CHANGED') { $lines.Add(("{0,-22} {1,-10} {2}" -f '', '(old)', $old)) }
}
$lines.Add('')
$lines.Add("changed=$changed  same=$same")

# Default VMware residue check; fields in -IgnoreFields are treated as out-of-scope.
$dirty = @()
if ($now['BIOS.Manufacturer'] -match 'VMware|Phoenix') { $dirty += 'BIOS.Manufacturer' }
if ($now['BIOS.SerialNumber'] -match 'VMware-')        { $dirty += 'BIOS.SerialNumber' }
if ($now['System.UUID'] -match '^3B944D56|^564D')     { $dirty += 'System.UUID' }
if ($now['Board.Manufacturer'] -match 'Intel Corporation') { $dirty += 'Board.Manufacturer' }
if ($now['Board.Product'] -match '440BX')              { $dirty += 'Board.Product' }
if ($now['Disk.SerialNumber'] -match '^0+1?$')         { $dirty += 'Disk.SerialNumber' }

$real = @()
foreach ($d in $dirty) { if ($IgnoreFields -notcontains $d) { $real += $d } }

if ($dirty.Count -eq 0) {
    $lines.Add('VM-DEFAULT RESIDUE: none')
    $verdict = 'PASS'
} elseif ($real.Count -eq 0) {
    $lines.Add('VM-DEFAULT RESIDUE: ' + ($dirty -join ', ') + '  [ignored via -IgnoreFields]')
    $verdict = 'PASS'
} else {
    $lines.Add('VM-DEFAULT RESIDUE: ' + ($dirty -join ', '))
    $verdict = 'PARTIAL'
}
$lines.Add("VERDICT: $verdict")
$lines -join "`r`n" | Set-Content $Out -Encoding UTF8
Write-Output ($lines -join "`r`n")
exit $(if ($verdict -eq 'PASS') { 0 } else { 2 })
