param(
    [ValidateSet('arm', 'guard', 'status')][string]$Mode = 'status',
    [string]$Lab             = 'C:\LabVerify',
    [string]$Report          = 'C:\LabVerify\offline_report.json',
    [string]$GuardTaskName   = 'LabOfflineGuard',
    [string]$ReplayTaskName  = '',
    [string]$ReplayLogPath   = '',
    [string]$DriverNameFile  = '',
    [string]$DnsProbeHost    = 'www.example.com'
)
# Offline regression for boot-replay / startup tasks.
#
#   -Mode arm     remove default gateway (same-subnet static IP survives for WinRM),
#                 register a guard task at boot+2min, then reboot.
#   -Mode guard   verify offline state, inspect optional replay task/log, run
#                 verify_ace.ps1 and verify_hwid.ps1, restore network, remove task.
#   -Mode status  print the last saved report.
#
# Pure ASCII: guest scripts travel through WinRM without encoding loss.
$ErrorActionPreference = 'SilentlyContinue'

if (-not (Test-Path $Lab)) { New-Item -ItemType Directory -Path $Lab -Force | Out-Null }
$repDir = Split-Path -Path $Report -Parent
if ($repDir -and -not (Test-Path $repDir)) { New-Item -ItemType Directory -Path $repDir -Force | Out-Null }

function Get-LabNic {
    return (Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1)
}

function Save-NetState {
    $a = Get-LabNic
    if (-not $a) { return $null }
    $idx = [int]$a.ifIndex
    $ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' })
    if ($ips.Count -eq 0) {
        $ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    }
    $ip = $ips | Select-Object -First 1
    $gw = Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1
    $if = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $gwVal = if ($gw) { [string]$gw.NextHop } else { '' }
    $st = [pscustomobject]@{
        alias   = [string]$a.Name
        ifIndex = $idx
        ip      = [string]$ip.IPAddress
        prefix  = [int]$ip.PrefixLength
        gateway = $gwVal
        dhcp    = [string]$if.Dhcp
    }
    $st | ConvertTo-Json | Set-Content (Join-Path $Lab 'offline_netstate.json') -Encoding UTF8
    return $st
}

function Restore-NetState {
    $f = Join-Path $Lab 'offline_netstate.json'
    if (-not (Test-Path $f)) { return $false }
    $st = Get-Content $f -Raw | ConvertFrom-Json
    $a = Get-NetAdapter -Name $st.alias -ErrorAction SilentlyContinue
    if (-not $a) { $a = Get-LabNic }
    if (-not $a) { return $false }
    $idx = [int]$a.ifIndex
    if ([string]$st.dhcp -eq 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        ipconfig /renew | Out-Null
    } else {
        $curIp = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $st.ip }
        if (-not $curIp) {
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            New-NetIPAddress -InterfaceIndex $idx -IPAddress $st.ip -PrefixLength ([int]$st.prefix) -ErrorAction SilentlyContinue | Out-Null
        }
        if ($st.gateway) {
            $hasGw = Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $st.gateway }
            if (-not $hasGw) {
                New-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -NextHop $st.gateway -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Out-Null
                New-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -NextHop $st.gateway -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }
    Start-Sleep -Seconds 3
    return [bool](Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Test-Offline {
    $r = [ordered]@{}
    $def = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0')
    $r['default_routes'] = $def.Count
    if ($def.Count -gt 0) { $r['default_next_hop'] = $def[0].NextHop }
    $ping = Test-Connection -ComputerName 8.8.8.8 -Count 1 -Quiet
    $r['ping_8_8_8_8'] = [bool]$ping
    $dns = $null
    try { $dns = (Resolve-DnsName $DnsProbeHost -ErrorAction Stop | Select-Object -First 1).Name } catch { }
    $r['dns_resolves'] = [bool]$dns
    $tcp = $false
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect('8.8.8.8', 53, $null, $null)
        $sig = $iar.AsyncWaitHandle.WaitOne(1500, $false)
        $tcp = ($sig -and $c.Connected)
        $c.Close()
    } catch { }
    $r['tcp_8_8_8_8_53'] = [bool]$tcp
    $r['offline_confirmed'] = (($def.Count -eq 0) -and (-not $ping) -and (-not $dns) -and (-not $tcp))
    return $r
}

if ($Mode -eq 'arm') {
    $st = Save-NetState
    if (-not $st) { Write-Output 'FAIL: no live adapter'; exit 1 }
    Write-Output ("adapter={0} idx={1} ip={2}/{3} gw={4} dhcp={5}" -f $st.alias, $st.ifIndex, $st.ip, $st.prefix, $st.gateway, $st.dhcp)
    $idx = [int]$st.ifIndex
    if ([string]$st.dhcp -eq 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $idx -Dhcp Disabled -ErrorAction SilentlyContinue
        Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $idx -IPAddress $st.ip -PrefixLength ([int]$st.prefix) -ErrorAction SilentlyContinue | Out-Null
    }
    route -p delete 0.0.0.0 2>&1 | Out-Null
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $probe = Test-Offline
    Write-Output ('after arm: offline={0} routes={1} ping={2} dns={3}' -f $probe.offline_confirmed, $probe.default_routes, $probe.ping_8_8_8_8, $probe.dns_resolves)

    $guard = Join-Path $Lab 'offline_regression.ps1'
    $extra = ''
    if ($ReplayTaskName) { $extra += (' -ReplayTaskName "' + $ReplayTaskName + '"') }
    if ($ReplayLogPath)  { $extra += (' -ReplayLogPath "'  + $ReplayLogPath  + '"') }
    if ($DriverNameFile) { $extra += (' -DriverNameFile "' + $DriverNameFile + '"') }
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $guard + '" -Mode guard -Lab "' + $Lab + '" -Report "' + $Report + '" -GuardTaskName "' + $GuardTaskName + '" -DnsProbeHost "' + $DnsProbeHost + '"' + $extra)
    $trg = New-ScheduledTaskTrigger -AtStartup
    $trg.Delay = 'PT2M'
    Register-ScheduledTask -TaskName $GuardTaskName -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Write-Output 'guard task registered; rebooting'
    shutdown /r /t 5 /f
    exit 0
}

if ($Mode -eq 'guard') {
    $rep = [ordered]@{}
    $rep['started'] = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    Start-Sleep -Seconds 20
    $rep['offline'] = Test-Offline

    if ($ReplayTaskName) {
        $t = Get-ScheduledTaskInfo -TaskName $ReplayTaskName -ErrorAction SilentlyContinue
        if ($t) {
            $rep['boot_task_last_result'] = $t.LastTaskResult
            $rep['boot_task_last_run'] = [string]$t.LastRunTime
        } else {
            $rep['boot_task_last_result'] = 'not_found'
        }
    } else {
        $rep['boot_task_last_result'] = 'skipped'
    }

    if ($ReplayLogPath -and (Test-Path $ReplayLogPath)) {
        $rep['boot_log_tail'] = @(Get-Content $ReplayLogPath -Tail 12 | ForEach-Object { "$_" })
    } else {
        $rep['boot_log_tail'] = @('skipped')
    }

    if ($DriverNameFile -and (Test-Path $DriverNameFile)) {
        $rep['driver_name_file'] = (Get-Content $DriverNameFile -Raw).Trim()
    } else {
        $rep['driver_name_file'] = 'skipped'
    }

    $aceTxt = Join-Path $Lab 'ace_report.txt'
    $aceScript = Join-Path $Lab 'verify_ace.ps1'
    if (Test-Path $aceScript) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $aceScript -Txt $aceTxt -Out (Join-Path $Lab 'ace_report.json') -CpuidExe (Join-Path $Lab 'cpuid_probe.exe') | Out-Null
        $rep['ace_verdict'] = (@(Get-Content $aceTxt | Where-Object { $_ -match '^(TOOL-LEVEL|VERDICT)' }) -join ' | ')
    } else {
        $rep['ace_verdict'] = 'skipped'
    }

    $hwidScript = Join-Path $Lab 'verify_hwid.ps1'
    $hwidTxt = Join-Path $Lab 'hwid_verify.txt'
    if (Test-Path $hwidScript) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $hwidScript -Out $hwidTxt -Baseline (Join-Path $Lab 'hwid_baseline.json') | Out-Null
        $rep['hwid_verdict'] = (@(Get-Content $hwidTxt | Where-Object { $_ -match '^(changed=|VERDICT)' }) -join ' | ')
    } else {
        $rep['hwid_verdict'] = 'skipped'
    }

    $rep['restore_ok'] = Restore-NetState
    $rep['finished'] = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    $rep | ConvertTo-Json -Depth 5 | Set-Content $Report -Encoding UTF8

    Unregister-ScheduledTask -TaskName $GuardTaskName -Confirm:$false
    exit 0
}

if (Test-Path $Report) { Get-Content $Report -Raw } else { 'no report yet' }
