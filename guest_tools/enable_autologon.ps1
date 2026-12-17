param(
    [Parameter(Mandatory = $true)][string]$Password,
    [string]$User = "Administrator",
    [string]$Domain = ""
)
# Configure Windows AutoAdminLogon inside the isolated analysis VM so ONLOGON
# tasks and Session 1 interactive probes work automatically after reboot.
$w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ([string]::IsNullOrEmpty($Domain)) { $Domain = $env:COMPUTERNAME }

Set-ItemProperty $w -Name AutoAdminLogon    -Value '1'       -Type String
Set-ItemProperty $w -Name DefaultUserName   -Value $User     -Type String
Set-ItemProperty $w -Name DefaultDomainName -Value $Domain   -Type String
Set-ItemProperty $w -Name DefaultPassword   -Value $Password -Type String
Set-ItemProperty $w -Name ForceAutoLogon    -Value '1'       -Type String
Set-ItemProperty $w -Name AutoLogonCount    -Value 999999    -Type DWord

# Disable lock screen
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'
New-Item -Path $p -Force | Out-Null
Set-ItemProperty $p -Name NoLockScreen -Value 1 -Type DWord

# Disable mandatory Ctrl+Alt+Del if policy key exists
$s = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $s -Name DisableCAD -Value 1 -Type DWord -ErrorAction SilentlyContinue

Get-ItemProperty $w | Select-Object AutoAdminLogon, DefaultUserName, DefaultDomainName, ForceAutoLogon, AutoLogonCount | Format-List
"autologon configured: $Domain\$User"
