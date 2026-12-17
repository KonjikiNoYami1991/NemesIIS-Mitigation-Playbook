# Read-only Windows/IIS inventory; review output locally, do not commit it.
$ErrorActionPreference='Continue'
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID,InstalledOn
foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){ if(Test-Path $p){ Write-Output 'Reboot pending indicator found' } }
try { Import-Module WebAdministration -ErrorAction Stop; Get-Website | Select-Object Name,State,PhysicalPath; Get-WebBinding | Select-Object protocol,bindingInformation } catch { Write-Warning 'IIS inventory unavailable' }
Get-Service W3SVC,WAS -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType
