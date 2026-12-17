# Read-only IIS snapshot. Run on an authorized IIS server with Windows PowerShell 5.1+.
# REVIEW BEFORE USE. May reveal internal names and addresses in console output; never commit output.
# Optional: set $env:NEMESIIS_EXTRA_SERVICES = 'ServiceA|ServiceB' to list more services.
$ErrorActionPreference='Continue'
function Heading([string]$Name) { Write-Output "`n=== $Name ===" }
Heading 'System'; Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime
Heading 'IIS'; try { Import-Module WebAdministration -ErrorAction Stop; Get-Website | Select-Object Name,State,PhysicalPath; Get-WebBinding | Select-Object protocol,bindingInformation } catch { Write-Warning "IIS inventory unavailable: $_" }
Heading 'Worker processes'; Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine
$appcmd=Join-Path $env:windir 'System32\inetsrv\appcmd.exe'; if(Test-Path $appcmd){ & $appcmd list wp }
Heading 'Connections owned by IIS'; $ids=@(Get-Process w3wp -ErrorAction SilentlyContinue | ForEach-Object Id); if($ids.Count){ Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess } | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess }
Heading 'Selected services'; $svcPattern = 'W3SVC|WAS'; if ($env:NEMESIIS_EXTRA_SERVICES) { $svcPattern += '|' + $env:NEMESIIS_EXTRA_SERVICES }; Get-Service | Where-Object {$_.Name -match $svcPattern} | Select-Object Name,Status,StartType
Heading 'Process creation audit policy'; & auditpol.exe /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}'
Heading 'UTC completed'; (Get-Date).ToUniversalTime().ToString('o')
