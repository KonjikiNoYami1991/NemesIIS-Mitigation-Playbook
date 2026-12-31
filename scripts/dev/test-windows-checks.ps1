# Maintainer tool: tests the Windows checks with simulated data. PowerShell 7, any system.
# It proves syntax and matching logic, NOT that the scripts work on a real Windows or IIS server.
# Called by run-tests.sh. -Work is a folder that this script creates and fills with sample files.
param([Parameter(Mandatory = $true)][string]$Work)
$ErrorActionPreference = 'Stop'
$scripts = Join-Path (Split-Path $PSScriptRoot -Parent) 'windows'
$script:failed = 0
function Check([string]$Text, [bool]$Good) { if ($Good) { "  [OK  ] $Text" } else { "  [FAIL] $Text"; $script:failed++ } }

foreach ($f in Get-ChildItem -LiteralPath $scripts -Filter '*.ps1') {
  $errors = $null; [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errors)
  Check "syntax of $($f.Name)" ($errors.Count -eq 0)
}

# ---- sample files --------------------------------------------------------------------------------
$env:windir = "$Work/win"; $env:ProgramData = "$Work/pd"; $env:PUBLIC = "$Work/pub"; $env:SystemDrive = $Work
$wanted = 'win/Temp/gp.exe', 'win/Temp/k.ps1', 'win/Temp/npp.log', 'pd/MSAgent/npp.nzp', 'pd/WinHost/winhost.exe', 'inetpub/temp/lsass.dmp', 'web/_vti_0a1b2c.aspx'
$benign = 'win/Temp/setup.log', 'pd/MSAgent/readme.txt', 'inetpub/temp/app.dmp', 'web/default.htm', 'web/_vti_inf.html'
foreach ($f in $wanted + $benign) { [void](New-Item -ItemType File -Force -Path "$Work/$f") }
[void](New-Item -ItemType Directory -Force -Path "$Work/iislogs")
# W3C fields: path and query string are separated by a space.
$log = @(
  '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken',
  '2026-12-31 00:00:00 192.0.2.1 GET /_vti_0a1b2c.aspx - 80 - 192.0.2.10 Mozilla/5.0 - 404 0 2 1',
  '2026-12-31 00:00:01 192.0.2.1 GET /_vti_bin/owssvr.dll - 80 - 192.0.2.10 Mozilla/5.0 - 404 0 2 1',
  '2026-12-31 00:00:02 192.0.2.1 GET / - 80 - 192.0.2.10 iis-scan/1.0 - 404 0 2 1',
  '2026-12-31 00:00:03 192.0.2.1 GET /(X(1))%5Cadmin%5C.. x=1 80 - 192.0.2.10 Mozilla/5.0 - 404 0 2 1',
  '2026-12-31 00:00:04 192.0.2.1 GET /(S(abcdefghijkl))/default.aspx - 80 - 192.0.2.10 Mozilla/5.0 - 200 0 0 1',
  '2026-12-31 00:00:05 192.0.2.1 GET /docs/page.aspx q=1 80 - 192.0.2.10 Mozilla/5.0 - 200 0 0 1')
Set-Content -LiteralPath "$Work/iislogs/u_ex261231.log" -Value $log -Encoding utf8

# ---- simulated Windows commands ------------------------------------------------------------------
function New-Process($Name, $Id, $Path) { [pscustomobject]@{ Name = $Name; ProcessId = $Id; ParentProcessId = 1; ExecutablePath = $Path; CommandLine = $Path } }
function Get-CimInstance($Class, $Filter) {
  if ($Class -eq 'Win32_Process' -and -not $Filter) {
    New-Process 'notepad++.exe' 5 'C:\ProgramData\MSAgent\pl\npp_ab\notepad++.exe'
    New-Process 'notepad++.exe' 6 'C:\Program Files\Notepad++\notepad++.exe'
    New-Process 'gp.exe' 7 'C:\Windows\Temp\gp.exe'
    New-Process 'svchost.exe' 8 'C:\Windows\System32\svchost.exe'
    New-Process 'System' 4 $null
  }
}
function New-Task($Name, $Execute) { [pscustomobject]@{ TaskName = $Name; TaskPath = '\'; State = 'Ready'; Actions = @([pscustomobject]@{ Execute = $Execute; Arguments = '' }) } }
$badTasks = 'npp_1773', 'npp_1773m', 'MicrosoftEdgeUpdateTask1a2f', 'UpdateIntegrity', 'HiddenPath'
$goodTasks = 'MicrosoftEdgeUpdateTaskMachineCore', 'MicrosoftEdgeUpdateTaskMachineUA', 'npp_updater', '.NET Framework NGEN v4.0.30319'
function Get-ScheduledTask {
  foreach ($n in $badTasks + $goodTasks) { New-Task $n $(if ($n -eq 'HiddenPath') { 'C:\ProgramData\WinHost\winhost.exe' } else { 'C:\Program Files\Example\example.exe' }) }
}
function Get-WinEvent { }

# ---- NemesIIS-Check.ps1: run single sections of the real file --------------------------------------
$source = [IO.File]::ReadAllText("$scripts/NemesIIS-Check.ps1")
function Get-Section([string]$Name) {
  $from = $source.IndexOf("if (`$run['$Name'])"); if ($from -lt 0) { throw "section not found: $Name" }
  $to = $source.IndexOf("`n} }`n", $from); [scriptblock]::Create($source.Substring($from, $to + 5 - $from))
}
$script:lines = New-Object System.Collections.ArrayList
function Result($Level, $Text) { [void]$script:lines.Add("$Level $Text") }
function Detail($Lines) { foreach ($l in $Lines) { [void]$script:lines.Add("$l") } }
function Say($Text) { [void]$script:lines.Add("$Text") }
function Guard($Name, $Body) { & $Body }
$run = @{ 'IIS logs' = $true; 'Web folders' = $true; 'Processes, tasks, services' = $true }
$Since = [datetime]'2026-12-01'; $sincePretty = '2026-12-01'; $MaxLogMB = 10; $sys = "$Work/none"
$sites = @([pscustomobject]@{ Name = 'Example'; Logs = "$Work/iislogs" }); $apps = @([pscustomobject]@{ Folder = "$Work/web" })
function Get-Report([string]$Name) { $script:lines.Clear(); . (Get-Section $Name); $script:lines -join "`n" }

$r = Get-Report 'Processes, tasks, services'
Check 'processes: 2 found, the genuine ones ignored' ($r -match 'ALERT 2 running process' -and $r -notmatch 'PID (4|6|8) ')
foreach ($f in $wanted | Where-Object { $_ -notlike 'web/*' }) { Check "file: $f" ($r -match [regex]::Escape((Split-Path $f -Leaf))) }
Check 'files: the harmless ones ignored' ($r -notmatch 'setup\.log|readme\.txt|app\.dmp')
foreach ($t in $badTasks) { Check "task: $t" ($r -match ('\\' + [regex]::Escape($t) + ' ')) }
Check 'tasks: the genuine ones ignored' ($r -match "ALERT $($badTasks.Count) scheduled task")
$r = Get-Report 'Web folders'
Check 'web folder: published shell name' ($r -match 'ALERT 1 file' -and $r -match '_vti_0a1b2c\.aspx')
$r = Get-Report 'IIS logs'
Check 'IIS log: shell name' ($r -match 'published shell name\s+1\s')
Check 'IIS log: scanner' ($r -match 'scanner user agent\s+1\s')
Check 'IIS log: cookieless token + ..' ($r -match 'cookieless token \+ \.\.\s+1\s')
Check 'IIS log: normal requests ignored' ($r -notmatch 'ALERT')

# ---- the single scripts ----------------------------------------------------------------------------
$r = & "$scripts/ReadOnly-Persistence.ps1" | Out-String -Width 300
Check 'ReadOnly-Persistence: processes, files and tasks' ($r -match 'MSAgent\\pl' -and $r -match 'lsass\.dmp' -and $r -match 'npp_1773m' -and $r -match 'HiddenPath')
Check 'ReadOnly-Persistence: genuine names ignored' ($r -notmatch 'MachineCore|npp_updater|Program Files\\Notepad')
$r = & "$scripts/ReadOnly-IISLogHunt.ps1" -LogRoot "$Work/iislogs" -Since $Since -Summary 3>$null | Out-String -Width 300
foreach ($p in @(('webshell_name', 1), ('scanner_agent', 1), ('cookieless_dotdot', 1), ('cookieless_token', 1), ('dotdot_query', 1), ('dot_only_segment', 0), ('raw_unicode', 0))) {
  Check "ReadOnly-IISLogHunt: $($p[0]) = $($p[1])" ($r -match "$($p[0])\s+$($p[1])\s")
}
$r = & "$scripts/ReadOnly-WebFileTriage.ps1" -WebRoot "$Work/web" -Since ([datetime]'2099-01-01') 3>$null | Out-String -Width 300
Check 'ReadOnly-WebFileTriage: shell name found, others ignored' ($r -match '_vti_0a1b2c' -and $r -notmatch 'default\.htm|_vti_inf')
if ($script:failed) { exit 1 }
