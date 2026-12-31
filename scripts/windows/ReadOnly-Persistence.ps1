# Read-only triage. Not a complete malware detection tool.
# Review indicators against current vendor intelligence; names can occur legitimately.
# Public reporting indicates the NemesIIS payload may run in memory: a clean result here
# does NOT exclude compromise. Never commit the output.
# For automatic detection of sites, logs and checks use NemesIIS-Check.ps1.
$ErrorActionPreference = 'Continue'

# Indicator names from public advisories, including December 2026 detection guidance.
$names = @('iis.exe','iisadmin.exe','iisadmin.exe.exe','sihosts.exe','dll.exe',
           'windows-check-tools.exe','jer1.exe','s.exe','SweetPotato.exe','GodPotato.exe','PrintSpoofer.exe',
           'xmrig.exe','1.exe','iis2.exe','winsvc.exe','AGHelper_x64.exe',
           'QF1.exe','jvld7.exe','pgod4.exe','nk.exe','gp.exe','nm-helper.exe')
$paths = @("$env:windir\Temp\svchost.exe","$env:ProgramData\windows-check-tools.exe",
           "$env:windir\System32\drivers\WinRing0x64.sys","$env:windir\Temp\WinRing0x64.sys",
           "$env:windir\Temp\svc.exe","$env:windir\Temp\p.ps1","$env:ProgramData\pwsh.exe",
           "$env:PUBLIC\AGHelper_x64.exe","$env:windir\SystemTemp\nemesis_url",
           "$env:windir\Temp\QF1.exe","$env:windir\Temp\jvld7.exe","$env:windir\Temp\pgod4.exe",
           "$env:PUBLIC\nk.exe","$env:PUBLIC\nz\datacheck.js",
           "$env:windir\Temp\gp.exe","$env:windir\Temp\k.ps1","$env:windir\Temp\npp.log",
           "$env:ProgramData\MSAgent\npp.nzp","$env:ProgramData\MSAgent\pl","$env:ProgramData\WinHost\winhost.exe",
           "$env:SystemDrive\inetpub\temp\lsass.dmp")

Write-Output '=== Candidate processes (by name or by unusual svchost.exe path) ==='
Get-CimInstance Win32_Process | Where-Object {
  ($names -contains $_.Name) -or $_.ExecutablePath -match '\\ProgramData\\(MSAgent|WinHost)\\' -or ($_.Name -eq 'svchost.exe' -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '\\System32\\svchost\.exe$')
} | Select-Object Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine

Write-Output '=== Current child processes of w3wp.exe (snapshot only, not history) ==='
$w3 = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object ProcessId)
if($w3.Count){
  Get-CimInstance Win32_Process | Where-Object { $w3 -contains $_.ParentProcessId } |
    Select-Object Name,ProcessId,ParentProcessId,CommandLine
}
Write-Output '(cmd.exe, powershell.exe, pwsh.exe, certutil.exe, mshta.exe, curl.exe, whoami.exe under w3wp.exe deserve immediate review.)'

Write-Output '=== Candidate files at published paths (existence only) ==='
foreach($p in $paths){ if(Test-Path -LiteralPath $p){ Get-Item -LiteralPath $p -Force | Select-Object FullName,CreationTime,LastWriteTime,Length } }
foreach($p in @("$env:ProgramData","$env:windir\Temp")){
  Get-ChildItem -LiteralPath $p -Filter 'watchdog.vbs' -File -Force -ErrorAction SilentlyContinue | Select-Object FullName,CreationTime,LastWriteTime
}
# Command-output files reported by Field Effect (kh_of / kh_ef) in the temp folders used by w3wp.exe.
foreach($p in @("$env:windir\Temp","$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp")){
  Get-ChildItem -LiteralPath $p -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^kh_(of|ef)' } |
    Select-Object FullName,CreationTime,LastWriteTime,Length
}

Write-Output '=== Candidate scheduled tasks ==='
Get-ScheduledTask | Where-Object {
  $_.TaskName -match 'WinDefUpd|Autohunt|NemesIIS|^UpdateIntegrity$|^SysSh2$|^npp_\d+m?$|^MicrosoftEdgeUpdateTask[0-9a-f]{4}$|^\.NET Framework NGEN v3\.5\.30729\.5420$|^(WinComponent|WinUpdate|WinWatchdog)' -or
  $_.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -or
  (@($_.Actions | ForEach-Object Execute) -join ';') -match 'iisadmin\.exe|sihosts\.exe|iis\.exe|dll\.exe|datacheck\.js|windows-check-tools\.exe|watchdog\.vbs|\\Windows\\Temp\\svchost\.exe|\\ProgramData\\(MSAgent|WinHost)\\'
} | Select-Object TaskName,TaskPath,State

Write-Output '=== Candidate services ==='
Get-CimInstance Win32_Service | Where-Object {
  $_.Name -match '^(Audisrvv|zc\d{14,})$' -or $_.PathName -match 'sihosts\.exe|iisadmin\.exe|Autohunt|NemesIIS|nssm|jer1\.exe|xmrig|WinRing0'
} | Select-Object Name,State,PathName

Write-Output '=== Candidate Run keys ==='
foreach($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')){
  if(Test-Path $k){
    $props = Get-ItemProperty -Path $k
    $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and ($_.Name -match 'GoogleUpdeter|^WinComponent' -or "$($_.Value)" -match 'windows-check-tools|watchdog\.vbs|\\Windows\\Temp\\') } |
      Select-Object @{n='Key';e={$k}},Name,Value
  }
}
Write-Output ('# completed UTC ' + (Get-Date).ToUniversalTime().ToString('o'))
