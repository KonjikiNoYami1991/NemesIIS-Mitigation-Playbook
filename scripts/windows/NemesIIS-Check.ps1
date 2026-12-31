# NemesIIS (CVE-2026-142748) and CVE-2026-105519: all Windows checks in one script. READ-ONLY.
#
# It finds out where it is running (Windows and PowerShell version, rights, IIS, .NET, real site and
# log folders), runs only the checks that make sense there and says why it skips the others.
# Windows PowerShell 3.0 or later (Windows Server 2012 and newer); PowerShell 7 works too.
#
#   .\NemesIIS-Check.ps1                                  on an IIS server: full analysis
#   .\NemesIIS-Check.ps1 -ProfileOut C:\Temp\p.json       ... and write a profile for the test scripts
#   .\NemesIIS-Check.ps1 -ComputerName SRV1,SRV2          analysis of several servers (PowerShell remoting)
#   .\NemesIIS-Check.ps1 -Target www.example.com          external test of the proxy filter, from a client
#   .\NemesIIS-Check.ps1 -ProfilePath p.json -Authorized  external test of every target in a profile
#
# -Since           start of the period to search (default 2026-12-01)
# -Optional 3,4    the proxy also enables optional blocks 3 and/or 4: count them in the verdict
# -FilterVersion   4.1 or 4.2 when the deployed rules are older than V4.3.1 (block 1c)
# -SkipCertificateCheck   lab only
# -ReportOut       also save the text shown on screen
# -MaxLogMB        IIS log volume to read, newest first (default 1024)
#
# It can run without being saved: see docs/23-run-without-download.md. Nothing is changed; files are
# written only for -ProfileOut and -ReportOut. The output describes your environment: never commit it.
# A clean result means "nothing found in the sources checked", not "proven clean".
param(
  [string[]]$Target,
  [string]$ProfilePath,
  [string]$ProfileOut,
  [string]$ReportOut,
  [string[]]$ComputerName,
  [datetime]$Since = '2026-12-01',
  [int[]]$Optional = @(),
  [string]$FilterVersion,
  [int]$TimeoutSeconds = 8,
  [int]$MaxLogMB = 1024,
  [string]$ApplicationHostConfig,
  [switch]$Authorized,
  [switch]$SkipCertificateCheck,
  [switch]$PassThru
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 3) { throw 'PowerShell 3.0 or later is required (Windows Server 2012 already has it).' }
$self = $MyInvocation.MyCommand.ScriptBlock
$script:report = New-Object System.Collections.ArrayList
$script:count = @{ OK = 0; INFO = 0; WARN = 0; ALERT = 0; SKIP = 0 }
$script:todo = New-Object System.Collections.ArrayList
$colors = @{ OK = 'Green'; INFO = 'Cyan'; WARN = 'Yellow'; ALERT = 'Red'; SKIP = 'DarkGray' }

# ---- output -------------------------------------------------------------------------------------
function Say([string]$Text = '', [string]$Color) {
  [void]$script:report.Add($Text)
  if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}
function Title([string]$Text) { Say; Say "== $Text ==" 'White' }
function Result([string]$Level, [string]$Text, [string]$Todo) {
  $script:count[$Level]++
  [void]$script:report.Add(('  [{0,-5}] {1}' -f $Level, $Text))
  Write-Host '  [' -NoNewline; Write-Host ('{0,-5}' -f $Level) -ForegroundColor $colors[$Level] -NoNewline; Write-Host "] $Text"
  if ($Todo -and -not $script:todo.Contains($Todo)) { [void]$script:todo.Add($Todo) }
}
function Detail($Lines, [int]$Max = 15) {
  $all = @($Lines)
  $all | Select-Object -First $Max | ForEach-Object {
    $t = ([string]$_) -replace '[^\x20-\x7e]', '?'
    if ($t.Length -gt 200) { $t = $t.Substring(0, 197) + '...' }
    Say "            $t"
  }
  if ($all.Count -gt $Max) { Say "            ... and $($all.Count - $Max) more" }
}
function Guard([string]$Name, [scriptblock]$Body) {
  Title $Name
  try { & $Body } catch { Result 'SKIP' "check stopped: $($_.Exception.Message)" }
}
function Finish {
  Title 'Summary'
  Say ('  alerts: {0}   warnings: {1}   ok: {2}   skipped: {3}' -f $script:count.ALERT, $script:count.WARN, $script:count.OK, $script:count.SKIP)
  if ($script:todo.Count) { Title 'What to do'; foreach ($t in $script:todo) { Say "  - $t" } }
  Say
  if ($ReportOut) { $script:report | Out-File -FilePath $ReportOut -Encoding UTF8; Write-Host "Report saved to $ReportOut (never commit it)" }
}
function Save-Profile($Data) {
  if (-not $ProfileOut) { return }
  [IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProfileOut), ($Data | ConvertTo-Json -Depth 6))
  Write-Host "Profile saved to $ProfileOut (your host names are inside: never commit it)"
  Write-Host "Use it from outside:  Windows  -ProfilePath FILE -Authorized   |   Linux  external --authorized --profile FILE"
}

# ---- external test ------------------------------------------------------------------------------
function ConvertTo-TestTarget([string]$Text) {
  # Typed or read from a file, a target must be a plain host or URL.
  if ($Text -notmatch '://') { $Text = "https://$Text" }
  $m = [regex]::Match($Text, '^(https?)://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$')
  $port = 0
  if ($m.Success -and -not $Text.Contains('..')) {
    if ($m.Groups[3].Success) { $port = [int]$m.Groups[3].Value } elseif ($m.Groups[1].Value -eq 'https') { $port = 443 } else { $port = 80 }
  }
  if ($port -lt 1 -or $port -gt 65535) { Write-Warning "Ignored, not a valid target: $Text"; return }
  $path = $m.Groups[4].Value.TrimEnd('/') + '/'
  $scheme = $m.Groups[1].Value; $name = $m.Groups[2].Value
  $shown = "${scheme}://$name"; if ("$scheme$port" -notin 'https443', 'http80') { $shown += ":$port" }
  New-Object PSObject -Property @{ Tls = ($scheme -eq 'https'); Name = $name; Port = $port; Path = $path; Url = "$shown$path" }
}
function Send-Probe($T, [string]$Path, [string]$Header) {
  # A raw request line over a socket: .NET web clients would normalise "..", "%5C" and "...".
  $client = New-Object Net.Sockets.TcpClient
  try {
    $wait = $client.BeginConnect($T.Name, $T.Port, $null, $null)
    if (-not $wait.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000)) { return '000' }
    $client.EndConnect($wait)
    $client.ReceiveTimeout = $TimeoutSeconds * 1000; $client.SendTimeout = $TimeoutSeconds * 1000
    $stream = $client.GetStream()
    if ($T.Tls) {
      if ($SkipCertificateCheck) {
        $ssl = New-Object Net.Security.SslStream($stream, $false, ([Net.Security.RemoteCertificateValidationCallback]{ $true }))
      } else { $ssl = New-Object Net.Security.SslStream($stream, $false) }
      # TLS 1.2 by value: old systems do not offer it by default.
      $ssl.AuthenticateAsClient($T.Name, $null, [Security.Authentication.SslProtocols]3072, $false)
      $stream = $ssl
    }
    $hostHeader = $T.Name; if (-not (($T.Tls -and $T.Port -eq 443) -or (-not $T.Tls -and $T.Port -eq 80))) { $hostHeader += ":$($T.Port)" }
    $request = "GET $Path HTTP/1.1`r`nHost: $hostHeader`r`nUser-Agent: nemesiis-external-check`r`n"
    if ($Header) { $request += "$Header`r`n" }
    $bytes = [Text.Encoding]::ASCII.GetBytes($request + "Connection: close`r`n`r`n")
    $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
    $line = (New-Object IO.StreamReader($stream, [Text.Encoding]::ASCII)).ReadLine()
    if ($line -match '^HTTP/\d(\.\d)? (\d{3})') { return $Matches[2] }
    return '000'
  } catch { $script:lastError = $_.Exception.GetBaseException().Message; return '000' } finally { $client.Close() }
}
function Write-Cell([string]$Status, [string]$Want) {
  $c = 'Cyan'
  if ($Want -eq 'block') { if ($Status -eq '403') { $c = 'Green' } else { $c = 'Red' } }
  if ($Want -eq 'pass') { if ($Status -eq '403') { $c = 'Red' } else { $c = 'Green' } }
  Write-Host (' {0,4}' -f $Status) -ForegroundColor $c -NoNewline
}
function Invoke-ExternalTest($Targets, [int[]]$On, [string]$Version) {
  $w = [Math]::Min(48, [Math]::Max(20, ($Targets | ForEach-Object { $_.Url.Length } | Measure-Object -Maximum).Maximum))
  Say "NemesIIS external test  $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))  targets: $(@($Targets).Count)" 'White'
  Say
  $row = "{0,-$w} | {1,4} | {2,4} {3,4} {4,4} {5,4} {6,4} {7,4} | {8,4} {9,4} | {10,4} {11,4} | {12}"
  Say ($row -f '', '', 'must', 'be', '403', '', '', '', 'opt.', '', 'must', 'pass', '') 'White'
  Say ($row -f 'TARGET', 'PAGE', 'B1', 'B1b', 'B1c', 'B2', 'B2b', 'HDR', 'B3', 'B4', 'QUOT', 'DASH', 'VERDICT') 'White'
  Say ('-' * ($w + 83))
  $kinds = @('info', 'block', 'block', 'block', 'block', 'block', 'block', 'info', 'info', 'pass', 'pass')
  if ($Version -in '4', '4.0', '4.1') { $kinds[5] = 'info' }
  if ($Version -in '4', '4.0', '4.1', '4.2') { $kinds[3] = 'info' }
  if ($On -contains 3) { $kinds[7] = 'block' }
  if ($On -contains 4) { $kinds[8] = 'block' }
  $sum = @{ good = 0; bad = 0; unclear = 0 }; $tips = New-Object System.Collections.ArrayList
  foreach ($t in $Targets) {
    $p = $t.Path; $script:lastError = ''
    $s = @(Send-Probe $t $p)
    if ($s[0] -eq '000') { $verdict = 'NO ANSWER'; $color = 'Cyan'; $sum.unclear++; $tip = "$($t.Url) no answer: check DNS, firewall, port and certificate. $script:lastError" }
    else {
      $s += Send-Probe $t "${p}nemesiis-test%E2%80%A8x"
      $s += Send-Probe $t "${p}x/.../nemesiis-test"
      $s += Send-Probe $t "${p}nemesiis-test%01x"
      $s += Send-Probe $t '/(X(1))%5Cadmin%5C..?x=1'
      $s += Send-Probe $t "${p}nemesiis-test%5C..?x=1"
      $s += Send-Probe $t $p 'X-Cmd: test'
      $s += Send-Probe $t "${p}?q=a%C2%A0b"
      $s += Send-Probe $t "${p}?q=%22%20x"
      $s += Send-Probe $t "${p}?q=%22via%22"
      $s += Send-Probe $t "${p}?q=a%E2%80%93b"
      $missed = @(0..10 | Where-Object { $kinds[$_] -eq 'block' -and $s[$_] -ne '403' })
      if ($s[0] -eq '403') { $verdict = 'UNCLEAR'; $color = 'Cyan'; $sum.unclear++; $tip = 'unclear: the site answers 403 to everything from this client. Test from an allowed address.' }
      elseif ($s[9] -eq '403' -or $s[10] -eq '403') { $verdict = 'FALSE POSITIVE'; $color = 'Red'; $sum.bad++; $tip = 'false positive: a harmless request got 403. Find the rule in the Apache error log (AH01630).' }
      elseif (-not $missed.Count) { $verdict = 'PROTECTED'; $color = 'Green'; $sum.good++; $tip = '' }
      elseif ($s[0] -match '^30') { $verdict = 'REDIRECT'; $color = 'Yellow'; $sum.unclear++; $tip = 'redirect: the redirect answers before the rules. Test the final address too.' }
      else { $verdict = 'NOT PROTECTED'; $color = 'Red'; $sum.bad++; $tip = 'not protected: check that the name goes through the proxy and that the Include covers its VirtualHost.' }
    }
    if ($tip -and -not $tips.Contains($tip)) { [void]$tips.Add($tip) }
    $url = $t.Url; if ($url.Length -gt 48) { $url = $url.Substring(0, 45) + '...' }
    $cells = $s + @('') * (11 - $s.Count)
    [void]$script:report.Add(($row -f (@($url) + $cells + $verdict)))
    Write-Host ("{0,-$w} |" -f $url) -NoNewline
    for ($i = 0; $i -lt 11; $i++) {
      if ($i -in 1, 7, 9) { Write-Host ' |' -NoNewline }
      Write-Cell $cells[$i] $kinds[$i]
    }
    Write-Host ' | ' -NoNewline; Write-Host $verdict -ForegroundColor $color
  }
  Say
  Say "Summary  protected: $($sum.good)   to fix: $($sum.bad)   unclear: $($sum.unclear)" 'White'
  if ($tips.Count) { Say; Say 'What to do' 'White'; foreach ($x in $tips) { Say "  - $x" } }
  Say; Say 'Legend' 'White'
  Say '  PAGE normal page            B1  Unicode separator     B1b dot-only segment   B2  cookieless token + ".."'
  Say '  B2b  ".." right before "?"  HDR X-Cmd header          B3  U+00A0 (optional)  B4  quote + space (optional)'
  Say '  B1c  control char in path'
  Say '  QUOT quoted word            DASH en dash              000 = no answer'
  Say "  A 403 can also come from a WAF or CDN in front: only the proxy's own logs prove who answered."
  if ($ReportOut) { $script:report | Out-File -FilePath $ReportOut -Encoding UTF8; Write-Host "Report saved to $ReportOut (never commit it)" }
}

if ($Target -or $ProfilePath) {
  $list = @($Target | Where-Object { $_ })
  if ($ProfilePath) {
    $data = [IO.File]::ReadAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProfilePath)) | ConvertFrom-Json
    if ($data.schema -ne 'nemesiis-profile/1') { throw 'Not a nemesiis-profile/1 file.' }
    $list += @($data.targets | ForEach-Object { [string]$_.url })
    if ($data.filter) {
      if (-not $FilterVersion) { $FilterVersion = [string]$data.filter.version }
      $Optional += @($data.filter.optional | Where-Object { "$_" -match '^[34]$' } | ForEach-Object { [int]"$_" })
    }
  }
  $seen = @{}
  $targets = @($list | ForEach-Object { ConvertTo-TestTarget $_ } | Where-Object { $_ -and -not $seen.ContainsKey($_.Url) } | ForEach-Object { $seen[$_.Url] = 1; $_ })
  if (-not $targets.Count) { throw 'No valid targets.' }
  if ($ProfilePath -and -not $Authorized) {
    Write-Host 'The profile contains these targets:'; $targets | ForEach-Object { Write-Host "  $($_.Url)" }
    throw 'Nothing sent. Add -Authorized if you may test every target.'
  }
  Invoke-ExternalTest $targets $Optional $FilterVersion
  return
}

# ---- several servers ----------------------------------------------------------------------------
if ($ComputerName) {
  # The text of this script is sent over PowerShell remoting: nothing is copied to the servers.
  $wrapper = [scriptblock]::Create("param(`$p) & {`n$self`n} @p")
  $merged = @()
  foreach ($c in $ComputerName) {
    Write-Host "`n######## $c ########" -ForegroundColor White
    try {
      $merged += @(Invoke-Command -ComputerName $c -ScriptBlock $wrapper -ArgumentList @{ Since = $Since; MaxLogMB = $MaxLogMB; PassThru = $true } |
        Where-Object { $_.schema -eq 'nemesiis-profile/1' })
    } catch { Write-Warning "${c}: $($_.Exception.Message)" }
  }
  $urls = @($merged | ForEach-Object { $_.targets } | ForEach-Object { [string]$_.url } | Sort-Object -Unique)
  Save-Profile ([ordered]@{ schema = 'nemesiis-profile/1'; created_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); source = 'iis'
      filter = $null; targets = @($urls | ForEach-Object { @{ url = $_ } }) })
  return
}

# ---- environment --------------------------------------------------------------------------------
Say "NemesIIS server analysis  $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))  read-only" 'White'
Title 'Environment'
$os = $null; try { $os = Get-CimInstance Win32_OperatingSystem } catch { Result 'WARN' "Windows information not available: $($_.Exception.Message)" }
$build = 0; $legacy = $false
if ($os) {
  $build = [int]$os.BuildNumber; $server = $os.ProductType -ne 1
  $legacy = $server -and $build -lt 14393
  $role = @{ 1 = 'workstation'; 2 = 'domain controller'; 3 = 'server' }[[int]$os.ProductType]
  Result 'INFO' "$($os.Caption), build $build, $role, last start $($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'))"
}
$admin = $false
try { $admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
Result 'INFO' "PowerShell $($PSVersionTable.PSVersion), $([IntPtr]::Size * 8)-bit"
if ($admin) { Result 'OK' 'running as Administrator' } else { Result 'WARN' 'not running as Administrator: several checks are skipped or partial' 'Run it again from a PowerShell window opened as Administrator.' }

# In a 32-bit process System32 is redirected: Sysnative reaches the real folder.
$sys = Join-Path $env:windir 'System32'
if ([IntPtr]::Size -eq 4 -and (Test-Path (Join-Path $env:windir 'Sysnative'))) { $sys = Join-Path $env:windir 'Sysnative' }
$configPath = $ApplicationHostConfig; if (-not $configPath) { $configPath = Join-Path $sys 'inetsrv/config/applicationHost.config' }
$iisVersion = $null; try { $iisVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp').VersionString } catch { }
$config = $null; $hasIis = [bool]$iisVersion -or [bool]$ApplicationHostConfig
if ($hasIis) {
  Result 'INFO' "IIS: $iisVersion"
  try {
    if (-not $ApplicationHostConfig) {
      $redirect = Join-Path $sys 'inetsrv/config/redirection.config'
      if (Test-Path -LiteralPath $redirect) {
        $r = ([xml][IO.File]::ReadAllText($redirect)).SelectSingleNode('/configuration/configurationRedirection')
        if ($r -and $r.GetAttribute('enabled') -eq 'true') { $configPath = Join-Path $r.GetAttribute('path') 'applicationHost.config'; Result 'INFO' 'IIS uses a shared configuration' }
      }
    }
    $config = [xml][IO.File]::ReadAllText($configPath)
  } catch { Result 'WARN' "IIS configuration not readable: $($_.Exception.Message)" }
} else { Result 'INFO' 'IIS is not installed here' }

$apps = @(); $sites = @(); $targets = @(); $noName = @()
function Expand([string]$Path) { [Environment]::ExpandEnvironmentVariables($Path) }
function Attr($Node, [string]$Name) { if ($Node) { $Node.GetAttribute($Name) } else { '' } }
if ($config) {
  $base = '/configuration/system.applicationHost'
  $poolDefault = $config.SelectSingleNode("$base/applicationPools/applicationPoolDefaults")
  $pools = @{}
  foreach ($p in $config.SelectNodes("$base/applicationPools/add")) {
    if ($p.HasAttribute('managedRuntimeVersion')) { $clr = $p.GetAttribute('managedRuntimeVersion') }
    elseif ($poolDefault -and $poolDefault.HasAttribute('managedRuntimeVersion')) { $clr = $poolDefault.GetAttribute('managedRuntimeVersion') }
    else { $clr = 'v4.0' }
    $identity = Attr $p.SelectSingleNode('processModel') 'identityType'
    if (-not $identity) { $identity = Attr ($config.SelectSingleNode("$base/applicationPools/applicationPoolDefaults/processModel")) 'identityType' }
    if (-not $identity) { $identity = 'ApplicationPoolIdentity' }
    $pools[$p.GetAttribute('name')] = @{ clr = $clr; identity = $identity }
  }
  $appDefault = Attr $config.SelectSingleNode("$base/sites/applicationDefaults") 'applicationPool'
  $logDefault = Attr $config.SelectSingleNode("$base/sites/siteDefaults/logFile") 'directory'
  if (-not $logDefault) { $logDefault = '%SystemDrive%\inetpub\logs\LogFiles' }
  foreach ($s in $config.SelectNodes("$base/sites/site")) {
    $name = $s.GetAttribute('name'); $id = $s.GetAttribute('id'); $on = $s.GetAttribute('serverAutoStart') -ne 'false'
    $dir = Attr $s.SelectSingleNode('logFile') 'directory'; if (-not $dir) { $dir = $logDefault }
    $sites += New-Object PSObject -Property @{ Name = $name; On = $on; Logs = (Join-Path (Expand $dir) "W3SVC$id") }
    $siteApps = @()
    foreach ($a in $s.SelectNodes('application')) {
      $v = $a.SelectSingleNode("virtualDirectory[@path='/']"); $pool = $a.GetAttribute('applicationPool')
      if (-not $pool) { $pool = $appDefault }; if (-not $pool) { $pool = 'DefaultAppPool' }
      $info = $pools[$pool]; if (-not $info) { $info = @{ clr = 'v4.0'; identity = '?' } }
      $siteApps += New-Object PSObject -Property @{ Site = $name; Path = $a.GetAttribute('path'); Folder = (Expand (Attr $v 'physicalPath')); Pool = $pool; Clr = $info.clr; Identity = $info.identity; On = $on }
    }
    $apps += $siteApps
    if (-not $on) { continue }
    foreach ($b in $s.SelectNodes('bindings/binding')) {
      $scheme = $b.GetAttribute('protocol'); if ($scheme -notin 'http', 'https') { continue }
      $m = [regex]::Match($b.GetAttribute('bindingInformation'), '^(.*):(\d+):([^:]*)$')
      if (-not $m.Success) { continue }
      $h = $m.Groups[3].Value
      if ($h -match '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' -and $h -ne 'localhost') {
        $targets += "${scheme}://${h}:$($m.Groups[2].Value)/"
      } else { $noName += "$name  $scheme $($b.GetAttribute('bindingInformation'))" }
    }
  }
  Result 'INFO' "sites: $($sites.Count), applications: $($apps.Count), application pools: $($pools.Count)"
}
$aspnet = @($apps | Where-Object { $_.Clr })
$sincePretty = $Since.ToString('yyyy-MM-dd')

Title 'Plan'
$plan = @(
  @('Updates and restart', [bool]$os, 'Windows information not available'),
  @('ASP.NET applications', [bool]$config, 'needs IIS and a readable configuration'),
  @('Compiled ASP.NET pages', ($hasIis -and $admin), 'needs IIS and Administrator rights'),
  @('IIS logs', [bool]$config, 'needs IIS and a readable configuration'),
  @('Web folders', [bool]$config, 'needs IIS and a readable configuration'),
  @('Processes, tasks, services', [bool]$os, 'Windows information not available')
)
$run = @{}
foreach ($p in $plan) {
  $run[$p[0]] = $p[1]
  if ($p[1]) { Say ('  run   {0}' -f $p[0]) } else { Say ('  skip  {0} ({1})' -f $p[0], $p[2]) 'DarkGray'; $script:count.SKIP++ }
}
if (-not $hasIis) { Say '  To test the proxy filter from this computer add  -Target www.example.com' }

# ---- checks -------------------------------------------------------------------------------------
if ($run['Updates and restart']) { Guard 'Updates and restart' {
  $patch = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DisplayName)" -match '0patch' })
  if ($legacy) {
    Result 'WARN' 'this Windows version gets no Microsoft fix for CVE-2026-142748 or CVE-2026-105519' 'No Microsoft fix for this Windows version: isolate, upgrade or replace it. A third-party micropatch (0patch) exists for 2008 R2, 2012 and 2012 R2: see docs/17, section 10.'
    if ($patch.Count) { Result 'INFO' "0patch agent found ($($patch[0].Status)): check in its console that the patches for both CVEs are applied" }
    else { Result 'INFO' '0patch agent not found' }
  }
  # Fixed System.Web.dll builds: MSRC advisory (docs/17, section 10).
  foreach ($f in @(Get-Item -Path (Join-Path $env:windir 'Microsoft.NET/Framework*/v*/System.Web.dll') -ErrorAction SilentlyContinue)) {
    $i = $f.VersionInfo; $v = New-Object Version($i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart)
    $need = $null
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 10000) { $need = [version]'4.8.10011.0' }
    elseif ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $need = [version]'4.8.9366.0' }
    elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { $need = [version]'4.8.4813.0' }
    elseif ($v.Major -eq 4) { $need = [version]'4.7.4152.0' }
    elseif ($build -eq 14393) { $need = [version]'2.0.50727.8990' }
    elseif ($build -eq 17763) { $need = [version]'2.0.50727.9077' }
    else { $need = [version]'2.0.50727.9192' }
    $where = "$($f.Directory.Parent.Name)\$($f.Directory.Name)"
    if ($v -ge $need) { Result 'OK' "$where System.Web.dll $v (fixed from $need)" }
    elseif ($legacy) { Result 'INFO' "$where System.Web.dll $v (no fixed build exists for this Windows version)" }
    else { Result 'ALERT' "$where System.Web.dll $v is older than the fixed build $need" 'Install the December 2026 .NET Framework update and the December 10 IIS update, then restart the whole server.' }
  }
  if (-not $legacy) {
    Result 'INFO' 'the IIS update of December 10 (CVE-2026-105519) is separate: check it in the update history'
    if ($os.LastBootUpTime -lt [datetime]'2026-12-08') { Result 'ALERT' 'no restart since the December 8 updates: they are not active yet' 'Restart the whole server: restarting IIS is not enough.' }
  }
  $pending = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') | Where-Object { Test-Path $_ -ErrorAction SilentlyContinue }
  if ($pending) { Result 'WARN' 'a restart is pending' 'Restart the whole server: restarting IIS is not enough.' }
} }

if ($run['ASP.NET applications']) { Guard 'ASP.NET applications' {
  if (-not $aspnet.Count) { Result 'OK' 'no application uses a .NET Framework application pool'; return }
  $rows = @(); $exposed = 0; $keys = 0; $pragmas = 0; $unreadable = 0; $roots = @{}
  foreach ($a in $aspnet) {
    $text = ''; $file = ''; if ($a.Folder) { $file = Join-Path $a.Folder 'web.config' }
    if ($file -and (Test-Path -LiteralPath $file -ErrorAction SilentlyContinue)) { try { $text = [IO.File]::ReadAllText($file) } catch { $unreadable++; $text = $null } }
    $text2 = $text; if ($text) { $text2 = [regex]::Replace($text, '(?s)<!--.*?-->', '') }
    $tf = [regex]::Match("$text2", '<httpRuntime\b[^>]*\btargetFramework\s*=\s*"([\d.]+)"').Groups[1].Value
    $switch = [regex]::Match("$text2", '(?i)UseLegacyPathHandling(?:=|"\s+value\s*=\s*")(true|false)').Groups[1].Value.ToLower()
    if ($a.Path -eq '/') { $roots[$a.Site] = @{ tf = $tf; sw = $switch } }
    elseif ($roots[$a.Site]) { if (-not $tf) { $tf = $roots[$a.Site].tf }; if (-not $switch) { $switch = $roots[$a.Site].sw } }
    if ("$text2" -match '<machineKey\b[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)') { $keys++ }
    if ("$text2" -match '(?i)urlLinePragmas\s*=\s*"true"') { $pragmas++ }
    $modern = $false; if ($tf) { $modern = [version]($tf + $(if ($tf -notmatch '\.') { '.0' })) -ge [version]'4.6.2' }
    if ($null -eq $text) { $state = 'unknown' }
    elseif ($a.Clr -like 'v2*') { $state = 'LEGACY (cannot be turned off)' }
    elseif ($switch -eq 'false') { $state = 'off' }
    elseif ($switch -eq 'true') { $state = 'LEGACY (switched on)' }
    elseif ($modern) { $state = 'off' } else { $state = 'LEGACY' }
    if ($state -like 'LEGACY*') { $exposed++ }
    if (-not $tf) { $tf = '-' }
    $off = ''; if (-not $a.On) { $off = ' (stopped)' }
    $rows += '{0,-34} {1,-5} {2,-7} {3,-24} {4}' -f ($a.Site + $a.Path + $off), $a.Clr, $tf, $a.Identity, $state
  }
  Say ('            {0,-34} {1,-5} {2,-7} {3,-24} {4}' -f 'application', 'CLR', 'target', 'identity', 'legacy path handling')
  Detail $rows 40
  if ($exposed) { Result 'WARN' "$exposed of $($aspnet.Count) application(s) use legacy path handling, a precondition of the attack" 'Legacy path handling: with the application owners, set httpRuntime targetFramework to 4.6.2 or later, or UseLegacyPathHandling to false (CLR v4.0 only). Back up and test first (docs/17, section 2).' }
  elseif ($unreadable) { Result 'WARN' "web.config not readable for $unreadable application(s)" }
  else { Result 'OK' 'no application uses legacy path handling, according to its web.config' }
  if ($pragmas) { Result 'WARN' "$pragmas application(s) enable urlLinePragmas" 'Set urlLinePragmas to false (docs/17, section 2).' }
  $system = @($aspnet | Where-Object { $_.Identity -eq 'LocalSystem' } | ForEach-Object { $_.Pool } | Sort-Object -Unique)
  if ($system.Count) { Result 'WARN' "application pools running as LocalSystem: $($system -join ', ')" 'Move application pools from LocalSystem to ApplicationPoolIdentity.' }
  Result 'INFO' "applications with a fixed machineKey in web.config: $keys (values never shown)"
} }

if ($run['Compiled ASP.NET pages']) { Guard 'Compiled ASP.NET pages' {
  # Every NemesIIS attempt that reached the compiler leaves files here (docs/21, step 8).
  $temp = @(Get-Item -Path (Join-Path $env:windir 'Microsoft.NET/Framework*/v*/Temporary ASP.NET Files') -ErrorAction SilentlyContinue)
  $files = @($temp | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue } | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -ge $Since })
  $odd = @()
  foreach ($f in @($files | Where-Object { $_.Extension -eq '.compiled' })) {
    try { $v = [string]([xml][IO.File]::ReadAllText($f.FullName)).preserve.virtualPath } catch { continue }
    if ($v.Length -gt 200 -or $v -match '/\.{3,}|/\([A-Za-z]\(|["\u201c\u201d\u2028\u2029\uff02]') { $odd += '{0:yyyy-MM-dd HH:mm}  {1}' -f $f.LastWriteTime, $v }
  }
  $code = @()
  foreach ($f in @($files | Where-Object { $_.Extension -in '.vb', '.cs' })) {
    try { $m = [regex]::Matches([IO.File]::ReadAllText($f.FullName), '(?m)^\s*#(?:ExternalSource\(|line \d+ )(.*)$') } catch { continue }
    foreach ($x in $m) { if ($x.Groups[1].Value -match '/\.{3,}|/\([A-Za-z]\(|[\u201c\u201d\u2028\u2029\uff02\u0085]') { $code += '{0:yyyy-MM-dd HH:mm}  {1}' -f $f.LastWriteTime, $f.FullName; break } }
  }
  if ($odd.Count) { Result 'ALERT' "$($odd.Count) page(s) compiled from a suspicious virtual path since $sincePretty" 'Suspicious compiled pages: treat the server as possibly compromised, preserve the files and follow docs/21 from step 8.'; Detail $odd }
  if ($code.Count) { Result 'ALERT' "$($code.Count) generated source file(s) with a suspicious line directive" 'Suspicious compiled pages: treat the server as possibly compromised, preserve the files and follow docs/21 from step 8.'; Detail $code }
  if (-not $odd.Count -and -not $code.Count) { Result 'OK' "nothing suspicious in $($files.Count) file(s) written since $sincePretty" }
} }

if ($run['IIS logs']) { Guard 'IIS logs' {
  $patterns = [ordered]@{
    'encoded Unicode'       = '%(25)?(e2%(25)?80%(25)?(8[0-9ab]|9[cd]|a[89f])|e2%(25)?81%(25)?9f|e1%(25)?9a%(25)?80|e3%(25)?80%(25)?80|c2%(25)?85|ef%(25)?bc%(25)?(8[29c]|9[0-9]))'
    '%u form'               = '%(25)?u(0085|1680|200[0-9ab]|201[cd]|202[89f]|205f|3000|ff0[29c]|ff1[0-9])'
    'raw Unicode'           = '[\u0085\u1680\u2000-\u200b\u201c\u201d\u2028\u2029\u202f\u205f\u3000\uff02\uff09\uff0c\uff10-\uff19]'
    'dot-only segment'      = '[/\\](\.|%(25)?2e|%(25)?20){3,}([/\\ ?]|%(25)?5c)'
    'cookieless token + ..' = '([/\\]|%(25)?(2f|5c))(\(|%(25)?28)[A-Z](\(|%(25)?28)[^?\s]*([/\\]|%(25)?(2f|5c))(\.|%(25)?2e){2,}([/\\ ?]|%(25)?(2f|5c))'
    '.. before the query'   = '([/\\]|%(25)?5c)(\.|%(25)?2e){2} (?!- )'
    'WinSxS page'           = 'winsxs\S*\.aspx'
    'web~1.con'             = 'web~1\.con'
    'published shell name'  = '/(default_jsbg\.ashx|win_upd\.aspx|sh\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx)\b'
    'scanner user agent'    = 'nemesiis-(go|scan|cve|local-guard|audit|poc|killworld|key)|\(NemesIIS\)|iis-scan/1\.0'
  }
  $opt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
  $any = New-Object regex(('(?:' + (($patterns.Values | ForEach-Object { "(?:$_)" }) -join '|') + ')'), $opt)
  $each = [ordered]@{}; foreach ($k in $patterns.Keys) { $each[$k] = New-Object regex($patterns[$k], $opt) }
  $dirs = @($sites | ForEach-Object { New-Object PSObject -Property @{ Label = $_.Name; Dir = $_.Logs } })
  $dirs += New-Object PSObject -Property @{ Label = 'HTTP.sys errors'; Dir = (Join-Path $sys 'LogFiles/HTTPERR') }
  $budget = [long]$MaxLogMB * 1MB; $left = 0; $hits = @{}; $answered = @{}; $first = New-Object System.Collections.ArrayList; $read = 0; $failed = 0; $bytes = 0
  foreach ($d in $dirs) {
    if (-not (Test-Path -LiteralPath $d.Dir -ErrorAction SilentlyContinue)) { if ($d.Label -ne 'HTTP.sys errors') { Result 'SKIP' "$($d.Label): no log folder at $($d.Dir)" }; continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $d.Dir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime -Descending)) {
      if ($bytes + $f.Length -gt $budget) { $left++; continue }
      $bytes += $f.Length
      try {
        # The current log is open in HTTP.sys: share it for reading and writing. Read it in blocks: line by line is slow.
        $reader = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite')), [Text.Encoding]::UTF8)
      } catch { $failed++; continue }
      try {
        $buffer = New-Object 'char[]' 4194304; $rest = ''; $col = -1
        while (($n = $reader.ReadBlock($buffer, 0, $buffer.Length)) -gt 0) {
          $chunk = $rest + (New-Object string($buffer, 0, $n)); $cut = $chunk.LastIndexOf("`n")
          if ($reader.EndOfStream -or $cut -lt 0) { $rest = '' } else { $rest = $chunk.Substring($cut + 1); $chunk = $chunk.Substring(0, $cut + 1) }
          if ($col -lt 0) { $h = [regex]::Match($chunk, '(?m)^#Fields: (.*)$'); if ($h.Success) { $col = [array]::IndexOf($h.Groups[1].Value.Trim().Split(' '), 'sc-status') } }
          $m = $any.Match($chunk)
          while ($m.Success) {
            $from = $chunk.LastIndexOf("`n", $m.Index) + 1; $to = $chunk.IndexOf("`n", $m.Index + $m.Length - 1); if ($to -lt 0) { $to = $chunk.Length }
            $line = $chunk.Substring($from, [Math]::Max(0, $to - $from)).Trim()
            if ($line -and $line[0] -ne '#') {
              $status = ''; if ($col -ge 0) { $status = $line.Split(' ')[$col] }
              $good = $status -match '^[23]\d\d$'
              foreach ($k in $each.Keys) { if ($each[$k].IsMatch($line)) { $hits[$k]++; if ($good) { $answered[$k]++ } } }
              if ($good -and $first.Count -lt 10) { [void]$first.Add("$($d.Label): $line") }
            }
            if ($to -ge $chunk.Length) { break }
            $m = $any.Match($chunk, $to)
          }
        }
        $read++
      } finally { $reader.Dispose() }
    }
  }
  Result 'INFO' ("read {0} log file(s) since {1}, {2:n0} MB" -f $read, $sincePretty, ($bytes / 1MB))
  if ($left) { Result 'WARN' "$left older or larger file(s) not read" 'Repeat the log search with a higher -MaxLogMB, outside busy hours.' }
  if ($failed) { Result 'WARN' "$failed file(s) could not be opened" }
  if (-not $read) { Result 'WARN' 'no log to read: past attempts are unknown' 'Check that IIS logging is enabled and how long logs are kept.'; return }
  if (-not $hits.Count) { Result 'OK' 'no known attack pattern in the logs read'; return }
  Say ('            {0,-24} {1,9} {2,14}' -f 'pattern', 'matches', '2xx/3xx answer')
  foreach ($k in $each.Keys) { if ($hits[$k]) { Say ('            {0,-24} {1,9} {2,14}' -f $k, $hits[$k], [int]$answered[$k]) } }
  if ($first.Count) { Result 'ALERT' 'some suspicious requests got a successful answer' 'Suspicious requests answered 2xx/3xx: correlate their time (UTC) with compiled pages and events (docs/21, steps 8 to 13).'; Detail $first 10 }
  else { Result 'WARN' 'attempts found, none with a 2xx/3xx answer' 'Attempts reached IIS: check why they did not stop at the proxy (docs/02), and review any 500 (docs/21, step 13b).' }
} }

if ($run['Web folders']) { Guard 'Web folders' {
  $folders = @($apps | ForEach-Object { $_.Folder } | Where-Object { $_ -and (Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue) } | Sort-Object -Unique)
  # Skip folders inside another one that is already in the list.
  $top = @(); foreach ($f in $folders) { if (-not @($top | Where-Object { $f.StartsWith($_.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar, 'OrdinalIgnoreCase') }).Count) { $top += $f } }
  $named = @(); $recent = @(); $seen = 0
  foreach ($r in $top) {
    Get-ChildItem -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
      $seen++
      $text = '{0:yyyy-MM-dd HH:mm}  {1}' -f $_.LastWriteTime, $_.FullName
      if ($_.Name -match '^(default_jsbg\.ashx|win_upd\.aspx|sh\.aspx|nx\.aspx|nmx\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|webshell\.asp|zz_probe\.txt|RECOVERY INFORMATION\.txt)$|\.(sorry|rox|tmpab|tmpac)$') { $named += $text }
      elseif ($_.Extension -in '.aspx', '.ashx', '.asmx', '.asp', '.config', '.dll', '.exe', '.ps1' -and ($_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since)) { $recent += $text }
    }
  }
  Result 'INFO' "$seen file(s) in $($top.Count) folder(s)"
  if ($named.Count) { Result 'ALERT' "$($named.Count) file(s) with a name published in attack reports" 'Files with published names: preserve them, isolate the server and follow docs/21.'; Detail $named }
  if ($recent.Count) { Result 'WARN' "$($recent.Count) server-side file(s) new or changed since $sincePretty" 'Compare the recent web files with your deployments (docs/21, step 9).'; Detail ($recent | Sort-Object -Descending) }
  if (-not $named.Count -and -not $recent.Count) { Result 'OK' "no server-side file new or changed since $sincePretty" }
} }

if ($run['Processes, tasks, services']) { Guard 'Processes, tasks, services' {
  $preserve = 'Known traces found: preserve evidence, isolate the server and follow docs/21. Do not only delete the files.'
  $found = $false
  $all = @(Get-CimInstance Win32_Process)
  $w3wp = @($all | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
  $child = @($all | Where-Object { $w3wp -contains $_.ParentProcessId -and $_.Name -notmatch '^(conhost|WerFault|csc|vbc|cvtres)\.exe$' } | ForEach-Object { "$($_.Name)  PID $($_.ProcessId)  $($_.CommandLine)" })
  if ($child.Count) { $found = $true; Result 'ALERT' "$($child.Count) process(es) started by an IIS worker process" 'Processes started by w3wp.exe: identify each one now; few applications do this legitimately.'; Detail $child }
  $names = 'iis.exe', 'iis2.exe', 'iisadmin.exe', 'iisadmin.exe.exe', 'sihosts.exe', 'dll.exe', 'winsvc.exe', 'windows-check-tools.exe', 'jer1.exe', 's.exe', '1.exe', 'finalnimagent.exe', 'AGHelper_x64.exe', 'SweetPotato.exe', 'GodPotato.exe', 'PrintSpoofer.exe', 'xmrig.exe', 'QF1.exe', 'jvld7.exe', 'pgod4.exe', 'nk.exe', 'gp.exe', 'nm-helper.exe'
  $bad = @($all | Where-Object { ($names -contains $_.Name) -or $_.ExecutablePath -match '\\ProgramData\\(MSAgent|WinHost)\\' -or ($_.Name -in 'svchost.exe', 'dllhost.exe' -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '\\(System32|SysWOW64)\\[^\\]+$') } | ForEach-Object { "$($_.Name)  PID $($_.ProcessId)  $($_.ExecutablePath)" })
  if ($bad.Count) { $found = $true; Result 'ALERT' "$($bad.Count) running process(es) with a published name or an unusual path" $preserve; Detail $bad }

  $net = Join-Path $env:windir 'ServiceProfiles/NetworkService/AppData/Local/Temp'; $tmp = Join-Path $env:windir 'Temp'
  $look = @(
    @($tmp, '^(svchost\.exe|svc\.exe|QF1\.exe|jvld7\.exe|pgod4\.exe|p\.ps1|k\.ps1|gp\.exe|npp\.log|WinRing0x64\.sys|watchdog\.vbs|zcj_(sam|sys)\.hiv|kh_(of|ef).*|H_[0-9a-f]+|hdbnljaf.*|svchost\.exe_\d+\.b64|o_[A-Za-z0-9]{6}\.txt)$'),
    @($net, '^(kh_(of|ef).*|o_[A-Za-z0-9]{6}\.txt|s\.b64|svchost\.exe.*)$'),
    @($env:ProgramData, '^(windows-check-tools\.exe|watchdog\.vbs|pwsh\.exe|DeviceHealth_.*|\.k-.*|zcj_(sam|sys)\.hiv)$'),
    @($(if ($env:ProgramData) { Join-Path $env:ProgramData 'MSAgent' }), '^(npp\.nzp|pl)$'),
    @($(if ($env:ProgramData) { Join-Path $env:ProgramData 'WinHost' }), '^winhost\.exe'),
    @($(if ($env:SystemDrive) { Join-Path $env:SystemDrive 'inetpub/temp' }), '^lsass\.dmp$'),
    @((Join-Path $env:windir 'SystemTemp'), '^nemesis_url$'),
    @((Join-Path $env:windir 'System32/drivers'), '^WinRing0x64\.sys$'),
    @($env:PUBLIC, '^(AGHelper_x64\.exe|nk\.exe)$'),
    @($(if ($env:PUBLIC) { Join-Path $env:PUBLIC 'nz' }), '^datacheck\.js$'))
  $files = @()
  foreach ($l in $look) { if ($l[0]) { $files += @(Get-ChildItem -LiteralPath $l[0] -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $l[1] } | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}' -f $_.LastWriteTime, $_.FullName }) } }
  if ($files.Count) { $found = $true; Result 'ALERT' "$($files.Count) file(s) at published locations" $preserve; Detail $files }

  $badPath = 'sihosts\.exe|iisadmin\.exe|\\iis2?\.exe|\\dll\.exe|windows-check-tools|watchdog\.vbs|\\Windows\\Temp\\|\\Users\\Public\\|\\ProgramData\\(MSAgent\\|WinHost\\|DeviceHealth_|\.k-|pwsh\.exe)|jer1\.exe|xmrig|datacheck\.js|Autohunt|NemesIIS'
  if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $tasks = @(Get-ScheduledTask | Where-Object {
      $_.TaskName -match '^(WinDefUpd|WinDefUpdBoot|UpdateIntegrity|SysSh2|npp_\d+m?|MicrosoftEdgeUpdateTask[0-9a-f]{4}|\.NET Framework NGEN v3\.5\.30729\.5420)$|^(WinComponent|WinUpdate|WinWatchdog)|Autohunt|NemesIIS' -or $_.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -or
      (@($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ';') -match $badPath } | ForEach-Object { "$($_.TaskPath)$($_.TaskName)  ->  $(@($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ')" })
    if ($tasks.Count) { $found = $true; Result 'ALERT' "$($tasks.Count) scheduled task(s) to review" $preserve; Detail $tasks }
  } else { Result 'SKIP' 'scheduled tasks: Get-ScheduledTask is not available here' }

  $services = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match '^(Audisrvv|zc\d{14,})$' -or $_.PathName -match "$badPath|WinRing0" } | ForEach-Object { "$($_.Name)  $($_.State)  $($_.PathName)" })
  if ($services.Count) { $found = $true; Result 'ALERT' "$($services.Count) service(s) to review" $preserve; Detail $services }
  $new = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since } -ErrorAction SilentlyContinue | Where-Object { "$($_.Properties[1].Value)" -match '(?i)\\Temp\\|\\ProgramData\\|\\Users\\|cmd(\.exe)? /c|powershell' } | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}  {2}' -f $_.TimeCreated, $_.Properties[0].Value, $_.Properties[1].Value })
  if ($new.Count) { $found = $true; Result 'WARN' "$($new.Count) service(s) installed since $sincePretty from an unusual path" 'Check who installed the recent services (docs/21, step 10).'; Detail $new }

  $keys = @()
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    if ($p) { $keys += @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and ($_.Name -match '^(GoogleUpdeter|WinComponent)' -or "$($_.Value)" -match $badPath) } | ForEach-Object { "$k  $($_.Name) = $($_.Value)" }) }
  }
  if ($keys.Count) { $found = $true; Result 'ALERT' "$($keys.Count) Run key value(s) to review" $preserve; Detail $keys }

  if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    try {
      $ex = @((Get-MpPreference).ExclusionPath | Where-Object { $_ -match 'Temporary ASP\.NET|inetpub|\\Windows\\Temp|^[A-Z]:\\?$' })
      if ($ex.Count) { Result 'WARN' "Defender does not scan: $($ex -join ', ')" 'Remove Defender exclusions that cover ASP.NET temporary files and web folders, unless a vendor requires them.' }
    } catch { Result 'SKIP' 'Defender exclusions: not readable' }
  } else { Result 'SKIP' 'Defender exclusions: Defender is not installed here' }
  if (-not $found) { Result 'OK' 'no published trace found now (a payload that runs only in memory leaves none)' }
} }

$targets = @($targets | Sort-Object -Unique)
if ($config) {
  Title 'Names for the external test'
  if ($targets.Count) { Result 'INFO' "$($targets.Count) address(es) from the IIS bindings"; Detail $targets 40 }
  if ($noName.Count) { Result 'SKIP' "$($noName.Count) binding(s) without a usable host name: add their public names by hand"; Detail $noName }
  Say '  The public name, port or scheme on the proxy can differ from the IIS binding.'
}
Finish
$result = [ordered]@{ schema = 'nemesiis-profile/1'; created_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); source = 'iis'; filter = $null; targets = @($targets | ForEach-Object { @{ url = $_ } }) }
if ($config) { Save-Profile $result }
if ($PassThru) { New-Object PSObject -Property $result }
