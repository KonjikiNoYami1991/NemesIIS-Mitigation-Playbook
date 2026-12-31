# Read-only retrospective hunt in IIS W3C logs for NemesIIS-related request patterns.
# Usage: .\ReadOnly-IISLogHunt.ps1 -LogRoot 'C:\inetpub\logs\LogFiles\W3SVC1' -Since 'YYYY-MM-DD'
# For automatic detection of sites, logs and checks use NemesIIS-Check.ps1.
# REVIEW BEFORE USE. A match is an ATTEMPT CANDIDATE, not proof of code execution.
# IIS logs only the fields enabled in the W3C configuration: cs-uri-stem and cs-uri-query
# are required; request headers are not logged by default. Never commit the output.
param(
  [Parameter(Mandatory=$true)][string]$LogRoot,
  [Parameter(Mandatory=$true)][datetime]$Since,
  [switch]$Summary
)
if(-not (Test-Path -LiteralPath $LogRoot -PathType Container)){ throw 'LogRoot not found' }
Write-Warning 'Large log folders can take a long time. Scope LogRoot and Since narrowly.'
# Kept aligned with apache/nemesiis-v4-candidate.conf (case-insensitive .NET regex).
$patterns = [ordered]@{
  unicode_e2_80     = '%(25)?e2%(25)?80%(25)?(8[0-9ab]|9[cd]|a[89f])'
  unicode_other     = '%(25)?(e2%(25)?81%(25)?9f|e1%(25)?9a%(25)?80|e3%(25)?80%(25)?80|c2%(25)?85|ef%(25)?bc%(25)?(8[29c]|9[0-9]))'
  percent_u         = '%(25)?u(0085|1680|200[0-9ab]|201[cd]|202[89f]|205f|3000|ff0[29c]|ff1[0-9])'
  raw_unicode       = '[\u0085\u1680\u2000-\u200b\u201c\u201d\u2028\u2029\u202f\u205f\u3000\uff02\uff09\uff0c\uff10-\uff19]'
  cookieless_token  = '/(\(|%(25)?28)[A-Z](\(|%(25)?28)[^)%\s]*(\)|%(25)?29){2}/'
  cookieless_dotdot = '([/\\]|%(25)?(2f|5c))(\(|%(25)?28)[A-Z](\(|%(25)?28)[^?\s]*([/\\]|%(25)?(2f|5c))(\.|%(25)?2e){2,}([/\\ ?]|%(25)?(2f|5c))'
  dotdot_query      = '(/|\\|%(25)?5c)(\.|%(25)?2e){2}\s(?!-\s)'
  winsxs_aspx       = 'winsxs\S*\.aspx'
  short_name_config = 'web~1\.con'
  webshell_name     = '/(default_jsbg\.ashx|win_upd\.aspx|sh\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx)\b'
  dot_only_segment  = '[/\\](\.|%(25)?2e|%(25)?20){3,}([/\\ ?]|%(25)?5c)'
  substatus_404_11  = '\s404\s11\s'
  scanner_agent     = 'nemesiis-(go|scan|cve|local-guard|audit|poc|killworld|key)|\(NemesIIS\)|iis-scan/1\.0'   # needs the cs(User-Agent) field enabled
}
$files = Get-ChildItem -LiteralPath $LogRoot -Filter '*.log' -File -ErrorAction Continue | Where-Object { $_.LastWriteTime -ge $Since }
Write-Output "Log files in scope: $($files.Count)"
foreach($f in $files){
  Write-Output "=== $($f.Name)"
  foreach($k in $patterns.Keys){
    $m = @(Select-String -LiteralPath $f.FullName -Pattern $patterns[$k] -ErrorAction Continue)
    Write-Output ('  {0,-18} {1}' -f $k, $m.Count)
    if(-not $Summary -and $m.Count){ $m | Select-Object -First 20 | ForEach-Object { '    ' + $_.Line } }
  }
}
Write-Output ('# completed UTC ' + (Get-Date).ToUniversalTime().ToString('o') + ' - candidates only; correlate with proxy logs and host triage.')
# Note: substatus 404.11 (double escaping rejected by IIS request filtering) is listed for
# context: such requests reached IIS but were refused before the application.
