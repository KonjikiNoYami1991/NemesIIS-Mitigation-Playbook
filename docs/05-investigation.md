# IIS compromise investigation

> Start with [`NemesIIS-Check.ps1`](../scripts/windows/NemesIIS-Check.ps1) ([docs/23](23-run-without-download.md)) and the guided [docs/21](21-interactive-compromise-check.md). This page is the short version. Published names and traces: [docs/17](17-public-guidance-update.md), sections 5 and 9 to 12.

Prefer targeted, read-only checks and avoid unbounded recursive scans on production hosts.

Example PowerShell checks (run with appropriate permissions):

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'w3wp.exe' } | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine
Get-ScheduledTask | Select-Object TaskName,TaskPath,State
Get-CimInstance Win32_Service | Select-Object Name,State,PathName
Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess
# Replace <EDR-or-AV-service-pattern> with your endpoint security product's service names
Get-Service | Where-Object { $_.Name -match '<EDR-or-AV-service-pattern>' } | Select-Object Name,Status
```

Check suspicious process names and web-shell extensions against **current** vendor indicators. Do not assume a name alone proves malware. Restrict file checks to known web roots and a defined date window; record inaccessible paths and incomplete scans.

Associate `w3wp.exe` PIDs with IIS application pools using `appcmd list wp`. Investigate remote destinations, ports, and owning processes. A database server destination can be legitimate, but a nonstandard port needs service-side confirmation.

Review Windows process creation auditing (`auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}"`). If disabled, historic process reconstruction is limited. Active endpoint protection services alone do not prove absence of compromise.
