# Interactive compromise check on an IIS host, one step at a time

> **Read-only.** Nothing in this document writes, deletes or changes configuration. Each step is one command for a PowerShell window opened **as Administrator**. Run it, read the output against "Normal" and "Red flags", then go on to the next step. All commands are compatible with **PowerShell 4.0** (Windows Server 2012 R2).
>
> A clean result means "no evidence found **in the sources checked**", not "proven clean". See [docs/09](09-investigation-conclusions.md).

This check is meant for a host that has been **targeted** (NemesIIS probes or payloads in the logs) and where you need to decide whether anything **ran**. It complements the scripts in [`scripts/windows`](../scripts/windows) with a guided, step-by-step order. Most steps can be done on several hosts in parallel.

[`NemesIIS-Check.ps1`](../scripts/windows/NemesIIS-Check.ps1) automates a first pass of steps 1-5, 7-10 and 13a and tells you which steps deserve attention ([docs/23](23-run-without-download.md)).

Never paste output that contains secrets (passwords in batch files, connection strings, keys) into tickets, chats or repositories. If you find one, the finding is "credential in clear text": rotate it, do not copy it.

## Step 0: time window

Keep the same PowerShell window open for the whole check: the variable below is used by every step.

```powershell
$since = [datetime]'YYYY-MM-DD'   # a few days before the first probe you saw in the logs
```

Times: **IIS W3C logs are in UTC**. File timestamps and Windows events are in **local time**. Convert before correlating.

## Step 1: system, uptime, latest updates

```powershell
$os=Get-WmiObject Win32_OperatingSystem; "{0} | build {1} | PS {2} | last boot {3}" -f $os.Caption,$os.BuildNumber,$PSVersionTable.PSVersion,$os.ConvertToDateTime($os.LastBootUpTime); Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn
```

- **Normal:** a recent boot and recent updates.
- **Note:** a boot that is months old usually means updates were not applied. If the boot came from a one-off scheduled task, check who created it (Step 5).

## Step 2: application pools and worker processes

```powershell
Import-Module WebAdministration; Get-ChildItem IIS:\AppPools | ForEach-Object { "{0,-40} clr={1,-5} identity={2,-22} state={3}" -f $_.Name,$_.managedRuntimeVersion,$_.processModel.identityType,$_.state }; Get-WmiObject Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object { "PID {0,-6} start {1}  pool {2}" -f $_.ProcessId,$_.ConvertToDateTime($_.CreationDate),[regex]::Match($_.CommandLine,'-ap "([^"]+)"').Groups[1].Value }
```

- **Normal:** `ApplicationPoolIdentity` and worker processes started at the last recycle.
- **Red flags:** pools running as `LocalSystem`.
- **Note:** pools on CLR `v2.0` deserve attention if they host applications.

### Step 2b: how many applications use each pool

```powershell
$u=@(Get-Website | ForEach-Object { $_.applicationPool }) + @(Get-WebApplication | ForEach-Object { $_.applicationPool }); $u | Group-Object | ForEach-Object { "{0,-40} {1}" -f $_.Name,$_.Count }
```

A pool that appears in Step 2 but not here is unused. Stopping it reduces the attack surface, but that is a change: plan it separately.

## Step 3: children of `w3wp.exe` and living-off-the-land binaries

```powershell
$w=@(Get-WmiObject Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object { $_.ProcessId }); Get-WmiObject Win32_Process | Where-Object { $w -contains $_.ParentProcessId -or $_.Name -match '^(cmd|powershell|rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript)\.exe$' } | ForEach-Object { "{0,-14} PID {1,-6} parent {2,-6} {3}" -f $_.Name,$_.ProcessId,$_.ParentProcessId,$_.CommandLine }
```

- **Normal:** only your own PowerShell window. Some applications legitimately start helper processes; confirm them with the vendor.
- **Red flags:** any `cmd`, `powershell`, `certutil` or `rundll32` whose parent is a `w3wp.exe` PID.

## Step 4: new executables and scripts in writable locations

```powershell
$p='C:\Windows\Temp','C:\ProgramData','C:\Users\Public','C:\PerfLogs'; Get-ChildItem -Path $p -Recurse -File -Force -ErrorAction SilentlyContinue -Include *.exe,*.dll,*.ps1,*.bat,*.cmd,*.vbs,*.js,*.hta | Where-Object { $_.CreationTime -ge $since -or $_.LastWriteTime -ge $since } | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1,-12} {2}" -f $_.LastWriteTime,(Get-AuthenticodeSignature -LiteralPath $_.FullName).Status,$_.FullName }
```

- **Normal:** updates and caches of security, backup and management agents, with `Valid` signatures.
- **Red flags:**
  - unsigned files with random names;
  - scripts dropped next to a web-related timestamp;
  - `notepad++.exe` in `C:\ProgramData` or `C:\Windows\Temp`, above all under `C:\ProgramData\MSAgent`. Its signature can be `Valid`, because the program is genuine: the malicious part is the DLL in its `plugins` folder ([docs/17](17-public-guidance-update.md), section 12).
- **Also look for a memory dump:** `C:\inetpub\temp\lsass.dmp`. If it exists, treat the accounts used on this server as exposed.

## Step 5: scheduled tasks

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';Id=106;StartTime=$since} -ErrorAction SilentlyContinue | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1}  ({2})" -f $_.TimeCreated,$_.Properties[0].Value,$_.Properties[1].Value }; "---"; Get-ScheduledTask | ForEach-Object { $t=$_; $t.Actions | Where-Object { $_.Execute -match 'powershell|cmd|mshta|rundll32|\\Temp\\|ProgramData|Users\\Public|AppData' } | ForEach-Object { "{0}{1}  ->  {2} {3}" -f $t.TaskPath,$t.TaskName,$_.Execute,$_.Arguments } }
```

- **Event 106 is more reliable than the task definition.** The registration date inside a task's XML is optional and some software leaves it empty. Security event 4698 needs "Other Object Access Events" auditing, which is often off.
- **If the first section is empty,** the TaskScheduler operational log may be disabled. Check with `wevtutil gl Microsoft-Windows-TaskScheduler/Operational`.
- **A browser on the server** registers its own background task the first time a user starts it. That task is legitimate, but it means someone browsed from the server.
- **Published task names:** `npp_<number>` (also with a final `m`), `UpdateIntegrity`, `MicrosoftEdgeUpdateTask` + 4 hexadecimal characters. The genuine Edge tasks are `MicrosoftEdgeUpdateTaskMachineCore` and `...MachineUA`, but the worm uses the first name too: check that the program it runs is in `Program Files`. Full list: [docs/17](17-public-guidance-update.md), sections 10 to 12.
- **Batch files called by tasks** often hold FTP or database credentials in clear text. Report them, do not copy them.

## Step 6: services with unsigned binaries

```powershell
Get-WmiObject Win32_Service | ForEach-Object { $exe=[regex]::Match($_.PathName,'^"?([^"]+?\.exe)').Groups[1].Value; if ($exe -and (Test-Path -LiteralPath $exe)) { $s=(Get-AuthenticodeSignature -LiteralPath $exe).Status; if ($s -ne 'Valid') { "{0,-30} {1,-8} {2,-12} {3:yyyy-MM-dd}  {4}" -f $_.Name,$_.StartMode,$s,(Get-Item -LiteralPath $exe).LastWriteTime,$exe } } }
```

- **Normal:** old, unsigned binaries of known vendor or open-source software. The **file date** matters: unsigned and years old is usually legacy, unsigned and recent needs an explanation.
- **Note:** record end-of-life components running as `LocalSystem` as risks, even when they are legitimate.

## Step 7: Run keys

```powershell
'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' | ForEach-Object { $k=$_; $i=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if ($i) { $i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "{0}  {1} = {2}" -f (Split-Path $k -Leaf),$_.Name,$_.Value } } }
```

## Step 8: what ASP.NET compiled (the core of a NemesIIS check)

NemesIIS needs ASP.NET to **compile** a page under an attacker-controlled virtual path. Every compilation leaves files in `Temporary ASP.NET Files`.

```powershell
$t=Get-ChildItem "$env:SystemRoot\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory -ErrorAction SilentlyContinue; Get-ChildItem -LiteralPath $t.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.dll','.web','.compiled' -and $_.LastWriteTime -ge $since } | Sort-Object LastWriteTime | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1,9}  {2}" -f $_.LastWriteTime,$_.Length,$_.FullName }
```

- **Normal:** nothing in the window, or compilations that match deployments and application restarts.
- **Note:** `preStartInitList.web` files of 0 bytes are normal.

### Step 8b: which virtual path each compilation came from

```powershell
Get-ChildItem -LiteralPath $t.FullName -Recurse -Filter *.compiled -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object { $x=[xml](Get-Content -LiteralPath $_.FullName); "{0:yyyy-MM-dd HH:mm}  {1}  ->  {2}" -f $_.LastWriteTime,$x.preserve.assembly,$x.preserve.virtualPath }
```

- **Normal:** virtual paths of real pages.
- **Red flags:** a long or strange virtual path, for example one with `/.../`, hundreds of characters, or quotes.
- **What it proves:** the **precondition** was met, because the application uses legacy path handling. Go to Step 8c.

### Step 8c: what the generated source contains

```powershell
Get-ChildItem -LiteralPath $t.FullName -Recurse -File -Include *.vb,*.cs -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } | Select-String -Pattern 'ExternalSource\(|#line ' | ForEach-Object { "{0}:{1}  {2}" -f $_.Path,$_.LineNumber,$_.Line.Trim() } | Select-Object -First 40
```

- **Normal:** `ExternalSource("…",N)` / `#line N "…"` holding only the **physical path** of the page.
- **Red flags:**
  - a quote followed by code inside that string;
  - `#If`, `Shared Sub New`, `Process.Start`, `WebClient`, or a marker header near the top of the file.
- **Note on searching:** `Select-String` is case-insensitive. A file name such as `webclient.js` matches `WebClient`, so read the line before drawing conclusions.

## Step 9: server-side files changed in the web roots

```powershell
$roots=@(@(Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }) + @(Get-WebApplication | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) }) | Sort-Object -Unique); $r=Get-ChildItem -Path $roots -Recurse -File -Force -ErrorAction SilentlyContinue -Include *.aspx,*.ashx,*.asmx,*.asax,*.ascx,*.asp,*.config,*.dll,*.cs,*.vb,*.exe,*.ps1,*.bat,*.cmd,*.php,*.jsp | Where-Object { $_.LastWriteTime -ge $since -or $_.CreationTime -ge $since }; "total: $(@($r).Count)"; $r | Sort-Object LastWriteTime | Select-Object -Last 60 | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  c={1:yyyy-MM-dd HH:mm}  {2,10}  {3}" -f $_.LastWriteTime,$_.CreationTime,$_.Length,$_.FullName }
```

- **Ideal:** `total: 0`, or a recognisable deployment: many files at the same minute, signed DLLs.
- **Red flags:**
  - a lone handler (`.aspx`, `.ashx`, `.asmx`) with a random name, for example `_vti_` or `w` followed by hexadecimal characters;
  - a small file in an upload or image folder;
  - a `web.config` changed without a change record.

## Step 10: events (services, accounts, tasks, cleared logs)

```powershell
"--- 7045 services ---"; Get-WinEvent -FilterHashtable @{LogName='System';Id=7045;StartTime=$since} -ErrorAction SilentlyContinue | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1}  |  {2}  |  {3}" -f $_.TimeCreated,$_.Properties[0].Value,$_.Properties[1].Value,$_.Properties[4].Value }; "--- accounts and groups ---"; Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720,4722,4724,4728,4732,4738;StartTime=$since} -ErrorAction SilentlyContinue | Select-Object -First 30 | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1}  {2}" -f $_.TimeCreated,$_.Id,(([regex]::Matches($_.Message,'(Account Name|Group Name):\s*([^\r\n]+)') | ForEach-Object { $_.Groups[2].Value.Trim() }) -join ' / ') }; "--- 4698 tasks (Security) ---"; Get-WinEvent -FilterHashtable @{LogName='Security';Id=4698;StartTime=$since} -ErrorAction SilentlyContinue | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1}" -f $_.TimeCreated,[regex]::Match($_.Message,'Task Name:\s*([^\r\n]+)').Groups[1].Value }; "--- 1102/104 cleared logs ---"; Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=$since} -ErrorAction SilentlyContinue | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  Security log cleared" -f $_.TimeCreated }; Get-WinEvent -FilterHashtable @{LogName='System';Id=104;StartTime=$since} -ErrorAction SilentlyContinue | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1}" -f $_.TimeCreated,(($_.Message -split "`r?`n")[0]) }
```

- **Message language:** the regular expressions expect English event messages. On a localised system, adapt `Account Name`, `Group Name` and `Task Name`.
- **4724 followed by 4738, same account as actor and target:** an administrator resetting their own password. Confirm it with the person.
- **Red flags:**
  - a service whose path is in `Temp`, `ProgramData`, `Users`, or uses `cmd /c` or `powershell`;
  - a new account, or a member added to `Administrators`;
  - **any** 1102 or 104.

## Step 11: worker-process connections and listening ports

```powershell
$pool=@{}; Get-WmiObject Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object { $pool[[int]$_.ProcessId]=[regex]::Match($_.CommandLine,'-ap "([^"]+)"').Groups[1].Value }; "--- w3wp established ---"; Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $pool.ContainsKey([int]$_.OwningProcess) } | Group-Object { "{0}  ->  {1}:{2}" -f $pool[[int]$_.OwningProcess],$_.RemoteAddress,$_.RemotePort } | Sort-Object Count -Descending | Select-Object -First 30 | ForEach-Object { "{0,4}  {1}" -f $_.Count,$_.Name }; "--- listening ---"; Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique | ForEach-Object { $p=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; "{0,-15} {1,6}  {2} (PID {3})" -f $_.LocalAddress,$_.LocalPort,$p.ProcessName,$_.OwningProcess }
```

- **Normal:** `w3wp` talking to databases, internal services or the machine itself.
- **Red flags:**
  - `w3wp` connected to an unknown **public** address;
  - a listening port owned by `w3wp`, `cmd`, `powershell` or `rundll32`.
- **Hardening finding, not compromise:** non-web services listening on `0.0.0.0` when only local use is needed, such as application-server connectors or management ports. Their exposure depends on Step 12b.

## Step 12: auditing, log retention, firewall

```powershell
"--- audit ---"; auditpol /get /category:* | Select-String 'Process Creation|User Account Management|Security Group Management|Other Object Access Events|^\s+Logon\s|Special Logon|Audit Policy Change|Security System Extension'; "--- logs ---"; foreach ($l in 'Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational') { $i=Get-WinEvent -ListLog $l -ErrorAction SilentlyContinue; $o=Get-WinEvent -LogName $l -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue; "{0,-42} max={1,5} MB  records={2,8}  since {3:yyyy-MM-dd HH:mm}" -f $l,[math]::Round($i.MaximumSizeInBytes/1MB),$i.RecordCount,$o.TimeCreated }; "--- ScriptBlockLogging ---"; (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue).EnableScriptBlockLogging; "--- firewall profiles ---"; Get-NetFirewallProfile | ForEach-Object { "{0,-8} enabled={1}  inbound={2}" -f $_.Name,$_.Enabled,$_.DefaultInboundAction }
```

- **Process Creation = No Auditing:** you cannot reconstruct what a worker process ran. Enabling it is a change: plan it.
- **A log that starts only a few days back:** too small for an investigation. The 20 MB default fills quickly on an exposed server.
- **ScriptBlockLogging on with a 15 MB `PowerShell/Operational` log:** retention of a few hours, partly filled by the investigation itself.

### Step 12b: which firewall profile is actually in use

```powershell
$c=Get-WmiObject Win32_ComputerSystem; "PartOfDomain=$($c.PartOfDomain)  Domain/Workgroup=$($c.Domain)"; Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "{0,-28} network='{1}'  category={2}" -f $_.InterfaceAlias,$_.Name,$_.NetworkCategory }
```

- **The trap:** "Domain profile enabled, Block inbound" looks safe. But a **workgroup** server uses the **Private** or **Public** profile. If that profile is disabled, **Windows filters nothing**, and every port from Step 11 is reachable from wherever the network allows.
- **Before re-enabling a profile:** create rules for what must keep working. Step 13c tells you who connects to what. Make the change from the hypervisor console, not over RDP, and with a scheduled automatic rollback.

## Step 13: logs (attempts, outcomes, who connects)

### Step 13a: attempt candidates

Run [`ReadOnly-IISLogHunt.ps1`](../scripts/windows/ReadOnly-IISLogHunt.ps1) with `-Summary` on each site's log folder, then without it on the sites with hits.

- **Normal:** probes answered with `400`, `404` or `404.11`. They reached IIS and were refused.
- **Red flags:**
  - a `200` on a long dot-segment probe means the **precondition** is met (legacy path handling). Fix it in the application (see [docs/17](17-public-guidance-update.md)) and correlate with Step 8b.
  - a `500` needs Step 13b.

### Step 13b: why a request returned 500

```powershell
$from=[datetime]'YYYY-MM-DD HH:mm'; $to=[datetime]'YYYY-MM-DD HH:mm'   # LOCAL time window around the 500s (IIS log time + UTC offset)
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1309; StartTime=$from; EndTime=$to} -ErrorAction SilentlyContinue | ForEach-Object { $m=$_.Message; "{0:yyyy-MM-dd HH:mm:ss}  {1}`n    msg:   {2}`n    path:  {3}`n    stack: {4}" -f $_.TimeCreated, [regex]::Match($m,'Exception type:\s*(\S+)').Groups[1].Value, [regex]::Match($m,'Exception message:\s*([^\r\n]{0,110})').Groups[1].Value, [regex]::Match($m,'Request path:\s*(\S+)').Groups[1].Value, ([regex]::Match($m,'(?s)Stack trace:\s*(.{0,140})').Groups[1].Value -replace '\s+',' ') }
```

Filter by time window, not with `-MaxEvents`. The newest events crowd out the ones you need.

| Exception message / stack | Meaning |
|---|---|
| `…exceeds the configured maxUrlLength value` at `ValidateInputIfRequiredByConfig` | Rejected at request validation, **before** any handler or compilation. The default `httpRuntime maxUrlLength` is 260: do **not** raise it while the application is unfixed. It is not a guarantee, because shorter payloads exist. |
| `A potentially dangerous Request.Path value…` | Request validation, before the handler. Harmless. |
| `HttpException` from `TraceHandler` on `/trace.axd` | Tracing is disabled. Harmless. |
| `Request timed out` on the same handler at the same time every day | A scheduled client, not an attack. It is a functional issue to report. |
| `HttpCompileException` or `BC…` / `CS…` compiler errors | The request **reached the compiler**. Check Step 8 for a compiled assembly at that time. |

The request path in event 1309 can differ from `cs-uri-stem` in the IIS log. Spaces in the URL break the W3C fields, so trust the event for the payload text.

### Step 13c: who connects to what

```powershell
$h=@{}; Get-ChildItem "$env:SystemDrive\inetpub\logs\LogFiles\W3SVC*\*.log" | Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object { Get-Content -LiteralPath $_.FullName -ReadCount 5000 | ForEach-Object { foreach ($ln in $_) { if ($ln -and $ln[0] -ne '#') { $f=$ln.Split(' '); $k="{0,5} <- {1}" -f $f[6],$f[8]; $h[$k]=1+$h[$k] } } } }; $h.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 20 | ForEach-Object { "{0,9}  {1}" -f $_.Value,$_.Key }; "--- inbound now ---"; $l=Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty LocalPort -Unique; Get-NetTCPConnection -State Established | Where-Object { $l -contains $_.LocalPort -and $_.RemoteAddress -notin '127.0.0.1','::1' } | Group-Object { "{0,5} <- {1}" -f $_.LocalPort,$_.RemoteAddress } | Sort-Object Count -Descending | ForEach-Object { "{0,4}  {1}" -f $_.Count,$_.Name }
```

- **Field positions:** `$f[6]` and `$f[8]` are `s-port` and `c-ip` in the default W3C field set. Check the `#Fields:` line if you changed it.
- **Proxy address everywhere:** if almost every request comes from the reverse proxy's address, IIS cannot tell clients apart. IIS 8.5 and later can log `X-Forwarded-For` as a custom field.
- **Clients that bypass the proxy:** they show up here with their own addresses. The filter does not protect them.
- **Firewall rules:** use this list, plus the inbound connections, to scope the rules before re-enabling a firewall profile (Step 12b).

### Step 13d: what one client address did

Use this for an address from Step 13c that does not go through the proxy, or one you do not recognise.

```powershell
$ip='203.0.113.10'; $r=@(Get-ChildItem "$env:SystemDrive\inetpub\logs\LogFiles\W3SVC*\*.log" | Where-Object { $_.LastWriteTime -ge $since } | Sort-Object LastWriteTime | Select-String -SimpleMatch " $ip "); "lines: $($r.Count)"; $r | ForEach-Object { $f=$_.Line -split ' '; [pscustomobject]@{ K=("{0}  {1} {2}  -> {3}.{4}  UA={5}" -f (Split-Path (Split-Path $_.Path) -Leaf),$f[3],$f[4].Substring(0,[Math]::Min(70,$f[4].Length)),$f[-4],$f[-3],$f[9].Substring(0,[Math]::Min(45,$f[9].Length))); T="$($f[0]) $($f[1])" } } | Group-Object K | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object { "{0,5}  {1}`n       from {2} to {3} (UTC)" -f $_.Count,$_.Name,($_.Group | Select-Object -First 1).T,($_.Group | Select-Object -Last 1).T }
```

- **Normal:** pages, static files and API calls of the application, answered `200`, with browser or client-software user agents. This is real use.
- **Red flags:** varied paths answered `400`, `404` or `404.11`, scanner user agents, or NemesIIS probes. Someone is using the unfiltered path.
- **Your own address may be on the list.** If your organisation's public egress address shows up here, traffic from inside your network probably reaches the server without the proxy (for example through hairpin NAT on the perimeter firewall). Those requests bypass the filter, and **filter tests run from inside the network can give misleading results**. Test from outside, and ask the perimeter team which sources the direct path accepts.
- **A `200` from a JSON authentication API does not mean a successful login.** Many APIs report errors in the response body. Only the application's own log can tell.

### Step 13e: what the host was doing at a given time

Use this to explain an odd hour (an access at night, worker processes started at an unexpected time).

```powershell
$a=[datetime]'YYYY-MM-DD HH:mm'; $b=[datetime]'YYYY-MM-DD HH:mm'   # LOCAL time
Get-WinEvent -FilterHashtable @{LogName='Application','System'; StartTime=$a; EndTime=$b} -ErrorAction SilentlyContinue | Sort-Object TimeCreated | Select-Object -First 50 | ForEach-Object { $m=(($_.Message -split "`r?`n")[0]) -replace '\s+',' '; if (-not $m) { $m='' }; "{0:HH:mm:ss}  {1,-11} {2,-34} {3,5}  {4}" -f $_.TimeCreated,$_.LogName,$_.ProviderName,$_.Id,$m.Substring(0,[Math]::Min(90,$m.Length)) }
```

| Event | Meaning |
|---|---|
| WAS 5186 | A worker process **shut down for inactivity** (idle timeout, 20 minutes by default). The next request starts a new one, so a `w3wp` start time usually equals the first request after a quiet period. |
| Windows Update, Modules Installer, Optimize drives, Application Experience starting and stopping | Windows automatic maintenance. |
| WMI Performance Adapter starting and stopping repeatedly | Something reads performance counters, usually monitoring or management agents. |
| Windows Error Reporting 1001 with an empty fault bucket, next to maintenance | Usually a service report, not an application crash. Check its "Event Name" field if in doubt. |
| VSS (for example 8224) or backup-agent events | A backup that uses VSS ran in the window. Their absence does not exclude a hypervisor-level backup without quiescing. |

A backup never explains HTTP requests: it works below the operating system and does not browse the application.

## Typical outcome and follow-ups

A host where every step is clean, while the logs show many refused attempts, can be reported as **targeted, no evidence of execution in the sources checked**. Typical follow-ups are hardening items, not incident response:

1. Fix the precondition in the application: target framework 4.6.2 or later, or legacy path handling disabled.
2. Turn on the firewall profile actually in use, with scoped rules. Bind local-only services to `127.0.0.1`.
3. Rotate clear-text credentials found in scripts (also any that were pasted into tickets or chats), and move file transfers to FTPS or SFTP. See "Credentials in scheduled scripts" below.
4. Increase log sizes, enable Process Creation auditing, and log `X-Forwarded-For`.
5. Reboot to apply pending updates. Plan the removal of end-of-life components and unused CLR 2.0 pools.
6. Do not browse from servers.

## Credentials in scheduled scripts

Batch files often hold passwords in clear text because Windows offers no machine-wide credential store for scripts:

- **Credential Manager is per user.** Entries are protected with the user's DPAPI key. `SYSTEM`, a scheduled task's account or another administrator cannot read what you saved. The "persistent" options of `cmdkey` mean "keep after logoff" or "roam with the profile", not "available to everyone".
- **`ftp.exe` never reads Credential Manager.** It takes the user name and password from its script file (`-s:`), which is why they end up in the batch file.
- **Group Managed Service Accounts need a domain.** They are not available on a workgroup server.

Options that work on Windows Server 2012 R2 with PowerShell 4.0, best first:

1. **SFTP with an SSH key** (no password anywhere). Use a scriptable client that supports SFTP, such as WinSCP, instead of `ftp.exe`. Keep the private key in a file that only the task's account can read.
2. **A DPAPI-encrypted password file.** Create it once, running PowerShell **as the task's account** (for `SYSTEM`, through a one-off scheduled task):

   ```powershell
   Read-Host 'Password' -AsSecureString | ConvertFrom-SecureString | Set-Content -LiteralPath 'C:\path\to\task.cred'   # WRITES a file
   ```

   At run time, the script reads it back and passes the password to the client:

   ```powershell
   $sec=Get-Content -LiteralPath 'C:\path\to\task.cred' | ConvertTo-SecureString
   ```

   Only that account on that machine can decrypt it. A copy of the file, in a backup or pasted elsewhere, is useless.
3. **If the batch file has to stay for now,** reduce the damage:
   - restrict its NTFS permissions to administrators and the task's account;
   - give the transfer account the least privilege (one folder, only the operations needed);
   - on the remote server, accept that account only from this host's address.

Sources:

- [Enhanced Logging for IIS 8.5](https://learn.microsoft.com/en-us/iis/get-started/whats-new-in-iis-85/enhanced-logging-for-iis85)
- [HttpRuntimeSection.MaxUrlLength](https://learn.microsoft.com/en-us/dotnet/api/system.web.configuration.httpruntimesection.maxurllength)
- [cmdkey](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmdkey)
- [ConvertFrom-SecureString](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring)
- [ProtectedData class (DPAPI)](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata)
- [WinSCP .NET assembly and scripting](https://winscp.net/eng/docs/library)
