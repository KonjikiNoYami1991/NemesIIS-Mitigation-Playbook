# Public guidance update (December 2026) and impact on this playbook

> **EXPERIMENTAL COMPENSATING MITIGATION, NOT A FIX.** This page summarises public sources read on 2026-12-17 (re-checked on 2026-12-18, section 9, on 2026-12-24, section 10, on 2026-12-27, section 11, and on 2026-12-31, section 12) and maps them to gaps that a proxy-only mitigation typically leaves. Re-read the sources before acting: advisories are still being revised.

## 1. Patch status for legacy Windows Server

| Fact | Source |
|---|---|
| Microsoft fixed CVE-2026-142748 in the December 8, 2026 .NET Framework update; a separate out-of-band IIS update (December 10, CVE-2026-105519) is also needed on covered systems. | Qualys, Tenable |
| Fixed builds listed include .NET Framework 4.8 `4.8.4813.0` and 4.8.1 `4.8.9366.0`, for Windows 10/11 and Windows Server 2016-2025. | Tenable |
| **Windows Server 2012 / 2012 R2 do not appear in the advisory.** Their Extended Security Updates ended on **October 13, 2026**. | Tenable, Microsoft Learn |
| Qualys lists "No fix listed. Isolate or replace." for 2012/2012 R2; CERT-EU (as cited by Tenable) recommends isolation or decommissioning. | Qualys, Tenable |
| Searchlight Cyber and lab tests cited by Tenable report that 2012-era systems are vulnerable. | Tenable |
| Windows Server 2012 R2 can be upgraded in place to Windows Server 2025. | Microsoft Learn |

**Impact:** on 2012/2012 R2 the absence of a patch is **structural, not temporary**. Reports should not say "no specific patch was identified" as if one might still arrive; they should say "no Microsoft fix is available for this platform" (third-party micropatches: section 10) and plan isolation, upgrade or replacement. "Not listed" for CVE-2026-105519 on 2012 R2 means *no fix listed*, not *not affected*.

## 2. Microsoft interim controls not covered by a proxy filter

Microsoft's interim guidance (as summarised by Tenable) includes application-side controls:

- restrict access to affected applications;
- disable legacy path handling in every ASP.NET 4.x application: set `httpRuntime targetFramework` to `4.6.2` or later where it is missing or lower, otherwise set `Switch.System.IO.UseLegacyPathHandling` to `false`;
- disable URL line pragmas wherever enabled;
- remove classic ASP.NET from IIS where no application needs it (Qualys).

Caveats: legacy path handling cannot be disabled for .NET 2.0-3.5 applications, and Bitdefender (cited by Tenable) observed no effect on a site without a declared target framework. These changes touch `web.config` and can alter application behaviour: **coordinate with application owners, back up, and test first.**

Microsoft states that its WAF rules are **supplementary, interim protection, not a substitute for patching**.

## 3. Single-encoding filters versus Microsoft's WAF expressions

Microsoft's Azure WAF rules inspect `RequestUri` after a `UrlDecode` transform. Characters in those expressions include straight and typographic quotes (`"`, `\x93`, `\x94`, U+201C, U+201D, U+FF02), many whitespace characters (U+0085, U+00A0, U+1680, U+2000-U+200B, U+2028, U+2029, U+202F, U+205F, U+3000), comma variants (U+FF0C), parenthesis variants (U+FF09), line terminators (NUL, CR, LF, U+0085, U+2028, U+2029), fullwidth digits, VB `&h` literals and comment syntax. Microsoft combines them **structurally** (a quote followed by whitespace, and so on), not as single-character bans. Copy the exact expressions from the Microsoft article; they are not reproduced here.

Typical gaps of a filter that matches only single percent-encoding of a few characters, and how the V4 candidate handles them:

| Area | Single-encoding filter | V4 candidate |
|---|---|---|
| U+2028/2029, U+201C/D, U+FF02, U+0085, single percent-encoding | usually covered | covered |
| Double encoding (`%25e2...`, `%25u...`) | often partial | every byte accepts `%xx` or `%25xx`; uniform `%u` / `%25u` |
| Mixed encoding (`%25e2%80%a8`) | **missed** | covered (Apache 2.4 lab, see docs/18) |
| Raw UTF-8 bytes in the request line | **missed** | covered: Apache 2.4 accepted and proxied them in the lab |
| U+1680, U+2000-200B, U+202F, U+205F, U+3000, U+FF09, U+FF0C, fullwidth digits | **missed** | covered (from Microsoft's expressions) |
| Structural cookieless-session patterns | missed | block 2: on by default since V4.1, raw and encoded forms (see section 9 and docs/20) |
| Request headers / body | not inspected | not inspected; Microsoft's rules also target the URI only |

A single-character ban is **broader** than Microsoft's structural expressions (more false-positive risk, e.g. typographic quotes pasted into a search box) and at the same time **narrower** in character coverage. Saying that the filter is "derived from Microsoft guidance" is accurate only in this limited sense.

Note on double encoding: IIS request filtering rejects double-escaped URLs by default (`allowDoubleEscaping=false`, substatus `404.11`). This is why double-encoded test requests that pass the proxy may still be refused by IIS. It is a backend control, not proof of an Apache block, and it can be relaxed per application.

A candidate revision is in [`apache/nemesiis-v4-candidate.conf`](../apache/nemesiis-v4-candidate.conf); lab results are in [docs/18](18-v4-candidate-lab-tests.md).

## 4. Exploitation mechanism and log indicators

Datadog describes the mechanism as the ASP.NET cookieless-session rewriter combined with dynamic compilation: attacker-controlled text from the path and query is reflected into a generated `#ExternalSource` line pragma. Public log indicators include:

- cookieless tokens such as `/(S(...))/` or `/(X(...))/` combined with trailing `/..?`, `.../`, `..%20/` segments, or references to `Windows/WinSxS` and `.aspx`;
- unusually long paths (about 150-260 characters) with such segments;
- encoded typographic quotes combined with encoded line separators.

"Log presence indicates an attempt but cannot confirm code execution" (Datadog). IIS does not log request headers by default. Status codes alone are not reliable indicators (Qualys).

**Impact:** a **retrospective hunt** in proxy and IIS logs covering the period *before* the filter was deployed is needed. Use `scripts/linux/apache-log-hunt.sh` and `scripts/windows/ReadOnly-IISLogHunt.ps1`. IIS may log non-ASCII characters differently (depending on the `logInUTF8` setting), so the absence of matches there is weak evidence.

## 5. Indicators of compromise published in December 2026

From Datadog, Tenable and Qualys (verify against current sources before use):

- `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `pwsh.exe`, `certutil.exe`, `mshta.exe`, `curl.exe` or `whoami.exe`;
- files: `C:\Windows\Temp\svchost.exe`, `C:\ProgramData\windows-check-tools.exe`, `watchdog.vbs`, `install-1.bat`, `jer1.exe`, `s.exe`/`SweetPotato.exe`, `WinRing0x64.sys`, `webshell.asp`;
- persistence: service `Audisrvv` (NSSM miner), Run key `GoogleUpdeter`, scheduled tasks;
- tooling reported across incidents: GodPotato/PrintSpoofer, XMRig, NukeRAT, Cobalt Strike, Mallox/Weaxor ransomware; ESET names a self-spreading worm "NemesIIS Autohunt";
- network indicators and file hashes: see the Datadog article (not copied here).

Public reporting indicates the payload may run **in memory**: file and process snapshots cannot exclude compromise. `scripts/windows/ReadOnly-Persistence.ps1` now includes these names; it remains a triage aid only.

## 6. ASP.NET machine keys

Microsoft says to treat machine keys as exposed and replace them if exploitation is suspected; replacing keys alone does not remove attacker access (Tenable). Qualys recommends rotation after both updates if the server was internet-reachable before patching or shows compromise, including auto-generated keys, and simultaneous rotation on every node of a web farm.

**Impact for unpatchable hosts:** rotation without a fix can be undone by a new theft. Sequence: restrict exposure, hunt, then rotate in coordination with application owners. Shared keys across applications widen the impact of any single theft.

## 7. Direct backend access

A worm that spreads between internet-facing IIS servers makes internal direct-to-IIS paths the main residual risk of a proxy-only mitigation. Consider host firewall rules that allow IIS ports only from the reverse proxy and named management hosts, after inventorying legitimate internal clients.

## 8. Reverse proxy version

Apache HTTP Server 2.4.72 (December 9, 2026) fixes 14 issues, including the critical mod_http2 flaw CVE-2026-137827 affecting 2.4.17-2.4.71. A proxy filter running on an older release adds its own exposure.

## 9. Update 2026-12-18

Sources re-read on 2026-12-18. None shows a dated change after 2026-12-17; the items below were published between December 14 and 17 and were missing here. The MSRC advisory did not render for automated reading, so its current text is **not verified**.

| Topic | Fact | Source |
|---|---|---|
| Full reboot required | The December 8 .NET Framework update needs a full server restart; restarting IIS or recycling application pools is not enough. Sophos observed a server still compiling exploit code after two restarts because one package was missing: verify every installed build, not only the cumulative update. | Tenable, Sophos, Field Effect |
| CVE-2026-145705 ("IIS2Bleed") | HTTP.sys out-of-bounds read, Important (CVSS 7.5), patched December 8. **Not fixed by the .NET update** and **not mitigated by a URI filter on the proxy**; no exploitation reported by Microsoft as of December 9. | Tenable, Qualys |
| CVE-2026-105519 | Microsoft's dedicated post (updated December 17) describes an IIS access-restriction bypass, fixed by the December 10 out-of-band update. Its WAF custom rule inspects the decoded, lowercased URI path for a cookieless token (`/(x(`) followed later by a `..` segment right before `?`. V4.1 implements this shape as block 2, **on by default**, in raw and encoded forms (lab results in [docs/20](20-global-coverage-if.md)). Windows Server 2012/2012 R2 are not mentioned. | Microsoft TechCommunity (CVE-2026-105519 post) |
| Azure built-in rules | Azure Front Door DRS 2.0-2.2 now has managed rules 99001022 (NemesIIS) and 99001023 (CVE-2026-105519), **disabled by default**: they must be enabled explicitly. Relevant only to Azure WAF users. | Microsoft TechCommunity (both posts) |
| Exploitation status | CISA KEV lists known ransomware use; Huntress counted 3,722 affected servers as of December 15; Field Effect (Update 12, December 16) confirms the self-propagating worm described by Microsoft. | Tenable, Field Effect |

### New public indicators

Verify against the current sources before use:

- request headers `X-C`, `X-Cmd`, `X-NT`, `X-Marker` (**IIS and the default Apache formats do not log request headers**: absence in logs proves nothing); V4.1 block 5 denies them at the proxy;
- user agent `nemesiis-go` (needs a log format that records the User-Agent);
- command-output files `kh_of` / `kh_ef` and marker `KH-END`; `NEMESIIS` marker strings in temp-folder output (Sophos);
- `finalnimagent.exe` saved as `iis2.exe`, `conhost.exe` dropped through Base64 `certutil` (Sophos); Sophos publishes a machine-readable IoC list on GitHub.

Field Effect lists more task, service and Run-key names; they were not read verbatim for this update and are **not** added to the scripts.

**Changes in this repository:** `ReadOnly-Persistence.ps1` now also looks for `iis2.exe` and for `kh_of*` / `kh_ef*` files in the temp folders used by `w3wp.exe`; `apache-log-hunt.sh` and `ReadOnly-IISLogHunt.ps1` gain the `ua_nemesiis_go` family. These remain triage aids: a clean result does not exclude compromise.

**Impact on the playbook:** the proxy filter does not address IIS2Bleed or the reboot gap on patchable hosts. On Windows Server 2012/2012 R2 nothing has changed: no fix is listed, isolation, upgrade or replacement remain the only real remediation.

## 10. Update 2026-12-24

Sources re-read on 2026-12-24. The MSRC advisory was read in a browser this time.

| Topic | Fact | Source |
|---|---|---|
| **Third-party patch for 2012 / 2012 R2** | 0patch (ACROS Security) published micropatches for **both** CVEs, for fully updated Windows Server 2012 and 2012 R2 with or without ESU: December 10 for CVE-2026-142748, December 12 for CVE-2026-105519. They need the 0patch agent and a PRO or Enterprise account (a free trial exists) and apply without a restart. For CVE-2026-142748 the patch does not change .NET: it refuses malicious requests inside IIS (`nativerd.dll`), with `400` or `500` answers and event 1309. **It is not a Microsoft fix**, 0patch warns that it may break legitimate functions, and it was **not tested here**. | 0patch (both posts) |
| **0patch for CVE-2026-142748, more detail** | Also covers Windows Server 2008 R2, Windows 7, Windows 10 (1803 to 22H2), Windows 11 (21H2 to 25H2), and Server 2016 to 2025 **without** the December updates. One patch per Windows build covers every installed .NET version. No restart of Windows or IIS. It works inside IIS, so it **cannot be installed on a Linux proxy**. | 0patch (read December 24) |
| Reading logs on a server with the micropatch | Refused attempts answer `400` or `500`, and ASP.NET event 1309 is limited to about one per minute per application: **count attempts in the IIS or proxy logs, not in the event log**. | 0patch |
| What Microsoft's fix refuses | Line directives with U+201C, U+201D, U+2028, U+2029, U+FF02; paths with control characters, empty segments, segments ending with a dot or a space, a final U+0085 or U+00A0, 8.3 short names. Comparison with the filter and new **block 1c**: [docs/20](20-global-coverage-if.md), "V4.3.1". | 0patch |
| Microsoft fix for 2012 / 2012 R2 | Still none: neither version is mentioned in the part of the MSRC table that was read, and secondary sources confirm it. | MSRC, nemesiis.org |
| MSRC revision of December 23 | The December updates were **not being offered to Hyper-V systems**; Microsoft corrected the offering. Check that patchable virtual machines really received them. | MSRC |
| Fixed `System.Web.dll` builds | 4.8.1: `4.8.9366.0` (Windows 11 26H2: `4.8.10011.0`); 4.8: `4.8.4813.0`; 4.6.2 to 4.7.2: `4.7.4152.0`; 3.5: `2.0.50727.9192`, but `.9077` on Server 2019 / Windows 10 1809 and `.8990` on Server 2016 / Windows 10 1607. `NemesIIS-Check.ps1` compares them. | MSRC, watchTowr, nemesiis.org |
| CVE-2026-105519 root cause | The IIS URL cleaner (`iisutil.dll`) splits path and query string in the wrong place when the path ends in `/..` before the first `?`. Microsoft's WAF expression also asks for a cookieless token. **V4.2 block 2b** covers the shape without the token. | 0patch, Microsoft TechCommunity (updated December 22) |
| Field Effect Update 13 (December 22) | First request that tries to download and run a second-stage executable (`win.exe`); scanning and exploitation come from separate infrastructure. | Field Effect |
| Compromise without files | Loaders that run only inside `w3wp.exe`; recycling the application pool removes them, but not web shells or tasks. The "Sorry" ransomware task deletes itself after each run. | Field Effect, Unit 42 |
| Apache | 2.4.72 is still the latest release. CVE-2026-137827 needs HTTP/2 **and** reverse DNS lookups (`Require host`, `HostnameLookups On`). A Canadian advisory says "2.4.72 and earlier": Apache's own page says 2.4.17 to 2.4.71. | Apache, Cyber Centre (as quoted by ZeroHour) |

### Indicators added to the scripts

- request headers `X-Op`, `X-Exe`, `X-Args`, `X-Whoami`, `X-NemesIIS`: denied by V4.2 block 5. `X-P`, `X-Rid`, `X-Proof`, `X-Out` and `X-Correlation-ID` were reported too but are **not** denied: the names are generic;
- user agents `Mozilla/5.0 (NemesIIS)` and `NemesIIS-Audit/1.0`;
- web shell names `default_jsbg.ashx`, `w` + 8 hexadecimal characters + `.aspx`, `win_upd.aspx`, `sh.aspx`; short name `web~1.con` in requests;
- scheduled tasks `npp_<number>`, `WinComponent*`, `WinUpdate*`, `WinWatchdog*`, `WinDefUpd`, `WinDefUpdBoot`, `SysSh2`, anything under `\Microsoft\Windows\DeviceHealth\`; services `zc` + 14 or more digits; Run value `WinComponent`;
- files: `Temp\svc.exe`, `Temp\p.ps1`, `Temp\H_<hex>`, `ProgramData\pwsh.exe`, `ProgramData\DeviceHealth_*`, `ProgramData\.k-*`, `Public\AGHelper_x64.exe`, `SystemTemp\nemesis_url`, `zcj_sam.hiv` / `zcj_sys.hiv`; ransom extensions `.sorry`, `.rox`.

IP addresses, domains and hashes change daily and are not copied: use the Sophos CSV and the vendor pages.

### Not verified

The Field Effect, Microsoft, Unit 42 and 0patch pages were read through an automated reader that summarises them. The indicator names above come from those summaries: check the original page before acting on a single match.

## 11. Update 2026-12-27

Sources re-read on 2026-12-27. **Nothing found changes the filter: V4.3.1 stays the current version.** No source read describes a new request shape that it misses. What is new concerns patchable servers, the worm, and what to look for on a host.

| Topic | Fact | Source |
|---|---|---|
| Worm warning (December 25) | China's CVERC warns of a worm that scans for Windows hosts with ports 80 or 443 open, exploits NemesIIS and can bring botnet software, information stealers or ransomware. No infection count is given. | Global Times, WindowsForum |
| Volume | Shadowserver honeypots saw 406,697 attempts in the 12 days to December 20, with a peak of 52,776 on December 11. These are attempts, not breaches. | Cyber Security News (December 24) |
| Hyper-V systems | MSRC revision 2.2 (December 23) confirms the corrected offering (section 10). A server that found no update before that date must **check again**. | MSRC |
| Malicious IIS module | An implant installed as an IIS module, `App.Core.dll` (`App.Core.RequestModule`), was recovered from a victim. The later worm build no longer contains the strings that create a scheduled task: **no task does not mean no worm**. | Forescout (December 21) |
| Unchanged pages | Microsoft's WAF posts (December 17 for CVE-2026-142748, December 22 for CVE-2026-105519), 0patch, Unit 42, Sophos and Field Effect (Update 13, December 22) show no later update. | each page |
| Apache | 2.4.72 is still the latest release. | Apache |

### Indicators added to the scripts

- user agents `nemesiis-scan`, `nemesiis-cve-...` and `nemesiis-local-guard`, next to those of sections 9 and 10 (SecurityScorecard);
- scheduled tasks `UpdateIntegrity` (SecurityScorecard) and `.NET Framework NGEN v3.5.30729.5420` (CVERC, as quoted by WindowsForum). The genuine NGEN tasks have other version numbers;
- files `QF1.exe`, `jvld7.exe` and `pgod4.exe` in `C:\Windows\Temp`, `nk.exe` and `nz\datacheck.js` in `C:\Users\Public` (SecurityScorecard).

### To check by hand, not in the scripts

- `MicrosoftEdgeUpdateTaskMachineCore`: the worm uses this name, but so does the **genuine** Edge updater. Look at the program that the task runs, not at the name.
- Outbound connections with the user agent `autohunt/1.0`: it is used by an infected server that reports to its operator, so look in the **outbound** proxy or firewall logs, not in the reverse-proxy access log.
- IIS modules: compare the list in `applicationHost.config` and in each `web.config` with a known good server.

### Not verified

The pages were read through an automated reader that summarises them. The CVERC notice was read only through the two news articles, and the tasks it names were not seen on a real sample.

## 12. Update 2026-12-31

Sources re-read on 2026-12-31. **Nothing found changes the filter: V4.3.1 stays the current version**, and Apache 2.4.72 stays the latest release. No vendor page read shows a technical update after December 27. This review instead looked at pages not read before: they add indicators that the scripts did not have.

| Topic | Fact | Source |
|---|---|---|
| Microsoft advisory | CVE-2026-142748: the latest revision is still 2.2 (December 23). Server 2012 / 2012 R2 are still not mentioned. The data page of CVE-2026-105519 could not be read. | MSRC |
| WAF rules | The Azure posts are still those of December 17 and December 22. The expression for CVE-2026-105519 has the shape that blocks 2 and 2b already cover. | Microsoft TechCommunity |
| Vendor pages | Latest dates: Field Effect December 22, Unit 42 December 17, Sophos December 16, Tenable and Huntress December 15, 0patch December 10. | each page |
| Press, December 28 to 30 | Overviews that repeat earlier figures, for example Huntress's 3,722 affected servers as of December 15. No new figure. | Latin Times, Strobes |
| Backdoor hidden in Notepad++ | One operator installs a genuine portable Notepad++ with a malicious plugin and starts it from `C:\ProgramData\MSAgent` through SYSTEM tasks. A second operator uses `C:\ProgramData\WinHost` for a miner. | Lupovis (December 11) |

### Indicators added to the scripts

- user agents `iis-scan/1.0` (Lupovis), `NemesIIS-PoC`, `NemesIIS-Killworld-Go/1.0` and `NemesIIS-Key-Go/1.0` (Folio Defence);
- web shell name `_vti_` + 6 hexadecimal characters + `.aspx` (Huntress, Folio Defence). The genuine FrontPage and SharePoint **folders**, such as `_vti_bin`, do not match;
- scheduled tasks `npp_<number>m`, next to `npp_<number>` (Lupovis), and `MicrosoftEdgeUpdateTask` + 4 hexadecimal characters (Huntress). The genuine Edge tasks have longer names and do not match;
- files `gp.exe` (Huntress), `k.ps1` and `npp.log` (Lupovis) in `C:\Windows\Temp`; `C:\inetpub\temp\lsass.dmp`; `npp.nzp` and `pl` in `C:\ProgramData\MSAgent`; `winhost.exe` in `C:\ProgramData\WinHost` (Lupovis);
- processes `gp.exe` and `nm-helper.exe` (Huntress), and any program that runs from the two `ProgramData` folders above.

`lsass.dmp` means that passwords and other credentials in memory were probably copied: treat the accounts used on that server as exposed.

### Corrections to the log hunt

The filter was not affected. The search in past logs missed some shapes that the filter denies: encoded NUL and line breaks (new family `nul_or_newline`), and cookieless tokens with encoded parentheses or `%5c` separators (`cookieless_dotdot`, on Linux and Windows). If you searched your logs with an earlier version, **repeat the search**.

### To check by hand, not in the scripts

- `notepad++.exe` that runs from `ProgramData` or `Windows\Temp`, or whose parent process is `WmiPrvSE.exe` (Lupovis). The program is genuine: the plugin is not.
- `C:\Windows\Temp\KB<digits>.tmp` (Huntress): the name looks like that of a Windows update.
- Outbound requests whose user agent begins with `Chrome-` (Huntress), in the **outbound** proxy or firewall logs.

### Not verified

The pages were read through an automated reader that summarises them, and some were cut near the end. Names come from those summaries: check the original page before acting on a single match. The new checks were tested with simulated data on PowerShell 7, **not on a real Windows server**.

## Sources

- [Microsoft TechCommunity: NemesIIS upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Qualys: find and fix exploited ASP.NET servers](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- [Datadog Security Labs: NemesIIS exploitation and detection](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/)
- [Tenable: NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- [Microsoft Learn: Extended Security Updates overview](https://learn.microsoft.com/en-us/windows-server/get-started/extended-security-updates-overview)
- [oss-security: Apache HTTP Server 2.4.72 announcement](https://openwall.com/lists/oss-security/2026/12/09/29)
- [Sophos X-Ops: exploitation targeting ASP.NET machine keys](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys)
- [Field Effect: mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- [Microsoft TechCommunity: CVE-2026-105519 upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-105519-upgrade-guidance-and-azure-waf-mitigations/4581166)
- [Sophos IoC list (GitHub)](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv)
- [MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [0patch: micropatches for CVE-2026-142748](https://0patch.com/blog/micropatches-released-for-nemesiis-net-framework-remote-code-execution-vulnerabil)
- [0patch: micropatches for CVE-2026-105519](https://0patch.com/blog/micropatches-released-for-microsoft-internet-information-services-rce-vulnerabili)
- [Microsoft Security Blog: exploitation, mitigation and Defender guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Unit 42: NemesIIS](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
- [watchTowr: NemesIIS FAQ](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/)
- [nemesiis.org: fixed builds](https://nemesiis.org/)
- [Apache HTTP Server 2.4 vulnerabilities](https://httpd.apache.org/security/vulnerabilities_24.html)
- [ZeroHour: Canadian Cyber Centre advisory AV26-1255](https://zerohour.day/item/dca6835cf0b6ff9ece2eb44af771544c8c069991)
- [MSRC: CVE-2026-142748, data with revision history](https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2026-142748)
- [Global Times: CVERC worm warning](https://www.globaltimes.cn/page/202612/1376894.shtml)
- [WindowsForum: worm details from CVERC and Microsoft](https://windowsforum.com/news/nemesiis-worm-exploits-cve-2026-142748-patch-net-framework-and-investigate-iis-servers.458493/)
- [Cyber Security News: Shadowserver figures](https://cybersecuritynews.com/microsoft-iis-exploit-attempts/)
- [Forescout: attacker arsenal targeting IIS](https://www.forescout.com/blog/behind-nemesiis-analysis-of-attacker-arsenal-targeting-iis-and-portainer/)
- [SecurityScorecard: what attackers did after the exploit](https://securityscorecard.com/resources/research/nemesiis-cve-2026-142748-what-attackers-did-after-the-exploit-worked/)
- [Lupovis: an operator's open server and a Notepad++ backdoor](https://www.lupovis.io/blog/nemesiis-operator-open-server-notepad-backdoor)
- [Huntress: exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Folio Defence: exposed attacker workspace](https://www.foliodefence.com/blog/exposed-nemesiis-workspace-lists-shells-on-44-government-hostnames/)
- [Latin Times: overview of December 28](https://www.latintimes.com/nemesiis-attacks-hit-thousands-iis-servers-603280)
- [Strobes: top CVEs of December 2026](https://strobes.co/blog/top-cves-december-2026/)
