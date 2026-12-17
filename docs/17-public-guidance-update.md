# Public guidance update (December 2026) and impact on this playbook

> **EXPERIMENTAL COMPENSATING MITIGATION, NOT A FIX.** This page summarises public sources read on 2026-12-17 and maps them to gaps that a proxy-only mitigation typically leaves. Re-read the sources before acting: advisories are still being revised.

## 1. Patch status for legacy Windows Server

| Fact | Source |
|---|---|
| Microsoft fixed CVE-2026-142748 in the December 8, 2026 .NET Framework update; a separate out-of-band IIS update (December 10, CVE-2026-105519) is also needed on covered systems. | Qualys, Tenable |
| Fixed builds listed include .NET Framework 4.8 `4.8.4813.0` and 4.8.1 `4.8.9366.0`, for Windows 10/11 and Windows Server 2016-2025. | Tenable |
| **Windows Server 2012 / 2012 R2 do not appear in the advisory.** Their Extended Security Updates ended on **October 13, 2026**. | Tenable, Microsoft Learn |
| Qualys lists "No fix listed. Isolate or replace." for 2012/2012 R2; CERT-EU (as cited by Tenable) recommends isolation or decommissioning. | Qualys, Tenable |
| Searchlight Cyber and lab tests cited by Tenable report that 2012-era systems are vulnerable. | Tenable |
| Windows Server 2012 R2 can be upgraded in place to Windows Server 2025. | Microsoft Learn |

**Impact:** on 2012/2012 R2 the absence of a patch is **structural, not temporary**. Reports should not say "no specific patch was identified" as if one might still arrive; they should say "no fix is available for this platform" and plan isolation, upgrade or replacement. "Not listed" for CVE-2026-105519 on 2012 R2 means *no fix listed*, not *not affected*.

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
| Structural cookieless-session patterns | missed | optional block, off by default (see section 4) |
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

## Sources

- [Microsoft TechCommunity: NemesIIS upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Qualys: find and fix exploited ASP.NET servers](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- [Datadog Security Labs: NemesIIS exploitation and detection](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/)
- [Tenable: NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- [Microsoft Learn: Extended Security Updates overview](https://learn.microsoft.com/en-us/windows-server/get-started/extended-security-updates-overview)
- [oss-security: Apache HTTP Server 2.4.72 announcement](https://openwall.com/lists/oss-security/2026/12/09/29)
