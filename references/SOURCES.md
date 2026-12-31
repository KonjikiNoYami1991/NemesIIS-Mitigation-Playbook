# References to review before use

These are background sources, not proof that any sample in this repository is a supported or complete mitigation.

- [Microsoft Security Response Center: vulnerability update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft TechCommunity: NemesIIS upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Searchlight Cyber: NemesIIS research](https://www.slcyber.io/research/nemesiis)
- [Sophos X-Ops: exploitation targeting ASP.NET machine keys](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys)
- [Apache HTTP Server 2.4 mod_rewrite documentation](https://httpd.apache.org/docs/2.4/en/mod/mod_rewrite.html)

## Added 2026-12-17 (see docs/17-public-guidance-update.md)

- [Qualys: NemesIIS, find and fix exploited ASP.NET servers](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now): patch matrix, 2012/2012 R2 status, CVE-2026-105519, machine-key rotation.
- [Datadog Security Labs: NemesIIS exploitation and detection](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/): mechanism, log indicators, IoCs.
- [Tenable: NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework): fixed builds, Microsoft interim controls, vendor reporting summary.
- [Field Effect: mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- [Microsoft Learn: Extended Security Updates overview](https://learn.microsoft.com/en-us/windows-server/get-started/extended-security-updates-overview): ESU end for Windows Server 2012/2012 R2 (October 13, 2026).
- [oss-security: Apache HTTP Server 2.4.72 announcement](https://openwall.com/lists/oss-security/2026/12/09/29)

## Apache `<If>` and authorization merging (see docs/20-global-coverage-if.md)

- [Apache: `<If>` directive](https://httpd.apache.org/docs/2.4/mod/core.html#if)
- [Apache: expressions (ap_expr)](https://httpd.apache.org/docs/2.4/expr.html)
- [Apache: how configuration sections are merged](https://httpd.apache.org/docs/2.4/sections.html#merging)
- [Apache: mod_authz_core (`Require`, `AuthMerging`)](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html)
- [Apache: `RewriteOptions`](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html#rewriteoptions)

## Added 2026-12-18 (see docs/17-public-guidance-update.md, section 9)

- [Microsoft TechCommunity: CVE-2026-105519 upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-105519-upgrade-guidance-and-azure-waf-mitigations/4581166): access-restriction bypass, December 10 out-of-band update, managed rules 930100/930110/99001023.
- [Sophos IoC list for NemesIIS (GitHub CSV)](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv)
- [Apache HTTP Server 2.4 security vulnerabilities](https://httpd.apache.org/security/vulnerabilities_24.html): 2.4.72 still the latest release on 2026-12-18.

## Added 2026-12-24 (see docs/17-public-guidance-update.md, section 10)

- [0patch: micropatches for CVE-2026-142748](https://0patch.com/blog/micropatches-released-for-nemesiis-net-framework-remote-code-execution-vulnerabil) and [for CVE-2026-105519](https://0patch.com/blog/micropatches-released-for-microsoft-internet-information-services-rce-vulnerabili): third-party. The first also covers Windows Server 2008 R2, Windows 7 and supported Windows without the December updates.
- [Microsoft: Http.sys registry settings](https://learn.microsoft.com/en-US/troubleshoot/developer/webapps/iis/iisadmin-service-inetinfo/httpsys-registry-windows): `AllowRestrictedChars`.
- [Microsoft Security Blog: exploitation, mitigation and Defender guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Unit 42: NemesIIS](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
- [watchTowr: NemesIIS FAQ](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/) and [nemesiis.org](https://nemesiis.org/): fixed builds.

## Added 2026-12-27 (see docs/17-public-guidance-update.md, section 11)

- [MSRC: CVE-2026-142748, data with revision history](https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2026-142748)
- [Global Times: CVERC worm warning](https://www.globaltimes.cn/page/202612/1376894.shtml)
- [WindowsForum: worm details from CVERC and Microsoft](https://windowsforum.com/news/nemesiis-worm-exploits-cve-2026-142748-patch-net-framework-and-investigate-iis-servers.458493/)
- [Cyber Security News: Shadowserver figures](https://cybersecuritynews.com/microsoft-iis-exploit-attempts/)
- [Forescout: attacker arsenal targeting IIS](https://www.forescout.com/blog/behind-nemesiis-analysis-of-attacker-arsenal-targeting-iis-and-portainer/)
- [SecurityScorecard: what attackers did after the exploit](https://securityscorecard.com/resources/research/nemesiis-cve-2026-142748-what-attackers-did-after-the-exploit-worked/)

## Added 2026-12-31 (see docs/17-public-guidance-update.md, section 12)

- [Lupovis: an operator's open server and a Notepad++ backdoor](https://www.lupovis.io/blog/nemesiis-operator-open-server-notepad-backdoor)
- [Huntress: exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Folio Defence: exposed attacker workspace](https://www.foliodefence.com/blog/exposed-nemesiis-workspace-lists-shells-on-44-government-hostnames/)
- [Latin Times: overview of December 28](https://www.latintimes.com/nemesiis-attacks-hit-thousands-iis-servers-603280)
- [Strobes: top CVEs of December 2026](https://strobes.co/blog/top-cves-december-2026/)

Check current availability, accuracy, and vendor updates before relying on these references.
