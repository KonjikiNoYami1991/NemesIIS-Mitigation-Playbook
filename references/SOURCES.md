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

Check current availability, accuracy, and vendor updates before relying on these references.
