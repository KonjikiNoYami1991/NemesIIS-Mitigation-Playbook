<div align="center">

<img src="assets/banner.svg" alt="NemesIIS Mitigation Playbook: normal requests reach IIS, attack shapes are stopped by the Apache filter with a 403" width="100%">

# Microsoft will not patch your old IIS server.<br>The Apache in front of it can still say no.

[![CVE-2026-142748](https://img.shields.io/badge/CVE-2026--142748-b60205?style=for-the-badge)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
[![CISA KEV](https://img.shields.io/badge/CISA-KEV-b60205?style=for-the-badge)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
![V4.3.1](https://img.shields.io/badge/filter-V4.3.1-2ea44f?style=for-the-badge)
<br>
![Apache 2.4](https://img.shields.io/badge/Apache-2.4-d22128?style=flat-square&logo=apache)
![IIS](https://img.shields.io/badge/IIS-ASP.NET%204.x-5c2d91?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-guide-2496ed?style=flat-square&logo=docker&logoColor=white)
![Status](https://img.shields.io/badge/status-experimental-orange?style=flat-square)
[![MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

🇬🇧 **English** · [🇮🇹 Italiano](README.it.md)

[Start here](#-start-here) · [Quick start](#-quick-start) · [The filter](#-the-filter) · [Lab results](#-lab-results) · [In production](#-tested-in-production) · [Docs](#-documentation) · [Scripts](#-scripts)

</div>

**NemesIIS** (CVE-2026-142748) lets anyone run code on an IIS server with ASP.NET, without a password. It is exploited in the wild, by a self-spreading worm too. Microsoft fixed the supported versions of Windows; **Windows Server 2012 and 2012 R2 got nothing**, because their extended support ended on October 13, 2026.

If one of those servers still works behind your Apache reverse proxy, this repository gives you:

- 🧱 **one filter file, one `Include`**, which covers every VirtualHost;
- 🔬 **120 lab cases** you can repeat on your own test Apache;
- 🌍 **a first test on a real production proxy**, [limits included](#-tested-in-production);
- 🕵️ **read-only checks** for the proxy, for IIS and for the logs, that run without saving a script;
- 🤖 **instructions for AI assistants**, so that yours can guide you one step at a time.

> [!WARNING]
> **A compensating control, not a fix.** It buys time while you patch, isolate or replace the server. Nothing here is a vendor patch or a guarantee: test it outside production first.

---

## 🎯 Start here

| You want to | Go to | Changes anything? |
|---|---|---|
| 🔎 Know if you are exposed | [Run every check, save nothing](#-run-every-check-save-nothing) | No |
| 🧱 Install the filter | [Quick start](#-quick-start), then [docs/20](docs/20-global-coverage-if.md) or [Docker](docs/19-docker-deployment.md) | Yes, on the proxy |
| 🔄 Update an older version | [`AGENTS.md`](AGENTS.md), path C: keep your local rules and optional blocks | Yes, on the proxy |
| ✅ Verify what is running | [docs/22](docs/22-production-verification.md) | No |
| 🚨 Find out if you were attacked | [docs/21](docs/21-interactive-compromise-check.md), one read-only step at a time | No |
| 🩹 Read about patches, also for 2012 and 2008 R2 | [docs/17](docs/17-public-guidance-update.md), sections 10 to 12 | No |

## 🧭 How it works

```mermaid
flowchart LR
    A([🌍 Internet]) --> P{{"🛡️ Apache reverse proxy<br/>global #lt;If#gt; filter"}}
    P -- "suspicious encoding" --> X[["⛔ 403<br/>never reaches IIS"]]
    P -- "clean request" --> I["🖥️ IIS / ASP.NET<br/>(legacy, unpatched)"]
    B([🕳️ direct access]) -.->|"bypasses the proxy:<br/>NOT protected"| I
```

The filter looks at the raw request line and blocks the Unicode tricks and encodings the attack depends on: single, double and mixed percent-encoding, `%u` forms, raw UTF-8 bytes, NUL and CR/LF.

> [!NOTE]
> **Last review of the sources: December 31, 2026.** Nothing found changes the filter: **V4.3.1 is current**. New: more published traces in the scripts, including a backdoor hidden in a genuine Notepad++. The log hunt now finds shapes that it missed: **repeat the search in your past logs**. Hyper-V systems must check for the December updates again. Details in [docs/17](docs/17-public-guidance-update.md), sections 11 and 12. If you installed V4.3, replace it: it denied some legitimate file names.

## 🚀 Run every check, save nothing

Each block loads one script in memory, checks its SHA-256 and defines a command. Test only hosts you are **authorized** to test, and warn your security team: running a script from memory can raise an alert.

**🐧 Linux / macOS**

```bash
U=https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/scripts/linux/nemesiis-check.sh
S=eb943beb8f86c36caa2903f634bea3f7061f40e06e3e03661a1e4958f822fd01
nemesiis() {
  local s; s=$(curl -fsSL "$U") || return 2
  if [ "$(printf '%s\n' "$s" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)" = "$S" ]; then
    bash -c "$s" nemesiis-check.sh "$@"
  else echo "Different hash: nothing was executed" >&2; return 2; fi
}
```

```bash
nemesiis analyze --profile-out /tmp/proxy.json            # on the proxy: version, rules, names, logs
nemesiis external www.example.com                         # from outside: one line per host
nemesiis external --authorized --profile proxy.json       # from outside: every name found by the analysis
```

**🪟 Windows** (PowerShell 3.0+, as Administrator on a server)

```powershell
$u='https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/scripts/windows/NemesIIS-Check.ps1'
$h='67dffdb5e3108dd88aafc857d94ee24713b5c430cbd7722b80ced994567290d1'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$b=(New-Object Net.WebClient).DownloadData($u)
$ok=(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-') -eq $h)
$check=$null; if ($ok) { $check=[scriptblock]::Create([Text.Encoding]::UTF8.GetString($b)) } else { Write-Warning 'Different hash: nothing was executed' }
```

```powershell
& $check -ProfileOut C:\Temp\iis.json              # on IIS: recognises the environment, runs what applies
& $check -ComputerName SRV1,SRV2                   # several servers, nothing copied to them
& $check -ProfilePath proxy.json -Authorized       # from outside: every name found by the analysis
```

The analysis writes a profile that the tests accept as input, between Windows and Linux too. All commands, limits and what was tested: [docs/23](docs/23-run-without-download.md).

## 🤖 Let an AI assistant guide you

[`AGENTS.md`](AGENTS.md) tells assistants how to guide you: one step at a time, read-only first, a backup and your approval before every change.

- **Claude Code, Codex, Copilot, Gemini CLI:** open a clone of this repository and ask. They load the instructions by themselves.
- **A chat (ChatGPT, Claude, Gemini, Copilot):** paste this, and attach the file if the chat cannot open links:

```text
Read https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/AGENTS.md
and follow it to guide me one step at a time. If you cannot open it, tell me and I will paste it.
I want to: <check my exposure | install the filter | update the filter | investigate an attack>
```

Assistants make mistakes: read each command before you run it, and replace names and addresses before you paste output into a chat.

## ⚡ Quick start

```bash
# 1. See what Apache really loads (read-only)
httpd -t -D DUMP_INCLUDES
httpd -S

# 2. Prove the filter on a throwaway local Apache first
python3 -I scripts/linux/lab-test-nemesiis-rule.py --host 127.0.0.1 --port 8080
```

```apache
# 3. Include it ONCE at server level, outside any <VirtualHost>
Include conf/filters/nemesiis-v4-global-if.conf
```

```bash
# 4. Check, reload, then test from outside
httpd -t && httpd -k graceful
python3 -I scripts/linux/lab-test-nemesiis-rule.py --authorized --tls \
    --host <public address> --port 443 --host-header <vhost name>
```

The full procedure, with backups and rollback, is in [docs/20](docs/20-global-coverage-if.md) and [docs/19](docs/19-docker-deployment.md).

## 🧱 The filter

| File | What it is | When to use it |
|---|---|---|
| ⭐ [`nemesiis-v4-global-if.conf`](apache/nemesiis-v4-global-if.conf) | V4 rules as `<If>` + `Require all denied` | **Recommended.** One server-level include protects every VirtualHost, including `ProxyPass`-only ones, balancers and `<Location>` blocks with their own `Require` |
| [`nemesiis-v4-candidate.conf`](apache/nemesiis-v4-candidate.conf) | Same rules in `mod_rewrite`; optional blocks 3 and 4 are in both files | Per-VirtualHost includes |

> [!TIP]
> **Why `<If>`?** `mod_rewrite` rules are **not inherited** by VirtualHosts. With the `mod_rewrite` version, a VirtualHost without its `Include` is silently unprotected. The `<If>` version closes that gap with a single line. It is also safe to keep the per-VirtualHost includes as a second layer.

## 🔬 Lab results

The harness sends 120 cases: attack shapes that must get `403`, in every encoding and as raw bytes, and harmless lookalikes that must pass. An unexpected result is an error in either direction. The lab uses Apache with a test backend, **not a real IIS server**.

| Setup | Unexpected results |
|---|---|
| **V4.3.1**, `<If>` and `mod_rewrite` files, HTTP and TLS, Apache 2.4.58 and 2.4.72 | 🟢 **0 / 120** each |
| No filter (control) | 🔴 65 / 120 |
| V4.1 with optional blocks 3 and 4, Apache 2.4.72 | 🟢 **0 / 77** |
| V4 `mod_rewrite`, Docker proxy + backend, Apache 2.4.72 | 🟢 **0 / 51** |
| V4 global `<If>`, 7 VirtualHost types (proxy, rewrite `[P]`, balancer, `Require ip`, `Require all granted`, `AuthMerging Or`, own `<If>`) | 🟢 **0 / 51** each |
| V4 global `<If>` + per-VirtualHost include together | 🟢 **0 / 51** |

To repeat them with one command, on a PC with Apache 2.4: `scripts/dev/run-tests.sh`. Details: [docs/18](docs/18-v4-candidate-lab-tests.md), [docs/20](docs/20-global-coverage-if.md).

## 🌍 Tested in production

Out of the lab, into the wild: in January 2027, V4.3.1 was tested on a **real Apache 2.4 reverse proxy** with several sites behind it, from an external network, over HTTP and HTTPS.

| Request | Expected | Result |
|---|---|---|
| Control character in the path (block 1c) | `403` | 🟢 `403` |
| `..` right before `?` (block 2b) | `403` | 🟢 `403` |
| Command header `X-Op` (block 5) | `403` | 🟢 `403` |
| Normal page | the site's usual answer | 🟢 usual answer |
| Nonexistent file, with a wrongly converted dash in its name | `404`, not `403` | 🟢 `404` |

The results are for the sites where the filter could be checked from outside. **No site was found uncovered**, but a few refuse every external request with `403`: there, this test cannot tell whether the filter works.

> [!TIP]
> **Does the home page already answer `403`?** Compare two requests on the same site: `403` to the block 1c probe and `404` to a nonexistent file point to the filter. If everything answers `403`, test from an authorized network. Redirects answer **before** the filter: test the final address too.

**What this does not prove:** only these three attack shapes were sent, not every block. The test says nothing about whether the IIS servers behind a proxy are patched or already compromised. The PowerShell scripts have still never run on a real Windows or IIS host.

To test your own proxy: [docs/22](docs/22-production-verification.md). Site names and raw output are deliberately not published.

## 🧬 What V4 matches

<details>
<summary>Gaps that single-encoding filters usually leave, and how V4 handles them</summary>

| Common gap | V4 |
|---|---|
| Mixed encoding (`%25e2%80%a8`) | ✅ every byte accepts `%xx` or `%25xx` |
| `%25u` forms for U+201C/D, U+FF02, U+0085 | ✅ uniform `%u` / `%25u` handling |
| Raw UTF-8 bytes in the request line | ✅ byte-level matching |
| U+1680, U+2000-200B, U+202F, U+205F, U+3000, U+FF09, U+FF0C, fullwidth digits | ✅ from Microsoft's WAF expressions |
| Encoded NUL; encoded CR/LF in the path | ✅ |
| Dot-only path segments (`/.../`, `..%20`, encoded, backslash): the long-path precondition probe | ✅ block 1b |
| Control characters in the path; dot-only segments with U+00A0 (`..%C2%A0/`) | ✅ block 1c (V4.3.1) |
| Cookieless-session token + dot segments, raw or encoded (CVE-2026-105519 shape) | ✅ block 2 (V4.1) |
| Any path ending in `..` right before `?`, without a token | ✅ block 2b (V4.2) |
| Command headers `X-C`, `X-Cmd`, `X-NT`, `X-Marker`, `X-Op`, `X-Exe`, `X-Args`, `X-Whoami`, `X-NemesIIS` | ✅ block 5 (V4.2) |
| U+00A0, Windows-1252 `%93`/`%94` | ⚙️ optional, off (higher false-positive risk) |
| Encoded straight quote followed by whitespace | ⚙️ optional, off (search forms) |

</details>

## ⚠️ Read this before trusting a 403

> [!CAUTION]
> - A file on disk, even with the right hash, **does not prove Apache loaded it**. Check `DUMP_INCLUDES`.
> - A `403` **does not prove Apache blocked it**. Check who answered (`Server` header) and the error log (`AH01630`).
> - Apache core may answer **first**: `%00` in the path → `404`, `%u2028` in the path → `400`.
> - Request bodies are **not inspected**; headers only for the command headers of block 5.
> - Anything that reaches IIS **without the proxy** is **not protected**.

## 📚 Documentation

<details>
<summary><b>🛡️ Filter and deployment</b></summary>

| # | Document |
|---|---|
| 20 | ⭐ [Covering every VirtualHost with `<If>`: lab results, side effects, lessons](docs/20-global-coverage-if.md) |
| 19 | [Deploying the filter to Apache in Docker](docs/19-docker-deployment.md) |
| 18 | [V4 lab test record](docs/18-v4-candidate-lab-tests.md) |
| 17 | [Public guidance update (December 2026) and gaps](docs/17-public-guidance-update.md) |
| 16 | [Rule review checklist](docs/16-rule-review-checklist.md) |
| 03 | [Apache mitigation approach](docs/03-apache.md) |

</details>

<details>
<summary><b>🕵️ Investigation and operations</b></summary>

| # | Document |
|---|---|
| 23 | ⭐ [Running every check without saving a script, and the analysis profile](docs/23-run-without-download.md) |
| 21 | ⭐ [Interactive compromise check, one read-only step at a time](docs/21-interactive-compromise-check.md) |
| 22 | [Verifying a deployed proxy and enabling optional blocks 3 and 4](docs/22-production-verification.md) |
| 01 | [Scope, terminology and evidence standards](docs/01-scope.md) |
| 02 | [Exposure assessment](docs/02-exposure.md) |
| 04 | [HTTP validation and log attribution](docs/04-validation.md) |
| 05 | [IIS compromise investigation](docs/05-investigation.md) |
| 06 | [ASP.NET machine-key assessment](docs/06-machinekeys.md) |
| 07 | [Rollback and residual risk](docs/07-rollback.md) |
| 08 | [Experimental test matrix](docs/08-test-matrix.md) |
| 09 | [What a bounded investigation can conclude](docs/09-investigation-conclusions.md) |
| 10 | [Operational checklist](docs/10-operational-checklist.md) |
| 11 | [End-to-end workflow](docs/11-end-to-end-workflow.md) |
| 12 | [Validation record template](docs/12-validation-record-template.md) |
| 13 | [Troubleshooting lessons](docs/13-failure-lessons.md) |
| 14 | [Privacy review checklist](docs/14-privacy-review.md) |

</details>

## 🧰 Scripts

Everything is read-only except the deploy script with `--apply` / `--rollback`. The PowerShell scripts were never run on a real Windows host: `NemesIIS-Check.ps1` was tested with PowerShell 7 against a simulated server ([docs/23](docs/23-run-without-download.md)). No script proves compromise or cleanliness on its own.

<details>
<summary><b>All the scripts, one by one</b></summary>

| | Script | What it does |
|---|---|---|
| 🐧 | ⭐ [`nemesiis-check.sh`](scripts/linux/nemesiis-check.sh) | One entry point for all the Linux checks, from a clone or from memory |
| 🪟 | ⭐ [`NemesIIS-Check.ps1`](scripts/windows/NemesIIS-Check.ps1) | All the Windows checks: detects the environment, analyses one or more servers, tests the proxy from outside |
| 🐧 | [`apache-analyze.sh`](scripts/linux/apache-analyze.sh) | Finds Apache (host or Docker): version, rule version, names served, logs; writes the profile for the tests |
| 🐧 | [`lab-test-nemesiis-rule.py`](scripts/linux/lab-test-nemesiis-rule.py) | Test harness: raw request lines, HTTP/HTTPS, Host header. Loopback only unless `--authorized` |
| 🐧 | [`apache-log-hunt.sh`](scripts/linux/apache-log-hunt.sh) | Hunt past attempts in Apache access logs (`.gz` too) |
| 🐧 | [`deploy-nemesiis-filter-docker.sh`](scripts/linux/deploy-nemesiis-filter-docker.sh) | ⚠️ **Changes config** with `--apply`. Dry run by default; backup, pre-validation, auto-restore, reload, rollback |
| 🐧 | [`verify-apache.sh`](scripts/linux/verify-apache.sh) · [`proxy-check-readonly.sh`](scripts/linux/proxy-check-readonly.sh) | Syntax, version and modules, no reload |
| 🐧 | [`proxy-rules-verify.sh`](scripts/linux/proxy-rules-verify.sh) | Deployed rules vs published file, structure, includes, reload newer than the file. Read-only |
| 🐧 | [`external-block-test.sh`](scripts/linux/external-block-test.sh) | External probes per host (blocks + benign lookalikes) with a verdict. Authorized hosts only |
| 🐧 | [`optional-blocks-log-review.pl`](scripts/linux/optional-blocks-log-review.pl) | Access-log review for optional blocks 3 and 4, before and after enabling. Read-only |
| 🪟 | [`ReadOnly-IISLogHunt.ps1`](scripts/windows/ReadOnly-IISLogHunt.ps1) | Hunt past attempts in IIS W3C logs |
| 🪟 | [`ReadOnly-Persistence.ps1`](scripts/windows/ReadOnly-Persistence.ps1) | December 2026 IoCs, `w3wp.exe` children, Run keys |
| 🪟 | [`ReadOnly-IISAudit.ps1`](scripts/windows/ReadOnly-IISAudit.ps1) · [`ReadOnly-UpdateAndIIS.ps1`](scripts/windows/ReadOnly-UpdateAndIIS.ps1) | IIS, worker processes, connections, hotfixes, audit policy |
| 🪟 | [`ReadOnly-MachineKeyInventory.ps1`](scripts/windows/ReadOnly-MachineKeyInventory.ps1) | Counts explicit `machineKey` elements, never prints secrets |
| 🪟 | [`ReadOnly-WebFileTriage.ps1`](scripts/windows/ReadOnly-WebFileTriage.ps1) | Scoped web-file triage by date |
| 🛠️ | [`run-tests.sh`](scripts/dev/run-tests.sh) · [`test-windows-checks.ps1`](scripts/dev/test-windows-checks.ps1) · [`update-hashes.sh`](scripts/dev/update-hashes.sh) | For maintainers: all the automatic tests on a local Apache and with simulated Windows data; published hashes |

</details>

## ✅ Seven rules of thumb

1. **Check what is loaded**, not what is on disk.
2. **Read-only first**, then backup, syntax check, and reload only with approval and a rollback plan.
3. **Test from outside**, and find every path that reaches IIS directly.
4. **Attribute every response**: Apache `403`, IIS `404.11` and Apache core `400` mean different things.
5. **Correlate logs in UTC.**
6. **Test real workflows**: banning one character can break an application.
7. **Write down uncertainty**: *observed*, *not observed in tested scope*, *inconclusive*, *not tested*.

## 🚦 Still to do (on your side)

- [ ] Plan isolation, in-place upgrade or replacement of **Windows Server 2012 / 2012 R2**: Microsoft will not patch them. Meanwhile, evaluate the 0patch micropatches (third party, paid, also for 2008 R2, installed on Windows and not on the proxy; not tested here).
- [ ] Restrict direct access to IIS to the proxy and named management hosts.
- [ ] Verify **every** public name on ports **80 and 443** is covered (`httpd -S`, `DUMP_INCLUDES`).
- [ ] Hunt the logs for the period **before** the filter was deployed.
- [ ] Run the log hunt for several weeks before enabling any optional block.
- [ ] Review Microsoft's application-side interim controls with application owners.
- [ ] Coordinate machine-key rotation once exposure is reduced.

## 🔒 Privacy

No real organization, hostname, IP address, identity, application path, machine key, credential, VirtualHost or raw log is published here. Before every commit, check content **and** Git metadata ([docs/14](docs/14-privacy-review.md)). Never publish script output without redaction.

## 🔗 Sources

Microsoft (MSRC, TechCommunity, Learn), Qualys, Datadog Security Labs, Tenable, Field Effect, Sophos X-Ops, Searchlight Cyber, 0patch, Unit 42, watchTowr, Forescout, SecurityScorecard, Huntress, Lupovis, Folio Defence and the Apache HTTP Server documentation: see [references/SOURCES.md](references/SOURCES.md). Advisories change: recheck before acting.

## 📄 License

[MIT](LICENSE). The license grants reuse rights only: it adds no warranty, and the [Disclaimer](DISCLAIMER.md) still applies.

<div align="center">

**If this saved you a sleepless night, leave a ⭐**

</div>
