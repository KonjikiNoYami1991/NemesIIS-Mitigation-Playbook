# Running every check without saving a script

> The analysis is **read-only**. The external tests send harmless requests that look like attacks: use them only on hosts you are **authorized** to test, and warn whoever watches the alerts.

Paste one block in a terminal. It loads the script in memory, checks its SHA-256 and only then defines the command. Nothing is saved to disk.

## Linux and macOS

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

| Where | Command | What it does |
|---|---|---|
| on the proxy | `nemesiis analyze --profile-out /tmp/proxy.json` | finds Apache on the host or in Docker, then checks version, rule version, names served and logs |
| from outside | `nemesiis external www.example.com shop.example.com` | quick test, one line per host |
| from outside | `nemesiis external --authorized --profile proxy.json` | same, on every name of the profile |
| from outside | `nemesiis full --authorized --profile proxy.json` | all 120 cases on every name (needs `python3`) |
| on the proxy | `nemesiis verify --rules FILE --httpd apache2ctl` | deployed rules against the published ones ([docs/22](22-production-verification.md)) |
| on the proxy | `nemesiis hunt --summary /var/log/apache2/*access*` | attempts in the access logs; `-` reads standard input |
| on the proxy | `nemesiis all --authorized` | analysis, then both tests on the names found |

Use `sudo -s` first if logs or Docker need root: `sudo nemesiis` does not work, because the command exists only in your shell. `analyze` needs Linux; the test commands are written to run on macOS too, but were not tried there.

## Windows

```powershell
$u='https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/scripts/windows/NemesIIS-Check.ps1'
$h='67dffdb5e3108dd88aafc857d94ee24713b5c430cbd7722b80ced994567290d1'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$b=(New-Object Net.WebClient).DownloadData($u)
$ok=(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-') -eq $h)
$check=$null; if ($ok) { $check=[scriptblock]::Create([Text.Encoding]::UTF8.GetString($b)) } else { Write-Warning 'Different hash: nothing was executed' }
```

| Where | Command | What it does |
|---|---|---|
| on the IIS server, as Administrator | `& $check` | recognises the environment and runs the checks that apply |
| same | `& $check -ProfileOut C:\Temp\iis.json -ReportOut C:\Temp\report.txt` | also saves the profile and the report |
| from an administration PC | `& $check -ComputerName SRV1,SRV2 -ProfileOut iis.json` | analyses several servers through PowerShell remoting |
| from outside | `& $check -Target www.example.com,shop.example.com` | quick test, one line per host |
| from outside | `& $check -ProfilePath proxy.json -Authorized` | same, on every name of the profile |

Works on Windows PowerShell 3.0 and later (Windows Server 2012) and does not need `curl` or a change of execution policy.

**Server without Internet access:** use `-ComputerName` from a PC that has it. The text of the script travels over remoting, so the server downloads nothing. If remoting is off, copy the single file `NemesIIS-Check.ps1`.

### What the Windows script adapts to

| It detects | It uses this to |
|---|---|
| Windows version and role | say whether a Microsoft fix exists, and which `System.Web.dll` build is the fixed one |
| rights, 32 or 64 bit, PowerShell version | skip what needs Administrator, reach the real `System32` |
| IIS and its `applicationHost.config` (shared configuration too) | find every site, application, pool, binding, web folder and log folder |
| CLR and `targetFramework` of each application | tell which applications still use legacy path handling |
| log size | read the newest logs first, up to `-MaxLogMB`, and say how many files were left out |

Every skipped check is listed with its reason. Levels: `OK`, `INFO`, `WARN` (to review), `ALERT` (review now), `SKIP`.

## From analysis to test: the profile

The analysis scripts write a small JSON file, and **every** test script accepts it, on either system:

```json
{
  "schema": "nemesiis-profile/1",
  "source": "apache",
  "filter": {"version": "4.3.1", "optional": [3]},
  "targets": [{"url": "https://www.example.com/"}]
}
```

- From the **proxy**, the profile also carries the rule version and the enabled optional blocks: the tests set their expectations from it. It is the better source.
- From **IIS**, it carries the names in the bindings. Public names, ports and schemes can differ on the proxy, and bindings without a name are listed as skipped. `filter` is empty: the tests assume the current version, V4.3.1 (use `-FilterVersion` / `--filter-version` otherwise).
- You can edit it by hand, for example to remove a name or add an application path.
- The tests treat it as **untrusted input**: they accept only plain `http`/`https` addresses, show the list and send nothing without `--authorized` / `-Authorized`.
- It contains your host names. Move it over a trusted channel, delete it when done, **never commit it**.

## Security notes

- **Read before you run**, above all on production servers. The hash proves that the text is the one published with this page, not that it is right for you.
- The commands point to `main`. When a script changes, the old hash stops matching and nothing runs: take the current block from this page. For a fixed version, replace `main` with a commit you reviewed, in `U`/`$u` and, on Linux, also with `export NEMESIIS_BASE_URL=https://raw.githubusercontent.com/OWNER/REPO/COMMIT`.
- The Linux launcher holds the hash of every script it loads and applies the same rule.
- **Security products may raise an alert**, because "download and run in memory" is also what attackers do, and the script contains names of known malware to look for. Tell the security team first. Do not add exclusions: if it is blocked, run the saved and reviewed file instead.
- A test from inside the network does not prove what an outside client sees.

## What was tested

| Part | Tested | Not tested |
|---|---|---|
| Linux scripts | Apache 2.4.58 and 2.4.72 on loopback, HTTP and TLS (filter tests repeated on both on 2026-12-31, with HTTP/2); Docker through a simulated `docker` command | a real Docker host, macOS |
| Windows external test | PowerShell 7.4 on Linux, HTTP and TLS, against the same lab | Windows PowerShell 3.0 to 5.1 |
| Windows analysis | PowerShell 7.4 on Linux with a simulated IIS server; static compatibility analysis for Windows Server 2012 (PowerShell 3.0), 2012 R2 (4.0) and 2019 (5.1) | **a real Windows or IIS host**, real remoting |
| Names, log patterns and tasks searched on Windows | `scripts/dev/run-tests.sh` with simulated data (2026-12-31), genuine lookalikes included | a real infected server |

Maintainers: after any change to a script or to the rule file run `scripts/dev/update-hashes.sh`, then `scripts/dev/run-tests.sh` before the commit.
