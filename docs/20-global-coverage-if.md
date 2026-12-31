# Covering every VirtualHost: the `<If>` form of the filter

> **Lab results only.** Disposable Apache instances on loopback, no real application. EXPERIMENTAL COMPENSATING MITIGATION, NOT A FIX.

## The problem

`mod_rewrite` rules defined at server level are **not inherited** by VirtualHosts. The mod_rewrite filter ([`nemesiis-v4-candidate.conf`](../apache/nemesiis-v4-candidate.conf)) therefore has to be included in every VirtualHost. On a proxy with many VirtualHosts, spread over several files and edited by several people, a VirtualHost without the `Include` is easy to miss, and nothing warns about it.

Typical ways a VirtualHost ends up unprotected:

- it only has `ProxyPass` and no `RewriteEngine`;
- it was added or split into a new file later;
- its `Include` sits after a `RewriteRule ... [P,L]` or `[L]` that ends processing first;
- it is the port-80 twin of a protected HTTPS VirtualHost.

## Option tried and rejected: `RewriteOptions InheritDownBefore`

`RewriteOptions InheritDownBefore` at server level, with the rules defined there:

| VirtualHost | Protected? |
|---|---|
| has its own `RewriteEngine On` | yes |
| `ProxyPass` only, no `RewriteEngine` | **no** |
| has its own `RewriteOptions Inherit` | **no** (its own option replaces the server-level one) |

It only helps VirtualHosts that already enable mod_rewrite. Not suitable as a safety net.

## Recommended: `<If>` + `Require all denied` at server level

File: [`apache/nemesiis-v4-global-if.conf`](../apache/nemesiis-v4-global-if.conf). Same patterns as Block 1 of the V4 candidate, expressed in `ap_expr`.

Include it **once, outside any `<VirtualHost>`**, in a file that the main configuration loads (for example a file already pulled in by `Include conf.d/*.conf`). Existing per-VirtualHost includes can stay: the same file can also be included inside VirtualHosts.

### Lab: Apache 2.4.58, 8 VirtualHost types, global include only

51 cases from [`lab-test-nemesiis-rule.py`](../scripts/linux/lab-test-nemesiis-rule.py) against a backend VirtualHost.

| VirtualHost type | Unexpected outcomes |
|---|---|
| `ProxyPass` only | 0 / 51 |
| `RewriteRule ... [P,L]` | 0 / 51 |
| `RewriteRule ... [R=301,L]` (redirect to another site) | 30 / 51: every request is redirected **before** the filter. Nothing is proxied, so the result does not matter for the backend |
| `<Location />` with `Require ip` | 0 / 51 (the IP restriction still applies too) |
| `<Location />` with `Require all granted` | 0 / 51 |
| balancer (`balancer://`) | 0 / 51 |
| `<Location />` with `AuthMerging Or` + `Require all granted` | 0 / 51 |
| own `<If "true">` with `Require all granted` | 0 / 51 (the global deny was not overridden in this lab) |

Other runs:

- global include **plus** the same file included inside VirtualHosts: 0 / 51.

Re-run the lab on your exact Apache version and on a copy of your real VirtualHost layout. Authorization merging is version- and configuration-dependent.

### How it behaves

- `<If>` sections are merged **after** `<Directory>`, `<Files>` and `<Location>`, so a `Require all granted` in a `<Location>` does not undo the deny.
- `Require all denied` returns `403`. The access log shows `403`; the error log shows `AH01630: client denied by server configuration`.
- The request is never proxied: check the backend log for the same time window.
- Apache core still answers before the filter in some cases: `%00` in the path → `404`, `%u2028` in the path → `400`. Neither is proxied.

### Known side effects and pitfalls

- **Custom `ErrorDocument 403` is not served to blocked clients.** The internal redirect to the error page keeps the original `THE_REQUEST`, so the error page itself is denied and Apache falls back to its built-in 403 page. Cosmetic only. The error log shows a second `AH01630` line for the error page.
- **`#` inside a pattern breaks `m#...#`.** The expression fails to compile. Use another delimiter, or keep `#` out of character classes.
- **`unescape()`** decodes `%xx` but leaves `%2F` encoded; write patterns accordingly if you use it.
- A VirtualHost that **redirects** everything (`[R]`, `Redirect`) is handled before the filter. That is harmless for the backend, but the test harness reports it as "not blocked".

## Block 1b: dot-only path segments

Block 1 stops the code-injection stage (Unicode characters that become quotes, separators or line breaks). It does not stop the **precondition probe** described in public write-ups: `GET /` + about 240 padding characters + `/.../Default.aspx`. A `200` tells the scanner that legacy path handling is active on the application (target framework below 4.6.2, or none declared). Windows trims trailing dots and spaces, so `...`, `....` or `..%20` collapse to `..`, and Apache does not normalize them because they are not `..`.

Block 1b denies any path segment made only of 3 or more dots and/or spaces, raw or encoded (`%2e`, `%252e`, `%20`, `%2520`), with `/`, a raw backslash, `%2f` or `%5c` as separators. The query string is not inspected.

Lab results (Apache 2.4, `<If>` file and mod_rewrite file, same outcome):

| Request path | Result |
|---|---|
| `/` + 240 × `A` + `/.../Default.aspx` | 403 |
| `/%2e%2e%2e/x`, `/x/%252e%252e%252e/y`, `/a/.%2E./b` | 403 |
| `/x/..%20/y`, `/x/....`, `/a/...?q=1` | 403 |
| `/a%5c...%5cb`, `/a/...%2fb`, raw `GET /x\...\y` | 403 |
| `/a/..b/`, `/a/...b/`, `/a/b...`, `/file.tar.gz`, `/v1.2.3/x` | 200 |
| `/a/?q=/.../`, `/a/b?x=...` (dots in the query) | 200 |
| `/a/.%20/b` (one dot and one space) | 200 |

**Pitfall found while testing:** inside a quoted directive argument, `"\\"` collapses to a single backslash. A pattern written as `(/|\\|%5c)` becomes `(/|\|%5c)`, where `\|` is a literal pipe: the expression still compiles, `httpd -t` says `Syntax OK`, and the backslash and `%5c` alternatives silently stop matching. Write a backslash as `\x5c`.

Before enabling it, search the access logs for legitimate dot-only segments (rare, but some download or versioning tools produce them).

## V4.1: block 2 (CVE-2026-105519 shape) and block 5 (command headers)

Both blocks are **on by default** in V4.1, in the `<If>` file and in the mod_rewrite file.

**Block 2** follows the shape of Microsoft's Azure WAF custom rule for CVE-2026-105519 (see [docs/17](17-public-guidance-update.md), section 9): in the path, a separator, `(`, one letter, `(` (a cookieless-session token such as `/(X(`), then later a `..` segment followed by `?`, the end of the path or another separator. Microsoft decodes the URI before matching; Apache matches the raw request line, so separators (`/`, raw backslash, `%2f`, `%5c`), parentheses (`(`, `%28`) and dots (`.`, `%2e`) each accept the raw, `%xx` and `%25xx` forms. The query string is not inspected.

**Block 5** denies requests that carry a non-empty `X-C`, `X-Cmd`, `X-NT` or `X-Marker` header, reported by Field Effect as carrying commands to already-compromised servers. It does not stop the initial exploit, and renamed headers bypass it.

### Lab: Apache 2.4.72, reverse proxy + backend

Two VirtualHosts, one with `ProxyPass`, one with `RewriteRule ^/(.*) http://backend/$1 [P,L]`; one VirtualHost covered only by the global `<If>` include, one with the include also inside it. Harness: `scripts/linux/lab-test-nemesiis-rule.py` (67 cases at the time; today use `--v41` for V4.1 and `--v40` for V4.0).

| Configuration | Unexpected outcomes |
|---|---|
| V4.1 `<If>` file | 0 / 67 |
| V4.1 mod_rewrite file | 0 / 67 |
| V4.0 mod_rewrite file with `--v40` | 0 / 67 |

What reached the backend **without** block 2 (V4.0), both with `ProxyPass` and with `RewriteRule [P]`:

| Request path | Received by the backend |
|---|---|
| `/(X(1))/admin/..?x=1`, `/%28X%281%29%29/admin/..?x=1`, `/(X(1))/admin/%2e%2e?x=1` | `/(X(1))/?x=1`: Apache merged the dot segment before proxying |
| `/(S(abc))/x/../y.aspx` | `/(S(abc))/y.aspx` |
| `/(X(1))%5cadmin%5c..?x=1` | **unchanged**: `%5c` is not a separator for Apache, while IIS treats it as a backslash |
| `/%2528S%2528a%2529%2529/b/%252e%252e?x=1` | unchanged (IIS rejects double escaping by default: `404.11`) |

With V4.1 none of them reached the backend; benign requests (cookieless token without `..`, plain `../`, `..` in the query string, empty `X-Cmd`, `X-Cmdline`) did.

Not tested: an IIS backend, TLS, HTTP/2.

### In production

- **Before enabling block 2**, count cookieless tokens in the access logs (`apache-log-hunt.sh`, family `cookieless_token`), then count the requests that block 2 would match. Browsers resolve `..` before sending a request, so legitimate traffic should not match: review any request that does.
- **Test from outside the network**, not from the proxy host: requests sent to `127.0.0.1` bypass firewalls, NAT and IP restrictions. For each public name, a benign request, a block 2 test path (for example `/(X(1))%5Cadmin%5C..?x=1`) and a request with `X-Cmd: test` on a path other than `/`.
- **Redirects run before access checks.** A VirtualHost or path that only redirects (`Redirect`, `RewriteRule [R]`) answers `301`/`302` before the `<If>` denial; it forwards nothing to IIS.
- **Check who answers.** A name whose public DNS points to another server (different `Server` header) is not covered by the proxy at all.

## V4.2: block 2b and a longer header list

**Block 2b** denies a path whose **last** segment is `..` right before `?`, with raw or encoded separators and dots. Block 2 needs a cookieless token, as in Microsoft's rule; 0patch's analysis of CVE-2026-105519 puts the bug in how IIS cleans any path that ends in `/..` before the first `?` ([docs/17](17-public-guidance-update.md), section 10). The token may still be necessary to exploit it: block 2b is a precaution. Browsers resolve `..` before sending, so real traffic should not match; `apache-log-hunt.sh` counts it as `dotdot_query`.

**Block 5** also denies `X-Op`, `X-Exe`, `X-Args`, `X-Whoami` and `X-NemesIIS`. Before deploying, check that no application uses these names.

### Lab: Apache 2.4.58 and 2.4.72, reverse proxy + backend, 92 cases

| Configuration | Unexpected outcomes |
|---|---|
| `<If>` file: `ProxyPass`, `ProxyPass nocanon`, `RewriteRule [P]` | 0 / 92 each |
| `mod_rewrite` file: `ProxyPass nocanon`, `RewriteRule [P]` | 0 / 92 each |
| both files, blocks 3 and 4 enabled | 0 / 92 each |
| both files over TLS | 0 / 92 each |
| V4.1 files with `--v41` | 0 / 92 each |
| no filter (control) | 54 / 92 |

Over **HTTP/2** and with **POST** requests, one probe per block (1, 1b, 2, 2b; 5 on HTTP/2 only) got `403` with both files, and `/ok?q=1` passed. Without the filter, `/admin%5C..?x=1` reached the backend unchanged.

Not tested: an IIS backend.

## V4.3.1: block 1c, from 0patch's analysis of Microsoft's fix

The micropatch itself cannot run on the proxy: it changes `nativerd.dll` inside IIS and needs the 0patch agent on Windows. Its article also describes what Microsoft's fix now refuses. Compared with V4.2:

| Shape refused by Microsoft's fix | On the proxy |
|---|---|
| U+201C, U+201D, U+2028, U+2029, U+FF02, U+0085 | already denied everywhere in the request line (block 1) |
| Control character in the path | **new, block 1c**: `%01`-`%1f`, `%7f`. V4.2 denied only NUL, CR and LF. U+0080-U+009F are not denied (see below), except U+0085 (block 1) |
| Segment ending with U+00A0 | **new, block 1c**, only for segments made of dots, spaces and U+00A0. V4.2 let `/a/..%C2%A0/b.aspx` through, unless optional block 3 was on. After a name it is not denied (see below) |
| Segment ending with a dot or a space | dot-only segments: block 1b. Others: counted by the log hunt (`dot_space_end`), not denied: links copied with a final full stop are common |
| 8.3 short name (`progra~1`) | counted by the log hunt (`short_name`), not denied: real files can have such names |
| Empty segment (`//`) | not denied: common in legitimate links |
| URL escaping in error pages (`ErrorFormatter`) | not visible to a proxy |

Block 1c is a **precaution**: no public report read so far says that attacks use them, and Http.sys refuses encoded control characters by default (`AllowRestrictedChars` = 0, [Microsoft](https://learn.microsoft.com/en-US/troubleshoot/developer/webapps/iis/iisadmin-service-inetinfo/httpsys-registry-windows)). Before deploying, check `control_in_path` and `dot_nbsp_segment` with `apache-log-hunt.sh`.

**V4.3 had false positives; V4.3.1 corrects them.** V4.3 also denied these legitimate paths:

| Example | Why it exists |
|---|---|
| `/Report%C3%A2%C2%80%C2%93final.pdf` | a UTF-8 name converted twice: the en dash became three characters, two of them in U+0080-U+009F |
| `/citt%C3%83%C2%A0/map.pdf` | same, for an accented letter: the segment ends with U+00A0 |
| `/Notes%C2%A0/a.pdf` | a no-break space pasted at the end of a folder name |
| `/5%2510%2515.pdf` | the file `5%10%15.pdf`: a literal `%` followed by two digits |

If you deployed V4.3, replace it. Two limits remain: **block 3** denies every U+00A0, so the second and third example too; **block 1** has always denied U+0085, so a name with "Å" converted twice (`%C3%83%C2%85`) gets `403`. U+0085 is one of the characters named in the vulnerability, so it stays: rename the file. `utf8_twice` in `apache-log-hunt.sh` counts such names.

### Lab: Apache 2.4.58 and 2.4.72, reverse proxy + backend, 120 cases

| Configuration | Unexpected outcomes |
|---|---|
| `<If>` file: `ProxyPass`, `ProxyPass nocanon`, `RewriteRule [P]` | 0 / 120 each |
| `mod_rewrite` file: `ProxyPass nocanon`, `RewriteRule [P]` | 0 / 120 each |
| both files, blocks 3 and 4 enabled | 0 / 120 each |
| both files over TLS | 0 / 120 each |
| V4.2 files with `--v42` (2.4.58), V4.1 files with `--v41` (2.4.72) | 0 / 120 each: the 11 new cases pass through, as expected |
| no filter (control) | 65 / 120 |

Repeated on 2026-12-31 with [`run-tests.sh`](../scripts/dev/run-tests.sh), Apache 2.4.58 (distribution package) and 2.4.72 (built from the source of apache.org): 0 / 120 for the `<If>` file (three proxy forms), the `mod_rewrite` file with `ProxyPass nocanon`, both files with blocks 3 and 4, both files over TLS; 65 / 120 for the control. Over HTTP/2, 20 probes for each file (one per block and harmless lookalikes, GET and POST) gave the expected answer. Every request got the same status code on the two versions. Not repeated that day: `mod_rewrite` with `RewriteRule [P]`. The rule files have not changed since V4.3.1.

One probe per shape of block 1c also got `403` over HTTP/2 and with POST. Not tested: an IIS backend, and whether IIS would accept these shapes.

## Optional blocks 3 and 4 in `<If>` form

`nemesiis-v4-global-if.conf` now carries the optional blocks 3 and 4 at the end of the file, **commented out**, with the same logic as the `mod_rewrite` file. Both stay off by default: they trade a small gain in coverage for a higher false-positive risk.

| Block | Matches | Main false-positive risk |
|---|---|---|
| 3 | U+00A0 and Windows-1252 smart quotes `%93`/`%94` (encoded, `%u`, double-encoded, raw) | text pasted from word processors into GET forms |
| 4 | Encoded straight quote (`%22`, `%u0022`, double-encoded) immediately followed by encoded whitespace or `+` | GET search forms that submit "quoted phrases" |

To enable one, remove the `#` from its three lines (`<If ...>`, `Require all denied`, `</If>`), run `httpd -t`, then reload.

Notes:

- `+` is written as `[+]` in block 4: a backslash inside the quoted directive argument is avoided on purpose (see block 1b).
- Both blocks inspect the request line only. POST bodies, where most application traffic carries its data, are not affected, and are not protected either.
- **Block 4 is not SQL injection protection.** Typical SQL injection payloads use single quotes and comment syntax (`'/**/AND`), which block 4 does not match. Vulnerability scanners commonly send payloads that match block 4; check whether any match comes from a real form before enabling it.

### Lab: Apache 2.4.72, reverse proxy + backend

Same lab as the V4.1 section (global include, plus the same file included again in one VirtualHost). The harness has new cases: `%u00a0`, raw U+00A0, raw `\x93`/`\x94`, quote + LF in the query, quote + space in the path, and benign cases that must pass (U+2013 EN DASH encoded and raw, U+2019, a quoted phrase not followed by whitespace, a single quote followed by a space).

| Configuration | Harness flags | Unexpected results |
|---|---|---|
| `<If>` file, blocks 3 and 4 enabled | `--expect-block-optional --expect-block-structural` | 0 / 77, both VirtualHosts |
| `<If>` file as published (3 and 4 off) | none | 0 / 77, both VirtualHosts |
| `mod_rewrite` file, blocks 3 and 4 enabled | `--expect-block-optional --expect-block-structural` | 0 / 77, both VirtualHosts |

### Before enabling them in production

Count matches in the access logs over several weeks, on the request line only, and split them into requests already answered with `403`/`400` and requests that passed. Only the second group would change behaviour: look at its paths and query parameter names. Search-like parameter names (`q`, `search`, `text`) answered with `200` point to legitimate users; paths answered with `404` and known scanner paths point to noise.

[`optional-blocks-log-review.pl`](../scripts/linux/optional-blocks-log-review.pl) does this count, before and after enabling; the full procedure is in [docs/22](22-production-verification.md).

## Deployment sequence

1. Read-only: list loaded includes (`httpd -t -D DUMP_INCLUDES`) and VirtualHosts (`httpd -S`). Note how many times the filter file is already included.
2. Back up every file you will change. Use a suffix that the configuration does not load. With `Include conf.d/*.conf`, a `.bak` next to the file is not loaded; check your own glob first.
3. Add one `Include` of the `<If>` file at server level, before the VirtualHosts it should protect. If an existing filter file is already included per VirtualHost, it can be rewritten in `<If>` form and included once more globally.
4. `httpd -t`. Confirm with `DUMP_INCLUDES` that the count increased by one.
5. Graceful reload in the approved window.
6. From an external, authorized client, test every **public name** that reaches an IIS backend, on both ports 80 and 443:
   - a benign request must reach IIS (check the `Server` header and the IIS log);
   - a test request must get `403` from Apache, with an `AH01630` line in the error log.
   - [`external-block-test.sh`](../scripts/linux/external-block-test.sh) runs these probes for a list of names; [`proxy-rules-verify.sh`](../scripts/linux/proxy-rules-verify.sh) confirms the deployed rules match the published file and are live ([docs/22](22-production-verification.md)).
7. Keep the rollback command ready: copy the backup back, `httpd -t`, graceful reload.

When a large configuration is later split into one file per VirtualHost, keep the global `Include` line in a file that is still loaded.

## Checks when mapping a proxy

- **Not every VirtualHost is live.** A VirtualHost whose public name resolves somewhere else never receives traffic through the proxy. Check DNS before spending effort on it, but protect it anyway.
- **A `403` may come from an existing restriction.** Before reading a `403` as a filter block, check that a benign request to the same VirtualHost succeeds, and look at the error log: denials logged before the change come from something else.
- **Balancers hide backends.** A `BalancerMember` marked as hot standby (`status=+H`) only receives traffic on failover, but it is still a route to that backend.
- **Port-80 VirtualHosts are often forgotten.** Many only redirect to HTTPS; some proxy directly.
- **Confirm the host before reading output.** Run `hostname` together with any inventory command (`Get-WebBinding`, `httpd -S`).
- **An IIS `*:80` binding answers every `Host` header.** When no binding matches, HTTP.sys answers with `Server: Microsoft-HTTPAPI/2.0`.

## References

- [Apache: `<If>` directive](https://httpd.apache.org/docs/2.4/mod/core.html#if)
- [Apache: expressions (ap_expr)](https://httpd.apache.org/docs/2.4/expr.html)
- [Apache: how sections are merged](https://httpd.apache.org/docs/2.4/sections.html#merging)
- [Apache: mod_authz_core, `Require` and `AuthMerging`](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html)
- [Apache: `RewriteOptions`](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html#rewriteoptions)
