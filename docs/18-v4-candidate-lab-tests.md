# V4 candidate: lab test record

> Later versions, TLS and HTTP/2: see [docs/20](20-global-coverage-if.md) (V4.1, V4.2 and V4.3.1 sections). To repeat the current tests: `scripts/dev/run-tests.sh`.

> **Lab results only.** Disposable Apache instances, no real application and no real traffic. These results say nothing about false positives in real applications or about protection against the actual exploit.

## Run 1: local Apache 2.4.58, no backend (41 cases)

| Field | Value |
|---|---|
| Date/time UTC | 2026-12-17T07:56Z |
| Apache | 2.4.58 (distribution package); 2.4.72 tested separately in Run 2 |
| Modules | `mpm_event`, `authz_core`, `rewrite`, `dir` |
| Scope | one loopback VirtualHost with `Include` of the rule file, static DocumentRoot |
| Harness | `scripts/linux/lab-test-nemesiis-rule.py` (raw request lines over a socket) |
| Configurations | (a) `nemesiis-v4-candidate.conf` as shipped; (b) V4 candidate with optional blocks 2 and 3 enabled |

Syntax check (`apache2 -t`) passed for both configurations.

## Results

41 cases: benign requests, each character family in percent-encoded, double-encoded, mixed, `%u`, `%25u` and raw UTF-8 form, cookieless-token cases and higher false-positive characters.

| Configuration | Unexpected outcomes | Notes |
|---|---|---|
| V4 candidate (default) | 0 / 41 | optional cases correctly passed |
| V4 candidate (all blocks) | 0 / 41 | cookieless `..` cases and U+00A0 / `%93` blocked; benign cookieless token, en dash (`%E2%80%93`, also double-encoded), ellipsis and accented letters passed |

Attribution: a `%u2028` escape **in the path** was rejected by Apache core with `400` before mod_rewrite ran (invalid percent-encoding). The same escape in the **query string** reached mod_rewrite and was blocked with `403` by the V4 candidate. The harness reports `400` separately.

Apache's access log records raw high bytes as the literal text `\xNN`; `scripts/linux/apache-log-hunt.sh` matches both forms.

## Run 2: Docker, Apache 2.4.72 reverse proxy + backend (51 cases)

| Field | Value |
|---|---|
| Date/time UTC | 2026-12-17T08:12Z-08:14Z |
| Images | `httpd:2.4.72` (official) for both proxy and backend, on a private Docker network |
| Proxy | two VirtualHosts, each with `Include` of one shared, bind-mounted rule file, then `ProxyPass / http://backend/` |
| Deployment | `scripts/linux/deploy-nemesiis-filter-docker.sh` (dry run, apply, reload, rollback) |
| Added cases | encoded NUL (query, double-encoded), CR/LF in the path, benign CR/LF in the query, benign `%30%31`, Microsoft-style quote + whitespace (optional Block 4), benign quoted value without whitespace |

| Configuration | Unexpected outcomes | Requests that reached the backend |
|---|---|---|
| V4 candidate (default) | 0 / 51 | only benign and optional-block cases |
| V4 candidate (all blocks) | 0 / 51 | only benign cases |

Attribution details observed in this run:

- `%00` in the **path** returned `404`, but the backend never received it: Apache core rejected it before mod_rewrite. The harness now tests NUL in the query string, where the rule applies.
- `ProxyPass` canonicalised dot segments before proxying (`/(S(abc))/x/..?a=b` reached the backend as `/(S(abc))/?a=b`); `/.../` was passed unchanged.
- Deployment script: a syntactically broken file was rejected at pre-validation with the live file unchanged; a target outside any bind mount and a backup directory inside the include tree were refused; the in-place replacement kept the inode; rollback restored the previous bytes.
- Throughput (`ab`, 4000 requests, concurrency 20, three runs): V4 about 8,800-10,500 req/s on the lab host; differences between runs were within noise.

## Not tested

- A real deployment image and configuration, HTTP/2, TLS.
- Interaction with existing `RewriteRule`, `ProxyPass` and access restrictions in real VirtualHosts.
- Real application workflows and false-positive rates (especially typographic quotes in query strings).
- Request headers and bodies (not inspected by design).
- Any IIS backend behaviour (the lab backend was Apache).
- The PowerShell scripts (no Windows host available in the lab).

## Before any deployment

Follow [docs/16](16-rule-review-checklist.md): byte comparison with what is deployed, include chain, backups and rollback, staging tests with real application paths, UTC log correlation, and explicit change approval.
