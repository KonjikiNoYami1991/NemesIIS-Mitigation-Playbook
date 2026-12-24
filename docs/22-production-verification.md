# Verifying a deployed proxy and enabling the optional blocks

> **Read-only** except where marked. This document follows a deployment of the V4.1 to V4.3.1 `<If>` rules ([docs/20](20-global-coverage-if.md)) and answers three questions: *are the rules running as published?*, *is every public name protected?*, *can the optional blocks 3 and 4 be enabled safely?*
>
> The three scripts below print client addresses, host names, paths and query strings from your environment. Read their output locally; never paste it into tickets, chats or repositories ([docs/14](14-privacy-review.md)).

## 1. Are the deployed rules the published ones?

[`scripts/linux/proxy-rules-verify.sh`](../scripts/linux/proxy-rules-verify.sh) compares the deployed rule file with [`apache/nemesiis-v4-global-if.conf`](../apache/nemesiis-v4-global-if.conf) and checks the running server:

```bash
scripts/linux/proxy-rules-verify.sh --rules /path/to/deployed/rules.conf \
  --container PROXY_CONTAINER --error-log /path/to/error.log --log-tz Europe/Berlin
```

[`apache-analyze.sh`](../scripts/linux/apache-analyze.sh) gives a quicker overview first: it finds Apache by itself, reports the rule version and writes a profile with every name for section 2. All these checks can also run without saving a script: [docs/23](23-run-without-download.md).

Use `--httpd "apachectl"` (or the full command) instead of `--container` on a host install.

| Check | Passes when |
|---|---|
| 1. Fingerprints | Every published `<If>` expression is present, byte for byte after trimming indentation. Optional blocks that are absent are reported as "not deployed (optional)", not as failures. Duplicates are warnings. Local rules (any other `<If>`) are counted, not shown. |
| 2. Structure | `<If>` and `</If>` are balanced and the first directive in each section is `Require all denied`. |
| 3. Loaded | `httpd -t -D DUMP_INCLUDES` lists the file, and `httpd -t` says `Syntax OK`. |
| 4. Live | The last graceful reload or start (`AH00493`/`AH00094` in the error log) is **newer** than the rule file. A file changed after the last reload is not running yet. |

The script exits with `1` on any failure. Times in Apache's error log are local to the server: pass `--log-tz` when the server is not on UTC, otherwise check 4 compares the wrong times.

## 2. Is every public name protected?

[`scripts/linux/external-block-test.sh`](../scripts/linux/external-block-test.sh) runs from an **external, authorized** client and sends, per host, a benign request, one probe per block and two benign lookalikes:

```bash
scripts/linux/external-block-test.sh -f hosts.txt
scripts/linux/external-block-test.sh --optional 3,4 www.example.com
scripts/linux/external-block-test.sh --authorized --profile proxy.json          # from apache-analyze.sh
scripts/linux/external-block-test.sh --filter-version 4.1 www.example.com       # deployed rules: 4.1 or 4.2
scripts/linux/external-block-test.sh --scheme http --connect 127.0.0.1:8080 a.example.com   # lab
```

| Verdict | Meaning | What to do |
|---|---|---|
| PROTECTED | every required probe got `403`, benign lookalikes did not | nothing |
| NOT PROTECTED | at least one probe passed | check that the name really goes through the proxy and the `Include` covers its VirtualHost |
| FALSE POSITIVE | a benign lookalike (`"via"`, an en dash) got `403` while the normal page did not | find the rule that matched in the error log (`AH01630`) |
| UNCLEAR | the normal page itself gets `403`: the site answers `403` to everyone from this client | not a false positive; test from an allowed address if needed |
| REDIRECT | the normal page redirects and some probe passed | test the final host too |
| NO ANSWER | no answer | DNS, firewall or the host is down |

Lessons from real runs:

- **Check who answers.** A `403` can come from a WAF, CDN or a load balancer in front of Apache, and a name can resolve to a server that is not behind the proxy at all (the `Server` header and the proxy's own access log tell). Only the proxy's access log, with the `AH01630` line in its error log, proves that the rule did the blocking.
- `curl --path-as-is` is required: without it curl resolves `/x/.../` and `..` segments itself and the probe never reaches the server as written.
- Test both `http` and `https` when both ports are published: they are often different VirtualHosts.

## 3. Optional blocks 3 and 4: before and after

Blocks 3 (non-breaking space and cp1252 quotes) and 4 (quote followed by whitespace) are disabled by default because they can match legitimate input. [`scripts/linux/optional-blocks-log-review.pl`](../scripts/linux/optional-blocks-log-review.pl) reads Apache `common`/`combined` access logs (`.gz` too) and uses the same patterns as the rule file.

**Before** enabling them, on several weeks of logs:

```bash
perl scripts/linux/optional-blocks-log-review.pl pre --top 15 /path/to/logs/*access*.log*
```

For each block it splits the matching requests into those already answered `403`/`400` (enabling the block changes nothing for them) and those that **passed**, which would become new blocks. For the second group it shows whether the pattern is in the path or the query, status codes, log files, query parameter names and paths.

**After** enabling them (marked: this step changes configuration; back up, `httpd -t`, graceful reload, then run section 1 and 2 again), use the activation time as written in the access log:

```bash
perl scripts/linux/optional-blocks-log-review.pl post --since3 "YYYY-MM-DD HH:MM:SS" \
  --since4 "YYYY-MM-DD HH:MM:SS" /path/to/logs/*access*.log
```

It lists the requests answered `403` that match each block, by client. A client that also has several successful requests is flagged as a **possible real user**: look at it first. Your own scanners and monitoring also "browse normally": exclude them by hand.

What the reviews showed in practice:

- Block 3 rarely matches anything: non-breaking spaces and raw cp1252 quotes almost never appear in request lines. It is usually safe to enable.
- Block 4 matches are mostly scanners (XSS probes such as `" onmouseover=`), including your own vulnerability scanners: identify them before counting "real" users.
- **Block 4 is not an SQL-injection filter.** It does not cover single quotes, comments (`/**/`) or keywords. If the review shows SQL-injection attempts against an application parameter, report the endpoint to whoever maintains the application: the fix belongs there (parameterized queries, input validation), not in the proxy.
- A parameter that legitimately carries a quoted phrase followed by a space (search boxes) will be blocked by block 4. If the "pre" review shows such a parameter answered `200` to many different clients, keep block 4 off or exclude that path locally.
- **Response sizes in the access log are after compression.** Two identical pages can show very different sizes depending on the client's `Accept-Encoding`: do not use `%b` to decide whether a response was an error page.
- Only the request line is inspected. POST bodies are neither logged nor filtered.

## Rollback

Copy the backup of the rule file back, `httpd -t`, graceful reload, then run section 1: check 4 must show the reload newer than the file.
