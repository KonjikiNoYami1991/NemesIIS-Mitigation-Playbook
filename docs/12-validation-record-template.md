# Test record template (copy per test)

| Field | Value |
|---|---|
| Test identifier | `<random non-identifying ID>` |
| Date/time UTC | `<YYYY-MM-DDTHH:MM:SSZ>` |
| Change/revision | `<filter version and optional blocks, for example V4.3.1 + 3>` |
| Client position | `<external / internal>` |
| Route type | `<proxy / direct backend>` |
| Request class | `<benign / Unicode separator / Unicode quote / encoded / double-encoded / dot-only segment / control character / cookieless + dot-dot / dot-dot before query / command header>` |
| Expected layer | `<Apache / IIS / application>` |
| HTTP status | `<status>` |
| Proxy log evidence | `<yes/no/unknown>` |
| Backend log evidence | `<yes/no/unknown>` |
| Timing/logging limitations | `<notes>` |
| Application regression check | `<pass/fail/not tested>` |
| Interpretation | `<observed / not observed within scope / inconclusive>` |

Never commit raw request URLs, IPs, hostnames, session cookies, tokens, real log lines, or configuration snippets from production.
