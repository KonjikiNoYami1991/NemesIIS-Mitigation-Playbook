# Experimental validation matrix

Run only against systems you own or administer. Avoid broad fuzzing against production.

| Test class | Expected evidence | Important caveat |
|---|---|---|
| Ordinary application request | Baseline response unchanged | Repeat before and after change |
| Unicode separator / quote cases from current vendor guidance | Candidate request blocked at intended layer | No universal pattern list is guaranteed |
| URL-encoded and selected double-encoded variants | Proxy logs show explicit decision | Decoder order varies |
| Dot-only segments, control characters in the path (blocks 1b, 1c) | `403` from Apache | Lookalikes such as `/file.tar.gz` and `/citt%C3%A0/` must pass |
| Cookieless token + `..`, path ending in `..` before `?` (blocks 2, 2b) | `403` from Apache | A token without `..` must pass |
| Command headers (block 5) | `403` from Apache | Not visible in the default access log |
| IIS request filtering response | IIS log and substatus | `404.11` is not an Apache block |
| Proxy-generated 403 | Proxy log entry with matching UTC timestamp | Status alone cannot attribute origin |
| Internal direct-to-IIS request | Identify bypass paths | Apache mitigation does not protect bypass |

The harness [`lab-test-nemesiis-rule.py`](../scripts/linux/lab-test-nemesiis-rule.py) covers the filter classes with 120 cases, harmless lookalikes included.

Record test time in UTC, HTTP method, exact test category, observed status, which layer produced it, IIS evidence, and confidence level. Do not commit raw URLs or logs containing internal details.
