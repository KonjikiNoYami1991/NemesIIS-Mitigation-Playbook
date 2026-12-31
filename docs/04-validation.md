# Validation and attribution

- Run controlled tests from an independent Linux client against authorized endpoints.
- Record timestamp in **UTC**, method, URL encoding, status, and response headers.
- Correlate proxy access/error logs and IIS logs using clock offsets and request identity.
- Confirm whether the proxy or IIS generated the response. `403` alone is insufficient.
- Check that blocked test requests did **not** reach IIS in the relevant time interval; missing log entries are only supporting evidence if logging and timing are reliable.
- Repeat representative normal requests to detect application breakage.
- Record test scope and gaps, including normalization or encoding cases not covered.

Tools: [`external-block-test.sh`](../scripts/linux/external-block-test.sh) for a verdict per name, [`lab-test-nemesiis-rule.py`](../scripts/linux/lab-test-nemesiis-rule.py) for all 120 cases, [`proxy-rules-verify.sh`](../scripts/linux/proxy-rules-verify.sh) for the rules that are loaded. See [docs/22](22-production-verification.md).

A `404.11` from IIS may indicate IIS request filtering handled a request that traversed the proxy; it is not proof that Apache blocked it.
