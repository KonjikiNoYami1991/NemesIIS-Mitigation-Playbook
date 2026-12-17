# Scope and evidence standard

This is a compensating-control and investigation guide, not a remediation advisory. Determine applicability from current vendor advisories and asset inventory. Distinguish:
1. **Exposure:** whether an IIS endpoint is reachable directly or through a proxy.
2. **Mitigation:** whether a tested request pattern is stopped at the intended boundary.
3. **Compromise:** whether forensic evidence indicates successful exploitation.

A 403 response alone does not identify which component blocked a request. An empty search result does not prove an uncompromised system. Missing logs and denied filesystem access limit conclusions.

Use change control, backups, maintenance windows where needed, and vendor-supported fixes as the primary remediation route.
