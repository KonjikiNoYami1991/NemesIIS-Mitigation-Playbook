# End-to-end investigation and mitigation workflow

> **EXPERIMENTAL / UNVALIDATED. Compensating mitigation, not a security fix.** All commands require independent testing and change approval. This is a generic workflow, not a forensic procedure.

## 1. Inventory and scope
- Identify legacy Windows/IIS instances and systems that do not run IIS. Do not assume all Windows web-facing assets are IIS.
- Record OS version, IIS/.NET versions, installed hotfixes, reboot-pending status, site states, bindings, pools, and physical paths.
- Inventory Apache reverse-proxy VirtualHosts, backend routes, access restrictions and firewall controls.
- Explicitly identify internal paths bypassing Apache; compensating filtering cannot protect bypass traffic.
- Keep an asset-to-VirtualHost coverage matrix. Never claim coverage merely from a configuration file existing on disk.

## 2. Advisory review and threat model
- Separate the vulnerability, vendor patch availability, temporary WAF/proxy mitigation, and exploitation indicators.
- Review vendor advisories before deployment. Treat reported Unicode and encoding pattern classes as *test candidates*, not a universal exploit signature.
- Consider ASP.NET machine-key theft and persistence as separate investigation tracks.

## 3. Apache change management
1. Inspect the *loaded* configuration, module availability and actual include chain.
2. Back up current files outside the active include tree. Record checksums and approved rollback commands.
3. Draft a rule for an isolated test environment. Do not copy real VirtualHosts, domains, IPs or paths into this repository.
4. Validate syntax (`apachectl -t` or `httpd -t` in the correct container).
5. Test benign and controlled malicious-pattern requests against the intended virtual host.
6. Apply a controlled reload only after authorization; validate the process/container is healthy.
7. Record what was tested, when (UTC), and which backend, if any, received the request.
8. Repeat tests after every change; do not treat a previous successful test as evidence for a revised rule.

### Iterating the rule
- If test requests reach IIS and get a request-filtering status (`404.11`), the proxy rule did not match them: revise it.
- Re-test every character family and encoding after each revision (see the test harness).
- Keep the rule file in production byte-comparable with a reviewed copy, so that claims about coverage refer to known content.

## 4. Independent validation
- Use a controlled external Linux test client and explicit UTC timestamps.
- Capture HTTP status and response headers, then correlate Apache access/error logs and IIS logs.
- A 403 does **not** prove Apache blocked the request. An IIS 404.11 suggests IIS request filtering was involved.
- A missing IIS log entry supports proxy blocking only if time window, clock offsets, logging coverage, and request identification are reliable.
- Repeat normal application workflows to detect false positives and business impact.

## 5. Local compromise triage
- Review running processes, IIS worker process-to-pool mapping, services, scheduled tasks and network connections.
- Inspect current vendor indicators for suspicious process names and web-shell artifacts; do not classify on names/extensions alone.
- Scope filesystem scans to known application roots and time windows. Broad recursive scans may cause excessive production I/O and can be interrupted safely without restarting IIS.
- Distinguish 'not found', 'not searched', and 'search incomplete due to access errors'.
- Review endpoint security service state, but do not equate running services with a clean host.
- Review Windows process creation auditing; if disabled, historical reconstruction is limited.

## 6. ASP.NET machineKey review
- Count explicit `machineKey` entries without printing secrets.
- Determine whether configurations are shared across applications, including test/production, using a controlled local comparison that does not export key material.
- Assess file ACLs and application dependencies before considering rotation.
- Never rotate keys or change ACLs without application-owner coordination and rollback planning.

## 7. Network interpretation
- Associate connections with PID and IIS application pool, and verify remote service ownership and destination port.
- A connection to a database-hosting system may be legitimate; a nonstandard port must still be confirmed against the service configuration.
- PID values can change between snapshots; avoid inferring persistence from a stale PID.

## 8. Conclusions and residual risk
- Record positive observations, negative observations within a bounded scope, and unresolved gaps separately.
- No observed indicators in a partial triage does not exclude compromise.
- Compensating Apache filtering is temporary and cannot replace vendor patches, supported platforms, endpoint monitoring, or protection of direct backend access.
