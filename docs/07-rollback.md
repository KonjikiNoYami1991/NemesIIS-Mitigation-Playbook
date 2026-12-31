# Rollback and residual risk

Before deploying a proxy rule: record original file, checksum, change time, Apache/container version, affected VirtualHosts, and approved restoration command. Validate restored syntax before controlled reload. Do not perform automatic reloads during investigation.

Steps for a host install: copy the backup back, `httpd -t`, graceful reload, then verify ([docs/22](22-production-verification.md)). In Docker, use `--rollback` of the deployment script ([docs/19](19-docker-deployment.md)). A rollback to an older version must also restore your local rules and the optional blocks that were enabled.

Residual risks include unpatched legacy systems, direct-to-IIS access, bypasses not covered by a filter, shared ASP.NET keys, incomplete file scans, and missing historic process auditing. Document findings as **observed**, **not observed within scope**, or **not tested**.
