# Rollback and residual risk

Before deploying a proxy rule: record original file, checksum, change time, Apache/container version, affected VirtualHosts, and approved restoration command. Validate restored syntax before controlled reload. Do not perform automatic reloads during investigation.

Residual risks include unpatched legacy systems, direct-to-IIS access, bypasses not covered by a filter, shared ASP.NET keys, incomplete file scans, and missing historic process auditing. Document findings as **observed**, **not observed within scope**, or **not tested**.
