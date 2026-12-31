# Operator checklist

1. Confirm vendor advisory and patch/support status. On supported Windows, install the updates and restart the whole server.
2. Inventory IIS sites, pools, routes, and any bypass paths.
3. Capture a configuration backup and approved rollback procedure.
4. Design and independently review candidate filtering; never assume it is complete.
5. Run syntax validation; test in staging before a controlled change.
6. Test both malicious-pattern classes and ordinary application behavior from an external client.
7. Correlate proxy and backend logs in UTC and attribute status codes correctly.
8. Run targeted read-only compromise checks; record permissions failures and incomplete coverage.
9. Review explicit machine keys without exposing values; coordinate any change with application owners.
10. Record residual risk, monitoring plan, and vendor remediation path.
