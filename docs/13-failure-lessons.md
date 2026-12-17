# Troubleshooting lessons

1. **Syntax matters.** Long PowerShell one-liners are easy to break (a single mismatched brace stops parsing). Revalidate scripts with a parser and test in a safe environment before use.
2. **Broad scans can be costly.** Recursive searches over system or application trees can run for a very long time. Use explicit roots, time bounds, file filters, off-peak execution, and stop conditions.
3. **A status code is not an attribution.** A 403 could come from Apache or IIS; an IIS 404.11 can show the proxy forwarded a request.
4. **A rule on disk is not necessarily loaded.** Check include chains and the active process configuration.
5. **Test timestamps matter.** UTC and local time differences can invalidate naive log comparisons.
6. **A negative search has a scope.** Disabled process auditing, inaccessible files, missing logs, and incomplete scans limit conclusions.
7. **Shared machine keys are an architectural risk, not proof of theft.** Avoid uncoordinated key rotation.
8. **Legacy service continuity matters.** Use read-only triage first, then backups, syntax checks, explicit approval, controlled reload, and rollback.
9. **Protect repository metadata.** Git author/committer fields can leak enterprise identities even when files are sanitized. Use an appropriate GitHub noreply address and inspect commit history before publishing.
