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
10. **A filter can deny legitimate names.** V4.3 blocked file names converted twice to UTF-8; V4.3.1 corrected it. Search past logs before each new rule, and keep harmless lookalikes in the tests ([docs/20](20-global-coverage-if.md)).
11. **A valid syntax does not mean a working pattern.** In a quoted Apache directive `"\\"` becomes one backslash, and part of a pattern can stop matching while `httpd -t` says `Syntax OK`. Write `\x5c`, and test every form.
12. **The log hunt must know every shape that the filter denies.** On December 31, 2026 the tests showed that it did not count encoded NUL and line breaks, nor cookieless tokens with encoded parentheses. `run-tests.sh` now compares the two.
13. **Malware copies genuine names, and uses genuine programs.** Look at the path that runs, the parent process and the date, not only at the name or the signature.
14. **Replacing the whole rule file loses local changes.** Compare first: local rules and enabled optional blocks must be carried over.
