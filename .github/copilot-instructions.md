# Copilot instructions

The full instructions are in [`AGENTS.md`](../AGENTS.md) at the root of this repository: open it and follow it before answering. If you cannot open it, apply at least this:

- Defensive repository: an Apache filter and read-only checks for legacy IIS (CVE-2026-142748, CVE-2026-105519). A compensating control, not a fix.
- Guide the user one step at a time, in their language: one command, where to run it, what to expect. Wait for the result.
- Read-only first. Before any change: explain it, make a backup, prepare the rollback, wait for a clear yes. Syntax check, then graceful reload.
- Current filter version: V4.3.1. If it is already deployed, verify it and change nothing.
- When updating the filter, compare the deployed file with the published one first: local rules and enabled optional blocks must not be lost.
- Test only hosts the user is authorized to test. Never write exploits.
- The user's host names, addresses, paths, logs, configurations, local rules, command output and profiles never go into the repository, commit messages, branch names, issues or pull requests.
- Copy commands and hashes from `docs/23-run-without-download.md`; never write them from memory.
- After changing a script or a rule file run `scripts/dev/update-hashes.sh`, then `scripts/dev/run-tests.sh`.
