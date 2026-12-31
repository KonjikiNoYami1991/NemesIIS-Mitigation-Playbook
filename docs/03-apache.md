# Apache temporary mitigation approach

A front-end Apache HTTP Server may implement compensating request filtering using `<If>` sections, `mod_rewrite` or a WAF. This repository publishes two equivalent files: [`nemesiis-v4-global-if.conf`](../apache/nemesiis-v4-global-if.conf), recommended, included once at server level, and [`nemesiis-v4-candidate.conf`](../apache/nemesiis-v4-candidate.conf) for `mod_rewrite`. Design, side effects and lab results: [docs/20](20-global-coverage-if.md).

**Do not paste a regular expression into production without a review, not even one from this repository.** Correct matching depends on Apache request variables, normalization order, proxy configuration, encoding, and the application's behavior.

Suggested safe change sequence:
1. Inventory every relevant VirtualHost and proxy route.
2. Choose the file and the blocks ([docs/19](19-docker-deployment.md), "Choosing the blocks"), and search past logs for legitimate requests that they would deny (`apache-log-hunt.sh`).
3. Save an independent backup and record a rollback procedure.
4. Test syntax with `httpd -t` (or the actual executable in the container).
5. Validate benign requests and controlled malicious-pattern test cases in staging.
6. Apply via controlled change management and verify logs on both proxy and IIS.
7. Monitor false positives and newly published bypasses.

Do not infer coverage for backend routes that bypass Apache. Never present an adapted Apache rule as an official Microsoft patch.
