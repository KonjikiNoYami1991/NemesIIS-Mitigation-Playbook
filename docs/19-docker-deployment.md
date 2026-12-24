# Deploying the filter to an Apache reverse proxy in Docker

> **EXPERIMENTAL COMPENSATING MITIGATION, NOT A FIX.** Deploy only with change approval, on systems you administer, after staging tests. Paths and names below are generic examples.

## Assumptions

- Apache runs in a container (official `httpd` image or a Debian/Ubuntu `apache2` image).
- The rule file lives on the host and is **bind-mounted** into the container (directly or through its directory).
- Each protected VirtualHost contains an `Include` of that single shared file. `mod_rewrite` rules are not inherited by VirtualHosts, so `RewriteEngine On` is inside the file and the `Include` must be repeated in every VirtualHost. To cover every VirtualHost with a single server-level `Include`, see the `<If>` form in [docs/20](20-global-coverage-if.md).
- The `Include` sits **before** any other `RewriteRule` of the VirtualHost that could end processing (`[L]`, `[P]`, `[END]`). With `ProxyPass`, mod_rewrite runs first, so the `[F]` stops the request before it is proxied.

## Procedure

The script replaces the **whole** file. When you update a filter already in production, first carry over your local rules and any optional block you had enabled: the diff in step 1 shows them.

Script: [`scripts/linux/deploy-nemesiis-filter-docker.sh`](../scripts/linux/deploy-nemesiis-filter-docker.sh).

```bash
# 1. Dry run: changes nothing
sudo ./deploy-nemesiis-filter-docker.sh -c apache-proxy -t /opt/example/apache/filters/nemesiis.conf -n ./nemesiis-v4-candidate.conf
# 2. Apply without reload (backup + in-place replace + syntax check, auto-restore on failure)
sudo ./deploy-nemesiis-filter-docker.sh -c apache-proxy -t /opt/example/apache/filters/nemesiis.conf -n ./nemesiis-v4-candidate.conf --apply
# 3. Apply and graceful reload, inside the approved window
sudo ./deploy-nemesiis-filter-docker.sh -c apache-proxy -t /opt/example/apache/filters/nemesiis.conf -n ./nemesiis-v4-candidate.conf --apply --reload
# Rollback (the exact command is printed after every apply)
sudo ./deploy-nemesiis-filter-docker.sh -c apache-proxy -t /opt/example/apache/filters/nemesiis.conf --rollback /var/backups/nemesiis/nemesiis.conf.<UTC>.bak --reload
```

What the script checks, in order:

1. container running; `httpd` or `apache2ctl` available; Apache version;
2. the host file is inside a bind mount of the container, and its path inside the container;
3. the file appears in `-t -D DUMP_INCLUDES` of the **running** configuration (the count is normally one per VirtualHost);
4. SHA-256 of live and new file, and a unified diff (use this to byte-compare a filter already in production);
5. **pre-validation** of the new file in a throwaway container started from the same image with `--volumes-from` and `--network none`: the live configuration is not touched;
6. with `--apply`: backup **outside** the include directory (default `/var/backups/nemesiis`), replacement **in place** (same inode, owner and mode, so single-file bind mounts keep working), `-t` in the running container, automatic restore if it fails;
7. with `--reload`: `graceful`, container health check, error lines from the container log since the reload, rollback command.

Limits: the pre-validation container does not receive the original container's environment variables; a configuration that depends on `${VAR}` may fail pre-validation while being valid in production (the script then stops without changes). Configuration baked into the image (not mounted) is not handled.

## Choosing the blocks

| Block | Default | Enable when |
|---|---|---|
| 1. Vendor Unicode characters, all encodings, NUL, CR/LF in the path | on | always, after staging tests |
| 2. Cookieless token + dot segments (V4.1: raw and encoded) | on | always; first check that no legitimate request matches it (docs/20, "V4.1") |
| 1c. Control characters in the path, dot-only segments with U+00A0 (V4.3.1) | on | always; first check `control_in_path` and `dot_nbsp_segment` in the log hunt (docs/20, "V4.3.1") |
| 2b. Path ending in `..` right before `?`, without a token (V4.2) | on | always; first check `dotdot_query` in the log hunt (docs/20, "V4.2") |
| 5. Command headers `X-C`, `X-Cmd`, `X-NT`, `X-Marker`, and since V4.2 `X-Op`, `X-Exe`, `X-Args`, `X-Whoami`, `X-NemesIIS` | on | always; first check that no application uses these names |
| 3. U+00A0, Windows-1252 `%93`/`%94` | off | logs show no legitimate occurrences |
| 4. Encoded straight quote followed by whitespace | off | no search form or application path submits quoted phrases, or the block is scoped to specific paths |

Uncomment both the `RewriteCond` and the `RewriteRule` lines of an optional block (`mod_rewrite` file), or the three lines of its `<If>` section (`<If>` file). Run the log hunt over at least several weeks of traffic first.

## Validation after deployment

From an external, authorized client:

```bash
python3 -I lab-test-nemesiis-rule.py --authorized --tls --host <public address> --port 443 --host-header <vhost name>
```

Then correlate, for the printed UTC window, the proxy access log (`403` lines) and the IIS logs (no entries for blocked cases). The `Server` header is printed as a hint only: proxied responses usually carry the backend's header. Repeat for at least one VirtualHost per backend server, and run ordinary application workflows.

## Observations from the Docker lab (Apache 2.4.72)

- Requests blocked by the filter never reached the backend container (checked in the backend's access log).
- `%00` in the **path** is rejected by Apache core with `404` before mod_rewrite; the request is not proxied. A status code alone would have suggested the opposite.
- `%u2028` in the **path** is rejected by Apache core with `400`.
- `ProxyPass` canonicalised `/(S(abc))/x/..?a=b` to `/(S(abc))/?a=b` before proxying, while `/.../` was passed unchanged. This changes what IIS receives; it is **not** claimed as a protection.
- No measurable throughput cost in a simple `ab` run (differences within run-to-run noise).

See [docs/18](18-v4-candidate-lab-tests.md) for the full result table.
