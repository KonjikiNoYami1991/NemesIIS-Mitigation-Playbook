# Rule review checklist

Use this list for any filter generation before and after deployment.

- [ ] Confirm the active file bytes match the reviewed copy in `apache/` (comments may differ).
- [ ] Confirm the loaded include chain and VirtualHost coverage (`httpd -S`, `-t -D DUMP_INCLUDES`).
- [ ] Verify Apache modules and syntax in the running environment.
- [ ] Check whether any request routes bypass Apache.
- [ ] Run controlled benign and encoded-pattern tests, logging timestamps in UTC.
- [ ] Attribute each response to Apache, IIS or another layer.
- [ ] Check backend logs for requests expected to be blocked upstream.
- [ ] Run `apache-log-hunt.sh` on past logs: review every "blocked by" match that was answered `2xx`/`3xx`.
- [ ] Carry over local rules and enabled optional blocks from the deployed file.
- [ ] Check false positives on legitimate application paths and parameters.
- [ ] Record any untested encoding/normalization variants.
- [ ] Obtain change approval, backup and rollback plan before any deployment.
- [ ] Review current vendor advisories and supported patch options.
- [ ] Compare coverage with [docs/17-public-guidance-update.md](17-public-guidance-update.md).
- [ ] If an older filter is already deployed, byte-compare it with the reviewed copy and decide whether it is superseded.

**Status: unchecked until evidence is recorded for this exact configuration.**
