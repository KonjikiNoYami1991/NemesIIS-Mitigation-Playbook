# ASP.NET machineKey review

Find explicit `<machineKey>` entries in relevant `web.config` files, without printing key material. Review whether applications share the same keys and whether sharing is necessary for their authentication architecture.

**Privacy rule:** do not commit key values, key hashes, configuration files, or sensitive paths. A hash comparison can help detect duplicates locally but is not evidence of theft. An absent explicit key does not exclude keys supplied by other mechanisms.

When to rotate, and why rotation is not enough on a server that cannot be patched: [docs/17](17-public-guidance-update.md), section 6. Count explicit keys with [`ReadOnly-MachineKeyInventory.ps1`](../scripts/windows/ReadOnly-MachineKeyInventory.ps1).

Any rotation or permissions change may invalidate sessions or break legacy integrations. Coordinate with application owners, take backups, and test before changing anything.
