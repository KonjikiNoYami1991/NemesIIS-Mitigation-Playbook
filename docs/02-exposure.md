# Exposure assessment (read-only)

1. Inventory IIS sites, bindings, application pools, and physical paths.
2. Identify public-facing reverse proxies, their virtual hosts, and backend routes.
3. Review internal paths that may bypass the proxy; a proxy filter does not cover them.
4. Review existing IP restrictions without changing them.
5. Test reachability from a controlled external client, not only from inside the network.

On Windows PowerShell with IIS administration module installed:

```powershell
Import-Module WebAdministration; Get-Website | Select-Object Name,State,PhysicalPath; Get-WebBinding | Select-Object protocol,bindingInformation; & "$env:windir\System32\inetsrv\appcmd.exe" list wp
```

Output may contain sensitive infrastructure information: do not commit it to a repository. Missing module, permissions, or command failures must be recorded, not interpreted as a negative finding.
