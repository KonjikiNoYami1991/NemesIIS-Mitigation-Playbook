# Counts explicit machineKey elements; does NOT print secrets or key hashes.
param([Parameter(Mandatory=$true)][string]$WebRoot)
if(-not (Test-Path -LiteralPath $WebRoot -PathType Container)){throw 'WebRoot not found'}
Write-Warning 'Recursive search may be expensive. Scope WebRoot narrowly.'
$found=@(Get-ChildItem -LiteralPath $WebRoot -Recurse -Filter 'web.config' -File -ErrorAction Continue | Where-Object { Select-String -LiteralPath $_.FullName -Pattern '<machineKey\b' -Quiet -ErrorAction Continue })
Write-Output "Explicit machineKey configuration files: $($found.Count)"
# Deliberately do not print paths: they may disclose sensitive application names.
