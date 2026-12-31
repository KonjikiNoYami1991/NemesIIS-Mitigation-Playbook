# Targeted scan ONLY: explicit root and date required. No deletion, no key contents.
param([Parameter(Mandatory=$true)][string]$WebRoot,[Parameter(Mandatory=$true)][datetime]$Since)
if(-not (Test-Path -LiteralPath $WebRoot -PathType Container)){throw 'WebRoot not found'}
Write-Warning 'Recursive enumeration may cause significant disk I/O. Run off peak and stop with Ctrl+C if necessary.'
$names=@('iis.exe','iisadmin.exe','iisadmin.exe.exe','sihosts.exe','dll.exe')
# Web shell names published in December 2026 (docs/17), reported whatever their date.
$shells='^(default_jsbg\.ashx|win_upd\.aspx|sh\.aspx|nx\.aspx|nmx\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|webshell\.asp|zz_probe\.txt)$'
Get-ChildItem -LiteralPath $WebRoot -Recurse -File -Force -ErrorAction Continue | Where-Object { ($names -contains $_.Name) -or $_.Name -match $shells -or (($_.Extension -in @('.aspx','.ashx','.asmx')) -and ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since)) } | Select-Object FullName,CreationTime,LastWriteTime,Length
# Matching extensions and dates are review candidates, not proof of web shells.
