#!/usr/bin/env bash
# Read-only checks on an authorized Apache host/container. No reload.
set -euo pipefail
if command -v apachectl >/dev/null 2>&1; then
  apachectl -v
  apachectl -M
  apachectl -t
elif command -v httpd >/dev/null 2>&1; then
  httpd -v
  httpd -M
  httpd -t
else
  echo 'Apache executable not found in this environment' >&2; exit 2
fi
# Output may reveal installed modules and configuration details: do not commit raw output.
