#!/usr/bin/env bash
# Read-only syntax check for Apache HTTP Server in the current environment.
set -euo pipefail
if command -v apachectl >/dev/null 2>&1; then apachectl -t
elif command -v httpd >/dev/null 2>&1; then httpd -t
else echo 'Apache executable not found; run inside the correct container or host' >&2; exit 2; fi
