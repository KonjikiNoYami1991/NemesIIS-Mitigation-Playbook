#!/usr/bin/env bash
# Read-only retrospective hunt in Apache access logs for NemesIIS-related request patterns.
# Usage: apache-log-hunt.sh [--summary] LOGFILE [LOGFILE ...]   (.gz files are read with zcat)
#
# A match is an ATTEMPT CANDIDATE, not proof of exploitation or of code execution.
# A missing match does not prove absence: logs may be rotated, incomplete, or record
# the request line in a different (decoded) form. Matching lines contain client
# addresses and URLs: review them locally and NEVER commit the output.
set -euo pipefail

summary=0
if [[ "${1:-}" == "--summary" ]]; then summary=1; shift; fi
if [[ $# -lt 1 ]]; then echo "Usage: $0 [--summary] LOGFILE [LOGFILE ...]" >&2; exit 2; fi

# Pattern families (case-insensitive, PCRE). Kept aligned with apache/nemesiis-v4-candidate.conf.
declare -A P
P[unicode_e2_80]='%(25)?e2%(25)?80%(25)?(8[0-9ab]|9[cd]|a[89f])'
P[unicode_other]='%(25)?(e2%(25)?81%(25)?9f|e1%(25)?9a%(25)?80|e3%(25)?80%(25)?80|c2%(25)?85|ef%(25)?bc%(25)?(8[29c]|9[0-9]))'
P[percent_u]='%(25)?u(0085|1680|200[0-9ab]|201[cd]|202[89f]|205f|3000|ff0[29c]|ff1[0-9])'
P[raw_utf8]='(\xe2\x80[\x80-\x8b\x9c\x9d\xa8\xa9\xaf]|\xe2\x81\x9f|\xe1\x9a\x80|\xe3\x80\x80|\xc2\x85|\xef\xbc[\x82\x89\x8c\x90-\x99])'
# Apache's access log escapes non-printable/high bytes as literal "\xNN" text:
P[raw_utf8_logged]='\\x(e2\\x80\\x(8[0-9ab]|9[cd]|a[89f])|e2\\x81\\x9f|e1\\x9a\\x80|e3\\x80\\x80|c2\\x85|ef\\xbc\\x(8[29c]|9[0-9]))'
P[cookieless_token]='/\([A-Z]\([^)\s]*\)\)/'
P[cookieless_dotdot]='/\([A-Z]\([^)\s]*\)\)/[^\s?]*(/\.{2,}(/|\?|\s|")|\.{2,}(%20|\+)/)'
P[winsxs_aspx]='winsxs[^\s"]*\.aspx'
# User agent reported by Field Effect (needs a log format that records User-Agent, e.g. combined):
P[ua_nemesiis_go]='nemesiis-go'

reader() { case "$1" in *.gz) zcat -- "$1" ;; *) cat -- "$1" ;; esac; }

for f in "$@"; do
  [[ -r "$f" ]] || { echo "WARN: cannot read $f (recorded as NOT SEARCHED)" >&2; continue; }
  echo "=== $f"
  for name in "${!P[@]}"; do
    count=$(reader "$f" | LC_ALL=C grep -aciP -- "${P[$name]}" || true)
    printf '  %-18s %s\n' "$name" "$count"
    if [[ $summary -eq 0 && "$count" != "0" ]]; then
      reader "$f" | LC_ALL=C grep -aiP -- "${P[$name]}" | head -n 20 | sed 's/^/    /'
    fi
  done
done
echo "# completed $(date -u +%Y-%m-%dT%H:%M:%SZ) - candidates only; correlate with backend logs and host triage."
