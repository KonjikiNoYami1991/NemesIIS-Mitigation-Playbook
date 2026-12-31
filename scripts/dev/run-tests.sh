#!/usr/bin/env bash
# Maintainer tool: runs every automatic test of the repository on this machine only (loopback).
#   run-tests.sh            exit 0 if nothing failed; a missing tool is reported as SKIP, not as OK
# Needs Apache 2.4 (apache2 or httpd) for the filter tests and pwsh (PowerShell 7) for the Windows checks.
# PWSH, APACHE and MODULES (folder of the Apache modules) override what is found automatically.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
root=$PWD; work=$(mktemp -d); failed=0
stop() { [ -s "$work/pid" ] && kill "$(cat "$work/pid")" 2>/dev/null; }
trap 'stop; sleep 1; rm -rf "$work"' EXIT
result() { printf '  [%-4s] %s\n' "$1" "$2"; if [ "$1" = FAIL ]; then failed=$((failed + 1)); fi; }
check() { local text=$1; shift; if "$@" >"$work/out" 2>&1; then result OK "$text"; else result FAIL "$text"; tail -15 "$work/out"; fi; }

echo "== Files =="
check "published hashes are current" scripts/dev/update-hashes.sh --check
for f in scripts/linux/*.sh scripts/dev/*.sh; do bash -n "$f" || result FAIL "syntax of $f"; done
if command -v shellcheck >/dev/null; then check "shellcheck, warnings and errors" shellcheck -S warning -e SC2337 scripts/linux/*.sh scripts/dev/*.sh
else result SKIP "shellcheck is not installed"; fi

# Number of matches of one family of the log hunt.
matches() { scripts/linux/apache-log-hunt.sh --summary "$1" | awk -v k="$2" '$1 == k { print $2; exit }'; }
expect() { local n; n=$(matches "$work/sample" "$1"); if [ "$n" = "$2" ]; then result OK "log hunt, $1: $n"; else result FAIL "log hunt, $1: $n instead of $2"; fi; }

echo "== Log hunt on sample lines =="
while IFS='|' read -r target agent; do
  printf '192.0.2.10 - - [31/Dec/2026:00:00:00 +0000] "GET %s HTTP/1.1" 404 1 "-" "%s"\n' "$target" "$agent"
done >"$work/sample" <<'L'
/_vti_0a1b2c.aspx|Mozilla/5.0
/_vti_bin/owssvr.dll|Mozilla/5.0
/|iis-scan/1.0
/|NemesIIS-PoC
/|NemesIIS-Key-Go/1.0
/%28X%281%29%29/a/../b.aspx|Mozilla/5.0
/(S(abcdefghijkl))/default.aspx|Mozilla/5.0
/p.aspx?x=%2500|Mozilla/5.0
/form.aspx?note=a%0D%0Ab|Mozilla/5.0
/docs/../x?q=%E2%80%93|Mozilla/5.0
L
expect webshell_name 1; expect scanner_agent 3; expect cookieless_dotdot 1; expect cookieless_token 2
expect nul_or_newline 1; expect unicode_e2_80 0; expect dotdot_query 0

echo "== Filter on a local Apache =="
apache=${APACHE:-$(command -v apache2 || command -v httpd)}
modules=${MODULES:-}
for d in /usr/lib/apache2/modules /usr/local/apache2/modules /usr/lib64/httpd/modules /etc/httpd/modules; do
  if [ -z "$modules" ] && [ -d "$d" ]; then modules=$d; fi; done
if [ -z "$apache" ] || [ -z "$modules" ]; then result SKIP "Apache 2.4 not found: the filter was NOT tested"
else
  chmod 755 "$work"; mkdir -p "$work/www" "$work/logs" "$work/rules"; echo ok >"$work/www/index.html"
  # Copies with optional blocks 3 and 4 enabled.
  sed -E '/^# V4\.1 block 3/,$ s/^#(<If|<\/If>|    Require)/\1/' apache/nemesiis-v4-global-if.conf >"$work/rules/if-all.conf"
  sed -E 's/^#[[:space:]]?(RewriteCond|RewriteRule)/\1/' apache/nemesiis-v4-candidate.conf >"$work/rules/rewrite-all.conf"
  {
    printf 'ServerRoot "%s"\nServerName lab.example.com\nPidFile "%s/pid"\nDocumentRoot "%s/www"\nErrorLog "%s/logs/error"\n' "$work" "$work" "$work" "$work"
    for m in mpm_event authz_core rewrite proxy proxy_http log_config unixd; do
      if [ -e "$modules/mod_$m.so" ]; then echo "LoadModule ${m}_module $modules/mod_$m.so"; fi; done
    if [ "$(id -u)" = 0 ]; then u=daemon; id www-data >/dev/null 2>&1 && u=www-data; printf 'User %s\nGroup %s\n' "$u" "$u"; fi
    echo 'LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined'
    # The backend answers 204 to everything.
    printf 'Listen 127.0.0.1:18090\n<VirtualHost 127.0.0.1:18090>\nRewriteEngine On\nRewriteRule .* - [R=204,L]\n</VirtualHost>\n'
    while read -r port name file proxy; do
      printf 'Listen 127.0.0.1:%s\n<VirtualHost 127.0.0.1:%s>\nCustomLog "%s/logs/%s" combined\n' "$port" "$port" "$work" "$name"
      if [ "$file" != - ]; then printf 'Include "%s"\n' "$file"; fi
      if [ "$proxy" = P ]; then printf 'RewriteEngine On\nRewriteRule ^/(.*) http://127.0.0.1:18090/$1 [P,L]\n'; else printf 'ProxyPass / http://127.0.0.1:18090/ %s\n' "${proxy#-}"; fi
      echo '</VirtualHost>'
    done <<L
18080 if $root/apache/nemesiis-v4-global-if.conf -
18081 if-nocanon $root/apache/nemesiis-v4-global-if.conf nocanon
18082 if-rewrite $root/apache/nemesiis-v4-global-if.conf P
18083 rewrite $root/apache/nemesiis-v4-candidate.conf nocanon
18084 if-all $work/rules/if-all.conf nocanon
18085 rewrite-all $work/rules/rewrite-all.conf nocanon
18086 none - nocanon
L
  } >"$work/httpd.conf"
  "$apache" -v | head -1 | sed 's/^/  /'
  if ! "$apache" -f "$work/httpd.conf" >"$work/out" 2>&1; then result FAIL "Apache did not start"; cat "$work/out"
  else
    sleep 1
    lab() { local text=$1 port=$2; shift 2; check "$text" python3 -I scripts/linux/lab-test-nemesiis-rule.py --port "$port" --failures-only "$@"; }
    lab "<If> file, ProxyPass" 18080
    lab "<If> file, ProxyPass nocanon" 18081
    lab "<If> file, RewriteRule [P]" 18082
    lab "mod_rewrite file" 18083
    lab "<If> file, blocks 3 and 4 enabled" 18084 --expect-block-optional --expect-block-structural
    lab "mod_rewrite file, blocks 3 and 4 enabled" 18085 --expect-block-optional --expect-block-structural
    if python3 -I scripts/linux/lab-test-nemesiis-rule.py --port 18086 --failures-only >"$work/out" 2>&1; then
      result FAIL "control without filter: nothing passed, so the lab proves nothing"
    else result OK "control without filter: $(sed -n 's/^# end .*failures=//p' "$work/out") unexpected, as it should be"; fi
    # Every request that the filter denied for its request line must also be known to the log hunt.
    missed=0
    while IFS= read -r line; do
      case $line in *'"GET / HTTP'*) continue ;; esac   # denied for a header: not visible in the log
      if ! printf '%s\n' "$line" | scripts/linux/apache-log-hunt.sh --summary - | grep 'blocked by' | awk '$2 > 0 { f = 1 } END { exit !f }'; then
        missed=$((missed + 1)); printf '%s\n' "$line" | cut -d'"' -f2; fi
    done < <(grep '" 403 ' "$work/logs/if")
    if [ -s "$work/logs/if" ] && [ "$missed" = 0 ]; then result OK "the log hunt recognises every request line the filter denied"
    else result FAIL "log hunt: $missed denied request(s) not recognised"; fi
  fi
fi

echo "== Windows checks, simulated =="
pwsh=${PWSH:-$(command -v pwsh)}
if [ -z "$pwsh" ]; then result SKIP "pwsh not found: the Windows scripts were NOT tested"
else
  if "$pwsh" -NoProfile -File scripts/dev/test-windows-checks.ps1 -Work "$work/windows"; then :; else failed=$((failed + 1)); fi
fi

echo; if [ "$failed" = 0 ]; then echo "No failure (read the SKIP lines, if any)."; else echo "$failed failure(s)."; exit 1; fi
