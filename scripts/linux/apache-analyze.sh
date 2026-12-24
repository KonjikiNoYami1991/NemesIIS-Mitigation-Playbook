#!/usr/bin/env bash
# Read-only analysis of an Apache reverse proxy: finds Apache by itself (host service or Docker
# containers), then checks version, loaded NemesIIS rules, VirtualHosts and access logs.
# It can write a profile (JSON) that the test scripts accept as input.
#
#   apache-analyze.sh [--container NAME | --httpd "COMMAND"] [--since YYYY-MM-DD]
#                     [--profile-out FILE] [--no-logs]
#
#   --container    analyse this Docker container (default: all containers that run Apache)
#   --httpd        Apache command of the host, e.g. "apache2 -f /etc/apache2/apache2.conf"
#   --since        ignore log files last written before this date (default 2026-12-01)
#   --profile-out  write the profile for external-block-test.sh, lab-test-nemesiis-rule.py and
#                  NemesIIS-Check.ps1 ("-" prints it, and only it, on standard output)
#   --no-logs      skip the log search
#
# Nothing is changed and nothing is reloaded. The output and the profile describe your
# environment (host names, paths): keep them local, never commit them.
set -uo pipefail

container=""; httpd_cmd=""; since=2026-12-01; out=""; logs=1; tried=0
while [ $# -gt 0 ]; do
  case "$1" in
    --container|--httpd|--since|--profile-out)
      [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
      case "$1" in --container) container=$2 ;; --httpd) httpd_cmd=$2 ;; --since) since=$2 ;; *) out=$2 ;; esac; shift 2 ;;
    --no-logs) logs=0; shift ;;
    -h|--help) echo 'Usage: apache-analyze.sh [--container NAME | --httpd "COMMAND"] [--since YYYY-MM-DD] [--profile-out FILE] [--no-logs]'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
since_s=$(date -d "$since" +%s 2>/dev/null) || { echo "Bad date: $since" >&2; exit 2; }
exec 3>&1; [ "$out" = - ] && exec 1>&2   # the report goes to stderr when the profile uses stdout

if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; B=$'\e[1m'; N=$'\e[0m'; else R=; G=; Y=; C=; B=; N=; fi
bad=0; warned=0; todo=()
title() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s[ OK ]%s %s\n' "$G" "$N" "$*"; }
ko()   { printf '  %s[FAIL]%s %s\n' "$R" "$N" "$*"; bad=$((bad+1)); }
warn() { printf '  %s[WARN]%s %s\n' "$Y" "$N" "$*"; warned=$((warned+1)); }
info() { printf '  %s[INFO]%s %s\n' "$C" "$N" "$*"; }
skip() { printf '  %s[SKIP]%s %s\n' "$C" "$N" "$*"; }
onoff() { [ "$1" = 1 ] && echo on || echo off; }
todo() { local x; for x in ${todo[@]+"${todo[@]}"}; do [ "$x" = "$1" ] && return; done; todo+=("$1"); }

# Where are we?
echo "${B}NemesIIS proxy analysis${N}  $(date -u +%Y-%m-%dT%H:%M:%SZ)  read-only"
title "Environment"
os=$( (. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}") ); info "system: $os, user: $(id -un)"
[ "$(id -u)" = 0 ] || warn "not root: some configuration and log files may be unreadable (try sudo)"

instances=()   # "host" or container names
if [ -n "$container" ]; then instances=("c:$container")
elif [ -n "$httpd_cmd" ]; then instances=("h:$httpd_cmd")
else
  for x in apache2ctl apachectl httpd; do
    if command -v "$x" >/dev/null 2>&1; then instances+=("h:$x"); info "Apache on this host: $x"; break; fi; done
  if ! command -v docker >/dev/null 2>&1; then skip "containers: docker is not installed"
  elif ! names=$(docker ps --format '{{.Names}}' 2>/dev/null); then warn "containers: docker does not answer for this user (try sudo)"
  else
    while IFS= read -r x; do
      [ -n "$x" ] || continue
      if docker exec "$x" sh -c 'command -v httpd || command -v apache2ctl' >/dev/null 2>&1; then
        instances+=("c:$x"); info "Apache in container: $x"; fi
    done <<<"$names"
  fi
fi
if [ ${#instances[@]} -eq 0 ]; then
  ko "Apache not found. Run this on the proxy, or use --container / --httpd."; exit 2; fi

urls=(); versions=(); opt3=(); opt4=()

analyse() { # c:NAME or h:COMMAND
  local kind=${1%%:*} name=${1#*:} inc f v s line port host file scheme hc
  if [ "$kind" = c ]; then
    title "Container $name"
    hc=$(docker exec "$name" sh -c 'command -v httpd || command -v apache2ctl' 2>/dev/null)
    in_env() { docker exec "$name" "$@"; }
    ap() { docker exec "$name" "$hc" "$@"; }
  else
    title "Host: $name"
    read -r -a hcmd <<<"$name"
    in_env() { "$@"; }
    ap() { "${hcmd[@]}" "$@"; }
  fi

  # Version and syntax
  v=$(ap -v 2>/dev/null | sed -n 's/^Server version: *//p')
  [ -n "$v" ] || { ko "Apache does not answer to -v"; return; }
  local n; n=$(sed -E 's/.*Apache\/2\.4\.([0-9]+).*/\1/' <<<"$v")
  if ! [[ "$n" =~ ^[0-9]+$ ]]; then warn "version not recognised: $v"
  elif [ "$n" -ge 72 ]; then ok "version: $v"
  else
    warn "version: $v, older than 2.4.72 (December 9, 2026: 14 security fixes)"
    todo "Update Apache to 2.4.72. A distribution package can carry the fixes with an older number: check its changelog for CVE-2026-137827."
  fi
  s=$(ap -t 2>&1); if grep -q 'Syntax OK' <<<"$s"; then ok "configuration syntax"; else ko "syntax: $(tail -n1 <<<"$s")"; fi

  # Rules in the files Apache really loads
  inc=$(ap -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^ *([0-9*]*) *//p' | sort -u)
  local one form ver="" fv o3=1 o4=1 f3 f4 if_form=0 rw_form=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    one=$(in_env cat -- "$f" 2>/dev/null | grep -E '^[[:space:]]*(<If|RewriteCond)' ) || continue
    grep -qF '%(25)?e2%(25)?80%(25)?' <<<"$one" || continue
    if grep -q '<If' <<<"$one"; then form="<If>"; if_form=1; else form="mod_rewrite"; rw_form=1; fi
    fv=4.0
    grep -qi 'X-Cmd' <<<"$one" && grep -qF '[a-z](\(|%(25)?28)' <<<"$one" && fv=4.1
    [ $fv = 4.1 ] && grep -qF '(\.|%(25)?2e){2}\?' <<<"$one" && fv=4.2
    [ $fv = 4.2 ] && grep -qF '|7f|c2%(25)?[89]' <<<"$one" && fv=4.3
    [ $fv = 4.2 ] && grep -qF '(%(0[1-9a-f]|1[0-9a-f]|7f)|' <<<"$one" && fv=4.3.1
    f3=0; grep -qF '%(25)?u00a0' <<<"$one" && f3=1; f4=0; grep -qF '%(25)?(22|u0022)' <<<"$one" && f4=1
    info "rules file: V$fv, $form form, optional blocks 3 $(onoff $f3) and 4 $(onoff $f4): $f"
    # Several files: keep the oldest version, and an optional block only if every file enables it.
    if [ -z "$ver" ] || [[ "$fv" < "$ver" ]]; then ver=$fv; fi
    o3=$((o3*f3)); o4=$((o4*f4))
  done <<<"$inc"
  if [ -z "$inc" ]; then warn "Apache does not list its configuration files: rules not checked"; ver=none; o3=0; o4=0
  elif [ -z "$ver" ]; then
    ko "no NemesIIS V4 rules in the loaded configuration"; ver=none; o3=0; o4=0
    todo "Include apache/nemesiis-v4-global-if.conf once at server level (docs/20)."
  else
    if [ $ver = 4.3.1 ]; then ok "rules version: 4.3.1 (current)"; else
      warn "rules version: $ver, the current one is 4.3.1"; todo "Update the rule file to V4.3.1 (docs/20), then syntax check and graceful reload."; fi
    if [ $ver = 4.3 ]; then warn "V4.3 denies some legitimate file names (UTF-8 names converted twice): fixed in V4.3.1"; fi
    if [ $if_form = 0 ] && [ $rw_form = 1 ]; then
      warn "only the mod_rewrite form is loaded: a VirtualHost without its own Include is NOT covered"
      todo "Add the <If> form once at server level, so that every VirtualHost is covered (docs/20)."; fi
    todo "Being listed is not being live or covering every name: run the external test, and proxy-rules-verify.sh for the reload time (docs/22)."
  fi
  versions+=("$ver"); opt3+=("$o3"); opt4+=("$o4")

  # VirtualHosts -> targets
  s=$(ap -S 2>/dev/null)
  local table="" count=0 published="" tls=0 section="" x extra=() hostre='^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
  [ "$kind" = c ] && published=$(docker port "$name" 2>/dev/null)
  port=""
  add_name() { # uses host, port, tls
    case "$host" in localhost|127.*) skip "$host: only reachable from the proxy itself"; return ;; esac
    [[ "$host" =~ $hostre ]] || { skip "VirtualHost name not usable for a test: $host"; return; }
    [ "$port" = "*" ] && { skip "$host: VirtualHost on every port, choose the port by hand"; return; }
    scheme=http; if [ $tls = 1 ] || [ "$port" = 443 ]; then scheme=https; fi
    local pub=$port
    if [ -n "$published" ]; then
      pub=$(sed -nE "s/^$port\/tcp -> .*:([0-9]+)$/\1/p" <<<"$published" | head -n1)
      [ -n "$pub" ] || { skip "$host: container port $port is not published"; return; }
    fi
    table+=$(printf '%-6s %-5s %s' "$scheme" "$pub" "$host")$'\n'; urls+=("$scheme://$host:$pub/"); count=$((count+1))
  }
  while IFS= read -r line; do
    host=""
    if [[ "$line" =~ ^[^[:space:]]*:([0-9]+|\*)[[:space:]]+is\ a\ NameVirtualHost ]]; then port=${BASH_REMATCH[1]}; continue
    elif [[ "$line" =~ port\ ([0-9]+|\*)\ namevhost\ ([^[:space:]]+)\ \((.*):([0-9]+)\) ]]; then
      port=${BASH_REMATCH[1]}; host=${BASH_REMATCH[2]}; file=${BASH_REMATCH[3]}
    elif [[ "$line" =~ ^[[:space:]]+(wild\ )?alias\ ([^[:space:]]+) ]]; then
      [ -n "${BASH_REMATCH[1]}" ] && { skip "wildcard alias ${BASH_REMATCH[2]}: test a real name by hand"; continue; }
      host=${BASH_REMATCH[2]}
    elif [[ "$line" =~ ^[^[:space:]]*:([0-9]+)[[:space:]]+([^[:space:]]+)\ \((.*):([0-9]+)\) ]]; then
      port=${BASH_REMATCH[1]}; host=${BASH_REMATCH[2]}; file=${BASH_REMATCH[3]}
    fi
    [ -n "$host" ] || continue
    if [[ "$line" != *alias* ]]; then   # look inside this VirtualHost section (aliases reuse the result)
      section=$(in_env sed -n "${BASH_REMATCH[4]},/<\/[Vv]irtual[Hh]ost/p" "$file" 2>/dev/null)
      tls=0; grep -qiE '^[[:space:]]*SSLEngine[[:space:]]+(on|optional)' <<<"$section" && tls=1
      # "httpd -S" prints no aliases for a VirtualHost that is alone on its address: queue them here.
      if [[ "$line" != *namevhost* ]]; then
        for x in $(sed -nE 's/^[[:space:]]*ServerAlias[[:space:]]+//ip' <<<"$section" | tr -d '"*'); do extra+=("$port $tls $x"); done; fi
    fi
    add_name
  done <<<"$s"
  for x in ${extra[@]+"${extra[@]}"}; do read -r port tls host <<<"$x"; add_name; done
  if [ $count -gt 0 ]; then
    info "names served, $count:"; printf '           %-6s %-5s %s\n' scheme port name; sort -u <<<"$table" | sed '/^$/d; s/^/           /'
  else warn "no VirtualHost with a usable name"; fi
  local open; open=$(ap -M 2>/dev/null | grep -cE 'http2_module|proxy_http2_module')
  info "HTTP/2 module: $([ "$open" -gt 0 ] && echo loaded || echo 'not loaded')"

  # Access logs
  if [ $logs = 0 ]; then skip "log search: --no-logs"; return; fi
  if [ -z "$hunt" ]; then skip "log search: apache-log-hunt.sh not available"; return; fi
  local root env paths="" found=() d
  root=$(ap -V 2>/dev/null | sed -n 's/.*HTTPD_ROOT="\(.*\)"/\1/p')
  while IFS= read -r f; do [ -n "$f" ] && paths+=$(in_env cat -- "$f" 2>/dev/null)$'\n'; done <<<"$inc"
  d=$(sed -nE 's/^[[:space:]]*ServerRoot[[:space:]]+"?([^"[:space:]]+)"?.*/\1/ip' <<<"$paths" | tail -n1); root=${d:-$root}
  env=$(in_env sh -c '. /etc/apache2/envvars 2>/dev/null; echo "$APACHE_LOG_DIR"' 2>/dev/null)
  paths=$(sed -nE 's/^[[:space:]]*(CustomLog|TransferLog)[[:space:]]+("([^"]+)"|([^"[:space:]]+)).*/\3\4/ip' <<<"$paths" | sort -u)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    f=${f//'${APACHE_LOG_DIR}'/$env}
    case "$f" in
      '|'*) skip "log sent to a program: $f"; continue ;;
      /dev/*|/proc/*) skip "log written to the container output: use  docker logs $name 2>/dev/null | apache-log-hunt.sh --summary -"; continue ;;
      /*) ;; *) f="$root/$f" ;;
    esac
    # The current file and its rotated copies, only when written since the chosen date
    while IFS= read -r d; do [ -n "$d" ] && found+=("$d"); done < <(in_env sh -c '
      for x in "$1" "$1".* "$1"-*; do [ -f "$x" ] && [ "$(stat -c %Y -- "$x")" -ge "$2" ] && printf "%s\n" "$x"; done' _ "$f" "$since_s" 2>/dev/null)
  done <<<"$paths"
  if [ ${#found[@]} -eq 0 ]; then
    if [ "$kind" = c ]; then warn "no readable log file written since $since in this container"
    else warn "no readable log file written since $since"; fi
    return
  fi
  info "log search in ${#found[@]} file(s) written since $since"
  tried=1
  { for d in "${found[@]}"; do case "$d" in *.gz) in_env cat -- "$d" | gzip -dc ;; *) in_env cat -- "$d" ;; esac; done; } 2>/dev/null \
    | bash -c "$hunt" apache-log-hunt.sh --summary - | sed 's/^/    /; s/=== standard input/=== all these logs together/'
}

# The log search is a separate script: next to this one, or handed over by nemesiis-check.sh.
hunt=${NEMESIIS_LOG_HUNT:-}
if [ -z "$hunt" ] && [ -r "$(dirname "$0")/apache-log-hunt.sh" ]; then hunt=$(cat "$(dirname "$0")/apache-log-hunt.sh"); fi

for i in "${instances[@]}"; do analyse "$i"; done

title "Summary"
printf '  %sto fix: %s%s   %sto check: %s%s\n' "$R" "$bad" "$N" "$Y" "$warned" "$N"
[ $tried = 1 ] && info "log matches are attempts, not proof of compromise: start from the answered ones"
if [ ${#todo[@]} -gt 0 ]; then title "What to do"; for x in "${todo[@]}"; do echo "  - $x"; done; fi

if [ -n "$out" ]; then
  # Several instances: declare the oldest rule version, and an optional block only if it is on everywhere.
  ver=$(printf '%s\n' "${versions[@]}" | sort | head -n1); [ "$ver" = none ] && ver=""
  printf '%s\n' "${versions[@]}" | grep -qx none && ver=""
  o=""; [[ " ${opt3[*]} " == *" 0 "* ]] || o="3"; [[ " ${opt4[*]} " == *" 0 "* ]] || o="${o:+$o,}4"
  profile() {
    printf '{\n  "schema": "nemesiis-profile/1",\n  "created_utc": "%s",\n  "source": "apache",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "filter": {"version": "%s", "optional": [%s]},\n  "targets": [' "$ver" "$o"
    local sep=""; while IFS= read -r x; do [ -n "$x" ] && { printf '%s\n    {"url": "%s"}' "$sep" "$x"; sep=,; }; done < <(printf '%s\n' ${urls[@]+"${urls[@]}"} | sort -u)
    printf '\n  ]\n}\n'; }
  if [ "$out" = - ]; then profile >&3
  elif (umask 077; profile > "$out"); then echo; echo "Profile written to $out (your host names are inside: never commit it)"
  else echo "Cannot write $out" >&2; exit 2; fi
fi
[ $bad -eq 0 ]
