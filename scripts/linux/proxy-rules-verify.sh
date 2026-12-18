#!/usr/bin/env bash
# Read-only verification of a DEPLOYED <If>-form rules file against the reference file in this repo.
#
# Usage:
#   proxy-rules-verify.sh --rules DEPLOYED_FILE [--reference FILE]
#                         [--container NAME | --httpd "COMMAND"] [--include-match TEXT]
#                         [--error-log FILE] [--log-tz TZ]
#
#   --rules          the rules file as deployed on the proxy host (required)
#   --reference      reference rules (default: apache/nemesiis-v4-global-if.conf of this repo)
#   --container      Apache runs in this Docker container: "docker exec NAME httpd ..." is used
#   --httpd          Apache command on this host instead (e.g. "httpd" or "apache2ctl")
#   --include-match  text that identifies the rules file in "httpd -D DUMP_INCLUDES"
#                    (default: the last two path components of --rules, e.g. "nemesiis/rules.conf")
#   --error-log      Apache error log: the last reload/start time is compared with the file mtime
#   --log-tz         time zone of the error log timestamps (default: UTC)
#
# Checks:
#   1. every <If> rule of the reference is present exactly once, byte for byte after trimming
#      (optional rules that are commented out in the reference are reported as "off" when absent)
#   2. <If> and </If> are balanced; the first directive of each <If> is "Require all denied"
#   3. with --container/--httpd: the file is loaded (DUMP_INCLUDES) and the syntax is OK
#   4. with --error-log: the last graceful restart/start is newer than the file
#
# Nothing is modified and nothing is reloaded. Local rules (other <If> sections) are counted,
# never printed. The output names local paths: do not commit it.
set -euo pipefail

rules="" ; ref="" ; container="" ; httpd_cmd="" ; inc="" ; elog="" ; ltz="UTC"
here=$(cd "$(dirname "$0")" && pwd)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rules) rules=$2; shift 2 ;;
    --reference) ref=$2; shift 2 ;;
    --container) container=$2; shift 2 ;;
    --httpd) httpd_cmd=$2; shift 2 ;;
    --include-match) inc=$2; shift 2 ;;
    --error-log) elog=$2; shift 2 ;;
    --log-tz) ltz=$2; shift 2 ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$rules" ]] || { echo "Missing --rules (see --help)" >&2; exit 2; }
[[ -r "$rules" ]] || { echo "Cannot read $rules (try sudo)" >&2; exit 2; }
ref=${ref:-$here/../../apache/nemesiis-v4-global-if.conf}
[[ -r "$ref" ]] || { echo "Cannot read reference $ref" >&2; exit 2; }
[[ -n "$inc" ]] || inc="$(basename "$(dirname "$rules")")/$(basename "$rules")"

if [[ -t 1 ]]; then OK=$'\e[32m'; KO=$'\e[31m'; WA=$'\e[33m'; DIM=$'\e[2m'; BO=$'\e[1m'; NO=$'\e[0m'
else OK=""; KO=""; WA=""; DIM=""; BO=""; NO=""; fi
fail=0
ok()   { printf '%s[ OK ]%s %s\n' "$OK" "$NO" "$*"; }
ko()   { printf '%s[FAIL]%s %s\n' "$KO" "$NO" "$*"; fail=1; }
warn() { printf '%s[WARN]%s %s\n' "$WA" "$NO" "$*"; }
info() { printf '%s[ -- ]%s %s\n' "$DIM" "$NO" "$*"; }

fp() { sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | md5sum | cut -c1-12; }

echo "${BO}Deployed : $rules${NO}"
echo "${BO}Reference: $ref${NO}"
echo
echo "${BO}1. Reference rules${NO}"
# Reference rules: "label<TAB>optional(0/1)<TAB>condition line". The label is taken from the
# nearest preceding comment that names a block ("# V4.1 block 2 - ...", "# Block 1b ...").
mapfile -t refrules < <(awk '
  /^#.*[Bb]lock [0-9]+[a-z]? (- |\(OPTIONAL|in <If>)/ { match($0, /[Bb]lock [0-9]+[a-z]?/); label = substr($0, RSTART, RLENGTH) }
  /^[[:space:]]*<If/  { print label "\t0\t" $0 }
  /^#<If/             { l = $0; sub(/^#/, "", l); print label "\t1\t" l }' "$ref")
mapfile -t deployed < <(grep -E '^[[:space:]]*<If' "$rules" | while IFS= read -r l; do printf '%s\n' "$l" | fp; done)

matched=0
for r in "${refrules[@]}"; do
  label=${r%%$'\t'*}; rest=${r#*$'\t'}; opt=${rest%%$'\t'*}; line=${rest#*$'\t'}
  h=$(printf '%s\n' "$line" | fp)
  n=0; for d in "${deployed[@]}"; do [[ "$d" == "$h" ]] && n=$((n+1)); done
  if   [[ $n -eq 1 ]]; then ok "$label present, identical to the reference"; matched=$((matched+1))
  elif [[ $n -gt 1 ]]; then warn "$label present $n times (duplicate)"; matched=$((matched+1))
  elif [[ $opt -eq 1 ]]; then info "$label not deployed (optional, off in the reference)"
  else ko "$label MISSING or different from the reference"; fi
done
local_n=$(( ${#deployed[@]} - matched )); (( local_n < 0 )) && local_n=0
info "<If> sections in the deployed file: ${#deployed[@]} (not in the reference, e.g. local rules: $local_n)"

echo
echo "${BO}2. Structure${NO}"
a=$(grep -cE '^[[:space:]]*<If' "$rules" || true); c=$(grep -cE '^[[:space:]]*</If>' "$rules" || true)
if [[ "$a" == "$c" ]]; then ok "balanced: $a <If> and $c </If>"; else ko "unbalanced: $a <If> and $c </If>"; fi
while IFS=$'\t' read -r ln d; do
  if [[ "$d" == "Require all denied" ]]; then ok "line $ln: <If> -> Require all denied"
  else warn "line $ln: <If> -> another directive (local rule? check it by hand)"; fi
done < <(awk '/^[[:space:]]*<If/ { n = NR; w = 1; next }
  w && NF && $1 !~ /^#/ { w = 0; d = $0; sub(/^[[:space:]]+/, "", d); sub(/[[:space:]]+$/, "", d); print n "\t" d }' "$rules")

if [[ -n "$container" || -n "$httpd_cmd" ]]; then
  echo
  echo "${BO}3. Loaded configuration${NO}"
  if [[ -n "$container" ]]; then run() { docker exec "$container" httpd "$@"; }
  else read -r -a hc <<<"$httpd_cmd"; run() { "${hc[@]}" "$@"; }; fi
  n=$(run -t -D DUMP_INCLUDES 2>/dev/null | grep -cF -- "$inc" || true)
  if [[ "$n" -gt 0 ]]; then ok "\"$inc\" included $n time(s)"; else ko "\"$inc\" NOT found in DUMP_INCLUDES"; fi
  s=$(run -t 2>&1 | tail -n1 || true)
  if [[ "$s" == "Syntax OK" ]]; then ok "syntax: Syntax OK"; else ko "syntax: $s"; fi
fi

if [[ -n "$elog" ]]; then
  echo
  echo "${BO}4. Reload after the last change${NO}"
  if [[ ! -r "$elog" ]]; then ko "cannot read $elog (try sudo)"
  else
    l=$(grep -E 'AH00493|AH00094' "$elog" | tail -n1 || true)
    t=$(sed -E 's/^\[[A-Za-z]{3} ([A-Za-z]{3} [0-9]+ [0-9:]+)(\.[0-9]+)? ([0-9]{4})\].*/\1 \3/' <<<"$l")
    if [[ -z "$l" ]] || ! r=$(TZ=$ltz date -d "$t" +%s 2>/dev/null); then ko "no reload/start line (AH00493/AH00094) found"
    else
      m=$(stat -c %Y "$rules")
      info "last reload/start : $t ($ltz)"
      info "file last modified: $(TZ=$ltz date -d "@$m" '+%b %d %H:%M:%S %Y') ($ltz)"
      if [[ "$m" -le "$r" ]]; then ok "the running configuration includes the current file"
      else ko "file changed AFTER the last reload: a graceful restart is needed"; fi
    fi
  fi
fi

echo
if [[ $fail -eq 0 ]]; then echo "${OK}${BO}Result: no failures${NO}"; else echo "${KO}${BO}Result: at least one FAIL${NO}"; fi
exit $fail
