#!/usr/bin/env bash
# External check of the NemesIIS rules, seen from a client: for each target it sends one benign
# request, one request per block and two benign "lookalike" requests, then prints a verdict.
#
#   external-block-test.sh [options] TARGET [TARGET ...]
#   external-block-test.sh [options] -f targets.txt           (one per line, # comments allowed)
#   external-block-test.sh --authorized --profile FILE        (JSON written by an analysis script)
#
# TARGET is a host name or a URL: www.example.com, www.example.com:8443, https://www.example.com/app/
#
# Options:
#   --profile FILE           read targets, rule version and enabled optional blocks from the profile
#                            written by apache-analyze.sh or NemesIIS-Check.ps1 ("-" = standard input)
#   --authorized             confirm that you may test every target of the profile (asked otherwise)
#   --scheme http|https      for targets without a scheme, default https
#   --timeout SECONDS        per request, default 8
#   --connect ADDR:PORT      send every request to ADDR:PORT keeping the Host/SNI (curl --connect-to),
#                            e.g. to test a lab proxy or one node behind a balancer
#   --optional 3,4           also count optional blocks 3 and/or 4 in the verdict (default: shown only)
#   --filter-version 4.1     the version of the deployed rules, if older: newer blocks (2b, 1c) are shown, not counted
#   -k                       do not verify TLS certificates (lab only)
#
# Run it ONLY against hosts you are authorized to test. The probes are harmless (no payload is
# executed anywhere), but they look like attacks and will show up in logs and security tools.
# A profile describes your environment: never commit it.
set -u

usage() { cat <<'U'
Usage: external-block-test.sh [options] TARGET [TARGET ...]
       external-block-test.sh [options] -f targets.txt
       external-block-test.sh --authorized --profile profile.json   ("-" = standard input)

  TARGET                 host, host:port or URL (https://www.example.com/app/)
  --profile FILE         targets and settings from an analysis script
  --authorized           you may test every target of the profile
  --scheme http|https    for targets without a scheme (default https)
  --timeout SECONDS      per request (default 8)
  --connect ADDR:PORT    connect here, keep the Host/SNI
  --optional 3,4         count optional blocks 3 and/or 4 in the verdict
  --filter-version 4.1   deployed rules are older: newer blocks (2b, 1c) shown, not counted
  -k                     do not verify TLS certificates (lab only)
U
}
need() { [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }; }

scheme=https; timeout=8; connect=""; optional=""; insecure=(); raw=(); profile=""; authorized=0; version=""
while [ $# -gt 0 ]; do
  case "$1" in
    --scheme)     need "$@"; scheme=$2; shift 2 ;;
    --timeout)    need "$@"; timeout=$2; shift 2 ;;
    --connect)    need "$@"; connect=$2; shift 2 ;;
    --optional)   need "$@"; optional=$2; shift 2 ;;
    --profile)    need "$@"; profile=$2; shift 2 ;;
    --filter-version) need "$@"; version=$2; shift 2 ;;
    --authorized) authorized=1; shift ;;
    -k)           insecure=(-k); shift ;;
    -f)           need "$@"; [ -r "$2" ] || { echo "Cannot read $2" >&2; exit 2; }
                  while IFS= read -r l || [ -n "$l" ]; do l=${l%%#*}; l=${l//[[:space:]]/}; [ -n "$l" ] && raw+=("$l"); done < "$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    -*)           echo "Unknown option $1" >&2; exit 2 ;;
    *)            raw+=("$1"); shift ;;
  esac
done
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 2; }
case "$scheme" in http|https) ;; *) echo "--scheme must be http or https" >&2; exit 2 ;; esac

if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; B=$'\e[1m'; N=$'\e[0m'; else R=; G=; Y=; C=; B=; N=; fi

if [ -n "$profile" ]; then
  if [ "$profile" = - ]; then json=$(cat); else json=$(cat -- "$profile") || exit 2; fi
  # One "key value" pair per line. The values are checked below like any other input.
  if command -v python3 >/dev/null 2>&1; then
    lines=$(printf '%s' "$json" | python3 -I -c '
import json, sys
p = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
if p.get("schema") != "nemesiis-profile/1": sys.exit("not a nemesiis-profile/1 file")
f = p.get("filter") or {}
out = [("version", f.get("version") or "")] + [("optional", o) for o in f.get("optional") or []]
out += [("target", t.get("url", "")) for t in p.get("targets") or []]
for k, v in out: print(k, "".join(str(v).split()))')
  elif command -v jq >/dev/null 2>&1; then
    lines=$(printf '%s' "$json" | sed $'1s/^\xef\xbb\xbf//' | jq -r 'if .schema != "nemesiis-profile/1" then error("not a nemesiis-profile/1 file") else
      "version \(.filter.version // "")", (.filter.optional // [] | .[] | "optional \(.)"), (.targets[] | "target \(.url | gsub("\\s"; ""))") end')
  else echo "--profile needs python3 or jq" >&2; exit 2; fi || { echo "Cannot use the profile" >&2; exit 2; }
  from_profile=()
  while read -r k v; do
    case "$k" in
      version)  [ -n "$version" ] || version=$v ;;
      optional) optional="$optional,$v" ;;
      target)   from_profile+=("$v") ;;
    esac
  done <<<"$lines"
  [ ${#from_profile[@]} -gt 0 ] || { echo "The profile contains no targets" >&2; exit 2; }
  raw+=("${from_profile[@]}")
fi
[ ${#raw[@]} -gt 0 ] || { usage >&2; exit 2; }

# Every target, typed or read from a file, must be a plain host or URL.
targets=()
re='^(https?)://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$'
for t in "${raw[@]}"; do
  case "$t" in *://*) ;; *) t="$scheme://$t" ;; esac
  if [[ "$t" =~ $re ]] && [[ "$t" != *..* ]]; then
    s=${BASH_REMATCH[1]}; h=${BASH_REMATCH[2]}; p=${BASH_REMATCH[5]}; path=${BASH_REMATCH[6]:-/}
    [ -n "$p" ] || { [ "$s" = https ] && p=443 || p=80; }
    n="$s $h $p ${path%/}/"
    dup=0; for x in ${targets[@]+"${targets[@]}"}; do [ "$x" = "$n" ] && dup=1; done; [ $dup = 1 ] || targets+=("$n")
  else printf 'Ignored, not a valid target: %q\n' "$t" >&2; fi
done
[ ${#targets[@]} -gt 0 ] || { echo "No valid targets" >&2; exit 2; }
show() { # scheme host port path -> URL without the default port
  if [ "$1$3" = https443 ] || [ "$1$3" = http80 ]; then echo "$1://$2$4"; else echo "$1://$2:$3$4"; fi; }

if [ -n "$profile" ] && [ $authorized = 0 ]; then
  echo "The profile contains these targets:" >&2
  for t in "${targets[@]}"; do read -r s h p path <<<"$t"; echo "  $(show "$s" "$h" "$p" "$path")" >&2; done
  a=""; if [ "$profile" != - ] && [ -t 0 ]; then read -r -p "Are you authorized to test ALL of them? Type yes: " a; fi
  [ "$a" = yes ] || { echo "Nothing sent. Add --authorized if you may test every target." >&2; exit 2; }
fi

want3=0; want4=0; want2b=1; want1c=1
case ",$optional," in *,3,*) want3=1 ;; esac
case ",$optional," in *,4,*) want4=1 ;; esac
case "$version" in 4|4.0|4.1) want2b=0; want1c=0 ;; 4.2) want1c=0 ;; esac

probe() { # path [extra curl args...] -> HTTP status, or 000 when there is no answer
  local x=$1; shift
  local ct=(); [ -n "$connect" ] && ct=(--connect-to "$h:$p:$connect")
  curl -s -g -o /dev/null -w '%{http_code}' --path-as-is --max-time "$timeout" ${insecure[@]+"${insecure[@]}"} ${ct[@]+"${ct[@]}"} \
       -A "nemesiis-external-check" "$@" "$s://$h:$p$x" 2>/dev/null || true
}
paint() { # status wanted(block|pass|info) -> coloured, 4 columns wide
  local c=$C
  case "$2" in block) [ "$1" = 403 ] && c=$G || c=$R ;; pass) [ "$1" = 403 ] && c=$R || c=$G ;; esac
  printf '%s%4s%s' "$c" "$1" "$N"; }

w=20; for t in "${targets[@]}"; do read -r s h p path <<<"$t"; u=$(show "$s" "$h" "$p" "$path"); [ ${#u} -gt $w ] && w=${#u}; done; [ $w -gt 48 ] && w=48
echo "${B}NemesIIS external test${N}  $(date -u +%Y-%m-%dT%H:%M:%SZ)  targets: ${#targets[@]}"
echo
printf "${B}%-${w}s | %4s | %4s %4s %4s %4s %4s %4s | %4s %4s | %4s %4s | %s${N}\n" "" "" "must" "be" "403" "" "" "" "opt." "" "must" "pass" ""
printf "${B}%-${w}s | %4s | %4s %4s %4s %4s %4s %4s | %4s %4s | %4s %4s | %s${N}\n" TARGET PAGE B1 B1b B1c B2 B2b HDR B3 B4 QUOT DASH VERDICT
line=$(printf '%*s' $((w+88)) ''); echo "${line// /-}"

ok=0; ko=0; unclear=0; todo=()
note() { local x; for x in ${todo[@]+"${todo[@]}"}; do [ "$x" = "$1" ] && return; done; todo+=("$1"); }
for t in "${targets[@]}"; do
  read -r s h p path <<<"$t"; u=$(show "$s" "$h" "$p" "$path")
  [ ${#u} -gt 48 ] && u="${u:0:45}..."
  norm=$(probe "$path")
  if [ "$norm" = 000 ]; then
    unclear=$((unclear+1)); note "no answer: check DNS, firewall, port and certificate (-k only in a lab)."
    printf "%-${w}s | %4s | %-29s | %-9s | %-9s | %s\n" "$u" 000 "" "" "" "${C}NO ANSWER${N}"; continue
  fi
  b1=$(probe "${path}nemesiis-test%E2%80%A8x")
  b1b=$(probe "${path}x/.../nemesiis-test")
  b1c=$(probe "${path}nemesiis-test%01x")
  b2=$(probe "/(X(1))%5Cadmin%5C..?x=1")
  b2b=$(probe "${path}nemesiis-test%5C..?x=1")
  hdr=$(probe "$path" -H "X-Cmd: test")
  b3=$(probe "$path?q=a%C2%A0b")
  b4=$(probe "$path?q=%22%20x")
  quot=$(probe "$path?q=%22via%22")
  dash=$(probe "$path?q=a%E2%80%93b")

  required=("$b1" "$b1b" "$b2" "$hdr"); [ $want2b = 1 ] && required+=("$b2b"); [ $want1c = 1 ] && required+=("$b1c")
  [ $want3 = 1 ] && required+=("$b3"); [ $want4 = 1 ] && required+=("$b4")
  all403=1; for x in "${required[@]}"; do [ "$x" = 403 ] || all403=0; done
  if [ "$norm" = 403 ]; then
    v="${C}UNCLEAR${N} 403 to everything"; unclear=$((unclear+1))
    note "403 to everything: the site refuses this client anyway. Test from an allowed address."
  elif [ "$quot" = 403 ] || [ "$dash" = 403 ]; then
    v="${R}FALSE POSITIVE${N}"; ko=$((ko+1))
    note "false positive: a harmless request got 403. Find the rule in the Apache error log (AH01630)."
  elif [ $all403 = 1 ]; then v="${G}PROTECTED${N}"; ok=$((ok+1))
  elif [[ "$norm" =~ ^30 ]]; then
    v="${Y}REDIRECT${N}"; unclear=$((unclear+1))
    note "redirect: the redirect answers before the rules. Test the final address too."
  else
    v="${R}NOT PROTECTED${N}"; ko=$((ko+1))
    note "not protected: check that the name goes through the proxy and that the Include covers its VirtualHost."
  fi
  o3=info; [ $want3 = 1 ] && o3=block; o4=info; [ $want4 = 1 ] && o4=block; o2b=info; [ $want2b = 1 ] && o2b=block; o1c=info; [ $want1c = 1 ] && o1c=block
  printf "%-${w}s | %4s | %s %s %s %s %s %s | %s %s | %s %s | %s\n" "$u" "$norm" "$(paint "$b1" block)" "$(paint "$b1b" block)" \
    "$(paint "$b1c" $o1c)" "$(paint "$b2" block)" "$(paint "$b2b" $o2b)" "$(paint "$hdr" block)" "$(paint "$b3" $o3)" "$(paint "$b4" $o4)" \
    "$(paint "$quot" pass)" "$(paint "$dash" pass)" "$v"
done
echo
echo "${B}Summary${N}  ${G}protected: $ok${N}   ${R}to fix: $ko${N}   ${C}unclear: $unclear${N}"
if [ ${#todo[@]} -gt 0 ]; then echo; echo "${B}What to do${N}"; for x in "${todo[@]}"; do echo "  - $x"; done; fi
cat <<L

${B}Legend${N}
  PAGE normal page            B1  Unicode separator     B1b dot-only segment   B2  cookieless token + ".."
  B2b  ".." right before "?"  HDR X-Cmd header          B3  U+00A0 (optional)  B4  quote + space (optional)
  QUOT quoted word            DASH en dash              000 = no answer
  A 403 can also come from a WAF or CDN in front: only the proxy's own logs prove who answered.
L
[ $ko -eq 0 ] && [ $ok -gt 0 ]
