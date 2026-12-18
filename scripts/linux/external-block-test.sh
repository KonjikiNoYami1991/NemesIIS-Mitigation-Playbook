#!/usr/bin/env bash
# External check of the NemesIIS rules, seen from a client: for each host it sends one benign
# request, one request per block and two benign "lookalike" requests, then prints a verdict.
#
#   external-block-test.sh [options] HOST [HOST ...]
#   external-block-test.sh [options] -f hosts.txt        (one host per line, # comments allowed)
#
# Options:
#   --scheme http|https      default https
#   --timeout SECONDS        per request, default 8
#   --connect ADDR:PORT      send every request to ADDR:PORT keeping the Host/SNI (curl --connect-to),
#                            e.g. to test a lab proxy or one node behind a balancer
#   --optional 3,4           also count optional blocks 3 and/or 4 in the verdict (default: shown only)
#   -k                       do not verify TLS certificates (lab only)
#
# Columns: NORM benign page | B1 Unicode separator | B1b dot-only segment | B2 cookieless token + ".."
#          B3 U+00A0 (optional) | B4 quote + whitespace (optional) | HDR X-Cmd header
#          VIRG benign quoted word | TRAT benign en dash U+2013   (both must NOT be 403)
#
# Run it ONLY against hosts you are authorized to test. The probes are harmless (no payload is
# executed anywhere), but they look like attacks and will show up in logs and security tools.
set -u

scheme=https; timeout=8; connect=""; optional=""; insecure=(); hosts=()
while [ $# -gt 0 ]; do
  case "$1" in
    --scheme)   scheme=$2; shift 2 ;;
    --timeout)  timeout=$2; shift 2 ;;
    --connect)  connect=$2; shift 2 ;;
    --optional) optional=$2; shift 2 ;;
    -k)         insecure=(-k); shift ;;
    -f)         while IFS= read -r l; do l=${l%%#*}; l=${l//[[:space:]]/}; [ -n "$l" ] && hosts+=("$l"); done < "$2"; shift 2 ;;
    -h|--help)  sed -n '2,23p' "$0"; exit 0 ;;
    -*)         echo "Unknown option $1" >&2; exit 2 ;;
    *)          hosts+=("$1"); shift ;;
  esac
done
[ ${#hosts[@]} -gt 0 ] || { echo "No hosts given (see --help)" >&2; exit 2; }
case "$scheme" in http|https) ;; *) echo "--scheme must be http or https" >&2; exit 2 ;; esac
want3=0; want4=0
case ",$optional," in *,3,*) want3=1 ;; esac
case ",$optional," in *,4,*) want4=1 ;; esac

if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; N=$'\e[0m'; else R=; G=; Y=; C=; N=; fi

probe() { # host path [extra curl args...] -> HTTP status, or 000 when unreachable
  local h=$1 p=$2; shift 2
  local ct=(); [ -n "$connect" ] && ct=(--connect-to "$h:$([ "$scheme" = https ] && echo 443 || echo 80):$connect")
  curl -s -o /dev/null -w '%{http_code}' --path-as-is --max-time "$timeout" "${insecure[@]}" "${ct[@]}" \
       -A "nemesiis-external-check" "$@" "$scheme://$h$p" 2>/dev/null || true
}

printf '%-34s %4s %4s %4s %4s %4s %4s %4s %4s %4s  %s\n' HOST NORM B1 B1b B2 B3 B4 HDR VIRG TRAT VERDICT
fails=0
for h in "${hosts[@]}"; do
  norm=$(probe "$h" "/")
  b1=$(probe "$h" "/nemesiis-test%E2%80%A8x")
  b1b=$(probe "$h" "/x/.../nemesiis-test")
  b2=$(probe "$h" "/(X(1))%5Cadmin%5C..?x=1")
  b3=$(probe "$h" "/?q=a%C2%A0b")
  b4=$(probe "$h" "/?q=%22%20x")
  hdr=$(probe "$h" "/" -H "X-Cmd: test")
  virg=$(probe "$h" "/?q=%22via%22")
  trat=$(probe "$h" "/?q=a%E2%80%93b")

  required=("$b1" "$b1b" "$b2" "$hdr"); [ $want3 = 1 ] && required+=("$b3"); [ $want4 = 1 ] && required+=("$b4")
  all403=1; for s in "${required[@]}"; do [ "$s" = 403 ] || all403=0; done
  if [ "$norm" = 000 ]; then
    v="${C}unreachable${N}"
  elif [ "$norm" = 403 ] && { [ "$virg" = 403 ] || [ "$trat" = 403 ]; }; then
    v="${C}restricted access (403 to everything: cannot tell)${N}"
  elif [ "$virg" = 403 ] || [ "$trat" = 403 ]; then
    v="${R}FALSE POSITIVE (benign request blocked)${N}"; fails=$((fails+1))
  elif [ $all403 = 1 ]; then
    v="${G}OK protected${N}"
  elif [[ "$norm" =~ ^30 ]]; then
    v="${Y}redirect: test the final host too${N}"
  else
    v="${R}CHECK: some block not answered with 403${N}"; fails=$((fails+1))
  fi
  printf '%-34s %4s %4s %4s %4s %4s %4s %4s %4s %4s  %s\n' "${h:0:34}" "$norm" "$b1" "$b1b" "$b2" "$b3" "$b4" "$hdr" "$virg" "$trat" "$v"
done
echo
echo "403 = blocked. B3/B4 count only with --optional. A 403 can also come from a WAF/CDN in front:"
echo "check the proxy's own logs to confirm who answered."
[ $fails -eq 0 ]
