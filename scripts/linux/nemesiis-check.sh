#!/usr/bin/env bash
# One entry point for every Linux check. Works from a clone of the repository, or straight from
# memory without saving any file (see docs/23-run-without-download.md for the one-line command).
#
#   nemesiis-check.sh analyze  [options]     on the proxy: version, rules, VirtualHosts, logs; writes a profile
#   nemesiis-check.sh external [options]     from a client: quick test, one line per host
#   nemesiis-check.sh full     [options]     from a client: every case of the lab harness
#   nemesiis-check.sh verify   --rules FILE  on the proxy: deployed rules against the published file
#   nemesiis-check.sh hunt     LOG [LOG ...] search attempts in access logs
#   nemesiis-check.sh all      --authorized  analyze, then external and full on the names found
#
# Options after the command go to the underlying script (add --help to see them).
# When it runs from memory, each script is downloaded over HTTPS and executed ONLY if its SHA-256
# is the one written below; nothing is written to disk. If a hash differs, nothing runs.
set -uo pipefail

BASE=${NEMESIIS_BASE_URL:-https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main}
# Updated by scripts/dev/update-hashes.sh
sha_of() { case "$1" in
  scripts/linux/apache-analyze.sh)          echo fbbf927e02abf73afbd5eba47a78a8ae6caeef9cdc5943f335e7d9b9cd1f1560 ;;
  scripts/linux/apache-log-hunt.sh)         echo 83541c112083f63ba318659babc47edeb53d0f559a925fca2dc66a00886e2875 ;;
  scripts/linux/external-block-test.sh)     echo a91f07c697af9ffc9f7f52df8107c0e67bd0373a5318b483f87e44a24ea9564a ;;
  scripts/linux/lab-test-nemesiis-rule.py)  echo af97ef420096188b0c80742309fc494e03c5595465d2e96584fa8da3edee3f81 ;;
  scripts/linux/proxy-rules-verify.sh)      echo 8cbf84877c54301242493976d2062a2fb4f7d8a32e80e23b901070a70ca8e8e5 ;;
  apache/nemesiis-v4-global-if.conf)        echo a077e01cc4609bf57e0dd990099c858c5fd6e0bd7b6d2871a95c8ceb078fa35b ;;
esac; }

root=""; src=${BASH_SOURCE[0]:-}
if [ -n "$src" ] && [ -f "$src" ]; then
  root=$(cd "$(dirname "$src")/../.." && pwd); [ -f "$root/scripts/linux/apache-analyze.sh" ] || root=""; fi

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }
load() { # path -> prints the script, or fails
  local text got want
  if [ -n "$root" ]; then cat -- "$root/$1"; return; fi
  text=$(curl -fsSL --proto '=https,http' --max-time 30 "$BASE/$1") || { echo "Cannot download $1" >&2; return 1; }
  want=$(sha_of "$1"); got=$(printf '%s\n' "$text" | sha256)
  if [ -z "$want" ] || [ "$got" != "$want" ]; then
    echo "Hash mismatch for $1: NOT executed. Take the current command from the README and try again." >&2; return 1; fi
  printf '%s\n' "$text"
}
usage() { cat <<'U'
Usage: nemesiis-check.sh COMMAND [options]

  analyze   on the proxy: Apache version, rules, VirtualHosts, logs   [--profile-out FILE]
  external  from a client: quick test, one line per host              HOST ... | --profile FILE
  full      from a client: every case of the lab harness              --host HOST | --profile FILE
  verify    on the proxy: deployed rules against the published file   --rules FILE
  hunt      search attempts in access logs                            [--summary] LOG ...
  all       analyze, then external and full on the names found        --authorized

Add --help after a command for its options. Test only hosts you are authorized to test.
U
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  analyze)
    s=$(load scripts/linux/apache-analyze.sh) && h=$(load scripts/linux/apache-log-hunt.sh) || exit 2
    NEMESIIS_LOG_HUNT=$h bash -c "$s" apache-analyze.sh "$@" ;;
  external)
    s=$(load scripts/linux/external-block-test.sh) || exit 2; bash -c "$s" external-block-test.sh "$@" ;;
  full)
    command -v python3 >/dev/null 2>&1 || { echo "python3 is required for the full test" >&2; exit 2; }
    s=$(load scripts/linux/lab-test-nemesiis-rule.py) || exit 2; python3 -I -c "$s" "$@" ;;
  hunt)
    s=$(load scripts/linux/apache-log-hunt.sh) || exit 2; bash -c "$s" apache-log-hunt.sh "$@" ;;
  verify)
    s=$(load scripts/linux/proxy-rules-verify.sh) && r=$(load apache/nemesiis-v4-global-if.conf) || exit 2
    case " $* " in *" --reference "*|*" --help "*) bash -c "$s" proxy-rules-verify.sh "$@" ;;
      *) bash -c "$s" proxy-rules-verify.sh --reference <(printf '%s\n' "$r") "$@" ;; esac ;;
  all)
    [ "${1:-}" = --authorized ] || { echo "\"all\" sends test requests to every name found on this proxy: run it as  all --authorized" >&2; exit 2; }
    shift
    a=$(load scripts/linux/apache-analyze.sh) && h=$(load scripts/linux/apache-log-hunt.sh) \
      && e=$(load scripts/linux/external-block-test.sh) && f=$(load scripts/linux/lab-test-nemesiis-rule.py) || exit 2
    rc=0
    profile=$(NEMESIIS_LOG_HUNT=$h bash -c "$a" apache-analyze.sh "$@" --profile-out -) || rc=1
    [ -n "$profile" ] || exit 2
    printf '\n'; printf '%s' "$profile" | bash -c "$e" external-block-test.sh --authorized --profile - || rc=1
    if command -v python3 >/dev/null 2>&1; then
      printf '\n'; printf '%s' "$profile" | python3 -I -c "$f" --authorized --failures-only --profile - || rc=1
    else echo "Full test skipped: python3 is not installed"; fi
    printf '\nTested from this machine: firewalls, NAT and address restrictions are not proven. Repeat "external" from outside.\n'
    exit $rc ;;
  -h|--help|help) usage ;;
  *) usage >&2; exit 2 ;;
esac
