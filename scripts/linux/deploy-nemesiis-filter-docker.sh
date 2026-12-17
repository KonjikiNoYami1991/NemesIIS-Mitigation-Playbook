#!/usr/bin/env bash
# Controlled deployment of a NemesIIS mod_rewrite filter file into an Apache container.
#
#   DRY RUN (default, changes nothing):
#     deploy-nemesiis-filter-docker.sh -c CONTAINER -t HOST_RULES_FILE -n NEW_RULES_FILE
#   APPLY (backup + replace + syntax check, automatic restore on failure, no reload):
#     ... --apply
#   APPLY AND RELOAD (graceful):
#     ... --apply --reload
#   ROLLBACK:
#     deploy-nemesiis-filter-docker.sh -c CONTAINER -t HOST_RULES_FILE --rollback BACKUP_FILE [--reload]
#
# Options: -b BACKUP_DIR (default /var/backups/nemesiis, must be OUTSIDE the Apache include tree)
#
# EXPERIMENTAL. Review before use, run only with change approval on systems you administer.
# The file is rewritten IN PLACE (same inode) so single-file bind mounts keep working.
# Nothing is reloaded without --reload. Output contains paths: do not commit it.
set -euo pipefail

container=""; target=""; newfile=""; backup_dir="/var/backups/nemesiis"
apply=0; reload=0; rollback=""

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c) container="$2"; shift 2 ;;
    -t) target="$2"; shift 2 ;;
    -n) newfile="$2"; shift 2 ;;
    -b) backup_dir="$2"; shift 2 ;;
    --apply) apply=1; shift ;;
    --reload) reload=1; shift ;;
    --rollback) rollback="$2"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$container" && -n "$target" ]] || die "-c CONTAINER and -t HOST_RULES_FILE are required (see --help)"
[[ -n "$rollback" || -n "$newfile" ]] || die "-n NEW_RULES_FILE or --rollback BACKUP_FILE is required"
command -v docker >/dev/null || die "docker not found"
[[ -f "$target" ]] || die "target file not found on host: $target"
target=$(readlink -f -- "$target")

# --- 1. Container and Apache binary ------------------------------------------------------
[[ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" == "true" ]] || die "container not running: $container"
image=$(docker inspect -f '{{.Config.Image}}' "$container")
if docker exec "$container" sh -c 'command -v httpd' >/dev/null 2>&1; then
  ctl=(httpd); graceful=(httpd -k graceful)
elif docker exec "$container" sh -c 'command -v apache2ctl' >/dev/null 2>&1; then
  ctl=(apache2ctl); graceful=(apache2ctl graceful)
else
  die "neither httpd nor apache2ctl found in $container"
fi
log "container=$container image=$image ctl=${ctl[*]}"
log "Apache version: $(docker exec "$container" "${ctl[@]}" -v 2>/dev/null | head -1)"

# --- 2. Map the host file to its path inside the container --------------------------------
cpath=""
while IFS='|' read -r src dst; do
  [[ -z "$src" ]] && continue
  src=$(readlink -f -- "$src" 2>/dev/null || echo "$src")
  if [[ "$target" == "$src" ]]; then cpath="$dst"; break; fi
  if [[ "$target" == "$src"/* ]]; then cpath="$dst${target#"$src"}"; break; fi
done < <(docker inspect -f '{{range .Mounts}}{{.Source}}|{{.Destination}}{{"\n"}}{{end}}' "$container")
[[ -n "$cpath" ]] || die "$target is not inside any bind mount of $container: editing it would have no effect"
log "host file $target -> container path $cpath"

# --- 3. Is the file actually included by the running configuration? ----------------------
includes=$(docker exec "$container" "${ctl[@]}" -t -D DUMP_INCLUDES 2>&1 || true)
n_inc=$(grep -cF -- "$cpath" <<<"$includes" || true)
[[ "$n_inc" -gt 0 ]] || die "$cpath does not appear in DUMP_INCLUDES: the filter is not loaded. Fix the Include first."
log "file is included $n_inc time(s) in the loaded configuration (e.g. once per VirtualHost)"

# --- 4. Choose the source (new file or backup) and compare --------------------------------
src_file="${rollback:-$newfile}"
[[ -f "$src_file" ]] || die "file not found: $src_file"
log "live   sha256 $(sha256sum "$target" | cut -d' ' -f1)"
log "source sha256 $(sha256sum "$src_file" | cut -d' ' -f1)  ($src_file)"
if cmp -s "$target" "$src_file"; then log "source is identical to the live file: nothing to do"; exit 0; fi
echo "----- diff live -> source -----"; diff -u "$target" "$src_file" || true; echo "-------------------------------"

# --- 5. Pre-validate the source in a throwaway container (live config untouched) ---------
log "pre-validating in a throwaway container from the same image..."
pv=$(mktemp)
if docker run --rm --network none --volumes-from "$container" \
     -v "$(readlink -f -- "$src_file")":"$cpath":ro --entrypoint "${ctl[0]}" "$image" -t >"$pv" 2>&1; then
  log "pre-validation: $(tail -1 "$pv")"
else
  cat "$pv" >&2; rm -f "$pv"
  die "pre-validation failed: live configuration NOT modified"
fi
rm -f "$pv"

if [[ $apply -eq 0 && -z "$rollback" ]]; then
  log "DRY RUN complete. Nothing was changed. Re-run with --apply (and --reload) after approval."
  exit 0
fi

# --- 6. Backup outside the include tree, then replace in place ----------------------------
mkdir -p -- "$backup_dir"
case "$(readlink -f -- "$backup_dir")/" in "$(dirname "$target")"/*) die "backup dir must be outside the include directory";; esac
backup="$backup_dir/$(basename "$target").$(date -u +%Y%m%dT%H%M%SZ).bak"
cp -p -- "$target" "$backup"
log "backup written: $backup (sha256 $(sha256sum "$backup" | cut -d' ' -f1))"

cat -- "$src_file" > "$target"     # in place: same inode, same owner and mode
log "live file replaced in place"

# --- 7. Syntax check in the running container; restore automatically on failure ----------
if ! docker exec "$container" "${ctl[@]}" -t; then
  cat -- "$backup" > "$target"
  docker exec "$container" "${ctl[@]}" -t || true
  die "syntax check failed in the running container: previous file RESTORED, no reload performed"
fi
log "syntax check in running container: OK"

if [[ $reload -eq 0 ]]; then
  log "NOT reloaded (no --reload). The running Apache still uses the previous rules."
  log "Rollback command: $0 -c $container -t $target --rollback $backup --reload"
  exit 0
fi

# --- 8. Graceful reload and health check --------------------------------------------------
t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker exec "$container" "${graceful[@]}"
sleep 3
[[ "$(docker inspect -f '{{.State.Running}}' "$container")" == "true" ]] || die "container stopped after reload! Restore with: $0 -c $container -t $target --rollback $backup --reload"
log "graceful reload done at $t0 (UTC); container running"
docker logs --since "$t0" "$container" 2>&1 | grep -iE 'error|emerg|alert|crit' | tail -5 || true
log "Rollback command: $0 -c $container -t $target --rollback $backup --reload"
log "Next: run the external tests (lab-test-nemesiis-rule.py --authorized --tls ...) and correlate with backend logs."
