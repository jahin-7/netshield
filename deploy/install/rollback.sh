#!/usr/bin/env bash
# Put a previous version back. With no argument it restores the newest snapshot; list them with --list.
#   sudo deploy/install/rollback.sh [--list | SNAPSHOT_NAME]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
case "${1:-}" in
  --list) ls -1 "$ROLLBACK_DIR" 2>/dev/null | sort -r; exit 0 ;;
esac
need_root "$@"
name=${1:-$(ls -1 "$ROLLBACK_DIR" 2>/dev/null | sort -r | head -n1)}
[ -n "$name" ] || die "no snapshot exists in $ROLLBACK_DIR"
case "$name" in */*|.*) die "give a snapshot name from --list, not a path" ;; esac
log "restoring $name ($(cat "$ROLLBACK_DIR/$name/version" 2>/dev/null || echo unknown version))"
pause_timers
trap resume_timers EXIT
restore_snapshot "$ROLLBACK_DIR/$name"
wait_healthy && log "healthy" || die "restored, but the service is not healthy; see: journalctl -u netshield-api"
