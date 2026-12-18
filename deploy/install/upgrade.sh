#!/usr/bin/env bash
# Upgrade NetShield from this checkout. Order matters: nothing on the machine is changed until the new build
# has been checked against the live configuration and a backup has succeeded. If the new version does not
# become healthy, the previous one is put back automatically.
#
#   make build && npm --prefix apps/dashboard run build
#   sudo deploy/install/upgrade.sh
set -Eeuo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

NEW_D="$SRC/bin/netshieldd"; NEW_C="$SRC/bin/netshieldctl"; NEW_WEB="$SRC/apps/dashboard/dist"
[ -x "$NEW_D" ] && [ -x "$NEW_C" ] || die "build first: make build && npm --prefix apps/dashboard run build"
[ -f "$NEW_WEB/index.html" ] || die "build the dashboard first: npm --prefix apps/dashboard run build"

log "1. check the new build against the live configuration (nothing is changed yet)"
"$NEW_D" --version >/dev/null || die "the new netshieldd does not run"
if [ -r "$ETC_DIR/netshield.env" ]; then
  # netshield.env is a systemd EnvironmentFile, not a shell script: read the one line, never source it.
  NSD_ARGS=$(sed -n 's/^NSD_ARGS=//p' "$ETC_DIR/netshield.env" | head -n1)
  # shellcheck disable=SC2086
  "$NEW_D" $NSD_ARGS config-check || die "the new version rejects a configuration file; fix it first"
fi

log "2. take a backup (an upgrade never starts without one)"
if [ "${SKIP_BACKUP:-0}" != 1 ]; then
  "$SYSTEMCTL" start netshield-backup.service || die "the backup failed; see: journalctl -u netshield-backup"
fi

log "3. save the current version so it can be restored"
SNAP="$ROLLBACK_DIR/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$SNAP/bin" "$SNAP/units"; chmod 700 "$ROLLBACK_DIR" "$SNAP"
for b in netshieldd netshieldctl; do [ -e "$BIN_DIR/$b" ] && cp -p "$BIN_DIR/$b" "$SNAP/bin/"; done
[ -d "$SHARE_DIR/dashboard" ] && cp -a "$SHARE_DIR/dashboard" "$SNAP/dashboard"
for f in $(unit_files); do cp -a "$UNIT_DIR/$f" "$SNAP/units/"; done
for d in "$UNIT_DIR"/netshield-*.service.d; do [ -d "$d" ] && cp -a "$d" "$SNAP/units/"; done
{ "$BIN_DIR/netshieldd" --version 2>/dev/null || echo unknown; } > "$SNAP/version"
log "   saved to $SNAP"

log "   pausing the scheduled jobs until the new version is running"
pause_timers
trap resume_timers EXIT

# From here on the machine is being changed: any error restores the saved version instead of leaving a
# half-installed system.
on_error() {
  trap - ERR
  log "the install failed part-way: restoring the previous version"
  restore_snapshot "$SNAP" || die "the restore also failed; the previous files are in $SNAP (see docs/RECOVERY.md)"
  die "install failed and was rolled back to $(cat "$SNAP/version")"
}
trap on_error ERR

log "4. install the new version"
install -m 755 "$NEW_D" "$NEW_C" "$BIN_DIR"/
rm -rf "$SHARE_DIR/dashboard.new"; mkdir -p "$SHARE_DIR"; cp -a "$NEW_WEB" "$SHARE_DIR/dashboard.new"
rm -rf "$SHARE_DIR/dashboard"; mv "$SHARE_DIR/dashboard.new" "$SHARE_DIR/dashboard"
D="$SRC/deploy/systemd"
install -m 644 "$D"/netshield*.service "$D"/netshield*.timer "$D"/netshield*.target "$UNIT_DIR"/
# every per-unit drop-in directory the checkout ships (the shared hardening one and the 20-*.conf overrides).
# Drop-ins you installed yourself, such as the gateway-role one, are left alone.
for d in "$D"/netshield-*.service.d; do
  n=$(basename "$d"); install -d "$UNIT_DIR/$n"; install -m 644 "$d"/*.conf "$UNIT_DIR/$n"/
done
install -m 644 "$SRC/deploy/logrotate/netshield" "$LOGROTATE_DIR/netshield"

trap - ERR
log "5. restart and check"
restart_services
if wait_healthy; then
  log "healthy: upgraded from $(cat "$SNAP/version") to $("$BIN_DIR/netshieldd" --version)"
  # keep the newest KEEP_SNAPSHOTS
  # shellcheck disable=SC2012
  ls -1dt "$ROLLBACK_DIR"/*/ 2>/dev/null | tail -n +$((KEEP_SNAPSHOTS + 1)) | xargs -r rm -rf
  exit 0
fi
log "the new version did not become healthy within ${HEALTH_WAIT}s: rolling back"
restore_snapshot "$SNAP"
if wait_healthy; then die "rolled back to $(cat "$SNAP/version"); the upgrade did not take effect. See: journalctl -u netshield-api"; fi
die "rolled back but the service is still not healthy; see: journalctl -u netshield-api and docs/RECOVERY.md"
