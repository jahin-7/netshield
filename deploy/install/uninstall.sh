#!/usr/bin/env bash
# Remove NetShield. By default only the programs and units go: configuration, the state directory (databases,
# reports, accounts) and the backups stay, so a reinstall resumes where this stopped. Data is removed only
# with an explicit flag AND a typed confirmation.
#   sudo deploy/install/uninstall.sh [--purge-data] [--purge-backups]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"
PURGE_DATA=0; PURGE_BACKUPS=0
for a in "$@"; do case "$a" in
  --purge-data) PURGE_DATA=1 ;; --purge-backups) PURGE_BACKUPS=1 ;;
  *) die "unknown option $a" ;; esac; done
if [ $PURGE_DATA = 1 ] || [ $PURGE_BACKUPS = 1 ]; then
  echo "This permanently deletes:"; [ $PURGE_DATA = 1 ] && echo "  $STATE_DIR and $ETC_DIR (databases, accounts, reports, configuration)"
  [ $PURGE_BACKUPS = 1 ] && echo "  ${BACKUP_DIR:-/var/backups/netshield} (the encrypted backups)"
  printf 'Type DELETE-NETSHIELD-DATA to continue: '; read -r ans
  [ "$ans" = DELETE-NETSHIELD-DATA ] || die "not confirmed; nothing was removed"
fi

log "1. stop and disable"
"$SYSTEMCTL" disable --now netshield.target netshield-gateway.target 2>/dev/null || true
for u in $(unit_files); do "$SYSTEMCTL" disable --now "$u" 2>/dev/null || true; done

log "2. remove programs, dashboard, units and log settings"
rm -f "$BIN_DIR/netshieldd" "$BIN_DIR/netshieldctl"
rm -rf "$SHARE_DIR/dashboard"; rmdir "$SHARE_DIR" 2>/dev/null || true
for f in $(unit_files); do rm -f "$UNIT_DIR/$f"; done
rm -rf "$UNIT_DIR/netshield-.service.d" "$UNIT_DIR/netshield-restore-test.service.d"
rm -f "$LOGROTATE_DIR/netshield" "$JOURNALD_DIR/netshield.conf"
"$SYSTEMCTL" daemon-reload; "$SYSTEMCTL" reset-failed 2>/dev/null || true

if [ $PURGE_DATA = 1 ]; then log "3. remove data"; rm -rf "$STATE_DIR" "$ETC_DIR" "$ROLLBACK_DIR"; fi
if [ $PURGE_BACKUPS = 1 ]; then log "4. remove backups"; rm -rf "${BACKUP_DIR:-/var/backups/netshield}"; fi
log "done. Not touched: Tailscale (run 'sudo tailscale serve reset' to stop publishing), ntfy, restic, the netshield account."
