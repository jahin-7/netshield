# Shared settings for upgrade.sh, rollback.sh and uninstall.sh. Every path can be overridden, which is how the
# scripts are tested without root.
: "${SRC:=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"        # the repository checkout
: "${BIN_DIR:=/usr/local/bin}"
: "${SHARE_DIR:=/usr/local/share/netshield}"
: "${UNIT_DIR:=/etc/systemd/system}"
: "${ETC_DIR:=/etc/netshield}"
: "${STATE_DIR:=/var/lib/netshield}"
: "${LOGROTATE_DIR:=/etc/logrotate.d}"
: "${JOURNALD_DIR:=/etc/systemd/journald.conf.d}"
: "${ROLLBACK_DIR:=/var/lib/netshield-upgrade}"                       # outside the state dir: root-owned
: "${SYSTEMCTL:=systemctl}"
: "${KEEP_SNAPSHOTS:=5}"
: "${HEALTH_CMD:=curl -fsS -m 3 http://127.0.0.1:8480/api/v1/health}"
: "${HEALTH_WAIT:=30}"
: "${NOROOT:=0}"                                                      # tests only

need_root() { [ "$NOROOT" = 1 ] || [ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0 $*" >&2; exit 1; }; }
log() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# The files an upgrade replaces, relative to their install directories.
unit_files() { (cd "$UNIT_DIR" && ls netshield*.service netshield*.timer netshield*.target 2>/dev/null; true); }

wait_healthy() {
  local i
  for ((i = 0; i < HEALTH_WAIT; i++)); do
    if eval "$HEALTH_CMD" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

# pause_timers stops every active NetShield timer, so no scheduled job starts the new binary while the old
# dashboard is still running or while files are half replaced; resume_timers starts them again. Callers
# set "trap resume_timers EXIT" so the timers come back on every exit path, including a rollback.
PAUSED_TIMERS=""
pause_timers() {
  local t
  for t in $(unit_files | grep '\.timer$'); do
    if "$SYSTEMCTL" is-active --quiet "$t"; then
      "$SYSTEMCTL" stop "$t"
      PAUSED_TIMERS="$PAUSED_TIMERS $t"
    fi
  done
}
resume_timers() {
  [ -z "$PAUSED_TIMERS" ] && return 0
  # shellcheck disable=SC2086 # a list of unit names
  "$SYSTEMCTL" start $PAUSED_TIMERS || log "warning: could not restart the timers:$PAUSED_TIMERS"
  PAUSED_TIMERS=""
}

restart_services() {
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" restart netshield-api.service
}

# restore_snapshot DIR puts the binaries, dashboard and unit files saved in DIR back.
restore_snapshot() {
  local s=$1
  [ -d "$s" ] || die "no snapshot at $s"
  [ -d "$s/bin" ] && cp -p "$s"/bin/* "$BIN_DIR"/
  if [ -d "$s/dashboard" ]; then rm -rf "$SHARE_DIR/dashboard"; mkdir -p "$SHARE_DIR"; cp -a "$s/dashboard" "$SHARE_DIR/dashboard"; fi
  if [ -d "$s/units" ]; then
    for f in $(unit_files); do [ -e "$s/units/$f" ] || rm -f "$UNIT_DIR/$f"; done
    # drop-in directories that did not exist in the snapshot came with the new version: remove them
    for d in "$UNIT_DIR"/netshield-*.service.d; do [ -d "$d" ] && [ ! -d "$s/units/$(basename "$d")" ] && rm -rf "$d"; done
    cp -a "$s/units"/. "$UNIT_DIR"/
  fi
  restart_services
}
