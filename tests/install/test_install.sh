#!/usr/bin/env bash
# Tests the upgrade, rollback and uninstall scripts in a sandbox: no root, no real systemd. A fake systemctl
# records its calls; fake programs stand in for the binaries. What is checked is the order of operations
# and the state of the files after each outcome.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $*"; }
check() { local d=$1; shift; if "$@"; then ok; else bad "$d"; fi; }
eq()   { [ "$1" = "$2" ]; }

new_sandbox() {
  T=$(mktemp -d); export NOROOT=1 HEALTH_WAIT=2
  export BIN_DIR=$T/bin SHARE_DIR=$T/share UNIT_DIR=$T/units ETC_DIR=$T/etc STATE_DIR=$T/state LOGROTATE_DIR=$T/lr \
         JOURNALD_DIR=$T/jd ROLLBACK_DIR=$T/rollback BACKUP_DIR=$T/backups SYSTEMCTL=$T/systemctl SRC=$T/src
  mkdir -p "$BIN_DIR" "$SHARE_DIR/dashboard" "$UNIT_DIR/netshield-.service.d" "$ETC_DIR" "$STATE_DIR" "$LOGROTATE_DIR" "$JOURNALD_DIR" "$BACKUP_DIR"
  fake_bin() { printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = --version ] && { echo %s; exit 0; }; [ "$a" = config-check ] && exit %s; done\nexit 0\n' "$2" "${3:-0}" > "$1"; chmod +x "$1"; }
  # the installed version is v1
  fake_bin "$BIN_DIR/netshieldd" v1; fake_bin "$BIN_DIR/netshieldctl" v1
  echo v1 > "$SHARE_DIR/dashboard/index.html"
  echo v1 > "$UNIT_DIR/netshield-api.service"; echo v1 > "$UNIT_DIR/netshield-old.timer"
  echo v1 > "$UNIT_DIR/netshield-.service.d/10-hardening.conf"
  echo secret > "$STATE_DIR/dashboard.db"; echo '{}' > "$ETC_DIR/notify.json"; echo r > "$BACKUP_DIR/repo"
  # the checkout holds v2
  mkdir -p "$SRC/deploy/systemd/netshield-response.service.d"; echo v2 > "$SRC/deploy/systemd/netshield-response.service.d/20-privileges.conf"
  mkdir -p "$SRC/bin" "$SRC/apps/dashboard/dist" "$SRC/deploy/systemd/netshield-.service.d" "$SRC/deploy/systemd/netshield-restore-test.service.d" "$SRC/deploy/logrotate"
  fake_bin "$SRC/bin/netshieldd" v2 "${CFG_EXIT:-0}"; fake_bin "$SRC/bin/netshieldctl" v2
  echo v2 > "$SRC/apps/dashboard/dist/index.html"
  echo v2 > "$SRC/deploy/systemd/netshield-api.service"; echo v2 > "$SRC/deploy/systemd/netshield.target"; echo v2 > "$SRC/deploy/systemd/netshield-notify.timer"
  echo v2 > "$SRC/deploy/systemd/netshield-.service.d/10-hardening.conf"
  echo v2 > "$SRC/deploy/systemd/netshield-restore-test.service.d/20-restore.conf"; echo v2 > "$SRC/deploy/logrotate/netshield"
  printf 'NSD_ARGS=--state-dir %s\n' "$STATE_DIR" > "$ETC_DIR/netshield.env"
  CALLS=$T/calls; : > "$CALLS"
  cat > "$SYSTEMCTL" <<SH
#!/bin/sh
echo "\$*" >> "$CALLS"
[ "\$1 \$2" = "start netshield-backup.service" ] && [ -e "$T/backup-fails" ] && exit 1
exit 0
SH
  chmod +x "$SYSTEMCTL"
  export HEALTH_CMD="[ \"\$($BIN_DIR/netshieldd --version)\" != v2-bad ]"
}
snaps() { ls -1 "$ROLLBACK_DIR" 2>/dev/null | wc -l | tr -d ' '; }
UP="$REPO/deploy/install/upgrade.sh"; RB="$REPO/deploy/install/rollback.sh"; UN="$REPO/deploy/install/uninstall.sh"

echo "== good upgrade"
new_sandbox
mkdir -p "$UNIT_DIR/netshield-gw.service.d"; echo mine > "$UNIT_DIR/netshield-gw.service.d/20-mine.conf"
out=$("$UP" 2>&1); rc=$?
check "upgrade succeeds ($rc: $out)" eq $rc 0
check "binary is v2" eq "$("$BIN_DIR/netshieldd" --version)" v2
check "dashboard replaced" eq "$(cat "$SHARE_DIR/dashboard/index.html")" v2
check "unit replaced" eq "$(cat "$UNIT_DIR/netshield-api.service")" v2
check "hardening drop-in replaced" eq "$(cat "$UNIT_DIR/netshield-.service.d/10-hardening.conf")" v2
check "a per-unit privileges drop-in is installed" eq "$(cat "$UNIT_DIR/netshield-response.service.d/20-privileges.conf")" v2
check "one snapshot kept" eq "$(snaps)" 1
check "snapshot holds v1 binary" eq "$("$ROLLBACK_DIR"/*/bin/netshieldd --version)" v1
check "backup ran before the restart" bash -c "grep -n 'start netshield-backup' '$CALLS' | head -1 | cut -d: -f1 | { read b; r=\$(grep -n 'restart netshield-api' '$CALLS' | head -1 | cut -d: -f1); [ \"\$b\" -lt \"\$r\" ]; }"
check "state and config untouched" eq "$(cat "$STATE_DIR/dashboard.db")$(cat "$ETC_DIR/notify.json")" 'secret{}'

check "the timers are paused before the new files go in" bash -c "s=\$(grep -n '^stop netshield-old.timer' '$CALLS' | cut -d: -f1); d=\$(grep -n '^daemon-reload' '$CALLS' | head -1 | cut -d: -f1); [ -n \"\$s\" ] && [ \"\$s\" -lt \"\$d\" ]"
check "the timers are started again after the restart" bash -c "r=\$(grep -n 'restart netshield-api' '$CALLS' | tail -1 | cut -d: -f1); s=\$(grep -n '^start .*netshield-old.timer' '$CALLS' | tail -1 | cut -d: -f1); [ -n \"\$s\" ] && [ \"\$s\" -gt \"\$r\" ]"
check "a drop-in you installed yourself survives an upgrade" bash -c "[ -e '$UNIT_DIR/netshield-gw.service.d/20-mine.conf' ]"

echo "== manual rollback after a good upgrade"
out=$("$RB" 2>&1); rc=$?
check "rollback succeeds ($rc: $out)" eq $rc 0
check "binary back to v1" eq "$("$BIN_DIR/netshieldd" --version)" v1
check "dashboard back to v1" eq "$(cat "$SHARE_DIR/dashboard/index.html")" v1
check "unit back to v1" eq "$(cat "$UNIT_DIR/netshield-api.service")" v1
check "a unit added by the upgrade is removed" bash -c "[ ! -e '$UNIT_DIR/netshield.target' ]"
check "a drop-in directory added by the upgrade is removed" bash -c "[ ! -e '$UNIT_DIR/netshield-response.service.d' ]"
check "--list shows the snapshot" eq "$("$RB" --list | wc -l | tr -d ' ')" 1
check "a path is refused" bash -c "! '$RB' ../x >/dev/null 2>&1"

echo "== new version rejects the configuration: nothing changes"
CFG_EXIT=1 new_sandbox
out=$(CFG_EXIT=1 "$UP" 2>&1); rc=$?
check "upgrade refused" bash -c "[ $rc -ne 0 ]"
check "refused because of the configuration" bash -c "echo '$out' | grep -q 'rejects a configuration file'"
check "binary still v1" eq "$("$BIN_DIR/netshieldd" --version)" v1
check "no snapshot, no restart" eq "$(snaps)$(grep -c restart "$CALLS")" 00

echo "== backup fails: nothing changes"
new_sandbox; touch "$T/backup-fails"
out=$("$UP" 2>&1); rc=$?
check "upgrade refused" bash -c "[ $rc -ne 0 ]"
check "refused because of the backup" bash -c "echo '$out' | grep -q 'backup failed'"
check "binary still v1" eq "$("$BIN_DIR/netshieldd" --version)" v1
check "dashboard still v1" eq "$(cat "$SHARE_DIR/dashboard/index.html")" v1

echo "== the new version is unhealthy: automatic rollback"
new_sandbox
printf '#!/bin/sh\n[ "$1" = --version ] && { echo v2-bad; exit 0; }\nexit 0\n' > "$SRC/bin/netshieldd"
out=$("$UP" 2>&1); rc=$?
check "upgrade reports failure" bash -c "[ $rc -ne 0 ]"
check "binary rolled back to v1" eq "$("$BIN_DIR/netshieldd" --version)" v1
check "dashboard rolled back" eq "$(cat "$SHARE_DIR/dashboard/index.html")" v1
check "unit rolled back" eq "$(cat "$UNIT_DIR/netshield-api.service")" v1
check "the new drop-in directory is gone after the rollback" bash -c "[ ! -e '$UNIT_DIR/netshield-response.service.d' ]"
check "the message says it rolled back" bash -c "echo '$out' | grep -q 'rolling back'"
check "the timers run again after an automatic rollback" bash -c "tail -1 '$CALLS' | grep -q '^start .*netshield-old.timer'"

echo "== the install fails part-way: rolled back, not left half-installed"
new_sandbox
rm -f "$SRC/deploy/systemd/netshield-notify.timer" "$SRC/deploy/systemd/netshield-api.service"   # the glob for .service files now fails
chmod 000 "$SRC/deploy/systemd/netshield.target"
out=$("$UP" 2>&1); rc=$?
chmod 644 "$SRC/deploy/systemd/netshield.target"
check "upgrade reports failure" bash -c "[ $rc -ne 0 ]"
check "binary restored to v1" eq "$("$BIN_DIR/netshieldd" --version)" v1
check "dashboard restored to v1" eq "$(cat "$SHARE_DIR/dashboard/index.html")" v1
check "unit restored to v1" eq "$(cat "$UNIT_DIR/netshield-api.service")" v1
check "the timers run again after a failed install" bash -c "grep -q '^start .*netshield-old.timer' '$CALLS'"

echo "== uninstall"
new_sandbox; "$UP" >/dev/null 2>&1
out=$("$UN" 2>&1); rc=$?
check "uninstall succeeds ($rc)" eq $rc 0
check "programs removed" bash -c "[ ! -e '$BIN_DIR/netshieldd' ] && [ ! -e '$SHARE_DIR/dashboard' ]"
check "units and drop-in directories removed" bash -c "[ -z \"\$(ls '$UNIT_DIR' | grep netshield)\" ]"
check "data and config and backups kept" eq "$(cat "$STATE_DIR/dashboard.db")$(cat "$ETC_DIR/notify.json")$(cat "$BACKUP_DIR/repo")" 'secret{}r'
out=$(echo nope | "$UN" --purge-data 2>&1); rc=$?
check "purge without the confirmation refuses" bash -c "[ $rc -ne 0 ] && [ -e '$STATE_DIR/dashboard.db' ]"
out=$(echo DELETE-NETSHIELD-DATA | "$UN" --purge-data 2>&1); rc=$?
check "purge with the confirmation removes the data" bash -c "[ ! -e '$STATE_DIR' ] && [ ! -e '$ETC_DIR' ]"
check "purge-data alone keeps the backups" bash -c "[ -e '$BACKUP_DIR/repo' ]"

echo; echo "install tests: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
