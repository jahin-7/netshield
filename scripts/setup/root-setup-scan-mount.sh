#!/usr/bin/env bash
# One-time root setup: make the file-scanning store a noexec mount, so the
# kernel itself refuses to execute anything stored there. Read it, then run:
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-mount.sh
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-mount.sh --uninstall
#   sudo .../root-setup-scan-mount.sh --store /var/lib/netshield/scan --owner netshield   (gateway role)
#
# The default store, /var/lib/netshield-scan, is for the lab tests, which run as your account. It sits
# outside /var/lib/netshield on purpose: that directory belongs to the netshield service account with
# mode 0700 and this script never changes it. The gateway role's scanner runs as netshield and uses
# /var/lib/netshield/scan, set up with --store and --owner.
#
# What it does:
#   1. creates the store, owned by the account that ran sudo (or --owner)
#   2. appends one line to /etc/fstab (after saving /etc/fstab.netshield-backup):
#        STORE STORE none bind,noexec,nosuid,nodev,nofail 0 0
#      a bind mount of the directory onto itself with the restrictive options;
#      "nofail" means a problem here can never stop the machine booting
#   3. mounts it now and verifies the options and that execution really fails
#   4. for the default store only: removes the lab mount an older version made at
#      /var/lib/netshield/scan (unmounted and taken out of /etc/fstab; files stay)
#
# --uninstall unmounts the store and removes its fstab line; stored files stay.
# Nothing here touches routes, the firewall or interfaces.
set -euo pipefail

DIR=/var/lib/netshield-scan
OWNER="${SUDO_USER:-}"
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) UNINSTALL=1 ;;
    --store) DIR="${2:?--store needs a directory}"; shift ;;
    --owner) OWNER="${2:?--owner needs an account}"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
  shift
done
case "$DIR" in /var/lib/netshield-scan|/var/lib/netshield/scan) ;; *) echo "the store must be /var/lib/netshield-scan or /var/lib/netshield/scan" >&2; exit 1 ;; esac
line_for() { printf '%s %s none bind,noexec,nosuid,nodev,nofail 0 0' "$1" "$1"; }
LINE="$(line_for "$DIR")"
drop_line() {
  if grep -qxF "$1" /etc/fstab; then
    cp -a /etc/fstab /etc/fstab.netshield-backup
    grep -vxF "$1" /etc/fstab.netshield-backup >/etc/fstab
  fi
}

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo, using the full path" >&2
  exit 1
fi
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "run it with sudo from your own account, or give --owner" >&2; exit 1; }
id "$OWNER" >/dev/null 2>&1 || { echo "no such account: $OWNER" >&2; exit 1; }

if [ "$UNINSTALL" = 1 ]; then
  umount "$DIR" 2>/dev/null || true
  drop_line "$LINE"
  echo "unmounted and removed from /etc/fstab; files in $DIR were left alone"
  exit 0
fi

if [ "$DIR" = /var/lib/netshield-scan ]; then
  OLD=/var/lib/netshield/scan
  if grep -qxF "$(line_for "$OLD")" /etc/fstab || findmnt -n "$OLD" >/dev/null 2>&1; then
    umount "$OLD" 2>/dev/null || true
    drop_line "$(line_for "$OLD")"
    echo "removed the old lab mount at $OLD (its files were left alone)"
  fi
fi

# Only the store itself is created and changed. /var/lib/netshield, if the store is inside it, must
# already exist and is left exactly as it is.
[ "$DIR" = /var/lib/netshield-scan ] || [ -d /var/lib/netshield ] || { echo "/var/lib/netshield does not exist: install NetShield first" >&2; exit 1; }
mkdir -p "$DIR"
chown "$OWNER:$(id -gn "$OWNER")" "$DIR"
chmod 700 "$DIR"

if ! grep -qxF "$LINE" /etc/fstab; then
  cp -a /etc/fstab /etc/fstab.netshield-backup
  printf '%s\n' "$LINE" >>/etc/fstab
  echo "added to /etc/fstab (backup: /etc/fstab.netshield-backup)"
fi
systemctl daemon-reload 2>/dev/null || true
findmnt -n "$DIR" >/dev/null || mount "$DIR"

opts="$(findmnt -n -o OPTIONS "$DIR")"
echo "mount options: $opts"
for o in noexec nosuid nodev; do
  case ",$opts," in *",$o,"*) ;; *) echo "FAILED: $o is missing from the mount options" >&2; exit 1 ;; esac
done

# Prove it: an executable script placed here must not run, as the owner.
t="$DIR/.noexec-check.$$"
printf '#!/bin/sh\necho ran\n' >"$t"
chown "$OWNER" "$t"
chmod 755 "$t"
if sudo -u "$OWNER" "$t" >/dev/null 2>&1; then
  rm -f "$t"
  echo "FAILED: a script placed in $DIR still executed" >&2
  exit 1
fi
rm -f "$t"
echo "verified: execution inside $DIR is refused by the kernel."
echo "done. routes, firewall and interfaces were not changed."
