#!/usr/bin/env bash
# One-time root setup: make the file-scanning store a noexec mount, so the
# kernel itself refuses to execute anything stored there. Read it, then run:
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-mount.sh
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-mount.sh --uninstall
#
# What it does:
#   1. creates /var/lib/netshield/scan, owned by the account that ran sudo
#   2. appends one line to /etc/fstab (after saving /etc/fstab.netshield-backup):
#        /var/lib/netshield/scan /var/lib/netshield/scan none bind,noexec,nosuid,nodev,nofail 0 0
#      a bind mount of the directory onto itself with the restrictive options;
#      "nofail" means a problem here can never stop the machine booting
#   3. mounts it now and verifies the options and that execution really fails
#
# --uninstall unmounts it and removes that fstab line; stored files stay.
# Nothing here touches routes, the firewall or interfaces.
set -euo pipefail

DIR=/var/lib/netshield/scan
LINE="$DIR $DIR none bind,noexec,nosuid,nodev,nofail 0 0"

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo, using the full path" >&2
  exit 1
fi
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "run it with sudo from your own account (SUDO_USER is empty)" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  umount "$DIR" 2>/dev/null || true
  if grep -qxF "$LINE" /etc/fstab; then
    cp -a /etc/fstab /etc/fstab.netshield-backup
    grep -vxF "$LINE" /etc/fstab.netshield-backup >/etc/fstab
  fi
  echo "unmounted and removed from /etc/fstab; files in $DIR were left alone"
  exit 0
fi

mkdir -p "$DIR"
chown "$OWNER:$(id -gn "$OWNER")" /var/lib/netshield "$DIR"
chmod 700 /var/lib/netshield "$DIR"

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
