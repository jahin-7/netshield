#!/usr/bin/env bash
# One-time root setup for the file-scanning phase. Read it, then run:
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan.sh
#
# What it does:
#   1. apt-get install clamav, clamav-daemon, clamav-freshclam and yara
#   2. stops and disables the clamav-daemon system service, so only the
#      NetShield-managed, unprivileged clamd instance runs (the packaged one
#      would load the full signature database, about 1.2 GB of RAM, at boot)
#   3. downloads the real signature database once with freshclam (needs the
#      network; a few hundred MB) so scans use real signatures
#   4. makes sure the database directory is readable by your account
#   5. prints the installed versions
#
# The clamav-freshclam service is left as packaged: it keeps the signatures
# up to date. Nothing here touches routes, the firewall or interfaces.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo, using the full path" >&2
  exit 1
fi

echo "==> installing clamav and yara"
DEBIAN_FRONTEND=noninteractive apt-get install -y clamav clamav-daemon clamav-freshclam yara

echo "==> disabling the clamav-daemon system service"
systemctl disable --now clamav-daemon.service clamav-daemon.socket 2>/dev/null || true

echo "==> fetching the signature database (stopping the updater service while it runs)"
systemctl stop clamav-freshclam.service 2>/dev/null || true
freshclam || echo "freshclam failed; check the network, then re-run this script"
systemctl enable --now clamav-freshclam.service 2>/dev/null || true

chmod -R a+rX /var/lib/clamav
echo "==> installed:"
clamscan --version
yara --version
ls -lh /var/lib/clamav/*.c[lv]d 2>/dev/null || echo "no signature files found yet"
echo "done. routes, firewall and interfaces were not changed."
