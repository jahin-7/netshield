#!/usr/bin/env bash
# One-time root setup for the IDS phase. Read it, then run:
#   sudo scripts/setup/root-setup-ids.sh
#
# What it does:
#   1. apt-get install suricata and suricata-update (about 37 packages, many of
#      them small DPDK libraries that Suricata links against)
#   2. disables and stops the suricata system service so only NetShield-managed
#      instances run (the packaged service would otherwise start itself)
#   3. prints the installed versions
#
# It does not touch routes, firewall rules, interfaces or resolv.conf. Suricata
# has no AppArmor profile on this system, so no lab copy of the binary is needed.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi

echo "==> installing suricata"
DEBIAN_FRONTEND=noninteractive apt-get install -y suricata suricata-update

echo "==> disabling the suricata system service"
systemctl disable --now suricata.service 2>/dev/null || true

echo "==> installed:"
suricata -V | head -1
suricata-update --version 2>&1 | head -1
echo "done. routes, firewall and interfaces were not changed."
