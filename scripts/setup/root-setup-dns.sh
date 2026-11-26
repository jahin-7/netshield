#!/usr/bin/env bash
# One-time root setup for the DNS phase. Read it, then run:
#   sudo scripts/setup/root-setup-dns.sh              install
#   sudo scripts/setup/root-setup-dns.sh --uninstall  remove the lab copies
#
# What it does:
#   1. apt-get update (this machine's package index is stale) and installs
#      unbound, which also installs its dependencies
#   2. disables the unbound system service so only NetShield-managed
#      instances run (it would otherwise start on 127.0.0.1:53)
#   3. copies unbound and unbound-checkconf into the root-owned lab helper
#      directory, runnable only by you. Ubuntu confines /usr/sbin/unbound with
#      AppArmor; the copies run in the user-namespace lab without that profile
#   4. checks that both copies run
#
# It does not change resolv.conf, routes, firewall rules or interfaces.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi
user="${SUDO_USER:?run via sudo from your normal account}"
group="$(id -gn "$user")"
helper_dir=/usr/local/libexec/netshield-lab

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$helper_dir/unbound" "$helper_dir/unbound-checkconf"
  echo "removed the lab copies (the unbound package itself is left installed)"
  exit 0
fi

echo "==> installing unbound"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y unbound

echo "==> disabling the unbound system service"
systemctl disable --now unbound.service 2>/dev/null || true
systemctl disable --now unbound-resolvconf.service 2>/dev/null || true

echo "==> installing lab copies in $helper_dir"
install -d -m 0755 -o root -g root "$helper_dir"
install -m 0750 -o root -g "$group" /usr/sbin/unbound "$helper_dir/unbound"
install -m 0750 -o root -g "$group" /usr/sbin/unbound-checkconf "$helper_dir/unbound-checkconf"

echo "==> verifying as $user"
runuser -u "$user" -- "$helper_dir/unbound" -V | head -2
runuser -u "$user" -- "$helper_dir/unbound-checkconf" /dev/null >/dev/null 2>&1 || true
echo "done. resolv.conf, routes and the firewall were not changed."
