#!/usr/bin/env bash
# One-time root setup for the NetShield dev lab. Read it, then run:
#   sudo scripts/setup/root-setup.sh            install
#   sudo scripts/setup/root-setup.sh --uninstall  remove the helper and profile
#
# What it does:
#   1. apt-installs golang-go, iperf3, fping, gitleaks
#   2. copies /usr/bin/unshare to a root-owned helper only you can execute
#   3. installs an AppArmor profile that lets only that helper create user
#      namespaces (the system-wide restriction stays on for everything else)
#   4. checks that the helper can create a namespace and a veth pair
#
# It does not touch routes, firewall rules, or any real network interface.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi
user="${SUDO_USER:?run via sudo from your normal account}"
group="$(id -gn "$user")"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
helper_dir=/usr/local/libexec/netshield-lab
helper="$helper_dir/unshare"
profile=/etc/apparmor.d/netshield-lab

if [ "${1:-}" = "--uninstall" ]; then
  [ -f "$profile" ] && apparmor_parser -R "$profile" || true
  rm -f "$profile" "$helper"
  rmdir "$helper_dir" 2>/dev/null || true
  echo "removed helper and AppArmor profile"
  exit 0
fi

echo "==> installing packages"
DEBIAN_FRONTEND=noninteractive apt-get install -y golang-go iperf3 fping gitleaks

echo "==> installing lab helper at $helper"
install -d -m 0755 -o root -g root "$helper_dir"
install -m 0750 -o root -g "$group" /usr/bin/unshare "$helper"

echo "==> installing AppArmor profile"
sed "s|@HELPER@|$helper|" "$repo/deploy/apparmor/netshield-lab.in" >"$profile"
chmod 0644 "$profile"
apparmor_parser -r "$profile"

echo "==> verifying as $user"
runuser -u "$user" -- "$helper" -Urn sh -c \
  'ip link add nslv0 type veth peer name nslv1 && echo "namespace + veth OK"'

echo "done. Host routes, firewall and interfaces were not changed."
