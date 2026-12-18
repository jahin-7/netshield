#!/usr/bin/env bash
# One-time root setup: let the AppArmor-confined clamd use NetShield's scan
# store. Ubuntu confines /usr/sbin/clamd to /tmp, /var/lib/clamav and a few
# other paths, so it cannot read its config from NetShield's scan stores. Read
# it, then run:
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-apparmor.sh
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-apparmor.sh --uninstall
#
# What it does: writes /etc/apparmor.d/local/usr.sbin.clamd, the include file
# Ubuntu provides for local additions to the profile, with exactly:
#     /var/lib/netshield/scan/ r,
#     /var/lib/netshield/scan/** rwk,
#     /var/lib/netshield-scan/ r,
#     /var/lib/netshield-scan/** rwk,
# and reloads the profile. clamd stays confined; it gains read/write access to
# the two scan stores (the gateway role's and the lab's: its config, socket, pid
# file, log) and nothing else.
# --uninstall removes the include file (after saving a copy if it had other
# content) and reloads the profile.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo, using the full path" >&2
  exit 1
fi
LOCAL=/etc/apparmor.d/local/usr.sbin.clamd
PROFILE=/etc/apparmor.d/usr.sbin.clamd
BEGIN="# BEGIN netshield scan store"
END="# END netshield scan store"
[ -f "$PROFILE" ] || { echo "no AppArmor profile $PROFILE: nothing to do (clamd is not confined here)"; exit 0; }
mkdir -p /etc/apparmor.d/local
touch "$LOCAL"

strip() { sed "/^$BEGIN\$/,/^$END\$/d" "$LOCAL"; }

if [ "${1:-}" = "--uninstall" ]; then
  strip >"$LOCAL.new"; mv "$LOCAL.new" "$LOCAL"
  apparmor_parser -r "$PROFILE"
  echo "removed the NetShield rules from $LOCAL and reloaded the profile"
  exit 0
fi

strip >"$LOCAL.new"
cat >>"$LOCAL.new" <<RULES
$BEGIN
/var/lib/netshield/scan/ r,
/var/lib/netshield/scan/** rwk,
/var/lib/netshield-scan/ r,
/var/lib/netshield-scan/** rwk,
$END
RULES
mv "$LOCAL.new" "$LOCAL"
apparmor_parser -r "$PROFILE"
echo "installed:"
cat "$LOCAL"
echo "profile reloaded. routes, firewall and interfaces were not changed."
