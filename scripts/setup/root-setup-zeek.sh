#!/usr/bin/env bash
# Optional one-time root setup for real Zeek (phase 6 follow-up). Read it, then:
#   sudo scripts/setup/root-setup-zeek.sh              # install
#   sudo scripts/setup/root-setup-zeek.sh --uninstall  # remove
#
# What it does:
#   1. downloads the Zeek project's package signing key over HTTPS from the
#      openSUSE build service, shows its fingerprint, and stores it as a
#      dedicated apt keyring (/usr/share/keyrings/zeek-archive.gpg) that is
#      trusted ONLY for the Zeek repository below
#   2. adds /etc/apt/sources.list.d/zeek.list for the Ubuntu release you run
#   3. apt-get install zeek-lts-core (about 55 MB, installs under /opt/zeek;
#      no zeekctl, no service)
#
# Risk you are accepting: a third-party repository (not Ubuntu's) supplies
# this package, as root-installed software. Check the printed fingerprint
# against https://software.opensuse.org/download/package?package=zeek-lts
# if you want to be strict. It does not touch routes, firewall, interfaces or
# resolv.conf, and does not start anything.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi

key=/usr/share/keyrings/zeek-archive.gpg
list=/etc/apt/sources.list.d/zeek.list

if [ "${1:-}" = "--uninstall" ]; then
  apt-get remove -y zeek-lts-core || true
  rm -f "$list" "$key"
  apt-get update -o Dir::Etc::sourcelist=/dev/null >/dev/null 2>&1 || true
  echo "zeek removed"
  exit 0
fi

. /etc/os-release
base="https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${VERSION_ID}"

echo "==> downloading the signing key for Ubuntu ${VERSION_ID}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
python3 - "$base/Release.key" "$tmp/Release.key" <<'PY'
import sys, urllib.request
open(sys.argv[2], "wb").write(urllib.request.urlopen(sys.argv[1], timeout=30).read())
PY
gpg --show-keys --with-fingerprint "$tmp/Release.key"
gpg --dearmor <"$tmp/Release.key" >"$key"
chmod 644 "$key"

echo "deb [signed-by=$key] $base/ /" >"$list"
echo "==> installing zeek-lts-core"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y zeek-lts-core

echo "==> installed:"
/opt/zeek/bin/zeek --version
echo "done. nothing was started; routes, firewall and interfaces were not changed."
