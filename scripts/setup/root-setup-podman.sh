#!/usr/bin/env bash
# One-time root setup for the endpoint-telemetry phase test: rootless podman, so
# a real Wazuh manager and a real Wazuh agent can run in containers without a
# root daemon and without touching the host network or services. Read it, then run:
#   sudo /home/jahin7/netshield/scripts/setup/root-setup-podman.sh
#
# What it does:
#   1. apt-get install podman, slirp4netns, passt and uidmap
#   2. checks that your account has subordinate uid/gid ranges (it does on this
#      machine; the script adds them only if missing)
#   3. does NOT enable any podman system service or socket: containers run as
#      your user, started by the test and removed afterwards
#   4. prints the installed versions
#
# Nothing here touches routes, the firewall or interfaces.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo, using the full path" >&2
  exit 1
fi
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "run it with sudo from your own account (SUDO_USER is empty)" >&2; exit 1; }

echo "==> installing podman and its rootless helpers"
DEBIAN_FRONTEND=noninteractive apt-get install -y podman slirp4netns passt uidmap

echo "==> making sure no podman system service starts by itself"
systemctl disable --now podman.socket podman.service 2>/dev/null || true

for f in /etc/subuid /etc/subgid; do
  grep -q "^$OWNER:" "$f" || { echo "adding a range for $OWNER to $f"; echo "$OWNER:100000:65536" >>"$f"; }
done

echo "==> installed:"
podman --version
slirp4netns --version | head -1
echo "done. routes, firewall and interfaces were not changed."
