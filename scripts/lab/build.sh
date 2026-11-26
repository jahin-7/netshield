#!/usr/bin/env bash
# Builds the lab topology. Runs only inside the lab user namespace (started
# by lab-up). Topology:
#
#   nsl-lan1..3 --veth--> bridge nsl-br0 [nsl-gw] --veth--> nsl-wan ("internet")
#
# LAN 10.99.1.0/24 (gateway .1, clients .11-.13), WAN link 10.99.0.0/30
# (nsl-wan .1, nsl-gw .2), simulated public host 10.99.100.1 on nsl-wan.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"
lab_require_userns

mount -t tmpfs tmpfs /run
mkdir -p /run/netns

for ns in gw wan lan1 lan2 lan3; do
  lab_check_name "$LAB_PREFIX-$ns"
  ip netns add "$LAB_PREFIX-$ns"
done

gw="ip netns exec $LAB_PREFIX-gw"
wan="ip netns exec $LAB_PREFIX-wan"

# WAN link
lab_check_name "$LAB_PREFIX-gw-wan"; lab_check_name "$LAB_PREFIX-wan-gw"
ip link add "$LAB_PREFIX-gw-wan" type veth peer name "$LAB_PREFIX-wan-gw"
ip link set "$LAB_PREFIX-gw-wan" netns "$LAB_PREFIX-gw"
ip link set "$LAB_PREFIX-wan-gw" netns "$LAB_PREFIX-wan"
$gw ip addr add 10.99.0.2/30 dev "$LAB_PREFIX-gw-wan"
$wan ip addr add 10.99.0.1/30 dev "$LAB_PREFIX-wan-gw"
for h in 1 2 3 10 11; do $wan ip addr add "10.99.100.$h/32" dev lo; done
$gw ip link set "$LAB_PREFIX-gw-wan" up
$wan ip link set "$LAB_PREFIX-wan-gw" up
$wan ip link set lo up
$gw ip link set lo up
$gw ip route add default via 10.99.0.1
$wan ip route add 10.99.0.0/30 dev "$LAB_PREFIX-wan-gw" 2>/dev/null || true

# LAN bridge in the gateway
lab_check_name "$LAB_PREFIX-br0"
$gw ip link add "$LAB_PREFIX-br0" type bridge
$gw ip addr add 10.99.1.1/24 dev "$LAB_PREFIX-br0"
$gw ip link set "$LAB_PREFIX-br0" up

for i in 1 2 3; do
  c="$LAB_PREFIX-lan$i"
  lab_check_name "$LAB_PREFIX-g-l$i"; lab_check_name "$LAB_PREFIX-l$i-g"
  ip link add "$LAB_PREFIX-g-l$i" type veth peer name "$LAB_PREFIX-l$i-g"
  ip link set "$LAB_PREFIX-g-l$i" netns "$LAB_PREFIX-gw"
  ip link set "$LAB_PREFIX-l$i-g" netns "$c"
  $gw ip link set "$LAB_PREFIX-g-l$i" master "$LAB_PREFIX-br0"
  $gw ip link set "$LAB_PREFIX-g-l$i" up
  ip netns exec "$c" ip addr add "10.99.1.1$i/24" dev "$LAB_PREFIX-l$i-g"
  ip netns exec "$c" ip link set "$LAB_PREFIX-l$i-g" up
  ip netns exec "$c" ip link set lo up
  ip netns exec "$c" ip route add default via 10.99.1.1
done

# Optional pre-built forwarding and NAT (LAB_PRENAT=1), used by the phase 1
# lab tests. By default the gateway starts with forwarding off so that
# NetShield itself has to provide it.
if [ "${LAB_PRENAT:-0}" = 1 ]; then
  $gw sysctl -qw net.ipv4.ip_forward=1
  $gw nft -f - <<'EOF'
table ip nsl_lab {
  chain forward {
    type filter hook forward priority 0; policy accept;
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr 10.99.1.0/24 oifname "nsl-gw-wan" masquerade
  }
}
EOF
fi
echo built
