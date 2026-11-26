#!/usr/bin/env bash
# Integration tests for the namespace lab: connectivity, NAT, safety guards,
# and that the host network is identical before and after.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

pass=0; failn=0
ok()   { echo "ok   - $1"; pass=$((pass + 1)); }
fail() { echo "FAIL - $1"; failn=$((failn + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
check_not() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }

host_snapshot() { { ip -br link; ip -br addr; ip route; ip -6 route; } 2>&1; }

trap '"$lab/lab-down" >/dev/null 2>&1' EXIT
"$lab/lab-down" >/dev/null 2>&1

before="$(host_snapshot)"

# This suite tests the lab itself, so it asks for pre-built NAT.
export LAB_PRENAT=1
check "lab starts" "$lab/lab-up"
check_not "second lab-up is refused" "$lab/lab-up"

exec_in() { "$lab/lab-exec" "$@"; }

check "client reaches simulated internet via NAT" exec_in lan1 ping -c1 -W1 10.99.100.1
check "client reaches peer client" exec_in lan1 ping -c1 -W1 10.99.1.12
check "gateway reaches simulated internet" exec_in gw ping -c1 -W1 10.99.100.1
check_not "wan side has no route to the LAN (NAT is required)" \
  bash -c "[ -n \"\$('$lab/lab-exec' wan ip route show 10.99.1.0/24)\" ]"
check_not "no physical interface visible inside a client" \
  bash -c "'$lab/lab-exec' lan1 ip -br link | grep -qE '^(en|eth|wl)'"

if command -v iperf3 >/dev/null 2>&1; then
  exec_in wan iperf3 -s -1 -D >/dev/null 2>&1
  sleep 0.5
  check "iperf3 transfer through the gateway" exec_in lan1 iperf3 -c 10.99.100.1 -t 2
else
  echo "skip - iperf3 not installed"
fi

check_not "guard rejects a physical interface name" bash -c ". '$lab/lib.sh'; lab_check_name wlp1s0"
check_not "guard rejects eth0" bash -c ". '$lab/lib.sh'; lab_check_name eth0"
check "guard accepts a lab name" bash -c ". '$lab/lib.sh'; lab_check_name nsl-gw"
check_not "build refuses to run on the host" "$lab/build.sh"

"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi
check_not "no lab holder process remains" pgrep -f 'sleep infinity.*netshield|netshield-lab/unshare'
check_not "no lab state remains" test -e "$LAB_STATE"

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
