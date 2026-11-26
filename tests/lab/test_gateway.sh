#!/usr/bin/env bash
# Phase 2 integration tests: NetShield's own firewall, NAT, DHCP, device
# inventory, rollback timer, interruption recovery, backup/restore, and the
# refusal to manage non-lab interfaces. Everything runs in the namespace lab.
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

( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl ) || { echo "build failed"; exit 1; }
B="$root/bin/netshieldctl"
S="$(mktemp -d)"
CFG="$S/lab.json"
cp "$root/configs/lab.json" "$CFG"

trap '"$lab/lab-down" >/dev/null 2>&1; rm -rf "$S"' EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ctl()  { "$lab/lab-exec" gw "$B" --config "$CFG" --state-dir "$S" "$@"; }
ns()   { "$lab/lab-exec" "$@"; }
internet() { ns "$1" ping -c1 -W1 10.99.100.1; }
tables_present() { ns gw nft list table ip netshield; }
forwarding() { ns gw cat /proc/sys/net/ipv4/ip_forward; }

before="$(host_snapshot)"
check "lab starts with no forwarding" "$lab/lab-up"
check_not "baseline: client has no internet before NetShield applies" internet lan1
check "baseline: ip_forward is off" bash -c "[ \"\$('$lab/lab-exec' gw cat /proc/sys/net/ipv4/ip_forward)\" = 0 ]"

check "validate accepts the lab config" ctl validate
check "plan prints the ruleset" bash -c "'$lab/lab-exec' gw '$B' --config '$CFG' --state-dir '$S' plan | grep -q masquerade"
check_not "plan changed nothing" tables_present

# Refusal of non-lab interfaces
sed 's/nsl-br0/wlp1s0/' "$CFG" >"$S/bad.json"
check_not "validate rejects a physical interface name" \
  "$lab/lab-exec" gw "$B" --config "$S/bad.json" --state-dir "$S" validate
check_not "apply rejects a physical interface name" \
  "$lab/lab-exec" gw "$B" --config "$S/bad.json" --state-dir "$S" apply --auto-confirm
check_not "rejected apply left no tables behind" tables_present
check_not "physical mode is refused" "$B" --state-dir "$S" --mode physical validate

# Apply, health, internet through NetShield's own NAT
check "apply succeeds" ctl apply --auto-confirm
check "status is healthy" ctl status
check "ip_forward is on" bash -c "[ \"\$('$lab/lab-exec' gw cat /proc/sys/net/ipv4/ip_forward)\" = 1 ]"
check "client reaches internet through NetShield NAT" internet lan1
check_not "IPv6 forwarding is blocked" ns lan1 ping -6 -c1 -W1 fd99::1

# Rollback
check "rollback succeeds" ctl rollback
check_not "rollback removed the tables" tables_present
check "rollback restored ip_forward" bash -c "[ \"\$('$lab/lab-exec' gw cat /proc/sys/net/ipv4/ip_forward)\" = 0 ]"
check_not "client has no internet after rollback" internet lan1
check_not "second rollback reports nothing to do" ctl rollback

# Failsafe timer: unconfirmed apply rolls itself back
check_not "unconfirmed apply fails" ctl apply --rollback-after 2s
check_not "unconfirmed apply rolled back" tables_present
check_not "no internet after automatic rollback" internet lan1

# Confirmed apply
ctl apply --rollback-after 20s >"$S/apply.out" 2>&1 &
apply_pid=$!
for _ in $(seq 1 50); do grep -q 'applied;' "$S/apply.out" 2>/dev/null && break; sleep 0.2; done
check "confirm command accepted" ctl confirm
check "confirmed apply exits cleanly" wait "$apply_pid"
check "confirmed apply keeps internet" internet lan1

# Interruption: killing apply mid-wait leaves a recoverable state
check "rollback after a confirmed apply" ctl rollback
ctl apply --rollback-after 30s >"$S/apply2.out" 2>&1 &
kill_pid=$!
for _ in $(seq 1 50); do grep -q 'applied;' "$S/apply2.out" 2>/dev/null && break; sleep 0.2; done
kill -9 "$kill_pid" 2>/dev/null
wait "$kill_pid" 2>/dev/null
check "killed apply left rules loaded" tables_present
check "rollback recovers from an interrupted apply" ctl rollback
check_not "recovery removed the tables" tables_present

# DHCP and device inventory
check "apply again for dhcp tests" ctl apply --auto-confirm
check "dhcp starts" ctl dhcp start
cat >"$S/udhcpc.script" <<'EOF'
#!/bin/sh
case "$1" in bound|renew)
  ip addr add "$ip/$mask" dev "$interface"
  [ -n "$router" ] && ip route add default via "${router%% *}" ;;
esac
EOF
chmod +x "$S/udhcpc.script"
ns lan2 ip addr flush dev nsl-l2-g >/dev/null 2>&1
ns lan2 ip route flush default >/dev/null 2>&1
check "client obtains a lease" ns lan2 busybox udhcpc -i nsl-l2-g -n -q -s "$S/udhcpc.script"
check "leased client reaches internet" internet lan2
lease_ip="$(ns lan2 ip -4 -o addr show dev nsl-l2-g | awk '{print $4}' | cut -d/ -f1)"
check "lease is inside the configured range" bash -c "[[ '$lease_ip' =~ ^10\\.99\\.1\\.(1[0-9][0-9])$ ]]"
ns gw ping -c1 -W1 10.99.1.11 >/dev/null 2>&1   # populate the neighbour table
check "device scan records observations" ctl devices scan
devs="$(ctl devices list)"
check "inventory lists the DHCP client" bash -c "grep -q '$lease_ip' <<<'$devs'"
check "inventory lists the static client from the neighbour table" bash -c "grep -q '10.99.1.11' <<<'$devs'"
mac="$(ns lan2 cat /sys/class/net/nsl-l2-g/address)"
check "set display name" ctl devices name "$mac" "Test laptop"
check "set group" ctl devices group "$mac" work
check_not "reject unknown group" ctl devices group "$mac" bogus
check "name and group persist" bash -c "'$lab/lab-exec' gw '$B' --config '$CFG' --state-dir '$S' devices list | grep -q 'Test laptop'"

# Backup and restore of NetShield-owned configuration
check "backup create" ctl backup create "$S/backup.json"
check_not "backup refuses to overwrite" ctl backup create "$S/backup.json"
rm -f "$S/netshield.db"
sed 's/"nat": true/"nat": false/' "$CFG" >"$S/changed.json" && cp "$S/changed.json" "$CFG"
check "backup restore" ctl backup restore "$S/backup.json"
check "restore brought the config back" bash -c \
  "python3 -c 'import json,sys; sys.exit(0 if json.load(open(\"$CFG\")) == json.load(open(\"$root/configs/lab.json\")) else 1)'"
check "restore brought the device names back" bash -c "'$lab/lab-exec' gw '$B' --config '$CFG' --state-dir '$S' devices list | grep -q 'Test laptop'"
printf 'x' >>"$S/backup.json"
check_not "corrupt backup is rejected" ctl backup restore "$S/backup.json"

# Cleanup
check "cleanup succeeds" ctl cleanup
check_not "cleanup removed the tables" tables_present
check_not "cleanup stopped dhcp" test -e "$S/dnsmasq.pid"

"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
