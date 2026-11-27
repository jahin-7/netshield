#!/usr/bin/env bash
# Phase 7 integration tests: a real nftables enforces administrator-approved
# blocks and quarantines in the lab. Checks that nothing is enforced until
# approval, that every action can be undone, that expiry works without any
# NetShield process, and that the gateway and admin host cannot be locked out.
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
bg=()
cleanup() {
  for p in "${bg[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  "$lab/lab-down" >/dev/null 2>&1
  rm -rf "$S"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }
ctl() { ns gw "$B" --config "$root/configs/lab.json" --response "$root/configs/response-lab.json" --state-dir "$S" "$@"; }
resp() { ctl response "$@"; }

cat >"$S/get.py" <<'PY'
import sys, urllib.request
try:
    urllib.request.urlopen("http://%s:8080/" % sys.argv[1], timeout=2).read()
except Exception:
    sys.exit(1)
PY
reach() { ns "$1" python3 "$S/get.py" "$2"; }
gwping() { ns "$1" ping -c 1 -W 1 10.99.1.1; }
tables() { ns gw nft list tables; }
status_of() { resp list --all --limit 100 | python3 -c "
import json,sys
for a in json.load(sys.stdin):
    if a['id']==$1: print(a['status'])"; }

has_table() { tables | grep -q netshield_resp; }
main_table() { tables | grep -q 'table ip netshield$'; }
gw_ping_all() { gwping lan1 && gwping lan2 && gwping lan3; }
lan1_ok() { reach lan1 10.99.100.1 && gwping lan1; }
both_reachable() { reach lan2 10.99.100.1 && reach lan2 10.99.100.2; }
has_mac() { resp list | grep -q '"mac": "'; }
dhcp_rule() { ns gw nft list chain ip netshield_resp input | grep -q 'udp dport 67 accept'; }
has_timeout() { ns gw nft list set ip netshield_resp block_ips | grep -q expires; }
list_empty() { resp list | grep -q '^\[\]'; }
reapply_keeps() { ctl apply --auto-confirm >/dev/null && ! reach lan2 10.99.100.2; }
all_audit_ids() { resp list --all | python3 -c 'import json,sys; sys.exit(0 if all(a["audit_id"] for a in json.load(sys.stdin)) else 1)'; }
any_blocked() { ! reach lan2 10.99.100.2 && ! reach lan3 10.99.100.1; }
has() { grep -q -- "$1" <<<"$out"; }
audit_events() { for e in propose approve reject lift expire release-all; do has " $e " || return 1; done; }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ctl apply --auto-confirm >/dev/null || { echo "gateway firewall apply failed"; exit 1; }
ns wan python3 -m http.server 8080 --bind 10.99.100.1 >/dev/null 2>&1 & bg+=($!)
ns wan python3 -m http.server 8080 --bind 10.99.100.2 >/dev/null 2>&1 & bg+=($!)
sleep 1
for c in lan1 lan2 lan3; do gwping $c >/dev/null; done   # populate the gateway's neighbour table

# --- observe-only by default -------------------------------------------------
check "lan2 reaches both servers at the start" both_reachable
out="$(resp status)"
check "status: observe-only, automatic blocking absent" has 'mode: observe-only (automatic blocking does not exist)'
check "status: no firewall table" has 'absent'
check_not "no response table exists before any approval" has_table

# --- propose does nothing; approve enforces ---------------------------------
check "propose creates a pending action" resp propose block-ip 10.99.100.2 --reason "lab: suspicious remote" --ttl 10m --actor owner
check "a proposal enforces nothing" reach lan2 10.99.100.2
check_not "no table after a proposal" has_table
check "approve enforces the block" resp approve 1 --actor owner
check_not "blocked remote unreachable from lan2" reach lan2 10.99.100.2
check_not "blocked remote unreachable from lan3" reach lan3 10.99.100.2
check "other remote still reachable" reach lan2 10.99.100.1
check "protected admin host (lan1) keeps precedence" reach lan1 10.99.100.2
check "the gateway's main firewall table is untouched" main_table
check "lift restores access with one command" resp lift 1 --why "lab done"
check "blocked remote reachable again" reach lan2 10.99.100.2
check_not "the table is removed when nothing is active" has_table
check "propose a block to reject" resp propose block-ip 10.99.100.2 --reason test --actor owner
check "reject it" resp reject 2 --why "false positive"
check "rejected action is recorded" test "$(status_of 2)" = rejected
check "remote still reachable after reject" reach lan2 10.99.100.2

# --- management lockout prevention ------------------------------------------
for t in "block-ip 10.99.1.1" "block-ip 10.99.0.2" "block-ip 10.99.0.1" "block-ip 10.99.100.10" "block-ip 0.0.0.0/0" \
         "block-ip 10.99.1.0/24" "block-ip 10.99.1.12" "block-ip 127.0.0.1" "block-ip 10.99.100.0/24" "block-ip 10.0.0.0/8" \
         "quarantine 10.99.1.1" "quarantine 10.99.1.11" "quarantine 10.99.100.1"; do
  # shellcheck disable=SC2086
  check_not "refused: $t" resp $t --reason test --actor owner
done
check_not "a missing reason is refused" resp block-ip 10.99.100.2 --actor owner
check_not "an over-long expiry is refused" resp block-ip 10.99.100.2 --reason test --ttl 100h --actor owner
check_not "no table after refusals" has_table
check "gateway still pingable from every client" gw_ping_all

# --- quarantine --------------------------------------------------------------
out="$(resp quarantine 10.99.1.12 --reason "lab: compromised" --ttl 30m --actor owner 2>&1)"
check "quarantine lan2" has 'enforced until'
check "a randomised (locally administered) MAC produces a warning" has 'randomised'
check_not "quarantined lan2 cannot reach the internet" reach lan2 10.99.100.1
check_not "quarantined lan2 cannot reach the second server" reach lan2 10.99.100.2
check_not "quarantined lan2 cannot reach the gateway" gwping lan2
check "lan3 unaffected" reach lan3 10.99.100.1
check "admin host lan1 unaffected and can reach the gateway" lan1_ok
check "quarantine records the device's hardware address" has_mac
check "DHCP is the only thing a quarantined device may send to the gateway" dhcp_rule
# The device changes its IP address: the hardware-address rule still blocks it.
ns lan2 ip addr del 10.99.1.12/24 dev nsl-l2-g
ns lan2 ip addr add 10.99.1.22/24 dev nsl-l2-g
ns lan2 ip route add default via 10.99.1.1
check "lan2 really has its new address" bash -c "'$lab/lab-exec' lan2 ip -4 addr show dev nsl-l2-g | grep -q 10.99.1.22"
check_not "quarantine survives the device changing its address" reach lan2 10.99.100.1
ns lan2 ping -c 1 -W 1 10.99.1.1 >/dev/null 2>&1
ns gw ip neigh del 10.99.1.12 dev nsl-br0 2>/dev/null
sleep 1
out="$(resp reconcile)"
check "reconcile follows the device to its new address" has 'ip_updated=1'
check_not "still blocked at the new address" reach lan2 10.99.100.1
check "one command restores the device" resp lift 3 --why "lab: cleaned"
check "device reachable again at its new address" reach lan2 10.99.100.1
ns lan2 ip addr del 10.99.1.22/24 dev nsl-l2-g
ns lan2 ip addr add 10.99.1.12/24 dev nsl-l2-g
ns lan2 ip route add default via 10.99.1.1

# --- expiry works without any NetShield process ----------------------------
check "block with a one-minute expiry" resp block-ip 10.99.100.2 --reason "lab: expiry" --ttl 1m --actor owner
check_not "short block is enforced" reach lan3 10.99.100.2
check "the nft element carries its own timeout" has_timeout
sleep 63
check "block ends by itself after the expiry (no reconcile ran)" reach lan3 10.99.100.2
out="$(resp reconcile)"
check "reconcile records the expiry" has 'expired=1'
check "status of the expired action is expired" test "$(status_of 4)" = expired

# --- emergency release and recovery ----------------------------------------
resp block-ip 10.99.100.2 --reason "lab: panic" --actor owner >/dev/null
resp quarantine 10.99.1.13 --reason "lab: panic" --actor owner >/dev/null
check "both enforced" any_blocked
check "release-all succeeds" resp release-all --actor owner
check "block removed" reach lan2 10.99.100.2
check "quarantine removed" reach lan3 10.99.100.1
check_not "table is gone" has_table
check "database agrees nothing is active" list_empty
out="$(resp status)"
check "status is observe-only again" has 'mode: observe-only'
# The standalone recovery script (no binary, no database).
resp block-ip 10.99.100.2 --reason "lab: script" --actor owner >/dev/null
check_not "enforced before the script" reach lan2 10.99.100.2
check "recovery script removes enforcement" ns gw bash "$root/scripts/recovery/release-all.sh"
check "access restored by the script alone" reach lan2 10.99.100.2
out="$(resp status)"
check "status warns that the database is out of step" has 'WARNING'
resp reconcile >/dev/null
check_not "reconcile reloads what the database says is approved" reach lan2 10.99.100.2
check "release-all ends it for good" resp release-all --actor owner
check "access restored" reach lan2 10.99.100.2

# --- the table is repaired and survives a gateway firewall re-apply --------
resp block-ip 10.99.100.2 --reason "lab: repair" --actor owner >/dev/null
ns gw nft delete table ip netshield_resp
check "block is gone after the table was deleted behind NetShield's back" reach lan2 10.99.100.2
resp reconcile >/dev/null
check_not "reconcile repairs the table and the block is back" reach lan2 10.99.100.2
check "re-applying the gateway firewall keeps the block" reapply_keeps
check "other remote unaffected" reach lan2 10.99.100.1
check "release-all at the end" resp release-all --actor owner

# --- audit -------------------------------------------------------------------
out="$(resp audit --n 300)"
check "audit records propose, approve, reject, lift, expire and release" audit_events
check "every action carries an audit id" all_audit_ids
check "the OS account (root inside the lab namespace) is recorded next to the claimed actor" has "os=[a-z0-9_-]*([0-9]*)"
check "reason and actor are in the trail" bash -c "grep -q 'lab: suspicious remote' <<<'$out' && grep -q owner <<<'$out'"

after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network unchanged"; else fail "host network changed"; fi
echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
