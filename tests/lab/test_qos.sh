#!/usr/bin/env bash
# Phase 3 functional tests: each scheduling mode changes real qdisc state,
# shapes real traffic in both directions, caps work, rollback restores the
# interfaces, unsafe names are refused, and the host network is untouched.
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
QOS="$S/qos.json"
trap '"$lab/lab-down" >/dev/null 2>&1; rm -rf "$S"' EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }
ctl() { ns gw "$B" --config "$root/configs/lab.json" --qos "$QOS" --state-dir "$S" "$@"; }
set_mode() { sed "s/\"mode\": \"cake\"/\"mode\": \"$1\"/" "$root/configs/qos-lab.json" >"$QOS"; }
kinds() { ns gw tc qdisc show dev "$1" | awk '{print $2}' | sort -u | tr '\n' ' '; }

# Mbit/s of one TCP test from client $1 (upload) or with -R (download).
tput() {
  local client="$1" port="$2"; shift 2
  ns wan iperf3 -s -B 10.99.100.1 -1 -D -p "$port" >/dev/null 2>&1
  sleep 0.3
  ns "$client" iperf3 -c 10.99.100.1 -p "$port" -t 5 -J "$@" 2>/dev/null |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(int(d["end"]["sum_received"]["bits_per_second"]/1e6))'
}
within() { local v="$1" lo="$2" hi="$3"; [ "$v" -ge "$lo" ] && [ "$v" -le "$hi" ]; }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ctl apply --auto-confirm >/dev/null

# Dry run changes nothing
set_mode cake
check "qos plan prints commands" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --qos '$QOS' --state-dir '$S' qos plan | grep -q 'cake bandwidth'"
check_not "qos plan created no ifb device" ns gw ip link show nsl-ifb0
check_not "no qos state before apply" test -e "$S/qos-state.json"

# Each mode changes the real qdisc state
declare -A expect_lan=(
  [fifo]="bfifo htb ingress" [cake]="cake ingress" [drr]="drr fq_codel htb ingress"
  [priority]="fq_codel htb ingress prio" [safe-priority]="fq_codel htb ingress")
for mode in fifo cake drr priority safe-priority; do
  set_mode "$mode"
  check "apply $mode" ctl qos apply --auto-confirm
  check "$mode: qos status healthy" ctl qos status
  got="$(kinds nsl-br0)"
  if [ "${got% }" = "${expect_lan[$mode]}" ]; then ok "$mode: LAN qdiscs are '${expect_lan[$mode]}'"; else fail "$mode: LAN qdiscs '$got', want '${expect_lan[$mode]}'"; fi
  case "$mode" in
    cake) check "cake: IFB root is cake" bash -c "'$lab/lab-exec' gw tc qdisc show dev nsl-ifb0 | grep -q 'root.*cake\|cake.*root'" ;;
    drr)  check "drr: per-device classes exist" bash -c "[ \"\$('$lab/lab-exec' gw tc class show dev nsl-br0 | grep -c drr)\" -ge 4 ]" ;;
    priority) check "priority: 3 bands" bash -c "'$lab/lab-exec' gw tc qdisc show dev nsl-br0 | grep -q 'bands 3'" ;;
    safe-priority) check "safe-priority: guaranteed classes" bash -c "'$lab/lab-exec' gw tc class show dev nsl-br0 | grep -q 'classid\|class htb 1:13'" ;;
  esac
done

# Shaping affects real traffic in both directions
set_mode cake
ctl qos apply --auto-confirm >/dev/null
up="$(tput lan1 5201)"
down="$(tput lan1 5202 -R)"
check "cake limits upload near 20 Mbit/s (got $up)" within "$up" 15 21
check "cake limits download near 20 Mbit/s (got $down)" within "$down" 15 21

# Per-device cap
python3 - "$root/configs/qos-lab.json" "$QOS" <<'PY'
import json,sys
q=json.load(open(sys.argv[1])); q["devices"][1]["cap_up_kbit"]=5000; q["devices"][1]["cap_down_kbit"]=4000
json.dump(q,open(sys.argv[2],"w"))
PY
check "apply with per-device caps" ctl qos apply --auto-confirm
cap_up="$(tput lan2 5203)"
cap_down="$(tput lan2 5204 -R)"
free_up="$(tput lan1 5205)"
check "capped upload stays near 5 Mbit/s (got $cap_up)" within "$cap_up" 3 6
check "capped download stays near 4 Mbit/s (got $cap_down)" within "$cap_down" 2 5
check "uncapped device still gets the link (got $free_up)" within "$free_up" 14 21

# Rollback restores the interfaces
check "qos rollback" ctl qos rollback
check "rollback removed LAN shaping" bash -c "! '$lab/lab-exec' gw tc qdisc show dev nsl-br0 | grep -qE 'cake|htb|ingress'"
check_not "rollback removed the IFB device NetShield created" ns gw ip link show nsl-ifb0
check_not "second rollback has nothing to do" ctl qos rollback

# Failsafe timer
set_mode cake
check_not "unconfirmed qos apply fails" ctl qos apply --rollback-after 2s
check "unconfirmed apply rolled itself back" bash -c "! '$lab/lab-exec' gw tc qdisc show dev nsl-br0 | grep -qE 'cake|htb|ingress'"

# Refusals
sed 's/nsl-ifb0/ifb0/' "$root/configs/qos-lab.json" >"$QOS"
check_not "physical-style ifb name is refused" ctl qos apply --auto-confirm
check_not "refused config changed nothing" bash -c "'$lab/lab-exec' gw tc qdisc show dev nsl-br0 | grep -qE 'cake|htb|ingress'"
sed 's/"mode": "cake"/"mode": "turbo"/' "$root/configs/qos-lab.json" >"$QOS"
check_not "unknown mode is refused" ctl qos apply --auto-confirm
sed 's/10.99.1.12/192.168.1.12/' "$root/configs/qos-lab.json" >"$QOS"
check_not "device outside the LAN is refused" ctl qos apply --auto-confirm

ctl cleanup >/dev/null 2>&1
"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
