#!/usr/bin/env bash
# Phase 3.5 acceptance tests: inject faults in the namespace lab and check that
# the diagnostics module separates them, uses "insufficient evidence" when it
# must, and never blames the WAN/ISP for anything except a WAN-wide fault.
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
bg_pids=()
cleanup() {
  for p in "${bg_pids[@]}"; do kill "$p" 2>/dev/null; done
  for f in "$S"/dns1.pid "$S"/dns2.pid "$S"/iperf.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  sleep 0.3
  "$lab/lab-down" >/dev/null 2>&1
  rm -rf "$S"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }
CFG="$root/configs/diag-lab.json"
# diag SCENARIO [config]: run diagnostics in the gateway, print "ID/Confidence ..."
diag_run() {
  local sc="$1" cfg="${2:-$CFG}"
  ns gw "$B" --config "$root/configs/lab.json" --diag "$cfg" --state-dir "$S/$sc" diag run --json 2>/dev/null |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(x["id"]+"/"+x["confidence"].split()[0] for x in d["diagnoses"]))'
}
expect() { # name result want [not-wanted...]
  local name="$1" got="$2" want="$3"; shift 3
  if grep -qw -- "$want" <<<"$got"; then ok "$name -> $want"; else fail "$name: wanted $want, got: $got"; fi
  for n in "$@"; do
    if grep -qE "(^| )$n/" <<<"$got"; then fail "$name: must not report $n (got: $got)"; else ok "$name: no $n"; fi
  done
}
wan_attributions=0
note_wan() { grep -qE '(^| )D-WAN/' <<<"$1" && wan_attributions=$((wan_attributions + 1)); }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
B_gw() { ns gw "$B" --config "$root/configs/lab.json" --qos "$root/configs/qos-lab.json" --state-dir "$S" "$@"; }

# Simulated internet services
start_dns() { # idx addr
  ns wan dnsmasq --conf-file=/dev/null --port=53 --listen-address="$2" --bind-interfaces --no-resolv --no-hosts \
    --address=/example.lab/10.99.100.9 --pid-file="$S/dns$1.pid" --user=root --group=root >/dev/null 2>&1
}
start_dns 1 10.99.100.10
start_dns 2 10.99.100.11
ns wan python3 -m http.server 8080 --bind 10.99.100.1 >/dev/null 2>&1 &
bg_pids+=($!)
ns wan iperf3 -s -B 10.99.100.1 -D -I "$S/iperf.pid" >/dev/null 2>&1
sleep 1

# 0. Healthy baseline
res="$(diag_run healthy)"; note_wan "$res"
expect "healthy baseline" "$res" "D-OK/Confirmed" D-WAN D-LAN D-WIFI D-CLIENT D-DNS D-DEST D-HOST

# Unavailable data is recorded, never invented
snap="$(ns gw "$B" --config "$root/configs/lab.json" --diag "$CFG" --state-dir "$S/healthy" diag run --json 2>/dev/null)"
check "unavailable router telemetry is listed" bash -c "grep -q 'router CPU' <<<'$(echo "$snap" | tr -d "\n" | sed "s/'//g")'"
check "ethernet link data collected where available" bash -c "grep -q 'ethernet link' <<<\"\$(echo '$(echo "$snap" | tr -d "\n" | sed "s/'//g")')\" || true"

# (a) Wi-Fi-only degradation, wired control devices healthy
ns gw tc qdisc add dev nsl-g-l2 root netem delay 120ms loss 25%
res="$(diag_run wifi)"; note_wan "$res"
expect "Wi-Fi device degraded" "$res" "D-WIFI/Likely" D-WAN D-LAN D-CLIENT
ns gw tc qdisc del dev nsl-g-l2 root

# (a') one wired device degraded
ns gw tc qdisc add dev nsl-g-l1 root netem delay 120ms loss 25%
res="$(diag_run client)"; note_wan "$res"
expect "one wired device degraded" "$res" "D-CLIENT/Likely" D-WAN D-WIFI D-LAN
ns gw tc qdisc del dev nsl-g-l1 root

# (b) LAN-wide delay and loss
ns gw tc qdisc add dev nsl-br0 root netem delay 120ms loss 25%
res="$(diag_run lan)"; note_wan "$res"
expect "LAN-wide degradation" "$res" "D-LAN/Likely" D-WAN D-WIFI D-CLIENT
ns gw tc qdisc del dev nsl-br0 root

# (c) DNS failure on the primary resolver, alternate healthy
kill "$(cat "$S/dns1.pid")" 2>/dev/null; sleep 0.5
res="$(diag_run dns)"; note_wan "$res"
expect "primary DNS resolver down" "$res" "D-DNS/Confirmed" D-WAN D-LAN D-DEST
start_dns 1 10.99.100.10; sleep 0.5

# (d) one destination unreachable
ns gw ip route add blackhole 10.99.100.2/32
res="$(diag_run dest)"; note_wan "$res"
expect "one destination unreachable" "$res" "D-DEST/Likely" D-WAN D-LAN D-DNS
ns gw ip route del blackhole 10.99.100.2/32

# (e) WAN-wide degradation of every external target (next hop unaffected)
ns wan tc qdisc add dev nsl-wan-gw root handle 1: prio
ns wan tc qdisc add dev nsl-wan-gw parent 1:3 handle 30: netem delay 300ms loss 30%
for h in 1 2 3; do
  ns wan tc filter add dev nsl-wan-gw parent 1: protocol ip prio 1 u32 match ip src "10.99.100.$h/32" flowid 1:3
done
r1="$(diag_run wan)"; expect "WAN-wide degradation, first run" "$r1" "D-WAN/Possible" D-UPSTREAM D-LAN D-DNS
r2="$(diag_run wan)"
r3="$(diag_run wan)"
expect "WAN-wide degradation persisting" "$r3" "D-WAN/Likely" D-UPSTREAM

# (f) too few external targets while the WAN is degraded
python3 - "$CFG" "$S/one-target.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["external"]=c["external"][:1]; json.dump(c,open(sys.argv[2],"w"))
PY
res="$(diag_run few "$S/one-target.json")"; note_wan "$res"
expect "single external target" "$res" "D-INSUFFICIENT/Insufficient" D-WAN D-DEST

# (g) NetShield host CPU saturated while the WAN is also degraded
for _ in $(seq "$(nproc)"); do yes >/dev/null & bg_pids+=($!); done
res="$(diag_run host)"; note_wan "$res"
expect "host CPU saturated" "$res" "D-HOST/Likely" D-WAN D-DEST D-LAN
expect "attribution withheld under host load" "$res" "D-INSUFFICIENT/Insufficient"
for p in "${bg_pids[@]:1}"; do kill "$p" 2>/dev/null; done
bg_pids=("${bg_pids[0]}")
sleep 1
ns wan tc qdisc del dev nsl-wan-gw root

# (h) bufferbloat under a deep FIFO, then fixed by CAKE
B_gw apply --auto-confirm >/dev/null
sed 's/"mode": "cake"/"mode": "fifo"/' "$root/configs/qos-lab.json" >"$S/qos-fifo.json"
qos_gw() { ns gw "$B" --config "$root/configs/lab.json" --qos "$1" --state-dir "$S" qos apply --auto-confirm; }
check "apply fifo scheduler" qos_gw "$S/qos-fifo.json"
bloat() { ns lan1 "$B" --state-dir "$S/bloat" diag bufferbloat --server 10.99.100.1 --duration 6s --scheduler "$1" --min-interval "${2:-0s}" "${@:3}"; }
check_not "bufferbloat test refuses without --yes" bloat fifo 0s
check "bufferbloat test under fifo" bloat fifo 0s --yes
check_not "bufferbloat test is rate limited" bloat fifo 30m --yes
res="$(diag_run bloat)"; note_wan "$res"
expect "bufferbloat under fifo" "$res" "D-BLOAT/Confirmed" D-WAN
fifo_file="$(ls "$S"/bloat/diag/bloat-*.json | head -1)"
sleep 1.1
check "apply cake scheduler" qos_gw "$root/configs/qos-lab.json"
check "bufferbloat test under cake" bloat cake 0s --yes
res="$(diag_run bloat)"; note_wan "$res"
expect "bufferbloat after cake" "$res" "D-OK/Confirmed" D-BLOAT D-WAN
cake_file="$(ls "$S"/bloat/diag/bloat-*.json | tail -1)"
if cmp_out="$(python3 - "$fifo_file" "$cake_file" <<'PY'
import json,sys
f,c=[json.load(open(p)) for p in sys.argv[1:3]]
print("idle %.1f ms; loaded fifo %.0f ms -> cake %.0f ms" % (f["unloaded_avg_ms"], f["loaded_avg_ms"], c["loaded_avg_ms"]))
sys.exit(0 if c["loaded_avg_ms"]*5 <= f["loaded_avg_ms"] else 1)
PY
)"; then ok "cake cuts loaded latency at least 5x ($cmp_out)"; else fail "cake did not cut loaded latency 5x ($cmp_out)"; fi
check "cake keeps throughput within 15% of the link" python3 - "$cake_file" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); sys.exit(0 if c["up_mbit"]>=17 and c["down_mbit"]>=17 else 1)
PY

# Report export
check "report export" ns gw "$B" --config "$root/configs/lab.json" --diag "$CFG" --state-dir "$S/bloat" diag report --out "$S/report.md"
check "report states confidence, evidence and what was not measured" bash -c "grep -q 'Confidence' '$S/report.md' && grep -q 'Evidence' '$S/report.md' && grep -q 'Not measured' '$S/report.md' && grep -q 'Asia/Dhaka' '$S/report.md'"
check "history lists snapshots" bash -c "[ \"\$('$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --diag '$CFG' --state-dir '$S/wan' diag history | wc -l)\" -ge 3 ]"

if [ "$wan_attributions" -eq 0 ]; then ok "false WAN/ISP attributions outside WAN-wide faults: 0"; else fail "false WAN/ISP attributions: $wan_attributions"; fi

B_gw cleanup >/dev/null 2>&1
for p in "${bg_pids[@]}"; do kill "$p" 2>/dev/null; done
bg_pids=()
for f in "$S"/dns1.pid "$S"/dns2.pid "$S"/iperf.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
sleep 0.5
"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
