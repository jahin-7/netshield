#!/usr/bin/env bash
# QoS benchmark: runs each scenario under each scheduling mode REPS times in the
# namespace lab and stores raw results (iperf3 JSON, ping, tc counters) plus a
# manifest. Summarise with: netshieldctl qos report <OUT>
#
# Environment: REPS (5) DUR seconds (6) WARM seconds ignored (2)
#              SCENARIOS MODES OUT
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

REPS="${REPS:-5}"; DUR="${DUR:-6}"; WARM="${WARM:-2}"
SCENARIOS="${SCENARIOS:-fair_up fair_down psize_up prio_up}"
MODES="${MODES:-fifo cake drr priority safe-priority}"
OUT="${OUT:-$HOME/netshield-results/qos-$(date -u +%Y%m%dT%H%M%SZ)}"
LINK=20000

( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl ) || exit 1
B="$root/bin/netshieldctl"
S="$(mktemp -d)"
QOS="$S/qos.json"
mkdir -p "$OUT"
trap '"$lab/lab-down" >/dev/null 2>&1; rm -rf "$S"' EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }
ctl() { ns gw "$B" --config "$root/configs/lab.json" --qos "$QOS" --state-dir "$S" "$@"; }
cpu_sample() { awk '/^cpu /{idle=$5+$6; tot=0; for(i=2;i<=NF;i++) tot+=$i; print idle, tot}' /proc/stat; }
mem_avail() { awk '/MemAvailable/{print $2}' /proc/meminfo; }

# client arguments per scenario (c1 c2 c3) and whether the test is UDP
client_args() {
  case "$1:$2" in
    fair_up:1) echo "-P 4";;   fair_up:2|fair_up:3) echo "-P 1";;
    fair_down:1) echo "-P 4 -R";; fair_down:2|fair_down:3) echo "-P 1 -R";;
    psize_up:1) echo "-u -b 100M -l 1400 --get-server-output";;
    psize_up:2) echo "-u -b 100M -l 200 --get-server-output";;
    psize_up:3) echo "-u -b 100M -l 700 --get-server-output";;
    prio_up:*) echo "-P 2";;
  esac
}

run_one() {
  local scenario="$1" mode="$2" rep="$3"
  local dir="$OUT/${scenario}__${mode}__${rep}"
  mkdir -p "$dir"
  sed "s/\"mode\": \"cake\"/\"mode\": \"$mode\"/" "$root/configs/qos-lab.json" >"$QOS"
  ctl qos apply --auto-confirm >/dev/null || { echo "apply $mode failed"; return 1; }
  for i in 1 2 3; do ns wan iperf3 -s -B 10.99.100.1 -1 -D -p "520$i" >/dev/null 2>&1; done
  sleep 0.5
  ctl qos stats >"$dir/stats-before.json"
  read -r idle0 tot0 < <(cpu_sample); mem0="$(mem_avail)"
  ns lan3 ping -i 0.2 -c $((DUR * 5 - 3)) 10.99.100.1 >"$dir/ping.txt" 2>&1 &
  local pids=()
  for i in 1 2 3; do
    # shellcheck disable=SC2046
    ns "lan$i" iperf3 -c 10.99.100.1 -p "520$i" -t "$DUR" --interval 1 -J $(client_args "$scenario" "$i") >"$dir/c$i.json" 2>/dev/null &
    pids+=($!)
  done
  wait "${pids[@]}"; wait
  read -r idle1 tot1 < <(cpu_sample); mem1="$(mem_avail)"
  ctl qos stats >"$dir/stats-after.json"
  local udp=false; [[ "$scenario" == psize_* ]] && udp=true
  cat >"$dir/meta.json" <<JSON
{"scenario":"$scenario","mode":"$mode","rep":$rep,"duration_s":$DUR,"warmup_s":$WARM,
 "link_kbit":$LINK,"clients":["c1","c2","c3"],"udp":$udp,
 "cpu_busy_pct":$(awk -v i0="$idle0" -v t0="$tot0" -v i1="$idle1" -v t1="$tot1" 'BEGIN{printf "%.1f", 100*(1-(i1-i0)/(t1-t0))}'),
 "mem_avail_start_kb":$mem0,"mem_avail_end_kb":$mem1}
JSON
  sleep 1
}

"$lab/lab-up" >/dev/null || exit 1
ctl apply --auto-confirm >/dev/null || exit 1

# Baseline without any shaping, for reference.
{
  echo "baseline (no shaping), one client upload, ${DUR}s"
  ns wan iperf3 -s -B 10.99.100.1 -1 -D -p 5299 >/dev/null 2>&1; sleep 0.3
  ns lan1 iperf3 -c 10.99.100.1 -p 5299 -t "$DUR" 2>&1 | tail -4
  echo "idle ping"; ns lan3 ping -c 10 -i 0.2 10.99.100.1 | tail -2
} >"$OUT/baseline-unshaped.txt" 2>&1

total=$(( $(wc -w <<<"$SCENARIOS") * $(wc -w <<<"$MODES") * REPS )); n=0
for scenario in $SCENARIOS; do
  for mode in $MODES; do
    for rep in $(seq 1 "$REPS"); do
      n=$((n + 1)); echo "[$n/$total] $scenario $mode rep $rep"
      run_one "$scenario" "$mode" "$rep" || exit 1
    done
  done
done

cat >"$OUT/manifest.json" <<JSON
{"date_utc":"$(date -u +%FT%TZ)","kernel":"$(uname -r)","git_commit":"$(git -C "$root" rev-parse --short HEAD)",
 "tc":"$(tc -V 2>&1 | head -1)","iperf3":"$(iperf3 --version | head -1)","reps":$REPS,"duration_s":$DUR,
 "warmup_s":$WARM,"link_kbit":$LINK,"scenarios":"$SCENARIOS","modes":"$MODES",
 "cpu":"$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ //')","topology":"3 clients -> bridge -> gateway -> wan, veth, lab namespaces"}
JSON
ctl qos rollback >/dev/null 2>&1; ctl cleanup >/dev/null 2>&1
"$B" --state-dir "$S" qos report "$OUT" --out "$OUT/report.md" >/dev/null && echo "report: $OUT/report.md"
