#!/usr/bin/env bash
# Phase 6 integration tests: Suricata's real DNS, TLS and flow records are
# ingested, correlated with its alerts and the DNS filter log, and scored into
# explained findings. Real Zeek (scripts/setup/root-setup-zeek.sh) watches the
# same traffic and its logs are ingested too; the Zeek checks are skipped with a
# note when Zeek is not installed. Requires scripts/setup/root-setup-ids.sh.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

command -v suricata >/dev/null || { echo "suricata missing: run 'sudo scripts/setup/root-setup-ids.sh' first"; exit 2; }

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
  [ -f "$S/ids/run/suricata.pid" ] && kill "$(cat "$S/ids/run/suricata.pid")" 2>/dev/null
  for p in "${bg[@]}"; do kill "$p" 2>/dev/null; done
  [ -f "$S/up.pid" ] && kill "$(cat "$S/up.pid")" 2>/dev/null
  [ -f "$S/iperf.pid" ] && kill "$(cat "$S/iperf.pid")" 2>/dev/null
  sleep 1
  "$lab/lab-down" >/dev/null 2>&1
  [ -n "${KEEP:-}" ] && echo "kept $S" || rm -rf "$S"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT
ns() { "$lab/lab-exec" "$@"; }

IDSCFG="$S/ids.json"; CORRCFG="$S/corr.json"
mkdir -p "$S/zeekrun"
python3 - "$root" "$S" <<'PY'
import json,sys
root,s=sys.argv[1:3]
c=json.load(open(f"{root}/configs/ids-lab.json"))
for r in c["rule_sources"]: r["path"]=f"{root}/{r['path']}"
json.dump(c,open(f"{s}/ids.json","w"),indent=1)
c=json.load(open(f"{root}/configs/corr-lab.json"))
c["zeek_dir"]=f"{s}/zeekrun"
json.dump(c,open(f"{s}/corr.json","w"),indent=1)
PY
base() { ns gw "$B" --config "$root/configs/lab.json" --ids "$IDSCFG" --corr "$CORRCFG" --state-dir "$S" --suricata suricata "$@"; }
ids() { base ids "$@"; }
corr() { base corr "$@"; }

cat >"$S/get.py" <<'PY'
import sys, urllib.request
try:
    urllib.request.urlopen("http://10.99.100.1:8080" + sys.argv[1], timeout=3).read()
except Exception:
    pass
PY
http() { ns "$1" python3 "$S/get.py" "$2"; }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
base apply --auto-confirm >/dev/null || { echo "gateway firewall apply failed"; exit 1; }
ns wan python3 -m http.server 8080 --bind 10.99.100.1 >/dev/null 2>&1 &
bg+=($!)
ns wan dnsmasq --conf-file=/dev/null --port=53 --listen-address=10.99.100.10 --bind-interfaces --no-resolv --no-hosts \
  --address=/ubuntu.com/10.99.100.1 --address=/good.lab/10.99.100.50 --pid-file="$S/up.pid" --user=root --group=root >/dev/null 2>&1
ns wan iperf3 -s -B 10.99.100.1 -D -I "$S/iperf.pid" >/dev/null 2>&1
sleep 1
ids rules update >/dev/null
check "sensor starts with metadata logging (dns, tls, flow)" ids apply --auto-confirm
conf="$(ls "$S"/ids/versions/v*/suricata.yaml | tail -1)"
check "config logs dns, tls and flow metadata but no payloads" bash -c "grep -q -- '- dns' '$conf' && grep -q -- '- tls' '$conf' && grep -q -- '- flow' '$conf' && grep -q 'payload: no' '$conf'"
check_not "config is still passive (no inline settings)" bash -c "grep -qiE 'copy-mode|nfq' '$conf'"

ZEEK=/opt/zeek/bin/zeek
if [ -x "$ZEEK" ]; then
  ns gw sh -c "cd '$S/zeekrun' && exec '$ZEEK' -C -i nsl-br0 LogAscii::use_json=T Log::default_logdir='$S/zeekrun'" >"$S/zeek.out" 2>&1 &
  bg+=($!)
  sleep 4
fi

# lan1: resolves an update host, then triggers a marker rule against it.
ns lan1 dig +time=2 +tries=1 @10.99.100.10 archive.ubuntu.com >/dev/null
http lan1 /netshield-ids-test
# lan2: DNS is visible but the destination was never looked up; large upload; blocked lookup injected below.
ns lan2 dig +time=2 +tries=1 @10.99.100.10 good.lab >/dev/null
http lan2 /netshield-ids-test-high
ns lan2 iperf3 -c 10.99.100.1 -n 3M >/dev/null 2>&1
# lan3: no DNS at all, an ICMP marker; plus benign requests (several flows).
ns lan3 ping -c 2 -W 1 -p 4e53494453544553 10.99.100.1 >/dev/null
for p in /index.html /a /b /c /d; do http lan3 "$p"; done
if [ -x "$ZEEK" ]; then
  sleep 2
  pkill -INT -x zeek; sleep 3   # Zeek flushes its logs on exit
  check "real Zeek wrote conn and dns logs" bash -c "[ -s '$S/zeekrun/conn.log' ] && [ -s '$S/zeekrun/dns.log' ]"
  echo "not json" >>"$S/zeekrun/conn.log"
fi
# Flows are logged when they time out, so poll until the expected ones arrive.
for _ in $(seq 1 30); do
  ids ingest >/dev/null 2>&1; corr ingest >/dev/null 2>&1
  n=$(python3 -c "import sqlite3;print(sqlite3.connect('$S/corr/corr.db').execute(\"select count(*) from meta where source='suricata' and kind='conn' and dst_port=8080\").fetchone()[0])")
  [ "$n" -ge 7 ] && break
  sleep 2
done
check "alerts and metadata were ingested" bash -c "[ '$n' -ge 7 ]"
check "Suricata dns and flow records are stored" python3 - "$S/corr/corr.db" <<'PY'
import sqlite3,sys
c=dict(sqlite3.connect(sys.argv[1]).execute("select source||'/'||kind,count(*) from meta group by 1").fetchall())
sys.exit(0 if c.get("suricata/dns",0)>=2 and c.get("suricata/conn",0)>=7 else 1)
PY
out="$(corr ingest)"
check "a further ingest stores nothing (exactly once)" python3 - "$out" <<'PY'
import json,sys
sys.exit(0 if not json.loads(sys.argv[1]).get("stored") else 1)
PY
check "records are attributed to LAN devices" python3 - "$S/corr/corr.db" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
devs={r[0] for r in c.execute("select distinct device_ip from meta where kind='conn' and device_ip!=''")}
sys.exit(0 if {"10.99.1.11","10.99.1.12","10.99.1.13"} <= devs else 1)
PY
check_not "no payload content is stored in the correlation database" grep -aq NSIDSTES "$S/corr/corr.db"
check "no stored record is future-dated" python3 - "$S/corr/corr.db" <<'PY'
import sqlite3,sys
sys.exit(0 if sqlite3.connect(sys.argv[1]).execute("select count(*) from meta where future=1").fetchone()[0]==0 else 1)
PY

# A DNS-filter decision for lan2: a blocked lookup just before its alert.
ns gw "$B" --config "$root/configs/lab.json" --dns "$root/configs/dns-lab.json" --state-dir "$S" dns queries >/dev/null 2>&1
python3 - "$S/dns/dns.db" <<'PY'
import sqlite3,sys,time
c=sqlite3.connect(sys.argv[1])
c.execute("insert into queries (ts,client_ip,device_name,qname,qtype,decision,reason) values (?,?,?,?,?,?,?)",
          (int(time.time())-10,"10.99.1.12","lan2-tablet","tracker.bad.example","A","blocked","feed:test"))
c.commit()
PY

check "corr run scores the alerts" corr run
corr findings --json >"$S/f.json"
find() { python3 - "$S/f.json" "$1" "$2" "${3:-}" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); sid=int(sys.argv[2]); field=sys.argv[3]; dev=sys.argv[4]
m=[x for x in d if x["sid"]==sid and (not dev or x["device_ip"]==dev)]
if not m: print(""); sys.exit()
x=m[0]
if field=="rules": print(" ".join(r["rule"] for r in x["reasons"]))
elif field=="evsrc": print(" ".join(e["source"] for e in x["evidence"]))
else: print(x[field])
PY
}
check "one finding per unsuppressed alert" python3 - "$S/f.json" "$S/ids/ids.db" <<'PY'
import json,sqlite3,sys
f=json.load(open(sys.argv[1])); n=sqlite3.connect(sys.argv[2]).execute("select count(*) from ids_events where suppressed=0").fetchone()[0]
sys.exit(0 if len(f)==n and n>=4 else 1)
PY
check "lan1: an update host reached via a lookup is recognised as benign" bash -c "grep -q benign-update-host <<<'$(find 9000001 rules 10.99.1.11)'"
check "lan1: the benign explanation lowers the score below lan2's for the same rule" bash -c "[ \"$(find 9000001 score 10.99.1.11)\" -lt \"$(find 9000001 score 10.99.1.12)\" ]"
check "lan1: a benign explanation is not corroboration" bash -c "[ \"$(find 9000001 confidence 10.99.1.11)\" = alert-only ]"
check "lan2: blocked lookup, direct-IP connection and large upload all fired" bash -c "r='$(find 9000004 rules)'; [[ \$r == *dns-blocked-recently* && \$r == *direct-ip-connection* && \$r == *large-upload* ]]"
check "lan2: corroborated and high" bash -c "[ \"$(find 9000004 confidence)\" = corroborated ] && [ \"$(find 9000004 level)\" = high ]"
check "lan2: evidence cites the DNS filter and stored metadata" bash -c "e='$(find 9000004 evsrc)'; [[ \$e == *dns-filter* && \$e == *meta* ]]"
check "lan3: no DNS data is stated, not guessed" bash -c "r='$(find 9000003 rules)'; [[ \$r == *no-dns-visibility* && \$r != *direct-ip* ]]"
check "lan3: alert-only and low" bash -c "[ \"$(find 9000003 confidence)\" = alert-only ] && [ \"$(find 9000003 level)\" = low ]"
check "explain prints rules, points and the caveat" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --corr '$CORRCFG' --state-dir '$S' corr explain $(python3 -c "import json;print([x for x in json.load(open('$S/f.json')) if x['sid']==9000004][0]['alert_id'])") | grep -q 'not proof of compromise'"
before_json="$(python3 -c "import json;print(sorted((x['alert_id'],x['score']) for x in json.load(open('$S/f.json'))))")"
corr run >/dev/null
corr findings --json >"$S/f2.json"
check "re-running is idempotent and deterministic" bash -c "[ \"\$(python3 -c \"import json;print(sorted((x['alert_id'],x['score']) for x in json.load(open('$S/f2.json'))))\")\" = \"$before_json\" ]"
check "findings list is sorted highest score first" python3 - "$S/f2.json" <<'PY'
import json,sys
s=[x["score"] for x in json.load(open(sys.argv[1]))]; sys.exit(0 if s==sorted(s,reverse=True) else 1)
PY

# Real Zeek logs, ingested by the same pass as Suricata's.
if [ -x "$ZEEK" ]; then
  python3 - "$S/corr/corr.db" <<'PY' && ok "real Zeek conn and dns records are stored with answers and attribution" || fail "real Zeek records missing"
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
n=c.execute("select count(*) from meta where source='zeek' and kind='conn' and dst_port=8080 and device_ip!=''").fetchone()[0]
a=c.execute("select answers from meta where source='zeek' and kind='dns' and qname='archive.ubuntu.com'").fetchall()
sys.exit(0 if n>=7 and any("10.99.100.1" in x[0] for x in a) else 1)
PY
  echo "still not json" >>"$S/zeekrun/conn.log"
  zm="$(corr ingest)"
  check "a malformed Zeek line is counted and skipped, not fatal" python3 - "$zm" <<'PY'
import json,sys
m=json.loads(sys.argv[1]); sys.exit(0 if m["malformed"]==1 and not m.get("stored") else 1)
PY
  sk="$(corr skew)"
  check "both sensors saw the same connections on the same clock (skew near zero)" python3 - "$sk" <<'PY'
import re,sys
m=re.search(r"minus suricata clock: (-?\d+) ms",sys.argv[1])
sys.exit(0 if m and abs(int(m.group(1)))<1500 else 1)
PY
  check "Zeek reports no dropped packets" bash -c "grep -q ' 0 (0.00%) dropped' '$S/zeek.out'"
else
  echo "note - Zeek not installed: skipping the real Zeek checks"
fi

check "corr status summarises records and findings" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --corr '$CORRCFG' --state-dir '$S' corr status | grep -q findings_by_level"

check "sensor stays healthy and passive throughout" ids status
check "traffic flows normally" ns lan1 ping -c 1 -W 1 10.99.100.1
ids stop >/dev/null
kill "${bg[@]}" 2>/dev/null; bg=()
kill "$(cat "$S/up.pid")" 2>/dev/null; kill "$(cat "$S/iperf.pid")" 2>/dev/null; sleep 0.3
base cleanup >/dev/null 2>&1
"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
