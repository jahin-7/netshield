#!/usr/bin/env bash
# Phase 5 integration tests: a real Suricata runs passively on the lab LAN
# interface; harmless local test rules produce alerts that must reach the right
# device in the right form, with traffic unaffected. Requires
# scripts/setup/root-setup-ids.sh to have run.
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
  rm -rf "$S"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }

IDSCFG="$S/ids.json"
python3 - "$root" "$S" <<'PY'
import json,sys
root,s=sys.argv[1:3]
c=json.load(open(f"{root}/configs/ids-lab.json"))
for r in c["rule_sources"]: r["path"]=f"{root}/{r['path']}"
json.dump(c,open(f"{s}/ids.json","w"),indent=1)
PY
cp "$root/testdata/ids/netshield-test.rules" "$S/good.rules"
ctl() { ns gw "$B" --config "$root/configs/lab.json" --ids "$IDSCFG" --state-dir "$S" --suricata suricata "$@"; }
ids() { ctl ids "$@"; }
idsc() { local cfg="$1"; shift; ns gw "$B" --config "$root/configs/lab.json" --ids "$cfg" --state-dir "$S" --suricata suricata ids "$@"; }

cat >"$S/get.py" <<'PY'
import sys, urllib.request
try:
    urllib.request.urlopen("http://10.99.100.1:8080" + sys.argv[1], timeout=3).read()
except Exception:
    pass
PY
http() { ns "$1" python3 "$S/get.py" "$2"; }
events() { ids events --suppressed --limit 500; }
ev() { # json-file sid field  -> value of the first event with that sid
  python3 - "$1" "$2" "$3" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); sid=int(sys.argv[2])
m=[e for e in d if e["sid"]==sid]
print(m[0][sys.argv[3]] if m else "")
PY
}

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ctl apply --auto-confirm >/dev/null || { echo "gateway firewall apply failed"; exit 1; }
ns wan python3 -m http.server 8080 --bind 10.99.100.1 >/dev/null 2>&1 &
bg+=($!)
ns wan dnsmasq --conf-file=/dev/null --port=53 --listen-address=10.99.100.10 --bind-interfaces --no-resolv --no-hosts \
  --address=/lab/10.99.100.50 --pid-file="$S/up.pid" --user=root --group=root >/dev/null 2>&1
ns wan iperf3 -s -B 10.99.100.1 -D -I "$S/iperf.pid" >/dev/null 2>&1
sleep 1

# Rules and plan
check_not "status fails before anything is applied" ids status
check_not "apply without validated rules is refused" ids apply --auto-confirm
check "rules update validates with the engine and stores them" ids rules update
out="$(ids rules status)"
check "rule provenance and count are recorded" bash -c "grep -q ' 4 rules' <<<'$out' && grep -q 'source file:' <<<'$out' && grep -q 'sha256' <<<'$out' && grep -q fresh <<<'$out'"
check "plan states the mode and changes nothing" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' ids plan | grep -q 'passive IDS'"
check_not "plan did not start a sensor" test -e "$S/ids/run/suricata.pid"

# Start the sensor
check "apply starts the sensor and waits for statistics" ids apply --auto-confirm
check "status is healthy" ids status
out="$(ids status)"
check "status reports 4 rules loaded and none failed" bash -c "grep -q '4 rules loaded, 0 failed' <<<'$out'"
check "engine version is recorded" bash -c "grep -q 'Suricata version 8' <<<'$out'"
conf="$(ls "$S"/ids/versions/v*/suricata.yaml | tail -1)"
check_not "generated config has no inline (IPS) settings" bash -c "grep -qiE 'copy-mode|nfq|nfqueue' '$conf'"
check "generated config disables payload and packet logging" bash -c "grep -q 'payload: no' '$conf' && grep -q 'packet: no' '$conf'"
check_not "the sensor's command line has no NFQUEUE option" bash -c "tr '\0' ' ' </proc/$(cat "$S/ids/run/suricata.pid")/cmdline | grep -qiE 'nfq| -q '"
check_not "the gateway firewall has no queue verdicts" bash -c "'$lab/lab-exec' gw nft list ruleset | grep -qiE 'queue'"

# Traffic: markers from three devices, benign traffic from the third
http lan1 /netshield-ids-test
http lan1 /netshield-ids-test-high
ns lan2 dig +time=2 +tries=1 @10.99.100.10 netshield-ids-test.lab >/dev/null
ns lan3 ping -c 2 -W 1 -p 4e53494453544553 10.99.100.1 >/dev/null
for p in /index.html /normal-page /about; do http lan3 "$p"; done
ns lan3 dig +time=2 +tries=1 @10.99.100.10 good.lab >/dev/null
ns lan3 ping -c 2 -W 1 10.99.100.1 >/dev/null
sleep 7
check "ingest reads the sensor's log" ids ingest
events >"$S/events.json"
t_now=$(date +%s%3N)
check "marker alert: HTTP from lan1 attributed to lan1" bash -c "[ \"\$(python3 - '$S/events.json' <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
e=[x for x in d if x['sid']==9000001][0]
print(e['device_ip'], e['device_name'], e['level'], e['direction'], e['action'], e['dst_port'], e['proto'])
PY
)\" = '10.99.1.11 lan1-laptop low to_server allowed 8080 TCP' ]"
check "high-severity marker maps to level high" bash -c "[ \"\$(python3 - '$S/events.json' <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); e=[x for x in d if x['sid']==9000004][0]; print(e['level'], e['severity'], e['device_ip'])
PY
)\" = 'high 1 10.99.1.11' ]"
check "marker alert: DNS from lan2 attributed to lan2" bash -c "[ \"\$(python3 - '$S/events.json' <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); e=[x for x in d if x['sid']==9000002][0]; print(e['device_name'], e['dst_port'], e['proto'])
PY
)\" = 'lan2-tablet 53 UDP' ]"
check "marker alert: ICMP from lan3 attributed to lan3 with medium severity" bash -c "[ \"\$(python3 - '$S/events.json' <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); e=[x for x in d if x['sid']==9000003][0]; print(e['device_name'], e['level'], e['proto'])
PY
)\" = 'lan3-kids medium ICMP' ]"
check "every event has a rule id, signature, category, flow id and raw reference" python3 - "$S/events.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if d and all(e["sid"]>0 and e["signature"] and e["category"] and e["raw_offset"]>0 and e["flow_id"]!=0 for e in d) else 1)
PY
check "event times are current and in UTC milliseconds" python3 - "$S/events.json" "$t_now" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); now=int(sys.argv[2])
sys.exit(0 if d and all(abs(now-e["time"])<120000 for e in d) else 1)
PY
check "benign traffic produced no unexplained alerts (only the four marker rules fired)" python3 - "$S/events.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if {e["sid"] for e in d} <= {9000001,9000002,9000003,9000004} and sum(1 for e in d if e["level"]=="high")==1 else 1)
PY
check "no payload or packet data in stored events" bash -c "! grep -qiE 'payload|packet_data|\"packet\"' '$S/events.json'"

# Deduplication
for _ in 1 2 3 4 5; do http lan1 /netshield-ids-test; done
sleep 2
ids ingest >/dev/null
events >"$S/events.json"
check "repeated alerts are merged into one row with a count" bash -c "[ \"\$(python3 - '$S/events.json' <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); m=[e for e in d if e['sid']==9000001 and e['device_ip']=='10.99.1.11']
print(len(m), m[0]['count'] >= 6, m[0]['last_time'] > m[0]['time'])
PY
)\" = '1 True True' ]"

# Suppression, with audit and expiry
check "add a suppression for one device and signature" ids suppress add --sid 9000002 --src 10.99.1.13 --reason "known benign test host"
ns lan3 dig +time=2 +tries=1 @10.99.100.10 netshield-ids-test.lab >/dev/null
sleep 2
ids ingest >/dev/null
ids events --device 10.99.1.13 --sid 9000002 >"$S/hidden.json" 2>&1
check "the suppressed alert is hidden by default" bash -c "[ \"\$('$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids events --device 10.99.1.13 --sid 9000002 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')\" = 0 ]"
check "and visible with its reason when asked for" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids events --device 10.99.1.13 --sid 9000002 --suppressed | grep -q 'known benign test host'"
check "other devices are not suppressed" bash -c "[ \"\$(python3 -c 'import json; print(len([e for e in json.load(open(\"$S/events.json\")) if e[\"sid\"]==9000002 and not e[\"suppressed\"]]))')\" = 1 ]"
check "a short-lived suppression" ids suppress add --sid 9000004 --src 10.99.1.13 --expires 3s --reason "temporary"
sleep 4
http lan3 /netshield-ids-test-high
sleep 2
ids ingest >/dev/null
check "an expired suppression no longer hides alerts" bash -c "[ \"\$('$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids events --device 10.99.1.13 --sid 9000004 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')\" = 1 ]"
check "suppression changes are audited" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids audit --n 50 | grep -q suppress-add"

# Resilience to garbage in the log
printf 'not json\n{"event_type":\n\x00\xff\n' >>"$S/ids/logs/eve.json"
http lan2 /netshield-ids-test-high
sleep 2
check "garbage lines are skipped and counted" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids ingest | grep -q 'malformed'"
check "ingestion continues after garbage" bash -c "[ \"\$('$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids events --device 10.99.1.12 --sid 9000004 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')\" = 1 ]"

# Passive: traffic is unaffected and nothing is dropped
check "traffic flows normally while the sensor runs" ns lan1 iperf3 -c 10.99.100.1 -t 3 -J
sleep 6
out="$(ids status)"
check "the sensor sees traffic and reports its capture drop rate" bash -c "grep -qE 'capture: [0-9]+ packets, [0-9]+ kernel drops' <<<'$out'"
drop="$(sed -n 's/.*kernel drops (\([0-9.]*\)%).*/\1/p' <<<"$out")"
if python3 -c "import sys; sys.exit(0 if float('${drop:-100}') < 5 else 1)"; then ok "kernel drop rate is low (${drop}%)"; else fail "kernel drop rate ${drop}%"; fi

# Rule updates: failures keep the last validated rules
python3 - "$IDSCFG" "$S" <<'PY'
import json,sys,os
src,s=sys.argv[1:3]; c=json.load(open(src))
good=open(c["rule_sources"][0]["path"]).read()
open(f"{s}/broken.rules","w").write(good+"alert http any any -> any any (msg:\"broken\"; content:\"x\" not valid; sid:9000099; rev:1;)\n")
open(f"{s}/tiny.rules","w").write(good.splitlines()[1]+"\n")
open(f"{s}/five.rules","w").write(good+"alert http any any -> any any (msg:\"NETSHIELD TEST fifth\"; http.uri; content:\"/netshield-ids-fifth\"; sid:9000005; rev:1;)\n")
for name in ("broken","tiny","five"):
    d=json.loads(json.dumps(c)); d["rule_sources"][0]["path"]=f"{s}/{name}.rules"; json.dump(d,open(f"{s}/{name}.json","w"))
PY
check_not "rules the engine rejects are not accepted" idsc "$S/broken.json" rules update
check_not "a rule file that shrinks by more than half is rejected" idsc "$S/tiny.json" rules update
check "the validated rules are unchanged" bash -c "[ \"\$(grep -c '^alert' '$S/ids/rules/netshield-test.rules')\" = 4 ]"
check "failed rule updates are audited" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids audit --n 50 | grep -q rules-update-failed"
check "rule status shows the failure while the old rules stay in use" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids rules status | grep -q 'older rules'"
check "a valid larger rule set is accepted" idsc "$S/five.json" rules update
check "apply loads the new rules" ids apply --auto-confirm
out="$(ids status)"
check "the sensor now reports 5 rules loaded" bash -c "grep -q '5 rules loaded, 0 failed' <<<'$out'"

# Stale rules are visible
python3 - "$S/ids/rules.json" <<'PY'
import json,sys,datetime
p=sys.argv[1]; m=json.load(open(p))
old=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
for v in m.values(): v["last_success"]=old; v["last_attempt"]=old; v["last_error"]=""
json.dump(m,open(p,"w"))
PY
check "stale rules are shown as stale" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids rules status | grep -q stale"
check "status warns that rules are not fresh" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --ids '$IDSCFG' --state-dir '$S' --suricata suricata ids status | grep -q WARNING"

# A broken rule file at apply time changes nothing; unconfirmed apply rolls back
ver="$(ids status | sed -n 's/.*config version: \([0-9]*\).*/\1/p')"
cp "$S/ids/rules/netshield-test.rules" "$S/ids/rules.bak"
echo 'alert http any any -> any any (msg:"broken"; content:"x" not valid; sid:9000098; rev:1;)' >>"$S/ids/rules/netshield-test.rules"
check_not "apply with an invalid rule file is refused" ids apply --auto-confirm
cp "$S/ids/rules.bak" "$S/ids/rules/netshield-test.rules"
ver2="$(ids status | sed -n 's/.*config version: \([0-9]*\).*/\1/p')"
if [ "$ver" = "$ver2" ]; then ok "the running sensor was left alone (version $ver)"; else fail "version changed $ver -> $ver2"; fi
check "the sensor is still healthy after the refused apply" ids status
check_not "unconfirmed apply fails" ids apply --rollback-after 2s
ver3="$(ids status | sed -n 's/.*config version: \([0-9]*\).*/\1/p')"
if [ "$ver" = "$ver3" ]; then ok "unconfirmed apply rolled back to the running version ($ver3)"; else fail "version $ver -> $ver3"; fi
check "sensor healthy after the automatic rollback" ids status
check "apply once more" ids apply --auto-confirm
check "explicit rollback" ids rollback
check "sensor healthy after explicit rollback" ids status

# Resources and cleanup
pid="$(cat "$S/ids/run/suricata.pid")"
rss_mb=$(( $(awk '/VmRSS/{print $2}' "/proc/$pid/status") / 1024 ))
if [ "$rss_mb" -lt 300 ]; then ok "sensor memory with the test rules is ${rss_mb} MB RSS"; else fail "sensor uses ${rss_mb} MB"; fi
check "stop the sensor" ids stop
check_not "no sensor process remains" bash -c "[ -f '$S/ids/run/suricata.pid' ] && kill -0 \$(cat '$S/ids/run/suricata.pid')"
check "traffic still flows with the sensor stopped" ns lan1 ping -c 1 -W 1 10.99.100.1
kill "${bg[@]}" 2>/dev/null; bg=()
kill "$(cat "$S/up.pid")" 2>/dev/null; kill "$(cat "$S/iperf.pid")" 2>/dev/null; sleep 0.3
ctl cleanup >/dev/null 2>&1
"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
