#!/usr/bin/env bash
# Phase 4 integration tests for DNS threat protection, run in the namespace lab
# with a real Unbound. Requires scripts/setup/root-setup-dns.sh to have run.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

UB=/usr/local/libexec/netshield-lab/unbound
UBC=/usr/local/libexec/netshield-lab/unbound-checkconf
[ -x "$UB" ] && [ -x "$UBC" ] || { echo "missing $UB: run 'sudo scripts/setup/root-setup-dns.sh' first"; exit 2; }

pass=0; failn=0
ok()   { echo "ok   - $1"; pass=$((pass + 1)); }
fail() { echo "FAIL - $1"; failn=$((failn + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
check_not() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
host_snapshot() { { ip -br link; ip -br addr; ip route; ip -6 route; } 2>&1; }

( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl ) || { echo "build failed"; exit 1; }
B="$root/bin/netshieldctl"
S="$(mktemp -d)"
cleanup() {
  [ -f "$S/dns/run/unbound.pid" ] && kill "$(cat "$S/dns/run/unbound.pid")" 2>/dev/null
  [ -f "$S/up.pid" ] && kill "$(cat "$S/up.pid")" 2>/dev/null
  sleep 0.3
  "$lab/lab-down" >/dev/null 2>&1
  rm -rf "$S"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

ns() { "$lab/lab-exec" "$@"; }

# DNS config with absolute feed paths
DNSCFG="$S/dns.json"
python3 - "$root" "$S" <<'PY'
import json,sys
root,s=sys.argv[1:3]
c=json.load(open(f"{root}/configs/dns-lab.json"))
for f in c["feeds"]: f["path"]=f"{root}/{f['path']}"
json.dump(c,open(f"{s}/dns.json","w"),indent=1)
PY
ctl()  { ns gw "$B" --config "$root/configs/lab.json" --dns "$DNSCFG" --state-dir "$S" --unbound "$UB" --unbound-checkconf "$UBC" "$@"; }
dns()  { ctl dns "$@"; }
dnsc() { local cfg="$1"; shift; ns gw "$B" --config "$root/configs/lab.json" --dns "$cfg" --state-dir "$S" --unbound "$UB" --unbound-checkconf "$UBC" dns "$@"; }
dstatus() { ns "$1" dig +time=2 +tries=1 @10.99.1.1 "$2" A 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1; }
resolves() { [ "$(dstatus "$1" "$2")" = NOERROR ]; }
blocked()  { [ "$(dstatus "$1" "$2")" = NXDOMAIN ]; }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ctl apply --auto-confirm >/dev/null || { echo "gateway firewall apply failed"; exit 1; }

# Simulated upstream resolver: every name under .lab resolves
ns wan dnsmasq --conf-file=/dev/null --port=53 --listen-address=10.99.100.10 --bind-interfaces --no-resolv --no-hosts \
  --address=/lab/10.99.100.50 --pid-file="$S/up.pid" --user=root --group=root >/dev/null 2>&1
sleep 0.5

# Feeds: missing before the first update, fresh after, with provenance
check_not "status fails before anything is applied" dns status
check "feeds update" dns feeds update
out="$(dns feeds status)"
check "all four feeds are fresh" bash -c "[ \"\$(grep -c ' fresh ' <<<'$out')\" -eq 4 ]"
check "feed provenance shows source and hash" bash -c "grep -q 'source file:' <<<'$out' && grep -q 'sha256' <<<'$out'"

# Plan changes nothing; apply starts a healthy resolver
check "plan summarises the policy" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' --unbound '$UB' --unbound-checkconf '$UBC' dns plan | grep -q 'globally blocked domains: 5'"
check_not "plan did not start a resolver" test -e "$S/dns/run/unbound.pid"
check "apply starts the resolver" dns apply --auto-confirm
check "status is healthy" dns status

# Blocking and per-device policy, end to end through a real Unbound
check "clean domain resolves"                         resolves lan1 good.lab
check "malware domain is blocked (NXDOMAIN)"          blocked  lan1 bad-malware.lab
check "subdomain of a blocked domain is blocked"      blocked  lan1 www.bad-malware.lab
check "hosts-format feed entry is blocked"            blocked  lan1 worm.lab
check "phishing domain is blocked"                    blocked  lan1 phish.lab
check "device allowing phishing can resolve it"       resolves lan2 phish.lab
check "that device still has malware blocked"         blocked  lan2 bad-malware.lab
check "ads are observe-only by default"               resolves lan1 ads.lab
check "device blocking ads gets NXDOMAIN"             blocked  lan3 ads.lab
check "other devices still resolve ads"               resolves lan2 ads.lab
check "low-confidence feed entry is not blocked"      resolves lan1 shady-c2.lab

# Allow and deny rules with expiry and audit
check "allow rule for a subdomain" dns rule add --kind allow --domain sub.bad-malware.lab --reason "false positive"
check "apply with the allow rule" dns apply --auto-confirm
check "allowed subdomain resolves"                    resolves lan1 sub.bad-malware.lab
check "its blocked parent stays blocked"              blocked  lan1 bad-malware.lab
check "deny rule with a short expiry" dns rule add --kind deny --domain good.lab --expires 5s --reason "temporary"
check "apply with the deny rule" dns apply --auto-confirm
check "denied domain is blocked"                      blocked  lan1 good.lab
sleep 6
check "apply after the expiry" dns apply --auto-confirm
check "expired deny rule no longer blocks"            resolves lan1 good.lab
check "expiry was audited" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns audit --n 50 | grep -q rule-expired"
check "device-specific deny rule" dns rule add --kind deny --domain other.lab --device 10.99.1.12
check "apply with the device rule" dns apply --auto-confirm
check "device rule blocks that device"                blocked  lan2 other.lab
check "device rule leaves other devices alone"        resolves lan1 other.lab
check_not "rule with an invalid domain is rejected"   dns rule add --kind deny --domain nodot
check_not "rule for a device outside the LAN is rejected" dns rule add --kind deny --domain x.lab --device 192.168.5.5
check_not "rule with an unknown kind is rejected"     dns rule add --kind maybe --domain x.lab

# Logged decisions agree with what the resolver actually did
: >"$S/matrix.tsv"
for c in lan1 lan2 lan3; do
  for n in good.lab bad-malware.lab sub.bad-malware.lab www.bad-malware.lab evil-dropper.lab phish.lab fake-bank.lab shady-c2.lab ads.lab tracker.lab other.lab example.lab; do
    ip="10.99.1.1${c#lan}"
    printf '%s\t%s\t%s\n' "$ip" "$n" "$(dstatus "$c" "$n")" >>"$S/matrix.tsv"
  done
done
check "query log is ingested" dns ingest
ctl dns queries --limit 1000 >"$S/queries.json"
if mm="$(python3 - "$S/matrix.tsv" "$S/queries.json" <<'PY'
import json,sys
seen=[l.rstrip("\n").split("\t") for l in open(sys.argv[1])]
latest={}
for q in sorted(json.load(open(sys.argv[2])), key=lambda q:q["ts"]):
    latest[(q["client_ip"],q["qname"])]=q["decision"]
bad=[]
for ip,name,status in seen:
    d=latest.get((ip,name))
    if d is None: bad.append((ip,name,"not logged")); continue
    if (d=="blocked") != (status=="NXDOMAIN"): bad.append((ip,name,d,status))
print("%d of %d pairs checked" % (len(seen)-len(bad), len(seen)))
for b in bad: print("MISMATCH", b)
sys.exit(1 if bad else 0)
PY
)"; then ok "every logged decision matches the resolver's answer ($mm)"; else fail "decision/answer mismatch: $mm"; fi
check "device names are attached to logged queries" bash -c "grep -q 'lan3-kids' '$S/queries.json' && grep -q 'lan2-tablet' '$S/queries.json'"
check "observed matches are recorded as observed" bash -c "python3 -c \"import json;d=json.load(open('$S/queries.json'));import sys;sys.exit(0 if any(q['decision']=='observed' and q['qname']=='ads.lab' for q in d) else 1)\""
check "blocked-only query view" bash -c "[ \"\$('$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns queries --blocked --limit 500 | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d)>0 and all(q[\"decision\"]==\"blocked\" for q in d))')\" = True ]"

# Resolver bypass is observed, attributed to the right device, and never blocked
check "a client using another resolver still works (alert-only)" bash -c "'$lab/lab-exec' lan2 dig +time=2 +tries=1 @10.99.100.10 good.lab +short | grep -q 10.99.100.50"
ns lan3 python3 -c "
import socket
t=socket.socket(); t.settimeout(0.5); t.connect_ex(('10.99.100.1',853))" >/dev/null 2>&1
byp="$(dns bypass)"
check "bypass lists the client that used another resolver" bash -c "grep -q '10.99.1.12' <<<'$byp'"
check "bypass lists the client that tried DNS over TLS" bash -c "grep -q '10.99.1.13' <<<'$byp'"
check_not "clients using NetShield's resolver are not listed" bash -c "grep -q '10.99.1.11' <<<'$byp'"
check "bypass was audited" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns audit --n 100 | grep -q resolver-bypass"

# False-positive workflow
check "report a false positive with a temporary allow" dns fp report phish.lab --device 10.99.1.11 --note "bank login broken" --allow 1h
check "false positive appears in the list" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns fp list | grep -q 'bank login broken'"
check "apply the temporary allow" dns apply --auto-confirm
check "temporary allow takes effect for that device only" bash -c "[ \"\$('$lab/lab-exec' lan1 dig +time=2 +tries=1 @10.99.1.1 phish.lab A | grep -c 'status: NOERROR')\" -eq 1 ] && [ \"\$('$lab/lab-exec' lan3 dig +time=2 +tries=1 @10.99.1.1 phish.lab A | grep -c 'status: NXDOMAIN')\" -eq 1 ]"
check "resolve the report" dns fp resolve 1 allowed
check_not "a report cannot be closed twice" dns fp resolve 1 allowed

# Stale and failing feeds
python3 - "$S/dns/feeds.json" <<'PY'
import json,sys,datetime
p=sys.argv[1]; m=json.load(open(p))
old=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
m["ads"]["last_success"]=old
json.dump(m,open(p,"w"))
PY
check "a stale feed is shown as stale" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns feeds status | grep -E '^ads .*stale'"
check "status warns about stale feeds" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' --unbound '$UB' dns status | grep -q 'WARNING'"
check "blocking keeps working on stale data" blocked lan1 bad-malware.lab
python3 - "$DNSCFG" "$S/missing.json" "$S/shrunk.json" "$S/data" <<'PY'
import json,sys,os
src,miss,shr,d=sys.argv[1:5]
c=json.load(open(src)); os.makedirs(d,exist_ok=True)
m=json.loads(json.dumps(c)); m["feeds"][1]["path"]=d+"/does-not-exist.txt"; json.dump(m,open(miss,"w"))
s=json.loads(json.dumps(c)); open(d+"/tiny.hosts","w").write("0.0.0.0 bad-malware.lab\n")
s["feeds"][0]["path"]=d+"/tiny.hosts"; json.dump(s,open(shr,"w"))
PY
check_not "an unreachable feed source reports failure" dnsc "$S/missing.json" feeds update phishing
check "previous feed data is kept after a failed update" blocked lan1 fake-bank.lab
check_not "a feed that shrinks by more than half is rejected" dnsc "$S/shrunk.json" feeds update malware
check "the rejected update did not replace the feed" bash -c "[ \"\$(wc -l <'$S/dns/feeds/malware.list')\" -eq 3 ]"
check "failed updates are audited" bash -c "'$lab/lab-exec' gw '$B' --config '$root/configs/lab.json' --dns '$DNSCFG' --state-dir '$S' dns audit --n 100 | grep -q feed-update-failed"

# Failed apply restores the previous configuration; unconfirmed apply rolls back
python3 - "$DNSCFG" "$S/badup.json" "$S/wildcard.json" <<'PY'
import json,sys
src,bad,wild=sys.argv[1:4]
c=json.load(open(src)); c["upstream"]=["10.99.100.99"]; json.dump(c,open(bad,"w"))
w=json.load(open(src)); w["listen"]="0.0.0.0"; json.dump(w,open(wild,"w"))
PY
check_not "apply with an unreachable upstream fails its health check" dnsc "$S/badup.json" apply --auto-confirm
check "the previous configuration is serving again" resolves lan1 good.lab
check "blocking is intact after the failed apply" blocked lan1 bad-malware.lab
check_not "a wildcard listen address is refused" dnsc "$S/wildcard.json" plan
ver_before="$(dns status | sed -n 's/.*config version: \([0-9]*\).*/\1/p')"
check_not "unconfirmed apply fails" dns apply --rollback-after 2s
ver_after="$(dns status | sed -n 's/.*config version: \([0-9]*\).*/\1/p')"
if [ -n "$ver_before" ] && [ "$ver_before" = "$ver_after" ]; then ok "unconfirmed apply rolled back to the version that was running ($ver_after)"; else fail "version before $ver_before, after $ver_after"; fi
check "resolver still answers after the automatic rollback" resolves lan1 good.lab
check "apply once more so there is a previous version" dns apply --auto-confirm
check "explicit rollback" dns rollback
check "resolver healthy after explicit rollback" dns status

# Resource use
pid="$(cat "$S/dns/run/unbound.pid")"
rss_mb=$(( $(awk '/VmRSS/{print $2}' "/proc/$pid/status") / 1024 ))
if [ "$rss_mb" -lt 100 ]; then ok "resolver memory use is small (${rss_mb} MB RSS)"; else fail "resolver uses ${rss_mb} MB"; fi

# Stop and clean up
check "stop the resolver" dns stop
check_not "no resolver process remains" bash -c "[ -f '$S/dns/run/unbound.pid' ] && kill -0 \$(cat '$S/dns/run/unbound.pid')"
kill "$(cat "$S/up.pid")" 2>/dev/null; sleep 0.3
ctl cleanup >/dev/null 2>&1
"$lab/lab-down" >/dev/null 2>&1
after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network identical before and after"; else
  fail "host network changed"; diff <(echo "$before") <(echo "$after"); fi

echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
