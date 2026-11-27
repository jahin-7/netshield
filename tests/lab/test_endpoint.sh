#!/usr/bin/env bash
# Phase 9 integration tests: a real Wazuh 4.14.11 manager and agent run in
# rootless podman containers (one pod, away from the host network), and the
# NetShield endpoint adapter receives their alerts through the authenticated
# webhook. A controlled file change on the monitored test endpoint must produce
# an event tied to the right NetShield device. Needs rootless podman
# (scripts/setup/root-setup-podman.sh). The first run builds two images (a few
# minutes, needs the network). Nothing is installed on or enrolled from any
# household device; the "endpoint" is a throwaway container.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

command -v podman >/dev/null || { echo "podman missing: run 'sudo $root/scripts/setup/root-setup-podman.sh' first"; exit 2; }
command -v openssl >/dev/null || { echo "openssl missing"; exit 2; }

pass=0; failn=0
ok()   { echo "ok   - $1"; pass=$((pass + 1)); }
fail() { echo "FAIL - $1"; failn=$((failn + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
check_not() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
host_snapshot() { { ip -br link; ip -br addr; ip route; ip -6 route; } 2>&1; }
# until_ok SECONDS cmd...: retry once a second
until_ok() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl ) || { echo "build failed"; exit 1; }
B="$root/bin/netshieldctl"
W="$root/tests/lab/wazuh"
for pkg in manager agent; do
  podman image exists "localhost/nsl-wazuh-$pkg" || { echo "building the $pkg image (first run only)"; podman build --build-arg PKG="wazuh-$pkg" -t "nsl-wazuh-$pkg" "$W" >/dev/null 2>&1 || { echo "image build failed"; exit 1; }; }
done

S="$(mktemp -d)"
POD=nsl-wazuh
serve_pid=""
cleanup() {
  [ -n "$serve_pid" ] && kill "$serve_pid" 2>/dev/null
  podman pod rm -f "$POD" >/dev/null 2>&1
  sleep 1
  "$lab/lab-down" >/dev/null 2>&1
  rm -rf "$S"
}
trap cleanup EXIT
podman pod rm -f "$POD" >/dev/null 2>&1
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT
ns() { "$lab/lab-exec" "$@"; }
mgr() { podman exec nsl-mgr "$@"; }
agent() { podman exec nsl-agent "$@"; }

SECRET="$(openssl rand -hex 32)"
PORT=18098
USERPW="Rd0nly!$(openssl rand -hex 6)"
before="$(host_snapshot)"

# --- NetShield side: a device in the inventory -----------------------------------------------
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ns lan2 ping -c 1 -W 1 10.99.1.1 >/dev/null 2>&1
ns gw "$B" --config "$root/configs/lab.json" --state-dir "$S" devices scan >/dev/null 2>&1
MAC="$(ns lan2 cat /sys/class/net/nsl-l2-g/address)"
ns gw "$B" --config "$root/configs/lab.json" --state-dir "$S" devices name "$MAC" "lan2 test laptop" >/dev/null 2>&1
ns lan3 ping -c 1 -W 1 10.99.1.1 >/dev/null 2>&1
ns gw "$B" --config "$root/configs/lab.json" --state-dir "$S" devices scan >/dev/null 2>&1
MAC3="$(ns lan3 cat /sys/class/net/nsl-l3-g/address)"

# --- Wazuh side: manager and agent in one pod ----------------------------------------------------
printf '%s\n' "$SECRET" >"$S/secret"; chmod 600 "$S/secret"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$S/api.key" -out "$S/api.crt" -days 2 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
printf '{"user":"netshield-ro","password":"%s"}\n' "$USERPW" >"$S/creds.json"; chmod 600 "$S/creds.json"
python3 - "$root" "$S" "$PORT" <<'PY'
import json, sys
root, s, port = sys.argv[1:4]
c = json.load(open(f"{root}/configs/endpoint-lab.json"))
c["secret_file"] = f"{s}/secret"; c["listen"] = f"127.0.0.1:{port}"; c["stale_after_seconds"] = 60
c["manager_api"] = {"url": "https://localhost:55000", "credentials_file": f"{s}/creds.json", "ca_file": f"{s}/api.crt", "poll_seconds": 10}
json.dump(c, open(f"{s}/endpoint.json", "w"), indent=1)
PY
ep() { "$B" --state-dir "$S" --endpoint "$S/endpoint.json" endpoint "$@"; }

podman pod create --name "$POD" --network slirp4netns:allow_host_loopback=true -p 127.0.0.1:55000:55000 >/dev/null || { echo "pod failed"; exit 1; }
podman run -d --pod "$POD" --name nsl-mgr localhost/nsl-wazuh-manager sleep infinity >/dev/null
podman cp "$root/integrations/wazuh/custom-netshield" nsl-mgr:/var/ossec/integrations/
podman cp "$root/integrations/wazuh/custom-netshield.py" nsl-mgr:/var/ossec/integrations/
podman cp "$W/configure-manager.py" nsl-mgr:/tmp/; podman cp "$W/create-api-user.py" nsl-mgr:/tmp/
podman cp "$S/api.key" nsl-mgr:/var/ossec/api/configuration/ssl/server.key
podman cp "$S/api.crt" nsl-mgr:/var/ossec/api/configuration/ssl/server.crt
mgr sh -c "chown root:wazuh /var/ossec/integrations/custom-netshield* /var/ossec/api/configuration/ssl/server.* && chmod 750 /var/ossec/integrations/custom-netshield* && chmod 640 /var/ossec/api/configuration/ssl/server.key && touch /var/ossec/etc/netshield-allow-plain-http && python3 /tmp/configure-manager.py '$SECRET' http://10.0.2.2:$PORT/v1/wazuh/alert" || { echo "manager config failed"; exit 1; }
mgr /var/ossec/bin/wazuh-control start >/dev/null 2>&1
api_up() { mgr python3 -c "
import ssl,urllib.request,urllib.error,sys
try: urllib.request.urlopen('https://127.0.0.1:55000/', context=ssl._create_unverified_context(), timeout=3)
except urllib.error.HTTPError: sys.exit(0)
except Exception: sys.exit(1)"; }
check "the Wazuh manager and its API come up" until_ok 90 api_up
check "a read-only API user is created (built-in agents_readonly role)" mgr python3 /tmp/create-api-user.py netshield-ro "$USERPW"
podman run -d --pod "$POD" --name nsl-agent localhost/nsl-wazuh-agent sleep infinity >/dev/null
podman cp "$W/configure-agent.py" nsl-agent:/tmp/
agent sh -c "mkdir -p /monitored && python3 /tmp/configure-agent.py 127.0.0.1 && /var/ossec/bin/agent-auth -m 127.0.0.1 -A lan2-test && /var/ossec/bin/wazuh-control start" >/dev/null 2>&1
agent_active() { mgr /var/ossec/bin/agent_control -l | grep -q "lan2-test.*Active"; }
check "a real Wazuh agent enrols and connects" until_ok 60 agent_active
check "the agent has active response turned off" bash -c "podman exec nsl-agent grep -A1 '<active-response>' /var/ossec/etc/ossec.conf | grep -q '<disabled>yes</disabled>'"

# --- the adapter -----------------------------------------------------------------------------------------
"$B" --state-dir "$S" --endpoint "$S/endpoint.json" endpoint serve >"$S/serve.log" 2>&1 & serve_pid=$!
up() { python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$PORT/healthz',timeout=1)"; }
check "the receiver is listening on loopback" until_ok 20 up
cat >"$S/post.py" <<'PY'
import sys, urllib.request, urllib.error
req = urllib.request.Request("http://127.0.0.1:%s/v1/wazuh/alert" % sys.argv[1], data=b"{}", method="POST")
try:
    print(urllib.request.urlopen(req, timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)
PY
check "an unsigned alert is refused (401)" test "$(python3 "$S/post.py" "$PORT")" = 401
if ! sync_out="$(ep sync 2>&1)"; then fail "sync reads the agent list from the manager API"; echo "  sync said: $sync_out"; else ok "sync reads the agent list from the manager API"; fi
health_of() { ep agents | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[0]['health'] if d else 'none')"; }
check "the new agent is pending approval, not trusted" test "$(health_of)" = pending-approval
counter() { ep status | grep '^counters:' | grep -o "$1:[0-9]*" | cut -d: -f2; }
evcount() { ep events --limit 500 | python3 -c "import json,sys; print(len(json.load(sys.stdin)))"; }

# --- nothing is stored before the owner approves -----------------------------------------------------
# A newly enrolled agent restarts itself once to apply the group configuration the
# manager sends, and file monitoring is down for that moment. Probe files tell us
# when real-time monitoring is actually working: they must show up in the
# manager's own alerts.
probes=0
probe() { probes=$((probes + 1)); agent sh -c "echo probe > /monitored/probe-$probes.txt"; sleep 4; mgr grep -q "probe-$probes.txt" /var/ossec/logs/alerts/alerts.json; }
check "real-time file monitoring on the agent is working (a probe file reaches the manager)" until_ok 150 probe
dropped() { [ "$(counter dropped-unapproved)" -ge 1 ] 2>/dev/null; }
check "alerts from the unapproved agent arrive and are dropped" until_ok 60 dropped
check "no event was stored for it" test "$(evcount)" = 0

# --- owner approval maps the agent to the device -------------------------------------------------------
check_not "approval without a consent note is refused" ep approve 001 --device "$MAC" --by rashid
check_not "approval for a device not in the inventory is refused" ep approve 001 --device aa:aa:aa:aa:aa:aa --by rashid --note "x"
check "approval with the device and the owner's consent" ep approve 001 --device "$MAC" --by rashid --note "device owner agreed 2026-11-27 (lab)"
check "the agent is now mapped to the lan2 device" bash -c "'$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint agents | grep -q '\"ip\": \"10.99.1.12\"'"

# --- the controlled file change ---------------------------------------------------------------------------
agent sh -c 'printf "controlled change one\n" > /monitored/report.txt'
has() { ep events --device 10.99.1.12 --limit 200 | python3 -c "
import json,sys
d=json.load(sys.stdin)
sys.exit(0 if any(e['path']=='$1' and e['fim_event']=='$2' and e['device']['mac']=='$MAC' and e['device']['ip']=='10.99.1.12' and e['device']['name']=='lan2 test laptop' and e['agent_name']=='lan2-test' for e in d) else 1)"; }
check "an 'added' event for the new file reaches the lan2 device" until_ok 120 has /monitored/report.txt added
if ! has /monitored/report.txt added >/dev/null 2>&1; then
  echo "  --- diagnostics: stored events for report.txt"
  ep events --limit 200 | python3 -c "import json,sys; [print('  ', e['time'], e['rule_id'], e['level'], e['fim_event'], e['path']) for e in json.load(sys.stdin) if 'report' in e['path']]"
  echo "  --- diagnostics: manager alerts for report.txt"
  mgr sh -c "grep report.txt /var/ossec/logs/alerts/alerts.json | python3 -c \"import sys,json; [print('  ', d['timestamp'], d['rule']['id'], d['rule']['level'], d['syscheck']['event']) for d in map(json.loads, sys.stdin)]\""
  echo "  --- diagnostics: counters"; ep status | grep counters
  echo "  --- diagnostics: receiver log"; tail -15 "$S/serve.log"
fi
agent sh -c 'printf "controlled change two, longer\n" >> /monitored/report.txt'
check "a 'modified' event follows" until_ok 60 has /monitored/report.txt modified
agent rm /monitored/report.txt
check "a 'deleted' event follows" until_ok 60 has /monitored/report.txt deleted
SHA="$(agent sh -c 'printf "controlled change one\ncontrolled change two, longer\n" | sha256sum' | cut -d' ' -f1)"
check "the modified event carries the file's real SHA-256" bash -c "'$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint events --device 10.99.1.12 --limit 200 | grep -q '$SHA'"
check "events are not attributed to the other device" test "$(ep events --device 10.99.1.13 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" = 0
check "only configured security events are stored (all are syscheck)" bash -c "'$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint events --limit 500 | python3 -c \"import json,sys; d=json.load(sys.stdin); sys.exit(0 if d and all('syscheck' in e['groups'] for e in d) else 1)\""
check "no raw log text is stored" python3 - "$S/endpoint/endpoint.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
cols = [r[1] for r in db.execute("pragma table_info(events)")]
assert not [c for c in cols if "log" in c or c in ("raw", "data")], cols
dump = " ".join(" ".join(str(v) for v in row) for row in db.execute("select description, path from events"))
assert "Mode: realtime" not in dump and "Changed attributes" not in dump
PY

# --- file ingest of the manager's alerts.json -----------------------------------------------------------
podman cp nsl-mgr:/var/ossec/logs/alerts/alerts.json "$S/alerts.json" 2>/dev/null
[ -n "${KEEP_ALERTS:-}" ] && cp "$S/alerts.json" "$KEEP_ALERTS"
n0="$(evcount)"
out="$(ep ingest "$S/alerts.json" 2>&1)"
check "ingesting the real alerts.json reads it without errors" bash -c "grep -q 'read [0-9]* lines' <<<'$out'"
check "ingesting what the webhook already delivered stores nothing twice" test "$(evcount)" = "$n0"
no_malformed() { [ -z "$(counter malformed)" ]; }
check "no real alert was malformed" no_malformed

# --- health ---------------------------------------------------------------------------------------------------------
ep sync >/dev/null
check "the connected agent is active" until_ok 40 bash -c "'$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint sync >/dev/null && [ \"\$('$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint agents | python3 -c 'import json,sys; print(json.load(sys.stdin)[0][\"health\"])')\" = active ]"
podman stop -t 2 nsl-agent >/dev/null 2>&1
disc() { ep sync >/dev/null && [ "$(health_of)" = disconnected ]; }
check "a stopped agent is reported disconnected" until_ok 90 disc
podman start nsl-agent >/dev/null 2>&1
agent sh -c '/var/ossec/bin/wazuh-control start' >/dev/null 2>&1
back() { ep sync >/dev/null && [ "$(health_of)" = active ]; }
check "the restarted agent is active again" until_ok 90 back

# --- no response commands ---------------------------------------------------------------------------------------------
check_not "the manager's API log shows no write or active-response request" bash -c "podman exec nsl-mgr grep -E '\"(PUT|DELETE|PATCH)[ ]|active-response' /var/ossec/logs/api.log"
check "the adapter reports that it has no response commands" bash -c "'$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint status | grep -q 'none exist'"
check "the manager API call that would be a command is refused (read-only guard)" bash -c "cd '$root' && go test -count=1 -run TestManagerAPIReadOnlyAndVerified ./internal/endpoint"
chmod 644 "$S/creds.json"
check_not "world-readable API credentials are refused" ep sync
chmod 600 "$S/creds.json"
check "credentials mode 600 works again" ep sync

# --- revoke ------------------------------------------------------------------------------------------------------------------
check "revoke needs a reason" bash -c "! '$B' --state-dir '$S' --endpoint '$S/endpoint.json' endpoint revoke 001 --by rashid 2>/dev/null"
check "revoke the agent" ep revoke 001 --by rashid --reason "lab: device owner withdrew consent"
n1="$(evcount)"
agent sh -c 'echo after-revoke > /monitored/after.txt'
rv() { [ "$(counter dropped-revoked)" -ge 1 ] 2>/dev/null; }
check "alerts after revocation are dropped" until_ok 60 rv
check "nothing new was stored after revocation" test "$(evcount)" = "$n1"
out="$(ep audit --n 100)"
check "audit shows pending, approved and revoked agents with the OS account" bash -c "for e in agent-pending agent-approved agent-revoked; do grep -q \"\$e\" <<<'$out' || exit 1; done; grep -q 'os=$(id -un)' <<<'$out'"
echo "resource use (informational):"; podman stats --no-stream --format '  {{.Name}}: {{.MemUsage}}' 2>/dev/null | grep -v infra

after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network unchanged"; else fail "host network changed"; fi
echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
