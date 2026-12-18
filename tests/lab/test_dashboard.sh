#!/usr/bin/env bash
# Phase 10 integration tests: the real dashboard server (netshieldd) in front of the real stores
# and the real firewall in the lab. A scripted browser-equivalent client signs in with a password and
# an authenticator code and drives every kind of action through the HTTP API, checking the effect on
# the network and in both audit trails. Needs the scan setup scripts (real ClamAV) and Node.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
lab="$root/scripts/lab"
# shellcheck source=../../scripts/lab/lib.sh
. "$lab/lib.sh"

M=/var/lib/netshield-scan
findmnt -n "$M" >/dev/null 2>&1 && command -v clamd >/dev/null || { echo "ClamAV/noexec store missing: run the scan setup scripts first (docs/LAB_SETUP.md)"; exit 2; }
command -v npm >/dev/null || { echo "npm is missing"; exit 2; }

pass=0; failn=0
ok()   { echo "ok   - $1"; pass=$((pass + 1)); }
fail() { echo "FAIL - $1"; failn=$((failn + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
check_not() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
host_snapshot() { { ip -br link; ip -br addr; ip route; ip -6 route; } 2>&1; }

( cd "$root/apps/dashboard" && { [ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null; } && npm run build >/dev/null ) || { echo "dashboard build failed"; exit 1; }
( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl && go build -o bin/netshieldd ./cmd/netshieldd ) || { echo "build failed"; exit 1; }
B="$root/bin/netshieldctl"; D="$root/bin/netshieldd"
S="$(mktemp -d)"; R="$(mktemp -d -p "$M")"
URL=http://127.0.0.1:8480
bg=()
cleanup() {
  for p in "${bg[@]}"; do kill "$p" 2>/dev/null; done
  [ -f "$R/run/clamd.pid" ] && kill "$(cat "$R/run/clamd.pid")" 2>/dev/null
  sleep 1
  "$lab/lab-down" >/dev/null 2>&1
  rm -rf "$S" "$R"
}
trap cleanup EXIT
"$lab/lab-down" >/dev/null 2>&1
unset LAB_PRENAT

python3 - "$S" "$R" "$root" <<'PY'
import json, sys, time, re
s, run, root = sys.argv[1:4]
eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*"
open(f"{s}/eicar.com", "w").write(eicar)
open(f"{s}/clean.txt", "w").write("hello, a perfectly ordinary file\n")
open(f"{s}/big.bin", "wb").write(b"\0" * (30 << 20))
c = json.load(open(f"{root}/configs/scan-lab.json")); c["data_dir"] = run; c["listen"] = "127.0.0.1:18099"
json.dump(c, open(f"{s}/scan.json", "w"))
# a real Suricata alert, re-stamped to now so it falls in the last 24 hours
a = open(f"{root}/testdata/ids/real-suricata-alert.json").read()
a = re.sub(r'"timestamp":"[^"]*"', '"timestamp":"%s"' % time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()), a, 1)
import os; os.makedirs(f"{s}/ids/logs", exist_ok=True); open(f"{s}/ids/logs/eve.json", "w").write(a)
PY

ns() { "$lab/lab-exec" "$@"; }
flags=(--config "$root/configs/lab.json" --response "$root/configs/response-lab.json" --scan "$S/scan.json" --endpoint "$root/configs/endpoint-lab.json" --ids "$root/configs/ids-lab.json" --corr "$root/configs/corr-lab.json" --dns "$root/configs/dns-lab.json" --qos "$root/configs/qos-lab.json" --state-dir "$S")
ctl() { ns gw "$B" "${flags[@]}" "$@"; }
C="$root/tests/lab/dashclient.py"
call() { local jar="$1"; shift; ns gw python3 "$C" "$URL" "$S/$jar.jar" "$@"; }   # prints status, then body
code() { call "$@" | head -1; }
body() { call "$@" | tail -n +2; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }

has_table() { ns gw nft list tables | grep -q netshield_resp; }
jqtest() { local jar="$1" m="$2" path="$3" e="$4"; body "$jar" req "$m" "$path" | jq_ "$e"; }
refusal_text() { body admin req POST /api/v1/firewall/actions '{"kind":"ip","target":"10.99.1.1","reason":"x","confirm":true}' | jq_ 'd["code"]=="rejected" and len(d["error"])>10'; }
both_reach() { reach lan2 10.99.100.1 && reach lan2 10.99.100.2; }
nothing_enforced() { reach lan2 10.99.100.2 && ! has_table; }
approve_quarantine() { [ "$(code admin req POST /api/v1/firewall/actions/2/approve '{"confirm":true}')" = 200 ] && ! reach lan2 10.99.100.1; }
lift_quarantine() { [ "$(code admin req POST /api/v1/firewall/actions/2/lift '{"confirm":true,"reason":"done"}')" = 200 ] && reach lan2 10.99.100.1; }
# Reports, notifications and remote access are real since phase 10.5. With nothing configured in the lab they
# must say so instead of showing made-up content: no reports yet, notifications "not set up", and remote access either
# the real Tailscale state or a stated reason.
real_not_invented() {
  jqtest admin GET /api/v1/reports 'd["reports"]==[] and len(d["kinds"])>=5 and d["timezone"]=="Asia/Dhaka"' &&
  jqtest admin GET /api/v1/notifications 'd.get("code")=="not-configured"' &&
  jqtest admin GET /api/v1/remote '(d["available"] and len(d["checks"])>0) or (not d["available"] and len(d.get("reason",""))>0)'
}
logout_works() { [ "$(code viewer req POST /api/v1/auth/logout '{}')" = 200 ] && [ "$(code viewer req GET /api/v1/auth/me)" = 401 ]; }
status_counts() { body viewer req GET /api/v1/firewall | jq_ '[a["status"] for a in d["actions"]].count("lifted")==2 and [a["status"] for a in d["actions"]].count("rejected")==1'; }

cat >"$S/get.py" <<'PY'
import sys, urllib.request
try: urllib.request.urlopen("http://%s:8080/" % sys.argv[1], timeout=2).read()
except Exception: sys.exit(1)
PY
reach() { ns "$1" python3 "$S/get.py" "$2"; }

before="$(host_snapshot)"
"$lab/lab-up" >/dev/null || { echo "lab failed"; exit 1; }
ctl apply --auto-confirm >/dev/null || { echo "gateway firewall apply failed"; exit 1; }
ns wan python3 -m http.server 8080 --bind 10.99.100.1 >/dev/null 2>&1 & bg+=($!)
ns wan python3 -m http.server 8080 --bind 10.99.100.2 >/dev/null 2>&1 & bg+=($!)
sleep 1
for c in lan1 lan2 lan3; do ns "$c" ping -c1 -W1 10.99.1.1 >/dev/null; done
ctl devices scan >/dev/null 2>&1
ctl ids ingest >/dev/null 2>&1
ctl endpoint ingest "$root/testdata/endpoint/alerts-sample.json" >/dev/null 2>&1
MAC2="$(ctl devices list | python3 -c 'import json,sys; print([d["mac"] for d in json.load(sys.stdin) if d["ip"]=="10.99.1.12"][0])')"

# --- accounts (owner-run, on the server) -----------------------------------------------------
mkuser() { "$D" --state-dir "$S" user add "$1" --role "$2" --generate; }
out="$(mkuser alice admin)"; APW="$(sed -n 's/^password (shown once): //p' <<<"$out")"; ASEC="$(sed -n 's/^authenticator secret (shown once): //p' <<<"$out")"
out="$(mkuser victor viewer)"; VPW="$(sed -n 's/^password (shown once): //p' <<<"$out")"; VSEC="$(sed -n 's/^authenticator secret (shown once): //p' <<<"$out")"
check "accounts are created with a generated password and an authenticator secret" test -n "$APW" -a -n "$ASEC" -a -n "$VPW"
check_not "a weak password is refused" bash -c "echo short | '$D' --state-dir '$S' user add bob --role admin"
check_not "an unknown role is refused" bash -c "echo 'a long enough password' | '$D' --state-dir '$S' user add bob --role root"
check_not "the dashboard refuses to listen on a non-loopback address" "$D" --state-dir "$S" --listen 0.0.0.0:8481 serve
check_not "the dashboard refuses a LAN address" "$D" --state-dir "$S" --listen 10.99.1.1:8481 serve

ns gw "$D" "${flags[@]}" --web "$root/apps/dashboard/dist" --cookie-secure=false --listen 127.0.0.1:8480 serve >"$S/daemon.log" 2>&1 & bg+=($!)
up() { [ "$(code nojar raw /api/v1/health)" = 200 ]; }
for _ in $(seq 1 30); do up && break; sleep 0.5; done
check "the server answers on loopback inside the gateway" up

# --- static files and headers ------------------------------------------------------------------
hdrs="$(ns gw python3 - "$URL" <<'PY'
import sys, urllib.request
r = urllib.request.urlopen(sys.argv[1] + "/devices")
print(r.status); print(r.read().decode()[:1500].replace("\n", " "))
for k in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control"):
    print(k + ": " + (r.headers.get(k) or "MISSING"))
PY
)"
has() { grep -q -- "$1" <<<"$hdrs"; }
check "a deep link serves the app shell" has '<div id="root">'
check "content security policy forbids inline script and framing" has "script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
check "security headers are present" bash -c "! grep -q MISSING <<<'$hdrs'"
JS="$(ls "$root/apps/dashboard/dist/assets/"*.js | head -1 | xargs basename)"
check "built script is served" test "$(code nojar raw "/assets/$JS")" = 200

# --- authentication ----------------------------------------------------------------------------------
for p in overview devices firewall scanner endpoints security/alerts settings audit; do
  check "unauthenticated GET /$p is refused" test "$(code nojar raw "/api/v1/$p")" = 401
done
check "a wrong password is refused" test "$(code a1 login alice "wrong password value" "$ASEC")" = 401

check "a wrong authenticator code is refused" test "$(code a2 login alice "$APW" JBSWY3DPEHPK3PXP)" = 401
out="$(call admin login alice "$APW" "$ASEC")"
check "admin signs in with password and authenticator code" test "$(head -1 <<<"$out")" = 200
check "the session cookie is HttpOnly and SameSite=Strict" bash -c "python3 -c \"import json; c=json.load(open('$S/admin.jar'))['setcookie']; assert 'HttpOnly' in c and 'SameSite=Strict' in c\""
check "a used authenticator code cannot sign in again" test "$(code a5 login alice "$APW" "$ASEC")" = 401
out="$(call viewer login victor "$VPW" "$VSEC")"
check "viewer signs in" test "$(head -1 <<<"$out")" = 200

# --- read screens show real stored data ---------------------------------------------------------
for p in overview devices bandwidth security/alerts security/findings security/sensor dns dns/queries firewall firewall/audit scanner endpoints endpoints/events reports notifications remote settings; do
  c="$(code admin req GET "/api/v1/$p")"
  check "GET /$p never fails with a server error ($c)" bash -c "[ '$c' != 500 ] && [ '$c' -lt 500 ]"
done
check "overview reports devices and live protection status" jqtest admin GET /api/v1/overview 'd["devices"]["total"]>=3 and len(d["protection"])>0'
check "overview does not invent a clean bill of health for stopped services" jqtest admin GET /api/v1/overview 'all(p["state"] in ("ok","degraded","off","unknown") for p in d["protection"])'
check "the real Suricata alert is listed with the device it was attributed to" jqtest viewer GET /api/v1/security/alerts 'len(d["alerts"])>=1 and d["alerts"][0]["device_ip"]=="10.99.1.12"'
check "reports, notifications and remote access show real state, never invented content" real_not_invented
check "the endpoint agent from the sample is pending and unapproved" jqtest admin GET /api/v1/endpoints 'd["agents"][0]["health"]=="pending-approval"'

# --- permissions and request integrity ------------------------------------------------------------
PROP='{"kind":"block-ip","target":"10.99.100.2","reason":"dashboard test","confirm":true}'
PROP='{"kind":"ip","target":"10.99.100.2","reason":"dashboard test: suspicious remote","ttl_seconds":600,"confirm":true}'
check "a viewer cannot propose an action" test "$(code viewer req POST /api/v1/firewall/actions "$PROP")" = 403
check "a viewer cannot read the dashboard audit log" test "$(code viewer req GET /api/v1/audit)" = 403
check "a viewer cannot upload a file" test "$(code viewer upload /api/v1/scanner/upload?name=a.txt "$S/clean.txt")" = 403
check "a change without the CSRF token is refused" test "$(code admin req POST /api/v1/firewall/actions "$PROP" --no-csrf)" = 403
check "a change from a foreign origin is refused" test "$(code admin req POST /api/v1/firewall/actions "$PROP" --origin https://evil.example)" = 403
check "a change without confirmation is refused" test "$(code admin req POST /api/v1/firewall/actions '{"kind":"ip","target":"10.99.100.2","reason":"x"}')" = 400
check "a change without a reason is refused" test "$(code admin req POST /api/v1/firewall/actions '{"kind":"ip","target":"10.99.100.2","reason":"","confirm":true}')" = 400
check_not "none of those created a firewall table" has_table

# --- the firewall response through the dashboard ---------------------------------------------------
check "both remotes are reachable before any approval" both_reach
out="$(call admin req POST /api/v1/firewall/actions "$PROP")"
check "an administrator records a proposal" test "$(head -1 <<<"$out")" = 200
check "a proposal enforces nothing" nothing_enforced
check "the proposal is listed as pending" jqtest viewer GET /api/v1/firewall 'd["pending"]==1'
check "approval without confirmation is refused" test "$(code admin req POST /api/v1/firewall/actions/1/approve '{}')" = 400
check "approval enforces the block" test "$(code admin req POST /api/v1/firewall/actions/1/approve '{"confirm":true}')" = 200
check_not "the blocked remote is now unreachable from lan2" reach lan2 10.99.100.2
check "the other remote still works" reach lan2 10.99.100.1
check "the firewall screen shows the active action and the table" jqtest viewer GET /api/v1/firewall 'd["active"]==1 and d["table_loaded"] is True'
for t in '"ip","target":"10.99.1.1"' '"quarantine","target":"10.99.1.1"' '"ip","target":"10.99.0.2"' '"quarantine","target":"10.99.1.11"' '"ip","target":"0.0.0.0/0"' '"ip","target":"10.99.1.0/24"'; do
  c="$(code admin req POST /api/v1/firewall/actions "{\"kind\":$t,\"reason\":\"must be refused\",\"confirm\":true}")"
  check "the guard refuses ${t#*:} through the dashboard ($c)" test "$c" = 422
done
check "the refusal text comes from the backend guard" refusal_text
check "lifting needs a reason" test "$(code admin req POST /api/v1/firewall/actions/1/lift '{"confirm":true}')" = 400
check "an administrator lifts the block" test "$(code admin req POST /api/v1/firewall/actions/1/lift '{"confirm":true,"reason":"dashboard test over"}')" = 200
check "access is restored" reach lan2 10.99.100.2
check_not "the table is gone when nothing is active" has_table
QUAR="{\"kind\":\"quarantine\",\"target\":\"$MAC2\",\"reason\":\"dashboard test quarantine\",\"ttl_seconds\":600,\"confirm\":true}"
check "a device can be proposed for quarantine by hardware address" test "$(code admin req POST /api/v1/firewall/actions "$QUAR")" = 200
check "approving the quarantine cuts lan2 off" approve_quarantine
check "lan3 is unaffected" reach lan3 10.99.100.1
check "lifting ends the quarantine" lift_quarantine
code admin req POST /api/v1/firewall/actions "$PROP" >/dev/null
check "a proposal can be rejected with a reason" test "$(code admin req POST /api/v1/firewall/actions/3/reject '{"confirm":true,"reason":"false positive"}')" = 200
check "the actions list has the full history" status_counts

# --- devices ----------------------------------------------------------------------------------------------
check "an administrator renames a device" test "$(code admin req POST "/api/v1/devices/$MAC2/name" '{"name":"Living-room TV"}')" = 200
check "the name is in the inventory the command line reads" bash -c "'$B' --config '$root/configs/lab.json' --state-dir '$S' devices list | grep -q 'Living-room TV'"
check "a device group must be a known group" test "$(code admin req POST "/api/v1/devices/$MAC2/group" '{"group":"nonsense"}')" = 422
check "an administrator changes a device group" test "$(code admin req POST "/api/v1/devices/$MAC2/group" '{"group":"guest"}')" = 200

# --- file scanner ------------------------------------------------------------------------------------------
out="$(call admin upload "/api/v1/scanner/upload?name=clean.txt" "$S/clean.txt")"
check "a clean file scans clean" bash -c "grep -q '\"verdict\": *\"clean\"' <<<'$out'"
out="$(call admin upload "/api/v1/scanner/upload?name=eicar.com" "$S/eicar.com")"
check "the EICAR test file is reported infected and held" bash -c "grep -q '\"verdict\": *\"infected\"' <<<'$out' && grep -q '\"location\": *\"quarantine\"' <<<'$out'"
EID="$(sed -n 2,\$p <<<"$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
check "an upload without the CSRF token is refused" test "$(code admin upload "/api/v1/scanner/upload?name=clean.txt" "$S/clean.txt" --no-csrf)" = 403
out="$(call admin upload "/api/v1/scanner/upload?name=big.bin" "$S/big.bin")"
check "a file over the limit is never reported clean" bash -c "! grep -q '\"verdict\": *\"clean\"' <<<'$out'"
check "the scanner screen lists the results" jqtest viewer GET /api/v1/scanner 'len(d["scans"])>=2 and d["counts"].get("infected",0)>=1'
check "release needs a reason" test "$(code admin req POST "/api/v1/scanner/$EID/release" '{"confirm":true}')" = 400
check "a viewer cannot release" test "$(code viewer req POST "/api/v1/scanner/$EID/release" '{"confirm":true,"reason":"x"}')" = 403
check "an administrator deletes a held file with a reason" test "$(code admin req POST "/api/v1/scanner/$EID/delete" '{"confirm":true,"reason":"test file"}')" = 200
check "the scan audit names the dashboard account" bash -c "'$B' --config '$root/configs/lab.json' --scan '$S/scan.json' --state-dir '$S' scan audit | grep -q alice"

# --- endpoint agents ------------------------------------------------------------------------------------
AG='/api/v1/endpoints/agents/001'
check "approving an agent without a consent note is refused" test "$(code admin req POST $AG/approve "{\"confirm\":true,\"device\":\"$MAC2\",\"note\":\"\"}")" = 400
check "approving for a device that is not in the inventory is refused" test "$(code admin req POST $AG/approve '{"confirm":true,"device":"aa:aa:aa:aa:aa:aa","note":"owner agreed"}')" = 422
check "an administrator approves the agent with the owner's consent" test "$(code admin req POST $AG/approve "{\"confirm\":true,\"device\":\"$MAC2\",\"note\":\"device owner agreed in person\"}")" = 200
check "the agent is no longer pending and is mapped to the device" jqtest viewer GET /api/v1/endpoints "d['agents'][0]['health']!='pending-approval' and d['agents'][0]['device']['mac']=='$MAC2'"
check "an administrator revokes the agent" test "$(code admin req POST $AG/revoke '{"confirm":true,"reason":"lab over"}')" = 200
check "the agent shows as revoked" jqtest viewer GET /api/v1/endpoints 'd["agents"][0]["health"]=="revoked"'

# --- audit ------------------------------------------------------------------------------------------------------
out="$(body admin req GET '/api/v1/audit?limit=500')"
has_ev() { grep -q "\"event\": *\"$1\"" <<<"$out"; }
check "the dashboard audit records sign-ins, failed sign-ins, refusals and every change" bash -c "for e in login login-failed refused-csrf refused-forbidden firewall-propose firewall-approve firewall-lift firewall-reject device-rename scan-upload scan-delete endpoint-approve endpoint-revoke; do grep -q \"\\\"event\\\": *\\\"\$e\\\"\" <<<'$out' || { echo missing \$e; exit 1; }; done"
check "audit entries carry the account and the client address" bash -c "grep -q '\"user\": *\"alice\"' <<<'$out' && grep -q '\"ip\": *\"127.0.0.1\"' <<<'$out'"
check "no password, secret or code appears in the audit log" bash -c "! grep -qF -e '$APW' -e '$ASEC' -e '$VPW' <<<'$out'"
check "the firewall's own audit trail names the dashboard account as the actor" bash -c "'$B' --config '$root/configs/lab.json' --response '$root/configs/response-lab.json' --state-dir '$S' response audit | grep -q alice"
check "session secrets are not in the server log" bash -c "! grep -qF -e \"\$(python3 -c \"import json; print(json.load(open('$S/admin.jar'))['cookie'].split('=')[1])\")\" '$S/daemon.log'"

# --- sessions ---------------------------------------------------------------------------------------------------------
check "logout without the CSRF token is refused" test "$(code viewer req POST /api/v1/auth/logout '{}' --no-csrf)" = 403
check "logout ends the session" logout_works

check "the server never exited or panicked" bash -c "kill -0 ${bg[${#bg[@]}-1]} && ! grep -qi panic '$S/daemon.log'"
check "the host network was not touched" test "$before" = "$(host_snapshot)"

echo
echo "dashboard: passed=$pass failed=$failn"

# DEMO_HOLD=<dir>: after the checks, keep the lab and its dashboard running for a demonstration. A demo admin
# account is created with generated test credentials (written to <dir>/demo.env, mode 0600), and the dashboard,
# which listens on the lab gateway's own loopback, is bridged to the host's 127.0.0.1:8490 through a Unix
# socket. Everything is torn down as usual when <dir>/release appears.
if [ -n "${DEMO_HOLD:-}" ] && [ "$failn" -eq 0 ]; then
  out="$(mkuser demo admin)"
  ( umask 077; { echo "DEMO_URL=http://127.0.0.1:8490"; echo "DEMO_USER=demo"
    echo "DEMO_PASSWORD=$(sed -n 's/^password (shown once): //p' <<<"$out")"
    echo "DEMO_TOTP=$(sed -n 's/^authenticator secret (shown once): //p' <<<"$out")"; } > "$DEMO_HOLD/demo.env" )
  cat > "$S/bridge.py" <<'PY'
import socket, sys, threading
mode, a, b = sys.argv[1:4]
def pipe(x, y):
    try:
        while (d := x.recv(65536)):
            y.sendall(d)
    except OSError:
        pass
    finally:
        for s in (x, y):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
if mode == "unix":          # inside the lab: Unix socket a -> TCP 127.0.0.1:b
    srv = socket.socket(socket.AF_UNIX); srv.bind(a)
    dial = lambda: socket.create_connection(("127.0.0.1", int(b)))
else:                       # on the host: TCP 127.0.0.1:a -> Unix socket b
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", int(a)))
    def dial():
        c = socket.socket(socket.AF_UNIX); c.connect(b); return c
srv.listen(64)
while True:
    c, _ = srv.accept(); u = dial()
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
PY
  ns gw python3 "$S/bridge.py" unix "$S/dash.sock" 8480 & bg+=($!)
  sleep 1
  python3 "$S/bridge.py" tcp 8490 "$S/dash.sock" & bg+=($!)
  touch "$DEMO_HOLD/ready"
  echo "demo: dashboard on http://127.0.0.1:8490 until $DEMO_HOLD/release exists"
  while [ ! -e "$DEMO_HOLD/release" ]; do sleep 1; done
fi
[ "$failn" -eq 0 ]
