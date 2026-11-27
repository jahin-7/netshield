#!/usr/bin/env bash
# Phase 8 integration tests: a real, unprivileged ClamAV (clamd) scans uploads
# through the real pipeline. Only the harmless EICAR test string and benign
# fixtures are used; nothing here is malware. Needs no namespace and no root.
# Requires scripts/setup/root-setup-scan.sh to have run.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"

command -v clamd >/dev/null && command -v yara >/dev/null || { echo "clamd/yara missing: run 'sudo $root/scripts/setup/root-setup-scan.sh' first"; exit 2; }
M=/var/lib/netshield/scan
findmnt -n "$M" >/dev/null 2>&1 || { echo "$M is not a mount: run 'sudo $root/scripts/setup/root-setup-scan-mount.sh' first"; exit 2; }
ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1 || { echo "no ClamAV signatures: run 'sudo $root/scripts/setup/root-setup-scan.sh' first"; exit 2; }

pass=0; failn=0
ok()   { echo "ok   - $1"; pass=$((pass + 1)); }
fail() { echo "FAIL - $1"; failn=$((failn + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
check_not() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
host_snapshot() { { ip -br link; ip -br addr; ip route; ip -6 route; } 2>&1; }

( cd "$root" && go build -o bin/netshieldctl ./cmd/netshieldctl ) || { echo "build failed"; exit 1; }
B="$root/bin/netshieldctl"
S="$(mktemp -d)"
R="$(mktemp -d -p "$M")"   # this run's data, inside the noexec store
D="$R/main"
serve_pid=""
cleanup() {
  [ -n "$serve_pid" ] && kill "$serve_pid" 2>/dev/null
  for d in "$D" "$R/lowlimit" "$R/yara" "$R/idle"; do
    [ -f "$d/run/clamd.pid" ] && kill "$(cat "$d/run/clamd.pid")" 2>/dev/null
  done
  sleep 1
  rm -rf "$S" "$R"
}
trap cleanup EXIT

PROOF="$S/PROOF-SOMETHING-RAN"
python3 - "$S" "$PROOF" "$root" "$R" <<'PY'
import json, sys, zipfile, hashlib
s, proof, root, run = sys.argv[1:5]
# The standard EICAR antivirus test string, assembled from pieces.
eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*"
open(f"{s}/clean.txt", "w").write("hello, a perfectly ordinary file\n")
open(f"{s}/eicar.com", "w").write(eicar)
with zipfile.ZipFile(f"{s}/eicar.zip", "w") as z:
    z.writestr("inner.txt", eicar)
open(f"{s}/holiday.pdf", "w").write(f"#!/bin/sh\ntouch {proof}\n")          # a script pretending to be a PDF
open(f"{s}/eicar-script.sh", "w").write(f"#!/bin/sh\ntouch {proof}\n# {eicar}\n")
open(f"{s}/yara-hit.txt", "w").write("this one carries NETSHIELD-YARA-TEST-MARKER only\n")
open(f"{s}/empty.txt", "w").close()
open(f"{s}/big.bin", "wb").write(b"A" * 5000)
base = json.load(open(f"{root}/configs/scan-lab.json"))
def write(name, **over):
    c = json.loads(json.dumps(base)); c["listen"] = "127.0.0.1:18099"
    c["data_dir"] = f"{run}/{'main' if name == 'scan' else name}"; c["require_noexec"] = True
    for k, v in over.items():
        if k == "engine": c["engine"].update(v)
        else: c[k] = v
    json.dump(c, open(f"{s}/{name}.json", "w"), indent=1)
write("scan")
write("lowlimit", max_bytes=2048, rate_per_minute=4)
rules = open(f"{root}/testdata/scan/netshield-test.yar", "rb").read()
write("yara", yara={"binary": "/usr/bin/yara", "rules": f"{root}/testdata/scan/netshield-test.yar", "sha256": hashlib.sha256(rules).hexdigest()})
write("yarabad", yara={"binary": "/usr/bin/yara", "rules": f"{root}/testdata/scan/netshield-test.yar", "sha256": "0" * 64})
write("idle", engine={"idle_stop_seconds": 6})
plain = json.loads(json.dumps(base)); plain["data_dir"] = f"{s}/plain"; plain["require_noexec"] = True
json.dump(plain, open(f"{s}/plain.json", "w"))
PY
sc() { "$B" --state-dir "$S" --scan "$S/scan.json" scan "$@"; }
scd() { local d="$1" cfg="$2"; shift 2; mkdir -p "$S/$d"; "$B" --state-dir "$S/$d" --scan "$S/$cfg.json" scan "$@"; }
jf() { python3 -c "import json,sys; d=json.load(sys.stdin); v=d['$1']; print(','.join(v) if isinstance(v,list) else v)"; }
before="$(host_snapshot)"

# --- the store is a noexec mount --------------------------------------------------
opts="$(findmnt -n -o OPTIONS "$M")"
check "the store is mounted noexec,nosuid,nodev" bash -c "for o in noexec nosuid nodev; do case ',$opts,' in *,\$o,*) ;; *) exit 1;; esac; done"
printf '#!/bin/sh\ntouch %s\n' "$PROOF" >"$R/probe.sh"; chmod 755 "$R/probe.sh"
check_not "the kernel refuses to execute even an executable script placed in the store" "$R/probe.sh"
check_not "the probe left no proof" test -e "$PROOF"
rm -f "$R/probe.sh"
out="$(scd plain plain status 2>&1)"
check_not "the scanner refuses to start on a directory that is not a noexec mount" scd plain plain status
check "the refusal says how to fix it" bash -c "grep -q 'refusing to start' <<<'$out' && grep -q root-setup-scan-mount <<<'$out'"

# --- engine on demand ---------------------------------------------------------
out="$(sc status)"
check "the engine is stopped until needed" bash -c "grep -q 'engine: stopped' <<<'$out'"

# --- a clean file --------------------------------------------------------------
r="$(sc file "$S/clean.txt")"; rc=$?
check "clean file scans clean (starts clamd on demand)" test $rc -eq 0
check "verdict is clean" test "$(jf verdict <<<"$r")" = clean
check "clean file is kept in the clean store" test "$(jf location <<<"$r")" = clean
check "recorded SHA-256 matches sha256sum" test "$(jf sha256 <<<"$r")" = "$(sha256sum "$S/clean.txt" | cut -d' ' -f1)"
check "engine and signature versions are recorded" bash -c "[ \"\$(jf engine <<<'$r')\" != '' ] 2>/dev/null || python3 -c \"import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['engine'].startswith('ClamAV') and d['signature_version'].isdigit() else 1)\" '$r'"
id_clean="$(jf id <<<"$r")"
pid="$(cat "$D/run/clamd.pid")"
check "clamd runs unprivileged as this user" test "$(ps -o user= -p "$pid" | tr -d ' ')" = "$(id -un)"
check "clamd's socket is private (mode 600)" test "$(stat -c %a "$D/run/clamd.sock")" = 600
check "stored clean file is read-only, no execute bit" test "$(stat -c %a "$D/clean/$id_clean")" = 400

# --- EICAR ----------------------------------------------------------------------
r="$(sc file "$S/eicar.com")"; rc=$?
check "EICAR makes the command exit non-zero" test $rc -ne 0
check "EICAR is detected by ClamAV" test "$(jf verdict <<<"$r")" = infected
check "the signature is named" bash -c "[[ \"$(jf signature <<<"$r")\" == *Eicar* ]]"
id_eicar="$(jf id <<<"$r")"
check "EICAR is moved to quarantine" test -f "$D/quarantine/$id_eicar"
check "quarantined file is mode 0400" test "$(stat -c %a "$D/quarantine/$id_eicar")" = 400
check "quarantine directory is mode 0700" test "$(stat -c %a "$D/quarantine")" = 700
check "quarantined bytes equal the original" cmp -s "$S/eicar.com" "$D/quarantine/$id_eicar"
chmod u+x "$D/quarantine/$id_eicar"
check_not "even with the execute bit set by its owner, a quarantined file cannot run" "$D/quarantine/$id_eicar"
chmod 400 "$D/quarantine/$id_eicar"
r="$(sc file "$S/eicar.zip")"
check "EICAR inside a zip is detected" test "$(jf verdict <<<"$r")" = infected
r="$(sc file "$S/eicar-script.sh")"
check "EICAR buried inside a script is typed as a script (ClamAV matches EICAR only as a whole file)" bash -c "[ '$(jf detected_type <<<"$r")' = script ] && [ '$(jf verdict <<<"$r")' = clean ]"
r="$(sc file "$S/holiday.pdf")"
check "a script named .pdf is typed as a script with a name mismatch" bash -c "[ '$(jf detected_type <<<"$r")' = script ] && [ '$(jf name_mismatch <<<"$r")' = True ]"

# --- nothing is executed ------------------------------------------------------------
check_not "no uploaded script was ever executed" test -e "$PROOF"
check_not "no stored file has any execute bit" bash -c "find '$D' -type f -perm /111 | grep -q ."
check_not "no staging leftovers" bash -c "find '$D/staging' -type f | grep -q ."

# --- limits ----------------------------------------------------------------------------
r="$(scd lowlimit lowlimit file "$S/big.bin")"
check "an oversize file is rejected" test "$(jf reason <<<"$r")" = too-large
check_not "the rejected upload left no file" bash -c "find '$R/lowlimit/clean' '$R/lowlimit/quarantine' '$R/lowlimit/staging' -type f | grep -q ."
r="$(scd lowlimit lowlimit file "$S/empty.txt")"
check "an empty file is rejected" test "$(jf reason <<<"$r")" = empty
scd lowlimit lowlimit file "$S/empty.txt" >/dev/null 2>&1
scd lowlimit lowlimit file "$S/empty.txt" >/dev/null 2>&1
check_not "the fifth upload in a minute is rate limited" scd lowlimit lowlimit file "$S/empty.txt"
check "the rate limit is audited" bash -c "'$B' --state-dir '$S/lowlimit' --scan '$S/lowlimit.json' scan audit | grep -q rate-limited"

# --- release needs approval; delete is explicit --------------------------------------
check_not "release without a reason is refused" sc release "$id_eicar"
check "the file is still quarantined" test -f "$D/quarantine/$id_eicar"
cp "$D/quarantine/$id_eicar" "$S/saved" 2>/dev/null
chmod u+w "$D/quarantine/$id_eicar"; echo tamper >> "$D/quarantine/$id_eicar"; chmod 400 "$D/quarantine/$id_eicar"
check_not "a quarantined file changed behind NetShield's back cannot be released" sc release "$id_eicar" --reason "test"
r="$(sc file "$S/eicar.com")"; id2="$(jf id <<<"$r")"
check "release with an explicit reason works" sc release "$id2" --reason "reviewed: EICAR test string" --actor owner
check "released file is read-only and not executable" test "$(stat -c %a "$D/released/$id2")" = 400
check_not "the quarantine copy is gone after release" test -e "$D/quarantine/$id2"
check "explicit delete needs a reason" bash -c "! '$B' --state-dir '$S' --scan '$S/scan.json' scan delete '$id_eicar' 2>/dev/null"
check "explicit delete works" sc delete "$id_eicar" --reason "confirmed test file" --actor owner
check_not "the deleted file is gone" test -e "$D/quarantine/$id_eicar"
check "rescan of a clean file stays clean" bash -c "'$B' --state-dir '$S' --scan '$S/scan.json' scan rescan '$id_clean' | grep -q '\"verdict\": \"clean\"'"
out="$(sc audit --n 100)"
check "audit shows scan, release, delete and rescan with the OS account" bash -c "for e in scan release delete rescan; do grep -q \" \$e \" <<<'$out' || exit 1; done; grep -q 'os=$(id -un)' <<<'$out'"

# --- HTTP endpoint ----------------------------------------------------------------------
"$B" --state-dir "$S" --scan "$S/scan.json" scan serve >"$S/serve.log" 2>&1 & serve_pid=$!
for _ in $(seq 1 50); do python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:18099/healthz',timeout=1)" 2>/dev/null && break; sleep 0.2; done
TOKEN="$(cat "$D/token")"
cat >"$S/upload_client.py" <<'PY'
import json, sys, urllib.request, urllib.error
path, token, file, name = sys.argv[1:5]
body = open(file, "rb").read() if file != "-" else b""
req = urllib.request.Request("http://127.0.0.1:18099" + path, data=body, method="POST")
if token != "-": req.add_header("Authorization", "Bearer " + token)
try:
    r = urllib.request.urlopen(req, timeout=60); code, data = r.status, r.read()
except urllib.error.HTTPError as e:
    code, data = e.code, e.read()
print(code); print(data.decode())
PY
http() { python3 "$S/upload_client.py" "$@"; }
check "the token file is private (mode 600)" test "$(stat -c %a "$D/token")" = 600
check "the endpoint listens on loopback only" bash -c "ss -ltn | grep -q '127.0.0.1:18099' && ! ss -ltn | grep -qE '(0.0.0.0|\\*|\\[::\\]):18099'"
check "no token is refused (401)" test "$(http '/v1/scan?name=a.txt' - "$S/clean.txt" a | head -1)" = 401
check "a wrong token is refused (401)" test "$(http '/v1/scan?name=a.txt' nope "$S/clean.txt" a | head -1)" = 401
out="$(http '/v1/scan?name=a.txt' "$TOKEN" "$S/clean.txt" a)"
check "upload of a clean file returns 200 and clean" bash -c "[ \"\$(head -1 <<<'$out')\" = 200 ] && tail -n +2 <<<'$out' | grep -q '\"verdict\":\"clean\"'"
out="$(http '/v1/scan?name=eicar.com' "$TOKEN" "$S/eicar.com" a)"
check "upload of EICAR returns the infected verdict and the signature" bash -c "tail -n +2 <<<'$out' | grep -q '\"verdict\":\"infected\"' && tail -n +2 <<<'$out' | grep -q Eicar"
out="$(http '/v1/scan?name=a.txt' "$TOKEN" "$S/empty.txt" a)"
check "an empty upload is refused (422)" test "$(head -1 <<<"$out")" = 422
kill "$serve_pid" 2>/dev/null; wait "$serve_pid" 2>/dev/null; serve_pid=""

# --- YARA with a pinned ruleset ------------------------------------------------------------
r="$(scd yara yara file "$S/yara-hit.txt")"
check "a YARA match is held as suspicious in quarantine" bash -c "[ '$(jf verdict <<<"$r")' = suspicious ] && [ '$(jf location <<<"$r")' = quarantine ]"
check "the matching rule and the ruleset hash are recorded" bash -c "[ '$(jf yara_matches <<<"$r")' = NetShield_Yara_Test_Marker ] && [ -n '$(jf yara_rules_sha256 <<<"$r")' ]"
r="$(scd yara yara file "$S/clean.txt")"
check "a clean file stays clean with YARA on" test "$(jf verdict <<<"$r")" = clean
check_not "a ruleset that does not match its pinned hash is refused" scd yarabad yarabad file "$S/clean.txt"
out="$(scd yarabad yarabad file "$S/clean.txt" 2>&1)"
check "the refusal names the pin" bash -c "grep -q pinned <<<'$out'"

# --- the engine stops itself when idle ----------------------------------------------------------
scd idle idle file "$S/clean.txt" >/dev/null
check "clamd is up after a scan" bash -c "'$B' --state-dir '$S/idle' --scan '$S/idle.json' scan engine status | grep -q running"
( "$B" --state-dir "$S/idle" --scan "$S/idle.json" scan serve >/dev/null 2>&1 & echo $! >"$S/idle.serve" )
sleep 20
check "clamd was stopped after the idle period (memory returned)" bash -c "'$B' --state-dir '$S/idle' --scan '$S/idle.json' scan engine status | grep -q 'not running'"
kill "$(cat "$S/idle.serve")" 2>/dev/null

after="$(host_snapshot)"
if [ "$before" = "$after" ]; then ok "host network unchanged"; else fail "host network changed"; fi
echo "passed=$pass failed=$failn"
[ "$failn" -eq 0 ]
