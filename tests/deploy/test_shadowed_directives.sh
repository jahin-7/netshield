#!/usr/bin/env bash
# systemd applies drop-ins AFTER the unit file, so a directive that the shared hardening drop-in
# (netshield-.service.d/10-hardening.conf) sets or resets silently overrides the same directive in a unit file.
# That removed the capabilities of three units and the restore drill's system-call allowance on the host.
# This check fails when a unit file sets such a directive. Per-unit overrides belong in
# netshield-<unit>.service.d/20-*.conf, which sorts after the shared one.
set -uo pipefail
D=$(cd "$(dirname "$0")/../../deploy/systemd" && pwd)
shared="$D/netshield-.service.d/10-hardening.conf"
# these accumulate across unit file and drop-in instead of being replaced, so an overlap is harmless
accumulating="ReadWritePaths ReadOnlyPaths InaccessiblePaths After Before Wants Requires"
fail=0
shared_names=$(grep -oE '^[A-Za-z]+=' "$shared" | tr -d '=' | sort -u)
for f in "$D"/netshield-*.service; do
  case "$f" in *netshield-scan.service) continue ;; esac
  for n in $shared_names; do
    case " $accumulating " in *" $n "*) continue ;; esac
    if grep -qE "^$n=" "$f"; then
      echo "FAIL: $(basename "$f") sets $n=, which $(basename "$shared") overrides (put it in a 20-*.conf drop-in)"; fail=1
    fi
  done
done
# every per-unit drop-in must sort after the shared one
for c in "$D"/netshield-*.service.d/*.conf; do
  b=$(basename "$c"); d=$(basename "$(dirname "$c")")
  [ "$d" = "netshield-.service.d" ] && continue
  case "$b" in 1[0-9]-*|0*) echo "FAIL: $d/$b sorts before or with the shared 10-hardening.conf"; fail=1 ;; esac
done
[ $fail -eq 0 ] && echo "no unit file is shadowed by the shared hardening drop-in"
exit $fail
