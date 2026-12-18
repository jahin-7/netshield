#!/usr/bin/env bash
# Quality gate: formatting, static analysis, vulnerability and secret scans.
# Skips a check (and says so) when its tool or target is absent.
set -uo pipefail
cd "$(dirname "$0")/.."

if command -v go >/dev/null 2>&1; then
  PATH="$PATH:$(go env GOPATH)/bin"
fi

fail=0
run() { echo "==> $*"; "$@" || fail=1; }
have() { command -v "$1" >/dev/null 2>&1; }

for f in scripts/*.sh scripts/setup/*.sh scripts/recovery/*.sh scripts/lab/lab-* scripts/lab/*.sh tests/lab/*.sh deploy/install/*.sh tests/install/*.sh tests/deploy/*.sh .githooks/*; do
  [ -f "$f" ] && run bash -n "$f"
done

# no unit file may set a directive that the shared hardening drop-in overrides
run bash tests/deploy/test_shadowed_directives.sh

# upgrade, rollback and uninstall, in a sandbox (no root, a fake systemctl)
run bash tests/install/test_install.sh

if [ -f go.mod ] && have go; then
  out="$(gofmt -l . 2>/dev/null)"
  if [ -n "$out" ]; then echo "gofmt needed:"; echo "$out"; fail=1; fi
  run go vet ./...
  if have staticcheck; then run staticcheck ./...; else echo "skip: staticcheck not installed"; fi
  if have govulncheck; then run govulncheck ./...; else echo "skip: govulncheck not installed"; fi
else
  echo "skip: no Go module yet"
fi

if [ -f apps/dashboard/package.json ] && have npm; then
  if [ -d apps/dashboard/node_modules ]; then
    run npm --prefix apps/dashboard run --silent typecheck
    run npm --prefix apps/dashboard test --silent
  else
    echo "skip: dashboard dependencies not installed (npm ci in apps/dashboard)"
  fi
else
  echo "skip: npm not installed or no dashboard"
fi

if have gitleaks; then
  run gitleaks detect --no-banner --redact
else
  echo "skip: gitleaks not installed"
fi

exit "$fail"
