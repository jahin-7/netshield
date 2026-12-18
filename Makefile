.PHONY: check hooks build web web-audit test test-go test-lab bench-qos lab-up lab-down

# The version is the git revision (with "-dirty" when the tree has uncommitted changes), so an upgrade and
# `netshieldd -version` say which build is installed.
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/netshieldd ./cmd/netshieldd
	go build -o bin/netshieldctl ./cmd/netshieldctl

web:
	cd apps/dashboard && npm ci --no-audit --no-fund && npm run build

web-audit:
	cd apps/dashboard && npm audit --audit-level=low

check:
	scripts/check.sh

hooks:
	git config core.hooksPath .githooks

test: test-go test-lab

test-go:
	go test ./...

test-lab:
	tests/lab/test_lab.sh
	tests/lab/test_gateway.sh
	tests/lab/test_qos.sh
	tests/lab/test_diag.sh
	tests/lab/test_dns.sh
	tests/lab/test_ids.sh
	tests/lab/test_corr.sh
	tests/lab/test_response.sh
	tests/lab/test_scan.sh
	tests/lab/test_endpoint.sh
	tests/lab/test_dashboard.sh

bench-qos:
	tests/lab/bench_qos.sh

lab-up:
	scripts/lab/lab-up

lab-down:
	scripts/lab/lab-down
