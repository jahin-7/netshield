.PHONY: check hooks build test test-go test-lab bench-qos lab-up lab-down

build:
	go build -o bin/netshieldd ./cmd/netshieldd
	go build -o bin/netshieldctl ./cmd/netshieldctl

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

bench-qos:
	tests/lab/bench_qos.sh

lab-up:
	scripts/lab/lab-up

lab-down:
	scripts/lab/lab-down
