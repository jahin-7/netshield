.PHONY: check hooks build test test-go test-lab lab-up lab-down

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

lab-up:
	scripts/lab/lab-up

lab-down:
	scripts/lab/lab-down
