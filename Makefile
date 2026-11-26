.PHONY: check hooks test test-go test-lab lab-up lab-down

check:
	scripts/check.sh

hooks:
	git config core.hooksPath .githooks

test: test-go test-lab

test-go:
	go test ./...

test-lab:
	tests/lab/test_lab.sh

lab-up:
	scripts/lab/lab-up

lab-down:
	scripts/lab/lab-down
