GO ?= go
VERSION ?= dev

.PHONY: build test smoke bench check
build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender ./cmd/kiwidefender

test:
	$(GO) test -race -count=1 ./...
	$(GO) vet ./...

smoke: build
	python3 scripts/smoke.py bin/kiwidefender

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./internal/procfs

check: test smoke
