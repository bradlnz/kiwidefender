GO ?= go
VERSION ?= dev

.PHONY: build test smoke resilience docker-test bench check release fuzz smoke-race
build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender ./cmd/kiwidefender

test:
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...
	$(GO) vet ./...

smoke: build
	python3 scripts/smoke.py bin/kiwidefender

resilience: build
	python3 scripts/resilience.py bin/kiwidefender

docker-test: build
	python3 scripts/docker_smoke.py

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./internal/procfs

fuzz:
	$(GO) test ./internal/procfs -run '^$$' -fuzz '^FuzzParseStat$$' -fuzztime=5s -parallel=2
	$(GO) test ./internal/procfs -run '^$$' -fuzz '^FuzzContainerID$$' -fuzztime=5s -parallel=2

smoke-race:
	mkdir -p bin
	CGO_ENABLED=1 $(GO) build -race -o bin/kiwidefender-race ./cmd/kiwidefender
	python3 scripts/smoke.py bin/kiwidefender-race
	python3 scripts/resilience.py bin/kiwidefender-race

check: test smoke resilience smoke-race

release:
	python3 scripts/package.py
