GO ?= go
VERSION ?= dev

.PHONY: build test smoke resilience docker-test bench check release fuzz smoke-race portal portal-test portal-browser node-test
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
	$(GO) test ./internal/portal -run '^$$' -fuzz '^FuzzTrivyImport$$' -fuzztime=5s -parallel=2
	$(GO) test ./pkg/protection -run '^$$' -fuzz '^FuzzPolicyJSON$$' -fuzztime=5s -parallel=2
	$(GO) test ./pkg/inspection -run '^$$' -fuzz '^FuzzInspectionNeverPanics$$' -fuzztime=5s -parallel=2

smoke-race:
	mkdir -p bin
	CGO_ENABLED=1 $(GO) build -race -o bin/kiwidefender-race ./cmd/kiwidefender
	python3 scripts/smoke.py bin/kiwidefender-race
	python3 scripts/resilience.py bin/kiwidefender-race
	CGO_ENABLED=1 $(GO) build -race -o bin/kiwidefender-portal-race ./cmd/kiwidefender-portal
	python3 scripts/portal_smoke.py bin/kiwidefender-portal-race

check: test smoke resilience smoke-race portal-test

release:
	python3 scripts/package.py

portal:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender-portal ./cmd/kiwidefender-portal

portal-test: portal
	python3 scripts/portal_smoke.py bin/kiwidefender-portal

portal-browser: portal
	python3 scripts/portal_browser.py bin/kiwidefender-portal

node-test:
	node --test sdks/node/test.mjs sdks/node/*.test.mjs

.PHONY: ruby-test rails-test
ruby-test:
	ruby -I sdks/ruby/lib -I sdks/ruby/test -e 'Dir["sdks/ruby/test/*_test.rb"].sort.each { |f| require_relative f }'

rails-test:
	ruby -I sdks/ruby/lib -I sdks/ruby/test sdks/ruby/integration/rails_test.rb

.PHONY: node-package
node-package:
	node scripts/npm_package_smoke.mjs
