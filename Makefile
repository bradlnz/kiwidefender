GO ?= go
VERSION ?= dev

.PHONY: build scanner test smoke resilience docker-test bench check release fuzz smoke-race portal portal-test portal-browser node-test
build: kube
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender ./cmd/kiwidefender
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender-scan ./cmd/kiwidefender-scan

scanner:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender-scan ./cmd/kiwidefender-scan

.PHONY: sast-test
sast-test:
	command -v semgrep
	$(GO) test -count=1 ./internal/scanner -run 'Test(SAST|RepositorySAST|RepositorySourceSAST)'

.PHONY: code-test
code-test:
	command -v semgrep ruff revive eslint rubocop
	KIWIDEFENDER_CODE_TEST=1 $(GO) test -count=1 ./internal/scanner ./internal/portal -run 'Test(Code|SAST|Repository|PortalRepository)'

test: portal-ui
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
	$(GO) test ./internal/portal -run '^$$' -fuzz '^FuzzNativeReport$$' -fuzztime=5s -parallel=2
	$(GO) test ./pkg/protection -run '^$$' -fuzz '^FuzzPolicyJSON$$' -fuzztime=5s -parallel=2
	$(GO) test ./pkg/inspection -run '^$$' -fuzz '^FuzzInspectionNeverPanics$$' -fuzztime=5s -parallel=2

smoke-race: portal-ui
	mkdir -p bin
	CGO_ENABLED=1 $(GO) build -race -o bin/kiwidefender-race ./cmd/kiwidefender
	python3 scripts/smoke.py bin/kiwidefender-race
	python3 scripts/resilience.py bin/kiwidefender-race
	CGO_ENABLED=1 $(GO) build -race -o bin/kiwidefender-portal-race ./cmd/kiwidefender-portal
	python3 scripts/portal_smoke.py bin/kiwidefender-portal-race

check: test smoke resilience smoke-race portal-test fleet-test installer-test

.PHONY: installer-test
installer-test:
	bash scripts/install_appliance_smoke.sh

.PHONY: fleet-test
fleet-test: build portal
	python3 scripts/fleet_smoke.py bin/kiwidefender-portal bin/kiwidefender-scan

release:
	python3 scripts/package.py

portal: portal-ui
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender-portal ./cmd/kiwidefender-portal

portal-test: portal
	python3 scripts/portal_smoke.py bin/kiwidefender-portal
	python3 scripts/setup_codex_telemetry_test.py
	python3 scripts/setup_ai_test.py

portal-browser: portal
	python3 scripts/portal_browser.py bin/kiwidefender-portal
	python3 scripts/auth_browser.py bin/kiwidefender-portal
	python3 scripts/runtime_browser.py bin/kiwidefender-portal
	python3 scripts/observability_browser.py bin/kiwidefender-portal

node-test:
	node --test sdks/node/test.mjs sdks/node/*.test.mjs

.PHONY: dotnet-test rust-test dotnet-package rust-package
dotnet-test:
	dotnet run --project sdks/dotnet/tests/Conformance.csproj

rust-test:
	cargo test --manifest-path sdks/rust/Cargo.toml

dotnet-package:
	dotnet pack sdks/dotnet/KiwiDefender.csproj -c Release -o dist/nuget

rust-package:
	cargo package --manifest-path sdks/rust/Cargo.toml --allow-dirty

.PHONY: ruby-test rails-test
ruby-test:
	ruby -I sdks/ruby/lib -I sdks/ruby/test -e 'Dir["sdks/ruby/test/*_test.rb"].sort.each { |f| require_relative f }'
	node sdks/ruby/test/browser_telemetry_test.cjs

rails-test:
	ruby -I sdks/ruby/lib -I sdks/ruby/test sdks/ruby/integration/rails_test.rb
	ruby -I sdks/ruby/lib sdks/ruby/integration/telemetry_test.rb
	ruby -I sdks/ruby/lib sdks/ruby/integration/job_telemetry_test.rb
	ruby -I sdks/ruby/lib sdks/ruby/integration/log_telemetry_test.rb

.PHONY: node-package
node-package:
	node scripts/npm_package_smoke.mjs

.PHONY: docker-fleet-test
docker-fleet-test: build portal
	python3 scripts/docker_fleet_smoke.py

.PHONY: portal-ui
portal-ui:
	GO=$(GO) python3 scripts/build_portal_ui.py

.PHONY: kube
kube:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/kiwidefender-kube ./cmd/kiwidefender-kube
