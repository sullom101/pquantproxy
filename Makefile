# pquantproxy developer targets. Works with GNU make 3.81+ on Linux and macOS.
# Run `make help` for a short list.

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

BIN      := $(CURDIR)/bin
DIST     := $(CURDIR)/dist
export PATH := $(BIN):$(PATH)
export CGO_ENABLED ?= 0

GO       ?= go
GOFLAGS_BUILD := -trimpath
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse HEAD 2>/dev/null || echo none)
LDFLAGS  := -s -w -buildid= -X main.version=$(VERSION) -X main.commit=$(COMMIT)
FUZZTIME ?= 10m
# Per-package limit for go test. The default 10m is too short on slow shared
# CI runners under the race detector: cmd/pquantproxy signs SLH-DSA key sets
# several times and took over 10 minutes there.
TESTTIMEOUT ?= 30m
SMOKETIME ?= 20s
COMPOSE  ?= docker compose
IMAGE    ?= pquantproxy:dev

.PHONY: help
help: ## Show this list
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | sort | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

.PHONY: tools
tools: ## Install pinned dev tools into ./bin
	./scripts/install-tools.sh

# need-tool stops early, with the fix, when a target's tool is not in ./bin.
# Each target checks only its own tool: CI installs just what each job uses.
need-tool = @test -x $(BIN)/$(1) || { echo "$(BIN)/$(1) is missing. Run make tools first (it builds the pinned dev tools; see CONTRIBUTING.md)."; exit 2; }

.PHONY: build
build: ## Build all binaries into ./dist/bin
	mkdir -p $(DIST)/bin
	$(GO) build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)" -o $(DIST)/bin/ ./cmd/...

.PHONY: build-snapshot
build-snapshot: ## goreleaser build --snapshot for every release platform
	$(BIN)/goreleaser build --snapshot --clean

.PHONY: test
test: ## Run unit tests with the race detector
	CGO_ENABLED=1 $(GO) test -race -count=1 -timeout $(TESTTIMEOUT) ./...

.PHONY: latency
latency: ## ext_authz latency budget (p99 under 2 ms), without race or coverage
	$(GO) test -count=1 -v -run '^TestLatencyBudget$$' ./cmd/pquantproxy/loadtest/

.PHONY: lint
lint: ## gofmt check, go vet, golangci-lint
	$(call need-tool,golangci-lint)
	@out=$$(gofmt -l $$(git ls-files '*.go')); if [ -n "$$out" ]; then echo "These files need gofmt -w:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	$(GO) vet -tags integration,e2e ./test/...
	$(BIN)/golangci-lint run ./...
	$(BIN)/golangci-lint run --build-tags integration,e2e ./test/...

.PHONY: vuln
vuln: ## Check dependencies and code for known vulnerabilities
	$(call need-tool,govulncheck)
	$(BIN)/govulncheck ./...

.PHONY: deps
deps: ## go mod verify, and fail on stale THIRD_PARTY_LICENSES.md or GPL/AGPL licenses
	$(GO) mod verify
	./scripts/licenses.sh --check

.PHONY: licenses
licenses: ## Rewrite THIRD_PARTY_LICENSES.md
	./scripts/licenses.sh

.PHONY: fuzz-smoke
fuzz-smoke: ## Run every fuzz target for 20s
	./scripts/fuzz.sh $(SMOKETIME)

.PHONY: fuzz
fuzz: ## Run every fuzz target for FUZZTIME (default 10m)
	./scripts/fuzz.sh $(FUZZTIME)

.PHONY: vectors
vectors: ## Run NIST ACVP and Wycheproof known-answer tests
	./scripts/vectors.sh

.PHONY: cover
cover: ## Coverage report and per-package threshold check
	./scripts/cover-check.sh

.PHONY: helm-lint
helm-lint: ## helm lint, helm template for each value set, kubeconform
	./scripts/helm-lint.sh

.PHONY: helm-golden
helm-golden: ## Rewrite the Helm golden snapshots
	UPDATE_GOLDEN=1 ./scripts/helm-lint.sh

.PHONY: docs-gen
docs-gen: ## Regenerate reference docs (config, CLI, chart values)
	./scripts/docs-gen.sh

.PHONY: docs-gen-check
docs-gen-check: ## Fail if generated reference docs are out of date
	./scripts/docs-gen.sh --check

.PHONY: docs-build
docs-build: ## Build the docs site and check links
	./scripts/docs.sh build

.PHONY: docs-serve
docs-serve: ## Serve the docs site locally
	./scripts/docs.sh serve

.PHONY: hosted-idps-real
hosted-idps-real: ## Hosted-IdP demo against real Okta/Auth0 developer tenants (needs deploy/compose/hosted-idps/real-tenants.env)
	@test -f deploy/compose/hosted-idps/real-tenants.env || { echo "copy deploy/compose/hosted-idps/real-tenants.env.example to real-tenants.env and fill it in"; exit 2; }
	$(COMPOSE) -f deploy/compose/hosted-idps/compose.yaml --env-file deploy/compose/hosted-idps/real-tenants.env run --build --rm client; \
	  rc=$$?; $(COMPOSE) -f deploy/compose/hosted-idps/compose.yaml down -v; exit $$rc

.PHONY: check
check: lint deps vuln test latency vectors fuzz-smoke cover helm-lint docs-build ## All local checks run after every phase

.PHONY: image
image: ## Build the local image pquantproxy:dev
	docker build --load -t $(IMAGE) .

.PHONY: integration
integration: ## Docker compose integration tests (always tears down)
	./scripts/integration.sh

.PHONY: e2e
e2e: ## kind + Istio + Helm end-to-end test
	./scripts/e2e.sh

.PHONY: release-snapshot
release-snapshot: ## goreleaser snapshot, local signing, SBOMs
	./scripts/release-local.sh

.PHONY: repro-check
repro-check: ## Build twice in clean dirs and compare hashes
	./scripts/repro-check.sh

.PHONY: actionlint
actionlint: ## Lint GitHub workflows and check every action is pinned by SHA
	$(BIN)/actionlint
	./scripts/check-pins.sh

.PHONY: demo
demo: ## Run the no-Docker demo
	./scripts/demo.sh

.PHONY: ci
ci: lint actionlint deps docs-gen-check vuln test latency vectors fuzz-smoke cover build-snapshot demo helm-lint docs-build ## What CI runs on a pull request

.PHONY: release-check
release-check: ci integration e2e release-snapshot repro-check ## The definition-of-done gate

.PHONY: clean
clean: ## Remove build output
	rm -rf $(DIST) coverage.out
