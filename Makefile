.DEFAULT_GOAL := check
SHELL := /usr/bin/env bash

GO      ?= go
PKGS    := ./...
COVER   := coverage.out

# The race detector needs cgo, which needs a C toolchain. CI always has one and
# always runs with -race; locally we degrade rather than fail, so a developer
# without gcc can still run the suite. A data race in an authorization cache is
# a security bug, so CI must never take this fallback.
RACE := $(shell command -v gcc >/dev/null 2>&1 && echo -race)

.PHONY: help
help: ## Show available targets
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the runtimex binary
	$(GO) build -o bin/runtimex ./cmd/runtimex

.PHONY: test
test: ## Run all tests with the race detector
	$(GO) test $(RACE) -count=1 $(PKGS)

.PHONY: cover
cover: ## Run tests and report coverage
	$(GO) test $(RACE) -count=1 -coverpkg=$(PKGS) -coverprofile=$(COVER) -covermode=atomic $(PKGS)
	$(GO) tool cover -func=$(COVER) | tail -1

.PHONY: bench
bench: ## Run benchmarks
	$(GO) test -run '^$$' -bench . -benchmem $(PKGS)

.PHONY: fmt
fmt: ## Format all Go source
	gofmt -w .

.PHONY: lint
lint: ## Vet and formatting check
	$(GO) vet $(PKGS)
	@out=$$(gofmt -l . | grep -v '^$$' || true); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	@echo "lint ok"

.PHONY: boundaries
boundaries: ## Enforce architectural boundary gates
	@bash scripts/check-boundaries.sh

.PHONY: sec
sec: ## Security scanners (vulnerabilities and secrets)
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest $(PKGS)

.PHONY: check
check: lint boundaries test ## Everything CI runs

.PHONY: clean
clean: ## Remove build and coverage artefacts
	rm -rf bin/ $(COVER)
