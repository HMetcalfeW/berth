# berth: standalone single-node Apple Silicon Kubernetes VM kit.
# Compatible with GNU Make 3.81 (the macOS default).
include install/versions.env

.DEFAULT_GOAL := help

GOLANGCI_LINT ?= $(shell command -v golangci-lint 2>/dev/null || echo /opt/homebrew/bin/golangci-lint)
SHELLCHECK ?= $(shell command -v shellcheck 2>/dev/null || echo /opt/homebrew/bin/shellcheck)
COVERAGE_MIN ?= 85.0

.PHONY: help build test coverage lint fmt hygiene check

help: ## List available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' Makefile

build: ## Compile all Go packages
	go build ./...

test: ## Run Go tests with the race detector
	go test -race ./...

coverage: ## Run Go tests with race detector and enforce >=85% overall coverage
	@tmp=$$(mktemp) && \
	trap 'rm -f "$$tmp"' EXIT && \
	go test -race -coverprofile="$$tmp" ./... && \
	go tool cover -func="$$tmp" && \
	total=$$(go tool cover -func="$$tmp" | awk '/^total:/ {gsub("%", "", $$3); print $$3}') && \
	echo "total coverage: $${total}%" && \
	awk -v t="$$total" -v min="$(COVERAGE_MIN)" 'BEGIN {exit !(t + 0 >= min + 0)}' || \
		{ echo "coverage $${total}% is below $(COVERAGE_MIN)%" >&2; exit 1; }

fmt: ## Format Go files using .golangci.yml formatters
	$(GOLANGCI_LINT) fmt ./...

lint: ## Run Go module tidiness, golangci-lint, and shellcheck
	go mod tidy -diff
	$(GOLANGCI_LINT) run ./...
	$(SHELLCHECK) -S warning hack/*.sh

hygiene: ## Verify repository contains no workload-specific or attribution leakage
	./hack/check-hygiene.sh

check: hygiene lint build coverage ## Run all static, hygiene, build, and coverage gates
