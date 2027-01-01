# Bulwark developer targets.
.PHONY: build test vet fmt gate smoke tools lint vuln sec cover gate-full fuzz integration check-commit-identity check-release-environment check-pull-limit print-golangci-lint-version print-govulncheck-version print-gosec-version

build:
	go build ./...

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	@out="$$(gofmt -l $$(git ls-files '*.go'))"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# Full local gate mirroring CI's Go checks.
gate: fmt vet build test check-commit-identity check-release-environment

# Commit-identity gate: negative test proving the check rejects unregistered
# @users.noreply.github.com addresses (see docs/ci/commit-identity-check.md).
check-commit-identity:
	bash scripts/test-commit-identity.sh

# Tests for the checks the tag preflight runs.
check-release-environment:
	bash scripts/test-check-release-environment.sh
	bash scripts/test-check-trial-record.sh
	bash scripts/test-newest-stable-tag.sh

# One scan of 300 containers against a registry that enforces Docker Hub's pull
# limit. `go test -run` passes when no test matches, so this also checks that
# the test really ran.
check-pull-limit:
	@out="$$(go test -count=1 -v -run '^TestScan_LargeHostStaysInsidePullLimit$$' ./internal/scanner/)" \
	  && echo "$$out" | grep '^--- PASS: TestScan_LargeHostStaysInsidePullLimit ' \
	  || { echo "$$out"; echo "the pull limit test failed or did not run" >&2; exit 1; }

# End-to-end smoke suite: builds the real binary and drives capture / pin /
# canary against hermetic fixtures (no network, no Docker). See smoke/run.sh.
smoke:
	bash smoke/run.sh

# ---------------------------------------------------------------------------
# Pipeline-hardening tooling.
#
# Versions are PINNED; bump them deliberately. The Go toolchain itself is
# pinned once, by the `toolchain` directive in go.mod, and CI reads it from
# there (setup-go `go-version-file: go.mod`). Each tool here must build on
# that toolchain: gosec < v2.24 does not build on go1.26. Install with
# `make tools`.
GOLANGCI_LINT_VERSION ?= v1.64.8
GOVULNCHECK_VERSION   ?= v1.11.0
GOSEC_VERSION         ?= v2.30.0
COVER_MIN             ?= 74.0
GOBIN                 ?= $(shell go env GOPATH)/bin

# Single source for the CI install steps, so CI and `make tools` cannot drift.
print-golangci-lint-version:
	@echo $(GOLANGCI_LINT_VERSION)
print-govulncheck-version:
	@echo $(GOVULNCHECK_VERSION)
print-gosec-version:
	@echo $(GOSEC_VERSION)

tools:
	go install github.com/golangci/golangci-lint/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)

# Static analysis (blocking). Config: .golangci.yml.
lint:
	@command -v $(GOBIN)/golangci-lint >/dev/null 2>&1 || { echo "golangci-lint missing — run: make tools"; exit 1; }
	$(GOBIN)/golangci-lint run ./...

# Supply-chain vulnerability scan. Reports only vulns the code actually
# reaches. CI runs the stricter scripts/govulncheck-gate.sh (fails on any
# non-stdlib module finding, reachable or not) on every PR and post-merge.
vuln:
	@command -v $(GOBIN)/govulncheck >/dev/null 2>&1 || { echo "govulncheck missing — run: make tools"; exit 1; }
	$(GOBIN)/govulncheck ./...

# Security static analysis. CI runs it on every PR (job `gosec`). It is clean:
# every finding was fixed or carries a `#nosec G<rule> -- <reason>` comment
# (v1 unit U02). Keep it at zero: fix new findings, and suppress only a
# verified false positive, with its rule id and a written reason.
sec:
	@command -v $(GOBIN)/gosec >/dev/null 2>&1 || { echo "gosec missing — run: make tools"; exit 1; }
	$(GOBIN)/gosec -quiet ./...

# Coverage floor (blocking) — RISK-TIERED, per package. See
# docs/design/decision-testing-quality-tiers.md. Security/logic packages carry an 85%
# target floor, the config/configstore/notifier base tier 74%, and genuine
# boilerplate (pkg/types, cmd/*, internal/api/ui) is excluded from the metric
# rather than padded with hollow tests. Floors RATCHET up as behavioural tests
# land; they never decrease. COVER_MIN is the total (excl. boilerplate) backstop.
cover:
	@go test -covermode=atomic -coverprofile=/tmp/bulwark.cov ./... >/dev/null
	@bash scripts/coverage-floors.sh /tmp/bulwark.cov $(COVER_MIN)

# Extended gate: base gate + static analysis + coverage floor.
#
# vuln and sec run as their own CI jobs on every PR but are not part of
# gate-full yet:
#   - vuln: clean on the go.mod toolchain (go1.26.12) with brotli >= v1.2.7;
#           making the `govulncheck` job required is a maintainer decision.
#   - sec : clean since U02 (each finding fixed or #nosec with a reason);
#           making the `gosec` job required is a maintainer decision.
gate-full: gate lint cover

bench: ## run a hardening tier perf baselines (verify gate / registry parse / cve assess)
	go test -bench=. -benchmem -run=^$$ ./internal/verify/ ./internal/registry/ ./internal/cve/

# Fuzz the untrusted-input parsers (advisory; short in CI via FUZZTIME).
# Restores `make fuzz`, which expanded.yml (fuzz (short)) invokes -- bulwark
# previously had no fuzz target so the CI step errored "No rule to make target".
FUZZTIME ?= 15s
fuzz:
	@echo "advisory: native fuzz targets, $(FUZZTIME) each; not part of gate-full blocking path"
	go test -run '^$$' -fuzz='^FuzzParseReference$$' -fuzztime=$(FUZZTIME) ./internal/registry/
	go test -run '^$$' -fuzz='^FuzzParseOSVResults$$' -fuzztime=$(FUZZTIME) ./internal/cve/
	go test -run '^$$' -fuzz='^FuzzParseTrivyReport$$' -fuzztime=$(FUZZTIME) ./internal/cve/
	go test -run '^$$' -fuzz='^FuzzParseGrypeReport$$' -fuzztime=$(FUZZTIME) ./internal/cve/
	go test -run '^$$' -fuzz='^FuzzParseDockerScoutSARIF$$' -fuzztime=$(FUZZTIME) ./internal/cve/
	go test -run '^$$' -fuzz='^FuzzConfigLoad$$' -fuzztime=$(FUZZTIME) ./internal/config/
	go test -run '^$$' -fuzz='^FuzzImageRefsFromUnraidBytes$$' -fuzztime=$(FUZZTIME) ./internal/capture/
	go test -run '^$$' -fuzz='^FuzzImageRefsFromQuadletBytes$$' -fuzztime=$(FUZZTIME) ./internal/capture/
	go test -run '^$$' -fuzz='^FuzzImageRefsFromComposeBytes$$' -fuzztime=$(FUZZTIME) ./internal/capture/
	go test -run '^$$' -fuzz='^FuzzComposeParse$$' -fuzztime=$(FUZZTIME) ./internal/capture/
	go test -run '^$$' -fuzz='^FuzzStacksDirFromDockgeCompose$$' -fuzztime=$(FUZZTIME) ./internal/capture/

# Acceptance/integration lane (real Docker Engine; opt-in build tag).
# Deliberately SEPARATE from `gate`/`gate-full`: it is not part of the
# blocking PR path. .github/workflows/integration.yml runs it on main,
# nightly, manually, and on pull requests that touch the lane or the code it
# exercises. Requires Docker. Run locally with:
#   make integration
integration:
	go test -tags=integration -race -count=1 ./test/integration/...
