.PHONY: build test test-race test-rego lint coverage vuln-check clean docker \
        goreleaser-check goreleaser-snapshot \
        ci act act-actions hooks validate-examples validate-repository-policies \
        check-skills \
        docs-serve docs-build docs-check docs-links docs-style docs-translate \
        docs-hugo-version docs-schema docs-parity check-github-permissions

SCHEMA       ?= internal/policy/yaml/schema_v1.json
# Where the published copy of the schema is staged for the documentation site.
# The path under docs/static/ becomes the public URL, so it must match the
# schema's own $id. Staged at build time and gitignored: one file in git means
# the published schema cannot drift from the one CI validates against.
SCHEMA_SITE_DIR ?= docs/static/schemas/sts/v1
EXAMPLES_DIR ?= config/examples
REGO_DIR     ?= policies
REPOSITORY_POLICIES ?= $(wildcard .github/sts/*/*.sts.yaml)
HUGO ?= hugo
HUGO_SOURCE ?= docs
# Pinned in docs/.hugo-version and read by the docs workflows, so a local
# build and CI agree. --panicOnWarning turns a version skew into a failed
# deploy, so the mismatch is worth surfacing early.
HUGO_VERSION := $(shell cat docs/.hugo-version 2>/dev/null)

# To try a local change to the header, footer, fonts and colours that every
# Depthmark site shares, point this at the kit/ directory of depthmark.github.io.
ifdef SITE_KIT
ifeq ($(realpath $(SITE_KIT)/go.mod),)
$(error SITE_KIT=$(SITE_KIT) does not look like a checkout of the kit: it must be the kit/ directory itself)
endif
export HUGO_MODULE_REPLACEMENTS := github.com/Depthmark/depthmark.github.io/kit -> $(realpath $(SITE_KIT))
endif

# Build all packages
build:
	go build ./...

# Run all tests
test:
	go test ./...

# Run tests with race detector
test-race:
	go test -race ./...

# Format-check, compile, and test the enterprise Rego contract.
test-rego:
	@command -v opa >/dev/null 2>&1 || { echo "install OPA: https://www.openpolicyagent.org/docs/latest/#running-opa"; exit 1; }
	opa fmt --fail $(REGO_DIR)/*.rego >/dev/null
	opa check --strict $(REGO_DIR)
	opa test $(REGO_DIR)

# The cosign format compatibility matrix needs Docker, a throwaway registry, and
# two pinned cosign binaries, so it lives outside this repository in
# Depthmark-Lab/test-github-sts/scripts/local-oci-cosign-test.sh. The Go side is
# TestOCILoader_CosignCompatibility, which skips unless that harness supplies
# GITHUBSTS_OCI_COMPAT_REGISTRY and GITHUBSTS_OCI_COMPAT_PUBLIC_KEY.

# Run tests with coverage
coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out
	@echo "---"
	@echo "HTML report: go tool cover -html=coverage.out -o coverage.html"

# Run linter
lint:
	golangci-lint run ./...

# Run vulnerability check
vuln-check:
	govulncheck ./...

# Build production binary
bin/github-sts:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/github-sts ./cmd/github-sts

# Build the policy release/GitOps revision gate.
bin/github-sts-bundle:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/github-sts-bundle ./cmd/github-sts-bundle

# Build Docker image
docker:
	docker build -t github-sts:local .

# Validate .goreleaser.yaml. The release workflow runs the same check before
# building, so config drift fails here rather than mid-release.
goreleaser-check:
	@command -v goreleaser >/dev/null 2>&1 || { echo "install goreleaser: https://goreleaser.com/install/"; exit 1; }
	goreleaser check

# Build the release archives locally without publishing anything. Produces the
# same tar.gz layout and checksums.txt the release workflow uploads.
goreleaser-snapshot:
	@command -v goreleaser >/dev/null 2>&1 || { echo "install goreleaser: https://goreleaser.com/install/"; exit 1; }
	goreleaser release --snapshot --clean --skip=sign

# Clean build artifacts
clean:
	rm -rf bin/ dist/ coverage.out coverage.html docs/public/

# Validate trust-policy examples against the v1 JSON Schema. Catches drift
# between the TrustPolicy struct and the schema, and rejects new examples
# that don't conform.
validate-examples:
	@command -v check-jsonschema >/dev/null 2>&1 || { echo "install: pipx install check-jsonschema"; exit 1; }
	check-jsonschema --schemafile $(SCHEMA) $(EXAMPLES_DIR)/*.sts.yaml

# Validate repository-owned policies separately from synthetic examples.
validate-repository-policies:
	@command -v check-jsonschema >/dev/null 2>&1 || { echo "install: pipx install check-jsonschema"; exit 1; }
	check-jsonschema --schemafile $(SCHEMA) $(REPOSITORY_POLICIES)

# Check the agent skills in skills/: each SKILL.md declares a valid name and
# description, and every policy field a skill quotes exists in the schema. The
# policy examples are then extracted and validated whole, so a skill cannot ship
# an example the broker would reject.
SKILLS_DIR ?= skills
SKILLS_EXAMPLES := $(or $(TMPDIR),/tmp)/github-sts-skill-examples
check-skills:
	@command -v check-jsonschema >/dev/null 2>&1 || { echo "install: pipx install check-jsonschema"; exit 1; }
	@rm -rf $(SKILLS_EXAMPLES)
	python3 tools/check-skills.py --skills $(SKILLS_DIR) --schema $(SCHEMA) --extract $(SKILLS_EXAMPLES)
	check-jsonschema --schemafile $(SCHEMA) $(SKILLS_EXAMPLES)/*.sts.yaml

# Diff the permission table in internal/policy against GitHub's published
# OpenAPI description. Excluded from `ci` on purpose: it reaches the network,
# and GitHub adding a permission should open a pull request rather than turn an
# unrelated build red. Run it on a schedule, or before a release.
check-github-permissions:
	go test -tags githubspec -count=1 -v ./internal/policy/ -run 'TestGitHubSpec|TestValidPermissionLevelsMatchGitHubSpec'

# Run all checks (CI)
ci: lint test-race test-rego vuln-check build bin/github-sts validate-examples check-skills

# Run all CI jobs locally with act
act:
	act pull_request --workflows .github/workflows/ci.yml

# Validate GitHub Actions workflows locally with the shared CI workflow
act-actions:
	act pull_request --workflows .github/workflows/ci-actions.yml

# Enable the repository's versioned Git hooks.
# Installs .githooks/pre-push, which runs `make docs-check` before a push that
# touches docs/. It is local convenience only: the enforcement boundary is
# .github/workflows/docs-check.yml, which a hook cannot replace because hooks
# are opt-in, skippable with --no-verify, and absent on forks.
hooks:
	git config core.hooksPath .githooks
	@echo "hooks enabled: $$(ls .githooks | tr '\n' ' ')"

# --- Documentation targets ---

# Warn when the local Hugo differs from the version CI builds with.
.PHONY: docs-hugo-version
docs-hugo-version:
	@local="$$($(HUGO) version | sed -n 's/^hugo v\([0-9.]*\).*/\1/p')"; \
	if [ -n "$(HUGO_VERSION)" ] && [ "$$local" != "$(HUGO_VERSION)" ]; then \
	  echo "warning: local Hugo $$local, CI builds with $(HUGO_VERSION) (docs/.hugo-version)"; \
	fi

# Stage the trust-policy schema into the site's static tree so Hugo publishes
# it at https://depthmark.github.io/github-sts/schemas/sts/v1/trust-policy.json.
# Consumers point their editor's yaml-language-server at that URL, so the path
# is a public contract: see the stability note in the schema's description.
docs-schema:
	@mkdir -p $(SCHEMA_SITE_DIR)
	@cp $(SCHEMA) $(SCHEMA_SITE_DIR)/trust-policy.json

# Serve the documentation site locally
docs-serve: docs-hugo-version docs-schema
	$(HUGO) server --source $(HUGO_SOURCE) --buildDrafts

# Build the documentation site for production
docs-build: docs-hugo-version docs-schema
	$(HUGO) --source $(HUGO_SOURCE) --gc --minify --panicOnWarning \
		--baseURL https://depthmark.github.io/github-sts/

# Every gate the docs-check workflow runs, in the same order. Each one exits
# non-zero on failure: this target is the contract, not a report.
docs-check: docs-build
	python3 docs/scripts/check-translations.py
	python3 docs/scripts/check-links.py --base docs/public --base-path /github-sts
	python3 docs/scripts/check-style.py
	node docs/scripts/check-parity.js

# Validate links and anchors in the generated site
docs-links: docs-build
	python3 docs/scripts/check-links.py --base docs/public --base-path /github-sts

# Check the mechanical rules in .agents/standards/WRITING_STANDARD.md
docs-style:
	python3 docs/scripts/check-style.py

# Check that the chart pages list every value and template of the Helm chart, and
# that the Action pages list every input, output and error code of its release
docs-parity:
	node docs/scripts/check-parity.js

# Run the translation tool locally. The tool itself is not in the repository:
# French translation is a review task, not a generation step.
docs-translate:
	@test -f docs/scripts/translate-docs.py || { \
	  echo "docs/scripts/translate-docs.py is not in this repository."; \
	  echo "Translate by hand and verify with: make docs-check"; \
	  exit 1; }
	python3 docs/scripts/translate-docs.py
