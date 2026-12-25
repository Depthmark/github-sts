CHART := github-sts

.PHONY: ci lint template unittest schema schema-check helm-docs helm-docs-check

# Every chart check that needs no cluster. schema-check comes first: lint,
# template and unittest all validate against values.schema.json, so a stale one
# would mislead them.
ci: schema-check lint template unittest helm-docs-check

lint:
	helm lint $(CHART) --strict
	@set -e; for f in $(CHART)/ci/*.yaml; do echo "== lint $$f"; helm lint $(CHART) --strict -f "$$f"; done

template:
	helm template github-sts ./$(CHART) > /dev/null
	@set -e; for f in $(CHART)/ci/*.yaml; do echo "== render $$f"; helm template github-sts ./$(CHART) -f "$$f" > /dev/null; done

unittest:
	helm unittest $(CHART)

# Both generators are pinned to the version whose output is committed.
HELM_SCHEMA := go run github.com/dadav/helm-schema/cmd/helm-schema@0.23.5 --chart-search-root=. --skip-auto-generation=required --no-dependencies --append-newline
HELM_DOCS := go run github.com/norwoodj/helm-docs/cmd/helm-docs@v1.14.2 --chart-search-root=.

# Generate values.schema.json from the @schema annotations in values.yaml
schema:
	$(HELM_SCHEMA)

schema-check:
	@$(HELM_SCHEMA) --check || (echo "values.schema.json is out of date: run 'make -C deploy/helm schema' and commit it" && exit 1)

# Generate the chart's README.md from values.yaml and README.md.gotmpl
helm-docs:
	$(HELM_DOCS)

helm-docs-check: helm-docs
	@git diff --exit-code -- $(CHART)/README.md || (echo "README.md is out of date: run 'make -C deploy/helm helm-docs' and commit it" && exit 1)
