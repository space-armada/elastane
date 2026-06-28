.PHONY: build build-rust build-cli-no-connectors bench-rust wiki-eval fmt fmt-rust fmt-check lint lint-rust lint-tracing fix fix-rust test test-rust test-e2e test-select test-engine-error test-cli-compile-fail test-cli-compile-fail-overwrite test-cli-multi-process update-wiki-schema install-nextest help

build: build-rust ## Build all components

fmt: fmt-rust ## Format all code

lint: lint-rust lint-tracing ## Lint all code

fix: fix-rust ## Fix linting issues in all code

test: test-rust ## Run tests for all components

build-rust: ## Build Rust workspace
	cargo build --workspace

build-cli-no-connectors: ## Build elastane-cli with no connectors to verify per-connector feature gating
	cargo build -p elastane-cli --no-default-features

fmt-rust: ## Format Rust code using rustfmt
	cargo fmt --all

fmt-check: ## Verify Rust formatting without modifying files
	cargo fmt --all -- --check

test-rust: ## Run Rust tests
	cargo test --workspace --no-fail-fast

test-engine-error: ## Run elastane-engine error Display unit tests
	cargo test -p elastane-engine --lib error::tests

test-cli-compile-fail: ## Run elastane-cli trybuild compile-fail snapshot tests
	cargo test -p elastane-cli --test compile_fail

test-cli-compile-fail-overwrite: ## Regenerate trybuild .stderr snapshots (commit the result)
	TRYBUILD=overwrite cargo test -p elastane-cli --test compile_fail

test-cli-multi-process: ## Run elastane-cli multi-process advisory-lock contention tests
	cargo test -p elastane-cli --test multi_process_lock

update-wiki-schema: ## Regenerate the committed wiki-ingest JSON Schema from its Rust types (commit the result)
	UPDATE_WIKI_SCHEMA=overwrite cargo test -p elastane-cli --bin elastane wiki_ingest_json::tests::schema_matches_committed

install-nextest: ## Install cargo-nextest (required for the e2e suite)
	cargo install --locked cargo-nextest

test-e2e: ## Run end-to-end CLI tests (requires cargo-nextest; see install-nextest)
	cargo build -p elastane-cli --features test-fakes
	cargo nextest run -p elastane-e2e

# Run an arbitrary, caller-chosen subset of tests in one reviewed invocation.
# TESTS is a space-separated list of substrings; each matches either a test
# binary/journey name or a test-fn name (the two are OR'd, and the list is OR'd
# via a regex alternation). Builds the test-fakes CLI first so e2e journeys can
# run. Examples:
#   make test-select TESTS='journey_03_serve_memory journey_12_init_first_write_server'
#   make test-select TESTS='search_expansion'
# With no TESTS, runs the whole workspace.
EMPTY :=
SPACE := $(EMPTY) $(EMPTY)
TESTS_RE = $(subst $(SPACE),|,$(strip $(TESTS)))
test-select: ## Run a chosen subset of tests, e.g. make test-select TESTS='journey_03_serve_memory journey_12_init_first_write_server'
	cargo build -p elastane-cli --features test-fakes
	cargo nextest run --workspace -E 'binary(/$(TESTS_RE)/) | test(/$(TESTS_RE)/)'

lint-rust: ## Lint Rust code using clippy
	cargo clippy --workspace -- -D warnings

lint-tracing: ## Verify every #[instrument] attribute uses skip_all or skip(...)
	@find crates -name '*.rs' -print0 | xargs -0 awk ' \
		FNR==1 { inattr=0; buf="" } \
		inattr { \
			buf = buf " " $$0; \
			if ($$0 ~ /\]/) { \
				if (buf !~ /skip_all/ && buf !~ /skip\(/) { print FILENAME ":" start ": #[instrument] missing skip_all/skip(...)"; bad=1 } \
				inattr=0; buf="" \
			} \
			next \
		} \
		/^[[:space:]]*\/\// { next } \
		/#\[(tracing::)?instrument/ { \
			start=FNR; buf=$$0; inattr=1; \
			if ($$0 ~ /\]/) { \
				if (buf !~ /skip_all/ && buf !~ /skip\(/) { print FILENAME ":" start ": #[instrument] missing skip_all/skip(...)"; bad=1 } \
				inattr=0; buf="" \
			} \
			next \
		} \
		END { exit bad } \
	'

bench-rust: ## Run Rust benchmarks
	cargo bench --workspace

wiki-eval: ## Run the wiki retrieval evaluation dev report (fake mode)
	cargo bench -p elastane-e2e --bench wiki_eval

fix-rust: ## Fix Rust clippy warnings
	cargo clippy --workspace --fix --allow-dirty -- -D warnings

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'
