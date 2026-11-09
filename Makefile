.PHONY: build build-rust build-cli-no-connectors build-ui bench-rust bench-page-writes bench-outbox-drain bench-commit-source-backfill wiki-eval fmt fmt-rust fmt-check lint lint-rust lint-ui lint-tracing fix fix-rust test test-rust test-ui test-e2e test-select test-engine-error test-cli-compile-fail test-cli-compile-fail-overwrite test-cli-multi-process test-page-writes update-wiki-schema install-nextest install-cargo-sweep clean clean-dry-run clean-incremental clean-stale disk-usage help

# Where cargo writes build output. Honors CARGO_TARGET_DIR when it is exported.
CARGO_TARGET_DIR ?= target

# Age cutoff for `make clean-stale`, in days.
DAYS ?= 14

build: build-rust ## Build all components

fmt: fmt-rust ## Format all code

lint: lint-rust lint-tracing ## Lint all code

fix: fix-rust ## Fix linting issues in all code

test: test-rust ## Run tests for all components

build-rust: ## Build Rust workspace
	cargo build --workspace

build-cli-no-connectors: ## Build elastane-cli with no connectors to verify per-connector feature gating
	cargo build -p elastane-cli --no-default-features

build-ui: ## Build elastane-cli with the operator browser UI feature enabled
	cargo build -p elastane-cli --features ui

fmt-rust: ## Format Rust code using rustfmt
	cargo fmt --all

fmt-check: ## Verify Rust formatting without modifying files
	cargo fmt --all -- --check

test-rust: ## Run Rust tests
	cargo test --workspace --no-fail-fast

test-ui: ## Run elastane-cli tests with the operator browser UI feature enabled
	cargo test -p elastane-cli --features ui

test-ui-select: ## Run a chosen subset of ui-feature tests by test-fn substring, e.g. make test-ui-select TESTS='ui_token_login'
	cargo nextest run -p elastane-cli --features ui --no-tests=warn $(TESTS)

test-engine-error: ## Run elastane-engine error Display unit tests
	cargo test -p elastane-engine --lib error::tests

test-cli-compile-fail: ## Run elastane-cli trybuild compile-fail snapshot tests
	cargo test -p elastane-cli --test compile_fail

test-cli-compile-fail-overwrite: ## Regenerate trybuild .stderr snapshots (commit the result)
	TRYBUILD=overwrite cargo test -p elastane-cli --test compile_fail

test-cli-multi-process: ## Run elastane-cli multi-process advisory-lock contention tests
	cargo test -p elastane-cli --test multi_process_lock

test-page-writes: ## Run page-service fault and crash tests with coverage diagnostics
	cargo test -p elastane-cli --bin elastane page_write_service::fault_tests -- --nocapture

update-wiki-schema: ## Regenerate the committed wiki-ingest JSON Schema from its Rust types (commit the result)
	UPDATE_WIKI_SCHEMA=overwrite cargo test -p elastane-cli --bin elastane wiki_ingest_json::tests::schema_matches_committed

install-nextest: ## Install cargo-nextest (required for the e2e suite)
	cargo install --locked cargo-nextest

# The e2e suite runs a private copy of the test-fakes binary. Cargo re-links
# $(CARGO_TARGET_DIR)/debug/elastane whenever any build touches it, and a test
# that spawns it mid-link fails with "No such file".
E2E_BIN_DIR = $(CARGO_TARGET_DIR)/e2e

test-e2e: ## Run end-to-end CLI tests (requires cargo-nextest; see install-nextest)
	cargo build -p elastane-cli --features test-fakes
	mkdir -p $(E2E_BIN_DIR)
	cp $(CARGO_TARGET_DIR)/debug/elastane $(E2E_BIN_DIR)/elastane
	ELASTANE_E2E_BIN=$(abspath $(E2E_BIN_DIR)/elastane) cargo nextest run -p elastane-e2e

# Run an arbitrary, caller-chosen subset of tests in one reviewed invocation.
# TESTS is a space-separated list of substrings passed as nextest positional
# filters; each is matched (as a substring) against test-fn names, so it selects
# both crate unit tests and e2e journeys by their test function. The list is
# OR'd. A substring that matches nothing only warns (it does not error), unlike a
# `binary()` filterset, so unit tests that share a crate test binary select
# cleanly. Builds the test-fakes CLI first so e2e journeys can run. Examples:
#   make test-select TESTS='memory_add_then_search_finds_inserted_node'
#   make test-select TESTS='run_report ingestion_run_list'
# With no TESTS, runs the whole workspace.
test-select: ## Run a chosen subset of tests by test-fn substring, e.g. make test-select TESTS='run_report ingestion_run_list'
	cargo build -p elastane-cli --features test-fakes
	mkdir -p $(E2E_BIN_DIR)
	cp $(CARGO_TARGET_DIR)/debug/elastane $(E2E_BIN_DIR)/elastane
	ELASTANE_E2E_BIN=$(abspath $(E2E_BIN_DIR)/elastane) cargo nextest run --workspace --no-tests=warn $(TESTS)

lint-rust: ## Lint Rust code using clippy
	cargo clippy --workspace --all-targets -- -D warnings

lint-ui: ## Lint elastane-cli with the operator browser UI feature enabled
	cargo clippy -p elastane-cli --features ui --all-targets -- -D warnings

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

bench-pages: ## Time page_list and the page version token (ignored tests; not part of make test)
	cargo test -p elastane-cli --release page_bench -- --ignored --nocapture

bench-page-writes: ## Time a page-sized layer write as many commits and as one transaction (ignored test; not part of make test)
	cargo test -p elastane-layer --release --test page_write_bench -- --ignored --nocapture

bench-outbox-drain: ## Time the drain of one outbox chunk against timelines of growing size (ignored test; not part of make test)
	cargo test -p elastane-engine --release --test outbox_drain_bench -- --ignored --nocapture

bench-commit-source-backfill: ## Time the commit-source backfill that runs when a database opens (ignored test; not part of make test)
	cargo test -p elastane-engine --release --test commit_source_backfill_bench -- --ignored --nocapture

wiki-eval: ## Run the wiki retrieval evaluation dev report (fake mode)
	cargo bench -p elastane-e2e --bench wiki_eval

fix-rust: ## Fix Rust clippy warnings
	cargo clippy --workspace --all-targets --fix --allow-dirty -- -D warnings

# Cargo never garbage-collects its target directory. Artifacts pile up across
# feature-flag combinations, dependency bumps, and toolchain upgrades. Nothing
# in target/ is source of truth, so every target here is safe. They differ only
# in how much work the next build has to redo. Reach for them in this order:
#
#   clean-incremental  cheapest. Only workspace crates recompile.
#   clean-stale        drops artifacts untouched for DAYS days. Needs cargo-sweep.
#   clean              nukes everything. Next build recompiles every dependency.
#
# Use `cargo clean` rather than `rm -rf target` so CARGO_TARGET_DIR and any
# build.target-dir config are honored.

disk-usage: ## Show what the target directory is spending disk on
	@du -sh $(CARGO_TARGET_DIR) $(CARGO_TARGET_DIR)/debug/deps $(CARGO_TARGET_DIR)/debug/incremental 2>/dev/null || true

clean-dry-run: ## Show what `make clean` would delete, without deleting it
	cargo clean --dry-run

clean-incremental: ## Drop the incremental-compilation cache only (cheapest reclaim)
	rm -rf $(CARGO_TARGET_DIR)/debug/incremental $(CARGO_TARGET_DIR)/release/incremental

clean-stale: ## GC artifacts untouched for DAYS days, e.g. make clean-stale DAYS=7
	@command -v cargo-sweep >/dev/null || { echo "cargo-sweep not found; run: make install-cargo-sweep"; exit 1; }
	cargo sweep --time $(DAYS)

clean: ## Remove all build artifacts (next build is a full rebuild)
	cargo clean

install-cargo-sweep: ## Install cargo-sweep (required for clean-stale)
	cargo install --locked cargo-sweep

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'
