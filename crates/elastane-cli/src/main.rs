// CliError carries elastane-{core,engine}::Error variants (~128 bytes). Boxing
// would shave success-path stack copies but the CLI binary returns at most one
// error per invocation and the server hot path uses its own small error types,
// so the overhead is irrelevant here.
#![allow(clippy::result_large_err)]

mod backup_cmd;
mod commit_source_cmd;
mod connect;
mod connector_config;
mod connectors;
mod copy_policy;
mod credential;
mod crossref_cmd;
mod enrich_docs_cmd;
mod extraction_cmd;
mod fingerprint_cmd;
mod gc_cmd;
mod git_lineage;
mod git_tree;
mod graph_cmd;
mod graph_expansion_cmd;
mod hooks;
mod identity_cmd;
mod idp_cmd;
mod ingest_commits;
mod ingest_docs;
mod ingest_listing;
mod ingest_route;
mod ingest_run_cmd;
mod ingest_state;
mod init;
mod instance;
mod llm_metrics;
mod logging;
mod login_cmd;
mod logout_cmd;
mod materialize_config_cmd;
mod memory_cmd;
mod memory_ingest;
mod memory_list;
mod memory_write;
mod migration_notice;
mod oidc;
mod otlp;
#[cfg(test)]
mod page_bench;
mod page_cmd;
mod page_decrees_cmd;
mod page_links;
mod page_metrics;
mod page_service;
mod page_write_service;
mod policy_cmd;
mod project_config;
mod repo_identity;
mod restore_cmd;
mod retire_cmd;
mod retire_service;
mod route_cmd;
mod routing;
mod secret_allowlist_cmd;
mod secret_policy_cmd;
mod secret_rules_cmd;
mod secret_scan;
mod serve;
mod shared_layer_cmd;
mod slug;
mod source_document;
mod sync_check;
mod sync_config;
mod token_cmd;
mod transport;
#[cfg(feature = "ui")]
mod ui;
mod wiki_ingest_json;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, warn};

use elastane_core::{
    ContextTree, EmbeddingConfig, LayerId, LayerRegistration, StarterTemplate, TierConfigMap, TierHierarchy, TierName,
};
use elastane_engine::{
    DatabaseManager, LayerStack, SyncConflictStrategy, SyncMode, SyncOptions, SyncRunOptions, lookup_rule_sync_cursor,
    sync_layers_with_options, sync_local_layers_with_options,
};
use sync_config::{SyncRule, default_sync_config_path, load_sync_rules};

#[derive(Parser)]
#[command(name = "elastane", about = "Layered knowledge management")]
struct Cli {
    /// Increase diagnostic verbosity (-v = debug, -vv = trace) for elastane crates.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Diagnostic log output format. Distinct from a subcommand's --json result flag.
    #[arg(long, global = true, value_enum)]
    log_format: Option<logging::LogFormat>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
// Subcommand variants wrap their own arg trees and differ in size; this parse
// tree is built once per invocation, so the spread is immaterial.
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Initialize elastane for a project (creates .elastane.toml and prints MCP config).
    Init {
        /// Override the coding agent (claude-code, cursor).
        #[arg(long)]
        agent: Option<String>,

        /// Project directory (defaults to current directory).
        #[arg(long)]
        project_dir: Option<PathBuf>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Reclassify legacy layers into proper tiers.
    Migrate {
        /// Database directory path.
        #[arg(long)]
        db_dir: PathBuf,

        /// Migration plan TOML file.
        #[arg(long, conflicts_with = "list")]
        plan: Option<PathBuf>,

        /// Apply the migration after validation.
        #[arg(long, requires = "plan")]
        apply: bool,

        /// List layers currently in the legacy tier.
        #[arg(long, conflicts_with = "plan")]
        list: bool,
    },

    /// Preview or apply a destructive tier-hierarchy migration.
    MigrateTier {
        /// Database directory path.
        #[arg(long)]
        db_dir: PathBuf,

        /// Migration plan TOML file.
        #[arg(long)]
        plan: PathBuf,

        /// Apply the migration after validation.
        #[arg(long)]
        apply: bool,
    },

    /// Perform a one-time full sync between two local database layers.
    Sync {
        /// Run config-driven recurring sync rules from sync.toml.
        #[arg(long, conflicts_with_all = ["source_db_dir", "source_layer", "target_db_dir", "target_layer", "incremental"])]
        run_config: bool,

        /// Override the sync config file path (defaults to ~/.config/elastane/sync.toml).
        #[arg(long)]
        config: Option<PathBuf>,

        /// When used with --run-config, execute due rules once and exit.
        #[arg(long, requires = "run_config")]
        once: bool,

        /// Scan the full source, ignoring configured rule schedules, then exit.
        #[arg(long, conflicts_with = "incremental")]
        full: bool,

        /// Preview imports, overwrites and removals without applying them.
        #[arg(long, conflicts_with = "incremental")]
        dry_run: bool,

        /// Allow a full run to remove more than 10% of this source's stamped copies.
        #[arg(long, conflicts_with = "incremental")]
        force: bool,

        /// Accept a restored source timeline and reset its fork watermark.
        #[arg(long, conflicts_with = "incremental")]
        accept_fork: bool,

        /// Select a configured rule for --full. Repeat to select more than one.
        #[arg(long = "rule", requires_all = ["run_config", "full"])]
        rules: Vec<String>,

        /// Source database directory.
        #[arg(long)]
        source_db_dir: Option<PathBuf>,

        /// Source layer ID.
        #[arg(long)]
        source_layer: Option<String>,

        /// Target database directory.
        #[arg(long)]
        target_db_dir: Option<PathBuf>,

        /// Target layer ID.
        #[arg(long)]
        target_layer: Option<String>,

        /// Conflict strategy when the target already has the same canonical_id.
        #[arg(long, value_enum, default_value_t = SyncConflictArg::SourceWins)]
        conflict: SyncConflictArg,

        /// Replay only source timeline entries after the stored sync cursor.
        #[arg(long)]
        incremental: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Run a shared HTTP server for remote sync and future connection flows.
    Serve {
        /// Database directory path.
        #[arg(long)]
        db_dir: PathBuf,

        /// Address to bind, such as 127.0.0.1:9090.
        #[arg(long, default_value = "127.0.0.1:9090")]
        bind: String,

        /// Listen on a Unix domain socket at {db_dir}/.elastane.sock instead of TCP.
        #[arg(long, default_value_t = false)]
        socket: bool,

        /// Allow unauthenticated data-plane requests (single-user-tool mode).
        #[arg(long, default_value_t = false)]
        insecure: bool,

        /// Read the bearer token from this request header as a bare token (no
        /// `Bearer ` prefix), instead of `Authorization: Bearer`. For an
        /// identity-aware proxy that terminates client auth and injects a signed
        /// JWT downstream, such as Pomerium's `X-Pomerium-Jwt-Assertion`.
        /// `Authorization: Bearer` still works as a fallback. Only trustworthy
        /// behind a proxy that strips this header from client requests.
        #[arg(long)]
        bearer_header: Option<String>,

        /// Directory for the hot-backup chain written by `/admin/backup/*`.
        /// Defaults to a `backups/<slug>` directory beside the database
        /// directory's parent, keeping the chain outside the slug.
        #[arg(long)]
        backup_dir: Option<PathBuf>,

        /// Address to bind the Prometheus /metrics scrape endpoint, such as
        /// 127.0.0.1:9100. When omitted, no metrics listener is started and no
        /// HTTP recording layer is installed (zero overhead).
        #[arg(long)]
        metrics_bind: Option<String>,

        /// Address to bind the health/readiness endpoints, such as
        /// 0.0.0.0:9110. When omitted, no health listener is started and no
        /// /healthz or /readyz surface exists. Always a TCP bind, even with
        /// --socket. Unauthenticated; control access at the network boundary.
        #[arg(long)]
        health_bind: Option<String>,

        /// OTLP HTTP/protobuf endpoint to export traces to (for example
        /// http://127.0.0.1:4318). When omitted, the OpenTelemetry SDK is not
        /// initialized and no spans are exported. Auth headers travel via
        /// `ELASTANE_OTLP_HEADERS` or `OTEL_EXPORTER_OTLP_HEADERS`
        /// (format: `key1=val1,key2=val2`).
        #[arg(long)]
        otlp_endpoint: Option<String>,

        /// Head-based trace sample rate in [0.0, 1.0]. Default 1.0 (export
        /// every trace). Precedence: this flag > `ELASTANE_OTLP_SAMPLE_RATE` >
        /// `OTEL_TRACES_SAMPLER_ARG` > 1.0. Out-of-range values clamp.
        #[arg(long)]
        otlp_sample_rate: Option<f64>,
    },

    /// Bridge MCP stdio to an elastane server.
    Connect {
        /// Path to .elastane.toml for project activation context.
        #[arg(long)]
        project: Option<PathBuf>,
    },

    /// Ingest markdown documents into the knowledge base.
    IngestDocs {
        /// Ingest all documents (full scan).
        #[arg(long, conflicts_with = "catch_up", required_unless_present = "catch_up")]
        bulk: bool,

        /// Ingest only documents changed since the last ingestion.
        #[arg(long, conflicts_with = "bulk", required_unless_present = "bulk")]
        catch_up: bool,

        /// Root directory containing documents (default: current directory).
        #[arg(long, default_value = ".")]
        directory: PathBuf,

        /// Process documents but skip memory storage.
        #[arg(long)]
        dry_run: bool,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(long)]
        instance: Option<String>,

        /// Origin system tag for the corpus (overrides `[ingest].source_system`
        /// in .elastane.toml). Required when a document's frontmatter supplies a
        /// page id.
        #[arg(long)]
        source_system: Option<String>,

        /// Override the origin-derived repo identity that scopes document IDs
        /// (max 256 bytes). Use when the repository has no `origin` remote.
        /// Pass the same value to `ingest-commits`.
        #[arg(long, value_parser = repo_identity::parse_repo_name)]
        repo_name: Option<String>,

        /// Route as if the checkout were on this branch. Use it where CI checks
        /// out a detached commit. Takes a short name, not `origin/main`.
        #[arg(long, value_parser = ingest_route::parse_branch_flag, conflicts_with = "target_tier")]
        branch: Option<String>,

        /// Write to this tier's layer and skip the routing rules. Name your own
        /// tier to write your own layer.
        #[arg(long, value_parser = ingest_route::parse_target_tier_flag)]
        target_tier: Option<String>,

        /// After ingesting, extract facts, entities, and relations from the
        /// chunks just written (local instances only). Equivalent to running
        /// `db enrich-docs` over the new chunks.
        #[arg(long)]
        infer: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Ingest git commit history into the knowledge base.
    IngestCommits {
        /// Ingest all commits from the beginning of history.
        #[arg(long, conflicts_with = "catch_up", required_unless_present = "catch_up")]
        bulk: bool,

        /// Ingest only commits since the last ingestion.
        #[arg(long, conflicts_with = "bulk", required_unless_present = "bulk")]
        catch_up: bool,

        /// Path to the git repository (default: current directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,

        /// Override origin-derived repo identity (max 256 bytes).
        /// Use when the repository has no `origin` remote configured.
        #[arg(long, value_parser = repo_identity::parse_repo_name)]
        repo_name: Option<String>,

        /// Disable trivial commit filtering.
        #[arg(long)]
        no_filter: bool,

        /// Process commits but skip memory storage.
        #[arg(long)]
        dry_run: bool,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(long)]
        instance: Option<String>,

        /// Route as if the checkout were on this branch. Use it where CI checks
        /// out a detached commit. Takes a short name, not `origin/main`.
        #[arg(long, value_parser = ingest_route::parse_branch_flag, conflicts_with = "target_tier")]
        branch: Option<String>,

        /// Write to this tier's layer and skip the routing rules. Name your own
        /// tier to write your own layer.
        #[arg(long, value_parser = ingest_route::parse_target_tier_flag)]
        target_tier: Option<String>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Ingest pages from an external wiki / knowledge-base system.
    ///
    /// In-tree connectors run as `elastane ingest-wiki <connector> ...`. The
    /// `--from-json` hatch accepts the normalized ingest contract on stdin (or a
    /// file) for out-of-tree or other-language connectors. Supply exactly one of
    /// the two.
    IngestWiki {
        /// In-tree connector to run (e.g. `mediawiki`, `confluence`). Omit when
        /// using `--from-json`.
        #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
        #[command(subcommand)]
        connector: Option<WikiConnector>,

        /// Read a normalized ingest envelope from a file, or `-` for stdin.
        /// The out-of-tree escape hatch; do not combine with a connector.
        #[arg(long, value_name = "PATH")]
        from_json: Option<String>,

        /// Instance URI override for the `--from-json` hatch
        /// (e.g. local://slug, https://host:port).
        #[arg(long)]
        instance: Option<String>,

        /// Write to this tier's layer and skip the routing rules, for the
        /// `--from-json` hatch. Name your own tier to write your own layer.
        #[arg(long, value_parser = ingest_route::parse_target_tier_flag)]
        target_tier: Option<String>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Database management commands.
    Db {
        #[command(subcommand)]
        action: DbAction,
    },

    /// Produce, inspect, or diff verified `.tar.zst` backups.
    Backup {
        #[command(subcommand)]
        action: backup_cmd::BackupAction,
    },

    /// Restore a verified `.tar.zst` backup into a local database.
    Restore {
        /// Backup archive path (`.tar.zst`). Omit when using `--chain`.
        #[arg(required_unless_present = "chain", conflicts_with = "chain")]
        archive: Option<PathBuf>,

        /// Restore from a Grafeo backup chain at this directory instead of a
        /// `.tar.zst` archive. Cold: the server must be stopped.
        #[arg(long)]
        chain: Option<PathBuf>,

        /// Chain round to restore to (with `--chain`). Defaults to the latest.
        #[arg(long, requires = "chain")]
        round: Option<u64>,

        /// Restore under a different slug instead of the backup's source slug.
        #[arg(long)]
        target_slug: Option<String>,

        /// Overwrite a non-empty target database directory.
        #[arg(long)]
        force: bool,
    },

    /// Install post-commit and post-merge git hooks for automatic commit ingestion.
    InstallHook {
        /// Path to the git repository (default: current directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },

    /// Remove the elastane post-commit and post-merge hooks.
    UninstallHook {
        /// Path to the git repository (default: current directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },

    /// Install a cron job for periodic catch-up ingestion.
    InstallCron {
        /// Path to the git repository (default: current directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,

        /// Catch-up interval in minutes (1–1440, default: 15).
        #[arg(long, default_value_t = hooks::DEFAULT_CRON_INTERVAL)]
        interval: u32,
    },

    /// Remove the elastane cron job.
    UninstallCron {
        /// Path to the git repository (default: current directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },

    /// Manage API tokens for server authentication.
    Token {
        #[command(subcommand)]
        action: token_cmd::TokenAction,
    },

    /// Manage credentials for remote server authentication.
    Credential {
        #[command(subcommand)]
        action: CredentialAction,
    },

    /// Log in to an instance via its OIDC provider and cache the session.
    Login(login_cmd::LoginArgs),

    /// Log out of an instance: clear the cached session and revoke its refresh token.
    Logout(logout_cmd::LogoutArgs),

    /// Manage identity-to-layer selector mappings.
    Identity {
        #[command(subcommand)]
        action: identity_cmd::IdentityAction,
    },

    /// Manage tier-level authorization policies.
    Policy {
        #[command(subcommand)]
        action: policy_cmd::PolicyAction,
    },

    /// Manage the branch-to-tier routing rules for ingestion.
    Route {
        #[command(subcommand)]
        action: route_cmd::RouteAction,
    },

    /// Create, list, and delete layers in shared (non-identity) tiers.
    SharedLayer {
        #[command(subcommand)]
        action: shared_layer_cmd::SharedLayerAction,
    },

    /// Manage OIDC issuer trust configuration.
    Idp {
        #[command(subcommand)]
        action: idp_cmd::IdpAction,
    },

    /// Read-only memory inspection commands.
    Memory {
        #[command(subcommand)]
        action: memory_cmd::MemoryAction,
    },

    /// Read pages and the links between them.
    Page {
        #[command(subcommand)]
        action: page_cmd::PageAction,
    },

    /// Retire ingested content that the memory tools refuse to delete: a page, single nodes, or a whole source.
    Retire {
        #[command(subcommand)]
        action: retire_cmd::RetireAction,
    },

    /// Structural graph queries (neighbors, path, orphans).
    Graph {
        #[command(subcommand)]
        action: graph_cmd::GraphAction,
    },

    /// Inspect persisted ingestion runs and their outcome reports.
    IngestRuns {
        #[command(subcommand)]
        action: ingest_run_cmd::IngestRunAction,
    },

    /// Manage the per-instance secret-scan allowlist.
    SecretAllowlist {
        #[command(subcommand)]
        action: secret_allowlist_cmd::SecretAllowlistAction,
    },

    /// Inspect or update the per-instance secret-scan policy.
    SecretPolicy {
        #[command(subcommand)]
        action: secret_policy_cmd::SecretPolicyAction,
    },

    /// Inspect or update the per-instance graph-expansion config.
    GraphExpansion {
        #[command(subcommand)]
        action: graph_expansion_cmd::GraphExpansionAction,
    },

    /// Inspect the embedded secret-scan ruleset.
    SecretRules {
        #[command(subcommand)]
        action: secret_rules_cmd::SecretRulesAction,
    },
}

/// In-tree wiki connectors, each selected as `elastane ingest-wiki <connector>`.
/// A connector fetches and normalizes pages; identity, secret scanning, and
/// persistence are inherited from the shared ingestion service.
#[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
#[derive(Debug, Subcommand)]
enum WikiConnector {
    /// Ingest pages from a MediaWiki instance via its Action API.
    #[cfg(feature = "connector-mediawiki")]
    Mediawiki {
        /// Re-fetch and re-ingest every page (idempotent under deterministic IDs).
        #[arg(long)]
        bulk: bool,

        /// Fetch only pages new or changed since the last run. Every run lists
        /// the whole namespace, sends that listing to the server so it can spot
        /// deleted pages, and compares each page's revision marker with the XDG
        /// sync state. A wiped cache means every page is fetched.
        #[arg(
            long,
            conflicts_with = "bulk",
            required_unless_present_any = ["bulk", "stale_report"]
        )]
        catch_up: bool,

        /// List what would be ingested without fetching bodies or writing anything.
        #[arg(long)]
        dry_run: bool,

        /// Report source pages present in the last recorded sync cursor but
        /// absent from a fresh listing, without ingesting or writing sync state.
        #[arg(long, conflicts_with_all = ["bulk", "catch_up"])]
        stale_report: bool,

        /// MediaWiki `api.php` endpoint (overrides `[connector].source_base_url`).
        #[arg(long, value_name = "URL")]
        source_base_url: Option<String>,

        /// Logical collection label recorded on every page
        /// (overrides `[connector].source_collection`).
        #[arg(long, value_name = "NAME")]
        source_collection: Option<String>,

        /// Name of the environment variable holding the source token
        /// (overrides `[connector].credential_env`). The name is config; the
        /// secret lives only in the environment or the OS keychain.
        #[arg(long, value_name = "ENV_VAR")]
        credential_env: Option<String>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(long)]
        instance: Option<String>,

        /// Write to this tier's layer and skip the routing rules. Name your own
        /// tier to write your own layer.
        #[arg(long, value_parser = ingest_route::parse_target_tier_flag)]
        target_tier: Option<String>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Ingest pages from a Confluence Cloud space via its REST API.
    #[cfg(feature = "connector-confluence")]
    Confluence {
        /// Re-fetch and re-ingest every page (idempotent under deterministic IDs).
        #[arg(long)]
        bulk: bool,

        /// Fetch only pages new or changed since the last run. Every run lists
        /// the whole space and compares each page's revision marker with the XDG
        /// sync state. A wiped cache means every page is fetched.
        #[arg(
            long,
            conflicts_with = "bulk",
            required_unless_present_any = ["bulk", "stale_report"]
        )]
        catch_up: bool,

        /// List what would be ingested without fetching bodies or writing anything.
        #[arg(long)]
        dry_run: bool,

        /// Report source pages present in the last recorded sync cursor but
        /// absent from a fresh listing, without ingesting or writing sync state.
        #[arg(long, conflicts_with_all = ["bulk", "catch_up"])]
        stale_report: bool,

        /// Wiki base URL (overrides `[connector].source_base_url`). Classic:
        /// `https://your-site.atlassian.net/wiki`; scoped:
        /// `https://api.atlassian.com/ex/confluence/{cloudId}/wiki`.
        #[arg(long, value_name = "URL")]
        source_base_url: Option<String>,

        /// Space key to ingest, recorded on every page
        /// (overrides `[connector].source_collection`).
        #[arg(long, value_name = "SPACE_KEY")]
        source_collection: Option<String>,

        /// Name of the environment variable holding the API token
        /// (overrides `[connector].credential_env`). The name is config; the
        /// token lives only in the environment or the OS keychain.
        #[arg(long, value_name = "ENV_VAR")]
        credential_env: Option<String>,

        /// Atlassian account email paired with the API token for basic auth
        /// (overrides `[connector].email`). Non-secret identity, not the token.
        #[arg(long, value_name = "EMAIL")]
        email: Option<String>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(long)]
        instance: Option<String>,

        /// Write to this tier's layer and skip the routing rules. Name your own
        /// tier to write your own layer.
        #[arg(long, value_parser = ingest_route::parse_target_tier_flag)]
        target_tier: Option<String>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DbAction {
    /// Give a copied local database its own sync identity.
    RegenerateId {
        #[arg(default_value = "default")]
        name: String,
    },
    /// Create a new database with a tier hierarchy.
    Create {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Comma-separated custom tier names, most-authoritative first (e.g., "org,team,user").
        /// Mutually exclusive with --template.
        #[arg(long, conflicts_with = "template")]
        tiers: Option<String>,

        /// Starter template for the tier hierarchy.
        #[arg(long, default_value = "personal", conflicts_with = "tiers")]
        template: String,
    },

    /// Show the tier hierarchy and summary for a database.
    Info {
        /// Database slug name (sugar for --instance local://NAME). Mutually exclusive with --instance.
        #[arg(conflicts_with = "instance")]
        name: Option<String>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// List all registered layers in a database.
    Layers {
        /// Database slug name (sugar for --instance local://NAME). Mutually exclusive with --instance.
        #[arg(conflicts_with = "instance")]
        name: Option<String>,

        /// Filter layers to a specific tier.
        #[arg(long)]
        tier: Option<String>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Configure the embedding provider for a database.
    Embedding {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Embedding provider backend (openai, mistral, voyage, bedrock, openrouter, ollama).
        #[arg(long)]
        provider: String,

        /// Model identifier (e.g. "text-embedding-3-small").
        #[arg(long)]
        model: String,

        /// Embedding vector dimensions.
        #[arg(long)]
        dimensions: usize,

        /// Name of the environment variable holding the API key.
        #[arg(long)]
        api_key_env: String,

        /// Override the embedding model lock (required when changing provider/model/dimensions).
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Configure the extraction (LLM) provider for a database.
    ///
    /// Local instances write the registry and apply at the next server start;
    /// remote instances hot-swap the live provider without a restart.
    Extraction {
        /// Extraction provider backend (e.g. "openai").
        provider: String,

        /// Model identifier (e.g. "gpt-4o-mini").
        model: String,

        /// Name of the environment variable holding the API key.
        #[arg(long)]
        api_key_env: String,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
    },

    /// Backfill embedding_config_id on existing Memory nodes.
    MigrateMetadata {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Preview what would change without modifying nodes.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Give stored commits the source key their own properties derive, so a
    /// source retire reaches them. Runs cold (no server attached).
    ///
    /// The same backfill runs once per layer when a database opens. This
    /// command ignores that marker, so run it after a rollback and a
    /// roll-forward between builds. Use `--dry-run` to see the counts first.
    BackfillCommitSources {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Backfill a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Backfill every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Preview what would change without modifying nodes.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Restore the earlier certification fingerprints ahead of a downgrade.
    /// Runs cold (no server attached).
    ///
    /// Every other command from this binary converts the fingerprints again
    /// when it opens the database. Run this as the last act before the
    /// downgrade.
    RevertFingerprints {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,
    },

    /// Convert a database from the legacy WAL-directory format to single-file
    /// `.grafeo` storage. Runs cold (no server attached) and one-way.
    MigrateStorage {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Skip the safety backup taken before converting. The unsafe opt-out
        /// for operators who maintain their own backup pipeline.
        #[arg(long, default_value_t = false)]
        skip_backup: bool,

        /// Path for the pre-migration backup archive (`.tar.zst`). Defaults to
        /// `<slug>-premigrate-<unixtime>.tar.zst` in the current directory.
        #[arg(long)]
        backup_output: Option<PathBuf>,

        /// Overwrite an existing backup archive at the output path.
        #[arg(long, default_value_t = false)]
        force: bool,
    },

    /// Reembed Memory nodes after an embedding model change.
    Reembed {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Reembed a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Reembed every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Force one more rebuild of the HNSW index after migration.
        #[arg(long, default_value_t = false)]
        rebuild_index: bool,

        /// Preview what would change without modifying nodes.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Override sync source ordering warnings.
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Deduplicate entities by running the full resolution ladder over a layer.
    Dedup {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Deduplicate a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Deduplicate every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Preview merges and review flags without writing them. Resolution
        /// embeddings are still generated so semantic candidates are visible.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Resolve duplicate facts by recalling semantic candidates and gating
    /// every merge behind the LLM-as-judge verifier. Ambiguous and
    /// low-confidence pairs are flagged for review, not merged.
    FactDedup {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Resolve a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Resolve every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Classify candidates without writing review-band edges.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// List the fact pairs flagged for review by `fact-dedup` — the ambiguous and
    /// low-confidence candidates the verifier declined to merge.
    FactDuplicates {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// The layer to list review-band fact pairs from.
        #[arg(long)]
        layer: String,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Show a fact's reinforcement count and provenance, derived on demand by
    /// walking its `MERGED_FROM` merge chain — "this claim, asserted N times
    /// across these sources". Nothing is stored; the count is recomputed each read.
    FactReinforcement {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// The layer holding the fact.
        #[arg(long)]
        layer: String,

        /// The canonical_id of the live fact to report on.
        #[arg(long)]
        canonical_id: String,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Inspect or trigger consensus materialization.
    Materialize {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        #[command(subcommand)]
        action: MaterializeAction,
    },

    /// List decrees left on ingested and wiki page sections, with the command that clears each one.
    ///
    /// Local only: it opens the database directly. It deletes nothing. A hidden binding decree comes first, since it
    /// still refuses lower-layer upserts of its section.
    PageDecrees {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Report a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Report every registered layer.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Garbage-collect orphaned ingestion nodes.
    Gc {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        #[command(subcommand)]
        action: gc_cmd::GcAction,
    },

    /// Seed deterministic cross-reference edges from ingested docs to the
    /// proposals and decision records they cite. Also removes the page-link
    /// edges that older runs wrote, from chunks that carry `cites`.
    Crossref {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Process a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Process every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Deprecated and ignored. Page links no longer come from crossref.
        #[arg(long, default_value_t = false)]
        no_links: bool,

        /// Preview what would change without writing nodes or edges.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Extract facts, entities, and relations from already-ingested document
    /// chunks, anchoring each fact to its source chunk.
    EnrichDocs {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Process a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Process every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Count eligible chunks and project token/page cost without extracting or
        /// writing anything.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Stop before extracting if the run would process more than this many
        /// source pages.
        #[arg(long)]
        max_pages: Option<u64>,

        /// Stop before extracting if the run is projected to send more than this
        /// many tokens.
        #[arg(long)]
        max_tokens: Option<u64>,

        /// Pace extraction to at most this many requests per minute.
        #[arg(long)]
        requests_per_minute: Option<usize>,

        /// Pace extraction to at most this many tokens per minute.
        #[arg(long)]
        tokens_per_minute: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
enum MaterializeAction {
    /// Show consensus status and conflict report for a canonical entity.
    Status {
        /// The canonical ID to inspect.
        canonical_id: String,

        /// The trigger layer ID that scopes the context (determines sibling set).
        #[arg(long)]
        trigger_layer: String,
    },

    /// Show what materialization would do without writing.
    DryRun {
        /// The canonical ID to evaluate.
        canonical_id: String,

        /// The trigger layer ID that scopes the context.
        #[arg(long)]
        trigger_layer: String,
    },

    /// Manually trigger materialization (copy-winner only).
    Trigger {
        /// The canonical ID to materialize.
        canonical_id: String,

        /// The trigger layer ID that scopes the context.
        #[arg(long)]
        trigger_layer: String,

        /// Actor name recorded in the timeline entry.
        #[arg(long, default_value = "cli")]
        actor: String,
    },

    /// List section copies that consensus already materialized under page-owned IDs.
    ///
    /// Local only: it opens the database directly, like `status`, `dry-run` and `trigger`.
    /// It deletes nothing. Remove the copies by other means.
    PageCopies {
        /// Report a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Report every registered layer.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },

    /// Show or set the per-tier automatic-materialization control.
    Config {
        #[command(subcommand)]
        action: materialize_config_cmd::MaterializeConfigAction,
    },
}

#[derive(Debug, Subcommand)]
enum CredentialAction {
    /// Store a credential in the system keychain.
    Store {
        /// Remote server URL (e.g., https://elastane.corp.example.com).
        #[arg(long, conflicts_with = "env_var", required_unless_present = "env_var")]
        server: Option<String>,

        /// Provider env-var name to key the credential by (e.g., OPENAI_API_KEY).
        #[arg(long)]
        env_var: Option<String>,
    },

    /// Delete a stored credential from the system keychain.
    Delete {
        /// Remote server URL.
        #[arg(long, conflicts_with = "env_var", required_unless_present = "env_var")]
        server: Option<String>,

        /// Provider env-var name whose keychain entry to delete (e.g., OPENAI_API_KEY).
        #[arg(long)]
        env_var: Option<String>,
    },

    /// Check whether a credential exists.
    Show {
        /// Remote server URL.
        #[arg(long, conflicts_with = "env_var", required_unless_present = "env_var")]
        server: Option<String>,

        /// Provider env-var name to look up (e.g., OPENAI_API_KEY).
        #[arg(long)]
        env_var: Option<String>,

        /// Emit structured JSON instead of the default text output.
        /// The JSON shape is unstable and may change between releases.
        #[arg(long)]
        json: bool,
    },
}

/// The keychain entry a `credential` subcommand acts on: either a remote server
/// URL or a provider env-var name. clap enforces that exactly one of the two
/// selectors is present, so [`Self::from_args`] never sees an ambiguous pair.
enum CredentialTarget {
    Server(String),
    EnvVar(String),
}

impl CredentialTarget {
    fn from_args(server: Option<String>, env_var: Option<String>) -> Self {
        match (server, env_var) {
            (Some(s), None) => Self::Server(s),
            (None, Some(e)) => Self::EnvVar(e),
            _ => unreachable!("clap enforces exactly one of --server / --env-var"),
        }
    }

    /// The keychain key: the server URL or the env-var name, verbatim.
    fn key(&self) -> &str {
        match self {
            Self::Server(s) => s,
            Self::EnvVar(e) => e,
        }
    }

    /// Human-readable label for status messages.
    fn describe(&self) -> String {
        match self {
            Self::Server(s) => s.clone(),
            Self::EnvVar(e) => format!("env var {e}"),
        }
    }
}

/// Render the output of `credential show` for a target.
///
/// `found` is whether a static credential resolves (env var or keychain key);
/// `session` is a cached login session for a server target, when one exists. The
/// two are independent — a server can have both a static key and a login session,
/// or a session with no static key. Kept pure (inputs in, string out) so the text
/// and JSON shapes are unit-testable without a keychain. `Err` only on a JSON
/// serialization failure.
fn render_credential_show(
    target: &CredentialTarget,
    found: bool,
    session: Option<&credential::LoginSession>,
    json: bool,
) -> Result<String, String> {
    if json {
        #[derive(Serialize)]
        struct LoginSessionOutput<'a> {
            issuer: &'a str,
            identity: Option<&'a str>,
            bearer_type: credential::BearerType,
            expires_at: Option<i64>,
        }
        #[derive(Serialize)]
        #[serde(untagged)]
        enum CredentialShowOutput<'a> {
            Server {
                server: &'a str,
                found: bool,
                login_session: Option<LoginSessionOutput<'a>>,
            },
            EnvVar {
                env_var: &'a str,
                found: bool,
            },
        }
        let output = match target {
            CredentialTarget::Server(url) => CredentialShowOutput::Server {
                server: url,
                found,
                login_session: session.map(|s| LoginSessionOutput {
                    issuer: &s.issuer,
                    identity: s.identity.as_deref(),
                    bearer_type: s.bearer_type,
                    expires_at: s.expires_at,
                }),
            },
            CredentialTarget::EnvVar(name) => CredentialShowOutput::EnvVar { env_var: name, found },
        };
        return serde_json::to_string_pretty(&output)
            .map_err(|e| format!("failed to serialize credential lookup as JSON: {e}"));
    }

    let mut out = if found {
        format!("Credential found for {}", target.describe())
    } else {
        format!("No credential found for {}", target.describe())
    };
    if let Some(session) = session {
        out.push_str("\nLogin session:");
        out.push_str(&format!("\n  issuer:   {}", session.issuer));
        if let Some(identity) = &session.identity {
            out.push_str(&format!("\n  identity: {identity}"));
        }
        let bearer = match session.bearer_type {
            credential::BearerType::Access => "access token",
            credential::BearerType::Id => "ID token",
        };
        out.push_str(&format!("\n  bearer:   {bearer}"));
        match session.expires_at {
            Some(exp) => out.push_str(&format!("\n  expires:  {exp} (epoch seconds)")),
            None => out.push_str("\n  expires:  unknown"),
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[allow(clippy::enum_variant_names)]
enum SyncConflictArg {
    #[value(name = "source-wins")]
    SourceWins,
    #[value(name = "target-wins")]
    TargetWins,
    #[value(name = "newest-wins")]
    NewestWins,
}

impl From<SyncConflictArg> for SyncConflictStrategy {
    fn from(value: SyncConflictArg) -> Self {
        match value {
            SyncConflictArg::SourceWins => SyncConflictStrategy::SourceWins,
            SyncConflictArg::TargetWins => SyncConflictStrategy::TargetWins,
            SyncConflictArg::NewestWins => SyncConflictStrategy::NewestWins,
        }
    }
}

impl From<elastane_core::PageKeyError> for CliError {
    fn from(err: elastane_core::PageKeyError) -> Self {
        CliError::IngestDocs {
            reason: err.reason().to_owned(),
        }
    }
}

#[derive(Debug, Error)]
enum CliError {
    #[error("unknown template `{name}`. Valid templates: {valid}")]
    UnknownTemplate { name: String, valid: String },

    #[error("failed to read migration plan `{path}`: {reason}")]
    PlanRead { path: String, reason: String },

    #[error("invalid migration plan `{path}`: {reason}")]
    PlanParse { path: String, reason: String },

    #[error("failed to read project config `{path}`: {reason}")]
    ConfigRead { path: String, reason: String },

    #[error("invalid project config `{path}`: {reason}")]
    ConfigParse { path: String, reason: String },

    #[error("migration validation failed: {reason}")]
    Validation { reason: String },

    #[error("failed to delete migrated layer database `{path}`: {reason}")]
    FileDelete { path: String, reason: String },

    #[error("database `{path}` has no locked tier hierarchy to migrate")]
    UninitializedDatabase { path: String },

    #[error("database already exists at `{path}`")]
    DatabaseAlreadyExists { path: String },

    #[error(
        "another process is using local database `{path}`{}\n\
         hint: if an elastane server is already running on this database, \
         query it remotely with `--instance http(s)://...` instead.",
        .holder.map(|pid| format!(" (pid {pid})")).unwrap_or_default()
    )]
    LocalDbLocked { path: String, holder: Option<u32> },

    #[error(
        "local database `{path}` uses the legacy WAL-directory storage format\n\
         hint: run `elastane db migrate-storage <slug>` to convert it to the \
         single-file format before using it."
    )]
    LegacyStorageFormat { path: String },

    #[error(
        "local database `{path}` has an interrupted storage migration \
         (both a single-file and a legacy registry are present)\n\
         hint: run `elastane db migrate-storage <slug>` to finish the migration."
    )]
    InterruptedMigration { path: String },

    #[error("git command failed: {reason}")]
    GitCommand { reason: String },

    #[error("init failed: {reason}")]
    Init { reason: String },

    #[error("init aborted by user")]
    InitAborted,

    #[error("ingest-docs failed: {reason}")]
    IngestDocs { reason: String },

    #[error("ingest-commits failed: {reason}")]
    IngestCommits { reason: String },

    #[error("ingest-wiki failed: {reason}")]
    IngestWiki { reason: String },

    #[error("ingest-wiki page {page_id} is inaccessible: {reason}")]
    IngestWikiInaccessible { page_id: String, reason: String },

    #[error("failed to run server: {reason}")]
    Server { reason: String },

    #[error("login failed: {reason}")]
    Login { reason: String },

    #[error("logout failed: {reason}")]
    Logout { reason: String },

    #[error("embedding config is locked: {reason}")]
    EmbeddingLocked { reason: String },

    #[error("materialization failed: {reason}")]
    Materialize { reason: String },

    #[error("hook operation failed: {reason}")]
    Hook { reason: String },

    #[error("backup failed: {reason}")]
    Backup { reason: String },

    #[error("restore failed: {reason}")]
    Restore { reason: String },

    #[error(transparent)]
    Core(#[from] elastane_core::Error),

    #[error(transparent)]
    Engine(#[from] elastane_engine::Error),
}

type CliResult<T> = Result<T, CliError>;

#[derive(Debug, Deserialize)]
struct MigrateTierPlanFile {
    source_hierarchy: Vec<String>,
    target_hierarchy: Vec<String>,
    #[serde(default)]
    actions: Vec<MigrateTierActionFile>,
}

#[derive(Debug, Deserialize)]
struct MigrateTierActionFile {
    layer_id: String,
    expect_tier: String,
    action: PlanActionKind,
    new_tier: Option<String>,
    new_parent_layer_id: Option<String>,
    reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum PlanActionKind {
    Move,
    Delete,
}

#[derive(Debug)]
struct MigrateTierPlan {
    source_hierarchy: TierHierarchy,
    target_hierarchy: TierHierarchy,
    actions: Vec<MigrateTierAction>,
}

#[derive(Debug)]
struct MigrateTierAction {
    layer_id: LayerId,
    expect_tier: TierName,
    kind: PlanActionKind,
    new_tier: Option<TierName>,
    new_parent_layer_id: Option<LayerId>,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MigratePlanFile {
    #[serde(default)]
    actions: Vec<MigrateActionFile>,
}

#[derive(Debug, Deserialize)]
struct MigrateActionFile {
    layer_id: String,
    new_tier: String,
    new_parent_layer_id: Option<String>,
}

#[derive(Debug)]
struct MigratePlan {
    actions: Vec<MigrateAction>,
}

#[derive(Debug)]
struct MigrateAction {
    layer_id: LayerId,
    new_tier: TierName,
    new_parent_layer_id: Option<LayerId>,
}

#[derive(Debug)]
struct ValidatedMigrateAction {
    layer_id: LayerId,
    layer_name: String,
    current_tier: TierName,
    new_tier: TierName,
    new_parent_layer_id: Option<LayerId>,
}

#[derive(Debug)]
pub(crate) struct RegistryState {
    pub(crate) hierarchy: TierHierarchy,
    tier_configs: TierConfigMap,
    layers: Vec<LayerRegistration>,
}

#[derive(Debug)]
struct ValidatedMigration {
    source_hierarchy: TierHierarchy,
    target_hierarchy: TierHierarchy,
    target_tier_configs: TierConfigMap,
    actions: Vec<ValidatedAction>,
}

#[derive(Debug)]
struct ValidatedAction {
    layer_id: LayerId,
    layer_name: String,
    expect_tier: TierName,
    kind: ValidatedActionKind,
    reason: Option<String>,
}

#[derive(Debug)]
enum ValidatedActionKind {
    Move {
        new_tier: TierName,
        new_parent_layer_id: Option<LayerId>,
    },
    Delete,
}

fn main() {
    #[cfg(feature = "test-fakes")]
    {
        // Route all keyring::Entry operations through the in-memory mock
        // backend so e2e tests can store, get, and delete credentials
        // without touching the real OS keychain. Compile-time gating
        // guarantees the mock never ships in release builds.
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    }

    let cli = Cli::parse();
    logging::init(cli.verbose, cli.log_format);

    if let Err(e) = run(cli) {
        error!(error = %e, "command failed");
        process::exit(1);
    }
}

fn run(cli: Cli) -> CliResult<()> {
    match cli.command {
        Command::Init {
            agent,
            project_dir,
            json,
        } => cmd_init(agent.as_deref(), project_dir.as_deref(), json),
        Command::Migrate {
            db_dir,
            plan,
            apply,
            list,
        } => cmd_migrate(&db_dir, plan.as_deref(), apply, list),
        Command::MigrateTier { db_dir, plan, apply } => cmd_migrate_tier(&db_dir, &plan, apply),
        Command::Sync {
            run_config,
            config,
            once,
            full,
            dry_run,
            force,
            accept_fork,
            rules,
            source_db_dir,
            source_layer,
            target_db_dir,
            target_layer,
            conflict,
            incremental,
            json,
        } => {
            let run = SyncRunOptions {
                dry_run,
                force,
                accept_fork,
                recovery_command: None,
            };
            if run_config {
                if (dry_run || force || accept_fork) && !full {
                    return Err(CliError::Validation {
                        reason: "--dry-run, --force and --accept-fork require --run-config --full".into(),
                    });
                }
                if (force || accept_fork) && rules.is_empty() {
                    return Err(CliError::Validation {
                        reason: "--force and --accept-fork on configured full runs require --rule".into(),
                    });
                }
                cmd_sync_run_config(config.as_deref(), once, full, &rules, json, run)
            } else {
                let source_db_dir = require_sync_arg(source_db_dir, "--source-db-dir")?;
                let source_layer = require_sync_arg(source_layer, "--source-layer")?;
                let target_db_dir = require_sync_arg(target_db_dir, "--target-db-dir")?;
                let target_layer = require_sync_arg(target_layer, "--target-layer")?;
                cmd_sync(
                    &SyncOptions {
                        source_db_dir,
                        source_layer: LayerId::new(&source_layer)?,
                        target_db_dir,
                        target_layer: LayerId::new(&target_layer)?,
                        rule_id: None,
                        conflict: conflict.into(),
                        mode: if incremental {
                            SyncMode::Incremental
                        } else {
                            SyncMode::Full
                        },
                    },
                    json,
                    run,
                )
            }
        }
        Command::Serve {
            db_dir,
            bind,
            socket,
            insecure,
            bearer_header,
            backup_dir,
            metrics_bind,
            health_bind,
            otlp_endpoint,
            otlp_sample_rate,
        } => cmd_serve(
            &db_dir,
            &bind,
            socket,
            insecure,
            bearer_header,
            backup_dir,
            metrics_bind.as_deref(),
            health_bind.as_deref(),
            otlp_endpoint.as_deref(),
            otlp_sample_rate,
        ),
        Command::Connect { project } => cmd_connect(project.as_deref()),
        Command::IngestDocs {
            bulk: _,
            catch_up,
            directory,
            dry_run,
            instance,
            source_system,
            repo_name,
            branch,
            target_tier,
            infer,
            json,
        } => {
            let mode = if catch_up {
                ingest_docs::IngestMode::CatchUp
            } else {
                ingest_docs::IngestMode::Bulk
            };
            let route_flags = ingest_route::RouteFlags { branch, target_tier };
            let mut argv: Vec<String> = Vec::new();
            argv.push("--directory".to_string());
            argv.push(directory.display().to_string());
            if catch_up {
                argv.push("--catch-up".to_string());
            }
            if let Some(inst) = &instance {
                argv.push("--instance".to_string());
                argv.push(inst.clone());
            }
            if let Some(system) = &source_system {
                argv.push("--source-system".to_string());
                argv.push(system.clone());
            }
            if let Some(name) = &repo_name {
                argv.push("--repo-name".to_string());
                argv.push(name.clone());
            }
            argv.extend(route_flags.argv());
            if infer {
                argv.push("--infer".to_string());
            }
            ingest_docs::run(
                &directory,
                mode,
                dry_run,
                instance.as_deref(),
                source_system.as_deref(),
                repo_name.as_deref(),
                &route_flags,
                argv,
                infer,
                json,
            )
        }
        Command::IngestCommits {
            bulk: _,
            catch_up,
            repo,
            repo_name,
            no_filter,
            dry_run,
            instance,
            branch,
            target_tier,
            json,
        } => {
            let mode = if catch_up {
                ingest_commits::IngestMode::CatchUp
            } else {
                ingest_commits::IngestMode::Bulk
            };
            let route_flags = ingest_route::RouteFlags { branch, target_tier };
            let mut argv: Vec<String> = Vec::new();
            if catch_up {
                argv.push("--catch-up".to_string());
            }
            if let Some(inst) = &instance {
                argv.push("--instance".to_string());
                argv.push(inst.clone());
            }
            argv.extend(route_flags.argv());
            ingest_commits::run(
                &repo,
                mode,
                no_filter,
                dry_run,
                repo_name.as_deref(),
                instance.as_deref(),
                &route_flags,
                argv,
                json,
            )
        }
        Command::IngestWiki {
            #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
            connector,
            from_json,
            instance,
            target_tier,
            json,
        } => cmd_ingest_wiki(
            #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
            connector,
            from_json,
            instance,
            target_tier,
            json,
        ),
        Command::Db { action } => match action {
            DbAction::Create { name, tiers, template } => cmd_db_create(&name, tiers.as_deref(), &template),
            DbAction::Info {
                name,
                instance,
                project,
                json,
            } => cmd_db_info(name, instance, project, json),
            DbAction::Layers {
                name,
                tier,
                instance,
                project,
                json,
            } => cmd_db_layers(name, tier, instance, project, json),
            DbAction::Embedding {
                name,
                provider,
                model,
                dimensions,
                api_key_env,
                force,
                json,
            } => cmd_db_embedding(&name, &provider, &model, dimensions, &api_key_env, force, json),
            DbAction::Extraction {
                provider,
                model,
                api_key_env,
                instance,
                project,
                db_dir,
            } => extraction_cmd::run_extraction(extraction_cmd::ExtractionArgs {
                provider,
                model,
                api_key_env,
                project,
                instance,
                db_dir,
            }),
            DbAction::RegenerateId { name } => {
                let db_dir = instance::resolve_local_db_dir(&name);
                let manager = transport::open_existing(&db_dir)?;
                println!("{}", manager.regenerate_database_id()?);
                Ok(())
            }
            DbAction::MigrateMetadata { name, dry_run } => cmd_db_migrate_metadata(&name, dry_run),
            DbAction::BackfillCommitSources {
                name,
                layer,
                all_layers,
                dry_run,
            } => commit_source_cmd::run_backfill_commit_sources(&name, layer.as_deref(), all_layers, dry_run),
            DbAction::RevertFingerprints { name } => fingerprint_cmd::run_revert_fingerprints(&name),
            DbAction::MigrateStorage {
                name,
                skip_backup,
                backup_output,
                force,
            } => cmd_db_migrate_storage(&name, skip_backup, backup_output, force),
            DbAction::Reembed {
                name,
                layer,
                all_layers,
                rebuild_index,
                dry_run,
                force,
                json,
            } => cmd_db_reembed(&name, layer.as_deref(), all_layers, rebuild_index, dry_run, force, json),
            DbAction::Dedup {
                name,
                layer,
                all_layers,
                dry_run,
                json,
            } => cmd_db_dedup(&name, layer.as_deref(), all_layers, dry_run, json),
            DbAction::FactDedup {
                name,
                layer,
                all_layers,
                dry_run,
                json,
            } => cmd_db_fact_dedup(&name, layer.as_deref(), all_layers, dry_run, json),
            DbAction::FactDuplicates { name, layer, json } => cmd_db_fact_duplicates(&name, &layer, json),
            DbAction::FactReinforcement {
                name,
                layer,
                canonical_id,
                json,
            } => cmd_db_fact_reinforcement(&name, &layer, &canonical_id, json),
            DbAction::Materialize { name, action } => match action {
                MaterializeAction::Status {
                    canonical_id,
                    trigger_layer,
                } => cmd_materialize_status(&name, &canonical_id, &trigger_layer),
                MaterializeAction::DryRun {
                    canonical_id,
                    trigger_layer,
                } => cmd_materialize_dry_run(&name, &canonical_id, &trigger_layer),
                MaterializeAction::Trigger {
                    canonical_id,
                    trigger_layer,
                    actor,
                } => cmd_materialize_trigger(&name, &canonical_id, &trigger_layer, &actor),
                MaterializeAction::PageCopies {
                    layer,
                    all_layers,
                    json,
                } => cmd_materialize_page_copies(&name, layer.as_deref(), all_layers, json),
                // `config` resolves its target from --db-dir/--project/--instance
                // (it can reach a remote server), so the `name` slug does not apply.
                MaterializeAction::Config { action } => materialize_config_cmd::run_materialize_config(action),
            },
            DbAction::PageDecrees {
                name,
                layer,
                all_layers,
                json,
            } => page_decrees_cmd::cmd_db_page_decrees(&name, layer.as_deref(), all_layers, json),
            DbAction::Gc { name, action } => gc_cmd::run_gc(&name, action),
            DbAction::Crossref {
                name,
                layer,
                all_layers,
                no_links,
                dry_run,
            } => crossref_cmd::cmd_db_crossref(&name, layer.as_deref(), all_layers, no_links, dry_run),
            DbAction::EnrichDocs {
                name,
                layer,
                all_layers,
                dry_run,
                max_pages,
                max_tokens,
                requests_per_minute,
                tokens_per_minute,
            } => enrich_docs_cmd::cmd_db_enrich_docs(
                &name,
                layer.as_deref(),
                all_layers,
                dry_run,
                max_pages,
                max_tokens,
                requests_per_minute,
                tokens_per_minute,
            ),
        },
        Command::InstallHook { repo } => {
            let repo = repo.canonicalize().map_err(|e| CliError::Hook {
                reason: format!("failed to resolve repo path: {e}"),
            })?;
            let mut installed = Vec::new();
            let result = hooks::install_hook(&repo, &mut installed);
            // Report the hooks already written before any error, so a partial install is not silent.
            for hook_path in &installed {
                println!("Installed hook: {}", hook_path.display());
            }
            result
        }
        Command::UninstallHook { repo } => {
            let repo = repo.canonicalize().map_err(|e| CliError::Hook {
                reason: format!("failed to resolve repo path: {e}"),
            })?;
            let mut removed = Vec::new();
            let result = hooks::uninstall_hook(&repo, &mut removed);
            if removed.is_empty() && result.is_ok() {
                println!("No elastane hook found; nothing to remove.");
            }
            for name in &removed {
                println!("Removed elastane {name} hook.");
            }
            result
        }
        Command::InstallCron { repo, interval } => {
            let repo = repo.canonicalize().map_err(|e| CliError::Hook {
                reason: format!("failed to resolve repo path: {e}"),
            })?;
            let cron_line = hooks::install_cron(&repo, interval)?;
            println!("Installed cron job: {cron_line}");
            Ok(())
        }
        Command::UninstallCron { repo } => {
            let repo = repo.canonicalize().map_err(|e| CliError::Hook {
                reason: format!("failed to resolve repo path: {e}"),
            })?;
            if hooks::uninstall_cron(&repo)? {
                println!("Removed elastane cron job.");
            } else {
                println!("No elastane cron job found; nothing to remove.");
            }
            Ok(())
        }
        Command::Token { action } => token_cmd::run_token(action),
        Command::Credential { action } => match action {
            CredentialAction::Store { server, env_var } => {
                let target = CredentialTarget::from_args(server, env_var);
                let token = rpassword::prompt_password("API token: ").map_err(|e| CliError::Validation {
                    reason: format!("failed to read token: {e}"),
                })?;
                let token = token.trim();
                if token.is_empty() {
                    return Err(CliError::Validation {
                        reason: "token must not be empty".to_string(),
                    });
                }
                credential::keychain_store(target.key(), token).map_err(|reason| CliError::Validation { reason })?;
                eprintln!("Credential stored for {}", target.describe());
                Ok(())
            }
            CredentialAction::Delete { server, env_var } => {
                let target = CredentialTarget::from_args(server, env_var);
                credential::keychain_delete(target.key()).map_err(|reason| CliError::Validation { reason })?;
                eprintln!("Credential deleted for {}", target.describe());
                Ok(())
            }
            CredentialAction::Show { server, env_var, json } => {
                let target = CredentialTarget::from_args(server, env_var);
                let found = match &target {
                    CredentialTarget::Server(url) => credential::resolve_remote_credential(url).is_some(),
                    CredentialTarget::EnvVar(name) => credential::resolve_provider_api_key(name).is_some(),
                };
                // A login session is keyed by instance URL, so it only applies to a
                // server target. Report it alongside the static-key lookup.
                let session = match &target {
                    CredentialTarget::Server(url) => credential::get_login_session(url),
                    CredentialTarget::EnvVar(_) => None,
                };
                let rendered = render_credential_show(&target, found, session.as_ref(), json)
                    .map_err(|reason| CliError::Server { reason })?;
                println!("{rendered}");
                Ok(())
            }
        },
        Command::Login(args) => login_cmd::run_login(args),
        Command::Logout(args) => logout_cmd::run_logout(args),
        Command::Identity { action } => identity_cmd::run_identity(action),
        Command::Policy { action } => policy_cmd::run_policy(action),
        Command::Route { action } => route_cmd::run_route(action),
        Command::SharedLayer { action } => shared_layer_cmd::run_shared_layer(action),
        Command::Idp { action } => idp_cmd::run_idp(action),
        Command::Memory { action } => memory_cmd::run_memory(action),
        Command::Page { action } => page_cmd::run_page(action),
        Command::Retire { action } => retire_cmd::run_retire(action),
        Command::Graph { action } => graph_cmd::run_graph(action),
        Command::IngestRuns { action } => ingest_run_cmd::run_ingest_runs(action),
        Command::SecretAllowlist { action } => secret_allowlist_cmd::run_secret_allowlist(action),
        Command::SecretPolicy { action } => secret_policy_cmd::run_secret_policy(action),
        Command::GraphExpansion { action } => graph_expansion_cmd::run_graph_expansion(action),
        Command::SecretRules { action } => secret_rules_cmd::run_secret_rules(action),
        Command::Backup { action } => match action {
            backup_cmd::BackupAction::Create { name, output, force } => {
                backup_cmd::create_backup(&name, &output, force)
            }
            backup_cmd::BackupAction::Inspect { archive, verify } => backup_cmd::inspect(&archive, verify),
            // Unix `diff` exit semantics: 0 identical, 1 differences, 2 error.
            // Handled here rather than via the global error→exit-1 path so the
            // three outcomes stay distinct without disturbing other commands.
            backup_cmd::BackupAction::Diff { a, b } => match backup_cmd::diff(&a, &b) {
                Ok(false) => Ok(()),
                Ok(true) => process::exit(1),
                Err(e) => {
                    error!(error = %e, "command failed");
                    process::exit(2);
                }
            },
            backup_cmd::BackupAction::Full {
                db_dir,
                project,
                instance,
                backup_dir,
            } => backup_cmd::run_round(db_dir, project, instance, backup_dir, true),
            backup_cmd::BackupAction::Incremental {
                db_dir,
                project,
                instance,
                backup_dir,
            } => backup_cmd::run_round(db_dir, project, instance, backup_dir, false),
            backup_cmd::BackupAction::Chain {
                db_dir,
                project,
                instance,
                backup_dir,
            } => backup_cmd::run_chain(db_dir, project, instance, backup_dir),
        },
        Command::Restore {
            archive,
            chain,
            round,
            target_slug,
            force,
        } => match chain {
            Some(backup_root) => restore_cmd::restore_chain(&backup_root, round, target_slug, force),
            None => match archive {
                Some(archive) => restore_cmd::restore(&archive, target_slug, force),
                None => Err(CliError::Validation {
                    reason: "restore requires either a <archive> path or --chain <backup-root>".to_string(),
                }),
            },
        },
    }
}

fn require_sync_arg<T>(value: Option<T>, flag: &str) -> CliResult<T> {
    value.ok_or_else(|| CliError::Validation {
        reason: format!("`{flag}` is required unless `--run-config` is set"),
    })
}

fn cmd_init(agent_override: Option<&str>, project_dir: Option<&Path>, json: bool) -> CliResult<()> {
    let project_dir = match project_dir {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().map_err(|e| CliError::Init {
            reason: format!("failed to determine current directory: {e}"),
        })?,
    };

    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut writer = std::io::stderr();

    let result = init::run_init(&project_dir, agent_override, &mut reader, &mut writer)?;

    let mut db_created = false;
    if let Some(ref slug) = result.db_slug {
        let template = result.db_template.as_deref().unwrap_or("personal");
        db_created = init::ensure_local_database(slug, template)?;
        if db_created && !json {
            let db_dir = instance::resolve_local_db_dir(slug);
            eprintln!("Created database `{}` at {}", slug, db_dir.display());
        }
    }

    init::write_init_result(&result)?;

    if json {
        #[derive(Serialize)]
        struct InitOutput {
            agent: String,
            project_toml_path: String,
            db_slug: Option<String>,
            db_template: Option<String>,
            db_created: bool,
            mcp_config: serde_json::Value,
        }

        let mcp_config = serde_json::from_str::<serde_json::Value>(&result.mcp_json).map_err(|e| CliError::Server {
            reason: format!("failed to parse mcp config as JSON: {e}"),
        })?;
        let output = InitOutput {
            agent: result.agent.to_string(),
            project_toml_path: result.project_toml_path.display().to_string(),
            db_slug: result.db_slug.clone(),
            db_template: result.db_template.clone(),
            db_created,
            mcp_config,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize init output as JSON: {e}"),
            })?,
        );
    } else {
        eprintln!("Wrote {}", result.project_toml_path.display());

        // Auto-install the MCP entry into the detected agent's project-local
        // config. Skipped when no agent was detected, since there is then no
        // safe write target; the fragment below covers the manual path.
        let mcp_result = if result.agent_detected {
            Some(init::write_mcp_config(
                result.agent,
                &project_dir,
                &result.project_toml_path,
                &mut reader,
                &mut writer,
            ))
        } else {
            None
        };

        // The fragment is always printed to stdout so the manual fallback is
        // available even when the write was skipped, declined, or failed.
        let installed = matches!(
            mcp_result,
            Some(Ok(init::McpWriteOutcome::Wrote(_))) | Some(Ok(init::McpWriteOutcome::AlreadyMatches))
        );
        if !installed {
            eprintln!("\nAdd this to your {} MCP config:\n", result.agent);
        }
        println!("{}", result.mcp_json);

        // A requested-but-failed write surfaces loudly (non-zero exit) only
        // after the fragment has been printed.
        if let Some(Err(e)) = mcp_result {
            return Err(e);
        }
    }

    Ok(())
}

fn cmd_db_create(name: &str, custom_tiers: Option<&str>, template_name: &str) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    if elastane_engine::registry_present(&db_dir) {
        return Err(CliError::DatabaseAlreadyExists {
            path: db_dir.display().to_string(),
        });
    }

    let (hierarchy, tier_configs) = if let Some(tiers_str) = custom_tiers {
        let tier_names: Vec<TierName> = tiers_str
            .split(',')
            .map(|s| TierName::new(s.trim()))
            .collect::<Result<Vec<_>, _>>()?;
        let hierarchy = TierHierarchy::new(tier_names)?;
        let mut configs = TierConfigMap::new();
        for tier in hierarchy.tiers().iter().cloned() {
            configs.insert(tier, elastane_core::TierConfig::default());
        }
        (hierarchy, configs)
    } else {
        let template = StarterTemplate::from_name(template_name).ok_or_else(|| {
            let valid: Vec<&str> = StarterTemplate::all().iter().map(|t| t.name()).collect();
            CliError::UnknownTemplate {
                name: template_name.to_string(),
                valid: valid.join(", "),
            }
        })?;
        (template.tier_hierarchy(), template.tier_config_map())
    };

    fs::create_dir_all(&db_dir).map_err(|e| CliError::Server {
        reason: format!("failed to create database directory `{}`: {e}", db_dir.display()),
    })?;

    let manager = transport::open_with_registry(&db_dir, hierarchy.clone())?;
    if let Some(registry) = manager.registry()
        && registry.load_hierarchy()?.is_none()
    {
        registry.store_hierarchy(&hierarchy, &tier_configs)?;
    }

    println!("Created database `{}` at {}", name, db_dir.display());
    println!("Tiers:");
    for (i, tier) in hierarchy.tiers().iter().enumerate() {
        let authority = if i == 0 {
            " (most authoritative)"
        } else if i == hierarchy.len() - 1 {
            " (least authoritative)"
        } else {
            ""
        };
        println!("  {}. {}{}", i + 1, tier, authority);
    }

    Ok(())
}

fn cmd_db_info(name: Option<String>, instance: Option<String>, project: Option<PathBuf>, json: bool) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(cmd_db_info_async(name, instance, project, json))
}

fn cmd_db_layers(
    name: Option<String>,
    tier: Option<String>,
    instance: Option<String>,
    project: Option<PathBuf>,
    json: bool,
) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(cmd_db_layers_async(name, tier, instance, project, json))
}

/// Compose the instance override string from the (`name`, `--instance`) pair.
/// `name` is sugar for `local://NAME`; `--instance` passes through verbatim.
/// Both being set is rejected by clap's `conflicts_with`.
fn db_instance_override(name: Option<String>, instance: Option<String>) -> Option<String> {
    if let Some(slug) = name {
        Some(format!("local://{slug}"))
    } else {
        instance
    }
}

async fn cmd_db_info_async(
    name: Option<String>,
    instance: Option<String>,
    project: Option<PathBuf>,
    json: bool,
) -> CliResult<()> {
    use elastane_protocol::{ListTiersRequest, ListTiersResponse};

    let override_str = db_instance_override(name, instance);
    let (transport, session_id) =
        transport::connect_transport_with_instance(project.as_deref(), override_str.as_deref()).await?;

    let result: CliResult<()> = async {
        let bytes = transport::post_json(
            &transport,
            "/elastane/list-tiers",
            &ListTiersRequest {},
            session_id.as_deref(),
        )
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
        let response: ListTiersResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse list-tiers response: {e}"),
        })?;
        render_db_info(&response, json)
    }
    .await;

    if let Some(sid) = &session_id {
        transport::destroy_session(&transport, sid).await;
    }
    result
}

async fn cmd_db_layers_async(
    name: Option<String>,
    tier_filter: Option<String>,
    instance: Option<String>,
    project: Option<PathBuf>,
    json: bool,
) -> CliResult<()> {
    use elastane_protocol::{ListLayersRequest, ListLayersResponse, ListTiersRequest, ListTiersResponse};

    if let Some(ref t) = tier_filter {
        TierName::new(t.clone())?;
    }

    let override_str = db_instance_override(name, instance);
    let (transport, session_id) =
        transport::connect_transport_with_instance(project.as_deref(), override_str.as_deref()).await?;

    let result: CliResult<()> = async {
        if let Some(ref t) = tier_filter {
            let tiers_bytes = transport::post_json(
                &transport,
                "/elastane/list-tiers",
                &ListTiersRequest {},
                session_id.as_deref(),
            )
            .await
            .map_err(|msg| CliError::Server { reason: msg })?;
            let tiers: ListTiersResponse = serde_json::from_slice(&tiers_bytes).map_err(|e| CliError::Server {
                reason: format!("failed to parse list-tiers response: {e}"),
            })?;
            if !tiers.tiers.iter().any(|info| info.name == *t) {
                return Err(CliError::Validation {
                    reason: format!("tier `{t}` is not in the hierarchy"),
                });
            }
        }

        let bytes = transport::post_json(
            &transport,
            "/elastane/list-layers",
            &ListLayersRequest {},
            session_id.as_deref(),
        )
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
        let response: ListLayersResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse list-layers response: {e}"),
        })?;
        render_db_layers(&response, tier_filter.as_deref(), json)
    }
    .await;

    if let Some(sid) = &session_id {
        transport::destroy_session(&transport, sid).await;
    }
    result
}

fn render_db_info(response: &elastane_protocol::ListTiersResponse, json: bool) -> CliResult<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(response).map_err(|e| CliError::Server {
                reason: format!("failed to serialize tiers as JSON: {e}"),
            })?,
        );
        return Ok(());
    }

    let hierarchy: Vec<&str> = response.tiers.iter().map(|t| t.name.as_str()).collect();
    println!("Hierarchy: {}", hierarchy.join(" > "));

    println!("\nTiers:");
    for tier in &response.tiers {
        let layer_word = if tier.layer_count == 1 { "layer" } else { "layers" };
        let auto = if tier.auto_materialize { "on" } else { "off" };
        println!(
            "  {:<16} (consensus_threshold: {}, auto_materialize: {})  {} {}",
            tier.name, tier.consensus_threshold, auto, tier.layer_count, layer_word,
        );
    }

    Ok(())
}

fn render_db_layers(
    response: &elastane_protocol::ListLayersResponse,
    tier_filter: Option<&str>,
    json: bool,
) -> CliResult<()> {
    let layers: Vec<&elastane_protocol::LayerInfoDto> = response
        .layers
        .iter()
        .filter(|l| tier_filter.is_none_or(|t| l.tier == t))
        .collect();

    if json {
        let filtered = elastane_protocol::ListLayersResponse {
            layers: layers.iter().map(|l| (*l).clone()).collect(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&filtered).map_err(|e| CliError::Server {
                reason: format!("failed to serialize layers as JSON: {e}"),
            })?,
        );
        return Ok(());
    }

    if layers.is_empty() {
        println!("No layers registered.");
        return Ok(());
    }

    println!(
        "{:<20} {:<16} {:<12} {:<20} Selectors",
        "Layer ID", "Name", "Tier", "Parent"
    );
    for layer in &layers {
        let parent = layer.parent_layer_id.as_ref().map(|id| id.as_str()).unwrap_or("-");
        let selectors = if layer.selectors.is_empty() {
            "-".to_string()
        } else {
            layer
                .selectors
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "{:<20} {:<16} {:<12} {:<20} {}",
            layer.layer_id.as_str(),
            layer.name,
            layer.tier,
            parent,
            selectors,
        );
    }

    Ok(())
}

/// Check whether an existing embedding config conflicts with a new one.
///
/// Returns `Ok(())` if there is no conflict (no existing config, only `api_key_env` changed, or
/// `force` is true). Returns `Err` if model-affecting fields differ and `force` is false.
///
/// This only allows or denies. The consequences of an allowed change are reported by the
/// migration notice, after the write succeeds.
fn check_embedding_lock(existing: Option<&EmbeddingConfig>, new: &EmbeddingConfig, force: bool) -> CliResult<()> {
    let Some(existing) = existing else {
        return Ok(());
    };

    let model_fields_changed =
        existing.provider != new.provider || existing.model != new.model || existing.dimensions != new.dimensions;

    if model_fields_changed && !force {
        return Err(CliError::EmbeddingLocked {
            reason: format!(
                "existing config (provider={}, model={}, dimensions={}) differs from \
                 new config (provider={}, model={}, dimensions={}). \
                 Use --force to override",
                existing.provider, existing.model, existing.dimensions, new.provider, new.model, new.dimensions,
            ),
        });
    }

    Ok(())
}

/// Counts the non-retired Memory nodes in every layer that the target config id does not cover.
///
/// Returns `(unstamped, other_stamp)`: nodes with no embedding config stamp, and nodes stamped
/// with an id other than the target. A `None` target means no entry matches the new config, so
/// every stamped node counts as `other_stamp`. A node stamped with the target that holds no
/// embedding is left out: it is not a config change, so it must not raise the migration
/// notice. `db reembed` and sync-check still count it. The counts come from
/// `elastane_engine::reembed::count_pending_nodes`, which builds its query from the same
/// predicate that `db reembed` uses to select nodes.
///
/// Any failure, including a registered layer that cannot be opened, is returned. The caller
/// then writes nothing.
fn scan_pending_embeddings(manager: &DatabaseManager, db_dir: &Path, target_id: Option<i64>) -> CliResult<(u64, u64)> {
    let state = registry_state_from_manager(manager, db_dir)?;
    let stack = manager.build_layer_stack()?;

    let mut unstamped = 0;
    let mut other_stamp = 0;
    for layer_reg in &state.layers {
        let layer = stack
            .get_layer(layer_reg.layer_id.as_str())
            .ok_or_else(|| CliError::Server {
                reason: format!(
                    "layer {} is registered but missing from the layer stack",
                    layer_reg.layer_id
                ),
            })?;
        let counts = elastane_engine::reembed::count_pending_nodes(layer, target_id)?;
        unstamped += counts.unstamped;
        other_stamp += counts.other_stamp;
    }
    Ok((unstamped, other_stamp))
}

/// What `db embedding` reports as JSON on stdout.
#[derive(Serialize)]
struct EmbeddingOutput<'a> {
    database: &'a str,
    provider: &'a str,
    model: &'a str,
    dimensions: usize,
    api_key_env: &'a str,
    config_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<&'a str>,
    /// Present when a previous config existed and its tuple or digest differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_config: Option<&'a migration_notice::ConfigSummary>,
    /// Present when persisted data does not match the new config. Serialized from the same value
    /// that is printed to stderr.
    #[serde(skip_serializing_if = "Option::is_none")]
    migration_notice: Option<&'a migration_notice::MigrationNotice>,
}

/// Builds the notice for a saved embedding config, or `None` when nothing needs migrating.
fn build_embedding_notice(
    name: &str,
    classification: migration_notice::Classification,
    previous: Option<&EmbeddingConfig>,
    new: &EmbeddingConfig,
) -> CliResult<Option<migration_notice::MigrationNotice>> {
    use migration_notice::{
        ConfigDiff, ConfigSummary, MigrationNotice, StaleCache, reembed_precondition, reembed_steps,
    };

    if !classification.requires_notice() {
        return Ok(None);
    }

    let precondition = reembed_precondition(new);

    let diff = ConfigDiff {
        previous: previous.map(ConfigSummary::from),
        new: ConfigSummary::from(new),
    };
    let notice = MigrationNotice::new(
        name,
        StaleCache::ServerEmbeddingProvider,
        classification,
        Some(diff),
        reembed_steps(name, precondition),
    )
    .map_err(|e| CliError::Server { reason: e.to_string() })?;
    Ok(Some(notice))
}

/// Validates an `ollama` embedding config against the running local server
/// and returns the served artifact's digest for the config to record.
///
/// Local artifacts are mutable behind their name (`ollama pull` can replace
/// the weights), so a valid config must be provable against the server: the
/// model is pulled (`/api/tags`, which also supplies the digest), it declares
/// the `embedding` capability (`/api/show`), and a one-text probe embed
/// returns vectors at the configured width. The probe reuses the provider's
/// response-width check, which accepts reduced Matryoshka widths that the
/// model's native embedding length would wrongly reject.
fn validate_ollama_embedding_config(model: &str, dimensions: usize) -> CliResult<String> {
    use elastane_inference::{EmbedKind, EmbeddingProvider, ollama};

    let host = ollama::resolve_host(std::env::var("OLLAMA_HOST").ok().as_deref());
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;

    let digest = runtime
        .block_on(ollama::fetch_model_digest(&host, model))
        .map_err(|e| CliError::Validation {
            reason: format!(
                "cannot validate embedding model `{model}` against the Ollama server at {host}: {e}. \
                 The server must be running and the model pulled before configuring the `ollama` provider."
            ),
        })?;

    let info = runtime
        .block_on(ollama::show_model(&host, model))
        .map_err(|e| CliError::Validation {
            reason: format!("failed to read model metadata for `{model}` from the Ollama server at {host}: {e}"),
        })?;
    if !info.capabilities.iter().any(|c| c == "embedding") {
        return Err(CliError::Validation {
            reason: format!("model `{model}` does not declare the `embedding` capability; pick an embedding model"),
        });
    }

    let provider = ollama::OllamaEmbeddingProvider::builder(model, dimensions)
        .with_base_url(&host)
        .build()
        .map_err(|e| CliError::Validation {
            reason: format!("failed to build Ollama embedding provider: {e}"),
        })?;
    runtime
        .block_on(provider.embed(&["elastane embedding probe"], EmbedKind::Document, None))
        .map_err(|e| {
            let context = info
                .context_length
                .map(|n| format!(" (server-side context length: {n})"))
                .unwrap_or_default();
            CliError::Validation {
                reason: format!("probe embed for model `{model}` at {dimensions} dimensions failed{context}: {e}"),
            }
        })?;

    Ok(digest)
}

fn cmd_db_embedding(
    name: &str,
    provider: &str,
    model: &str,
    dimensions: usize,
    api_key_env: &str,
    force: bool,
    json: bool,
) -> CliResult<()> {
    // Validate provider name.
    match provider {
        "openai" | "mistral" | "voyage" | "bedrock" | "openrouter" | "ollama" => {}
        #[cfg(feature = "test-fakes")]
        "fake" => {}
        _ => {
            return Err(CliError::Validation {
                reason: format!(
                    "unknown embedding provider `{provider}`; expected one of: openai, mistral, voyage, bedrock, openrouter, ollama"
                ),
            });
        }
    }

    let mut config = EmbeddingConfig {
        provider: provider.to_string(),
        model: model.to_string(),
        dimensions,
        api_key_env: api_key_env.to_string(),
        digest: None,
    };

    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;

    // 1. Check the embedding model lock before any network call or write.
    let existing = registry.load_embedding_config()?;
    check_embedding_lock(existing.as_ref(), &config, force)?;

    // 2. Only `ollama` serves a locally mutable artifact. Other providers configure offline.
    if provider == "ollama" {
        config.digest = Some(validate_ollama_embedding_config(model, dimensions)?);
    }

    // 3. Classify what the new config leaves inconsistent. The scan runs under the exclusive
    // lock and before the write, so a scan error aborts with nothing written.
    let target_id = registry.resolve_embedding_config_entry(
        &config.provider,
        &config.model,
        config.dimensions,
        config.digest.as_deref(),
    )?;
    let (pending_unstamped, pending_other_stamp) = scan_pending_embeddings(&manager, &db_dir, target_id)?;
    let classification = migration_notice::classify(existing.as_ref(), &config, pending_unstamped, pending_other_stamp);
    let notice = build_embedding_notice(name, classification, existing.as_ref(), &config)?;

    // 4. Write.
    let config_id = registry.store_embedding_config(&config)?;

    // 5. Emit, now that the write has succeeded.
    if let Some(notice) = &notice {
        notice.emit();
    }

    let previous_config = existing
        .as_ref()
        .filter(|prev| migration_notice::config_differs(prev, &config))
        .map(migration_notice::ConfigSummary::from);

    if json {
        let output = EmbeddingOutput {
            database: name,
            provider,
            model,
            dimensions,
            api_key_env,
            config_id,
            digest: config.digest.as_deref(),
            previous_config: previous_config.as_ref(),
            migration_notice: notice.as_ref(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize embedding config as JSON: {e}"),
            })?,
        );
    } else {
        println!("Embedding configuration saved for database `{name}`:");
        println!("  Provider:    {provider}");
        println!("  Model:       {model}");
        println!("  Dimensions:  {dimensions}");
        println!("  API key env: {api_key_env}");
        println!("  Config ID:   {config_id}");
        if let Some(digest) = &config.digest {
            println!("  Digest:      {digest}");
        }
        if let Some(previous) = &previous_config {
            println!("Previous configuration:");
            println!("  Provider:    {}", previous.provider);
            println!("  Model:       {}", previous.model);
            println!("  Dimensions:  {}", previous.dimensions);
            println!("  Digest:      {}", previous.digest.as_deref().unwrap_or("none"));
        }
    }

    Ok(())
}

fn cmd_db_migrate_metadata(name: &str, dry_run: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    db_migrate_metadata_at(&db_dir, dry_run)
}

/// Convert a slug from the legacy WAL-directory format to single-file storage.
///
/// Takes a verified backup first by default (the one-way conversion's
/// rollback path), then hands the cold, lock-held conversion to the engine. The
/// pre-probe only decides whether a backup is warranted; the engine re-probes
/// authoritatively under the advisory lock.
fn cmd_db_migrate_storage(name: &str, skip_backup: bool, backup_output: Option<PathBuf>, force: bool) -> CliResult<()> {
    use elastane_engine::{MigrationOutcome, SlugStorage};

    let db_dir = instance::resolve_local_db_dir(name);

    match elastane_engine::probe_slug_storage(&db_dir) {
        SlugStorage::SingleFile => {
            println!("database `{name}` is already in single-file format; nothing to migrate");
            return Ok(());
        }
        SlugStorage::Uninitialized => {
            return Err(CliError::Validation {
                reason: format!("no database to migrate at `{}`", db_dir.display()),
            });
        }
        // The registry rename committed but cleanup did not finish: the
        // conversion already happened, so resume it without a fresh backup.
        SlugStorage::Interrupted => {
            println!("resuming interrupted migration of `{name}`...");
        }
        SlugStorage::WalDirectory => {
            if skip_backup {
                eprintln!("warning: --skip-backup set; converting `{name}` without a safety backup");
            } else {
                let output = backup_output.unwrap_or_else(|| default_premigrate_backup_path(name));
                println!("backing up `{name}` to {} before migrating...", output.display());
                backup_cmd::create_backup(name, &output, force)?;
            }
        }
    }

    let report = elastane_engine::migrate_to_single_file(&db_dir).map_err(transport::map_local_open_error)?;
    match report.outcome {
        MigrationOutcome::Migrated => println!(
            "migrated `{name}` to single-file format ({} database(s) converted)",
            report.databases_converted
        ),
        MigrationOutcome::Resumed => println!("finished interrupted migration of `{name}`"),
        MigrationOutcome::AlreadySingleFile => {
            println!("database `{name}` is already in single-file format");
        }
    }
    Ok(())
}

/// Default path for the pre-migration backup: `<slug>-premigrate-<unixtime>.tar.zst`
/// in the current directory. The timestamp keeps re-runs from clobbering an
/// earlier archive.
fn default_premigrate_backup_path(slug: &str) -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    PathBuf::from(format!("{slug}-premigrate-{ts}.tar.zst"))
}

fn db_migrate_metadata_at(db_dir: &Path, dry_run: bool) -> CliResult<()> {
    let manager = transport::open_existing(db_dir)?;
    let state = registry_state_from_manager(&manager, db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;

    // Require an embedding config to be set.
    let config_id = registry
        .current_embedding_config_id()?
        .ok_or_else(|| CliError::Validation {
            reason: "no embedding config set for this database; run `db embedding` first".to_string(),
        })?;

    // Warn if the database has had prior --force config changes.
    let entries = registry.load_embedding_config_entries()?;
    let current_entry = entries.iter().find(|e| e.id == config_id);
    if entries.len() > 1 {
        let (provider, model) = current_entry
            .map(|e| (e.provider.as_str(), e.model.as_str()))
            .unwrap_or(("unknown", "unknown"));
        // The recorded config carries the digest. A legacy sole entry has no digest property.
        let recorded = registry.load_embedding_config()?;
        let digest = recorded.as_ref().and_then(|c| c.digest.as_deref()).unwrap_or("none");
        warn!(
            prior_config_changes = entries.len() - 1,
            config_id,
            provider,
            model,
            digest,
            "this database has had prior embedding config change(s). Some unstamped nodes may \
             hold vectors from an older config. Backfill would label them with the current \
             config, and `db reembed` would then skip them for good. If unsure, run `db reembed` \
             instead of backfill. It already picks up unstamped nodes.",
        );
    }

    // Unaudited: the only write is the `embedding_config_id` stamp, a key every write recomputes. A change to it never
    // changes what a fact says, and a fed entry would push this database's own config ID to a sync target whose
    // reembed would then skip those nodes.
    let stack = manager.build_unaudited_layer_stack()?;

    let mut total_stamped: u64 = 0;

    for layer_reg in &state.layers {
        let layer = match stack.get_layer(layer_reg.layer_id.as_str()) {
            Some(l) => l,
            None => continue,
        };

        // Find Memory nodes missing embedding_config_id.
        let result = layer.execute_query(
            "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n.embedding_config_id IS NULL RETURN n.canonical_id",
        )?;

        let cids: Vec<String> = result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(grafeo::Value::String(s)) => Some(s.to_string()),
                _ => None,
            })
            .collect();

        if cids.is_empty() {
            println!("Layer {}: 0 nodes to stamp", layer_reg.layer_id);
            continue;
        }

        if dry_run {
            println!(
                "Layer {}: {} node(s) would be stamped with config ID {config_id}",
                layer_reg.layer_id,
                cids.len(),
            );
            continue;
        }

        for cid in &cids {
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), grafeo::Value::String(cid.clone().into()));
            params.insert("config_id".to_owned(), grafeo::Value::Int64(config_id));
            layer.execute_query_with_params(
                "MATCH (n:Memory WHERE n.canonical_id = $cid) SET n.embedding_config_id = $config_id",
                params,
            )?;
        }

        let count = cids.len() as u64;
        total_stamped += count;
        println!(
            "Layer {}: stamped {count} node(s) with config ID {config_id}",
            layer_reg.layer_id,
        );
    }

    if dry_run {
        println!("\nDry run complete. No nodes were modified.");
    } else {
        println!("\nBackfill complete: stamped {total_stamped} node(s) across all layers.");
    }

    Ok(())
}

/// The embedding setup of a local database: the recorded config and a provider built from it.
pub(crate) struct LocalEmbedding {
    pub(crate) config_id: i64,
    pub(crate) config: elastane_core::EmbeddingConfig,
    pub(crate) provider: std::sync::Arc<dyn elastane_inference::EmbeddingProvider>,
}

/// Builds the embedding provider of a local database, for the commands that embed on their own (`db reembed` and
/// `db gc lineage-embedding`).
///
/// Fails loudly, naming `db embedding`, when no config is set. The config id names the vector space, so embedding
/// through an artifact that no longer matches the recorded digest would write a false record. The check runs on a dry
/// run too, which builds the same provider. It is a no-op without a digest.
pub(crate) fn open_local_embedding(
    registry: &elastane_core::LayerRegistry,
    runtime: &tokio::runtime::Runtime,
) -> CliResult<LocalEmbedding> {
    let config_id = registry
        .current_embedding_config_id()?
        .ok_or_else(|| CliError::Validation {
            reason: "no embedding config set for this database; run `db embedding` first".to_string(),
        })?;

    let config = registry.load_embedding_config()?.ok_or_else(|| CliError::Validation {
        reason: "embedding config missing despite a config ID; database is inconsistent".to_string(),
    })?;

    runtime
        .block_on(serve::verify_embedding_artifact(registry))
        .map_err(|reason| CliError::Validation { reason })?;

    let provider = runtime
        .block_on(serve::build_embedding_provider(registry))
        .map_err(|reason| CliError::Validation { reason })?
        .ok_or_else(|| CliError::Validation {
            reason: "embedding provider unavailable".to_string(),
        })?;

    Ok(LocalEmbedding {
        config_id,
        config,
        provider,
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_db_reembed(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    rebuild_index: bool,
    dry_run: bool,
    force: bool,
    json: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;

    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;
    let LocalEmbedding {
        config_id: target_config_id,
        config: current_config,
        provider,
    } = open_local_embedding(registry, &runtime)?;

    // Unaudited: reembed writes only vectors and their `embedding_config_id`. Vector values and that key are exempt,
    // since a fed entry would push this database's vectors and config ID to a sync target that holds another model's.
    let stack = manager.build_unaudited_layer_stack()?;

    let targets: Vec<&LayerRegistration> = if let Some(id) = layer_filter {
        let reg = state
            .layers
            .iter()
            .find(|l| l.layer_id.as_str() == id)
            .ok_or_else(|| CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            })?;
        vec![reg]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        state.layers.iter().collect()
    };

    let sync_rules = load_sync_rules_best_effort();

    // Pass 1: collect sync-source warnings for each accessible target layer.
    // Inaccessible layers are skipped here and again in pass 2 (with the same
    // stderr message).
    let mut all_warnings: Vec<sync_check::SourceWarning> = Vec::new();
    for layer_reg in &targets {
        if stack.get_layer(layer_reg.layer_id.as_str()).is_none() {
            continue;
        }
        let warnings = sync_check::check_sync_sources_for_layer(
            &sync_rules,
            &db_dir,
            &layer_reg.layer_id,
            &current_config,
            &stack,
            registry,
        )?;
        all_warnings.extend(warnings);
    }

    if !all_warnings.is_empty() {
        let overridden = !dry_run && force;
        for w in &all_warnings {
            warn!(
                layer_id = %w.target_layer,
                overridden_by_force = overridden,
                "{}",
                w.render(),
            );
        }
        if !dry_run && !force {
            return Err(sync_check::warnings_to_validation_error(&all_warnings));
        }
    }

    let cfg = elastane_engine::reembed::ReembedConfig {
        target_config_id,
        rebuild_index,
        dry_run,
    };

    let mut total_pending: u64 = 0;
    let mut total_migrated: u64 = 0;
    let mut layers_processed: u64 = 0;

    #[derive(Serialize)]
    struct ReembedLayerOutput {
        layer_id: String,
        nodes_pending: u64,
        nodes_migrated: u64,
        nodes_skipped: u64,
        retired_cleared: u64,
        dimension_change: bool,
        index_rebuilt: bool,
    }
    let mut layers_json: Vec<ReembedLayerOutput> = Vec::new();

    for layer_reg in targets {
        let layer = match stack.get_layer(layer_reg.layer_id.as_str()) {
            Some(l) => l,
            None => {
                warn!(layer_id = %layer_reg.layer_id, "skipped: layer not accessible");
                continue;
            }
        };

        let result = runtime.block_on(elastane_engine::reembed::reembed_layer(
            layer,
            provider.as_ref(),
            &cfg,
            None,
        ))?;

        layers_processed += 1;
        total_pending += result.nodes_pending;
        total_migrated += result.nodes_migrated;

        if json {
            layers_json.push(ReembedLayerOutput {
                layer_id: layer_reg.layer_id.as_str().to_owned(),
                nodes_pending: result.nodes_pending,
                nodes_migrated: result.nodes_migrated,
                nodes_skipped: result.nodes_skipped,
                retired_cleared: result.retired_cleared,
                dimension_change: result.dimension_change,
                index_rebuilt: result.index_rebuilt,
            });
        } else if dry_run {
            println!(
                "Layer {}: {} node(s) would be reembedded, {} already at config ID {target_config_id}",
                layer_reg.layer_id, result.nodes_pending, result.nodes_skipped,
            );
            if result.retired_cleared > 0 {
                println!(
                    "  {} retired node(s) would have their stale vector cleared",
                    result.retired_cleared
                );
            }
            if result.dimension_change {
                println!("  (dimension change detected)");
            }
        } else {
            print!(
                "Layer {}: reembedded {} node(s), {} already at config ID {target_config_id}",
                layer_reg.layer_id, result.nodes_migrated, result.nodes_skipped,
            );
            if result.retired_cleared > 0 {
                print!(", cleared {} retired node(s)", result.retired_cleared);
            }
            if result.dimension_change {
                print!(" [dimension change → index rebuilt]");
            } else if result.index_rebuilt {
                print!(" [index rebuilt]");
            }
            println!();
        }
    }

    if json {
        #[derive(Serialize)]
        struct ReembedOutput {
            dry_run: bool,
            target_config_id: i64,
            layers_processed: u64,
            total_pending: u64,
            total_migrated: u64,
            layers: Vec<ReembedLayerOutput>,
        }
        let output = ReembedOutput {
            dry_run,
            target_config_id,
            layers_processed,
            total_pending,
            total_migrated,
            layers: layers_json,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize reembed report as JSON: {e}"),
            })?,
        );
    } else if dry_run {
        println!("\nDry run complete. {total_pending} node(s) would be reembedded across {layers_processed} layer(s).");
    } else {
        println!("\nReembedding complete: {total_migrated} node(s) reembedded across {layers_processed} layer(s).");
    }

    Ok(())
}

/// Runs the entity-deduplication ladder over one or more layers, auto-merging
/// high-confidence duplicate entities and recording review-band pairs as
/// `POSSIBLE_DUPLICATE` edges. Local-only: it holds the exclusive advisory lock
/// for the full sweep, so it is never exposed over the network.
fn cmd_db_dedup(name: &str, layer_filter: Option<&str>, all_layers: bool, dry_run: bool, json: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;

    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;

    // The semantic tier embeds entities with the configured fact provider.
    let provider = runtime
        .block_on(serve::build_embedding_provider(registry))
        .map_err(|reason| CliError::Validation { reason })?
        .ok_or_else(|| CliError::Validation {
            reason: "embedding provider unavailable; run `db embedding` first".to_string(),
        })?;

    let mut stack = manager.build_layer_stack()?;

    let targets: Vec<&LayerRegistration> = if let Some(id) = layer_filter {
        let reg = state
            .layers
            .iter()
            .find(|l| l.layer_id.as_str() == id)
            .ok_or_else(|| CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            })?;
        vec![reg]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        state.layers.iter().collect()
    };

    let cfg = elastane_engine::DedupConfig {
        dry_run,
        ..Default::default()
    };

    let mut total_merges: u64 = 0;
    let mut total_reviews: u64 = 0;
    let mut layers_processed: u64 = 0;

    #[derive(Serialize)]
    struct DedupLayerOutput {
        layer_id: String,
        entities_embedded: u64,
        fuzzy_auto_merges: u64,
        fuzzy_reviews: u64,
        semantic_auto_merges: u64,
        semantic_reviews: u64,
        merges_planned: u64,
        merges_applied: u64,
        review_edges_planned: u64,
        review_edges_written: u64,
    }
    let mut layers_json: Vec<DedupLayerOutput> = Vec::new();

    for layer_reg in targets {
        if stack.get_layer(layer_reg.layer_id.as_str()).is_none() {
            warn!(layer_id = %layer_reg.layer_id, "skipped: layer not accessible");
            continue;
        }

        let result = runtime.block_on(elastane_engine::dedup_layer(
            &mut stack,
            layer_reg.layer_id.as_str(),
            provider.as_ref(),
            &cfg,
            None,
        ))?;

        layers_processed += 1;
        let merges = if dry_run {
            result.merges_planned
        } else {
            result.merges_applied
        };
        let reviews = if dry_run {
            result.review_edges_planned
        } else {
            result.review_edges_written
        };
        total_merges += merges;
        total_reviews += reviews;

        if json {
            layers_json.push(DedupLayerOutput {
                layer_id: layer_reg.layer_id.as_str().to_owned(),
                entities_embedded: result.entities_embedded,
                fuzzy_auto_merges: result.fuzzy_auto_merges,
                fuzzy_reviews: result.fuzzy_reviews,
                semantic_auto_merges: result.semantic_auto_merges,
                semantic_reviews: result.semantic_reviews,
                merges_planned: result.merges_planned,
                merges_applied: result.merges_applied,
                review_edges_planned: result.review_edges_planned,
                review_edges_written: result.review_edges_written,
            });
        } else if dry_run {
            println!(
                "Layer {}: would merge {} pair(s), flag {} for review ({} entities embedded)",
                layer_reg.layer_id, result.merges_planned, result.review_edges_planned, result.entities_embedded,
            );
        } else {
            println!(
                "Layer {}: merged {} pair(s), flagged {} for review ({} entities embedded)",
                layer_reg.layer_id, result.merges_applied, result.review_edges_written, result.entities_embedded,
            );
        }
    }

    if json {
        #[derive(Serialize)]
        struct DedupOutput {
            dry_run: bool,
            layers_processed: u64,
            total_merges: u64,
            total_reviews: u64,
            layers: Vec<DedupLayerOutput>,
        }
        let output = DedupOutput {
            dry_run,
            layers_processed,
            total_merges,
            total_reviews,
            layers: layers_json,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize dedup report as JSON: {e}"),
            })?,
        );
    } else if dry_run {
        println!(
            "\nDry run complete. Would merge {total_merges} pair(s) and flag {total_reviews} for review across {layers_processed} layer(s)."
        );
    } else {
        println!(
            "\nDeduplication complete: merged {total_merges} pair(s), flagged {total_reviews} for review across {layers_processed} layer(s)."
        );
    }

    Ok(())
}

/// Runs the fact-resolution verifier over one or more layers: recalls semantic
/// duplicate-candidate pairs over the fact-retrieval embedding, then classifies
/// each with the LLM-as-judge verifier. Merge-eligible pairs are reported; the
/// `MERGED_FROM` merge is a separate step. Ambiguous and low-confidence pairs are
/// recorded as `POSSIBLE_DUPLICATE` review edges. Local-only: it holds the
/// exclusive advisory lock for the full sweep, so it is never network-exposed.
fn cmd_db_fact_dedup(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
    json: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;

    // Recall is bound to the active embedding config: cosine is only comparable
    // within one embedding space.
    let config_id = registry
        .current_embedding_config_id()?
        .ok_or_else(|| CliError::Validation {
            reason: "no embedding config set for this database; run `db embedding` first".to_string(),
        })?;

    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;

    // The verifier reuses the configured extraction provider. Building it is
    // async (the Bedrock arm loads the AWS credential chain), so it runs inside
    // the runtime that also drives the dedup sweep.
    let verifier = runtime
        .block_on(serve::build_fact_verifier(registry))
        .map_err(|reason| CliError::Validation { reason })?
        .ok_or_else(|| CliError::Validation {
            reason: "no extraction provider configured; the fact verifier requires one".to_string(),
        })?;

    let mut stack = manager.build_layer_stack()?;

    let targets: Vec<&LayerRegistration> = if let Some(id) = layer_filter {
        let reg = state
            .layers
            .iter()
            .find(|l| l.layer_id.as_str() == id)
            .ok_or_else(|| CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            })?;
        vec![reg]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        state.layers.iter().collect()
    };

    let dedup_cfg = elastane_engine::FactDedupConfig {
        recall: elastane_engine::FactRecallConfig::for_config(config_id),
        verify: elastane_engine::FactVerifyConfig {
            dry_run,
            ..Default::default()
        },
    };

    let mut total_merge_eligible: u64 = 0;
    let mut total_merges_performed: u64 = 0;
    let mut total_merges_skipped: u64 = 0;
    let mut total_reviews: u64 = 0;
    let mut layers_processed: u64 = 0;

    #[derive(Serialize)]
    struct FactDedupLayerOutput {
        layer_id: String,
        facts_scanned: u64,
        candidates: u64,
        candidates_verified: u64,
        same: u64,
        contradiction: u64,
        unrelated: u64,
        ambiguous: u64,
        merge_eligible: u64,
        merges_performed: u64,
        merges_skipped: u64,
        mentions_reanchored: u64,
        review_edges_planned: u64,
        review_edges_written: u64,
    }
    let mut layers_json: Vec<FactDedupLayerOutput> = Vec::new();

    for layer_reg in targets {
        let layer_id = layer_reg.layer_id.as_str();
        if stack.get_layer(layer_id).is_none() {
            warn!(layer_id = %layer_id, "skipped: layer not accessible");
            continue;
        }

        let result = runtime.block_on(elastane_engine::fact_dedup_layer(
            &mut stack,
            layer_id,
            verifier.as_ref(),
            &dedup_cfg,
        ))?;

        layers_processed += 1;
        total_merge_eligible += result.merge_eligible;
        let reviews = if dry_run {
            result.review_edges_planned
        } else {
            result.review_edges_written
        };
        total_reviews += reviews;
        total_merges_performed += result.merges_applied;
        total_merges_skipped += result.merges_skipped;

        if json {
            layers_json.push(FactDedupLayerOutput {
                layer_id: layer_id.to_owned(),
                facts_scanned: result.facts_scanned,
                candidates: result.candidates,
                candidates_verified: result.candidates_verified,
                same: result.same,
                contradiction: result.contradiction,
                unrelated: result.unrelated,
                ambiguous: result.ambiguous,
                merge_eligible: result.merge_eligible,
                merges_performed: result.merges_applied,
                merges_skipped: result.merges_skipped,
                mentions_reanchored: result.mentions_reanchored,
                review_edges_planned: result.review_edges_planned,
                review_edges_written: result.review_edges_written,
            });
        } else if dry_run {
            println!(
                "Layer {layer_id}: {} merge-eligible (would merge), would flag {reviews} for review ({} candidate(s) over {} fact(s))",
                result.merge_eligible, result.candidates, result.facts_scanned,
            );
        } else {
            let skipped_note = if result.merges_skipped > 0 {
                format!(", {} skipped (endpoint already merged)", result.merges_skipped)
            } else {
                String::new()
            };
            println!(
                "Layer {layer_id}: merged {}{skipped_note}, flagged {reviews} for review ({} candidate(s) over {} fact(s))",
                result.merges_applied, result.candidates, result.facts_scanned,
            );
        }
    }

    if json {
        #[derive(Serialize)]
        struct FactDedupOutput {
            dry_run: bool,
            layers_processed: u64,
            total_merge_eligible: u64,
            total_merges_performed: u64,
            total_merges_skipped: u64,
            total_reviews: u64,
            layers: Vec<FactDedupLayerOutput>,
        }
        let output = FactDedupOutput {
            dry_run,
            layers_processed,
            total_merge_eligible,
            total_merges_performed,
            total_merges_skipped,
            total_reviews,
            layers: layers_json,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize fact-dedup report as JSON: {e}"),
            })?,
        );
    } else if dry_run {
        println!(
            "\nDry run complete. {total_merge_eligible} merge-eligible pair(s) (none merged); would flag {total_reviews} for review across {layers_processed} layer(s)."
        );
    } else {
        let skipped_note = if total_merges_skipped > 0 {
            format!(" ({total_merges_skipped} skipped)")
        } else {
            String::new()
        };
        println!(
            "\nFact resolution complete: merged {total_merges_performed} pair(s){skipped_note}, flagged {total_reviews} for review across {layers_processed} layer(s)."
        );
    }

    Ok(())
}

fn cmd_db_fact_duplicates(name: &str, layer: &str, json: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    if !state.layers.iter().any(|l| l.layer_id.as_str() == layer) {
        return Err(CliError::Validation {
            reason: format!("layer `{layer}` not found in database `{name}`"),
        });
    }

    let stack = manager.build_layer_stack()?;
    let pairs = elastane_engine::list_fact_duplicates(&stack, layer)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&pairs).map_err(|e| CliError::Server {
                reason: format!("failed to serialize fact duplicates as JSON: {e}"),
            })?,
        );
    } else {
        println!("possible duplicate facts in `{layer}`:");
        if pairs.is_empty() {
            println!("  (none)");
        }
        for pair in &pairs {
            println!(
                "  {high}  score={score:.3} method={method}",
                high = pair.high_canonical_id,
                score = pair.score,
                method = pair.method,
            );
            println!("    high: {}", truncate_body(&pair.high_body));
            println!("    low:  {}", truncate_body(&pair.low_body));
        }
    }

    Ok(())
}

fn cmd_db_fact_reinforcement(name: &str, layer: &str, canonical_id: &str, json: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    if !state.layers.iter().any(|l| l.layer_id.as_str() == layer) {
        return Err(CliError::Validation {
            reason: format!("layer `{layer}` not found in database `{name}`"),
        });
    }

    let stack = manager.build_layer_stack()?;
    let reinforcement = elastane_engine::fact_reinforcement(&stack, layer, canonical_id)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&reinforcement).map_err(|e| CliError::Server {
                reason: format!("failed to serialize fact reinforcement as JSON: {e}"),
            })?,
        );
    } else {
        println!(
            "fact `{cid}` in `{layer}`: count={count}",
            cid = reinforcement.canonical_id,
            count = reinforcement.count,
        );
        for member in &reinforcement.members {
            println!("  {}", member.canonical_id);
            println!("    body: {}", truncate_body(&member.body));
            if let Some(run) = &member.produced_by_run {
                println!("    run:  {run}");
            }
        }
    }

    Ok(())
}

/// Trims a fact body to a single readable line for the duplicates report.
fn truncate_body(body: &str) -> String {
    const MAX: usize = 80;
    let one_line = body.replace('\n', " ");
    if one_line.chars().count() > MAX {
        let truncated: String = one_line.chars().take(MAX).collect();
        format!("{truncated}…")
    } else {
        one_line
    }
}

/// Loads sync rules from the default config path. Missing or malformed
/// configs are treated as "no rules" so the reembed tool stays usable on
/// systems without sync configured.
fn load_sync_rules_best_effort() -> Vec<SyncRule> {
    let path = default_sync_config_path();
    if !path.exists() {
        return Vec::new();
    }
    match load_sync_rules(&path) {
        Ok(rules) => rules,
        Err(e) => {
            warn!(
                path = %path.display(),
                error = %e,
                "could not load sync rules; skipping sync source verification",
            );
            Vec::new()
        }
    }
}

fn open_db_with_context(name: &str) -> CliResult<(LayerStack, RegistryState)> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;
    let mut stack = manager.build_layer_stack()?;
    let tree = ContextTree::build(&state.layers, &state.hierarchy)?;
    stack.set_context_tree(tree);
    Ok((stack, state))
}

/// Maps an engine error from a manual materialization command to a CLI error.
///
/// A page-owned ID gets the engine's own message, which says what to do instead.
fn map_materialize_error(e: elastane_engine::Error) -> CliError {
    match e {
        elastane_engine::Error::PageOwnedId { .. } => CliError::Materialize { reason: e.to_string() },
        other => other.into(),
    }
}

fn cmd_materialize_status(name: &str, canonical_id: &str, trigger_layer: &str) -> CliResult<()> {
    let (stack, _state) = open_db_with_context(name)?;
    let report = stack
        .report_conflicts_in_context_for_tier(canonical_id, trigger_layer)
        .map_err(map_materialize_error)?;

    let tree = stack.context_tree().ok_or_else(|| CliError::Materialize {
        reason: "context tree not configured".to_owned(),
    })?;
    let trigger_lid = elastane_core::LayerId::new(trigger_layer)?;
    let tier = tree.tier_of(&trigger_lid)?;

    println!("Canonical ID:  {}", report.canonical_id);
    println!("Trigger layer: {}", trigger_layer);
    println!("Tier:          {}", tier);
    println!(
        "Quorum config: k={}, min_layers={}",
        report.config.quorum_k, report.config.min_layers,
    );
    println!("Candidates:    {}", report.total_layers);

    if report.groups.is_empty() {
        println!("\nNo candidates found.");
        return Ok(());
    }

    println!("\nAgreement groups:");
    for group in &report.groups {
        let layers_str: Vec<&str> = group.layers.iter().map(|l| l.as_str()).collect();
        let winner_tag = if group.is_winner { " [WINNER]" } else { "" };
        let quorum_tag = if group.is_winner && report.quorum_met {
            " -- quorum MET"
        } else {
            ""
        };
        println!(
            "  \"{}\"{} ({} layer{}): {}{}",
            group.label,
            winner_tag,
            group.layer_count,
            if group.layer_count == 1 { "" } else { "s" },
            layers_str.join(", "),
            quorum_tag,
        );
    }

    if report.quorum_met {
        match stack.resolve_materialization_target(canonical_id, &report.decision.agreeing_layers) {
            Ok(target) => println!("\nTarget layer:  {}", target),
            Err(e) => println!("\nTarget layer:  (cannot resolve: {})", e),
        }
    } else {
        println!("\nQuorum not met. No materialization target.");
    }

    Ok(())
}

fn cmd_materialize_dry_run(name: &str, canonical_id: &str, trigger_layer: &str) -> CliResult<()> {
    let (stack, state) = open_db_with_context(name)?;
    let decision = stack
        .evaluate_consensus_in_context_for_tier(canonical_id, trigger_layer)
        .map_err(map_materialize_error)?;

    let tree = stack.context_tree().ok_or_else(|| CliError::Materialize {
        reason: "context tree not configured".to_owned(),
    })?;
    let trigger_lid = elastane_core::LayerId::new(trigger_layer)?;
    let tier = tree.tier_of(&trigger_lid)?;
    let tier_config = state.tier_configs.get(tier);

    println!("Canonical ID:  {}", decision.canonical_id);
    println!("Trigger layer: {}", trigger_layer);
    println!("Tier:          {}", tier);

    if decision.quorum_met {
        println!(
            "Quorum:        MET ({}/{} agree, k={})",
            decision.agreeing_layers.len(),
            decision.total_layers,
            decision.quorum_k,
        );
    } else {
        println!(
            "Quorum:        NOT MET ({}/{} agree, k={})",
            decision.agreeing_layers.len(),
            decision.total_layers,
            decision.quorum_k,
        );
    }

    if !decision.agreeing_layers.is_empty() {
        let layers: Vec<&str> = decision.agreeing_layers.iter().map(|l| l.as_str()).collect();
        println!("Agreeing:      {}", layers.join(", "));
    }
    if !decision.dissenting_layers.is_empty() {
        let layers: Vec<&str> = decision.dissenting_layers.iter().map(|l| l.as_str()).collect();
        println!("Dissenting:    {}", layers.join(", "));
    }

    if decision.quorum_met {
        match stack.resolve_materialization_target(canonical_id, &decision.agreeing_layers) {
            Ok(target) => {
                let strategy = match tier_config.materialization_strategy {
                    elastane_core::MaterializationStrategy::CopyWinner => "copy-winner",
                    elastane_core::MaterializationStrategy::LlmSynthesis => "llm-synthesis",
                };
                println!("Would materialize to: {} ({})", target, strategy);
            }
            Err(e) => println!("Cannot resolve target: {}", e),
        }
    }

    Ok(())
}

fn cmd_materialize_trigger(name: &str, canonical_id: &str, trigger_layer: &str, actor: &str) -> CliResult<()> {
    let (mut stack, _state) = open_db_with_context(name)?;

    match stack.materialize_by_consensus(canonical_id, trigger_layer, actor, None) {
        Ok(Some(result)) => {
            println!("Materialized {}", canonical_id);
            for (i, (decision, import)) in result.tiers.iter().enumerate() {
                let target = stack
                    .resolve_materialization_target(canonical_id, &decision.agreeing_layers)
                    .map(|t| t.to_string())
                    .unwrap_or_else(|_| "(unknown)".to_owned());
                println!(
                    "  Tier {}: {} (imported 1 node, {} edge{})",
                    i + 1,
                    target,
                    import.edges_imported,
                    if import.edges_imported == 1 { "" } else { "s" },
                );
                if import.discarded_commit_sources > 0 {
                    println!(
                        "    {} commit copy(ies) arrived with a source their own repository and SHA do not give, and \
                         the target did not keep it.",
                        import.discarded_commit_sources
                    );
                }
            }
            Ok(())
        }
        Ok(None) => {
            println!(
                "Quorum not met for {} in context of layer {}. No materialization performed.",
                canonical_id, trigger_layer
            );
            Ok(())
        }
        Err(elastane_engine::Error::SynthesizerRequired) => Err(CliError::Materialize {
            reason: "tier is configured for LLM synthesis, which requires a running server. \
                         Reconfigure the tier to use copy-winner or use the server API."
                .to_owned(),
        }),
        Err(e) => Err(map_materialize_error(e)),
    }
}

fn cmd_materialize_page_copies(name: &str, layer_filter: Option<&str>, all_layers: bool, json: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);

    let manager = transport::open_existing(&db_dir)?;
    let state = registry_state_from_manager(&manager, &db_dir)?;

    let layer_ids: Vec<String> = if let Some(id) = layer_filter {
        if !state.layers.iter().any(|l| l.layer_id.as_str() == id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        vec![id.to_owned()]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        state.layers.iter().map(|l| l.layer_id.as_str().to_owned()).collect()
    };

    let stack = manager.build_layer_stack()?;
    let timeline = manager.existing_timeline()?;
    let copies = elastane_engine::list_page_copies(&stack, timeline.as_deref(), &layer_ids)?;

    println!("{}", format_page_copies(&copies, json)?);
    Ok(())
}

fn format_page_copies(copies: &[elastane_engine::PageCopy], json: bool) -> CliResult<String> {
    if json {
        return serde_json::to_string_pretty(copies).map_err(|e| CliError::Server {
            reason: format!("failed to serialize page copies as JSON: {e}"),
        });
    }
    let mut out = String::from("materialized copies under page-owned IDs:");
    if copies.is_empty() {
        out.push_str("\n  (none)");
    }
    for copy in copies {
        let from = copy.materialized_from.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "\n  {layer}  {id}  found-by={signals} materialized-from={from}",
            layer = copy.layer,
            id = copy.canonical_id,
            signals = copy.signals.join("+"),
        ));
    }
    Ok(out)
}

fn cmd_migrate(db_dir: &Path, plan_path: Option<&Path>, apply: bool, list: bool) -> CliResult<()> {
    let manager = transport::open_existing(db_dir)?;
    let state = registry_state_from_manager(&manager, db_dir)?;

    let legacy_tier = TierName::new("legacy").map_err(|e| CliError::Validation { reason: e.to_string() })?;

    let legacy_layers: Vec<&LayerRegistration> =
        state.layers.iter().filter(|layer| layer.tier == legacy_tier).collect();

    if list {
        if legacy_layers.is_empty() {
            println!("No layers in the legacy tier.");
        } else {
            println!("Legacy layers ({}):", legacy_layers.len());
            for layer in &legacy_layers {
                println!(
                    "  {} (layer_id: {}, created: {})",
                    layer.name, layer.layer_id, layer.created_at
                );
            }
        }
        println!("\nCurrent hierarchy: {}", tier_names(&state.hierarchy).join(" > "));
        return Ok(());
    }

    let plan_path = plan_path.expect("plan is required when not using --list");
    let plan = load_migrate_plan(plan_path)?;
    let validated = validate_migrate_plan(&plan, &state, &legacy_tier)?;

    // Dropping the emptied legacy tier is part of the apply. Check it now so a
    // dry run shows the refusal and no layer moves first.
    let legacy_emptied = !state
        .layers
        .iter()
        .any(|layer| layer.tier == legacy_tier && !validated.iter().any(|a| a.layer_id == layer.layer_id));
    if legacy_emptied && state.hierarchy.contains(&legacy_tier) {
        let kept: Vec<TierName> = state.hierarchy.iter().filter(|t| **t != legacy_tier).cloned().collect();
        if !kept.is_empty() {
            ensure_routing_rules_survive(&manager, &TierHierarchy::new(kept)?)?;
        }
    }

    print_migrate_report(&validated, &state.hierarchy, apply);
    if !apply {
        println!("Dry run only. Re-run with --apply to execute this migration.");
        return Ok(());
    }

    let registry = manager.registry().expect("manager opened with registry");

    for action in &validated {
        registry.update_layer_registration(&action.layer_id, &action.new_tier, action.new_parent_layer_id.as_ref())?;
    }

    // If no legacy layers remain, remove the legacy tier from the hierarchy.
    let remaining_legacy: Vec<_> = state
        .layers
        .iter()
        .filter(|layer| layer.tier == legacy_tier)
        .filter(|layer| !validated.iter().any(|a| a.layer_id == layer.layer_id))
        .collect();

    if remaining_legacy.is_empty() && state.hierarchy.contains(&legacy_tier) {
        let new_tiers: Vec<TierName> = state.hierarchy.iter().filter(|t| **t != legacy_tier).cloned().collect();
        if !new_tiers.is_empty() {
            let new_hierarchy = TierHierarchy::new(new_tiers)?;
            let mut new_configs = TierConfigMap::new();
            for tier in new_hierarchy.iter() {
                new_configs.insert(tier.clone(), state.tier_configs.get(tier));
            }
            registry.replace_hierarchy(&new_hierarchy, &new_configs)?;
            println!("Removed empty legacy tier from hierarchy.");
        }
    }

    println!(
        "Migration applied successfully. {} layer(s) reclassified.",
        validated.len()
    );
    Ok(())
}

fn load_migrate_plan(plan_path: &Path) -> CliResult<MigratePlan> {
    let content = fs::read_to_string(plan_path).map_err(|e| CliError::PlanRead {
        path: plan_path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: MigratePlanFile = toml::from_str(&content).map_err(|e| CliError::PlanParse {
        path: plan_path.display().to_string(),
        reason: e.to_string(),
    })?;

    let mut actions = Vec::with_capacity(raw.actions.len());
    for action in raw.actions {
        let layer_id = LayerId::new(action.layer_id)?;
        let new_tier = TierName::new(action.new_tier)?;
        let new_parent_layer_id = action.new_parent_layer_id.map(LayerId::new).transpose()?;

        actions.push(MigrateAction {
            layer_id,
            new_tier,
            new_parent_layer_id,
        });
    }

    Ok(MigratePlan { actions })
}

fn validate_migrate_plan(
    plan: &MigratePlan,
    state: &RegistryState,
    legacy_tier: &TierName,
) -> CliResult<Vec<ValidatedMigrateAction>> {
    if !state.hierarchy.contains(legacy_tier) {
        return Err(CliError::Validation {
            reason: "database hierarchy does not contain a `legacy` tier".to_string(),
        });
    }

    let layers_by_id: HashMap<&str, &LayerRegistration> = state
        .layers
        .iter()
        .map(|layer| (layer.layer_id.as_str(), layer))
        .collect();

    let mut seen_ids = HashSet::new();
    let mut validated = Vec::with_capacity(plan.actions.len());

    for action in &plan.actions {
        if !seen_ids.insert(action.layer_id.as_str().to_string()) {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` appears more than once in the migration plan",
                    action.layer_id
                ),
            });
        }

        let layer = layers_by_id
            .get(action.layer_id.as_str())
            .ok_or_else(|| CliError::Validation {
                reason: format!("layer `{}` is not registered in the registry", action.layer_id),
            })?;

        if layer.tier != *legacy_tier {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` is in tier `{}`, not `legacy` — use `migrate-tier` for non-legacy layers",
                    action.layer_id, layer.tier
                ),
            });
        }

        if !state.hierarchy.contains(&action.new_tier) {
            return Err(CliError::Validation {
                reason: format!(
                    "target tier `{}` for layer `{}` is not in the hierarchy",
                    action.new_tier, action.layer_id
                ),
            });
        }

        let target_priority = state.hierarchy.priority_of(&action.new_tier).unwrap();
        if target_priority.value() == 0 {
            if action.new_parent_layer_id.is_some() {
                return Err(CliError::Validation {
                    reason: format!(
                        "layer `{}` targets root tier `{}` and must not specify a parent",
                        action.layer_id, action.new_tier
                    ),
                });
            }
        } else {
            let parent_id = action
                .new_parent_layer_id
                .as_ref()
                .ok_or_else(|| CliError::Validation {
                    reason: format!(
                        "layer `{}` targets non-root tier `{}` and must specify `new_parent_layer_id`",
                        action.layer_id, action.new_tier
                    ),
                })?;

            let parent = layers_by_id
                .get(parent_id.as_str())
                .ok_or_else(|| CliError::Validation {
                    reason: format!(
                        "layer `{}` references parent `{}` which does not exist",
                        action.layer_id, parent_id
                    ),
                })?;

            let parent_priority = state
                .hierarchy
                .priority_of(&parent.tier)
                .ok_or_else(|| CliError::Validation {
                    reason: format!(
                        "parent layer `{}` is in tier `{}` which is not in the hierarchy",
                        parent_id, parent.tier
                    ),
                })?;

            if parent_priority.value() != target_priority.value() - 1 {
                return Err(CliError::Validation {
                    reason: format!(
                        "layer `{}` targets tier `{}` (priority {}) but parent `{}` is in tier `{}` (priority {}) — parent must be in the adjacent more-authoritative tier",
                        action.layer_id,
                        action.new_tier,
                        target_priority.value(),
                        parent_id,
                        parent.tier,
                        parent_priority.value()
                    ),
                });
            }
        }

        validated.push(ValidatedMigrateAction {
            layer_id: action.layer_id.clone(),
            layer_name: layer.name.clone(),
            current_tier: layer.tier.clone(),
            new_tier: action.new_tier.clone(),
            new_parent_layer_id: action.new_parent_layer_id.clone(),
        });
    }

    Ok(validated)
}

fn print_migrate_report(actions: &[ValidatedMigrateAction], hierarchy: &TierHierarchy, apply: bool) {
    println!(
        "{} legacy migration plan:",
        if apply { "Applying" } else { "Validated" }
    );
    println!("  Hierarchy: {}", tier_names(hierarchy).join(" > "));

    if actions.is_empty() {
        println!("  Actions: none");
        return;
    }

    println!("  Actions:");
    for action in actions {
        let parent = action
            .new_parent_layer_id
            .as_ref()
            .map(|id| id.as_str().to_string())
            .unwrap_or_else(|| "<none>".to_string());
        println!(
            "    move {} ({}) from {} to {} with parent {}",
            action.layer_name, action.layer_id, action.current_tier, action.new_tier, parent
        );
    }
}

/// Refuses a target hierarchy that drops a tier some routing rule targets,
/// naming the rule. The registry enforces the same rule when the hierarchy is
/// replaced, but by then layers have already moved.
fn ensure_routing_rules_survive(manager: &DatabaseManager, target: &TierHierarchy) -> CliResult<()> {
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let rules = registry.list_routing_rules()?;
    if let Some(rule) = elastane_core::first_rule_targeting_missing_tier(&rules, target.tiers()) {
        return Err(CliError::Validation {
            reason: format!(
                "{rule} targets tier `{}`, which the target hierarchy drops. Delete the rule first with \
                 `elastane route delete {}`",
                rule.target_tier, rule.position
            ),
        });
    }
    Ok(())
}

fn cmd_migrate_tier(db_dir: &Path, plan_path: &Path, apply: bool) -> CliResult<()> {
    let plan = load_plan(plan_path)?;
    let mut manager = transport::open_existing(db_dir)?;
    let state = registry_state_from_manager(&manager, db_dir)?;
    let validated = validate_migration(&plan, &state)?;
    // Visible in a dry run, before any layer moves.
    ensure_routing_rules_survive(&manager, &validated.target_hierarchy)?;

    print_migration_report(&validated, apply);
    if !apply {
        println!("Dry run only. Re-run with --apply to execute this migration.");
        return Ok(());
    }

    let deleted_files = apply_migration(&mut manager, &validated)?;
    drop(manager);
    delete_layer_files(db_dir, &deleted_files)?;

    println!("Migration applied successfully.");
    Ok(())
}

fn cmd_sync(options: &SyncOptions, json: bool, run: SyncRunOptions) -> CliResult<()> {
    let source_db_dir = &options.source_db_dir;
    let target_db_dir = &options.target_db_dir;
    let source_layer = options.source_layer.as_str();
    let target_layer = options.target_layer.as_str();
    let mode = options.mode;
    let report = sync_local_layers_with_options(options, run)?;
    let mode_str = match mode {
        SyncMode::Full => "full",
        SyncMode::Incremental => "incremental",
    };

    if json {
        #[derive(Serialize)]
        struct DroppedEdge<'a> {
            source: &'a str,
            target: &'a str,
        }

        #[derive(Serialize)]
        struct SyncOutput<'a> {
            source_db_dir: String,
            source_layer: &'a str,
            target_db_dir: String,
            target_layer: &'a str,
            mode: &'a str,
            scanned: usize,
            imported: usize,
            skipped: usize,
            overwritten: usize,
            deleted: usize,
            edges_imported: usize,
            dropped_edges: Vec<DroppedEdge<'a>>,
            /// Null when the target did not report the count, which is not the same as zero.
            discarded_commit_sources: Option<usize>,
            dry_run: bool,
            removal_cap: Option<usize>,
            exceeds_removal_cap: bool,
            removed_ids: &'a [String],
            imported_ids: &'a [String],
            overwritten_ids: &'a [String],
            edge_repairs: &'a [String],
            kept_removals: &'a [String],
            page_decrees_skipped: &'a [String],
            page_decrees_malformed: &'a [String],
        }

        let dropped_edges = report
            .dropped_edges
            .iter()
            .map(|(s, t)| DroppedEdge { source: s, target: t })
            .collect();
        let output = SyncOutput {
            source_db_dir: source_db_dir.display().to_string(),
            source_layer,
            target_db_dir: target_db_dir.display().to_string(),
            target_layer,
            mode: mode_str,
            scanned: report.scanned,
            imported: report.imported,
            skipped: report.skipped,
            overwritten: report.overwritten,
            deleted: report.deleted,
            edges_imported: report.edges_imported,
            dropped_edges,
            discarded_commit_sources: (!report.discarded_commit_sources_unreported)
                .then_some(report.discarded_commit_sources),
            dry_run: report.dry_run,
            removal_cap: report.removal_cap,
            exceeds_removal_cap: report.exceeds_removal_cap,
            removed_ids: &report.removed_ids,
            imported_ids: &report.imported_ids,
            overwritten_ids: &report.overwritten_ids,
            edge_repairs: &report.edge_repairs,
            kept_removals: &report.kept_removals,
            page_decrees_skipped: &report.page_decrees_skipped,
            page_decrees_malformed: &report.page_decrees_malformed,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&output).map_err(|e| CliError::Server {
                reason: format!("failed to serialize sync report as JSON: {e}"),
            })?,
        );
    } else {
        println!(
            "Synced layer `{}` from {} to layer `{}` in {} ({})",
            source_layer,
            source_db_dir.display(),
            target_layer,
            target_db_dir.display(),
            mode_str,
        );
        println!(
            "Scanned: {}, imported: {}, skipped: {}, overwritten: {}, deleted: {}, edges imported: {}, dropped edges: {}",
            report.scanned,
            report.imported,
            report.skipped,
            report.overwritten,
            report.deleted,
            report.edges_imported,
            report.dropped_edges.len()
        );
        print_sync_changes("", &report);
        print_discarded_commit_sources("", &report);
        print_page_decree_skips("", &report);
    }

    Ok(())
}

fn print_sync_changes(prefix: &str, report: &elastane_engine::SyncReport) {
    if report.exceeds_removal_cap {
        println!("{prefix}Removal cap exceeded: an applied run requires --force.");
    }
    if report.dry_run {
        println!("{prefix}Dry run: no sync changes applied.");
    }
    for (action, ids) in [
        ("import", &report.imported_ids),
        ("overwrite", &report.overwritten_ids),
        ("repair edges", &report.edge_repairs),
        ("remove", &report.removed_ids),
        ("kept removal candidate", &report.kept_removals),
    ] {
        for id in ids {
            println!("{prefix}{action}: {id}");
        }
    }
}

/// Says how many commit copies did not keep the source they arrived with. The target derives a commit's source from the
/// copy's own repository and SHA, so a carried value that disagrees is dropped or replaced.
fn print_discarded_commit_sources(prefix: &str, report: &elastane_engine::SyncReport) {
    if report.discarded_commit_sources_unreported {
        println!(
            "{prefix}Commit copies that arrived with a source the target did not keep: not reported. The target server \
             predates the count."
        );
    } else if report.discarded_commit_sources > 0 {
        println!(
            "{prefix}{} commit copy(ies) arrived with a source their own repository and SHA do not give, and the target did not keep it.",
            report.discarded_commit_sources
        );
    }
}

/// Names the page-owned nodes a sync run left alone because of their decree, and what to do about them.
fn print_page_decree_skips(prefix: &str, report: &elastane_engine::SyncReport) {
    if !report.page_decrees_skipped.is_empty() {
        println!(
            "{prefix}Skipped {} page-owned node(s) that hold a binding decree, and left the target copies as they are: {}",
            report.page_decrees_skipped.len(),
            report.page_decrees_skipped.join(", ")
        );
        println!("{prefix}To sync them: {}", elastane_engine::PAGE_DECREE_SKIP_REMEDY);
    }
    if !report.page_decrees_malformed.is_empty() {
        println!(
            "{prefix}Skipped {} page-owned node(s) whose decree cannot be read, and left the target copies as they are: {}",
            report.page_decrees_malformed.len(),
            report.page_decrees_malformed.join(", ")
        );
        println!(
            "{prefix}To sync them: {}",
            elastane_engine::PAGE_DECREE_MALFORMED_REMEDY
        );
    }
}

#[derive(Serialize)]
struct SyncRuleReport {
    rule_id: String,
    report: elastane_engine::SyncReport,
}

#[derive(Serialize)]
struct SyncRuleFailure {
    rule_id: String,
    error: String,
}

#[derive(Default, Serialize)]
struct SyncRuleBatch {
    reports: Vec<SyncRuleReport>,
    errors: Vec<SyncRuleFailure>,
}

fn cmd_sync_run_config(
    config_path: Option<&Path>,
    once: bool,
    full: bool,
    selected: &[String],
    json: bool,
    run: SyncRunOptions,
) -> CliResult<()> {
    let path = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_sync_config_path);
    let mut rules = load_sync_rules(&path)?;
    let unknown: Vec<_> = selected
        .iter()
        .filter(|id| !rules.iter().any(|rule| &rule.id == *id))
        .collect();
    if !unknown.is_empty() {
        return Err(CliError::Validation {
            reason: format!(
                "unknown sync rule(s) in `{}`: {}",
                path.display(),
                unknown.into_iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        });
    }
    if !selected.is_empty() {
        rules.retain(|rule| selected.contains(&rule.id));
    }
    let lock_directory = default_sync_config_path()
        .parent()
        .expect("default config path has a parent")
        .join("sync-locks");

    if !once && !full && !json {
        println!(
            "Running recurring sync with {} rule(s) from {}",
            rules.len(),
            path.display()
        );
    }
    loop {
        let batch = run_sync_rules_once(&rules, &path, &lock_directory, full, run.clone());
        print_sync_rule_batch(&batch, json)?;
        if once || full {
            return if batch.errors.is_empty() {
                Ok(())
            } else {
                Err(CliError::Validation {
                    reason: format!("{} sync rule(s) failed; see the rule errors above", batch.errors.len()),
                })
            };
        }
        thread::sleep(Duration::from_secs(60));
    }
}

fn print_sync_rule_batch(batch: &SyncRuleBatch, json: bool) -> CliResult<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string(batch).map_err(|e| CliError::Server {
                reason: format!("failed to serialize sync rule reports as JSON: {e}"),
            })?
        );
        return Ok(());
    }
    println!("Executed {} sync rule(s).", batch.reports.len());
    for result in &batch.reports {
        let report = &result.report;
        println!(
            "[{}] scanned: {}, imported: {}, skipped: {}, overwritten: {}, deleted: {}, edges imported: {}, dropped edges: {}",
            result.rule_id,
            report.scanned,
            report.imported,
            report.skipped,
            report.overwritten,
            report.deleted,
            report.edges_imported,
            report.dropped_edges.len()
        );
        print_sync_changes(&format!("[{}] ", result.rule_id), report);
        print_discarded_commit_sources(&format!("[{}] ", result.rule_id), report);
        print_page_decree_skips(&format!("[{}] ", result.rule_id), report);
    }
    Ok(())
}

fn run_sync_rules_once(
    rules: &[SyncRule],
    config_path: &Path,
    lock_directory: &Path,
    full: bool,
    run: SyncRunOptions,
) -> SyncRuleBatch {
    let now_ms = now_millis();
    let mut batch = SyncRuleBatch::default();

    for rule in rules {
        let result = (|| -> CliResult<Option<elastane_engine::SyncReport>> {
            let _lock = sync_config::lock_sync_rule(lock_directory, &rule.id)?;
            if !full && !sync_rule_is_due(rule, now_ms)? {
                return Ok(None);
            }
            let mut request = rule.sync_request()?;
            if full {
                request.mode = SyncMode::Full;
            }
            let mut run = run.clone();
            run.recovery_command = Some(format!(
                "elastane sync --run-config --config {} --full --rule {}",
                shell_quote(&config_path.display().to_string()),
                shell_quote(&rule.id)
            ));
            Ok(Some(sync_layers_with_options(&request, run)?))
        })();

        match result {
            Ok(Some(report)) => batch.reports.push(SyncRuleReport {
                rule_id: rule.id.clone(),
                report,
            }),
            Ok(None) => {}
            Err(error) => {
                let message = format!(
                    "{error}. Check this rule's source, target and credentials in `{}`, then retry it with elastane sync --run-config --config {} --full --rule {}",
                    config_path.display(),
                    shell_quote(&config_path.display().to_string()),
                    shell_quote(&rule.id)
                );
                error!(rule_id = %rule.id, error = %message, "sync rule failed");
                batch.errors.push(SyncRuleFailure {
                    rule_id: rule.id.clone(),
                    error: message,
                });
            }
        }
    }
    batch
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn sync_rule_is_due(rule: &SyncRule, now_ms: i64) -> CliResult<bool> {
    let request = rule.sync_request()?;
    let cursor = lookup_rule_sync_cursor(
        &request.source,
        &rule.source_layer,
        &request.target,
        &rule.target_layer,
        Some(&rule.id),
    )?;

    let Some(cursor) = cursor else {
        return Ok(true);
    };

    let elapsed_ms = now_ms.saturating_sub(cursor.updated_at_ms) as u64;
    Ok(elapsed_ms >= rule.schedule.interval().as_millis() as u64)
}

fn cmd_connect(project: Option<&Path>) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;
    runtime
        .block_on(connect::run_connect(project))
        .map_err(|e| CliError::Server { reason: e.to_string() })
}

/// Dispatch a `ingest-wiki` invocation to an in-tree connector or the
/// `--from-json` hatch, requiring exactly one of the two.
fn cmd_ingest_wiki(
    #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))] connector: Option<WikiConnector>,
    from_json: Option<String>,
    instance: Option<String>,
    target_tier: Option<String>,
    json: bool,
) -> CliResult<()> {
    #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
    if let Some(connector) = connector {
        if from_json.is_some() {
            return Err(CliError::IngestWiki {
                reason: "pass either a connector subcommand or --from-json, not both".to_string(),
            });
        }
        return match connector {
            // `bulk` is the default and is implied by `!catch_up`, so it carries no
            // value of its own beyond satisfying the required-mode flag pair.
            #[cfg(feature = "connector-mediawiki")]
            WikiConnector::Mediawiki {
                bulk: _,
                catch_up,
                dry_run,
                stale_report,
                source_base_url,
                source_collection,
                credential_env,
                instance,
                target_tier,
                json,
            } => cmd_ingest_wiki_mediawiki(MediawikiRun {
                catch_up,
                dry_run,
                stale_report,
                source_base_url,
                source_collection,
                credential_env,
                instance,
                target_tier,
                json,
            }),
            #[cfg(feature = "connector-confluence")]
            WikiConnector::Confluence {
                bulk: _,
                catch_up,
                dry_run,
                stale_report,
                source_base_url,
                source_collection,
                credential_env,
                email,
                instance,
                target_tier,
                json,
            } => cmd_ingest_wiki_confluence(ConfluenceRun {
                catch_up,
                dry_run,
                stale_report,
                source_base_url,
                source_collection,
                credential_env,
                email,
                instance,
                target_tier,
                json,
            }),
        };
    }

    let from_json = from_json.ok_or_else(|| CliError::IngestWiki {
        reason: "provide a connector subcommand (e.g. `mediawiki`) or --from-json".to_string(),
    })?;
    cmd_ingest_wiki_from_json(&from_json, instance.as_deref(), target_tier, json)
}

/// Resolved arguments for one MediaWiki connector run.
#[cfg(feature = "connector-mediawiki")]
struct MediawikiRun {
    catch_up: bool,
    dry_run: bool,
    stale_report: bool,
    source_base_url: Option<String>,
    source_collection: Option<String>,
    credential_env: Option<String>,
    instance: Option<String>,
    target_tier: Option<String>,
    json: bool,
}

/// Run the MediaWiki connector: list every page, send that listing to the
/// server, decide which pages to fetch (all of them for bulk, or the new and
/// changed ones for catch-up against XDG sync state), fetch and persist them
/// through the shared ingestion service, then record the refreshed sync state.
///
/// Sync state lives under the per-instance XDG cache directory and is written
/// only after a successful ingest, so a connector failure never corrupts it. A
/// wiped cache makes the next run fetch every page again, which the
/// deterministic page-ID identity keeps idempotent. The listing is whole either
/// way.
#[cfg(feature = "connector-mediawiki")]
fn cmd_ingest_wiki_mediawiki(run: MediawikiRun) -> CliResult<()> {
    use crate::connectors::Connector;
    use crate::connectors::runner::SyncMode;

    let config_path = Path::new(".elastane.toml");
    let overrides = connector_config::ConnectorOverrides {
        source_base_url: run.source_base_url,
        source_collection: run.source_collection,
        instance: run.instance,
        credential_env: run.credential_env,
        // The MediaWiki connector does not use a paired account email.
        email: None,
    };
    let cfg = connector_config::ConnectorConfig::resolve(overrides, config_path)?;
    let connector = connectors::mediawiki::MediaWikiConnector::from_config(&cfg)?;

    // Resolve the target instance once so the state path and the persistence
    // step key off the same string.
    let instance_str = match cfg.instance.as_deref() {
        Some(inst) => inst.to_string(),
        None => transport::resolve_instance(Some(config_path))?,
    };

    let mode = if run.catch_up {
        SyncMode::CatchUp
    } else {
        SyncMode::Bulk
    };

    let state_dir = instance::ensure_remote_state_dir(&instance_str).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to prepare connector state cache: {e}"),
    })?;
    let collection = cfg.source_collection.clone().unwrap_or_default();
    let state_path = state_dir.join(connectors::state::connector_state_filename(
        connector.source_system(),
        &collection,
    ));

    if run.stale_report {
        // Always the last recorded cursor (never the empty bulk baseline) diffed
        // against a fresh, complete listing — reports pages gone from the
        // source without ingesting or touching sync state.
        let prev_state = connectors::state::load_connector_state(&state_path);
        let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestWiki {
            reason: format!("failed to create tokio runtime: {e}"),
        })?;
        let summaries = runtime.block_on(connectors::runner::list_all_summaries(&connector))?;
        drop(runtime);
        let stale = connectors::runner::stale_pages(&prev_state, &summaries);
        return connectors::runner::report_stale(&stale, prev_state.pages.len(), run.json);
    }

    let prev_state = match mode {
        SyncMode::CatchUp => connectors::state::load_connector_state(&state_path),
        SyncMode::Bulk => connectors::state::ConnectorState::default(),
    };

    // Open the run before the source is listed. The pre-flight call tells the run whether the target writes
    // coordinates, which decides what it fetches, and a target that takes listings stamps the run's start now, so a
    // page written after this moment is newer than the listing.
    let route_flags = ingest_route::RouteFlags {
        branch: None,
        target_tier: run.target_tier,
    };
    let argv_subset = vec![
        "ingest-wiki".to_string(),
        "mediawiki".to_string(),
        if run.catch_up { "--catch-up" } else { "--bulk" }.to_string(),
    ];
    let purpose = if run.dry_run {
        connectors::runner::RunPurpose::DryRun
    } else {
        connectors::runner::RunPurpose::Listed
    };
    let mut target_run = connectors::runner::ConnectorRun::begin(
        Some(&instance_str),
        config_path,
        &route_flags,
        argv_subset,
        run.json,
        purpose,
    )?;

    // List (cheap) and plan on a fetch runtime; the persistence core makes its own
    // runtime, so this one must be dropped before persisting. A listing whose end
    // is ambiguous fails here, so a short listing is never taken for the whole source.
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestWiki {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    let summaries = runtime.block_on(connectors::runner::list_all_summaries(&connector))?;
    // A state older than the current coordinate version is a reason to fetch every page only when the target will
    // write the coordinates. A state that is current needs no answer.
    let records_coordinates =
        prev_state.schema_version >= elastane_core::COORDINATE_SCHEMA_VERSION || target_run.records_coordinates();
    // MediaWiki lists its whole source every run, so the listing is complete and
    // the next state is rebuilt from it (a page gone from the source drops out).
    let (planned, mut next_state) =
        connectors::runner::plan_fetches(&summaries, mode, &prev_state, records_coordinates);
    let listing = connectors::runner::connector_listing(
        connector.source_system(),
        connector.source_collection(),
        connector.base_url(),
        &summaries,
    );

    if run.dry_run {
        drop(runtime);
        return connectors::runner::report_dry_run(&planned, summaries.len(), run.json);
    }

    if planned.is_empty() {
        drop(runtime);
        // Nothing changed, but the refreshed baseline (e.g. pages dropped at the
        // source) is still worth recording. So is the listing: a deletion usually
        // changes nothing the run would write.
        connectors::state::save_connector_state(&state_path, &next_state)?;
        if run.json {
            print_json_report(&serde_json::json!({
                "persisted": true,
                "documents": 0,
                "chunks": 0,
                "already_ingested": 0,
            }))?;
        } else {
            println!("No changed pages to ingest ({} listed).", summaries.len());
        }
        let report = target_run.finish(&listing)?;
        return connectors::runner::report_listing(&report, run.json);
    }

    let docs = runtime.block_on(connectors::runner::fetch_planned(&connector, &planned))?;
    drop(runtime);

    let wrote_coordinates = target_run.persist(&docs)?;

    // Every listed page was fetched when the state was older than the current coordinate version and the target was
    // known to write coordinates. Only then can the state claim the current version, and only if the ingest wrote them.
    if wrote_coordinates && records_coordinates {
        next_state.schema_version = elastane_core::COORDINATE_SCHEMA_VERSION;
    }
    // Persist sync state only after the ingest succeeded.
    connectors::state::save_connector_state(&state_path, &next_state)?;
    let report = target_run.finish(&listing)?;
    connectors::runner::report_listing(&report, run.json)
}

/// Resolved arguments for one Confluence connector run.
#[cfg(feature = "connector-confluence")]
struct ConfluenceRun {
    catch_up: bool,
    dry_run: bool,
    stale_report: bool,
    source_base_url: Option<String>,
    source_collection: Option<String>,
    credential_env: Option<String>,
    email: Option<String>,
    instance: Option<String>,
    target_tier: Option<String>,
    json: bool,
}

/// Run the Confluence connector: list every page in a space (in both modes), fetch the
/// changed pages resiliently, surface access restrictions, persist through the shared
/// ingestion service, record the refreshed sync state, and send the listing.
///
/// Two behaviors set this apart from the MediaWiki path. A listed page whose body
/// has become unreadable is skipped (not aborted on) and its ID is recorded, and it
/// still counts as present in the listing, so lost read-access is not mistaken for a
/// deletion. And the run surfaces
/// the source's access restrictions loudly: per-page restricted counts plus the
/// non-enforcement notice, and a best-effort space-level restriction read — ingested
/// restricted content is not re-restricted by source ACLs, so the operator must
/// choose the target tier deliberately. Sync state is written only after a successful
/// ingest, so a failure never corrupts it.
#[cfg(feature = "connector-confluence")]
fn cmd_ingest_wiki_confluence(run: ConfluenceRun) -> CliResult<()> {
    use crate::connectors::Connector;
    use crate::connectors::runner::SyncMode;

    let config_path = Path::new(".elastane.toml");
    let overrides = connector_config::ConnectorOverrides {
        source_base_url: run.source_base_url,
        source_collection: run.source_collection,
        instance: run.instance,
        credential_env: run.credential_env,
        // Confluence basic auth pairs the API token with the account email.
        email: run.email,
    };
    let cfg = connector_config::ConnectorConfig::resolve(overrides, config_path)?;
    let connector = connectors::confluence::ConfluenceConnector::from_config(&cfg)?;

    // Resolve the target instance once so the state path and the persistence
    // step key off the same string.
    let instance_str = match cfg.instance.as_deref() {
        Some(inst) => inst.to_string(),
        None => transport::resolve_instance(Some(config_path))?,
    };

    let mode = if run.catch_up {
        SyncMode::CatchUp
    } else {
        SyncMode::Bulk
    };

    let state_dir = instance::ensure_remote_state_dir(&instance_str).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to prepare connector state cache: {e}"),
    })?;
    let collection = cfg.source_collection.clone().unwrap_or_default();
    let state_path = state_dir.join(connectors::state::connector_state_filename(
        connector.source_system(),
        &collection,
    ));

    if run.stale_report {
        // Always the last recorded cursor (never the empty bulk baseline) diffed
        // against a fresh, complete listing. Reports without ingesting or
        // touching sync state.
        let prev_state = connectors::state::load_connector_state(&state_path);
        let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestWiki {
            reason: format!("failed to create tokio runtime: {e}"),
        })?;
        let summaries = runtime.block_on(connectors::runner::list_all_summaries(&connector))?;
        drop(runtime);
        let stale = connectors::runner::stale_pages(&prev_state, &summaries);
        return connectors::runner::report_stale(&stale, prev_state.pages.len(), run.json);
    }

    let prev_state = match mode {
        SyncMode::CatchUp => connectors::state::load_connector_state(&state_path),
        SyncMode::Bulk => connectors::state::ConnectorState::default(),
    };

    // Open the run before the space is listed. The pre-flight call tells the run whether the target writes
    // coordinates, which decides what it fetches, and a target that takes listings stamps the run's start now, so a
    // page written after this moment is newer than the listing.
    let route_flags = ingest_route::RouteFlags {
        branch: None,
        target_tier: run.target_tier,
    };
    let argv_subset = vec![
        "ingest-wiki".to_string(),
        "confluence".to_string(),
        if run.catch_up { "--catch-up" } else { "--bulk" }.to_string(),
    ];
    let purpose = if run.dry_run {
        connectors::runner::RunPurpose::DryRun
    } else {
        connectors::runner::RunPurpose::Listed
    };
    let mut target_run = connectors::runner::ConnectorRun::begin(
        Some(&instance_str),
        config_path,
        &route_flags,
        argv_subset,
        run.json,
        purpose,
    )?;

    // List (cheap) and plan on a fetch runtime; the persistence core makes its own
    // runtime, so this one must be dropped before persisting.
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestWiki {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;

    // Every run lists every page summary in the space, whatever its mode, and rebuilds
    // the sync state from that listing. The mode only decides which bodies to fetch,
    // so a page that left the space drops out of the state and a page whose access
    // returned is fetched back. A state written under an older coordinate version
    // fetches every page once, and only when the target will write the coordinates.
    let records_coordinates =
        prev_state.schema_version >= elastane_core::COORDINATE_SCHEMA_VERSION || target_run.records_coordinates();
    let summaries = runtime.block_on(connectors::runner::list_all_summaries(&connector))?;
    let (planned, mut next_state) =
        connectors::runner::plan_fetches(&summaries, mode, &prev_state, records_coordinates);
    let listing = connectors::runner::connector_listing(
        connector.source_system(),
        connector.source_collection(),
        connector.base_url(),
        &summaries,
    );

    if run.dry_run {
        drop(runtime);
        return connectors::runner::report_dry_run(&planned, summaries.len(), run.json);
    }

    // Fetch resiliently: a page that lost read access mid-run is skipped and
    // recorded, never aborting the whole-space sync.
    let report = runtime.block_on(connectors::runner::fetch_planned_resilient(&connector, &planned))?;

    // Roll a skipped page back to its prior marker so its new body is never recorded
    // as ingested and a known page stays recorded against a future deletion prune.
    connectors::runner::reconcile_skipped(&prev_state, &mut next_state, &report.skipped);

    // Best-effort space-level restriction read, surfaced once per run. The numeric
    // space ID rides on every fetched page's metadata; with no fetched page there is
    // nothing to key off, so the read is skipped.
    if let Some(space_id) = space_id_from_documents(&report.documents) {
        let status = runtime.block_on(connector.fetch_space_restriction_status(&space_id));
        report_space_restriction(&status, run.json)?;
    }
    drop(runtime);

    // Restricted-page count, the non-enforcement notice, and recorded skips.
    connectors::runner::report_run_summary(&report, run.json)?;

    let wrote_coordinates = target_run.persist(&report.documents)?;

    // The run fetched every page it needed to, so the state can claim the current coordinate version once the target
    // wrote the coordinates. A target not known to write them when the run planned did not get a forced full fetch,
    // so it does not raise it either.
    if wrote_coordinates && records_coordinates {
        next_state.schema_version = elastane_core::COORDINATE_SCHEMA_VERSION;
    }

    // Persist state only after the ingest succeeded. A page listed but skipped at fetch for lost access is in the
    // listing, so it counts as present.
    connectors::state::save_connector_state(&state_path, &next_state)?;
    let listing_report = target_run.finish(&listing)?;
    connectors::runner::report_listing(&listing_report, run.json)
}

/// The numeric Confluence space ID carried on the first fetched page's metadata, the
/// coordinate the space-level restriction read keys off.
#[cfg(feature = "connector-confluence")]
fn space_id_from_documents(docs: &[source_document::SourceDocument]) -> Option<String> {
    docs.iter().find_map(|doc| {
        doc.frontmatter
            .get("frontmatter.space_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    })
}

/// Surface the best-effort space-level restriction read. A space-admin token reads
/// whether the space itself is restricted; a routine ingestion token is denied and
/// the read is reported as unavailable rather than failing the run.
#[cfg(feature = "connector-confluence")]
fn report_space_restriction(status: &connectors::confluence::SpaceRestrictionStatus, json: bool) -> CliResult<()> {
    use connectors::confluence::SpaceRestrictionStatus;
    if json {
        let value = match status {
            SpaceRestrictionStatus::Available { restricted } => serde_json::json!({
                "space_restriction": "available",
                "space_restricted": restricted,
            }),
            SpaceRestrictionStatus::NotAvailable => serde_json::json!({
                "space_restriction": "not_available",
            }),
        };
        return print_json_report(&value);
    }
    match status {
        SpaceRestrictionStatus::Available { restricted: true } => {
            println!("Space-level restrictions are in force on this space.");
        }
        SpaceRestrictionStatus::Available { restricted: false } => {
            println!("Space-level restrictions: none.");
        }
        SpaceRestrictionStatus::NotAvailable => {
            println!("Space-level restrictions: not available (reading them requires space-admin).");
        }
    }
    Ok(())
}

/// Print a JSON value to stdout with the unstable-report formatting.
#[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
fn print_json_report(report: &serde_json::Value) -> CliResult<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(report).map_err(|e| CliError::IngestWiki {
            reason: format!("failed to serialize ingest report: {e}"),
        })?
    );
    Ok(())
}

/// Read a normalized ingest envelope (from a file, or `-` for stdin), validate it
/// against the versioned contract, and persist it through the shared ingestion
/// service.
///
/// The boundary this entry point owns is validation: it confirms the version is
/// supported, the payload matches the published schema, and every document
/// normalizes into chunks with canonical IDs. The normalized documents are then
/// handed to the connector runner, which resolves the target instance and
/// persists them — inheriting secret scanning, layer resolution, and the upsert
/// semantics that make a repeat run idempotent.
fn cmd_ingest_wiki_from_json(
    from_json: &str,
    instance: Option<&str>,
    target_tier: Option<String>,
    json: bool,
) -> CliResult<()> {
    let raw = if from_json == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).map_err(|e| CliError::IngestWiki {
            reason: format!("failed to read payload from stdin: {e}"),
        })?;
        buf
    } else {
        fs::read_to_string(from_json).map_err(|e| CliError::IngestWiki {
            reason: format!("failed to read payload from `{from_json}`: {e}"),
        })?
    };

    let input = wiki_ingest_json::parse_from_json(&raw)?;

    // No directory accompanies a stdin/file payload, so instance resolution falls
    // back to the working-directory project config (then env / default).
    let config_path = Path::new(".elastane.toml");
    let argv_subset = vec![
        "ingest-wiki".to_string(),
        "--from-json".to_string(),
        from_json.to_string(),
    ];
    let route_flags = ingest_route::RouteFlags {
        branch: None,
        target_tier,
    };
    // Only a payload that declares its documents are the whole source records a listing. Any other payload, and every
    // version 1 payload, ingests as before.
    let purpose = if input.listing.is_some() {
        connectors::runner::RunPurpose::Listed
    } else {
        connectors::runner::RunPurpose::Unlisted
    };
    let mut run =
        connectors::runner::ConnectorRun::begin(instance, config_path, &route_flags, argv_subset, json, purpose)?;
    // The payload is ingested even when it holds no documents, as before. Then the run has nothing to write and only
    // sends its listing.
    run.persist(&input.documents)?;
    match &input.listing {
        Some(declared) => {
            let listing = connectors::runner::declared_listing_payload(declared, &input.page_ids());
            let report = run.finish(&listing)?;
            connectors::runner::report_listing(&report, json)
        }
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_serve(
    db_dir: &Path,
    bind: &str,
    socket: bool,
    insecure: bool,
    bearer_header: Option<String>,
    backup_dir: Option<PathBuf>,
    metrics_bind: Option<&str>,
    health_bind: Option<&str>,
    otlp_endpoint: Option<&str>,
    otlp_sample_rate: Option<f64>,
) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;
    let metrics_bind = metrics_bind.map(str::to_string);
    let health_bind = health_bind.map(str::to_string);
    let otlp_endpoint = otlp_endpoint.map(str::to_string);
    if socket {
        runtime
            .block_on(serve::run_server_unix(
                db_dir.to_path_buf(),
                insecure,
                bearer_header,
                backup_dir,
                metrics_bind,
                health_bind,
                otlp_endpoint,
                otlp_sample_rate,
            ))
            .map_err(|reason| CliError::Server { reason })
    } else {
        runtime
            .block_on(serve::run_server(
                db_dir.to_path_buf(),
                bind.to_string(),
                insecure,
                bearer_header,
                backup_dir,
                metrics_bind,
                health_bind,
                otlp_endpoint,
                otlp_sample_rate,
            ))
            .map_err(|reason| CliError::Server { reason })
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64
}

fn load_plan(path: &Path) -> CliResult<MigrateTierPlan> {
    let text = fs::read_to_string(path).map_err(|e| CliError::PlanRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let raw: MigrateTierPlanFile = toml::from_str(&text).map_err(|e| CliError::PlanParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let source_hierarchy = parse_tier_hierarchy(&raw.source_hierarchy)?;
    let target_hierarchy = parse_tier_hierarchy(&raw.target_hierarchy)?;
    let mut actions = Vec::with_capacity(raw.actions.len());

    for action in raw.actions {
        let layer_id = LayerId::new(action.layer_id)?;
        let expect_tier = TierName::new(action.expect_tier)?;
        let new_tier = action.new_tier.map(TierName::new).transpose()?;
        let new_parent_layer_id = action.new_parent_layer_id.map(LayerId::new).transpose()?;

        match action.action {
            PlanActionKind::Move => {
                if new_tier.is_none() {
                    return Err(CliError::Validation {
                        reason: format!("layer `{}` move action is missing `new_tier`", layer_id),
                    });
                }
            }
            PlanActionKind::Delete => {
                if new_tier.is_some() || new_parent_layer_id.is_some() {
                    return Err(CliError::Validation {
                        reason: format!(
                            "layer `{}` delete action must not set `new_tier` or `new_parent_layer_id`",
                            layer_id
                        ),
                    });
                }
            }
        }

        actions.push(MigrateTierAction {
            layer_id,
            expect_tier,
            kind: action.action,
            new_tier,
            new_parent_layer_id,
            reason: action.reason,
        });
    }

    Ok(MigrateTierPlan {
        source_hierarchy,
        target_hierarchy,
        actions,
    })
}

fn parse_tier_hierarchy(names: &[String]) -> CliResult<TierHierarchy> {
    let tiers = names
        .iter()
        .cloned()
        .map(TierName::new)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(TierHierarchy::new(tiers)?)
}

/// Reads `RegistryState` from an already-open manager, without re-acquiring
/// the project lock. Use this when the caller already holds a
/// `DatabaseManager` and wants a snapshot of the registry under that lock.
fn registry_state_from_manager(manager: &DatabaseManager, db_dir: &Path) -> CliResult<RegistryState> {
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| CliError::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?
        .clone();
    let tier_configs = manager.tier_configs().clone();
    let layers = registry.list_layers()?;
    Ok(RegistryState {
        hierarchy,
        tier_configs,
        layers,
    })
}

#[cfg(test)]
pub(crate) fn load_registry_state(db_dir: &Path) -> CliResult<RegistryState> {
    // Acquire the project advisory lock around the read so the persisted
    // hierarchy/layer list cannot be torn by a concurrent writer.
    let manager = transport::open_locked(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| CliError::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?
        .clone();
    let tier_configs = manager.tier_configs().clone();
    let layers = registry.list_layers()?;
    Ok(RegistryState {
        hierarchy,
        tier_configs,
        layers,
    })
}

fn validate_migration(plan: &MigrateTierPlan, state: &RegistryState) -> CliResult<ValidatedMigration> {
    if plan.source_hierarchy != state.hierarchy {
        return Err(CliError::Validation {
            reason: format!(
                "plan source hierarchy {:?} does not match locked hierarchy {:?}",
                tier_names(&plan.source_hierarchy),
                tier_names(&state.hierarchy)
            ),
        });
    }

    let current_layers = state
        .layers
        .iter()
        .cloned()
        .map(|layer| (layer.layer_id.as_str().to_string(), layer))
        .collect::<HashMap<_, _>>();

    let removed_tiers = state
        .hierarchy
        .iter()
        .filter(|tier| !plan.target_hierarchy.contains(tier))
        .cloned()
        .collect::<HashSet<_>>();

    let mut action_layer_ids = HashSet::new();
    for action in &plan.actions {
        let inserted = action_layer_ids.insert(action.layer_id.as_str().to_string());
        if !inserted {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` appears more than once in the migration plan",
                    action.layer_id
                ),
            });
        }
    }

    for layer in state.layers.iter().filter(|layer| removed_tiers.contains(&layer.tier)) {
        if !action_layer_ids.contains(layer.layer_id.as_str()) {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` is in removed tier `{}` and must be moved or deleted explicitly",
                    layer.layer_id, layer.tier
                ),
            });
        }
    }

    let mut final_layers = current_layers.clone();
    let mut actions = Vec::with_capacity(plan.actions.len());

    for action in &plan.actions {
        let current = current_layers
            .get(action.layer_id.as_str())
            .ok_or_else(|| CliError::Validation {
                reason: format!("layer `{}` is not registered in the registry", action.layer_id),
            })?;

        if current.tier != action.expect_tier {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` expected tier `{}` but registry has `{}`",
                    action.layer_id, action.expect_tier, current.tier
                ),
            });
        }

        match action.kind {
            PlanActionKind::Move => {
                let new_tier = action.new_tier.clone().expect("validated during load");
                if !plan.target_hierarchy.contains(&new_tier) {
                    return Err(CliError::Validation {
                        reason: format!(
                            "layer `{}` move target tier `{}` is not in the target hierarchy",
                            action.layer_id, new_tier
                        ),
                    });
                }

                let layer = final_layers
                    .get_mut(action.layer_id.as_str())
                    .expect("current layer must exist in final map");
                layer.tier = new_tier.clone();
                layer.parent_layer_id = action.new_parent_layer_id.clone();

                actions.push(ValidatedAction {
                    layer_id: action.layer_id.clone(),
                    layer_name: current.name.clone(),
                    expect_tier: action.expect_tier.clone(),
                    kind: ValidatedActionKind::Move {
                        new_tier,
                        new_parent_layer_id: action.new_parent_layer_id.clone(),
                    },
                    reason: action.reason.clone(),
                });
            }
            PlanActionKind::Delete => {
                final_layers.remove(action.layer_id.as_str());
                actions.push(ValidatedAction {
                    layer_id: action.layer_id.clone(),
                    layer_name: current.name.clone(),
                    expect_tier: action.expect_tier.clone(),
                    kind: ValidatedActionKind::Delete,
                    reason: action.reason.clone(),
                });
            }
        }
    }

    validate_final_layers(&final_layers, &plan.target_hierarchy)?;

    let mut target_tier_configs = TierConfigMap::new();
    for tier in plan.target_hierarchy.iter() {
        target_tier_configs.insert(tier.clone(), state.tier_configs.get(tier));
    }

    Ok(ValidatedMigration {
        source_hierarchy: plan.source_hierarchy.clone(),
        target_hierarchy: plan.target_hierarchy.clone(),
        target_tier_configs,
        actions,
    })
}

fn validate_final_layers(
    layers: &HashMap<String, LayerRegistration>,
    target_hierarchy: &TierHierarchy,
) -> CliResult<()> {
    for layer in layers.values() {
        let Some(priority) = target_hierarchy.priority_of(&layer.tier) else {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` remains in tier `{}` which is not present in the target hierarchy",
                    layer.layer_id, layer.tier
                ),
            });
        };

        if priority.value() == 0 {
            if layer.parent_layer_id.is_some() {
                return Err(CliError::Validation {
                    reason: format!(
                        "root-tier layer `{}` in `{}` must not have a parent",
                        layer.layer_id, layer.tier
                    ),
                });
            }
            continue;
        }

        let parent_id = layer.parent_layer_id.as_ref().ok_or_else(|| CliError::Validation {
            reason: format!(
                "layer `{}` in tier `{}` must name a parent in the next more-authoritative tier",
                layer.layer_id, layer.tier
            ),
        })?;

        let parent = layers.get(parent_id.as_str()).ok_or_else(|| CliError::Validation {
            reason: format!(
                "layer `{}` references missing parent layer `{}` after migration",
                layer.layer_id, parent_id
            ),
        })?;

        let parent_priority = target_hierarchy
            .priority_of(&parent.tier)
            .ok_or_else(|| CliError::Validation {
                reason: format!(
                    "parent layer `{}` remains in tier `{}` which is not present in the target hierarchy",
                    parent.layer_id, parent.tier
                ),
            })?;

        if parent_priority.value() != priority.value() - 1 {
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{}` in tier `{}` must point to a parent in the next more-authoritative tier, \
                     but `{}` is in `{}`",
                    layer.layer_id, layer.tier, parent.layer_id, parent.tier
                ),
            });
        }
    }

    Ok(())
}

fn apply_migration(manager: &mut DatabaseManager, migration: &ValidatedMigration) -> CliResult<Vec<(LayerId, String)>> {
    let mut deleted_files = Vec::new();

    for action in &migration.actions {
        match &action.kind {
            ValidatedActionKind::Move {
                new_tier,
                new_parent_layer_id,
            } => {
                manager
                    .registry()
                    .expect("manager opened with registry")
                    .update_layer_registration(&action.layer_id, new_tier, new_parent_layer_id.as_ref())?;
            }
            ValidatedActionKind::Delete => {
                let registry = manager.registry().expect("manager opened with registry");
                // Remove any write grants attached to the layer so authorization
                // records do not orphan after the layer is gone.
                registry.delete_layer_grants(&action.layer_id)?;
                let removed = registry.delete_layer_registration(&action.layer_id)?;
                deleted_files.push((action.layer_id.clone(), removed.filename));
            }
        }
    }

    manager
        .registry()
        .expect("manager opened with registry")
        .replace_hierarchy(&migration.target_hierarchy, &migration.target_tier_configs)?;
    Ok(deleted_files)
}

fn delete_layer_files(db_dir: &Path, deleted_files: &[(LayerId, String)]) -> CliResult<()> {
    let canonical_base = db_dir.canonicalize().map_err(|e| CliError::FileDelete {
        path: db_dir.display().to_string(),
        reason: e.to_string(),
    })?;

    for (_, filename) in deleted_files {
        let path = canonical_base.join(filename);
        if !path.starts_with(&canonical_base) {
            return Err(CliError::FileDelete {
                path: path.display().to_string(),
                reason: format!("resolved path escapes base directory `{}`", canonical_base.display()),
            });
        }

        if let Err(remove_err) = fs::remove_file(&path) {
            let tombstone = canonical_base.join(format!("{filename}.deleted"));
            fs::rename(&path, &tombstone).map_err(|rename_err| CliError::FileDelete {
                path: path.display().to_string(),
                reason: format!(
                    "remove failed: {}; rename to tombstone failed: {}",
                    remove_err, rename_err
                ),
            })?;
        }
    }

    Ok(())
}

fn print_migration_report(migration: &ValidatedMigration, apply: bool) {
    println!("{} migration plan:", if apply { "Applying" } else { "Validated" });
    println!(
        "  Source hierarchy: {}",
        tier_names(&migration.source_hierarchy).join(" > ")
    );
    println!(
        "  Target hierarchy: {}",
        tier_names(&migration.target_hierarchy).join(" > ")
    );

    if migration.actions.is_empty() {
        println!("  Actions: none");
        return;
    }

    println!("  Actions:");
    for action in &migration.actions {
        match &action.kind {
            ValidatedActionKind::Move {
                new_tier,
                new_parent_layer_id,
            } => {
                let parent = new_parent_layer_id
                    .as_ref()
                    .map(|id| id.as_str().to_string())
                    .unwrap_or_else(|| "<none>".to_string());
                println!(
                    "    move {} ({}) from {} to {} with parent {}",
                    action.layer_name, action.layer_id, action.expect_tier, new_tier, parent
                );
            }
            ValidatedActionKind::Delete => {
                println!(
                    "    delete {} ({}) from {}",
                    action.layer_name, action.layer_id, action.expect_tier
                );
            }
        }
        if let Some(reason) = &action.reason {
            println!("      reason: {}", reason);
        }
    }
}

fn tier_names(hierarchy: &TierHierarchy) -> Vec<String> {
    hierarchy.iter().map(|tier| tier.as_str().to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use clap::Parser;
    use elastane_core::Database as GrafeoDB;
    use elastane_core::LayerRegistry;

    fn hierarchy(names: &[&str]) -> TierHierarchy {
        TierHierarchy::new(names.iter().map(|name| TierName::new(*name).unwrap()).collect()).unwrap()
    }

    #[test]
    fn configured_sync_recovery_keeps_custom_config_and_quotes_the_rule() {
        use elastane_timeline::{ChangeAction, EntityKind};
        use grafeo::Value;
        use std::collections::HashMap;

        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        let target = tmp.path().join("target");
        let layer = LayerId::new("copy").unwrap();
        for dir in [&source, &target] {
            let mut manager = DatabaseManager::open_with_registry(dir, hierarchy(&["user"])).unwrap();
            manager
                .create_layer(&layer, "copy", &TierName::new("user").unwrap(), None, &BTreeMap::new())
                .unwrap();
        }
        {
            let manager = DatabaseManager::open_existing(&source).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            for id in ["first", "second"] {
                stack
                    .get_layer("copy")
                    .unwrap()
                    .insert_node(
                        "Memory",
                        HashMap::from([("canonical_id".into(), Value::String(id.into()))]),
                    )
                    .unwrap();
            }
            manager
                .timeline()
                .unwrap()
                .record(
                    "fixture",
                    &layer,
                    ChangeAction::Create,
                    EntityKind::Node,
                    "first",
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        let rule = SyncRule {
            id: "copy's rule".into(),
            source_instance: format!("local://{}", source.display()),
            source_layer: layer.clone(),
            target_instance: format!("local://{}", target.display()),
            target_layer: layer,
            conflict: SyncConflictStrategy::SourceWins,
            schedule: sync_config::SyncSchedule::Daily,
        };
        let config = tmp.path().join("team's custom sync.toml");
        let locks = tmp.path().join("locks");
        let run = || {
            run_sync_rules_once(
                std::slice::from_ref(&rule),
                &config,
                &locks,
                true,
                SyncRunOptions::default(),
            )
        };
        assert!(run().errors.is_empty());
        {
            let manager = DatabaseManager::open_existing(&source).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            for id in ["first", "second"] {
                stack.get_layer("copy").unwrap().remove_node(id).unwrap();
            }
        }
        let command = format!(
            "elastane sync --run-config --config {} --full --rule {}",
            shell_quote(&config.display().to_string()),
            shell_quote(&rule.id)
        );
        let batch = run();
        let error = &batch.errors[0].error;
        assert!(error.contains(&format!("{command} --dry-run")), "{error}");
        assert!(error.contains(&format!("{command} --force")), "{error}");
        {
            let manager = DatabaseManager::open_existing(&source).unwrap();
            manager
                .timeline()
                .unwrap()
                .db()
                .session()
                .execute("MATCH (n:ChangelogEntry) SET n.entity_id = 'fork'")
                .unwrap();
        }
        let batch = run();
        let error = &batch.errors[0].error;
        assert!(error.contains(&format!("{command} --accept-fork")), "{error}");
    }

    fn layer(layer_id: &str, name: &str, tier: &str, parent: Option<&str>) -> LayerRegistration {
        LayerRegistration {
            layer_id: LayerId::new(layer_id).unwrap(),
            name: name.to_string(),
            tier: TierName::new(tier).unwrap(),
            created_at: 1,
            parent_layer_id: parent.map(|id| LayerId::new(id).unwrap()),
            filename: format!("{layer_id}.db"),
            selectors: BTreeMap::new(),
        }
    }

    #[test]
    fn clap_parses_migrate_tier_command() {
        let cli = Cli::parse_from([
            "elastane",
            "migrate-tier",
            "--db-dir",
            "/tmp/db",
            "--plan",
            "/tmp/plan.toml",
            "--apply",
        ]);

        match cli.command {
            Command::MigrateTier { db_dir, plan, apply } => {
                assert_eq!(db_dir, PathBuf::from("/tmp/db"));
                assert_eq!(plan, PathBuf::from("/tmp/plan.toml"));
                assert!(apply);
            }
            other => panic!("expected migrate-tier command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_sync_command() {
        let cli = Cli::parse_from([
            "elastane",
            "sync",
            "--source-db-dir",
            "/tmp/source",
            "--source-layer",
            "language:golang",
            "--target-db-dir",
            "/tmp/target",
            "--target-layer",
            "user:ripta",
            "--conflict",
            "newest-wins",
        ]);

        match cli.command {
            Command::Sync {
                source_db_dir,
                source_layer,
                target_db_dir,
                target_layer,
                conflict,
                incremental,
                run_config,
                config,
                once,
                ..
            } => {
                assert!(!run_config);
                assert_eq!(config, None);
                assert!(!once);
                assert_eq!(source_db_dir, Some(PathBuf::from("/tmp/source")));
                assert_eq!(source_layer.as_deref(), Some("language:golang"));
                assert_eq!(target_db_dir, Some(PathBuf::from("/tmp/target")));
                assert_eq!(target_layer.as_deref(), Some("user:ripta"));
                assert_eq!(conflict, SyncConflictArg::NewestWins);
                assert!(!incremental);
            }
            other => panic!("expected sync command, got {other:?}"),
        }
    }

    #[test]
    fn clap_defaults_sync_conflict_to_source_wins() {
        let cli = Cli::parse_from([
            "elastane",
            "sync",
            "--source-db-dir",
            "/tmp/source",
            "--source-layer",
            "src",
            "--target-db-dir",
            "/tmp/target",
            "--target-layer",
            "dst",
        ]);

        match cli.command {
            Command::Sync {
                conflict, incremental, ..
            } => {
                assert_eq!(conflict, SyncConflictArg::SourceWins);
                assert!(!incremental);
            }
            other => panic!("expected sync command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_incremental_sync_flag() {
        let cli = Cli::parse_from([
            "elastane",
            "sync",
            "--source-db-dir",
            "/tmp/source",
            "--source-layer",
            "src",
            "--target-db-dir",
            "/tmp/target",
            "--target-layer",
            "dst",
            "--incremental",
        ]);

        match cli.command {
            Command::Sync { incremental, .. } => assert!(incremental),
            other => panic!("expected sync command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_full_sync_with_multiple_configured_rules() {
        let cli = Cli::parse_from([
            "elastane",
            "sync",
            "--run-config",
            "--full",
            "--rule",
            "one",
            "--rule",
            "two",
            "--json",
        ]);
        match cli.command {
            Command::Sync { full, rules, json, .. } => {
                assert!(full);
                assert!(json);
                assert_eq!(rules, ["one", "two"]);
            }
            other => panic!("expected sync command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_ambiguous_sync_modes_and_unscoped_rules() {
        for args in [
            vec!["elastane", "sync", "--full", "--incremental"],
            vec!["elastane", "sync", "--rule", "one"],
            vec!["elastane", "sync", "--run-config", "--incremental"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn clap_parses_config_driven_sync_command() {
        let cli = Cli::parse_from([
            "elastane",
            "sync",
            "--run-config",
            "--config",
            "/tmp/sync.toml",
            "--once",
        ]);

        match cli.command {
            Command::Sync {
                run_config,
                config,
                once,
                source_db_dir,
                source_layer,
                target_db_dir,
                target_layer,
                incremental,
                ..
            } => {
                assert!(run_config);
                assert_eq!(config, Some(PathBuf::from("/tmp/sync.toml")));
                assert!(once);
                assert_eq!(source_db_dir, None);
                assert_eq!(source_layer, None);
                assert_eq!(target_db_dir, None);
                assert_eq!(target_layer, None);
                assert!(!incremental);
            }
            other => panic!("expected sync command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_create_defaults() {
        let cli = Cli::parse_from(["elastane", "db", "create"]);

        match cli.command {
            Command::Db {
                action: DbAction::Create { name, tiers, template },
            } => {
                assert_eq!(name, "default");
                assert_eq!(tiers, None);
                assert_eq!(template, "personal");
            }
            other => panic!("expected db create command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_create_with_name() {
        let cli = Cli::parse_from(["elastane", "db", "create", "my-team-db"]);

        match cli.command {
            Command::Db {
                action: DbAction::Create { name, tiers, template },
            } => {
                assert_eq!(name, "my-team-db");
                assert_eq!(tiers, None);
                assert_eq!(template, "personal");
            }
            other => panic!("expected db create command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_create_with_custom_tiers() {
        let cli = Cli::parse_from(["elastane", "db", "create", "my-db", "--tiers", "org,team,user"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Create {
                        name,
                        tiers,
                        template: _,
                    },
            } => {
                assert_eq!(name, "my-db");
                assert_eq!(tiers.as_deref(), Some("org,team,user"));
            }
            other => panic!("expected db create command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_tiers_and_template_together() {
        let result = Cli::try_parse_from(["elastane", "db", "create", "--tiers", "a,b", "--template", "simple"]);
        assert!(result.is_err());
    }

    #[test]
    fn clap_parses_db_migrate_storage_defaults() {
        let cli = Cli::parse_from(["elastane", "db", "migrate-storage"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::MigrateStorage {
                        name,
                        skip_backup,
                        backup_output,
                        force,
                    },
            } => {
                assert_eq!(name, "default");
                assert!(!skip_backup);
                assert_eq!(backup_output, None);
                assert!(!force);
            }
            other => panic!("expected db migrate-storage command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_migrate_storage_with_flags() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "migrate-storage",
            "team",
            "--skip-backup",
            "--backup-output",
            "/tmp/team.tar.zst",
            "--force",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::MigrateStorage {
                        name,
                        skip_backup,
                        backup_output,
                        force,
                    },
            } => {
                assert_eq!(name, "team");
                assert!(skip_backup);
                assert_eq!(backup_output.as_deref(), Some(Path::new("/tmp/team.tar.zst")));
                assert!(force);
            }
            other => panic!("expected db migrate-storage command, got {other:?}"),
        }
    }

    #[test]
    fn default_premigrate_backup_path_names_slug_and_suffix() {
        let path = default_premigrate_backup_path("team");
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("team-premigrate-"), "got: {name}");
        assert!(name.ends_with(".tar.zst"), "got: {name}");
    }

    #[test]
    fn db_create_default_template() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("default");

        // Temporarily override HOME so resolve_local_db_dir doesn't matter;
        // we call the handler directly with a path we control.
        let hierarchy = StarterTemplate::from_name("personal").unwrap().tier_hierarchy();
        let tier_configs = StarterTemplate::from_name("personal").unwrap().tier_config_map();

        fs::create_dir_all(&db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(&db_dir, hierarchy.clone()).unwrap();
        if let Some(registry) = manager.registry() {
            registry.store_hierarchy(&hierarchy, &tier_configs).unwrap();
        }
        drop(manager);

        // Verify registry was created with correct tiers
        let registry = LayerRegistry::from_db(Arc::new(GrafeoDB::open(db_dir.join("_registry.grafeo")).unwrap()));
        let (loaded_hierarchy, _) = registry.load_hierarchy().unwrap().unwrap();
        assert_eq!(
            tier_names(&loaded_hierarchy),
            vec!["shared", "language", "project", "user"]
        );
    }

    #[test]
    fn db_create_custom_tiers() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("custom");

        let tier_names_input: Vec<TierName> = ["org", "team", "user"]
            .iter()
            .map(|s| TierName::new(*s).unwrap())
            .collect();
        let hierarchy = TierHierarchy::new(tier_names_input).unwrap();
        let mut configs = TierConfigMap::new();
        for tier in hierarchy.tiers().iter().cloned() {
            configs.insert(tier, elastane_core::TierConfig::default());
        }

        fs::create_dir_all(&db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(&db_dir, hierarchy.clone()).unwrap();
        if let Some(registry) = manager.registry() {
            registry.store_hierarchy(&hierarchy, &configs).unwrap();
        }
        drop(manager);

        let registry = LayerRegistry::from_db(Arc::new(GrafeoDB::open(db_dir.join("_registry.grafeo")).unwrap()));
        let (loaded_hierarchy, _) = registry.load_hierarchy().unwrap().unwrap();
        assert_eq!(tier_names(&loaded_hierarchy), vec!["org", "team", "user"]);
    }

    #[test]
    fn db_create_rejects_existing_database() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        // Create initial database
        let hierarchy = hierarchy(&["shared", "private"]);
        let manager = DatabaseManager::open_with_registry(db_dir, hierarchy).unwrap();
        drop(manager);

        // The registry file now exists
        assert!(db_dir.join("_registry.grafeo").exists());

        // Trying to create over it should fail (simulate by checking existence)
        let err = CliError::DatabaseAlreadyExists {
            path: db_dir.display().to_string(),
        };
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn validation_requires_actions_for_layers_in_removed_tiers() {
        let plan = MigrateTierPlan {
            source_hierarchy: hierarchy(&["shared", "language", "user"]),
            target_hierarchy: hierarchy(&["shared", "user"]),
            actions: vec![],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "language", "user"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![
                layer("shared", "Shared", "shared", None),
                layer("rust", "Rust", "language", Some("shared")),
                layer("alice", "Alice", "user", Some("rust")),
            ],
        };

        let err = validate_migration(&plan, &state).unwrap_err();
        assert!(err.to_string().contains("must be moved or deleted explicitly"));
    }

    #[test]
    fn validation_allows_reorder_without_actions() {
        let plan = MigrateTierPlan {
            source_hierarchy: hierarchy(&["shared", "language", "user"]),
            target_hierarchy: hierarchy(&["shared", "user", "language"]),
            actions: vec![],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "language", "user"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![layer("shared", "Shared", "shared", None)],
        };

        let validated = validate_migration(&plan, &state).unwrap();
        assert!(validated.actions.is_empty());
        assert_eq!(
            tier_names(&validated.target_hierarchy),
            vec!["shared".to_string(), "user".to_string(), "language".to_string()]
        );
    }

    #[test]
    fn migrate_tier_apply_updates_registry_and_deletes_layer_file() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let source = hierarchy(&["shared", "language", "user"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, source.clone()).unwrap();

        let shared = LayerId::new("shared").unwrap();
        let rust = LayerId::new("rust").unwrap();
        let alice = LayerId::new("alice").unwrap();

        manager
            .create_layer(
                &shared,
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &rust,
                "Rust",
                &TierName::new("language").unwrap(),
                Some(&shared),
                &BTreeMap::new(),
            )
            .unwrap();
        let rust_filename = manager.registry().unwrap().filename_for(&rust).unwrap().unwrap();
        manager
            .create_layer(
                &alice,
                "Alice",
                &TierName::new("user").unwrap(),
                Some(&rust),
                &BTreeMap::new(),
            )
            .unwrap();
        drop(manager);

        let plan_path = db_dir.join("migrate-tier.toml");
        fs::write(
            &plan_path,
            r#"
source_hierarchy = ["shared", "language", "user"]
target_hierarchy = ["shared", "user"]

[[actions]]
layer_id = "rust"
expect_tier = "language"
action = "delete"
reason = "Collapse language tier"

[[actions]]
layer_id = "alice"
expect_tier = "user"
action = "move"
new_tier = "user"
new_parent_layer_id = "shared"
"#,
        )
        .unwrap();

        cmd_migrate_tier(db_dir, &plan_path, true).unwrap();

        let state = load_registry_state(db_dir).unwrap();
        assert_eq!(
            tier_names(&state.hierarchy),
            vec!["shared".to_string(), "user".to_string()]
        );
        assert_eq!(state.layers.len(), 2);
        assert!(state.layers.iter().all(|layer| layer.layer_id.as_str() != "rust"));
        let alice = state
            .layers
            .iter()
            .find(|layer| layer.layer_id.as_str() == "alice")
            .unwrap();
        assert_eq!(alice.parent_layer_id.as_ref().map(|id| id.as_str()), Some("shared"));

        let registry = LayerRegistry::from_db(Arc::new(GrafeoDB::open(db_dir.join("_registry.grafeo")).unwrap()));
        assert!(registry.get_layer(&LayerId::new("rust").unwrap()).unwrap().is_none());
        assert!(!db_dir.join(rust_filename).exists());
    }

    #[test]
    fn clap_parses_migrate_command_with_plan() {
        let cli = Cli::parse_from([
            "elastane",
            "migrate",
            "--db-dir",
            "/tmp/db",
            "--plan",
            "/tmp/plan.toml",
            "--apply",
        ]);

        match cli.command {
            Command::Migrate {
                db_dir,
                plan,
                apply,
                list,
            } => {
                assert_eq!(db_dir, PathBuf::from("/tmp/db"));
                assert_eq!(plan, Some(PathBuf::from("/tmp/plan.toml")));
                assert!(apply);
                assert!(!list);
            }
            other => panic!("expected migrate command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_migrate_command_with_list() {
        let cli = Cli::parse_from(["elastane", "migrate", "--db-dir", "/tmp/db", "--list"]);

        match cli.command {
            Command::Migrate {
                db_dir,
                plan,
                apply,
                list,
            } => {
                assert_eq!(db_dir, PathBuf::from("/tmp/db"));
                assert_eq!(plan, None);
                assert!(!apply);
                assert!(list);
            }
            other => panic!("expected migrate command, got {other:?}"),
        }
    }

    #[test]
    fn migrate_validates_layer_must_be_in_legacy_tier() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![MigrateAction {
                layer_id: LayerId::new("shared").unwrap(),
                new_tier: TierName::new("user").unwrap(),
                new_parent_layer_id: None,
            }],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![layer("shared", "Shared", "shared", None)],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("not `legacy`"));
    }

    #[test]
    fn migrate_validates_target_tier_exists() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![MigrateAction {
                layer_id: LayerId::new("old-notes").unwrap(),
                new_tier: TierName::new("nonexistent").unwrap(),
                new_parent_layer_id: None,
            }],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![layer("old-notes", "Old Notes", "legacy", None)],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("not in the hierarchy"));
    }

    #[test]
    fn migrate_validates_parent_required_for_non_root_tier() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![MigrateAction {
                layer_id: LayerId::new("old-notes").unwrap(),
                new_tier: TierName::new("user").unwrap(),
                new_parent_layer_id: None,
            }],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![
                layer("shared", "Shared", "shared", None),
                layer("old-notes", "Old Notes", "legacy", None),
            ],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("must specify `new_parent_layer_id`"));
    }

    #[test]
    fn migrate_validates_no_parent_for_root_tier() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![MigrateAction {
                layer_id: LayerId::new("old-notes").unwrap(),
                new_tier: TierName::new("shared").unwrap(),
                new_parent_layer_id: Some(LayerId::new("shared").unwrap()),
            }],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![
                layer("shared", "Shared", "shared", None),
                layer("old-notes", "Old Notes", "legacy", None),
            ],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("must not specify a parent"));
    }

    #[test]
    fn migrate_validates_duplicate_layer_ids() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![
                MigrateAction {
                    layer_id: LayerId::new("old-notes").unwrap(),
                    new_tier: TierName::new("user").unwrap(),
                    new_parent_layer_id: Some(LayerId::new("shared").unwrap()),
                },
                MigrateAction {
                    layer_id: LayerId::new("old-notes").unwrap(),
                    new_tier: TierName::new("user").unwrap(),
                    new_parent_layer_id: Some(LayerId::new("shared").unwrap()),
                },
            ],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![
                layer("shared", "Shared", "shared", None),
                layer("old-notes", "Old Notes", "legacy", None),
            ],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("appears more than once"));
    }

    #[test]
    fn migrate_validates_happy_path() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan {
            actions: vec![MigrateAction {
                layer_id: LayerId::new("old-notes").unwrap(),
                new_tier: TierName::new("user").unwrap(),
                new_parent_layer_id: Some(LayerId::new("shared").unwrap()),
            }],
        };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user", "legacy"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![
                layer("shared", "Shared", "shared", None),
                layer("old-notes", "Old Notes", "legacy", None),
            ],
        };

        let validated = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap();
        assert_eq!(validated.len(), 1);
        assert_eq!(validated[0].layer_id.as_str(), "old-notes");
        assert_eq!(validated[0].new_tier.as_str(), "user");
        assert_eq!(
            validated[0].new_parent_layer_id.as_ref().map(|id| id.as_str()),
            Some("shared")
        );
    }

    #[test]
    fn migrate_refuses_to_drop_a_tier_a_routing_rule_targets_before_moving_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let source = hierarchy(&["shared", "user", "legacy"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, source.clone()).unwrap();
        let shared = LayerId::new("shared").unwrap();
        let old_notes = LayerId::new("old-notes").unwrap();
        manager
            .create_layer(
                &shared,
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &old_notes,
                "Old Notes",
                &TierName::new("legacy").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .registry()
            .unwrap()
            .add_routing_rule(
                None,
                elastane_core::RoutePattern::CatchAll,
                &TierName::new("legacy").unwrap(),
            )
            .unwrap();
        drop(manager);

        let plan_path = db_dir.join("migrate.toml");
        fs::write(
            &plan_path,
            r#"
[[actions]]
layer_id = "old-notes"
new_tier = "user"
new_parent_layer_id = "shared"
"#,
        )
        .unwrap();

        // The refusal shows in a dry run, and no layer has moved.
        let err = cmd_migrate(db_dir, Some(&plan_path), false, false).unwrap_err();
        assert!(err.to_string().contains("rule 1"), "{err}");
        let err = cmd_migrate(db_dir, Some(&plan_path), true, false).unwrap_err();
        assert!(err.to_string().contains("rule 1"), "{err}");

        let state = load_registry_state(db_dir).unwrap();
        let layer = state.layers.iter().find(|l| l.layer_id == old_notes).unwrap();
        assert_eq!(layer.tier, TierName::new("legacy").unwrap());
    }

    #[test]
    fn migrate_apply_moves_layers_and_removes_empty_legacy_tier() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let source = hierarchy(&["shared", "user", "legacy"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, source.clone()).unwrap();

        let shared = LayerId::new("shared").unwrap();
        let old_notes = LayerId::new("old-notes").unwrap();

        manager
            .create_layer(
                &shared,
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &old_notes,
                "Old Notes",
                &TierName::new("legacy").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        drop(manager);

        let plan_path = db_dir.join("migrate.toml");
        fs::write(
            &plan_path,
            r#"
[[actions]]
layer_id = "old-notes"
new_tier = "user"
new_parent_layer_id = "shared"
"#,
        )
        .unwrap();

        cmd_migrate(db_dir, Some(&plan_path), true, false).unwrap();

        let state = load_registry_state(db_dir).unwrap();
        // Legacy tier should be removed
        assert_eq!(
            tier_names(&state.hierarchy),
            vec!["shared".to_string(), "user".to_string()]
        );
        // Layer moved to user tier
        let notes = state
            .layers
            .iter()
            .find(|layer| layer.layer_id.as_str() == "old-notes")
            .unwrap();
        assert_eq!(notes.tier.as_str(), "user");
        assert_eq!(notes.parent_layer_id.as_ref().map(|id| id.as_str()), Some("shared"));
    }

    #[test]
    fn migrate_rejects_database_without_legacy_tier() {
        let legacy_tier = TierName::new("legacy").unwrap();
        let plan = MigratePlan { actions: vec![] };
        let state = RegistryState {
            hierarchy: hierarchy(&["shared", "user"]),
            tier_configs: TierConfigMap::new(),
            layers: vec![],
        };

        let err = validate_migrate_plan(&plan, &state, &legacy_tier).unwrap_err();
        assert!(err.to_string().contains("does not contain a `legacy` tier"));
    }

    #[test]
    fn clap_parses_db_info_default() {
        let cli = Cli::parse_from(["elastane", "db", "info"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Info {
                        name,
                        instance,
                        project,
                        json,
                    },
            } => {
                assert_eq!(name, None);
                assert_eq!(instance, None);
                assert_eq!(project, None);
                assert!(!json);
            }
            other => panic!("expected db info command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_global_verbose_flag() {
        let cli = Cli::parse_from(["elastane", "-vv", "db", "info"]);
        assert_eq!(cli.verbose, 2);
    }

    #[test]
    fn clap_parses_global_log_format_after_subcommand() {
        let cli = Cli::parse_from(["elastane", "db", "info", "--log-format", "json"]);
        assert_eq!(cli.log_format, Some(logging::LogFormat::Json));
    }

    #[test]
    fn clap_parses_db_info_with_name() {
        let cli = Cli::parse_from(["elastane", "db", "info", "my-db"]);

        match cli.command {
            Command::Db {
                action: DbAction::Info { name, instance, .. },
            } => {
                assert_eq!(name.as_deref(), Some("my-db"));
                assert_eq!(instance, None);
            }
            other => panic!("expected db info command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_info_with_instance_flag() {
        let cli = Cli::parse_from(["elastane", "db", "info", "--instance", "https://host:8080"]);

        match cli.command {
            Command::Db {
                action: DbAction::Info { name, instance, .. },
            } => {
                assert_eq!(name, None);
                assert_eq!(instance.as_deref(), Some("https://host:8080"));
            }
            other => panic!("expected db info command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_info_with_json_flag() {
        let cli = Cli::parse_from(["elastane", "db", "info", "--json"]);

        match cli.command {
            Command::Db {
                action: DbAction::Info { json, .. },
            } => {
                assert!(json);
            }
            other => panic!("expected db info command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_db_info_name_and_instance() {
        let result = Cli::try_parse_from(["elastane", "db", "info", "my-db", "--instance", "https://host"]);
        assert!(result.is_err(), "expected clap to reject NAME with --instance");
    }

    #[test]
    fn clap_parses_db_layers_default() {
        let cli = Cli::parse_from(["elastane", "db", "layers"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Layers {
                        name,
                        tier,
                        instance,
                        project,
                        json,
                    },
            } => {
                assert_eq!(name, None);
                assert_eq!(tier, None);
                assert_eq!(instance, None);
                assert_eq!(project, None);
                assert!(!json);
            }
            other => panic!("expected db layers command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_layers_with_tier_filter() {
        let cli = Cli::parse_from(["elastane", "db", "layers", "my-db", "--tier", "user"]);

        match cli.command {
            Command::Db {
                action: DbAction::Layers { name, tier, .. },
            } => {
                assert_eq!(name.as_deref(), Some("my-db"));
                assert_eq!(tier.as_deref(), Some("user"));
            }
            other => panic!("expected db layers command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_layers_with_instance_and_json() {
        let cli = Cli::parse_from(["elastane", "db", "layers", "--instance", "https://host", "--json"]);

        match cli.command {
            Command::Db {
                action: DbAction::Layers {
                    name, instance, json, ..
                },
            } => {
                assert_eq!(name, None);
                assert_eq!(instance.as_deref(), Some("https://host"));
                assert!(json);
            }
            other => panic!("expected db layers command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_db_layers_name_and_instance() {
        let result = Cli::try_parse_from(["elastane", "db", "layers", "my-db", "--instance", "https://host"]);
        assert!(result.is_err(), "expected clap to reject NAME with --instance");
    }

    #[test]
    fn db_instance_override_prefers_name_as_local_slug() {
        assert_eq!(
            db_instance_override(Some("my-db".to_string()), None),
            Some("local://my-db".to_string()),
        );
    }

    #[test]
    fn db_instance_override_passes_instance_through() {
        assert_eq!(
            db_instance_override(None, Some("https://host:8080".to_string())),
            Some("https://host:8080".to_string()),
        );
    }

    #[test]
    fn db_instance_override_returns_none_when_neither_set() {
        assert_eq!(db_instance_override(None, None), None);
    }

    #[test]
    fn render_db_info_json_outputs_response_shape() {
        use elastane_protocol::{ListTiersResponse, TierInfoDto};

        let response = ListTiersResponse {
            tiers: vec![TierInfoDto {
                name: "shared".to_string(),
                priority: 0,
                layer_count: 2,
                consensus_threshold: 1,
                auto_materialize: false,
            }],
        };
        // Render should succeed; we don't capture stdout, but a successful
        // serialization confirms the JSON path works.
        render_db_info(&response, true).unwrap();
        render_db_info(&response, false).unwrap();
    }

    #[test]
    fn render_db_layers_filters_by_tier() {
        use elastane_protocol::{LayerInfoDto, ListLayersResponse};

        let response = ListLayersResponse {
            layers: vec![
                LayerInfoDto {
                    layer_id: LayerId::new("shared").unwrap(),
                    name: "Shared".to_string(),
                    tier: "shared".to_string(),
                    priority: 0,
                    selectors: BTreeMap::new(),
                    writable: false,
                    parent_layer_id: None,
                },
                LayerInfoDto {
                    layer_id: LayerId::new("alice").unwrap(),
                    name: "Alice".to_string(),
                    tier: "user".to_string(),
                    priority: 1,
                    selectors: BTreeMap::new(),
                    writable: true,
                    parent_layer_id: Some(LayerId::new("shared").unwrap()),
                },
            ],
        };
        // Filter that matches only one layer.
        render_db_layers(&response, Some("user"), false).unwrap();
        // Filter that matches none — exercises the empty branch.
        render_db_layers(&response, Some("nonexistent"), false).unwrap();
        // JSON path.
        render_db_layers(&response, None, true).unwrap();
    }

    #[test]
    fn db_info_shows_hierarchy_and_layer_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["shared", "language", "user"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();

        let configs = TierConfigMap::new();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "Alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &BTreeMap::new(),
            )
            .unwrap();
        drop(manager);

        let state = load_registry_state(db_dir).unwrap();
        assert_eq!(tier_names(&state.hierarchy), vec!["shared", "language", "user"]);

        let shared_count = state.layers.iter().filter(|l| l.tier.as_str() == "shared").count();
        let language_count = state.layers.iter().filter(|l| l.tier.as_str() == "language").count();
        let user_count = state.layers.iter().filter(|l| l.tier.as_str() == "user").count();
        assert_eq!(shared_count, 1);
        assert_eq!(language_count, 0);
        assert_eq!(user_count, 1);
    }

    #[test]
    fn db_layers_lists_registered_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["shared", "user"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();

        let configs = TierConfigMap::new();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        let mut selectors = BTreeMap::new();
        selectors.insert("user".to_string(), "alice".to_string());

        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "Alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &selectors,
            )
            .unwrap();
        drop(manager);

        let state = load_registry_state(db_dir).unwrap();
        assert_eq!(state.layers.len(), 2);

        // Filter by tier
        let user_layers: Vec<_> = state.layers.iter().filter(|l| l.tier.as_str() == "user").collect();
        assert_eq!(user_layers.len(), 1);
        assert_eq!(user_layers[0].layer_id.as_str(), "alice");
        assert_eq!(user_layers[0].selectors.get("user"), Some(&"alice".to_string()));
    }

    #[test]
    fn clap_parses_db_materialize_status() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "my-db",
            "status",
            "mem::setup-guide",
            "--trigger-layer",
            "alice",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action:
                            MaterializeAction::Status {
                                canonical_id,
                                trigger_layer,
                            },
                    },
            } => {
                assert_eq!(name, "my-db");
                assert_eq!(canonical_id, "mem::setup-guide");
                assert_eq!(trigger_layer, "alice");
            }
            other => panic!("expected db materialize status, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_materialize_dry_run() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "default",
            "dry-run",
            "mem::setup-guide",
            "--trigger-layer",
            "bob",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action:
                            MaterializeAction::DryRun {
                                canonical_id,
                                trigger_layer,
                            },
                    },
            } => {
                assert_eq!(name, "default");
                assert_eq!(canonical_id, "mem::setup-guide");
                assert_eq!(trigger_layer, "bob");
            }
            other => panic!("expected db materialize dry-run, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_materialize_trigger_default_actor() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "default",
            "trigger",
            "mem::setup-guide",
            "--trigger-layer",
            "alice",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action:
                            MaterializeAction::Trigger {
                                canonical_id,
                                trigger_layer,
                                actor,
                            },
                    },
            } => {
                assert_eq!(name, "default");
                assert_eq!(canonical_id, "mem::setup-guide");
                assert_eq!(trigger_layer, "alice");
                assert_eq!(actor, "cli");
            }
            other => panic!("expected db materialize trigger, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_materialize_trigger_custom_actor() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "default",
            "trigger",
            "mem::setup-guide",
            "--trigger-layer",
            "alice",
            "--actor",
            "ops-team",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action:
                            MaterializeAction::Trigger {
                                canonical_id,
                                trigger_layer,
                                actor,
                            },
                    },
            } => {
                assert_eq!(name, "default");
                assert_eq!(canonical_id, "mem::setup-guide");
                assert_eq!(trigger_layer, "alice");
                assert_eq!(actor, "ops-team");
            }
            other => panic!("expected db materialize trigger, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_materialize_page_copies() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "my-db",
            "page-copies",
            "--layer",
            "shared",
        ]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action:
                            MaterializeAction::PageCopies {
                                layer,
                                all_layers,
                                json,
                            },
                    },
            } => {
                assert_eq!(name, "my-db");
                assert_eq!(layer.as_deref(), Some("shared"));
                assert!(!all_layers);
                assert!(!json);
            }
            other => panic!("expected db materialize page-copies, got {other:?}"),
        }

        let cli = Cli::parse_from(["elastane", "db", "materialize", "page-copies", "--all-layers", "--json"]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        action:
                            MaterializeAction::PageCopies {
                                layer,
                                all_layers,
                                json,
                            },
                        ..
                    },
            } => {
                assert_eq!(layer, None);
                assert!(all_layers);
                assert!(json);
            }
            other => panic!("expected db materialize page-copies, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_page_decrees() {
        let cli = Cli::parse_from(["elastane", "db", "page-decrees", "my-db", "--layer", "shared", "--json"]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::PageDecrees {
                        name,
                        layer,
                        all_layers,
                        json,
                    },
            } => {
                assert_eq!(name, "my-db");
                assert_eq!(layer.as_deref(), Some("shared"));
                assert!(!all_layers);
                assert!(json);
            }
            other => panic!("expected db page-decrees, got {other:?}"),
        }
        assert!(Cli::try_parse_from(["elastane", "db", "page-decrees"]).is_err());
    }

    #[test]
    fn clap_parses_retire_page_ids_and_source() {
        let cli = Cli::parse_from([
            "elastane",
            "retire",
            "page",
            "--layer",
            "shared",
            "--confirm",
            "ingest:doc:docs:guide.md",
        ]);
        match cli.command {
            Command::Retire {
                action:
                    retire_cmd::RetireAction::Page {
                        layer,
                        confirm,
                        page_key,
                        ..
                    },
            } => {
                assert_eq!(layer, "shared");
                assert!(confirm);
                assert_eq!(page_key, "ingest:doc:docs:guide.md");
            }
            other => panic!("expected retire page, got {other:?}"),
        }

        let cli = Cli::parse_from(["elastane", "retire", "ids", "--layer", "shared", "ingest:a", "ingest:b"]);
        match cli.command {
            Command::Retire {
                action: retire_cmd::RetireAction::Ids { confirm, ids, .. },
            } => {
                assert!(!confirm, "a retire previews unless --confirm is passed");
                assert_eq!(ids, ["ingest:a", "ingest:b"]);
            }
            other => panic!("expected retire ids, got {other:?}"),
        }

        let cli = Cli::parse_from([
            "elastane",
            "retire",
            "source",
            "--layer",
            "shared",
            "--force",
            "@repo/github.com/org/web",
        ]);
        match cli.command {
            Command::Retire {
                action: retire_cmd::RetireAction::Source { force, source, .. },
            } => {
                assert!(force);
                assert_eq!(source, "@repo/github.com/org/web");
            }
            other => panic!("expected retire source, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["elastane", "retire", "page", "ingest:doc:a:b"]).is_err());
        assert!(Cli::try_parse_from(["elastane", "retire", "ids", "--layer", "shared"]).is_err());
    }

    #[test]
    fn clap_requires_one_of_layer_or_all_layers_for_page_copies() {
        assert!(Cli::try_parse_from(["elastane", "db", "materialize", "page-copies"]).is_err());
        assert!(
            Cli::try_parse_from([
                "elastane",
                "db",
                "materialize",
                "page-copies",
                "--layer",
                "a",
                "--all-layers"
            ])
            .is_err()
        );
    }

    #[test]
    fn page_copies_output_lists_rows_or_none() {
        let copy = elastane_engine::PageCopy {
            layer: "shared".to_owned(),
            canonical_id: "ingest:doc:docs:g.md:intro".to_owned(),
            signals: vec!["provenance".to_owned(), "timeline".to_owned()],
            materialized_from: Some("alice,bob".to_owned()),
        };
        let text = format_page_copies(std::slice::from_ref(&copy), false).unwrap();
        assert!(text.contains("shared  ingest:doc:docs:g.md:intro  found-by=provenance+timeline"));
        assert!(text.contains("materialized-from=alice,bob"));

        let json = format_page_copies(std::slice::from_ref(&copy), true).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed[0]["canonical_id"], "ingest:doc:docs:g.md:intro");
        assert_eq!(parsed[0]["signals"][1], "timeline");

        assert!(format_page_copies(&[], false).unwrap().contains("(none)"));
        assert_eq!(format_page_copies(&[], true).unwrap(), "[]");
    }

    #[test]
    fn materialize_refuses_a_page_owned_id_with_a_clear_cli_error() {
        let err = map_materialize_error(elastane_engine::Error::PageOwnedId {
            canonical_id: "ingest:doc:docs:g.md:intro".to_owned(),
            guidance: "ingest the source into the target layer directly",
        });
        let CliError::Materialize { reason } = err else {
            panic!("expected a materialize error");
        };
        assert!(reason.contains("page-owned"));
        assert!(reason.contains("ingest the source into the target layer directly"));
        assert!(!reason.contains("Quorum"));
    }

    #[test]
    fn clap_parses_db_materialize_config_set() {
        // `config` is a subcommand name, so the db-slug positional falls back to
        // its default and the config action carries its own flags.
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "materialize",
            "config",
            "set",
            "--tier",
            "shared",
            "--auto",
            "on",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Materialize {
                        name,
                        action: MaterializeAction::Config { action },
                    },
            } => {
                assert_eq!(name, "default");
                match action {
                    materialize_config_cmd::MaterializeConfigAction::Set { tier, auto, .. } => {
                        assert_eq!(tier, "shared");
                        assert_eq!(auto, materialize_config_cmd::AutoSetting::On);
                    }
                    other => panic!("expected materialize config set, got {other:?}"),
                }
            }
            other => panic!("expected db materialize config, got {other:?}"),
        }
    }

    #[test]
    fn materialize_status_detects_consensus() {
        use elastane_core::{ContextTree, ImportMetadata, Layer, Priority, Subgraph};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["shared", "user"]);
        let mut configs = TierConfigMap::new();
        configs.insert(
            TierName::new("user").unwrap(),
            elastane_core::TierConfig {
                consensus_threshold: 2,
                materialization_strategy: elastane_core::MaterializationStrategy::CopyWinner,
                auto_materialize: false,
            },
        );

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        let mut alice_sel = BTreeMap::new();
        alice_sel.insert("user".to_string(), "alice".to_string());
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "Alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &alice_sel,
            )
            .unwrap();
        let mut bob_sel = BTreeMap::new();
        bob_sel.insert("user".to_string(), "bob".to_string());
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "Bob",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &bob_sel,
            )
            .unwrap();

        // Insert matching facts into alice and bob layers.
        let subgraph = Subgraph {
            canonical_id: "mem::setup-guide".to_string(),
            label: "Concept".to_string(),
            properties: {
                let mut m = HashMap::new();
                m.insert("content".to_string(), grafeo::Value::String("guide".into()));
                m
            },
            edges: vec![],
        };
        let meta = ImportMetadata {
            provenance: None,
            sync: None,
        };

        let alice_db = manager.get_or_open_layer(&LayerId::new("alice").unwrap()).unwrap();
        let alice_layer =
            elastane_layer::SeparateDbLayer::from_db(alice_db, LayerId::new("alice").unwrap(), Priority::new(20));
        alice_layer.import_subgraph(&subgraph, &meta).unwrap();

        let bob_db = manager.get_or_open_layer(&LayerId::new("bob").unwrap()).unwrap();
        let bob_layer =
            elastane_layer::SeparateDbLayer::from_db(bob_db, LayerId::new("bob").unwrap(), Priority::new(20));
        bob_layer.import_subgraph(&subgraph, &meta).unwrap();

        // Single-file databases hold an exclusive file lock, so release every
        // layer handle before reopening the slug below.
        drop(alice_layer);
        drop(bob_layer);
        drop(manager);

        // Build a layer stack with context tree and evaluate consensus.
        let state = load_registry_state(db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(db_dir, state.hierarchy.clone()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let tree = ContextTree::build(&state.layers, &state.hierarchy).unwrap();
        stack.set_context_tree(tree);

        let report = stack
            .report_conflicts_in_context_for_tier("mem::setup-guide", "alice")
            .unwrap();
        assert!(report.quorum_met);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].layer_count, 2);
        assert!(report.groups[0].is_winner);
    }

    #[test]
    fn materialize_trigger_creates_entity_in_target() {
        use elastane_core::{ContextTree, ImportMetadata, Layer, Priority, Subgraph};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["shared", "user"]);
        let mut configs = TierConfigMap::new();
        configs.insert(
            TierName::new("user").unwrap(),
            elastane_core::TierConfig {
                consensus_threshold: 2,
                materialization_strategy: elastane_core::MaterializationStrategy::CopyWinner,
                auto_materialize: false,
            },
        );

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "Shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        let mut alice_sel = BTreeMap::new();
        alice_sel.insert("user".to_string(), "alice".to_string());
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "Alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &alice_sel,
            )
            .unwrap();
        let mut bob_sel = BTreeMap::new();
        bob_sel.insert("user".to_string(), "bob".to_string());
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "Bob",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &bob_sel,
            )
            .unwrap();

        let subgraph = Subgraph {
            canonical_id: "mem::setup-guide".to_string(),
            label: "Concept".to_string(),
            properties: {
                let mut m = HashMap::new();
                m.insert("content".to_string(), grafeo::Value::String("guide".into()));
                m
            },
            edges: vec![],
        };
        let meta = ImportMetadata {
            provenance: None,
            sync: None,
        };

        let alice_db = manager.get_or_open_layer(&LayerId::new("alice").unwrap()).unwrap();
        let alice_layer =
            elastane_layer::SeparateDbLayer::from_db(alice_db, LayerId::new("alice").unwrap(), Priority::new(20));
        alice_layer.import_subgraph(&subgraph, &meta).unwrap();

        let bob_db = manager.get_or_open_layer(&LayerId::new("bob").unwrap()).unwrap();
        let bob_layer =
            elastane_layer::SeparateDbLayer::from_db(bob_db, LayerId::new("bob").unwrap(), Priority::new(20));
        bob_layer.import_subgraph(&subgraph, &meta).unwrap();

        // Single-file databases hold an exclusive file lock, so release every
        // layer handle before reopening the slug below.
        drop(alice_layer);
        drop(bob_layer);
        drop(manager);

        // Build stack and trigger materialization.
        let state = load_registry_state(db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(db_dir, state.hierarchy.clone()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let tree = ContextTree::build(&state.layers, &state.hierarchy).unwrap();
        stack.set_context_tree(tree);

        let result = stack
            .materialize_by_consensus("mem::setup-guide", "alice", "test", None)
            .unwrap();
        assert!(result.is_some());
        let cascade = result.unwrap();
        assert_eq!(cascade.tiers.len(), 1);

        // Verify the entity exists in the shared layer.
        let shared_db = manager.get_layer(&LayerId::new("shared").unwrap()).unwrap();
        let shared_layer =
            elastane_layer::SeparateDbLayer::from_db(shared_db, LayerId::new("shared").unwrap(), Priority::new(10));
        let node = shared_layer.node_by_canonical_id("mem::setup-guide").unwrap();
        assert!(node.is_some());

        // The materialization committed its entry with the data, under the caller's actor, and left nothing pending.
        let timeline = manager.timeline().unwrap();
        let entries = timeline.query_entity("mem::setup-guide").unwrap();
        let materialized: Vec<_> = entries
            .iter()
            .filter(|entry| matches!(entry.action, elastane_timeline::ChangeAction::Materialize { .. }))
            .collect();
        assert_eq!(materialized.len(), 1, "{entries:?}");
        assert_eq!(materialized[0].actor, "test");
        assert!(
            entries.iter().all(|entry| entry.actor != "outbox-recovery"),
            "{entries:?}"
        );
    }

    // ── Embedding model lock tests ──────────────────────────────────

    #[test]
    fn clap_parses_db_embedding_force_flag() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "embedding",
            "--provider",
            "openai",
            "--model",
            "text-embedding-3-small",
            "--dimensions",
            "1536",
            "--api-key-env",
            "OPENAI_API_KEY",
            "--force",
        ]);

        match cli.command {
            Command::Db {
                action: DbAction::Embedding { force, .. },
            } => {
                assert!(force);
            }
            other => panic!("expected db embedding command, got {other:?}"),
        }
    }

    #[test]
    fn clap_db_embedding_force_defaults_false() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "embedding",
            "--provider",
            "openai",
            "--model",
            "text-embedding-3-small",
            "--dimensions",
            "1536",
            "--api-key-env",
            "OPENAI_API_KEY",
        ]);

        match cli.command {
            Command::Db {
                action: DbAction::Embedding { force, .. },
            } => {
                assert!(!force);
            }
            other => panic!("expected db embedding command, got {other:?}"),
        }
    }

    #[test]
    fn embedding_lock_no_existing_config() {
        let result = check_embedding_lock(
            None,
            &EmbeddingConfig {
                provider: "openai".to_string(),
                model: "text-embedding-3-small".to_string(),
                dimensions: 1536,
                api_key_env: "OPENAI_API_KEY".to_string(),
                digest: None,
            },
            false,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn embedding_lock_same_config() {
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&config), &config, false);
        assert!(result.is_ok());
    }

    #[test]
    fn embedding_lock_api_key_only_change_allowed() {
        let existing = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "NEW_OPENAI_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&existing), &new, false);
        assert!(result.is_ok());
    }

    #[test]
    fn embedding_lock_errors_on_model_change_without_force() {
        let existing = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&existing), &new, false);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("locked"), "expected lock error, got: {err}");
        assert!(err.contains("--force"), "expected --force hint, got: {err}");
    }

    #[test]
    fn embedding_lock_force_allows_model_change() {
        let existing = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&existing), &new, true);
        assert!(result.is_ok(), "a forced change is allowed: {result:?}");
    }

    fn embedding_output<'a>(
        previous_config: Option<&'a migration_notice::ConfigSummary>,
        migration_notice: Option<&'a migration_notice::MigrationNotice>,
    ) -> serde_json::Value {
        serde_json::to_value(EmbeddingOutput {
            database: "d",
            provider: "voyage",
            model: "voyage-3",
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY",
            config_id: 2,
            digest: None,
            previous_config,
            migration_notice,
        })
        .unwrap()
    }

    #[test]
    fn embedding_output_omits_previous_config_and_notice_when_absent() {
        let value = embedding_output(None, None);
        assert!(value.get("previous_config").is_none());
        assert!(value.get("migration_notice").is_none());
        assert!(value.get("digest").is_none());
    }

    #[test]
    fn embedding_output_carries_previous_config_and_notice() {
        let previous = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };
        let classification = migration_notice::classify(Some(&previous), &new, 1, 2);
        let notice = build_embedding_notice("d", classification, Some(&previous), &new)
            .unwrap()
            .expect("pending nodes fire the notice");
        let summary = migration_notice::ConfigSummary::from(&previous);

        let value = embedding_output(Some(&summary), Some(&notice));
        assert_eq!(value["previous_config"]["provider"], "openai");
        assert_eq!(value["previous_config"]["dimensions"], 1536);
        assert!(value["previous_config"].get("digest").is_none());
        assert!(value["migration_notice"]["config"]["previous"].get("digest").is_none());
        assert_eq!(value["migration_notice"]["classification"]["pending_unstamped"], 1);
        assert_eq!(value["migration_notice"]["classification"]["pending_other_stamp"], 2);
        assert_eq!(
            value["migration_notice"]["steps"][1]["precondition"]["api_key_env"],
            "VOYAGE_API_KEY"
        );
        assert_eq!(value["migration_notice"], serde_json::to_value(&notice).unwrap());
    }

    #[test]
    fn build_embedding_notice_is_silent_without_pending_or_digest_change() {
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "m".to_string(),
            dimensions: 8,
            api_key_env: "K".to_string(),
            digest: None,
        };
        let classification = migration_notice::classify(Some(&config), &config, 0, 0);
        assert!(
            build_embedding_notice("d", classification, Some(&config), &config)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn build_embedding_notice_uses_local_precondition_for_ollama() {
        let config = EmbeddingConfig {
            provider: "ollama".to_string(),
            model: "nomic".to_string(),
            dimensions: 8,
            api_key_env: "K".to_string(),
            digest: Some("sha256:a".to_string()),
        };
        let classification = migration_notice::classify(None, &config, 1, 0);
        let notice = build_embedding_notice("d", classification, None, &config)
            .unwrap()
            .unwrap();
        assert!(
            notice
                .render()
                .contains("run the local Ollama server with the model nomic available")
        );
    }

    #[test]
    fn embedding_lock_errors_on_provider_change_only() {
        let existing = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "mistral".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&existing), &new, false);
        assert!(result.is_err());
    }

    // ── Migrate-metadata tests ──────────────────────────────────────

    #[test]
    fn migrate_metadata_stamps_nodes_missing_config_id() {
        use elastane_core::{EmbeddingConfig, Layer, Priority};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["base"]);
        let configs = TierConfigMap::new();

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("layer1").unwrap(),
                "Layer1",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        // Store embedding config to get a config ID.
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let config_id = manager.registry().unwrap().store_embedding_config(&config).unwrap();

        // Insert Memory nodes WITHOUT embedding_config_id.
        let layer_db = manager.get_or_open_layer(&LayerId::new("layer1").unwrap()).unwrap();
        let layer =
            elastane_layer::SeparateDbLayer::from_db(layer_db, LayerId::new("layer1").unwrap(), Priority::new(10));
        for i in 0..3 {
            let mut props = HashMap::new();
            props.insert(
                "canonical_id".to_owned(),
                grafeo::Value::String(format!("node-{i}").into()),
            );
            props.insert("body".to_owned(), grafeo::Value::String("test content".into()));
            layer.insert_node("Memory", props).unwrap();
        }

        // Single-file databases hold an exclusive file lock, so release the
        // layer handle before reopening the slug below.
        drop(layer);
        drop(manager);

        // Run migrate-metadata (non-dry-run).
        db_migrate_metadata_at(db_dir, false).unwrap();

        // Verify all nodes now have embedding_config_id.
        let state = load_registry_state(db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(db_dir, state.hierarchy.clone()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("layer1").unwrap();

        let result = layer
            .execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.embedding_config_id")
            .unwrap();

        assert_eq!(result.rows().len(), 3);
        for row in result.rows() {
            match &row[1] {
                grafeo::Value::Int64(id) => assert_eq!(*id, config_id),
                other => panic!("expected Int64, got {other:?}"),
            }
        }
    }

    #[test]
    fn scan_pending_embeddings_splits_unstamped_from_other_stamps() {
        use elastane_core::{Layer, Priority};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();
        let h = hierarchy(&["base"]);
        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager
            .registry()
            .unwrap()
            .store_hierarchy(&h, &TierConfigMap::new())
            .unwrap();
        let layer_id = LayerId::new("layer1").unwrap();
        manager
            .create_layer(
                &layer_id,
                "Layer1",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        let layer_db = manager.get_or_open_layer(&layer_id).unwrap();
        let layer = elastane_layer::SeparateDbLayer::from_db(layer_db, layer_id.clone(), Priority::new(10));
        // One unstamped node, one embedded node stamped with each of two ids, one
        // node stamped with id 1 that holds no embedding, and one retired unstamped
        // node.
        let nodes: [(&str, Option<i64>, bool, bool); 5] = [
            ("unstamped", None, false, false),
            ("stamped-1", Some(1), false, true),
            ("stamped-2", Some(2), false, true),
            ("stamped-1-empty", Some(1), false, false),
            ("retired", None, true, false),
        ];
        for (cid, stamp, retired, embedded) in nodes {
            let mut props = HashMap::new();
            props.insert("canonical_id".to_owned(), grafeo::Value::String(cid.into()));
            props.insert("body".to_owned(), grafeo::Value::String("text".into()));
            if embedded {
                props.insert("embedding".to_owned(), grafeo::Value::from(&[0.1_f32, 0.2, 0.3][..]));
            }
            if let Some(id) = stamp {
                props.insert("embedding_config_id".to_owned(), grafeo::Value::Int64(id));
            }
            if retired {
                props.insert("retired_at".to_owned(), grafeo::Value::Int64(1));
            }
            layer.insert_node("Memory", props).unwrap();
        }
        drop(layer);

        // A node stamped with the target that holds no embedding is not a config
        // change, so it counts in neither half at the target.
        assert_eq!(scan_pending_embeddings(&manager, db_dir, Some(1)).unwrap(), (1, 1));
        // Under another target every stamped node differs, the empty one included.
        assert_eq!(scan_pending_embeddings(&manager, db_dir, Some(9)).unwrap(), (1, 3));
        assert_eq!(scan_pending_embeddings(&manager, db_dir, None).unwrap(), (1, 3));
    }

    #[test]
    fn migrate_metadata_dry_run_does_not_modify() {
        use elastane_core::{EmbeddingConfig, Layer, Priority};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["base"]);
        let configs = TierConfigMap::new();

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("layer1").unwrap(),
                "Layer1",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        manager.registry().unwrap().store_embedding_config(&config).unwrap();

        let layer_db = manager.get_or_open_layer(&LayerId::new("layer1").unwrap()).unwrap();
        let layer =
            elastane_layer::SeparateDbLayer::from_db(layer_db, LayerId::new("layer1").unwrap(), Priority::new(10));
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), grafeo::Value::String("node-0".into()));
        props.insert("body".to_owned(), grafeo::Value::String("test".into()));
        layer.insert_node("Memory", props).unwrap();

        // Single-file databases hold an exclusive file lock, so release the
        // layer handle before reopening the slug below.
        drop(layer);
        drop(manager);

        // Run dry-run.
        db_migrate_metadata_at(db_dir, true).unwrap();

        // Verify node still has no embedding_config_id.
        let state = load_registry_state(db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(db_dir, state.hierarchy.clone()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("layer1").unwrap();

        let result = layer
            .execute_query(
                "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n.embedding_config_id IS NULL RETURN n.canonical_id",
            )
            .unwrap();
        assert_eq!(result.rows().len(), 1);
    }

    #[test]
    fn migrate_metadata_skips_already_stamped_nodes() {
        use elastane_core::{EmbeddingConfig, Layer, Priority};

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["base"]);
        let configs = TierConfigMap::new();

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("layer1").unwrap(),
                "Layer1",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let config_id = manager.registry().unwrap().store_embedding_config(&config).unwrap();

        let layer_db = manager.get_or_open_layer(&LayerId::new("layer1").unwrap()).unwrap();
        let layer =
            elastane_layer::SeparateDbLayer::from_db(layer_db, LayerId::new("layer1").unwrap(), Priority::new(10));

        // Insert one node WITH config_id and one WITHOUT.
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), grafeo::Value::String("stamped".into()));
        props.insert("embedding_config_id".to_owned(), grafeo::Value::Int64(config_id));
        layer.insert_node("Memory", props).unwrap();

        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), grafeo::Value::String("unstamped".into()));
        layer.insert_node("Memory", props).unwrap();

        // Single-file databases hold an exclusive file lock, so release the
        // layer handle before reopening the slug below.
        drop(layer);
        drop(manager);

        db_migrate_metadata_at(db_dir, false).unwrap();

        // Verify both nodes now have config_id, and total stamped was 1.
        let state = load_registry_state(db_dir).unwrap();
        let manager = DatabaseManager::open_with_registry(db_dir, state.hierarchy.clone()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("layer1").unwrap();

        let result = layer
            .execute_query(
                "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n.embedding_config_id IS NULL RETURN n.canonical_id",
            )
            .unwrap();
        assert_eq!(result.rows().len(), 0, "no nodes should remain without config_id");
    }

    #[test]
    fn migrate_metadata_errors_without_embedding_config() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path();

        let h = hierarchy(&["base"]);
        let configs = TierConfigMap::new();

        let mut manager = DatabaseManager::open_with_registry(db_dir, h.clone()).unwrap();
        manager.registry().unwrap().store_hierarchy(&h, &configs).unwrap();

        manager
            .create_layer(
                &LayerId::new("layer1").unwrap(),
                "Layer1",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        drop(manager);

        let result = db_migrate_metadata_at(db_dir, false);
        assert!(result.is_err());
    }

    #[test]
    fn embedding_lock_errors_on_dimensions_change_only() {
        let existing = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let new = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 768,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let result = check_embedding_lock(Some(&existing), &new, false);
        assert!(result.is_err());
    }

    #[test]
    fn clap_parses_db_reembed_with_layer() {
        let cli = Cli::parse_from(["elastane", "db", "reembed", "mydb", "--layer", "L1"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Reembed {
                        name,
                        layer,
                        all_layers,
                        rebuild_index,
                        dry_run,
                        force,
                        ..
                    },
            } => {
                assert_eq!(name, "mydb");
                assert_eq!(layer.as_deref(), Some("L1"));
                assert!(!all_layers);
                assert!(!rebuild_index);
                assert!(!dry_run);
                assert!(!force);
            }
            other => panic!("expected db reembed command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_crossref_with_layer() {
        let cli = Cli::parse_from(["elastane", "db", "crossref", "mydb", "--layer", "L1", "--dry-run"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Crossref {
                        name,
                        layer,
                        all_layers,
                        no_links,
                        dry_run,
                    },
            } => {
                assert_eq!(name, "mydb");
                assert_eq!(layer.as_deref(), Some("L1"));
                assert!(!all_layers);
                assert!(!no_links);
                assert!(dry_run);
            }
            other => panic!("expected db crossref command, got {other:?}"),
        }
    }

    #[test]
    fn clap_still_accepts_the_deprecated_no_links_flag() {
        let cli = Cli::parse_from(["elastane", "db", "crossref", "mydb", "--all-layers", "--no-links"]);

        match cli.command {
            Command::Db {
                action: DbAction::Crossref { no_links, .. },
            } => assert!(no_links),
            other => panic!("expected db crossref command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_enrich_docs_with_layer() {
        let cli = Cli::parse_from(["elastane", "db", "enrich-docs", "mydb", "--layer", "L1", "--dry-run"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::EnrichDocs {
                        name,
                        layer,
                        all_layers,
                        dry_run,
                        max_pages,
                        max_tokens,
                        requests_per_minute,
                        tokens_per_minute,
                    },
            } => {
                assert_eq!(name, "mydb");
                assert_eq!(layer.as_deref(), Some("L1"));
                assert!(!all_layers);
                assert!(dry_run);
                // Cost/rate controls default to unset.
                assert_eq!(max_pages, None);
                assert_eq!(max_tokens, None);
                assert_eq!(requests_per_minute, None);
                assert_eq!(tokens_per_minute, None);
            }
            other => panic!("expected db enrich-docs command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_enrich_docs_cost_and_rate_controls() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "enrich-docs",
            "mydb",
            "--all-layers",
            "--max-pages",
            "50",
            "--max-tokens",
            "100000",
            "--requests-per-minute",
            "60",
            "--tokens-per-minute",
            "40000",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::EnrichDocs {
                        all_layers,
                        max_pages,
                        max_tokens,
                        requests_per_minute,
                        tokens_per_minute,
                        ..
                    },
            } => {
                assert!(all_layers);
                assert_eq!(max_pages, Some(50));
                assert_eq!(max_tokens, Some(100_000));
                assert_eq!(requests_per_minute, Some(60));
                assert_eq!(tokens_per_minute, Some(40_000));
            }
            other => panic!("expected db enrich-docs command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_db_crossref_without_target() {
        let result = Cli::try_parse_from(["elastane", "db", "crossref", "mydb"]);
        assert!(result.is_err(), "one of --layer / --all-layers must be required");
    }

    #[test]
    fn clap_parses_db_reembed_all_layers() {
        let cli = Cli::parse_from(["elastane", "db", "reembed", "mydb", "--all-layers"]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Reembed {
                        name,
                        layer,
                        all_layers,
                        ..
                    },
            } => {
                assert_eq!(name, "mydb");
                assert!(layer.is_none());
                assert!(all_layers);
            }
            other => panic!("expected db reembed command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_reembed_full_flags() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "reembed",
            "mydb",
            "--all-layers",
            "--rebuild-index",
            "--dry-run",
            "--force",
        ]);

        match cli.command {
            Command::Db {
                action:
                    DbAction::Reembed {
                        all_layers,
                        rebuild_index,
                        dry_run,
                        force,
                        ..
                    },
            } => {
                assert!(all_layers);
                assert!(rebuild_index);
                assert!(dry_run);
                assert!(force);
            }
            other => panic!("expected db reembed command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_db_reembed_without_target() {
        let result = Cli::try_parse_from(["elastane", "db", "reembed", "mydb"]);
        assert!(
            result.is_err(),
            "expected parse error when neither --layer nor --all-layers given"
        );
    }

    #[test]
    fn clap_rejects_db_reembed_layer_with_all_layers() {
        let result = Cli::try_parse_from(["elastane", "db", "reembed", "mydb", "--layer", "L1", "--all-layers"]);
        assert!(
            result.is_err(),
            "expected parse error when --layer and --all-layers both given"
        );
    }

    #[test]
    fn clap_parses_db_gc_scan_with_layer() {
        let cli = Cli::parse_from(["elastane", "db", "gc", "mydb", "scan", "--layer", "L1"]);
        match cli.command {
            Command::Db {
                action: DbAction::Gc { name, action },
            } => {
                assert_eq!(name, "mydb");
                match action {
                    gc_cmd::GcAction::Scan {
                        layer,
                        all_layers,
                        dry_run,
                        force,
                        force_source,
                    } => {
                        assert_eq!(layer.as_deref(), Some("L1"));
                        assert!(!all_layers);
                        assert!(!dry_run);
                        assert!(!force);
                        assert!(force_source.is_empty());
                    }
                    other => panic!("expected GcAction::Scan, got {other:?}"),
                }
            }
            other => panic!("expected db gc command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_gc_scan_all_layers_dry_run_force() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "gc",
            "mydb",
            "scan",
            "--all-layers",
            "--dry-run",
            "--force",
        ]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::Gc {
                        action:
                            gc_cmd::GcAction::Scan {
                                all_layers,
                                dry_run,
                                force,
                                ..
                            },
                        ..
                    },
            } => {
                assert!(all_layers);
                assert!(dry_run);
                assert!(force);
            }
            other => panic!("expected db gc scan command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_repeated_force_source_apart_from_force() {
        let cli = Cli::parse_from([
            "elastane",
            "db",
            "gc",
            "mydb",
            "scan",
            "--all-layers",
            "--force-source",
            "@repo/github.com/org/web",
            "--force-source",
            "confluence:ENG",
        ]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::Gc {
                        action:
                            gc_cmd::GcAction::Scan {
                                force, force_source, ..
                            },
                        ..
                    },
            } => {
                assert!(!force, "a forced source does not force the layer cap");
                assert_eq!(force_source, vec!["@repo/github.com/org/web", "confluence:ENG"]);
            }
            other => panic!("expected db gc scan command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_db_gc_revive() {
        let cli = Cli::parse_from([
            "elastane", "db", "gc", "mydb", "revive", "--layer", "L1", "cid1", "cid2",
        ]);
        match cli.command {
            Command::Db {
                action:
                    DbAction::Gc {
                        action: gc_cmd::GcAction::Revive { layer, canonical_id },
                        ..
                    },
            } => {
                assert_eq!(layer, "L1");
                assert_eq!(canonical_id, vec!["cid1".to_string(), "cid2".to_string()]);
            }
            other => panic!("expected db gc revive command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_db_gc_scan_without_target() {
        let result = Cli::try_parse_from(["elastane", "db", "gc", "mydb", "scan"]);
        assert!(
            result.is_err(),
            "expected parse error when neither --layer nor --all-layers given"
        );
    }

    #[test]
    fn clap_rejects_db_gc_revive_without_canonical_id() {
        let result = Cli::try_parse_from(["elastane", "db", "gc", "mydb", "revive", "--layer", "L1"]);
        assert!(
            result.is_err(),
            "expected parse error when no canonical_id given to revive"
        );
    }

    #[test]
    fn clap_parses_credential_store_with_server() {
        let cli = Cli::parse_from(["elastane", "credential", "store", "--server", "https://host"]);
        match cli.command {
            Command::Credential {
                action: CredentialAction::Store { server, env_var },
            } => {
                assert_eq!(server.as_deref(), Some("https://host"));
                assert_eq!(env_var, None);
            }
            other => panic!("expected credential store command, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_credential_store_with_env_var() {
        let cli = Cli::parse_from(["elastane", "credential", "store", "--env-var", "OPENAI_API_KEY"]);
        match cli.command {
            Command::Credential {
                action: CredentialAction::Store { server, env_var },
            } => {
                assert_eq!(server, None);
                assert_eq!(env_var.as_deref(), Some("OPENAI_API_KEY"));
            }
            other => panic!("expected credential store command, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_credential_store_with_both_selectors() {
        let result = Cli::try_parse_from([
            "elastane",
            "credential",
            "store",
            "--server",
            "https://host",
            "--env-var",
            "OPENAI_API_KEY",
        ]);
        assert!(
            result.is_err(),
            "expected parse error when --server and --env-var both given"
        );
    }

    #[test]
    fn clap_rejects_credential_store_without_selector() {
        let result = Cli::try_parse_from(["elastane", "credential", "store"]);
        assert!(
            result.is_err(),
            "expected parse error when neither --server nor --env-var given"
        );
    }

    #[test]
    fn clap_rejects_credential_show_without_selector() {
        let result = Cli::try_parse_from(["elastane", "credential", "show"]);
        assert!(
            result.is_err(),
            "expected parse error when neither --server nor --env-var given"
        );
    }

    #[test]
    fn credential_target_from_server_arg() {
        let target = CredentialTarget::from_args(Some("https://host".to_string()), None);
        assert!(matches!(target, CredentialTarget::Server(_)));
        assert_eq!(target.key(), "https://host");
        assert_eq!(target.describe(), "https://host");
    }

    #[test]
    fn credential_target_from_env_var_arg() {
        let target = CredentialTarget::from_args(None, Some("OPENAI_API_KEY".to_string()));
        assert!(matches!(target, CredentialTarget::EnvVar(_)));
        assert_eq!(target.key(), "OPENAI_API_KEY");
        assert_eq!(target.describe(), "env var OPENAI_API_KEY");
    }

    #[test]
    fn clap_parses_logout_with_instance() {
        let cli = Cli::parse_from(["elastane", "logout", "--instance", "https://elastane.corp"]);
        match cli.command {
            Command::Logout(args) => assert_eq!(args.instance, "https://elastane.corp"),
            other => panic!("expected logout command, got {other:?}"),
        }
    }

    fn sample_login_session() -> credential::LoginSession {
        credential::LoginSession {
            issuer: "https://idp.example.com".to_string(),
            client_id: "cli-client".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            scopes: vec!["openid".to_string()],
            bearer_type: credential::BearerType::Access,
            access_token: "acc".to_string(),
            id_token: None,
            refresh_token: Some("ref".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_at: Some(1_700_003_600),
            identity: Some("user@example.com".to_string()),
            obtained_at: 1_700_000_000,
        }
    }

    #[test]
    fn render_credential_show_reports_a_static_key_and_a_login_session() {
        let target = CredentialTarget::Server("https://mem.example.com".to_string());
        let session = sample_login_session();
        let text = render_credential_show(&target, true, Some(&session), false).unwrap();
        assert!(
            text.contains("Credential found for https://mem.example.com"),
            "got {text}"
        );
        assert!(text.contains("Login session:"), "got {text}");
        assert!(text.contains("issuer:   https://idp.example.com"), "got {text}");
        assert!(text.contains("identity: user@example.com"), "got {text}");
        assert!(text.contains("bearer:   access token"), "got {text}");
        assert!(text.contains("expires:  1700003600 (epoch seconds)"), "got {text}");
    }

    #[test]
    fn render_credential_show_reports_a_session_without_a_static_key() {
        let target = CredentialTarget::Server("https://mem.example.com".to_string());
        let session = sample_login_session();
        let text = render_credential_show(&target, false, Some(&session), false).unwrap();
        // A login session shows even when no static key resolves.
        assert!(
            text.contains("No credential found for https://mem.example.com"),
            "got {text}"
        );
        assert!(text.contains("Login session:"), "got {text}");
    }

    #[test]
    fn render_credential_show_without_a_session_is_the_bare_line() {
        let target = CredentialTarget::Server("https://mem.example.com".to_string());
        let text = render_credential_show(&target, true, None, false).unwrap();
        assert_eq!(text, "Credential found for https://mem.example.com");
    }

    #[test]
    fn render_credential_show_json_includes_the_login_session() {
        let target = CredentialTarget::Server("https://mem.example.com".to_string());
        let session = sample_login_session();
        let json = render_credential_show(&target, true, Some(&session), true).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["server"], "https://mem.example.com");
        assert_eq!(value["found"], true);
        assert_eq!(value["login_session"]["issuer"], "https://idp.example.com");
        assert_eq!(value["login_session"]["identity"], "user@example.com");
        assert_eq!(value["login_session"]["bearer_type"], "access");
        assert_eq!(value["login_session"]["expires_at"], 1_700_003_600i64);
    }

    #[test]
    fn render_credential_show_json_env_var_has_no_session_field() {
        let target = CredentialTarget::EnvVar("OPENAI_API_KEY".to_string());
        let json = render_credential_show(&target, false, None, true).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["env_var"], "OPENAI_API_KEY");
        assert_eq!(value["found"], false);
        assert!(value.get("login_session").is_none(), "got {value}");
    }
}
