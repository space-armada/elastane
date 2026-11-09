use std::collections::HashMap;
use std::io::Read as IoRead;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use clap::{Subcommand, ValueEnum};
use serde::Serialize;

use elastane_core::LayerId;
use elastane_protocol::{
    CertificationStatusDto, CertifyRequest, CertifyResponse, ClearDecreeRequest, ClearDecreeResponse,
    DiversityPolicyDto, InternalizeRequest, InternalizeResponse, MemoryAddBatchRequest, MemoryAddBatchResponse,
    MemoryAddRequest, MemoryAddResponse, MemoryConfigRequest, MemoryConfigResponse, MemoryDeleteAllRequest,
    MemoryDeleteAllResponse, MemoryDeleteRequest, MemoryDeleteResponse, MemoryExportRequest, MemoryExportResponse,
    MemoryExtractRequest, MemoryExtractResponse, MemoryHistoryRequest, MemoryHistoryResponse, MemoryImportRequest,
    MemoryImportResponse, MemoryListRequest, MemoryListResponse, MemorySearchRequest, MemorySearchResponse,
    MemoryStatsRequest, MemoryStatsResponse, MemorySummarizeRequest, MemorySummarizeResponse, MemoryUpdateRequest,
    MemoryUpdateResponse, PerLayerFusionDto, RankingPolicyDto, RevokeCertificationRequest, RevokeCertificationResponse,
    TextQueryDto,
};

use crate::transport::{Transport, connect_transport_with_instance, destroy_session, post_json, resolve_user_identity};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Output format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Table,
    Json,
    Jsonl,
}

/// Decree strength for `memory add --decree` / `memory update --decree`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum DecreeStrengthArg {
    /// Wins resolution, but a contradicting lower-authority copy may be kept.
    Advisory,
    /// Wins resolution, and a contradicting copy is refused at operation time.
    Binding,
}

impl DecreeStrengthArg {
    /// Returns the canonical string stored in the `_decree_strength` property.
    fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::Binding => "binding",
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum MemoryAction {
    /// List memories with optional pagination.
    List {
        /// Maximum number of memories to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Cursor: canonical ID of the last item on the previous page.
        ///
        /// An ID can repeat across layers. Pair it with `--after-layer`. Without
        /// it, the page restarts at the first copy of this ID and runs past
        /// `--limit` until it has passed every copy.
        #[arg(long)]
        after: Option<String>,

        /// Cursor: layer of the last item on the previous page.
        #[arg(long, requires = "after")]
        after_layer: Option<String>,

        /// Restrict to a specific layer.
        #[arg(long)]
        layer: Option<String>,

        /// Keep only memories whose property equals a value: key=value.
        ///
        /// Repeat the flag to require several properties. The key is the stored property
        /// name, so a key written with `--metadata source=x` is `source`. A value parses as
        /// JSON when it can, so `count=5` matches the number 5. A JSON list such as
        /// `tag=["a","b"]` matches any of its values.
        #[arg(long)]
        filter: Vec<String>,

        /// A JSON object of filters, merged over `--filter`.
        #[arg(long)]
        filter_json: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Read a single memory by canonical ID.
    Get {
        /// Canonical ID of the memory.
        id: String,

        /// Read this layer's copy. Without it, the most authoritative copy is read.
        #[arg(long)]
        layer: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Search memories by text query.
    Search {
        /// Search query text.
        query: String,

        /// Number of results to return.
        #[arg(long, default_value_t = 10)]
        k: usize,

        /// Restrict to specific tiers (comma-separated).
        #[arg(long, value_delimiter = ',')]
        tier: Option<Vec<String>>,

        /// Minimum relevance score threshold.
        #[arg(long)]
        min_score: Option<f64>,

        /// MMR diversity lambda (0.0 = max diversity, 1.0 = max relevance).
        #[arg(long)]
        diversity_lambda: Option<f64>,

        /// MMR diversity candidate pool size.
        #[arg(long)]
        diversity_fetch_k: Option<usize>,

        /// Per-layer fusion method: "rrf" or "weighted:TEXT_W,VEC_W".
        #[arg(long)]
        per_layer_fusion: Option<String>,

        /// Include derived/materialized memories.
        #[arg(long)]
        include_derivations: bool,

        /// Return only facts with a current certification.
        #[arg(long)]
        certified_only: bool,

        /// Cross-layer ranking: "rrf", "priority-weighted", or "relevance-only".
        #[arg(long)]
        ranking: Option<String>,

        /// Show a per-hit scoring breakdown: text/vector scores, fusion
        /// method and contribution at each stage, and graph-expansion
        /// anchor/decay/discount. Captured during the actual scoring pass.
        #[arg(long)]
        explain: bool,

        /// Score only memories whose property equals a value: key=value.
        ///
        /// Repeat the flag to require several properties. See `memory list --filter`.
        #[arg(long)]
        filter: Vec<String>,

        /// A JSON object of filters, merged over `--filter`.
        #[arg(long)]
        filter_json: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Show timeline entries for a memory.
    History {
        /// Canonical ID of the memory.
        id: String,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Show per-layer memory counts.
    Stats {
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Show active memory configuration.
    Config {
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Add a new memory.
    Add {
        /// Memory content text.
        content: String,

        /// Name the new memory. Strict insert: an ID that is already taken is refused with a 409.
        /// Not combinable with --infer, which names its facts by content. Reserved prefixes
        /// (`ingest:`, `fact:`, `entity:`, `ref:`, `wiki:page:`, `page:`) are refused.
        #[arg(long = "id", conflicts_with = "infer")]
        canonical_id: Option<String>,

        /// Actor performing the write (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Memory type (e.g. "note", "fact").
        #[arg(long, rename_all = "kebab-case", name = "type")]
        memory_type: Option<String>,

        /// Target layer for the new memory.
        #[arg(long)]
        layer: Option<String>,

        /// Metadata key=value pairs (repeatable). Values are parsed as JSON, falling back to string.
        /// Not combinable with --infer.
        #[arg(long, conflicts_with = "infer")]
        metadata: Vec<String>,

        /// Full JSON object merged with --metadata (wins on key conflict).
        /// Not combinable with --infer.
        #[arg(long, conflicts_with = "infer")]
        metadata_json: Option<String>,

        /// Run fact extraction on the content.
        #[arg(long)]
        infer: bool,

        /// Author the fact as a decree of the given strength. Not combinable
        /// with --infer.
        #[arg(long, value_enum, conflicts_with = "infer")]
        decree: Option<DecreeStrengthArg>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Update an existing memory. Metadata keys merge: only the keys named change. An ingested or page ID
    /// (`ingest:`, `wiki:page:`, `page:`) is refused: ingestion and the page tools own those nodes.
    Update {
        /// Canonical ID of the memory to update.
        id: String,

        /// New memory content text. When omitted, the body and its embedding are kept.
        content: Option<String>,

        /// The layer whose copy to update. Without it, your writable layer's copy if it holds the
        /// ID, else the only visible holder.
        #[arg(long)]
        layer: Option<String>,

        /// Actor performing the write (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Memory type (e.g. "note", "fact").
        #[arg(long, rename_all = "kebab-case", name = "type")]
        memory_type: Option<String>,

        /// Metadata key=value pairs (repeatable). Values are parsed as JSON, falling back to string.
        #[arg(long)]
        metadata: Vec<String>,

        /// Full JSON object merged with --metadata (wins on key conflict).
        #[arg(long)]
        metadata_json: Option<String>,

        /// Metadata key to remove (repeatable). A key may not also be set.
        #[arg(long = "remove-metadata")]
        remove_metadata: Vec<String>,

        /// Change the decree strength of the revised node. When omitted, an
        /// existing decree is preserved.
        #[arg(long, value_enum)]
        decree: Option<DecreeStrengthArg>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Clear the decree on a memory, demoting it to an ordinary fact.
    ClearDecree {
        /// Canonical ID of the decree to clear.
        id: String,

        /// The layer whose copy to clear. Required when your writable layer does not hold the ID.
        #[arg(long)]
        layer: Option<String>,

        /// Actor performing the clear (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Certify a memory: mark it reviewed-and-validated. Requires a certifier
    /// grant on the layer.
    Certify {
        /// Canonical ID of the memory to certify.
        id: String,

        /// Layer holding the fact to certify.
        #[arg(long)]
        layer: String,

        /// Optional non-secret external review reference (a ticket ID or URL).
        #[arg(long = "ref")]
        reference: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Revoke a memory's certification. The fact survives; only the review
    /// marker is removed.
    RevokeCertification {
        /// Canonical ID of the memory whose certification to revoke.
        id: String,

        /// Layer holding the certified fact.
        #[arg(long)]
        layer: String,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Delete a single memory by canonical ID. An ingested or page ID (`ingest:`, `wiki:page:`, `page:`) is
    /// refused. Retire ingested content with `elastane retire`.
    Delete {
        /// Canonical ID of the memory to delete.
        id: String,

        /// The layer whose copy to delete. Required when your writable layer does not hold the ID.
        #[arg(long)]
        layer: Option<String>,

        /// Actor performing the delete (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Delete all memories in scope. Requires --confirm to execute. Without it, the server previews the delete.
    /// Ingested and page nodes (`ingest:`, `wiki:page:`, `page:`) are left alone and counted.
    DeleteAll {
        /// Actor performing the delete (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Restrict deletion to a specific layer.
        #[arg(long)]
        layer: Option<String>,

        /// Actually perform the deletion. Without this flag, shows what would be deleted.
        #[arg(long)]
        confirm: bool,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Copy a memory across layers (internalization).
    Internalize {
        /// Canonical ID of the memory to internalize.
        id: String,

        /// Source layer to copy from.
        #[arg(long)]
        source_layer: String,

        /// Target layer to copy into.
        #[arg(long)]
        target_layer: String,

        /// Actor performing the internalization (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Override the memory text during internalization.
        #[arg(long)]
        text_override: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Bulk add memories from stdin (JSON array or JSONL).
    AddBatch {
        /// Default actor for items that don't specify one (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Default memory type for items that don't specify one.
        #[arg(long, rename_all = "kebab-case", name = "type")]
        memory_type: Option<String>,

        /// Default target layer for items that don't specify one.
        #[arg(long)]
        layer: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Trigger LLM-driven summarization/compaction of memories. Ingested and page nodes (`ingest:`,
    /// `wiki:page:`, `page:`) are neither read nor replaced.
    Summarize {
        /// Target layer for summarization.
        #[arg(long)]
        layer: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Export a memory's subgraph as JSON.
    Export {
        /// Canonical ID of the memory to export.
        id: String,

        /// Export this layer's copy. Without it, the most authoritative copy is exported.
        #[arg(long)]
        layer: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Json)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Import a memory subgraph from stdin or file.
    Import {
        /// Actor performing the import (defaults to system username).
        #[arg(long)]
        actor: Option<String>,

        /// Target layer for the imported memory.
        #[arg(long)]
        layer: Option<String>,

        /// Path to a JSON file containing the subgraph. Reads from stdin if omitted.
        #[arg(long)]
        file: Option<PathBuf>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

pub(crate) fn run_memory(action: MemoryAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_memory_async(action))
}

async fn run_memory_async(action: MemoryAction) -> CliResult<()> {
    let (project, instance) = extract_common(&action);
    let (transport, session_id) = connect_transport_with_instance(project, instance).await?;

    let result = match action {
        MemoryAction::List {
            limit,
            after,
            after_layer,
            layer,
            filter,
            filter_json,
            output,
            ..
        } => {
            cmd_list(
                &transport,
                session_id.as_deref(),
                limit,
                after,
                after_layer,
                layer,
                parse_filter(&filter, filter_json.as_deref())?,
                output,
            )
            .await
        }
        MemoryAction::Get { id, layer, output, .. } => {
            cmd_get(&transport, session_id.as_deref(), &id, layer, output).await
        }
        MemoryAction::Search {
            query,
            k,
            tier,
            min_score,
            diversity_lambda,
            diversity_fetch_k,
            per_layer_fusion,
            include_derivations,
            certified_only,
            ranking,
            explain,
            filter,
            filter_json,
            output,
            ..
        } => {
            cmd_search(
                &transport,
                session_id.as_deref(),
                &query,
                k,
                tier,
                min_score,
                diversity_lambda,
                diversity_fetch_k,
                per_layer_fusion.as_deref(),
                include_derivations,
                certified_only,
                ranking.as_deref(),
                explain,
                parse_filter(&filter, filter_json.as_deref())?,
                output,
            )
            .await
        }
        MemoryAction::History { id, output, .. } => cmd_history(&transport, session_id.as_deref(), &id, output).await,
        MemoryAction::Stats { output, .. } => cmd_stats(&transport, session_id.as_deref(), output).await,
        MemoryAction::Config { output, .. } => cmd_config(&transport, session_id.as_deref(), output).await,
        MemoryAction::Add {
            content,
            canonical_id,
            actor,
            memory_type,
            layer,
            metadata,
            metadata_json,
            infer,
            decree,
            output,
            ..
        } => {
            cmd_add(
                &transport,
                session_id.as_deref(),
                content,
                canonical_id,
                actor,
                memory_type,
                layer,
                &metadata,
                metadata_json.as_deref(),
                infer,
                decree,
                output,
            )
            .await
        }
        MemoryAction::Update {
            id,
            content,
            layer,
            actor,
            memory_type,
            metadata,
            metadata_json,
            remove_metadata,
            decree,
            output,
            ..
        } => {
            cmd_update(
                &transport,
                session_id.as_deref(),
                &id,
                content,
                layer,
                actor,
                memory_type,
                &metadata,
                metadata_json.as_deref(),
                remove_metadata,
                decree,
                output,
            )
            .await
        }
        MemoryAction::ClearDecree {
            id,
            layer,
            actor,
            output,
            ..
        } => cmd_clear_decree(&transport, session_id.as_deref(), &id, layer, actor, output).await,
        MemoryAction::Certify {
            id,
            layer,
            reference,
            output,
            ..
        } => cmd_certify(&transport, session_id.as_deref(), &id, &layer, reference, output).await,
        MemoryAction::RevokeCertification { id, layer, output, .. } => {
            cmd_revoke_certification(&transport, session_id.as_deref(), &id, &layer, output).await
        }
        MemoryAction::Delete {
            id,
            layer,
            actor,
            output,
            ..
        } => cmd_delete(&transport, session_id.as_deref(), &id, layer, actor, output).await,
        MemoryAction::DeleteAll {
            actor,
            layer,
            confirm,
            output,
            ..
        } => cmd_delete_all(&transport, session_id.as_deref(), actor, layer, confirm, output).await,
        MemoryAction::Internalize {
            id,
            source_layer,
            target_layer,
            actor,
            text_override,
            output,
            ..
        } => {
            cmd_internalize(
                &transport,
                session_id.as_deref(),
                &id,
                &source_layer,
                &target_layer,
                actor,
                text_override,
                output,
            )
            .await
        }
        MemoryAction::AddBatch {
            actor,
            memory_type,
            layer,
            output,
            ..
        } => cmd_add_batch(&transport, session_id.as_deref(), actor, memory_type, layer, output).await,
        MemoryAction::Summarize { layer, output, .. } => {
            cmd_summarize(&transport, session_id.as_deref(), layer, output).await
        }
        MemoryAction::Export { id, layer, output, .. } => {
            cmd_export(&transport, session_id.as_deref(), &id, layer, output).await
        }
        MemoryAction::Import {
            actor,
            layer,
            file,
            output,
            ..
        } => cmd_import(&transport, session_id.as_deref(), actor, layer, file, output).await,
    };

    if let Some(sid) = &session_id {
        destroy_session(&transport, sid).await;
    }

    result
}

/// Extract the common `--project` and `--instance` fields from any variant.
fn extract_common(action: &MemoryAction) -> (Option<&Path>, Option<&str>) {
    match action {
        MemoryAction::List { project, instance, .. }
        | MemoryAction::Get { project, instance, .. }
        | MemoryAction::Search { project, instance, .. }
        | MemoryAction::History { project, instance, .. }
        | MemoryAction::Stats { project, instance, .. }
        | MemoryAction::Config { project, instance, .. }
        | MemoryAction::Add { project, instance, .. }
        | MemoryAction::Update { project, instance, .. }
        | MemoryAction::ClearDecree { project, instance, .. }
        | MemoryAction::Certify { project, instance, .. }
        | MemoryAction::RevokeCertification { project, instance, .. }
        | MemoryAction::Delete { project, instance, .. }
        | MemoryAction::DeleteAll { project, instance, .. }
        | MemoryAction::Internalize { project, instance, .. }
        | MemoryAction::AddBatch { project, instance, .. }
        | MemoryAction::Summarize { project, instance, .. }
        | MemoryAction::Export { project, instance, .. }
        | MemoryAction::Import { project, instance, .. } => (project.as_deref(), instance.as_deref()),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn cmd_list(
    transport: &Transport,
    session_id: Option<&str>,
    limit: usize,
    after: Option<String>,
    after_layer: Option<String>,
    layer: Option<String>,
    filter: Option<HashMap<String, serde_json::Value>>,
    output: OutputFormat,
) -> CliResult<()> {
    let after_layer = after_layer
        .map(|s| {
            LayerId::new(&s).map_err(|e| CliError::Validation {
                reason: format!("invalid --after-layer: {e}"),
            })
        })
        .transpose()?;
    let request = MemoryListRequest {
        layer_id: parse_layer(layer, "--layer")?,
        limit: Some(limit),
        after,
        after_layer,
        filter,
    };
    let bytes = post_json(transport, "/memory/list", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryListResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json => print_json(&response),
        OutputFormat::Jsonl => {
            for m in &response.memories {
                print_json_line(m);
            }
        }
        OutputFormat::Table => {
            let headers = &["ID", "LAYER", "TYPE", "CONTENT"];
            let rows: Vec<Vec<String>> = response
                .memories
                .iter()
                .map(|m| {
                    vec![
                        m.canonical_id.clone(),
                        m.source_layer.as_str().to_owned(),
                        m.memory_type.as_deref().unwrap_or("-").to_owned(),
                        truncate(&m.content, 60),
                    ]
                })
                .collect();
            print_table(headers, &rows);
            eprintln!(
                "\nShowing {} of {} total{}",
                response.memories.len(),
                response.total_count,
                if response.has_more { " (more available)" } else { "" },
            );
        }
    }
    Ok(())
}

async fn cmd_get(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let request = MemoryExtractRequest {
        canonical_id: id.to_string(),
        layer_id: parse_layer(layer, "--layer")?,
    };
    let bytes = post_json(transport, "/memory/extract", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryExtractResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:      {}", response.canonical_id);
            println!("Layer:   {}", response.source_layer.as_str());
            if response.holder_layers.len() > 1 {
                println!("Held by: {}", layer_list(&response.holder_layers));
            }
            if let Some(writable) = &response.writable_layer {
                println!("Your writable copy: {}", writable.as_str());
            }
            println!("Content: {}", response.content);
            if !response.properties.is_empty() {
                println!("Properties:");
                for (k, v) in &response.properties {
                    println!("  {k}: {v}");
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_search(
    transport: &Transport,
    session_id: Option<&str>,
    query: &str,
    k: usize,
    tier: Option<Vec<String>>,
    min_score: Option<f64>,
    diversity_lambda: Option<f64>,
    diversity_fetch_k: Option<usize>,
    per_layer_fusion: Option<&str>,
    include_derivations: bool,
    certified_only: bool,
    ranking: Option<&str>,
    explain: bool,
    filter: Option<HashMap<String, serde_json::Value>>,
    output: OutputFormat,
) -> CliResult<()> {
    let ranking_dto = match ranking {
        Some("rrf") | None => RankingPolicyDto::default(),
        Some("priority-weighted") => RankingPolicyDto::PriorityWeighted { base_weight: 0.5 },
        Some("relevance-only") => RankingPolicyDto::RelevanceOnly,
        Some(other) => {
            return Err(CliError::Validation {
                reason: format!(
                    "unknown ranking policy `{other}` \
                     (expected: rrf, priority-weighted, relevance-only)"
                ),
            });
        }
    };

    let fusion = match per_layer_fusion {
        None => None,
        Some("rrf") => Some(PerLayerFusionDto::Rrf { k: 60 }),
        Some(s) if s.starts_with("weighted:") => {
            let parts: Vec<&str> = s.trim_start_matches("weighted:").split(',').collect();
            if parts.len() != 2 {
                return Err(CliError::Validation {
                    reason: "weighted fusion format: weighted:TEXT_W,VEC_W".to_string(),
                });
            }
            let tw: f64 = parts[0].parse().map_err(|_| CliError::Validation {
                reason: "invalid text weight in per-layer-fusion".to_string(),
            })?;
            let vw: f64 = parts[1].parse().map_err(|_| CliError::Validation {
                reason: "invalid vector weight in per-layer-fusion".to_string(),
            })?;
            Some(PerLayerFusionDto::Weighted {
                text_weight: tw,
                vector_weight: vw,
            })
        }
        Some(other) => {
            return Err(CliError::Validation {
                reason: format!(
                    "unknown per-layer-fusion `{other}` \
                     (expected: rrf, weighted:TEXT_W,VEC_W)"
                ),
            });
        }
    };

    let diversity = diversity_lambda.map(|lambda| DiversityPolicyDto {
        lambda,
        fetch_k: diversity_fetch_k,
    });

    let request = MemorySearchRequest {
        label: "Memory".to_string(),
        text: Some(TextQueryDto {
            property: "body".to_string(),
            query_text: query.to_string(),
        }),
        vector: None,
        k,
        ranking: ranking_dto,
        per_layer_fusion: fusion,
        include_derivations,
        diversity,
        expansion: None,
        tier_names: tier,
        min_score,
        explain,
        certified_only,
        filter,
    };

    let bytes = post_json(transport, "/search", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemorySearchResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json => print_json(&response),
        OutputFormat::Jsonl => {
            for hit in &response.hits {
                print_json_line(hit);
            }
        }
        OutputFormat::Table => {
            let headers = &["ID", "SCORE", "LAYER", "CERT", "CONTENT"];
            let rows: Vec<Vec<String>> = response
                .hits
                .iter()
                .map(|hit| {
                    let content = hit.properties.get("body").and_then(|v| v.as_str()).unwrap_or("-");
                    let cert = match hit.certification {
                        Some(CertificationStatusDto::Current) => "current",
                        Some(CertificationStatusDto::Stale) => "stale",
                        None => "-",
                    };
                    vec![
                        hit.canonical_id.as_deref().unwrap_or("-").to_owned(),
                        format!("{:.4}", hit.score),
                        hit.source_layer.as_str().to_owned(),
                        cert.to_owned(),
                        truncate(content, 60),
                    ]
                })
                .collect();
            print_table(headers, &rows);
            eprintln!("\n{} result(s)", response.hits.len());

            for hit in &response.hits {
                let Some(breakdown) = &hit.explain else { continue };
                let label = hit.canonical_id.as_deref().unwrap_or("-");
                eprintln!("\n  {label}:");
                eprintln!("    classification: {:?}", breakdown.classification);
                if let Some(v) = breakdown.text_score {
                    eprintln!("    text_score: {v:.4}");
                }
                if let Some(v) = breakdown.vector_score {
                    eprintln!("    vector_score: {v:.4}");
                }
                if let Some(fusion) = &breakdown.per_layer_fusion {
                    eprintln!("    per_layer_fusion: {fusion:?}");
                }
                if let Some(fusion) = &breakdown.cross_layer_fusion {
                    eprintln!("    cross_layer_fusion: {fusion:?}");
                }
                if let Some(exp) = &breakdown.expansion {
                    eprintln!(
                        "    expansion: anchor={} decay={:.2} discount={:.4}",
                        exp.anchor_canonical_id, exp.decay, exp.discount
                    );
                }
            }
        }
    }
    Ok(())
}

async fn cmd_history(transport: &Transport, session_id: Option<&str>, id: &str, output: OutputFormat) -> CliResult<()> {
    let request = MemoryHistoryRequest {
        canonical_id: id.to_string(),
    };
    let bytes = post_json(transport, "/memory/history", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryHistoryResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json => print_json(&response),
        OutputFormat::Jsonl => {
            for entry in &response.entries {
                print_json_line(entry);
            }
        }
        OutputFormat::Table => {
            let headers = &["ID", "TIMESTAMP", "ACTOR", "LAYER", "ACTION", "ENTITY"];
            let rows: Vec<Vec<String>> = response
                .entries
                .iter()
                .map(|e| {
                    let ts = e
                        .timestamp
                        .duration_since(UNIX_EPOCH)
                        .map(|d| {
                            let secs = d.as_secs();
                            // Simple ISO-ish format without chrono dependency.
                            format!("{secs}")
                        })
                        .unwrap_or_else(|_| "?".to_string());
                    vec![
                        e.id.to_string(),
                        ts,
                        e.actor.clone(),
                        e.layer.as_str().to_owned(),
                        format!("{:?}", e.action),
                        e.entity_id.clone(),
                    ]
                })
                .collect();
            print_table(headers, &rows);
            eprintln!("\n{} entry(ies)", response.entries.len());
        }
    }
    Ok(())
}

async fn cmd_stats(transport: &Transport, session_id: Option<&str>, output: OutputFormat) -> CliResult<()> {
    let request = MemoryStatsRequest {};
    let bytes = post_json(transport, "/memory/stats", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryStatsResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            let headers = &["LAYER", "COUNT", "RETIRED"];
            let rows: Vec<Vec<String>> = response
                .per_layer
                .iter()
                .map(|l| {
                    vec![
                        l.layer_id.as_str().to_owned(),
                        l.count.to_string(),
                        l.retired.to_string(),
                    ]
                })
                .collect();
            print_table(headers, &rows);
            let by_namespace: Vec<Vec<String>> = response
                .per_layer
                .iter()
                .flat_map(|l| {
                    l.namespaces.iter().map(|n| {
                        vec![
                            l.layer_id.as_str().to_owned(),
                            n.namespace.clone(),
                            n.live.to_string(),
                            n.retired.to_string(),
                        ]
                    })
                })
                .collect();
            if !by_namespace.is_empty() {
                println!();
                print_table(&["LAYER", "NAMESPACE", "LIVE", "RETIRED"], &by_namespace);
            }
            eprintln!("\nTotal: {}", response.total_memories);
            if let Some(bytes) = response.timeline_bytes {
                eprintln!("Timeline database: {bytes} bytes");
            }
        }
    }
    Ok(())
}

async fn cmd_config(transport: &Transport, session_id: Option<&str>, output: OutputFormat) -> CliResult<()> {
    let request = MemoryConfigRequest {};
    let bytes = post_json(transport, "/memory/config", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryConfigResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            if let Some(ref p) = response.db_path {
                println!("Database:         {p}");
            }
            if let Some(ref m) = response.embedding_model {
                println!("Embedding model:  {m}");
            }
            if let Some(ref m) = response.extraction_model {
                println!("Extraction model: {m}");
            }
            let layers: Vec<&str> = response.active_layers.iter().map(|l| l.as_str()).collect();
            println!("Active layers:    {}", layers.join(", "));
            if let Some(ref w) = response.writable_layer {
                println!("Writable layer:   {}", w.as_str());
            }
            if let Some(ref u) = response.user {
                println!("User:             {u}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Write helpers
// ---------------------------------------------------------------------------

fn resolve_actor(actor: Option<String>) -> CliResult<String> {
    let resolved = match actor {
        Some(actor) => Some(actor),
        None => resolve_user_identity()?,
    };
    resolved.ok_or_else(|| CliError::Validation {
        reason: "could not determine actor: pass --actor or set ELASTANE_USER / USER".to_string(),
    })
}

/// Parses an optional layer argument. A bad layer ID is a loud error, not a panic.
fn parse_layer(layer: Option<String>, flag: &str) -> CliResult<Option<LayerId>> {
    layer
        .map(|s| {
            LayerId::new(&s).map_err(|e| CliError::Validation {
                reason: format!("invalid {flag}: {e}"),
            })
        })
        .transpose()
}

fn layer_list(layers: &[LayerId]) -> String {
    layers.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ")
}

/// Parses `--metadata` and `--metadata-json` into one map.
///
/// An empty map becomes `None`. On update that is harmless, since the server treats an empty map as
/// absent too.
fn parse_metadata(
    metadata: &[String],
    metadata_json: Option<&str>,
) -> CliResult<Option<HashMap<String, serde_json::Value>>> {
    parse_key_values(metadata, metadata_json, "--metadata", "--metadata-json")
}

/// Parses `--filter` and `--filter-json` into one map, in the same shape as `--metadata`.
///
/// The server checks the grammar, so a map value or an empty list is refused there by key.
fn parse_filter(filter: &[String], filter_json: Option<&str>) -> CliResult<Option<HashMap<String, serde_json::Value>>> {
    parse_key_values(filter, filter_json, "--filter", "--filter-json")
}

fn parse_key_values(
    entries: &[String],
    json: Option<&str>,
    flag: &str,
    json_flag: &str,
) -> CliResult<Option<HashMap<String, serde_json::Value>>> {
    let mut map = HashMap::new();

    for entry in entries {
        let (key, value) = entry.split_once('=').ok_or_else(|| CliError::Validation {
            reason: format!("invalid {flag} format `{entry}`: expected key=value"),
        })?;
        let parsed: serde_json::Value =
            serde_json::from_str(value).unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
        map.insert(key.to_string(), parsed);
    }

    if let Some(json_str) = json {
        let obj: HashMap<String, serde_json::Value> =
            serde_json::from_str(json_str).map_err(|e| CliError::Validation {
                reason: format!("invalid {json_flag}: {e}"),
            })?;
        // The JSON flag wins on key conflict.
        map.extend(obj);
    }

    if map.is_empty() { Ok(None) } else { Ok(Some(map)) }
}

// ---------------------------------------------------------------------------
// Write handlers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn cmd_add(
    transport: &Transport,
    session_id: Option<&str>,
    content: String,
    canonical_id: Option<String>,
    actor: Option<String>,
    memory_type: Option<String>,
    layer: Option<String>,
    metadata: &[String],
    metadata_json: Option<&str>,
    infer: bool,
    decree: Option<DecreeStrengthArg>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;
    let metadata = parse_metadata(metadata, metadata_json)?;

    let request = MemoryAddRequest {
        content,
        canonical_id,
        layer_id: parse_layer(layer, "--layer")?,
        actor,
        memory_type,
        metadata,
        infer: if infer { Some(true) } else { None },
        decree_strength: decree.map(|d| d.as_str().to_owned()),
        write_revision: Some(elastane_protocol::WRITE_REVISION),
        coordinates: None,
    };
    let bytes = post_json(transport, "/memory/add", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryAddResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:    {}", response.canonical_id);
            println!("Layer: {}", response.layer_id.as_str());
            if let Some(facts) = &response.extracted_facts
                && !facts.is_empty()
            {
                println!("Extracted facts:");
                for f in facts {
                    println!("  - {f}");
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_update(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    content: Option<String>,
    layer: Option<String>,
    actor: Option<String>,
    memory_type: Option<String>,
    metadata: &[String],
    metadata_json: Option<&str>,
    remove_metadata: Vec<String>,
    decree: Option<DecreeStrengthArg>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;
    let metadata = parse_metadata(metadata, metadata_json)?;

    let request = MemoryUpdateRequest {
        content,
        memory_type,
        metadata,
        remove_metadata: if remove_metadata.is_empty() {
            None
        } else {
            Some(remove_metadata)
        },
        layer_id: parse_layer(layer, "--layer")?,
        decree_strength: decree.map(|d| d.as_str().to_owned()),
        ..MemoryUpdateRequest::new(id, actor)
    };
    let bytes = post_json(transport, "/memory/update", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryUpdateResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:    {}", response.canonical_id);
            println!("Layer: {}", response.layer_id.as_str());
            if !response.shadowed_by.is_empty() {
                println!(
                    "Note:  a read prefers the copy in {}, not this one",
                    layer_list(&response.shadowed_by)
                );
            }
        }
    }
    Ok(())
}

async fn cmd_clear_decree(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: Option<String>,
    actor: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;

    let request = ClearDecreeRequest {
        canonical_id: id.to_string(),
        actor,
        layer_id: parse_layer(layer, "--layer")?,
    };
    let bytes = post_json(transport, "/memory/clear-decree", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: ClearDecreeResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:              {}", response.canonical_id);
            println!("Layer:           {}", response.layer_id.as_str());
            println!("Cleared decree:  {}", response.previous_strength);
        }
    }
    Ok(())
}

async fn cmd_certify(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: &str,
    reference: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;

    let request = CertifyRequest {
        layer_id,
        canonical_id: id.to_string(),
        reference,
    };
    let bytes = post_json(transport, "/memory/certify", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: CertifyResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:            {}", response.canonical_id);
            println!("Layer:         {}", response.layer_id.as_str());
            println!("Certified by:  {}", response.certified_by);
            if let Some(reference) = &response.reference {
                println!("Review ref:    {reference}");
            }
        }
    }
    Ok(())
}

async fn cmd_revoke_certification(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: &str,
    output: OutputFormat,
) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;

    let request = RevokeCertificationRequest {
        layer_id,
        canonical_id: id.to_string(),
    };
    let bytes = post_json(transport, "/memory/revoke-certification", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: RevokeCertificationResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:    {}", response.canonical_id);
            println!("Layer: {}", response.layer_id.as_str());
            println!("Certification revoked.");
        }
    }
    Ok(())
}

async fn cmd_delete(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: Option<String>,
    actor: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;

    let request = MemoryDeleteRequest {
        canonical_id: id.to_string(),
        actor,
        layer_id: parse_layer(layer, "--layer")?,
    };
    let bytes = post_json(transport, "/memory/delete", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryDeleteResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            if response.deleted {
                println!("Deleted {id}");
            } else {
                println!("Not found: {id}");
            }
        }
    }
    Ok(())
}

/// Says how many nodes a layer-wide call left alone because a pipeline owns them, and what removes each kind.
fn print_excluded(excluded_by_prefix: &std::collections::BTreeMap<String, usize>) {
    for (prefix, count) in excluded_by_prefix {
        let remedy = elastane_core::memory_tool_refusal(prefix).map_or("", |r| r.remedy);
        println!("Left alone:       {count} under {prefix}. {remedy}");
    }
}

async fn cmd_delete_all(
    transport: &Transport,
    session_id: Option<&str>,
    actor: Option<String>,
    layer: Option<String>,
    confirm: bool,
    output: OutputFormat,
) -> CliResult<()> {
    let layer_id = parse_layer(layer, "--layer")?;

    if !confirm {
        // The server previews with the same layer and the same exclusions as the apply, so the two agree. It never
        // attributes a preview, so a missing actor does not stop one.
        let request = MemoryDeleteAllRequest {
            actor: actor.unwrap_or_else(|| "preview".to_owned()),
            layer_id,
            dry_run: true,
        };
        let bytes = post_json(transport, "/memory/delete-all", &request, session_id)
            .await
            .map_err(|msg| CliError::Server { reason: msg })?;
        let response: MemoryDeleteAllResponse = parse_response(&bytes)?;

        match output {
            OutputFormat::Json => print_json(&response),
            OutputFormat::Jsonl => {
                for id in &response.would_delete_ids {
                    print_json_line(id);
                }
            }
            OutputFormat::Table => {
                let rows: Vec<Vec<String>> = response.would_delete_ids.iter().map(|id| vec![id.clone()]).collect();
                print_table(&["ID"], &rows);
                let layer = response.layer_id.as_ref().map_or("-", |l| l.as_str());
                eprintln!(
                    "\nWould delete {} from layer {layer}. Pass --confirm to delete.",
                    response.would_delete_count,
                );
                if response.would_delete_truncated {
                    eprintln!(
                        "The list shows the first {} IDs. The count is complete.",
                        response.would_delete_ids.len()
                    );
                }
                print_excluded(&response.excluded_by_prefix);
            }
        }
        return Ok(());
    }

    let actor = resolve_actor(actor)?;
    let request = MemoryDeleteAllRequest {
        actor,
        layer_id,
        dry_run: false,
    };
    let bytes = post_json(transport, "/memory/delete-all", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryDeleteAllResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("Deleted {} memories", response.deleted_count);
            print_excluded(&response.excluded_by_prefix);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_internalize(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    source_layer: &str,
    target_layer: &str,
    actor: Option<String>,
    text_override: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;

    let request = InternalizeRequest {
        canonical_id: id.to_string(),
        source_layer_id: LayerId::new(source_layer).map_err(|e| CliError::Validation {
            reason: format!("invalid --source-layer: {e}"),
        })?,
        target_layer_id: LayerId::new(target_layer).map_err(|e| CliError::Validation {
            reason: format!("invalid --target-layer: {e}"),
        })?,
        actor,
        text_override,
    };
    let bytes = post_json(transport, "/internalize", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: InternalizeResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:             {}", response.canonical_id);
            println!("Edges imported: {}", response.edges_imported);
            println!(
                "Commit source keys discarded: {}",
                discarded_count_text(response.discarded_commit_sources)
            );
            if !response.dropped_edges.is_empty() {
                println!("Dropped edges:");
                for (src, tgt) in &response.dropped_edges {
                    println!("  {src} -> {tgt}");
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bulk and advanced handlers
// ---------------------------------------------------------------------------

async fn cmd_add_batch(
    transport: &Transport,
    session_id: Option<&str>,
    actor: Option<String>,
    memory_type: Option<String>,
    layer: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let default_actor = resolve_actor(actor)?;
    let layer_id = parse_layer(layer, "--layer")?;

    let mut stdin_buf = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin_buf)
        .map_err(|e| CliError::Server {
            reason: format!("failed to read stdin: {e}"),
        })?;
    let stdin_buf = stdin_buf.trim();
    if stdin_buf.is_empty() {
        return Err(CliError::Validation {
            reason: "no input on stdin; provide a JSON array or JSONL".to_string(),
        });
    }

    // Try JSON array first, then JSONL.
    let raw_items: Vec<serde_json::Value> = if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(stdin_buf) {
        arr
    } else {
        stdin_buf
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str(line).map_err(|e| CliError::Validation {
                    reason: format!("invalid JSON line: {e}"),
                })
            })
            .collect::<CliResult<Vec<_>>>()?
    };

    let items: Vec<MemoryAddRequest> = raw_items
        .into_iter()
        .map(|val| {
            let content = val
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CliError::Validation {
                    reason: "each item must have a \"content\" string field".to_string(),
                })?
                .to_string();
            let item_actor = val
                .get("actor")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| default_actor.clone());
            let item_layer = val
                .get("layer_id")
                .and_then(|v| v.as_str())
                .map(|s| {
                    LayerId::new(s).map_err(|e| CliError::Validation {
                        reason: format!("invalid item layer_id: {e}"),
                    })
                })
                .transpose()?
                .or_else(|| layer_id.clone());
            let item_type = val
                .get("memory_type")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| memory_type.clone());
            let item_metadata = val
                .get("metadata")
                .and_then(|v| serde_json::from_value::<HashMap<String, serde_json::Value>>(v.clone()).ok());
            let item_infer = val.get("infer").and_then(|v| v.as_bool());

            Ok(MemoryAddRequest {
                content,
                canonical_id: None,
                layer_id: item_layer,
                actor: item_actor,
                memory_type: item_type,
                metadata: item_metadata,
                infer: item_infer,
                decree_strength: None,
                write_revision: None,
                coordinates: None,
            })
        })
        .collect::<CliResult<Vec<_>>>()?;

    let request = MemoryAddBatchRequest {
        items,
        ingestion_run: None,
        dry_run: false,
        write_revision: None,
        routing: None,
        tip: None,
        doc_files: Vec::new(),
        form_migration: None,
    };
    let bytes = post_json(transport, "/memory/add-batch", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryAddBatchResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json => print_json(&response),
        OutputFormat::Jsonl => {
            for r in &response.results {
                print_json_line(r);
            }
        }
        OutputFormat::Table => {
            let headers = &["ID", "LAYER"];
            let rows: Vec<Vec<String>> = response
                .results
                .iter()
                .map(|r| vec![r.canonical_id.clone(), r.layer_id.as_str().to_owned()])
                .collect();
            print_table(headers, &rows);
            eprintln!("\nAdded {} memories", response.results.len());
        }
    }
    Ok(())
}

async fn cmd_summarize(
    transport: &Transport,
    session_id: Option<&str>,
    layer: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let request = MemorySummarizeRequest {
        layer_id: parse_layer(layer, "--layer")?,
    };
    let bytes = post_json(transport, "/memory/summarize", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemorySummarizeResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("Layer:            {}", response.layer_id.as_str());
            println!("Original count:   {}", response.original_count);
            println!("Summarized count: {}", response.summarized_count);
            print_excluded(&response.excluded_by_prefix);
            if response.excluded_decreed > 0 {
                println!(
                    "Left live:        {} with a decree, or a decree strength the server cannot read. \
                     `memory clear-decree` makes a node summarizable.",
                    response.excluded_decreed
                );
            }
        }
    }
    Ok(())
}

async fn cmd_export(
    transport: &Transport,
    session_id: Option<&str>,
    id: &str,
    layer: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let request = MemoryExportRequest {
        canonical_id: id.to_string(),
        layer_id: parse_layer(layer, "--layer")?,
    };
    let bytes = post_json(transport, "/memory/export", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryExportResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response.subgraph),
        OutputFormat::Table => {
            let sg = &response.subgraph;
            println!("ID:         {}", sg.canonical_id);
            if response.holder_layers.len() > 1 {
                println!("Held by:    {}", layer_list(&response.holder_layers));
            }
            println!("Label:      {}", sg.label);
            println!("Properties: {}", sg.properties.len());
            println!("Edges:      {}", sg.edges.len());
        }
    }
    Ok(())
}

async fn cmd_import(
    transport: &Transport,
    session_id: Option<&str>,
    actor: Option<String>,
    layer: Option<String>,
    file: Option<PathBuf>,
    output: OutputFormat,
) -> CliResult<()> {
    let actor = resolve_actor(actor)?;

    let json_str = if let Some(ref path) = file {
        std::fs::read_to_string(path).map_err(|e| CliError::Server {
            reason: format!("failed to read file `{}`: {e}", path.display()),
        })?
    } else {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::Server {
                reason: format!("failed to read stdin: {e}"),
            })?;
        buf
    };

    let subgraph: elastane_core::Subgraph = serde_json::from_str(&json_str).map_err(|e| CliError::Validation {
        reason: format!("invalid subgraph JSON: {e}"),
    })?;

    let request = MemoryImportRequest {
        subgraph,
        layer_id: parse_layer(layer, "--layer")?,
        actor,
    };
    let bytes = post_json(transport, "/memory/import", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: MemoryImportResponse = parse_response(&bytes)?;

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response),
        OutputFormat::Table => {
            println!("ID:    {}", response.canonical_id);
            println!("Layer: {}", response.layer_id.as_str());
            println!(
                "Commit source keys discarded: {}",
                discarded_count_text(response.discarded_commit_sources)
            );
        }
    }
    Ok(())
}

/// The count of discarded commit source keys as the operator reads it. A server that predates the count sends none,
/// and that is not zero.
pub(crate) fn discarded_count_text(count: Option<usize>) -> String {
    count.map_or_else(|| "not reported".to_owned(), |count| count.to_string())
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn parse_response<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> CliResult<T> {
    serde_json::from_slice(bytes).map_err(|e| CliError::Server {
        reason: format!("failed to parse response: {e}"),
    })
}

fn print_json(value: &impl Serialize) {
    println!("{}", serde_json::to_string_pretty(value).expect("serialize to JSON"));
}

fn print_json_line(value: &impl Serialize) {
    println!("{}", serde_json::to_string(value).expect("serialize to JSON"));
}

fn truncate(s: &str, max: usize) -> String {
    let s = s.replace('\n', " ");
    if s.len() <= max {
        s
    } else {
        format!("{}...", &s[..max - 3])
    }
}

fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        for h in headers {
            print!("{h}  ");
        }
        println!();
        println!("(no results)");
        return;
    }

    // Compute column widths.
    let ncols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < ncols {
                widths[i] = widths[i].max(cell.len());
            }
        }
    }

    // Print header.
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            print!("  ");
        }
        print!("{h:<width$}", width = widths[i]);
    }
    println!();

    // Print rows.
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i >= ncols {
                break;
            }
            if i > 0 {
                print!("  ");
            }
            print!("{cell:<width$}", width = widths[i]);
        }
        println!();
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{Cli, Command};

    /// Catches an import summary that prints an absent count as zero, which would tell the operator that an older
    /// server dropped nothing.
    #[test]
    fn a_missing_discard_count_reads_as_not_reported_and_never_as_zero() {
        assert_eq!(discarded_count_text(None), "not reported");
        assert_eq!(discarded_count_text(Some(0)), "0");
        assert_eq!(discarded_count_text(Some(3)), "3");
    }

    fn memory_action(args: &[&str]) -> MemoryAction {
        let mut argv = vec!["elastane", "memory"];
        argv.extend_from_slice(args);
        match Cli::try_parse_from(argv).expect("arguments parse").command {
            Command::Memory { action } => action,
            _ => panic!("expected a memory command"),
        }
    }

    fn refused(args: &[&str]) -> bool {
        let mut argv = vec!["elastane", "memory"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(argv).is_err()
    }

    #[test]
    fn add_takes_an_id_flag() {
        match memory_action(&["add", "text", "--id", "notes:a"]) {
            MemoryAction::Add { canonical_id, .. } => assert_eq!(canonical_id.as_deref(), Some("notes:a")),
            other => panic!("expected add, got {other:?}"),
        }
    }

    #[test]
    fn infer_conflicts_with_the_id_and_metadata_flags() {
        assert!(refused(&["add", "text", "--infer", "--id", "notes:a"]));
        assert!(refused(&["add", "text", "--infer", "--metadata", "k=v"]));
        assert!(refused(&["add", "text", "--infer", "--metadata-json", "{}"]));
        // Each flag alone with infer is fine, and so are the others without it.
        memory_action(&["add", "text", "--infer"]);
        memory_action(&["add", "text", "--id", "notes:a", "--metadata", "k=v"]);
    }

    #[test]
    fn update_content_is_optional_and_removal_repeats() {
        match memory_action(&["update", "notes:a", "--remove-metadata", "x", "--remove-metadata", "y"]) {
            MemoryAction::Update {
                content,
                remove_metadata,
                ..
            } => {
                assert_eq!(content, None);
                assert_eq!(remove_metadata, vec!["x".to_owned(), "y".to_owned()]);
            }
            other => panic!("expected update, got {other:?}"),
        }
        match memory_action(&["update", "notes:a", "new text", "--layer", "shared"]) {
            MemoryAction::Update { content, layer, .. } => {
                assert_eq!(content.as_deref(), Some("new text"));
                assert_eq!(layer.as_deref(), Some("shared"));
            }
            other => panic!("expected update, got {other:?}"),
        }
    }

    #[test]
    fn delete_clear_decree_get_and_export_take_a_layer() {
        for args in [
            &["delete", "notes:a", "--layer", "shared"][..],
            &["clear-decree", "notes:a", "--layer", "shared"][..],
            &["get", "notes:a", "--layer", "shared"][..],
            &["export", "notes:a", "--layer", "shared"][..],
        ] {
            let layer = match memory_action(args) {
                MemoryAction::Delete { layer, .. }
                | MemoryAction::ClearDecree { layer, .. }
                | MemoryAction::Get { layer, .. }
                | MemoryAction::Export { layer, .. } => layer,
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(layer.as_deref(), Some("shared"), "{args:?}");
        }
    }

    #[test]
    fn a_bad_layer_is_a_validation_error_not_a_panic() {
        let err = parse_layer(Some(String::new()), "--layer").unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
        assert!(err.to_string().contains("--layer"));
        assert!(parse_layer(None, "--layer").unwrap().is_none());
        assert_eq!(
            parse_layer(Some("a".to_owned()), "--layer").unwrap().unwrap().as_str(),
            "a"
        );
    }

    #[test]
    fn an_empty_metadata_map_parses_to_none() {
        // The server treats an empty map as absent too, so this never changes what an update does.
        assert_eq!(parse_metadata(&[], Some("{}")).unwrap(), None);
        assert_eq!(parse_metadata(&[], None).unwrap(), None);
        let parsed = parse_metadata(&["count=5".to_owned()], None).unwrap().unwrap();
        assert_eq!(parsed["count"], serde_json::json!(5));
    }

    #[test]
    fn filter_flags_parse_like_metadata_with_bare_stored_keys() {
        assert_eq!(parse_filter(&[], None).unwrap(), None);
        assert_eq!(parse_filter(&[], Some("{}")).unwrap(), None);
        let parsed = parse_filter(
            &[
                "count=5".to_owned(),
                "tag=[\"a\",\"b\"]".to_owned(),
                "source=docs".to_owned(),
            ],
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed["count"], serde_json::json!(5));
        assert_eq!(parsed["tag"], serde_json::json!(["a", "b"]));
        assert_eq!(parsed["source"], serde_json::json!("docs"));
        // The JSON flag wins on a conflict.
        let parsed = parse_filter(&["count=5".to_owned()], Some("{\"count\": 6}"))
            .unwrap()
            .unwrap();
        assert_eq!(parsed["count"], serde_json::json!(6));
    }

    #[test]
    fn a_bad_filter_flag_names_the_flag() {
        let err = parse_filter(&["no-equals".to_owned()], None).unwrap_err().to_string();
        assert!(err.contains("--filter"), "{err}");
        let err = parse_filter(&[], Some("[1]")).unwrap_err().to_string();
        assert!(err.contains("--filter-json"), "{err}");
    }
}
