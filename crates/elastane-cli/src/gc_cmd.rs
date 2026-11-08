//! `elastane db gc` — orphan garbage-collection operator UX.
//!
//! Local-only entry point that mirrors `db reembed` for the
//! per-layer iteration loop. Two actions:
//!
//! - `scan` — runs `gc::scan_layer_orphans` per target layer, applies a
//!   mass-mark threshold gate (10% of live nodes by default), and calls
//!   `gc::apply_orphan_marks` unless `--dry-run`. Per-marked-node
//!   structured stderr lines carry the firing heuristic so post-hoc
//!   audit has two sources (timeline + log). The same scan flags pages
//!   that their source's listings judged absent, gated per source by
//!   `--force-source`. No refusal aborts the run. The command exits
//!   non-zero at the end, naming each one.
//! - `revive` — clears the soft-mark on one or more canonical IDs via
//!   `gc::revive_orphan`, which records a `ChangeAction::Update`
//!   timeline entry under the reserved revive actor.
//! - `lineage` and `lineage-embedding` — emit `SUPERSEDES` edges from live
//!   successors to soft-marked orphans. The embedding pass builds its
//!   provider as `db reembed` does and fails without an embedding config.

use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use tracing::{info, warn};

use elastane_engine::DatabaseManager;
use elastane_engine::gc::{self, GC_ORPHAN_SCAN_ACTOR, OrphanCandidate, OrphanScanResult};
use elastane_engine::lineage::{
    self, GC_LINEAGE_ACTOR, GC_LINEAGE_REVERT_ACTOR, HeuristicCandidate, LineageApplyConfig, LineageScanConfig,
    LineageScanResult, METHOD_NO_MATCH, SkippedOrphan,
};
use elastane_engine::lineage_embedding::{
    self, EmbeddingCandidate, GC_LINEAGE_EMBEDDING_ACTOR, LineageEmbeddingConfig, LineageEmbeddingScanResult,
};
use elastane_inference::EmbeddingProvider;

use crate::{CliError, CliResult, instance, transport};

#[derive(Debug, Subcommand)]
pub(crate) enum GcAction {
    /// Scan for orphan candidates and mark them (unless --dry-run).
    Scan {
        /// Scan a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Scan every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// List candidates without applying soft-marks.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Override the mass-mark threshold gate. It covers the layer cap only.
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Override the per-source cap on deleted pages for one source, by the form a refusal prints:
        /// `@repo/github.com/org/web`, `@corpus/wiki` or `confluence:ENG`. Repeat it for more sources.
        #[arg(long = "force-source", value_name = "SOURCE")]
        force_source: Vec<String>,
    },

    /// Clear the orphan soft-mark on one or more canonical IDs.
    Revive {
        /// Layer holding the soft-marked nodes.
        #[arg(long)]
        layer: String,

        /// One or more canonical IDs to revive (space-separated).
        #[arg(required = true)]
        canonical_id: Vec<String>,
    },

    /// Detect and emit `SUPERSEDES` lineage edges from live successors to
    /// soft-marked predecessors via the same-namespace heuristic pass.
    Lineage {
        /// Process a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Process every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// List candidates without inserting edges.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Override the mass-edge threshold gate.
        #[arg(long, default_value_t = false)]
        force: bool,
    },

    /// Detect and emit `SUPERSEDES` lineage edges across namespaces, from live successors to soft-marked predecessors
    /// that the same-namespace pass could not match, by embedding similarity. Needs the database's embedding config.
    LineageEmbedding {
        /// Process a single layer by ID (mutually exclusive with --all-layers).
        #[arg(long, conflicts_with = "all_layers", required_unless_present = "all_layers")]
        layer: Option<String>,

        /// Process every registered layer in sequence.
        #[arg(long, default_value_t = false)]
        all_layers: bool,

        /// List candidates without inserting edges.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Override the mass-edge threshold gate.
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Minimum cosine similarity for an edge. Defaults to the engine's, which errs high on purpose.
        #[arg(long, value_name = "SCORE")]
        similarity_threshold: Option<f64>,
    },

    /// Drop `SUPERSEDES` lineage edges from a source node. When
    /// `<to_canonical_id>` is supplied, only that single edge is removed;
    /// otherwise every outgoing `SUPERSEDES` edge from the source is
    /// dropped. Records a timeline entry per drop under the reserved
    /// lineage-revert actor.
    LineageRevert {
        /// Layer holding the edge(s) to drop.
        #[arg(long)]
        layer: String,

        /// Canonical ID of the source node (the live successor carrying
        /// the `SUPERSEDES` edge).
        from_canonical_id: String,

        /// Canonical ID of the target node (the soft-marked orphan). When
        /// omitted, every outgoing `SUPERSEDES` edge from
        /// `<from_canonical_id>` is dropped.
        to_canonical_id: Option<String>,
    },

    /// List or drop the source listings that shield pages from deletion detection.
    Listings {
        #[command(subcommand)]
        action: ListingsAction,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ListingsAction {
    /// List a layer's source listings and the scopes whose protecting set is full.
    List {
        /// Layer holding the listings.
        #[arg(long)]
        layer: String,
    },

    /// Drop one listing, which releases the protection it gave. Use it for an abandoned or force-pushed branch, and for
    /// a merged branch when no `default_branch` is configured. `list` shows the run ID to drop.
    Drop {
        /// Layer holding the listing.
        #[arg(long)]
        layer: String,

        /// The listing's run ID, as `list` shows it.
        run_uuid: String,
    },
}

pub(crate) fn run_gc(name: &str, action: GcAction) -> CliResult<()> {
    match action {
        GcAction::Listings { action } => cmd_gc_listings(name, action),
        GcAction::Scan {
            layer,
            all_layers,
            dry_run,
            force,
            force_source,
        } => {
            let db_dir = instance::resolve_local_db_dir(name);
            scan_db(
                name,
                &db_dir,
                &ScanOptions {
                    layer_filter: layer.as_deref(),
                    all_layers,
                    dry_run,
                    force,
                    force_sources: &force_source,
                },
            )
        }
        GcAction::Revive { layer, canonical_id } => cmd_gc_revive(name, &layer, &canonical_id),
        GcAction::Lineage {
            layer,
            all_layers,
            dry_run,
            force,
        } => {
            let db_dir = instance::resolve_local_db_dir(name);
            lineage_db(name, &db_dir, layer.as_deref(), all_layers, dry_run, force)
        }
        GcAction::LineageEmbedding {
            layer,
            all_layers,
            dry_run,
            force,
            similarity_threshold,
        } => {
            let db_dir = instance::resolve_local_db_dir(name);
            let mut config = LineageEmbeddingConfig::default();
            if let Some(threshold) = similarity_threshold {
                config.similarity_threshold = threshold;
            }
            lineage_embedding_db(
                name,
                &db_dir,
                &LineageEmbeddingOptions {
                    layer_filter: layer.as_deref(),
                    all_layers,
                    dry_run,
                    force,
                    config,
                },
            )
        }
        GcAction::LineageRevert {
            layer,
            from_canonical_id,
            to_canonical_id,
        } => cmd_gc_lineage_revert(name, &layer, &from_canonical_id, to_canonical_id.as_deref()),
    }
}

/// Runs a `db gc listings` action against the local database.
///
/// Both actions are direct-DB class-3 commands beside the rest of `db gc`. The drop is a bounded single-record write, so
/// the same function also serves the `/admin/gc/listings/drop` endpoint for a remote operator.
fn cmd_gc_listings(name: &str, action: ListingsAction) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Validation {
        reason: format!("database `{name}` has no registry"),
    })?;
    let to_cli = |e: crate::memory_ingest::IngestError| CliError::Validation { reason: e.to_string() };
    match action {
        ListingsAction::List { layer } => {
            let layer_id = elastane_core::LayerId::new(&layer).map_err(|e| CliError::Validation {
                reason: format!("invalid layer ID `{layer}`: {e}"),
            })?;
            let response = crate::ingest_listing::admin_list(registry, &layer_id).map_err(to_cli)?;
            if response.listings.is_empty() {
                println!("Layer {layer}: no source listings");
                return Ok(());
            }
            println!("Layer {layer}: {} source listing(s)", response.listings.len());
            for listing in &response.listings {
                let state = match (listing.protecting, listing.pinned) {
                    (true, true) => "pinned",
                    (true, false) => "protecting",
                    (false, _) => "released",
                };
                let lineage = listing
                    .lineage
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |l| format!("{}#{}", l.remote, l.branch));
                let revision = listing.revision.as_deref().map_or("-", |r| &r[..r.len().min(10)]);
                println!(
                    "  {}  {}  scope={:?}  rev={}  lineage={}  {}  entries={}",
                    listing.run_uuid, listing.source, listing.scope, revision, lineage, state, listing.entries
                );
                if let Some(skipped) = &listing.judgment_skipped {
                    println!("    judgment skipped: {skipped}");
                }
            }
            for full in &response.full_scopes {
                println!(
                    "  FULL: {} scope {:?} holds more protecting listings than the limit, so GC flags nothing in it. \
                     Drop one with `db gc listings drop --layer {layer} <run>`",
                    full.source, full.scope
                );
            }
            Ok(())
        }
        ListingsAction::Drop { layer, run_uuid } => {
            let layer_id = elastane_core::LayerId::new(&layer).map_err(|e| CliError::Validation {
                reason: format!("invalid layer ID `{layer}`: {e}"),
            })?;
            let response = crate::ingest_listing::admin_drop(registry, &layer_id, &run_uuid).map_err(to_cli)?;
            match response.dropped {
                Some(dropped) => println!(
                    "Layer {layer}: dropped the listing {} of {} (scope {:?}). It no longer shields the pages it listed",
                    dropped.run_uuid, dropped.source, dropped.scope
                ),
                None => println!("Layer {layer}: no listing {run_uuid}"),
            }
            Ok(())
        }
    }
}

/// What one `db gc scan` run was asked to do.
struct ScanOptions<'a> {
    layer_filter: Option<&'a str>,
    all_layers: bool,
    dry_run: bool,
    /// Overrides the layer cap only.
    force: bool,
    /// Overrides the per-source cap of each source named, by its printed form.
    force_sources: &'a [String],
}

/// Builds the stack every GC pass writes through.
///
/// GC records audit-only entries, which the change feed never serves. Each entry names the operator who ran the pass,
/// beside the pass's fixed actor.
fn audit_only_stack(manager: &DatabaseManager) -> CliResult<elastane_engine::LayerStack> {
    let mut stack = manager.build_audit_only_layer_stack()?;
    stack.set_operator(Some(elastane_engine::gc::gc_operator(
        &elastane_core::resolve_operator_identity(None),
    )));
    Ok(stack)
}

/// Scans the database in `db_dir`, layer by layer, and marks what it finds unless the run is a dry run.
///
/// No refusal aborts the run. A refused layer cap or source is reported and the run goes on. The run then fails,
/// naming each refusal, so a script sees that something was withheld. A dry run reports what a real run would refuse
/// and does not fail, as a dry run never failed on the layer cap.
fn scan_db(name: &str, db_dir: &std::path::Path, opts: &ScanOptions<'_>) -> CliResult<()> {
    let ScanOptions {
        layer_filter,
        all_layers,
        dry_run,
        force,
        force_sources,
    } = *opts;
    let manager = transport::open_existing(db_dir)?;
    let mut stack = audit_only_stack(&manager)?;

    let targets: Vec<String> = if let Some(id) = layer_filter {
        if !manager.layer_ids().contains(&id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        vec![id.to_string()]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        manager.layer_ids().iter().map(|s| (*s).to_string()).collect()
    };

    let mut total_marked: u64 = 0;
    let mut total_already_retired: u64 = 0;
    let mut layers_processed: u64 = 0;
    let mut refusals: Vec<String> = Vec::new();

    let request = gc::ScanRequest {
        dry_run,
        force,
        // The local command shows every refusal, so it always runs the presence check.
        presence: true,
        force_sources,
    };
    for layer_id in &targets {
        let Some(outcome) = gc::scan_and_mark(&mut stack, manager.registry(), layer_id, &request)? else {
            warn!(layer_id = %layer_id, "skipped: layer not accessible");
            continue;
        };
        let scan = &outcome.scan;
        layers_processed += 1;

        let has_presence = !scan.presence_candidates.is_empty();
        if scan.candidates.is_empty() && !has_presence && scan.presence_refusals.is_empty() {
            println!(
                "Layer {layer_id}: 0 orphan candidates ({} live, {} ingested-doc nodes scanned)",
                scan.total_live_nodes, scan.ingest_doc_node_count
            );
            continue;
        }

        if !scan.candidates.is_empty() {
            println!(
                "Layer {layer_id}: {} orphan candidate(s) over {} live node(s) (cap = {}, would-exceed = {})",
                scan.candidates.len(),
                scan.total_live_nodes,
                scan.threshold_count_cap,
                scan.would_exceed_threshold,
            );
        }
        if has_presence {
            println!(
                "Layer {layer_id}: {} deleted page(s) judged absent by their source listings ({} chunk(s))",
                scan.presence_page_count,
                scan.presence_candidates.len(),
            );
        }
        for refusal in &scan.presence_refusals {
            let message = refusal.message(layer_id);
            println!("{}: {message}", if dry_run { "would refuse" } else { "refused" });
            if !dry_run {
                refusals.push(message);
            }
        }

        if dry_run {
            print_candidate_table(scan);
            print_presence_table(scan);
            continue;
        }

        // The layer cap gated the high-water candidates only. Presence candidates passed their own per-source cap.
        if outcome.layer_cap_refused {
            print_candidate_table(scan);
            refusals.push(format!(
                "layer `{layer_id}` would soft-mark {} of {} live node(s) (cap = {}); pass --force to override",
                scan.candidates.len(),
                scan.total_live_nodes,
                scan.threshold_count_cap,
            ));
        } else if scan.would_exceed_threshold {
            warn!(
                layer_id = %layer_id,
                candidates = scan.candidates.len(),
                threshold_count_cap = scan.threshold_count_cap,
                "mass-mark threshold exceeded; overridden by --force",
            );
            for c in &scan.candidates {
                log_mark_line(layer_id, c);
            }
        } else {
            for c in &scan.candidates {
                log_mark_line(layer_id, c);
            }
        }
        for c in &scan.presence_candidates {
            log_presence_mark_line(layer_id, c);
        }

        if has_presence || (!outcome.layer_cap_refused && !scan.candidates.is_empty()) {
            total_marked += outcome.mark.marked;
            total_already_retired += outcome.mark.already_retired;
            println!(
                "Layer {layer_id}: marked {} node(s), {} already retired",
                outcome.mark.marked, outcome.mark.already_retired,
            );
        }
    }

    if dry_run {
        println!("\nDry run complete across {layers_processed} layer(s). No nodes were modified.");
    } else {
        println!(
            "\nGC complete across {layers_processed} layer(s): marked {total_marked}, already retired {total_already_retired}.",
        );
    }
    refusal_result(&refusals)
}

/// The error that ends a run which refused something, naming each refusal. `Ok` when nothing was refused.
fn refusal_result(refusals: &[String]) -> CliResult<()> {
    if refusals.is_empty() {
        return Ok(());
    }
    let listed: Vec<String> = refusals.iter().map(|r| format!("  - {r}")).collect();
    Err(CliError::Validation {
        reason: format!(
            "{} refusal(s); the rest of the run completed:\n{}",
            refusals.len(),
            listed.join("\n")
        ),
    })
}

fn cmd_gc_revive(name: &str, layer_id: &str, canonical_ids: &[String]) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let mut stack = audit_only_stack(&manager)?;

    if stack.get_layer(layer_id).is_none() {
        return Err(CliError::Validation {
            reason: format!("layer `{layer_id}` not found in database `{name}`"),
        });
    }

    let mut revived: u64 = 0;
    let mut no_op: u64 = 0;
    let outcomes = gc::revive_orphans(&mut stack, layer_id, canonical_ids)?;
    for (cid, unretired) in canonical_ids.iter().zip(outcomes) {
        if unretired {
            revived += 1;
            info!(
                layer_id = %layer_id,
                canonical_id = %cid,
                actor = elastane_engine::gc::GC_REVIVE_ACTOR,
                "gc-revive",
            );
        } else {
            no_op += 1;
            info!(
                layer_id = %layer_id,
                canonical_id = %cid,
                result = "not-retired",
                "gc-revive",
            );
        }
    }
    println!("Layer {layer_id}: revived {revived}, no-op {no_op}");
    Ok(())
}

/// Runs the lineage pass over the database in `db_dir`. As with the scan, a refused layer cap refuses only its layer.
/// The run goes on and then fails, naming each refusal.
fn lineage_db(
    name: &str,
    db_dir: &std::path::Path,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
    force: bool,
) -> CliResult<()> {
    let manager = transport::open_existing(db_dir)?;
    let mut stack = audit_only_stack(&manager)?;

    let targets = target_layers(name, &manager, layer_filter, all_layers)?;

    let config = LineageScanConfig::default();
    let mut total_edges: u64 = 0;
    let mut total_already_linked: u64 = 0;
    let mut total_no_match: u64 = 0;
    let mut layers_processed: u64 = 0;
    let mut refusals: Vec<String> = Vec::new();

    for layer_id in &targets {
        let layer = match stack.get_layer(layer_id.as_str()) {
            Some(l) => l,
            None => {
                warn!(layer_id = %layer_id, "skipped: layer not accessible");
                continue;
            }
        };

        let scan = lineage::scan_layer_lineage(layer, &config)?;
        layers_processed += 1;

        if scan.candidates.is_empty() {
            println!("Layer {layer_id}: 0 lineage candidates (no soft-marked orphans)");
            continue;
        }

        println!(
            "Layer {layer_id}: {} candidate(s) ({} successor, {} no-match), cap = {}, would-exceed = {}",
            scan.total_orphans,
            scan.successor_count,
            scan.no_match_count,
            scan.threshold_count_cap,
            scan.would_exceed_threshold,
        );

        if scan.would_exceed_threshold && !force {
            print_lineage_candidate_summary(&scan);
            let message = format!(
                "layer `{layer_id}` would emit {} SUPERSEDES edge(s) (cap = {}); pass --force to override",
                scan.successor_count, scan.threshold_count_cap,
            );
            // A dry run reports the refusal and exits clean, as the scan's dry run does.
            if dry_run {
                println!("would refuse: {message}");
            } else {
                refusals.push(message);
            }
            continue;
        }

        if !dry_run && scan.would_exceed_threshold {
            warn!(
                layer_id = %layer_id,
                successor_count = scan.successor_count,
                threshold_count_cap = scan.threshold_count_cap,
                "mass-edge threshold exceeded; overridden by --force",
            );
        }

        if dry_run {
            print_lineage_candidate_summary(&scan);
        } else {
            for c in &scan.candidates {
                log_lineage_line(layer_id, c);
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;
        let result = lineage::apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig { now_ms, dry_run },
        )?;

        for skipped in &result.skipped_already_linked {
            log_lineage_skip_line(layer_id, skipped);
        }

        total_edges += result.edges_emitted;
        total_already_linked += result.orphans_already_linked;
        total_no_match += result.orphans_no_match;
        println!(
            "Layer {layer_id}: {verb} {} edge(s), {} already linked, {} no-match",
            result.edges_emitted,
            result.orphans_already_linked,
            result.orphans_no_match,
            verb = if dry_run { "would emit" } else { "emitted" },
        );
    }

    if dry_run {
        println!("\nDry run complete across {layers_processed} layer(s). No edges were inserted.");
    } else {
        println!(
            "\nLineage complete across {layers_processed} layer(s): emitted {total_edges}, already linked {total_already_linked}, no-match {total_no_match}.",
        );
    }
    refusal_result(&refusals)
}

/// The layers a lineage command was asked to process: the one named, or all of them.
fn target_layers(
    name: &str,
    manager: &DatabaseManager,
    layer_filter: Option<&str>,
    all_layers: bool,
) -> CliResult<Vec<String>> {
    if let Some(id) = layer_filter {
        if !manager.layer_ids().contains(&id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        Ok(vec![id.to_string()])
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        Ok(manager.layer_ids().iter().map(|s| (*s).to_string()).collect())
    }
}

/// What one `db gc lineage-embedding` run was asked to do.
struct LineageEmbeddingOptions<'a> {
    layer_filter: Option<&'a str>,
    all_layers: bool,
    dry_run: bool,
    force: bool,
    config: LineageEmbeddingConfig,
}

/// Runs the embedding lineage pass over the database in `db_dir`.
///
/// A direct-DB command: it holds the directory's process lock for the whole run and takes no `--instance`. It builds
/// its provider as `db reembed` does, and fails before any layer is read when the database has no embedding config.
fn lineage_embedding_db(name: &str, db_dir: &std::path::Path, opts: &LineageEmbeddingOptions<'_>) -> CliResult<()> {
    let manager = transport::open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "registry unavailable after opening DatabaseManager".to_string(),
    })?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server { reason: e.to_string() })?;
    let embedding = crate::open_local_embedding(registry, &runtime)?;
    lineage_embedding_with(name, &manager, &runtime, embedding.provider.as_ref(), opts)
}

/// The pass itself, over an open database and a provider. Split from [`lineage_embedding_db`] so a test can supply
/// the provider.
///
/// As with the other lineage commands, no refusal aborts an `--all-layers` run. A layer whose edge cap refuses is
/// collected, the run goes on, and it then fails naming each. A dry run prints `would refuse` and exits zero.
fn lineage_embedding_with(
    name: &str,
    manager: &DatabaseManager,
    runtime: &tokio::runtime::Runtime,
    provider: &dyn EmbeddingProvider,
    opts: &LineageEmbeddingOptions<'_>,
) -> CliResult<()> {
    let LineageEmbeddingOptions {
        layer_filter,
        all_layers,
        dry_run,
        force,
        ref config,
    } = *opts;
    let mut stack = audit_only_stack(manager)?;
    let targets = target_layers(name, manager, layer_filter, all_layers)?;

    let mut total_edges: u64 = 0;
    let mut total_already_linked: u64 = 0;
    let mut total_no_match: u64 = 0;
    let mut total_stale: u64 = 0;
    let mut layers_processed: u64 = 0;
    let mut refusals: Vec<String> = Vec::new();

    for layer_id in &targets {
        let Some(layer) = stack.get_layer(layer_id.as_str()) else {
            warn!(layer_id = %layer_id, "skipped: layer not accessible");
            continue;
        };

        let scan = runtime.block_on(lineage_embedding::scan_layer_lineage_embedding(layer, provider, config))?;
        layers_processed += 1;

        if scan.candidates.is_empty() {
            println!("Layer {layer_id}: 0 embedding lineage candidates (no orphans left by the same-namespace pass)");
            continue;
        }

        println!(
            "Layer {layer_id}: {} orphan(s) considered, {} with a successor at similarity >= {}, cap = {}, would-exceed = {}",
            scan.no_match_orphans_considered,
            scan.successor_count,
            scan.similarity_threshold,
            scan.threshold_count_cap,
            scan.would_exceed_threshold,
        );

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;
        let outcome = lineage_embedding::apply_embedding_scan(&mut stack, &scan, force, dry_run, now_ms)?;

        if outcome.gated {
            print_lineage_embedding_candidate_summary(&scan);
            let message = format!(
                "layer `{layer_id}` would emit {} SUPERSEDES edge(s) (cap = {}); pass --force to override",
                scan.successor_count, scan.threshold_count_cap,
            );
            // A dry run reports the refusal and exits clean, as the other lineage commands do.
            if dry_run {
                println!("would refuse: {message}");
            } else {
                refusals.push(message);
            }
            continue;
        }

        if !dry_run && scan.would_exceed_threshold {
            warn!(
                layer_id = %layer_id,
                successor_count = scan.successor_count,
                threshold_count_cap = scan.threshold_count_cap,
                "mass-edge threshold exceeded; overridden by --force",
            );
        }
        if dry_run {
            print_lineage_embedding_candidate_summary(&scan);
        } else {
            for c in &scan.candidates {
                log_lineage_embedding_line(layer_id, c);
            }
        }

        let result = outcome.result.expect("an ungated pass walks its candidates");
        for skipped in &result.skipped_already_linked {
            log_lineage_skip_line(layer_id, skipped);
        }
        for skipped in &result.skipped_stale {
            warn!(
                layer_id = %layer_id,
                from_canonical_id = %skipped.successor_canonical_id,
                to_canonical_id = %skipped.orphan_canonical_id,
                edge = "SUPERSEDES",
                result = "stale",
                "gc-lineage-embedding",
            );
        }

        total_edges += result.edges_emitted;
        total_already_linked += result.orphans_already_linked;
        total_no_match += result.orphans_no_match;
        total_stale += result.orphans_stale;
        println!(
            "Layer {layer_id}: {verb} {} edge(s), {} already linked, {} no-match, {} changed since the scan",
            result.edges_emitted,
            result.orphans_already_linked,
            result.orphans_no_match,
            result.orphans_stale,
            verb = if dry_run { "would emit" } else { "emitted" },
        );
    }

    if dry_run {
        println!("\nDry run complete across {layers_processed} layer(s). No edges were inserted.");
    } else {
        println!(
            "\nEmbedding lineage complete across {layers_processed} layer(s): emitted {total_edges}, already linked {total_already_linked}, no-match {total_no_match}, changed since the scan {total_stale}.",
        );
    }
    refusal_result(&refusals)
}

fn print_lineage_embedding_candidate_summary(scan: &LineageEmbeddingScanResult) {
    eprintln!(
        "  orphan_canonical_id                                           successor_canonical_id                                         similarity  runner_up",
    );
    for c in &scan.candidates {
        let successor = c.successor_canonical_id.as_deref().unwrap_or("(none)");
        let score = |s: Option<f64>| s.map(|s| format!("{s:.3}")).unwrap_or_else(|| "-".to_owned());
        eprintln!(
            "  {:60}  {:60}  {:>10}  {:>9}",
            c.orphan_canonical_id,
            successor,
            score(c.similarity_score),
            score(c.runner_up_score),
        );
    }
}

fn log_lineage_embedding_line(layer_id: &str, c: &EmbeddingCandidate) {
    let Some(successor) = c.successor_canonical_id.as_deref() else {
        return;
    };
    info!(
        layer_id = %layer_id,
        from_canonical_id = %successor,
        to_canonical_id = %c.orphan_canonical_id,
        edge = "SUPERSEDES",
        method = elastane_engine::lineage::METHOD_EMBEDDING,
        similarity_score = ?c.similarity_score,
        runner_up_score = ?c.runner_up_score,
        actor = GC_LINEAGE_EMBEDDING_ACTOR,
        "gc-lineage-embedding",
    );
}

fn cmd_gc_lineage_revert(
    name: &str,
    layer_id: &str,
    from_canonical_id: &str,
    to_canonical_id: Option<&str>,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let mut stack = audit_only_stack(&manager)?;

    if stack.get_layer(layer_id).is_none() {
        return Err(CliError::Validation {
            reason: format!("layer `{layer_id}` not found in database `{name}`"),
        });
    }

    let result = lineage::revert_lineage_edges(&mut stack, layer_id, from_canonical_id, to_canonical_id)?;

    for dropped in &result.dropped {
        info!(
            layer_id = %layer_id,
            from_canonical_id = %dropped.from_canonical_id,
            to_canonical_id = %dropped.to_canonical_id,
            edge = "SUPERSEDES",
            actor = GC_LINEAGE_REVERT_ACTOR,
            "gc-lineage-revert",
        );
    }

    if result.not_found > 0 {
        info!(
            layer_id = %layer_id,
            from_canonical_id = %from_canonical_id,
            to_canonical_id = to_canonical_id.unwrap_or(""),
            result = "not-found",
            "gc-lineage-revert",
        );
    }

    println!(
        "Layer {layer_id}: dropped {}, not-found {}",
        result.edges_dropped, result.not_found,
    );
    Ok(())
}

fn print_candidate_table(scan: &OrphanScanResult) {
    eprintln!(
        "  candidate canonical_id                                                  ns.source_dir / ns.relative_path                                        last_ingested_ms      hwm_ms",
    );
    for c in &scan.candidates {
        eprintln!(
            "  {:60}  {:30} / {:30}  {:>16}  {:>10}",
            c.canonical_id,
            c.namespace_source_dir,
            c.namespace_relative_path,
            c.node_last_ingested_at_ms,
            c.namespace_high_water_mark_ms,
        );
    }
}

fn print_presence_table(scan: &OrphanScanResult) {
    if scan.presence_candidates.is_empty() {
        return;
    }
    eprintln!("  presence candidate canonical_id                                  source / path");
    for c in &scan.presence_candidates {
        eprintln!("  {:60}  {} / {}", c.canonical_id, c.source, c.path);
    }
}

fn log_presence_mark_line(layer_id: &str, c: &gc::PresenceCandidate) {
    info!(
        layer_id = %layer_id,
        canonical_id = %c.canonical_id,
        source = %c.source,
        path = %c.path,
        judged_run_started_at_ms = c.judged_run_started_at_ms,
        actor = GC_ORPHAN_SCAN_ACTOR,
        "gc-mark-presence",
    );
}

fn log_mark_line(layer_id: &str, c: &OrphanCandidate) {
    info!(
        layer_id = %layer_id,
        canonical_id = %c.canonical_id,
        source_dir = %c.namespace_source_dir,
        relative_path = %c.namespace_relative_path,
        last_ingested_at_ms = c.node_last_ingested_at_ms,
        namespace_high_water_mark_ms = c.namespace_high_water_mark_ms,
        actor = GC_ORPHAN_SCAN_ACTOR,
        "gc-mark",
    );
}

fn print_lineage_candidate_summary(scan: &LineageScanResult) {
    eprintln!(
        "  orphan_canonical_id                                           method            successor_canonical_id                                         stem_matches  body_score  runner_up",
    );
    for c in &scan.candidates {
        let successor = c.successor_canonical_id.as_deref().unwrap_or("(none)");
        let stem_matches = c.inputs.anchor_stem_matches.to_string();
        let body_score = c
            .inputs
            .body_similarity_score
            .map(|s| format!("{s:.3}"))
            .unwrap_or_else(|| "-".to_owned());
        let runner_up = c
            .inputs
            .body_similarity_runner_up_score
            .map(|s| format!("{s:.3}"))
            .unwrap_or_else(|| "-".to_owned());
        eprintln!(
            "  {:60}  {:16}  {:60}  {:>12}  {:>10}  {:>9}",
            c.orphan_canonical_id, c.method, successor, stem_matches, body_score, runner_up,
        );
    }
}

fn log_lineage_line(layer_id: &str, c: &HeuristicCandidate) {
    if c.method == METHOD_NO_MATCH {
        return;
    }
    let successor = c.successor_canonical_id.as_deref().unwrap_or("");
    info!(
        layer_id = %layer_id,
        from_canonical_id = %successor,
        to_canonical_id = %c.orphan_canonical_id,
        edge = "SUPERSEDES",
        method = %c.method,
        anchor_stem_matches = c.inputs.anchor_stem_matches,
        body_similarity_score = ?c.inputs.body_similarity_score,
        body_similarity_runner_up_score = ?c.inputs.body_similarity_runner_up_score,
        actor = GC_LINEAGE_ACTOR,
        "gc-lineage",
    );
}

fn log_lineage_skip_line(layer_id: &str, s: &SkippedOrphan) {
    info!(
        layer_id = %layer_id,
        from_canonical_id = %s.successor_canonical_id,
        to_canonical_id = %s.orphan_canonical_id,
        edge = "SUPERSEDES",
        result = "already-linked",
        "gc-lineage",
    );
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::path::Path;

    use grafeo::Value;

    use elastane_core::{Layer, LayerId, TierHierarchy, TierName};
    use elastane_engine::DatabaseManager;

    use super::*;

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    /// Initializes a database directory with the test hierarchy and registers
    /// a `user`-tier layer named `layer_id`. The resolved DB dir matches what
    /// the CLI commands expect (no extra subdirectory under
    /// `~/.local/share/elastane/dbs/<name>/`).
    fn init_db(dir: &Path, layer_id: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(layer_id).unwrap();
        manager
            .create_layer(&id, layer_id, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_doc_node(layer: &dyn Layer, canonical_id: &str, last_ingested_at_ms: i64) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("last_ingested_at".to_owned(), Value::Int64(last_ingested_at_ms));
        layer.insert_node("Memory", props).unwrap();
    }

    /// Drives the real scan against a temp DB without going through the global `instance::resolve_local_db_dir`
    /// resolver.
    fn run_scan(
        db_dir: &Path,
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
    ) -> CliResult<()> {
        run_scan_forcing(db_dir, layer_filter, all_layers, dry_run, force, &[])
    }

    fn run_scan_forcing(
        db_dir: &Path,
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
        force_sources: &[String],
    ) -> CliResult<()> {
        scan_db(
            "test",
            db_dir,
            &ScanOptions {
                layer_filter,
                all_layers,
                dry_run,
                force,
                force_sources,
            },
        )
    }

    fn read_retired_at(layer: &dyn Layer, canonical_id: &str) -> Option<i64> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = layer
            .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.retired_at", params)
            .unwrap();
        let row = result.rows().first()?;
        match row.first() {
            Some(Value::Int64(ms)) => Some(*ms),
            _ => None,
        }
    }

    #[test]
    fn dry_run_lists_candidates_without_marking() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let stale = "ingest:doc:docs:guide.md:setup";
        let fresh = "ingest:doc:docs:guide.md:setup#fresh";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, stale, 10);
            insert_doc_node(l, fresh, 20);
        }

        run_scan(dir.path(), Some("alice"), false, true, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(
            read_retired_at(l, stale).is_none(),
            "dry-run must not soft-mark the orphan"
        );
    }

    #[test]
    fn scan_marks_stale_node_and_leaves_fresh_intact() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let stale = "ingest:doc:docs:guide.md:setup";
        let fresh = "ingest:doc:docs:guide.md:setup#fresh";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, stale, 10);
            insert_doc_node(l, fresh, 20);
        }

        run_scan(dir.path(), Some("alice"), false, false, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(
            read_retired_at(l, stale).is_some(),
            "stale node must be soft-marked after scan"
        );
        assert!(read_retired_at(l, fresh).is_none(), "fresh node must be untouched");
    }

    /// Catches a scan that soft-marks a node and leaves no timeline entry under the scan's actor, or leaves one the
    /// change feed would serve or one that names no operator.
    #[test]
    fn scan_records_its_retirements_under_the_scan_actor() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let stale = "ingest:doc:docs:guide.md:setup";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, stale, 10);
            insert_doc_node(l, "ingest:doc:docs:guide.md:setup#fresh", 20);
        }

        run_scan(dir.path(), Some("alice"), false, false, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let timeline = manager
            .existing_timeline()
            .unwrap()
            .expect("a recorded scan leaves a timeline");
        let entries = timeline
            .query_actor(GC_ORPHAN_SCAN_ACTOR, std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(entries.len(), 1, "one retirement, one entry: {entries:?}");
        assert_eq!(entries[0].entity_id, stale);
        assert_eq!(entries[0].action, elastane_timeline::ChangeAction::Delete);
        assert!(entries[0].audit_only, "a GC mark stays out of the change feed");
        let operator = entries[0].operator.as_ref().expect("a GC mark names its operator");
        assert_eq!(operator.source, elastane_timeline::OperatorSource::LocalOs);
    }

    #[test]
    fn scan_refuses_when_threshold_exceeded_without_force() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            // Eleven namespaces each with a stale+fresh pair: 11/22 = 50%
            // candidates, far exceeding the default 10% cap.
            for i in 0..11 {
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup"), 1);
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup#fresh"), 2);
            }
        }

        let err = run_scan(dir.path(), Some("alice"), false, false, false).unwrap_err();
        assert!(
            matches!(err, CliError::Validation { .. }),
            "expected validation error, got {err:?}"
        );

        // No candidates should have been marked.
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(
            read_retired_at(l, "ingest:doc:docs:f0.md:setup").is_none(),
            "no marks should have been applied"
        );
    }

    #[test]
    fn scan_force_overrides_threshold_gate() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            for i in 0..11 {
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup"), 1);
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup#fresh"), 2);
            }
        }

        run_scan(dir.path(), Some("alice"), false, false, true).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(
            read_retired_at(l, "ingest:doc:docs:f0.md:setup").is_some(),
            "with --force, the stale node must be marked despite the threshold"
        );
    }

    #[test]
    fn revive_clears_soft_mark() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let stale = "ingest:doc:docs:guide.md:setup";
        let fresh = "ingest:doc:docs:guide.md:setup#fresh";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, stale, 10);
            insert_doc_node(l, fresh, 20);
        }
        run_scan(dir.path(), Some("alice"), false, false, false).unwrap();

        // Now drive a direct revive (no global resolver involved).
        let manager = crate::transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_audit_only_layer_stack().unwrap();
        assert!(elastane_engine::gc::revive_orphan(&mut stack, "alice", stale).unwrap());

        let l = stack.get_layer("alice").unwrap();
        assert!(read_retired_at(l, stale).is_none());
        assert!(l.node_by_canonical_id(stale).unwrap().is_some());
    }

    // -----------------------------------------------------------------------
    // refusals and the presence check
    // -----------------------------------------------------------------------

    fn add_layer(dir: &Path, layer_id: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(layer_id).unwrap();
        // A second layer in the same tier would overlap the first, so it goes in the other tier.
        manager
            .create_layer(&id, layer_id, &TierName::new("shared").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_stale_pair(dir: &Path, layer_id: &str, count: usize) {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer(layer_id).unwrap();
        for i in 0..count {
            insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup"), 1);
            insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup#fresh"), 2);
        }
    }

    fn is_live(dir: &Path, layer_id: &str, canonical_id: &str) -> bool {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        read_retired_at(stack.get_layer(layer_id).unwrap(), canonical_id).is_none()
    }

    #[test]
    fn a_refused_layer_does_not_stop_the_other_layers_and_the_run_fails_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        add_layer(dir.path(), "bob");
        insert_stale_pair(dir.path(), "alice", 11);
        insert_stale_pair(dir.path(), "bob", 1);

        let err = run_scan(dir.path(), None, true, false, false).unwrap_err();

        let CliError::Validation { reason } = err else {
            panic!("expected a validation error");
        };
        assert!(
            reason.contains("layer `alice`") && reason.contains("--force"),
            "{reason}"
        );
        assert!(!reason.contains("layer `bob`"), "{reason}");
        assert!(
            !is_live(dir.path(), "bob", "ingest:doc:docs:f0.md:setup"),
            "bob was still scanned"
        );
        assert!(
            is_live(dir.path(), "alice", "ingest:doc:docs:f0.md:setup"),
            "alice was refused"
        );
    }

    #[test]
    fn a_dry_run_reports_a_refusal_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        insert_stale_pair(dir.path(), "alice", 11);

        run_scan(dir.path(), Some("alice"), false, true, false).unwrap();
    }

    #[test]
    fn a_lineage_layer_cap_refusal_does_not_stop_the_other_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        add_layer(dir.path(), "bob");
        // Alice has 101 orphan/successor pairs, over the default edge cap. Bob has one pair.
        for (layer_id, count) in [("alice", 101usize), ("bob", 1)] {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer(layer_id).unwrap();
            for i in 0..count {
                insert_doc_node_full(l, &format!("ingest:doc:docs:f{i}.md:setup/old"), "x", Some(100));
                insert_doc_node_full(l, &format!("ingest:doc:docs:f{i}.md:setup/new"), "y", None);
            }
        }

        let err = run_lineage(dir.path(), None, true, false, false).unwrap_err();

        let CliError::Validation { reason } = err else {
            panic!("expected a validation error");
        };
        assert!(reason.contains("layer `alice`"), "{reason}");
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        assert_eq!(
            count_supersedes_edges(stack.get_layer("bob").unwrap(), "ingest:doc:docs:f0.md:setup/new"),
            1,
            "bob was still processed"
        );
    }

    #[test]
    fn a_lineage_dry_run_over_the_layer_cap_reports_it_and_exits_clean() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            for i in 0..101 {
                insert_doc_node_full(l, &format!("ingest:doc:docs:f{i}.md:setup/old"), "x", Some(100));
                insert_doc_node_full(l, &format!("ingest:doc:docs:f{i}.md:setup/new"), "y", None);
            }
        }

        run_lineage(dir.path(), Some("alice"), false, true, false).unwrap();
        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap_err();
    }

    const WIKI: &str = "@corpus/wiki";

    fn wiki_chunk(layer: &dyn Layer, path: &str) -> String {
        let canonical_id = format!("ingest:doc:{WIKI}:{path}:intro");
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.as_str().into()));
        props.insert("last_ingested_at".to_owned(), Value::Int64(50));
        props.insert("_coord_source".to_owned(), Value::String(WIKI.into()));
        props.insert("_coord_path".to_owned(), Value::String(path.into()));
        layer.insert_node_at("Memory", props, Some(50)).unwrap();
        canonical_id
    }

    /// Stores `pages` as live chunks and two listings of the wiki corpus, the second keeping only `kept`.
    fn wiki_history(dir: &Path, layer_id: &str, pages: &[&str], kept: &[&str]) {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer(layer_id).unwrap();
        for page in pages {
            wiki_chunk(l, page);
        }
        let registry = manager.registry().unwrap();
        let layer = LayerId::new(layer_id).unwrap();
        for (run, listed, started) in [("r1", pages, 100), ("r2", kept, 200)] {
            registry.start_pending_run(&layer, run, "p", started).unwrap();
            let rows: Vec<elastane_core::ListingEntryRow> = listed
                .iter()
                .map(|path| elastane_core::ListingEntryRow {
                    path: (*path).to_string(),
                    tracked: None,
                })
                .collect();
            registry.store_listing_page(&layer, run, "p", 0, &rows).unwrap();
            registry
                .complete_listing(
                    &layer,
                    elastane_core::ListingHead {
                        run_uuid: run.to_string(),
                        principal: "p".to_string(),
                        kind: "doc".to_string(),
                        source: WIKI.to_string(),
                        scope: String::new(),
                        revision: None,
                        base_url: None,
                        pages: 1,
                        entries: rows.len() as u64,
                        started_at_ms: 0,
                        completed_at_ms: 0,
                        extra: serde_json::Map::new(),
                    },
                    started + 1,
                )
                .unwrap();
        }
    }

    #[test]
    fn scan_flags_only_the_page_its_source_listing_dropped_and_revive_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        wiki_history(dir.path(), "alice", &["a.md", "b.md"], &["b.md"]);
        let gone = format!("ingest:doc:{WIKI}:a.md:intro");
        let kept = format!("ingest:doc:{WIKI}:b.md:intro");

        run_scan(dir.path(), Some("alice"), false, true, false).unwrap();
        assert!(is_live(dir.path(), "alice", &gone), "a dry run marks nothing");

        run_scan(dir.path(), Some("alice"), false, false, false).unwrap();
        assert!(!is_live(dir.path(), "alice", &gone));
        assert!(is_live(dir.path(), "alice", &kept));

        {
            let manager = crate::transport::open_existing(dir.path()).unwrap();
            let mut stack = manager.build_audit_only_layer_stack().unwrap();
            assert!(gc::revive_orphan(&mut stack, "alice", &gone).unwrap());
        }
        assert!(is_live(dir.path(), "alice", &gone));
    }

    #[test]
    fn a_source_past_its_cap_fails_the_run_naming_the_force_source_argument() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        wiki_history(dir.path(), "alice", &["a.md", "b.md", "c.md", "d.md"], &["z.md"]);
        let first = format!("ingest:doc:{WIKI}:a.md:intro");

        let err = run_scan(dir.path(), Some("alice"), false, false, true).unwrap_err();

        let CliError::Validation { reason } = err else {
            panic!("expected a validation error");
        };
        assert!(reason.contains(&format!("--force-source '{WIKI}'")), "{reason}");
        assert!(
            is_live(dir.path(), "alice", &first),
            "bare --force covers the layer cap only"
        );

        run_scan_forcing(dir.path(), Some("alice"), false, false, false, &[WIKI.to_string()]).unwrap();
        assert!(!is_live(dir.path(), "alice", &first));
    }

    // -----------------------------------------------------------------------
    // db gc lineage CLI tests
    // -----------------------------------------------------------------------

    fn insert_doc_node_full(layer: &dyn Layer, canonical_id: &str, body: &str, retired_at_ms: Option<i64>) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        if let Some(ms) = retired_at_ms {
            props.insert("retired_at".to_owned(), Value::Int64(ms));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    /// Drives the real lineage pass against a temp DB without going through `instance::resolve_local_db_dir`.
    fn run_lineage(
        db_dir: &Path,
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
    ) -> CliResult<()> {
        lineage_db("test", db_dir, layer_filter, all_layers, dry_run, force)
    }

    fn count_supersedes_edges(layer: &dyn Layer, from_canonical_id: &str) -> usize {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(from_canonical_id.into()));
        let result = layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid})-[:SUPERSEDES]->(t) RETURN t.canonical_id",
                params,
            )
            .unwrap();
        result.rows().len()
    }

    #[test]
    fn lineage_dry_run_emits_no_edges() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "old body", Some(100));
            insert_doc_node_full(l, successor, "new body", None);
        }

        run_lineage(dir.path(), Some("alice"), false, true, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_supersedes_edges(l, successor), 0);
    }

    #[test]
    fn lineage_apply_emits_edge_for_anchor_stem_match() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "old", Some(100));
            insert_doc_node_full(l, successor, "new", None);
        }

        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_supersedes_edges(l, successor), 1);
    }

    #[test]
    fn lineage_apply_skips_orphans_with_no_match() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        // Lone orphan in its namespace; no live cousins to match.
        let lonely_orphan = "ingest:doc:docs:guide.md:setup";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, lonely_orphan, "x", Some(100));
        }

        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();
        // No edges anywhere — nothing to assert beyond the run not erroring.
    }

    #[test]
    fn lineage_threshold_gate_blocks_without_force_and_force_overrides() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        // Three orphan/successor pairs, threshold default is 100 → never gates.
        // Override the gate by using the default config but seeding via a
        // tighter test threshold: drive scan/apply manually here so we can
        // pass a small `edge_threshold_count`.
        for i in 0..3 {
            let orphan = format!("ingest:doc:docs:f{i}.md:setup/old");
            let successor = format!("ingest:doc:docs:f{i}.md:setup/new");
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, &orphan, "x", Some(100));
            insert_doc_node_full(l, &successor, "y", None);
        }

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let mut stack = manager.build_audit_only_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        let config = LineageScanConfig {
            heuristic: Default::default(),
            edge_threshold_count: 1,
        };
        let scan = lineage::scan_layer_lineage(l, &config).unwrap();
        assert!(scan.would_exceed_threshold);

        // Without --force, the CLI body refuses; emulate the check directly.
        assert!(scan.would_exceed_threshold, "gate must trip");

        // With --force, the apply proceeds.
        let result = lineage::apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 0,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(result.edges_emitted, 3);
    }

    #[test]
    fn lineage_re_run_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }

        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();
        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(
            count_supersedes_edges(l, successor),
            1,
            "second run must not duplicate the edge"
        );
    }

    // -----------------------------------------------------------------------
    // db gc lineage-embedding CLI tests
    // -----------------------------------------------------------------------

    /// Answers each body with the vector a test declared for it.
    struct FixedProvider {
        vectors: HashMap<String, Vec<f32>>,
    }

    #[async_trait::async_trait]
    impl EmbeddingProvider for FixedProvider {
        async fn embed(
            &self,
            texts: &[&str],
            _kind: elastane_inference::EmbedKind,
            _progress: Option<&elastane_inference::ProgressCallback>,
        ) -> elastane_inference::Result<Vec<Vec<f32>>> {
            Ok(texts
                .iter()
                .map(|t| {
                    self.vectors
                        .get(*t)
                        .cloned()
                        .unwrap_or_else(|| panic!("no vector for `{t}`"))
                })
                .collect())
        }

        fn model_id(&self) -> &str {
            "fixed-test-model"
        }

        fn dimensions(&self) -> usize {
            2
        }
    }

    fn insert_embedded(layer: &dyn Layer, canonical_id: &str, body: &str, vector: &[f32], retired_at_ms: Option<i64>) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        props.insert("embedding".to_owned(), Value::from(vector));
        if let Some(ms) = retired_at_ms {
            props.insert("retired_at".to_owned(), Value::Int64(ms));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    fn orphan_id(i: usize) -> String {
        format!("ingest:doc:docs:old{i}.md:section")
    }

    fn successor_id(i: usize) -> String {
        format!("ingest:doc:docs:new{i}.md:section")
    }

    /// Seeds `pairs` cross-namespace pairs into a layer: a retired orphan and a live successor that embed alike.
    /// The pairs point in different directions, so each orphan has one decisive match. Returns the provider's vectors.
    fn seed_embedding_pairs(
        stack: &elastane_engine::LayerStack,
        layer_id: &str,
        pairs: usize,
    ) -> HashMap<String, Vec<f32>> {
        let layer = stack.get_layer(layer_id).unwrap();
        layer
            .create_vector_index("Memory", "embedding", Some(2), Some("cosine"))
            .unwrap();
        let mut vectors = HashMap::new();
        for i in 0..pairs {
            let angle = (i as f32 + 1.0) * std::f32::consts::FRAC_PI_2 / (pairs as f32 + 1.0);
            let orphan_vec = vec![angle.cos(), angle.sin()];
            let successor_vec = vec![angle.cos() * 1.0, angle.sin() * 1.0 + 0.001];
            let body = format!("{layer_id}-body-{i}");
            insert_embedded(layer, &orphan_id(i), &body, &orphan_vec, Some(100));
            insert_embedded(layer, &successor_id(i), "unused", &successor_vec, None);
            vectors.insert(body, orphan_vec);
        }
        layer.rebuild_vector_index("Memory", "embedding").unwrap();
        vectors
    }

    fn embedding_opts(
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
        edge_cap: u64,
    ) -> LineageEmbeddingOptions<'_> {
        LineageEmbeddingOptions {
            layer_filter,
            all_layers,
            dry_run,
            force,
            config: LineageEmbeddingConfig {
                edge_threshold_count: edge_cap,
                ..Default::default()
            },
        }
    }

    fn run_embedding(
        manager: &DatabaseManager,
        provider: &FixedProvider,
        opts: &LineageEmbeddingOptions<'_>,
    ) -> CliResult<()> {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        lineage_embedding_with("test", manager, &runtime, provider, opts)
    }

    #[test]
    fn lineage_embedding_fails_loudly_without_an_embedding_config() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let err = lineage_embedding_db(
            "test",
            dir.path(),
            &embedding_opts(Some("alice"), false, false, false, 100),
        )
        .unwrap_err();

        let CliError::Validation { reason } = err else {
            panic!("expected a validation error, got {err:?}");
        };
        assert!(reason.contains("db embedding"), "{reason}");
    }

    #[test]
    fn lineage_embedding_dry_run_writes_no_edges() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let manager = crate::transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let provider = FixedProvider {
            vectors: seed_embedding_pairs(&stack, "alice", 1),
        };

        run_embedding(
            &manager,
            &provider,
            &embedding_opts(Some("alice"), false, true, false, 100),
        )
        .unwrap();

        let layer = stack.get_layer("alice").unwrap();
        assert_eq!(count_supersedes_edges(layer, &successor_id(0)), 0);
    }

    #[test]
    fn lineage_embedding_apply_writes_supersedes_and_a_rerun_adds_none() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let manager = crate::transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let provider = FixedProvider {
            vectors: seed_embedding_pairs(&stack, "alice", 2),
        };

        run_embedding(
            &manager,
            &provider,
            &embedding_opts(Some("alice"), false, false, false, 100),
        )
        .unwrap();
        run_embedding(
            &manager,
            &provider,
            &embedding_opts(Some("alice"), false, false, false, 100),
        )
        .unwrap();

        let layer = stack.get_layer("alice").unwrap();
        for i in 0..2 {
            assert_eq!(count_supersedes_edges(layer, &successor_id(i)), 1, "pair {i}");
        }
    }

    #[test]
    fn lineage_embedding_all_layers_continues_past_a_refused_layer_and_fails_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        add_layer(dir.path(), "bob");
        let manager = crate::transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        // Alice has two pairs against a cap of one. Bob has one pair.
        let mut vectors = seed_embedding_pairs(&stack, "alice", 2);
        vectors.extend(seed_embedding_pairs(&stack, "bob", 1));
        let provider = FixedProvider { vectors };

        let err = run_embedding(&manager, &provider, &embedding_opts(None, true, false, false, 1)).unwrap_err();

        let CliError::Validation { reason } = err else {
            panic!("expected a validation error");
        };
        assert!(
            reason.contains("layer `alice`") && reason.contains("--force"),
            "{reason}"
        );
        assert!(!reason.contains("layer `bob`"), "{reason}");
        assert_eq!(
            count_supersedes_edges(stack.get_layer("alice").unwrap(), &successor_id(0)),
            0
        );
        assert_eq!(
            count_supersedes_edges(stack.get_layer("bob").unwrap(), &successor_id(0)),
            1,
            "bob was still processed"
        );

        // A dry run reports the same refusal and exits clean. Force applies it.
        run_embedding(
            &manager,
            &provider,
            &embedding_opts(Some("alice"), false, true, false, 1),
        )
        .unwrap();
        run_embedding(
            &manager,
            &provider,
            &embedding_opts(Some("alice"), false, false, true, 1),
        )
        .unwrap();
        assert_eq!(
            count_supersedes_edges(stack.get_layer("alice").unwrap(), &successor_id(0)),
            1
        );
    }

    // -----------------------------------------------------------------------
    // /admin/gc/scan endpoint tests
    // -----------------------------------------------------------------------

    use crate::serve;
    use crate::serve::test_support::spawn_server_with_setup;
    use elastane_core::PrincipalType;
    use elastane_protocol::{AdminGcScanRequest, AdminGcScanResponse};

    fn seed_admin_token_in(dir: &Path, identity: &str) -> String {
        let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
        let manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        let registry = manager.registry().expect("registry");
        let raw = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw);
        registry
            .store_token(&hash, &format!("admin-{identity}"), identity, PrincipalType::Admin)
            .unwrap();
        raw
    }

    async fn post_admin(base_url: &str, bearer: &str, body: &AdminGcScanRequest) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(format!("{base_url}/admin/gc/scan"))
            .bearer_auth(bearer)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (status, text)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_dry_run_returns_candidates_without_marking() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, "ingest:doc:docs:guide.md:setup", 10);
            insert_doc_node(l, "ingest:doc:docs:guide.md:setup#fresh", 20);
        }

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: true,
            force: false,
            presence: false,
            force_sources: Vec::new(),
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.dry_run);
        assert!(!resp.applied);
        assert_eq!(resp.candidates.len(), 1);
        assert_eq!(resp.marked, 0);
        assert_eq!(resp.already_retired, 0);
        assert_eq!(resp.candidates[0].canonical_id, "ingest:doc:docs:guide.md:setup");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_apply_marks_stale_node() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, "ingest:doc:docs:guide.md:setup", 10);
            insert_doc_node(l, "ingest:doc:docs:guide.md:setup#fresh", 20);
        }

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
            presence: false,
            force_sources: Vec::new(),
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert!(!resp.dry_run);
        assert_eq!(resp.marked, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_threshold_gate_blocks_without_force() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            for i in 0..11 {
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup"), 1);
                insert_doc_node(l, &format!("ingest:doc:docs:f{i}.md:setup#fresh"), 2);
            }
        }

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        // force = false: server returns 200 with applied: false.
        let req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
            presence: false,
            force_sources: Vec::new(),
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(!resp.applied, "threshold gate must suppress marking");
        assert!(resp.would_exceed_threshold);
        assert_eq!(resp.marked, 0);
        assert_eq!(resp.candidates.len(), 11);

        // force = true overrides the gate.
        let req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: true,
            presence: false,
            force_sources: Vec::new(),
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert_eq!(resp.marked, 11);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_scan_flags_judged_pages_and_refuses_a_source_past_its_cap_until_forced() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        wiki_history(dir.path(), "alice", &["a.md", "b.md", "c.md", "d.md"], &["z.md"]);
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let mut req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: true,
            presence: true,
            force_sources: Vec::new(),
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(
            resp.presence_candidates.is_empty(),
            "bare force covers the layer cap only"
        );
        assert_eq!(resp.presence_refusals.len(), 1);
        let refusal = &resp.presence_refusals[0];
        assert_eq!((refusal.kind.as_str(), refusal.source.as_str()), ("over_cap", WIKI));
        assert_eq!(refusal.force_source.as_deref(), Some(WIKI));
        assert_eq!(refusal.paths.len(), 4);
        assert_eq!(resp.marked, 0);

        req.force = false;
        req.force_sources = vec![WIKI.to_string()];
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert_eq!(resp.presence_page_count, 4);
        assert_eq!(resp.marked, 4);
        assert!(resp.presence_refusals.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_scan_without_the_presence_opt_in_runs_no_presence_check() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        wiki_history(dir.path(), "alice", &["a.md", "b.md"], &["b.md"]);
        let gone = format!("ingest:doc:{WIKI}:a.md:intro");
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        // An older client sends none of the new fields. It must see, and mark, only what it always did.
        let (status, body) = post_admin_to(
            &server.base_url,
            &bearer,
            "/admin/gc/scan",
            &serde_json::json!({"layer_id": "alice", "dry_run": false, "force": false}),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.presence_candidates.is_empty() && resp.presence_refusals.is_empty());
        assert_eq!(
            (resp.applied, resp.marked),
            (true, 0),
            "nothing marked outside the opt-in"
        );
        drop(server);
        assert!(
            is_live(dir.path(), "alice", &gone),
            "a page the client never saw was not marked"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_scan_with_the_presence_opt_in_marks_the_judged_page() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        wiki_history(dir.path(), "alice", &["a.md", "b.md"], &["b.md"]);
        let gone = format!("ingest:doc:{WIKI}:a.md:intro");
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let (status, body) = post_admin_to(
            &server.base_url,
            &bearer,
            "/admin/gc/scan",
            &serde_json::json!({"layer_id": "alice", "presence": true}),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert_eq!((resp.presence_page_count, resp.marked), (1, 1));
        drop(server);
        assert!(!is_live(dir.path(), "alice", &gone));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_scan_refuses_force_sources_without_the_presence_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let (status, body) = post_admin_to(
            &server.base_url,
            &bearer,
            "/admin/gc/scan",
            &serde_json::json!({"layer_id": "alice", "force_sources": [WIKI]}),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "body={body}");
        assert!(body.contains("presence"), "{body}");
    }

    #[test]
    fn a_request_that_opts_out_sends_none_of_the_new_fields() {
        let req = AdminGcScanRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
            presence: false,
            force_sources: Vec::new(),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert!(
            json.get("force_sources").is_none() && json.get("presence").is_none(),
            "an older server that denies unknown fields still takes it: {json}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_unknown_layer_returns_404() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcScanRequest {
            layer_id: LayerId::new("missing").unwrap(),
            dry_run: true,
            force: false,
            presence: false,
            force_sources: Vec::new(),
        };
        let (status, _body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // /admin/gc/lineage endpoint tests
    // -----------------------------------------------------------------------

    use elastane_protocol::{
        AdminGcLineageEmbeddingRequest, AdminGcLineageEmbeddingResponse, AdminGcLineageRequest, AdminGcLineageResponse,
    };

    async fn post_admin_lineage(
        base_url: &str,
        bearer: &str,
        body: &AdminGcLineageRequest,
    ) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(format!("{base_url}/admin/gc/lineage"))
            .bearer_auth(bearer)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (status, text)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_dry_run_returns_candidates_without_emitting_edges() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: true,
            force: false,
        };
        let (status, body) = post_admin_lineage(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcLineageResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.dry_run);
        assert!(!resp.applied);
        assert_eq!(resp.successor_count, 1);
        // Dry-run reports the would-emit count by walking candidates with
        // `dry_run=true`; the actual edge is NOT inserted (verified below
        // via a fresh scan showing the successor still has no outgoing
        // SUPERSEDES edge).
        assert_eq!(resp.edges_emitted, 1);
        drop(server);

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_supersedes_edges(l, successor), 0, "dry-run must not insert edges");
        let _ = orphan; // keep the seeded canonical IDs documented inline
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_apply_emits_edges() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
        };
        let (status, body) = post_admin_lineage(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcLineageResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert_eq!(resp.edges_emitted, 1);
        let _ = orphan;
        let _ = successor;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_unknown_layer_returns_404() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageRequest {
            layer_id: LayerId::new("missing").unwrap(),
            dry_run: true,
            force: false,
        };
        let (status, _body) = post_admin_lineage(&server.base_url, &bearer, &req).await;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // /admin/gc/lineage-revert endpoint + engine-wired CLI revert tests
    // -----------------------------------------------------------------------

    use elastane_protocol::{AdminGcLineageRevertRequest, AdminGcLineageRevertResponse};

    /// Drives `cmd_gc_lineage_revert` against a temp DB without going through
    /// `instance::resolve_local_db_dir`. Mirrors `run_lineage`.
    fn run_lineage_revert(
        db_dir: &Path,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: Option<&str>,
    ) -> CliResult<lineage::LineageRevertResult> {
        let manager = crate::transport::open_existing(db_dir)?;
        let mut stack = manager.build_audit_only_layer_stack()?;
        let result = lineage::revert_lineage_edges(&mut stack, layer_id, from_canonical_id, to_canonical_id)?;
        Ok(result)
    }

    #[test]
    fn cli_revert_drops_specific_edge_and_is_noop_on_re_run() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }
        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();

        let first = run_lineage_revert(dir.path(), "alice", successor, Some(orphan)).unwrap();
        assert_eq!(first.edges_dropped, 1);
        assert_eq!(first.not_found, 0);
        assert_eq!(first.dropped.len(), 1);

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            assert_eq!(count_supersedes_edges(l, successor), 0);
        }

        let second = run_lineage_revert(dir.path(), "alice", successor, Some(orphan)).unwrap();
        assert_eq!(second.edges_dropped, 0);
        assert_eq!(second.not_found, 1);
    }

    #[test]
    fn cli_dry_run_populates_skipped_already_linked() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }
        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();

        // Dry-run the lineage pass again; the single emitted edge should
        // surface in `skipped_already_linked`.
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let mut stack = manager.build_audit_only_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        let scan = lineage::scan_layer_lineage(l, &LineageScanConfig::default()).unwrap();
        let result = lineage::apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 0,
                dry_run: true,
            },
        )
        .unwrap();

        assert_eq!(result.edges_emitted, 0);
        assert_eq!(result.orphans_already_linked, 1);
        assert_eq!(result.skipped_already_linked.len(), 1);
        assert_eq!(result.skipped_already_linked[0].successor_canonical_id, successor);
        assert_eq!(result.skipped_already_linked[0].orphan_canonical_id, orphan);
    }

    async fn post_admin_lineage_revert(
        base_url: &str,
        bearer: &str,
        body: &AdminGcLineageRevertRequest,
    ) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(format!("{base_url}/admin/gc/lineage-revert"))
            .bearer_auth(bearer)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (status, text)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_revert_drops_edge() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node_full(l, orphan, "x", Some(100));
            insert_doc_node_full(l, successor, "y", None);
        }
        run_lineage(dir.path(), Some("alice"), false, false, false).unwrap();

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageRevertRequest {
            layer_id: LayerId::new("alice").unwrap(),
            from_canonical_id: successor.to_owned(),
            to_canonical_id: Some(orphan.to_owned()),
        };
        let (status, body) = post_admin_lineage_revert(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcLineageRevertResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(resp.edges_dropped, 1);
        assert_eq!(resp.not_found, 0);
        assert_eq!(resp.dropped.len(), 1);
        assert_eq!(resp.dropped[0].from_canonical_id, successor);
        assert_eq!(resp.dropped[0].to_canonical_id, orphan);
        drop(server);

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_supersedes_edges(l, successor), 0);
    }

    async fn post_admin_to<T: serde::Serialize>(
        base_url: &str,
        bearer: &str,
        path: &str,
        body: &T,
    ) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(format!("{base_url}{path}"))
            .bearer_auth(bearer)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.text().await.unwrap())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_listings_list_and_drop_one_listing() {
        use elastane_core::{ListingEntryRow, ListingHead};
        use elastane_protocol::{
            AdminGcListingsDropRequest, AdminGcListingsDropResponse, AdminGcListingsListRequest,
            AdminGcListingsListResponse,
        };

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let layer = LayerId::new("alice").unwrap();
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let registry = manager.registry().unwrap();
            registry.start_pending_run(&layer, "r1", "p", 1).unwrap();
            registry
                .store_listing_page(
                    &layer,
                    "r1",
                    "p",
                    0,
                    &[ListingEntryRow {
                        path: "a.md".to_string(),
                        tracked: None,
                    }],
                )
                .unwrap();
            let head = ListingHead {
                run_uuid: "r1".to_string(),
                principal: "p".to_string(),
                kind: "doc".to_string(),
                source: "@corpus/wiki".to_string(),
                scope: String::new(),
                revision: None,
                base_url: None,
                pages: 1,
                entries: 1,
                started_at_ms: 0,
                completed_at_ms: 0,
                extra: serde_json::Map::new(),
            };
            registry.complete_listing(&layer, head, 2).unwrap();
        }
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let (status, body) = post_admin_to(
            &server.base_url,
            &bearer,
            "/admin/gc/listings/list",
            &AdminGcListingsListRequest {
                layer_id: layer.clone(),
            },
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let listed: AdminGcListingsListResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(listed.listings.len(), 1);
        assert_eq!(listed.listings[0].source, "@corpus/wiki");
        assert!(listed.listings[0].protecting && !listed.listings[0].pinned);

        let drop_request = AdminGcListingsDropRequest {
            layer_id: layer.clone(),
            run_uuid: "r1".to_string(),
        };
        let (status, body) = post_admin_to(&server.base_url, &bearer, "/admin/gc/listings/drop", &drop_request).await;
        assert_eq!(status, 200, "body={body}");
        let dropped: AdminGcListingsDropResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(dropped.dropped.map(|d| d.run_uuid), Some("r1".to_string()));

        let (status, body) = post_admin_to(&server.base_url, &bearer, "/admin/gc/listings/drop", &drop_request).await;
        assert_eq!(status, 200, "body={body}");
        let again: AdminGcListingsDropResponse = serde_json::from_str(&body).unwrap();
        assert!(again.dropped.is_none(), "a second drop finds nothing");
        drop(server);

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        assert!(
            manager
                .registry()
                .unwrap()
                .list_listing_heads(&layer)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_revert_unknown_layer_returns_404() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageRevertRequest {
            layer_id: LayerId::new("missing").unwrap(),
            from_canonical_id: "ingest:doc:x:y:z".to_owned(),
            to_canonical_id: None,
        };
        let (status, _body) = post_admin_lineage_revert(&server.base_url, &bearer, &req).await;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_embedding_returns_503_without_provider() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let req = AdminGcLineageEmbeddingRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
            similarity_threshold: None,
        };
        let resp = reqwest::Client::new()
            .post(format!("{}/admin/gc/lineage-embedding", server.base_url))
            .bearer_auth(&bearer)
            .json(&req)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        // Ensure response type compiles even though the body is plain text.
        let _ = std::any::TypeId::of::<AdminGcLineageEmbeddingResponse>();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lineage_embedding_writes_the_edge_and_reports_nothing_stale() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let vectors = {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_embedding_pairs(&stack, "alice", 1)
        };
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = serve::test_support::spawn_server_with_embedding_provider(
            dir.path().to_path_buf(),
            std::sync::Arc::new(FixedProvider { vectors }),
        );

        let req = AdminGcLineageEmbeddingRequest {
            layer_id: LayerId::new("alice").unwrap(),
            dry_run: false,
            force: false,
            similarity_threshold: None,
        };
        let (status, body) = post_admin_to(&server.base_url, &bearer, "/admin/gc/lineage-embedding", &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcLineageEmbeddingResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert_eq!((resp.edges_emitted, resp.orphans_stale), (1, 0), "{body}");
        drop(server);

        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        assert_eq!(
            count_supersedes_edges(stack.get_layer("alice").unwrap(), &successor_id(0)),
            1
        );
    }
}
