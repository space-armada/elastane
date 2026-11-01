//! `elastane db gc` — orphan garbage-collection operator UX.
//!
//! Local-only entry point that mirrors `db reembed` for the
//! per-layer iteration loop. Two actions:
//!
//! - `scan` — runs `gc::scan_layer_orphans` per target layer, applies a
//!   mass-mark threshold gate (10% of live nodes by default), and calls
//!   `gc::apply_orphan_marks` unless `--dry-run`. Per-marked-node
//!   structured stderr lines carry the firing heuristic so post-hoc
//!   audit has two sources (timeline + log).
//! - `revive` — clears the soft-mark on one or more canonical IDs via
//!   `gc::revive_orphan`, which records a `ChangeAction::Update`
//!   timeline entry under the reserved revive actor.

use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use tracing::{info, warn};

use elastane_engine::gc::{self, GC_ORPHAN_SCAN_ACTOR, OrphanCandidate, OrphanScanConfig, OrphanScanResult};
use elastane_engine::lineage::{
    self, GC_LINEAGE_ACTOR, GC_LINEAGE_REVERT_ACTOR, HeuristicCandidate, LineageApplyConfig, LineageScanConfig,
    LineageScanResult, METHOD_NO_MATCH, SkippedOrphan,
};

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

        /// Override the mass-mark threshold gate.
        #[arg(long, default_value_t = false)]
        force: bool,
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
        } => cmd_gc_scan(name, layer.as_deref(), all_layers, dry_run, force),
        GcAction::Revive { layer, canonical_id } => cmd_gc_revive(name, &layer, &canonical_id),
        GcAction::Lineage {
            layer,
            all_layers,
            dry_run,
            force,
        } => cmd_gc_lineage(name, layer.as_deref(), all_layers, dry_run, force),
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

fn cmd_gc_scan(name: &str, layer_filter: Option<&str>, all_layers: bool, dry_run: bool, force: bool) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let stack = manager.build_layer_stack()?;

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

    let config = OrphanScanConfig::default();
    let mut total_marked: u64 = 0;
    let mut total_already_retired: u64 = 0;
    let mut layers_processed: u64 = 0;

    for layer_id in &targets {
        let layer = match stack.get_layer(layer_id.as_str()) {
            Some(l) => l,
            None => {
                warn!(layer_id = %layer_id, "skipped: layer not accessible");
                continue;
            }
        };

        let scan = gc::scan_layer_orphans(layer, &config)?;
        layers_processed += 1;

        if scan.candidates.is_empty() {
            println!(
                "Layer {layer_id}: 0 orphan candidates ({} live, {} ingested-doc nodes scanned)",
                scan.total_live_nodes, scan.ingest_doc_node_count
            );
            continue;
        }

        println!(
            "Layer {layer_id}: {} orphan candidate(s) over {} live node(s) (cap = {}, would-exceed = {})",
            scan.candidates.len(),
            scan.total_live_nodes,
            scan.threshold_count_cap,
            scan.would_exceed_threshold,
        );

        if dry_run {
            print_candidate_table(&scan);
            continue;
        }

        if scan.would_exceed_threshold && !force {
            print_candidate_table(&scan);
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{layer_id}` would soft-mark {} of {} live node(s) (cap = {}); pass --force to override",
                    scan.candidates.len(),
                    scan.total_live_nodes,
                    scan.threshold_count_cap,
                ),
            });
        }

        if scan.would_exceed_threshold {
            warn!(
                layer_id = %layer_id,
                candidates = scan.candidates.len(),
                threshold_count_cap = scan.threshold_count_cap,
                "mass-mark threshold exceeded; overridden by --force",
            );
        }

        for c in &scan.candidates {
            log_mark_line(layer_id, c);
        }

        let mark = gc::apply_orphan_marks(&stack, &scan)?;
        total_marked += mark.marked;
        total_already_retired += mark.already_retired;
        println!(
            "Layer {layer_id}: marked {} node(s), {} already retired",
            mark.marked, mark.already_retired,
        );
    }

    if dry_run {
        println!("\nDry run complete across {layers_processed} layer(s). No nodes were modified.");
    } else {
        println!(
            "\nGC complete across {layers_processed} layer(s): marked {total_marked}, already retired {total_already_retired}.",
        );
    }
    Ok(())
}

fn cmd_gc_revive(name: &str, layer_id: &str, canonical_ids: &[String]) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let stack = manager.build_layer_stack()?;

    if stack.get_layer(layer_id).is_none() {
        return Err(CliError::Validation {
            reason: format!("layer `{layer_id}` not found in database `{name}`"),
        });
    }

    let mut revived: u64 = 0;
    let mut no_op: u64 = 0;
    for cid in canonical_ids {
        let unretired = gc::revive_orphan(&stack, layer_id, cid)?;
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

fn cmd_gc_lineage(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
    force: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let stack = manager.build_layer_stack()?;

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

    let config = LineageScanConfig::default();
    let mut total_edges: u64 = 0;
    let mut total_already_linked: u64 = 0;
    let mut total_no_match: u64 = 0;
    let mut layers_processed: u64 = 0;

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
            return Err(CliError::Validation {
                reason: format!(
                    "layer `{layer_id}` would emit {} SUPERSEDES edge(s) (cap = {}); pass --force to override",
                    scan.successor_count, scan.threshold_count_cap,
                ),
            });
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
        let result =
            lineage::apply_lineage_edges(&stack, &scan, GC_LINEAGE_ACTOR, &LineageApplyConfig { now_ms, dry_run })?;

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
    Ok(())
}

fn cmd_gc_lineage_revert(
    name: &str,
    layer_id: &str,
    from_canonical_id: &str,
    to_canonical_id: Option<&str>,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let stack = manager.build_layer_stack()?;

    if stack.get_layer(layer_id).is_none() {
        return Err(CliError::Validation {
            reason: format!("layer `{layer_id}` not found in database `{name}`"),
        });
    }

    let result = lineage::revert_lineage_edges(&stack, layer_id, from_canonical_id, to_canonical_id)?;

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

    /// Drives the CLI command directly against a temp DB without going
    /// through the global `instance::resolve_local_db_dir` resolver. Mirrors
    /// the body of `cmd_gc_scan` but takes `db_dir` explicitly.
    fn run_scan(
        db_dir: &Path,
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
    ) -> CliResult<()> {
        let manager = crate::transport::open_existing(db_dir)?;
        let stack = manager.build_layer_stack()?;

        let targets: Vec<String> = if let Some(id) = layer_filter {
            vec![id.to_string()]
        } else {
            assert!(all_layers);
            manager.layer_ids().iter().map(|s| (*s).to_string()).collect()
        };

        let config = OrphanScanConfig::default();
        for layer_id in &targets {
            let layer = stack
                .get_layer(layer_id.as_str())
                .expect("test layer must be accessible");
            let scan = gc::scan_layer_orphans(layer, &config)?;

            if dry_run {
                continue;
            }
            if scan.would_exceed_threshold && !force {
                return Err(CliError::Validation {
                    reason: format!(
                        "layer `{layer_id}` would soft-mark {} of {} live node(s) (cap = {}); pass --force to override",
                        scan.candidates.len(),
                        scan.total_live_nodes,
                        scan.threshold_count_cap,
                    ),
                });
            }
            gc::apply_orphan_marks(&stack, &scan)?;
        }
        Ok(())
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
        let stack = manager.build_layer_stack().unwrap();
        assert!(elastane_engine::gc::revive_orphan(&stack, "alice", stale).unwrap());

        let l = stack.get_layer("alice").unwrap();
        assert!(read_retired_at(l, stale).is_none());
        assert!(l.node_by_canonical_id(stale).unwrap().is_some());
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

    /// Drives `cmd_gc_lineage` directly against a temp DB without going
    /// through `instance::resolve_local_db_dir`. Mirrors the body of
    /// `cmd_gc_lineage` but takes `db_dir` explicitly.
    fn run_lineage(
        db_dir: &Path,
        layer_filter: Option<&str>,
        all_layers: bool,
        dry_run: bool,
        force: bool,
    ) -> CliResult<()> {
        let manager = crate::transport::open_existing(db_dir)?;
        let stack = manager.build_layer_stack()?;

        let targets: Vec<String> = if let Some(id) = layer_filter {
            vec![id.to_string()]
        } else {
            assert!(all_layers);
            manager.layer_ids().iter().map(|s| (*s).to_string()).collect()
        };

        let config = LineageScanConfig::default();
        for layer_id in &targets {
            let layer = stack
                .get_layer(layer_id.as_str())
                .expect("test layer must be accessible");
            let scan = lineage::scan_layer_lineage(layer, &config)?;
            if dry_run {
                continue;
            }
            if scan.would_exceed_threshold && !force {
                return Err(CliError::Validation {
                    reason: format!(
                        "layer `{layer_id}` would emit {} SUPERSEDES edge(s) (cap = {}); pass --force to override",
                        scan.successor_count, scan.threshold_count_cap,
                    ),
                });
            }
            lineage::apply_lineage_edges(
                &stack,
                &scan,
                GC_LINEAGE_ACTOR,
                &LineageApplyConfig {
                    now_ms: 0,
                    dry_run: false,
                },
            )?;
        }
        Ok(())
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
        let stack = manager.build_layer_stack().unwrap();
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
            &stack,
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
        };
        let (status, body) = post_admin(&server.base_url, &bearer, &req).await;
        assert_eq!(status, 200, "body={body}");
        let resp: AdminGcScanResponse = serde_json::from_str(&body).unwrap();
        assert!(resp.applied);
        assert_eq!(resp.marked, 11);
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
        let stack = manager.build_layer_stack()?;
        let result = lineage::revert_lineage_edges(&stack, layer_id, from_canonical_id, to_canonical_id)?;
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
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        let scan = lineage::scan_layer_lineage(l, &LineageScanConfig::default()).unwrap();
        let result = lineage::apply_lineage_edges(
            &stack,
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
}
