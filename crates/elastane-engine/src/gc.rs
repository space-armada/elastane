//! Orphan garbage-collection detection.
//!
//! Ships **detection only**: a pure-read scan that, given a single [`Layer`],
//! identifies ingestion-orphan candidates using the per-namespace
//! `last_ingested_at` high-water mark. Marking and operator UX live in later
//! modules.
//!
//! Inputs the scanner consumes:
//! - `last_ingested_at` is bumped on every successful upsert of a Memory node
//!   (see the add-batch handler in the CLI crate).
//! - Canonical IDs for ingested documents follow the
//!   `ingest:doc:<source_dir>:<relative_path>:<section_anchor>[#<hash>]`
//!   shape with `:` as the stable delimiter (see `ingest_docs` in the CLI
//!   crate).
//!
//! The heuristic is per-namespace high-water mark with zero tolerance: a node
//! is a candidate iff its `last_ingested_at` is strictly less than the maximum
//! `last_ingested_at` across all live nodes sharing its `(source_dir,
//! relative_path)` namespace. A `tolerance_ms` knob on the config lets future
//! tuning shift the inequality without changing the result shape.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, PageNamespace, WIKI_PAGE_ID_PREFIX, parse_section_id};

use crate::{Error, LayerStack, Result};

mod presence;

pub use presence::{
    PRESENCE_CAP_FLOOR, PRESENCE_LOAD_ROW_BUDGET, PresenceCandidate, PresenceInputs, PresenceOutcome, PresenceRefusal,
    PresenceRefusalReason, presence_cap,
};

/// Reserved actor recorded on the `ChangeAction::Delete` timeline entry that
/// the orphan-scan GC pass produces. Operators wanting "show me ingestion
/// drift" join the changelog by `actor == GC_ORPHAN_SCAN_ACTOR`.
pub const GC_ORPHAN_SCAN_ACTOR: &str = "system:gc:orphan-scan";

/// Reserved actor recorded on the `ChangeAction::Update` timeline entry that
/// the revive command produces when clearing an orphan soft-mark. Pairs with
/// [`GC_ORPHAN_SCAN_ACTOR`] so the timeline carries both halves of the
/// soft-delete lifecycle.
pub const GC_REVIVE_ACTOR: &str = "system:gc:revive";

/// Configuration for an orphan scan.
#[derive(Debug, Clone)]
pub struct OrphanScanConfig {
    /// Tolerance below the per-namespace high-water mark, in milliseconds.
    /// A node is a candidate iff `last_ingested_at + tolerance_ms <
    /// namespace_max`. Defaults to `0` (strict inequality against the max).
    pub tolerance_ms: i64,
    /// Mass-mark threshold as a fraction of the layer's live node count
    /// (e.g., `0.10` for 10%). Used only to precompute the
    /// [`OrphanScanResult::threshold_count_cap`]; enforcement is the
    /// caller's responsibility.
    pub threshold_fraction: f64,
    /// The listing state of the layer's registration. The default is empty, which turns the presence check off.
    pub presence: PresenceInputs,
}

impl Default for OrphanScanConfig {
    fn default() -> Self {
        Self {
            tolerance_ms: 0,
            threshold_fraction: 0.10,
            presence: PresenceInputs::default(),
        }
    }
}

/// One orphan candidate with the firing-heuristic inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanCandidate {
    pub canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    pub node_last_ingested_at_ms: i64,
    pub namespace_high_water_mark_ms: i64,
}

/// Result of scanning one layer.
#[derive(Debug, Clone)]
pub struct OrphanScanResult {
    pub layer_id: LayerId,
    /// Live node count for the layer (excludes soft-deleted nodes). The
    /// scan reads this once at the start; concurrent inserts during the
    /// scan are not reflected.
    pub total_live_nodes: u64,
    /// Live nodes whose `canonical_id` carried the document-ingest prefix
    /// and a parseable namespace key.
    pub ingest_doc_node_count: u64,
    pub candidates: Vec<OrphanCandidate>,
    /// `ceil(total_live_nodes * threshold_fraction)`. Precomputed for
    /// downstream threshold gating; the scanner itself does not refuse to
    /// produce candidates beyond the cap.
    pub threshold_count_cap: u64,
    /// `candidates.len() as u64 > threshold_count_cap`.
    pub would_exceed_threshold: bool,
    /// Chunks of pages that their source's listings judged absent. The layer cap does not apply to them. The
    /// per-source cap already did, so a refused source has none here.
    pub presence_candidates: Vec<PresenceCandidate>,
    /// Distinct pages in `presence_candidates`.
    pub presence_page_count: u64,
    /// Pages the presence check found and withheld, by source and reason. Any entry makes a command exit non-zero.
    pub presence_refusals: Vec<PresenceRefusal>,
}

/// Scans `layer` for ingestion-orphan candidates using the per-namespace
/// `last_ingested_at` high-water mark.
///
/// Read-only: the function never calls [`Layer::remove_node`] or mutates the
/// layer in any way. The returned candidate list is the input to a later
/// marking step that lives behind operator UX.
pub fn scan_layer_orphans(layer: &dyn Layer, config: &OrphanScanConfig) -> Result<OrphanScanResult> {
    let layer_id = layer.id().clone();
    let total_live_nodes = layer.node_count()?;

    let rows = read_ingest_doc_rows(layer)?;
    let ingest_doc_node_count = rows.len() as u64;

    let mut namespace_max: HashMap<(String, String), i64> = HashMap::new();
    for row in &rows {
        let key = (row.source_dir.clone(), row.relative_path.clone());
        namespace_max
            .entry(key)
            .and_modify(|cur| {
                if row.last_ingested_at_ms > *cur {
                    *cur = row.last_ingested_at_ms;
                }
            })
            .or_insert(row.last_ingested_at_ms);
    }

    let mut candidates = Vec::new();
    for row in rows {
        let key = (row.source_dir.clone(), row.relative_path.clone());
        let max = match namespace_max.get(&key) {
            Some(m) => *m,
            None => continue,
        };
        if row.last_ingested_at_ms.saturating_add(config.tolerance_ms) < max {
            candidates.push(OrphanCandidate {
                canonical_id: row.canonical_id,
                namespace_source_dir: row.source_dir,
                namespace_relative_path: row.relative_path,
                node_last_ingested_at_ms: row.last_ingested_at_ms,
                namespace_high_water_mark_ms: max,
            });
        }
    }

    let threshold_count_cap = compute_threshold_cap(total_live_nodes, config.threshold_fraction);
    let would_exceed_threshold = (candidates.len() as u64) > threshold_count_cap;

    let presence = presence::presence_check(layer, &config.presence)?;

    Ok(OrphanScanResult {
        layer_id,
        total_live_nodes,
        ingest_doc_node_count,
        candidates,
        threshold_count_cap,
        would_exceed_threshold,
        presence_candidates: presence.candidates,
        presence_page_count: presence.page_count,
        presence_refusals: presence.refusals,
    })
}

/// The operator field of an entry a GC pass records, built from the identity that ran the pass.
///
/// The fixed actor keeps the exact-match join. This field says who ran the pass and how that identity was established.
pub fn gc_operator(identity: &elastane_core::OperatorIdentity) -> elastane_timeline::EntryOperator {
    elastane_timeline::EntryOperator {
        identity: identity.identity.clone(),
        source: match identity.source {
            elastane_core::OperatorIdentitySource::Authenticated => elastane_timeline::OperatorSource::Authenticated,
            elastane_core::OperatorIdentitySource::LocalOs => elastane_timeline::OperatorSource::LocalOs,
        },
    }
}

/// Outcome of an `apply_orphan_marks` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanMarkResult {
    pub layer_id: LayerId,
    /// Candidates whose `Layer::remove_node` call returned `true` — the node
    /// existed and `retired_at` was set. A `ChangeAction::Delete` timeline
    /// entry was recorded for each, carrying [`GC_ORPHAN_SCAN_ACTOR`].
    pub marked: u64,
    /// Candidates whose `Layer::remove_node` call returned `false` — the node
    /// no longer existed or was already retired. No timeline entry is
    /// produced, matching the existing `LayerStack::remove_node` contract.
    pub already_retired: u64,
}

/// Applies the orphan-scan marking step: for every candidate in `scan`, calls
/// [`LayerStack::remove_node`] with [`GC_ORPHAN_SCAN_ACTOR`].
///
/// The stack route is deliberate. [`LayerStack::remove_node`] composes the
/// `retired_at` write with a `ChangeAction::Delete` timeline entry that
/// records the supplied actor, which is the channel through which the
/// user-vs-GC distinction reaches operators.
///
/// This primitive does not consult [`OrphanScanResult::would_exceed_threshold`]
/// or emit per-node logging — the threshold gate, dry-run, and structured
/// stderr output are operator-UX concerns layered on top by callers.
///
/// The stack should be an audit-only stack, so the marks reach the timeline without reaching the change feed. The
/// marks commit in bounded transactions, one per chunk of [`crate::WRITE_CHUNK_SIZE`] nodes.
pub fn apply_orphan_marks(stack: &mut LayerStack, scan: &OrphanScanResult) -> Result<OrphanMarkResult> {
    // A presence candidate lists every chunk of its page, so one the high-water pass also flags is marked once.
    let high_water: std::collections::HashSet<&str> = scan.candidates.iter().map(|c| c.canonical_id.as_str()).collect();
    let ids: Vec<&str> = scan
        .candidates
        .iter()
        .map(|c| c.canonical_id.as_str())
        .chain(
            scan.presence_candidates
                .iter()
                .map(|c| c.canonical_id.as_str())
                .filter(|id| !high_water.contains(id)),
        )
        .collect();

    let mut marked: u64 = 0;
    let mut already_retired: u64 = 0;
    stack.write_in_chunks(scan.layer_id.as_str(), &ids, |chunk_stack, write_time, canonical_id| {
        if chunk_stack.remove_node_at(
            scan.layer_id.as_str(),
            canonical_id,
            GC_ORPHAN_SCAN_ACTOR,
            Some(write_time),
        )? {
            marked += 1;
        } else {
            already_retired += 1;
        }
        Ok(())
    })?;
    Ok(OrphanMarkResult {
        layer_id: scan.layer_id.clone(),
        marked,
        already_retired,
    })
}

/// Soft-marks `ids` in `layer_id` under `actor`, in bounded transactions of [`crate::WRITE_CHUNK_SIZE`] IDs.
///
/// This is the marking step of a deliberate retire. It is the same primitive GC marks with, so the nodes it retires are
/// revived by `db gc revive`, and each retire keeps to the per-copy rule: only the live copy of an ID is stamped. The
/// caller picks the actor, which keeps a deliberate retire apart from GC's ingestion-drift marks in the timeline. The
/// entries are fed, so a retire reaches sync targets.
///
/// Every `retired_at` of a chunk carries the chunk's one write time. A failure rolls its chunk back and stops the
/// retire. Earlier chunks stay committed. The error says how many nodes were retired and committed before the failure.
///
/// An ID with no live copy is counted in `already_retired` and records nothing.
pub fn retire_nodes(
    stack: &mut LayerStack,
    layer_id: &LayerId,
    ids: &[String],
    actor: &str,
) -> Result<OrphanMarkResult> {
    retire_nodes_in_chunks_of(crate::WRITE_CHUNK_SIZE, stack, layer_id, ids, actor)
}

/// As [`retire_nodes`], with the chunk size given. A test passes a small one to cross chunk boundaries.
pub(crate) fn retire_nodes_in_chunks_of(
    chunk_size: usize,
    stack: &mut LayerStack,
    layer_id: &LayerId,
    ids: &[String],
    actor: &str,
) -> Result<OrphanMarkResult> {
    let mut outcomes: Vec<bool> = Vec::with_capacity(ids.len());
    let result = stack.write_in_chunks_of(
        chunk_size,
        layer_id.as_str(),
        ids,
        |chunk_stack, write_time, canonical_id| {
            outcomes.push(chunk_stack.remove_node_at(layer_id.as_str(), canonical_id, actor, Some(write_time))?);
            Ok(())
        },
    );
    if let Err(error) = result {
        let committed = outcomes.len() / chunk_size * chunk_size;
        let retired = outcomes[..committed].iter().filter(|marked| **marked).count();
        return Err(Error::Gc(format!(
            "retire stopped: at least {retired} of {} IDs were retired and committed before the failure, and they stay \
             retired. Undo them with `db gc revive`: {error}",
            ids.len()
        )));
    }
    let marked = outcomes.iter().filter(|marked| **marked).count() as u64;
    let already_retired = outcomes.len() as u64 - marked;
    Ok(OrphanMarkResult {
        layer_id: layer_id.clone(),
        marked,
        already_retired,
    })
}

/// The most live nodes one pass may mark in a layer before the pass needs `--force`: `ceil(live × 10%)`.
///
/// GC's scan precomputes the same cap for its high-water candidates, and a source-wide retire gates on it as well.
pub fn layer_mark_cap(total_live_nodes: u64) -> u64 {
    compute_threshold_cap(total_live_nodes, OrphanScanConfig::default().threshold_fraction)
}

/// What one scan-and-mark pass was asked to do.
#[derive(Debug, Clone, Copy)]
pub struct ScanRequest<'a> {
    /// Report what would be marked and mark nothing.
    pub dry_run: bool,
    /// Override the layer cap. It covers the high-water candidates only.
    pub force: bool,
    /// Run the presence check. A caller that cannot show its refusals leaves it off, so a deleted page stays live.
    pub presence: bool,
    /// The sources whose per-source cap is overridden, each by its printed form.
    pub force_sources: &'a [String],
}

/// What one scan-and-mark pass did.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    /// The scan as it found things, before the layer cap held anything back.
    pub scan: OrphanScanResult,
    /// The layer cap refused the high-water candidates. The presence candidates were marked all the same.
    pub layer_cap_refused: bool,
    /// Whether any mark was applied.
    pub applied: bool,
    pub mark: OrphanMarkResult,
}

/// The one gate policy of a scan, for `db gc scan` and `/admin/gc/scan` alike: scan, hold the high-water candidates
/// back when they pass the layer cap and `force` is off, and mark. Presence candidates passed their own per-source
/// cap, so a refused layer cap does not hold them back. Returns `None` when the stack has no such layer.
///
/// `registry` supplies the listing state for the presence check. Without one, or with `request.presence` off, the
/// check does not run.
pub fn scan_and_mark(
    stack: &mut LayerStack,
    registry: Option<&elastane_core::LayerRegistry>,
    layer_id: &str,
    request: &ScanRequest<'_>,
) -> Result<Option<ScanOutcome>> {
    let Some(layer) = stack.get_layer(layer_id) else {
        return Ok(None);
    };
    let presence = match registry {
        Some(registry) if request.presence => {
            let id = LayerId::new(layer_id)?;
            PresenceInputs::load(registry, &id, request.force_sources)?
        }
        _ => PresenceInputs::default(),
    };
    let scan = scan_layer_orphans(
        layer,
        &OrphanScanConfig {
            presence,
            ..OrphanScanConfig::default()
        },
    )?;
    let layer_cap_refused = scan.would_exceed_threshold && !request.force;
    let applied = !request.dry_run && (!layer_cap_refused || !scan.presence_candidates.is_empty());
    let mark = if applied {
        let mut to_apply = scan.clone();
        if layer_cap_refused {
            to_apply.candidates.clear();
        }
        apply_orphan_marks(stack, &to_apply)?
    } else {
        OrphanMarkResult {
            layer_id: scan.layer_id.clone(),
            marked: 0,
            already_retired: 0,
        }
    };
    Ok(Some(ScanOutcome {
        scan,
        layer_cap_refused,
        applied,
        mark,
    }))
}

/// Clears the orphan soft-mark on the newest retired copy of `canonical_id` in `layer_id`, recording a
/// `ChangeAction::Update` timeline entry under [`GC_REVIVE_ACTOR`]. Returns
/// `true` iff a retired copy was found and un-retired.
///
/// Fails loudly, and revives nothing, when a live copy of the ID exists or when several retired copies tie on the
/// newest retire time.
///
/// An agent-written page section is refused. Reviving one section builds a version of the page that never existed:
/// the section comes back beside the edited text of its siblings. A page is restored as a unit instead.
pub fn revive_orphan(stack: &mut LayerStack, layer_id: &str, canonical_id: &str) -> Result<bool> {
    refuse_page_owned_revive(canonical_id)?;
    let mut revived = false;
    stack.write_in_chunks(layer_id, &[canonical_id], |chunk_stack, _write_time, canonical_id| {
        revived = chunk_stack.unretire_node(layer_id, canonical_id, GC_REVIVE_ACTOR)?;
        Ok(())
    })?;
    Ok(revived)
}

fn refuse_page_owned_revive(canonical_id: &str) -> Result<()> {
    if canonical_id.starts_with(WIKI_PAGE_ID_PREFIX) {
        return Err(Error::PageOwnedOperation {
            canonical_id: canonical_id.to_owned(),
            operation: "revive",
            remedy: "restore a prior version of the whole page with `page_restore`",
        });
    }
    Ok(())
}

/// Revives each of `canonical_ids` as [`revive_orphan`] does, in bounded transactions of [`crate::WRITE_CHUNK_SIZE`]
/// IDs. Returns, for each ID in order, whether a retired copy came back.
///
/// A page-owned ID is refused before any write. A failure stops the pass. Earlier chunks stay committed and the chunk
/// that failed rolls back. The error says how many IDs were revived and committed before it.
pub fn revive_orphans(stack: &mut LayerStack, layer_id: &str, canonical_ids: &[String]) -> Result<Vec<bool>> {
    for canonical_id in canonical_ids {
        refuse_page_owned_revive(canonical_id)?;
    }
    let mut outcomes = Vec::with_capacity(canonical_ids.len());
    let result = stack.write_in_chunks(layer_id, canonical_ids, |chunk_stack, _write_time, canonical_id| {
        outcomes.push(chunk_stack.unretire_node(layer_id, canonical_id, GC_REVIVE_ACTOR)?);
        Ok(())
    });
    match result {
        Ok(()) => Ok(outcomes),
        Err(error) => {
            let committed = outcomes.len() / crate::WRITE_CHUNK_SIZE * crate::WRITE_CHUNK_SIZE;
            let revived = outcomes[..committed].iter().filter(|revived| **revived).count();
            Err(Error::Gc(format!(
                "revive stopped: at least {revived} of {} IDs were revived and committed before the failure: {error}",
                canonical_ids.len()
            )))
        }
    }
}

/// One parsed scan row.
struct IngestDocRow {
    canonical_id: String,
    source_dir: String,
    relative_path: String,
    last_ingested_at_ms: i64,
}

/// Reads `(canonical_id, last_ingested_at)` for every live `Memory` node and
/// keeps the ones whose canonical ID has the `ingest:doc:` prefix and a
/// well-formed namespace key. The `ingest:doc:` filter happens in Rust to
/// avoid binding the scanner to any particular GQL string-operator dialect.
fn read_ingest_doc_rows(layer: &dyn Layer) -> Result<Vec<IngestDocRow>> {
    let result = layer.execute_query(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL \
         RETURN n.canonical_id, n.last_ingested_at",
    )?;

    let mut rows = Vec::new();
    for row in result.rows() {
        let canonical_id = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        let last_ingested_at_ms = match row.get(1) {
            Some(Value::Int64(n)) => *n,
            // Nodes carrying no `last_ingested_at` contribute neither
            // evidence nor candidates.
            _ => continue,
        };
        let (source_dir, relative_path) = match parse_namespace_key(&canonical_id) {
            Some(ns) => ns,
            None => continue,
        };
        rows.push(IngestDocRow {
            canonical_id,
            source_dir,
            relative_path,
            last_ingested_at_ms,
        });
    }
    Ok(rows)
}

/// Returns `(source_dir, relative_path)` for an `ingest:doc:` canonical ID, by the parse the ingest mint shares.
/// Returns `None` for any other ID, and for a document ID that is missing a keying segment or its `section_anchor`
/// component, since that is not a well-formed document canonical ID.
fn parse_namespace_key(canonical_id: &str) -> Option<(String, String)> {
    let parsed = parse_section_id(canonical_id)?;
    if parsed.namespace != PageNamespace::IngestDoc {
        return None;
    }
    Some((parsed.first_segment.to_owned(), parsed.second_segment?.to_owned()))
}

/// `ceil(total_live_nodes * fraction)`. Negative or NaN fractions clamp to
/// zero so the threshold gate never produces a nonsense cap.
fn compute_threshold_cap(total_live_nodes: u64, fraction: f64) -> u64 {
    if !fraction.is_finite() || fraction <= 0.0 {
        return 0;
    }
    let raw = total_live_nodes as f64 * fraction;
    raw.ceil() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_three_segment_namespace_key() {
        let key = parse_namespace_key("ingest:doc:docs:guide/intro.md:setup").unwrap();
        assert_eq!(key, ("docs".to_owned(), "guide/intro.md".to_owned()));
    }

    #[test]
    fn parses_repo_and_corpus_form_namespace_keys() {
        // The markers contain `/` and never `:`, so the first segment still ends at the first colon.
        let repo = parse_namespace_key("ingest:doc:@repo/github.com/org/web:docs/guide.md:setup#a1b2c3d4").unwrap();
        assert_eq!(
            repo,
            ("@repo/github.com/org/web".to_owned(), "docs/guide.md".to_owned())
        );
        let corpus = parse_namespace_key("ingest:doc:@corpus/wiki:sub/a.md:intro").unwrap();
        assert_eq!(corpus, ("@corpus/wiki".to_owned(), "sub/a.md".to_owned()));
    }

    #[test]
    fn parses_namespace_key_with_hash_suffix() {
        let key = parse_namespace_key("ingest:doc:docs:guide/intro.md:setup#a1b2c3d4").unwrap();
        assert_eq!(key, ("docs".to_owned(), "guide/intro.md".to_owned()));
    }

    #[test]
    fn parses_namespace_key_preserves_path_separators() {
        let key = parse_namespace_key("ingest:doc:repo:a/b/c.md:section/sub").unwrap();
        assert_eq!(key, ("repo".to_owned(), "a/b/c.md".to_owned()));
    }

    #[test]
    fn rejects_short_namespace_keys() {
        assert!(parse_namespace_key("ingest:doc:docs").is_none());
        assert!(parse_namespace_key("ingest:doc:docs:guide.md").is_none());
        assert!(parse_namespace_key("").is_none());
    }

    #[test]
    fn rejects_empty_segments() {
        assert!(parse_namespace_key("ingest:doc::guide.md:setup").is_none());
        assert!(parse_namespace_key("ingest:doc:docs::setup").is_none());
    }

    #[test]
    fn rejects_an_empty_anchor() {
        assert!(parse_namespace_key("ingest:doc:docs:guide.md:").is_none());
    }

    #[test]
    fn only_document_ids_have_a_namespace() {
        assert!(parse_namespace_key("ingest:commit:repo:abc123").is_none());
        assert!(parse_namespace_key("wiki:page:slug:intro").is_none());
        assert!(parse_namespace_key("docs:guide.md:setup").is_none());
    }

    #[test]
    fn threshold_cap_rounds_up() {
        assert_eq!(compute_threshold_cap(7, 0.10), 1);
        assert_eq!(compute_threshold_cap(100, 0.10), 10);
        assert_eq!(compute_threshold_cap(101, 0.10), 11);
        assert_eq!(compute_threshold_cap(0, 0.10), 0);
    }

    #[test]
    fn threshold_cap_clamps_invalid_fraction() {
        assert_eq!(compute_threshold_cap(100, -0.1), 0);
        assert_eq!(compute_threshold_cap(100, f64::NAN), 0);
        assert_eq!(compute_threshold_cap(100, 0.0), 0);
    }
}
