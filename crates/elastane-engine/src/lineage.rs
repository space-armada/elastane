//! Same-namespace heuristic predecessor detection and `SUPERSEDES` edge
//! emission.
//!
//! Two layers:
//!
//! - **Detection** ([`scan_heuristic_predecessors`], [`scan_layer_lineage`]):
//!   pure-read scans that, given a single [`Layer`], return "for soft-marked
//!   orphan X, the live successor in the same `(source_dir, relative_path)`
//!   namespace is Y, by rule R, with inputs I."
//! - **Mutation** ([`apply_lineage_edges`]): emits one
//!   `(live successor)-[:SUPERSEDES]->(retired predecessor)` edge per
//!   classified candidate via [`crate::LayerStack::insert_edge`], skipping
//!   no-match candidates and orphans that already carry the edge (lazy
//!   per-successor `export_subgraph` cache).
//!
//! Edge direction (live → retired) and chain transitivity make lineage
//! traversal cheap from the live anchor that default queries already see;
//! the retired target is hidden by the auto-applied `retired_at IS NULL`
//! filter, so the edge is structurally inert under default queries without
//! any per-consumer changes.
//!
//! [`crate::LayerStack::insert_edge`] records a `ChangeAction::Update` on
//! the *successor* node. Because edge insertion does not mutate the source
//! node's property bag, the recorded before/after JSON is identical;
//! operators investigating `system:gc:lineage` timeline entries will see
//! empty diffs. Every other edge write records the same shape of entry.
//!
//! Operates over the soft-marked orphans the orphan-GC scan (see
//! [`crate::gc`]) has already produced. The scan bypasses the auto-applied
//! `retired_at IS NULL` filter for orphan reads via an explicit
//! `retired_at IS NOT NULL` GQL fragment.
//!
//! Matching rule (first match wins per orphan):
//!
//! 1. **anchor-stem.** A live node in the orphan's namespace is the
//!    candidate iff exactly one such live node shares the orphan's anchor
//!    stem (the parent path of the `section_anchor`, with any `#<hash>`
//!    suffix stripped first). Catches heading-rename drift where the
//!    parent hierarchy survives.
//! 2. **body-similarity.** Jaccard similarity over byte-trigram shingles
//!    between the orphan's body and each live node's body in the same
//!    namespace. Fires only when the top score is at least the configured
//!    threshold *and* strictly exceeds the runner-up. Catches sub-chunk
//!    re-splits and ambiguous-stem cases rule 1 cannot resolve.
//! 3. **no-match.** The orphan is reported without a successor;
//!    operator-UX layers skip such orphans when emitting edges.
//!
//! `position match` is intentionally not implemented: section position is
//! not stored on nodes, and a layer-only detection pass has no source file
//! to re-read.
//!
//! Sub-chunk re-split cardinality: each orphan independently picks one
//! successor via the rule chain above. Multiple orphans may converge on
//! the same live successor (many-to-one is consistent with chain
//! transitivity, in which lineage edges point at the immediate
//! predecessor); one orphan never points to multiple successors.

use std::collections::HashMap;
use std::collections::HashSet;

use grafeo::Value;

use elastane_core::{DOC_CANONICAL_ID_PREFIX, Layer, LayerId, PageNamespace, WIKI_PAGE_ID_PREFIX, parse_section_id};

use crate::{LayerStack, Result};

/// Default minimum Jaccard similarity for the body-similarity rule. A score
/// below this threshold causes the rule to skip the orphan.
pub const DEFAULT_BODY_SIMILARITY_THRESHOLD: f64 = 0.5;

/// Method strings recorded on [`HeuristicCandidate::method`]. Stable, lower-
/// kebab-case for operator-UX output.
pub const METHOD_ANCHOR_STEM: &str = "anchor-stem";
pub const METHOD_BODY_SIMILARITY: &str = "body-similarity";
pub const METHOD_NO_MATCH: &str = "no-match";

/// Edge type written by the lineage pass. Documented in operator UX as
/// "live successor supersedes retired predecessor."
pub const SUPERSEDES_EDGE_TYPE: &str = "SUPERSEDES";

/// Edge property name carrying the firing rule that produced the edge.
/// Values mirror [`HeuristicCandidate::method`] for the heuristic pass and
/// take the value [`METHOD_EMBEDDING`] for embedding-similarity edges.
pub const EDGE_PROP_DETECTION_METHOD: &str = "detection_method";

/// Edge property name carrying the per-edge confidence score. Conditional:
/// present for [`METHOD_BODY_SIMILARITY`] (the Jaccard score) and
/// [`METHOD_EMBEDDING`] (the similarity score); **absent** for
/// [`METHOD_ANCHOR_STEM`] because that rule is categorically deterministic
/// and a sentinel value would silently equate it with a high-confidence
/// continuous match in `WHERE confidence >= X` queries.
pub const EDGE_PROP_CONFIDENCE: &str = "confidence";

/// Edge property name carrying the millisecond epoch timestamp at which the
/// edge was emitted. Always present.
pub const EDGE_PROP_DETECTED_AT: &str = "detected_at";

/// Method string recorded on edges produced by the embedding-similarity
/// pass. Lives alongside the heuristic methods so callers consume one set of
/// constants regardless of which pass emitted the edge.
pub const METHOD_EMBEDDING: &str = "embedding";

/// Method string recorded on edges the ingest form-migration step writes, from a new-form section to the legacy
/// section it replaces. See [`crate::form_migration`].
pub const METHOD_FORM_MIGRATION: &str = "form-migration";

/// Method string recorded on edges a page rename writes, from a section under the new slug to the section of the old
/// slug it replaces. The anchor mapping is exact, so no heuristic ran.
pub const METHOD_PAGE_RENAME: &str = "page-rename";

/// Reserved actor recorded on the `ChangeAction::Update` timeline entry that
/// the heuristic lineage pass produces on each successor node. Operators
/// wanting "show me lineage edges added by the heuristic pass" join the
/// changelog by `actor == GC_LINEAGE_ACTOR`.
pub const GC_LINEAGE_ACTOR: &str = "system:gc:lineage";

/// Reserved actor recorded on the `ChangeAction::Update` timeline entry that
/// the lineage-revert operator command produces on the source node of each
/// dropped `SUPERSEDES` edge. A distinct actor from [`GC_LINEAGE_ACTOR`] so
/// operators can filter the changelog to "edges added by a pass" vs "edges
/// dropped by a revert."
pub const GC_LINEAGE_REVERT_ACTOR: &str = "system:gc:lineage-revert";

/// Default flat-count cap on edges emitted in a single lineage pass.
/// Framing is "operator safety net against heuristic misconfiguration":
/// lineage edges are bounded by the orphan set (which the orphan-GC pass
/// already caps), so a per-layer-percent denominator never fires; a flat
/// count makes the safety net engage when a misconfigured body-similarity
/// threshold over-matches.
pub const DEFAULT_LINEAGE_EDGE_THRESHOLD_COUNT: u64 = 100;

/// Configuration for the heuristic predecessor-detection pass.
#[derive(Debug, Clone)]
pub struct LineageHeuristicConfig {
    /// Minimum Jaccard similarity (over byte-trigram shingles) for the
    /// body-similarity rule. Below this threshold the rule does not fire.
    /// Defaults to [`DEFAULT_BODY_SIMILARITY_THRESHOLD`].
    pub body_similarity_threshold: f64,
}

impl Default for LineageHeuristicConfig {
    fn default() -> Self {
        Self {
            body_similarity_threshold: DEFAULT_BODY_SIMILARITY_THRESHOLD,
        }
    }
}

/// Per-candidate detection inputs, kept structured (rather than a free-form
/// map) so callers can render dry-run output and structured logs without
/// stringly-typed lookups.
#[derive(Debug, Clone, PartialEq)]
pub struct LineageHeuristicInputs {
    /// The orphan's `section_anchor` (third `:`-segment of the canonical
    /// ID, including any `#<hash>` suffix).
    pub orphan_section_anchor: String,
    /// The orphan's anchor stem (parent path of `orphan_section_anchor`,
    /// or `""` for leaf-level anchors).
    pub orphan_anchor_stem: String,
    /// Live candidates considered in the orphan's namespace (live nodes
    /// in the same `(source_dir, relative_path)`).
    pub live_candidates_considered: usize,
    /// Live candidates that shared the orphan's anchor stem.
    pub anchor_stem_matches: usize,
    /// Set when `method == METHOD_BODY_SIMILARITY`: the winner's Jaccard
    /// score. Also set when the rule was *considered* but did not fire
    /// (top score below threshold, or runner-up within epsilon).
    pub body_similarity_score: Option<f64>,
    /// Runner-up Jaccard score, when at least two live candidates were
    /// scored. `None` when fewer than two candidates existed.
    pub body_similarity_runner_up_score: Option<f64>,
}

/// One detection result. Either a successor was identified (with the rule
/// and inputs that fired) or the orphan was left unmatched.
#[derive(Debug, Clone, PartialEq)]
pub struct HeuristicCandidate {
    pub orphan_canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    /// `None` when `method == METHOD_NO_MATCH`.
    pub successor_canonical_id: Option<String>,
    /// One of [`METHOD_ANCHOR_STEM`], [`METHOD_BODY_SIMILARITY`],
    /// [`METHOD_NO_MATCH`].
    pub method: &'static str,
    pub inputs: LineageHeuristicInputs,
}

/// Configuration for the full lineage scan (detection + threshold gate).
#[derive(Debug, Clone)]
pub struct LineageScanConfig {
    pub heuristic: LineageHeuristicConfig,
    /// Maximum number of `SUPERSEDES` edges a single pass may emit before
    /// the gate engages. Defaults to [`DEFAULT_LINEAGE_EDGE_THRESHOLD_COUNT`].
    pub edge_threshold_count: u64,
}

impl Default for LineageScanConfig {
    fn default() -> Self {
        Self {
            heuristic: LineageHeuristicConfig::default(),
            edge_threshold_count: DEFAULT_LINEAGE_EDGE_THRESHOLD_COUNT,
        }
    }
}

/// Output of [`scan_layer_lineage`]: the candidate list plus the
/// precomputed inputs for the threshold gate so callers and DTOs read the
/// same numbers without re-deriving them.
#[derive(Debug, Clone)]
pub struct LineageScanResult {
    pub layer_id: LayerId,
    /// Candidates returned by the heuristic detection pass, including
    /// no-match entries (which are reported but never produce edges).
    pub candidates: Vec<HeuristicCandidate>,
    /// Total number of soft-marked orphans the scan considered.
    pub total_orphans: u64,
    /// Subset of `candidates` whose `successor_canonical_id` is `Some`.
    /// This is the population the threshold gate caps.
    pub successor_count: u64,
    /// Subset of `candidates` with `method == METHOD_NO_MATCH`.
    pub no_match_count: u64,
    /// Mirrors [`LineageScanConfig::edge_threshold_count`] for downstream
    /// reporting; gating is the caller's responsibility.
    pub threshold_count_cap: u64,
    /// `successor_count > threshold_count_cap`.
    pub would_exceed_threshold: bool,
}

/// Configuration for the apply step. The clock is injectable so tests can
/// pin `detected_at`; production callers pass the system clock. When
/// `dry_run` is `true` the apply function walks candidates and populates the
/// result as if it applied, but skips every edge-insertion call.
#[derive(Debug, Clone, Default)]
pub struct LineageApplyConfig {
    pub now_ms: i64,
    /// When `true`, no edges are inserted but the result is populated as
    /// though they were (so dry-run output still surfaces what a real apply
    /// would emit and what it would skip as already-linked).
    pub dry_run: bool,
}

/// One orphan skipped by the apply pass because its successor already
/// carries a `SUPERSEDES` edge to it. Structured so callers can render
/// dry-run output and structured logs without re-walking the input
/// candidate list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedOrphan {
    pub successor_canonical_id: String,
    pub orphan_canonical_id: String,
}

/// Outcome of an [`apply_lineage_edges`] call. Always carries the three
/// disjoint counts so callers can render a one-line summary without
/// re-walking the candidate list. `skipped_already_linked` preserves the
/// (successor, orphan) pairs that the idempotency check skipped so the
/// operator UX layer can surface them in dry-run output and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageApplyResult {
    pub layer_id: LayerId,
    pub edges_emitted: u64,
    pub orphans_no_match: u64,
    pub orphans_already_linked: u64,
    pub skipped_already_linked: Vec<SkippedOrphan>,
}

/// Outcome of a [`revert_lineage_edges`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageRevertResult {
    pub layer_id: LayerId,
    pub edges_dropped: u64,
    /// Count of `(from, to)` requests where no matching edge existed. The
    /// targeted-revert path increments this by 1 when the requested edge
    /// was absent; the bulk path increments it only when the source node
    /// carries no outgoing `SUPERSEDES` edges at all.
    pub not_found: u64,
    /// The specific `(from, to)` pairs actually dropped, in the order they
    /// were removed. Empty when `edges_dropped == 0`.
    pub dropped: Vec<DroppedLineageEdge>,
}

/// One edge dropped by [`revert_lineage_edges`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedLineageEdge {
    pub from_canonical_id: String,
    pub to_canonical_id: String,
}

/// Scans `layer` for `SUPERSEDES` candidates using the same-namespace
/// heuristic rule chain.
///
/// Pure-read: the function never calls [`Layer::insert_edge`],
/// [`Layer::remove_node`], or any other mutator.
pub fn scan_heuristic_predecessors(
    layer: &dyn Layer,
    config: &LineageHeuristicConfig,
) -> Result<Vec<HeuristicCandidate>> {
    let orphans = read_soft_marked_orphan_rows(layer)?;
    if orphans.is_empty() {
        return Ok(Vec::new());
    }

    // Group orphans by namespace so each namespace's live rows are read once.
    let mut by_namespace: HashMap<(String, String), Vec<OrphanRow>> = HashMap::new();
    for orphan in orphans {
        let key = (orphan.source_dir.clone(), orphan.relative_path.clone());
        by_namespace.entry(key).or_default().push(orphan);
    }

    let mut out = Vec::new();
    for ((source_dir, relative_path), namespace_orphans) in by_namespace {
        let live = read_live_namespace_rows(layer, &source_dir, &relative_path)?;
        for orphan in namespace_orphans {
            out.push(classify_orphan(&orphan, &live, config));
        }
    }

    // Deterministic output ordering keeps tests and dry-run output stable.
    out.sort_by(|a, b| a.orphan_canonical_id.cmp(&b.orphan_canonical_id));
    Ok(out)
}

/// Wraps [`scan_heuristic_predecessors`] with the threshold-gate inputs the
/// operator UX needs. The candidate list is unchanged; this function only
/// counts the partition (successor / no-match) and precomputes the
/// `would_exceed_threshold` flag.
pub fn scan_layer_lineage(layer: &dyn Layer, config: &LineageScanConfig) -> Result<LineageScanResult> {
    let layer_id = layer.id().clone();
    let candidates = scan_heuristic_predecessors(layer, &config.heuristic)?;

    let total_orphans = candidates.len() as u64;
    let successor_count = candidates.iter().filter(|c| c.successor_canonical_id.is_some()).count() as u64;
    let no_match_count = candidates.iter().filter(|c| c.method == METHOD_NO_MATCH).count() as u64;

    let threshold_count_cap = config.edge_threshold_count;
    let would_exceed_threshold = successor_count > threshold_count_cap;

    Ok(LineageScanResult {
        layer_id,
        candidates,
        total_orphans,
        successor_count,
        no_match_count,
        threshold_count_cap,
        would_exceed_threshold,
    })
}

/// Emits one `(successor)-[:SUPERSEDES]->(orphan)` edge per candidate with a
/// successor, recording a `ChangeAction::Update` timeline entry on the
/// successor under `actor` (typically [`GC_LINEAGE_ACTOR`]).
///
/// Idempotent: if the successor already carries a `SUPERSEDES` edge to the
/// orphan, the candidate is counted as `orphans_already_linked` and no
/// duplicate edge is written. Idempotency reads
/// [`Layer::export_subgraph`] lazily, caching the outgoing-edge set per
/// successor so the many-to-one case (multiple orphans converging on one
/// successor) only pays one read per successor.
///
/// This primitive does not consult
/// [`LineageScanResult::would_exceed_threshold`] — the threshold gate, dry-
/// run, and structured logging are operator-UX concerns layered on top by
/// callers (mirroring the orphan-GC apply pass).
///
/// The edges commit in bounded transactions, one per chunk of [`crate::WRITE_CHUNK_SIZE`] edges. The stack should be an
/// audit-only stack.
pub fn apply_lineage_edges(
    stack: &mut LayerStack,
    scan: &LineageScanResult,
    actor: &str,
    apply_config: &LineageApplyConfig,
) -> Result<LineageApplyResult> {
    let layer_id_str = scan.layer_id.as_str();
    let layer = stack
        .get_layer(layer_id_str)
        .ok_or_else(|| crate::Error::LayerNotFound {
            id: layer_id_str.to_owned(),
        })?;

    let mut existing_targets: HashMap<String, HashSet<String>> = HashMap::new();
    let mut edges_emitted: u64 = 0;
    let mut orphans_no_match: u64 = 0;
    let mut orphans_already_linked: u64 = 0;
    let mut skipped_already_linked: Vec<SkippedOrphan> = Vec::new();
    let mut to_write: Vec<(&str, &HeuristicCandidate)> = Vec::new();

    for candidate in &scan.candidates {
        let successor_cid = match candidate.successor_canonical_id.as_deref() {
            Some(s) => s,
            None => {
                orphans_no_match += 1;
                continue;
            }
        };

        if !existing_targets.contains_key(successor_cid) {
            let set = read_existing_supersedes_targets(layer, successor_cid)?;
            existing_targets.insert(successor_cid.to_owned(), set);
        }
        let entry = existing_targets.get_mut(successor_cid).expect("cache populated above");

        if entry.contains(&candidate.orphan_canonical_id) {
            orphans_already_linked += 1;
            skipped_already_linked.push(SkippedOrphan {
                successor_canonical_id: successor_cid.to_owned(),
                orphan_canonical_id: candidate.orphan_canonical_id.clone(),
            });
            continue;
        }

        if !apply_config.dry_run {
            to_write.push((successor_cid, candidate));
        }

        entry.insert(candidate.orphan_canonical_id.clone());
        edges_emitted += 1;
    }

    stack.write_in_chunks(
        layer_id_str,
        &to_write,
        |chunk_stack, _write_time, (successor_cid, candidate)| {
            chunk_stack.insert_edge(
                layer_id_str,
                successor_cid,
                &candidate.orphan_canonical_id,
                SUPERSEDES_EDGE_TYPE,
                build_heuristic_edge_properties(candidate, apply_config.now_ms),
                actor,
            )
        },
    )?;

    Ok(LineageApplyResult {
        layer_id: scan.layer_id.clone(),
        edges_emitted,
        orphans_no_match,
        orphans_already_linked,
        skipped_already_linked,
    })
}

/// Drops `SUPERSEDES` edges starting at `from_canonical_id` in `layer_id`,
/// recording a `ChangeAction::Update` timeline entry on the source node for
/// each drop under [`GC_LINEAGE_REVERT_ACTOR`]. Two call shapes:
///
/// - `to_canonical_id = Some(t)`: drop the single
///   `from -[:SUPERSEDES]-> t` edge. `not_found` is `1` if no such edge
///   exists.
/// - `to_canonical_id = None`: drop every outgoing `SUPERSEDES` edge from
///   `from`. `not_found` is `1` only if the source node has no such edges
///   to start with (one count per revert request, not one per absent edge).
///
/// Idempotent: re-running is a no-op once every matching edge has been
/// dropped (the timeline stays quiet because [`LayerStack::remove_edge`]
/// skips the entry when the drop count is 0).
///
/// The drops commit in bounded transactions. The stack should be an audit-only stack.
pub fn revert_lineage_edges(
    stack: &mut LayerStack,
    layer_id: &str,
    from_canonical_id: &str,
    to_canonical_id: Option<&str>,
) -> Result<LineageRevertResult> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| crate::Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let layer_id_typed = layer.id().clone();

    let mut dropped: Vec<DroppedLineageEdge> = Vec::new();
    let mut edges_dropped: u64 = 0;
    let mut not_found: u64 = 0;

    let targets: Vec<String> = match to_canonical_id {
        Some(to_cid) => vec![to_cid.to_owned()],
        None => {
            let targets = read_existing_supersedes_targets(layer, from_canonical_id)?;
            if targets.is_empty() {
                not_found += 1;
            }
            let mut ordered: Vec<String> = targets.into_iter().collect();
            ordered.sort();
            ordered
        }
    };

    stack.write_in_chunks(layer_id, &targets, |chunk_stack, _write_time, to_cid| {
        // The successor may have been retired since the edge was written. A retired source has no entry to carry, so
        // its edge goes through the named raw rewrite.
        let removed = chunk_stack.remove_edge_or_rewrite(
            layer_id,
            from_canonical_id,
            to_cid,
            SUPERSEDES_EDGE_TYPE,
            GC_LINEAGE_REVERT_ACTOR,
        )?;
        if removed > 0 {
            edges_dropped += removed;
            dropped.push(DroppedLineageEdge {
                from_canonical_id: from_canonical_id.to_owned(),
                to_canonical_id: to_cid.clone(),
            });
        } else if to_canonical_id.is_some() {
            not_found += 1;
        }
        Ok(())
    })?;

    Ok(LineageRevertResult {
        layer_id: layer_id_typed,
        edges_dropped,
        not_found,
        dropped,
    })
}

/// Reads the existing outgoing `SUPERSEDES` edge target set from
/// `canonical_id`. Bypasses [`Layer::export_subgraph`]'s `t.retired_at IS
/// NULL` filter (which would hide every lineage edge by construction, since
/// every SUPERSEDES target is a soft-marked orphan) by issuing a direct GQL
/// query.
pub(crate) fn read_existing_supersedes_targets(layer: &dyn Layer, canonical_id: &str) -> Result<HashSet<String>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(canonical_id.into()));
    let result = layer.execute_query_with_params(
        "MATCH (n {canonical_id: $cid})-[:SUPERSEDES]->(t) \
         RETURN t.canonical_id",
        params,
    )?;

    let mut set = HashSet::new();
    for row in result.rows() {
        if let Some(Value::String(s)) = row.first() {
            set.insert(s.to_string());
        }
    }
    Ok(set)
}

/// The most `SUPERSEDES` edges a successor walk follows from a retired node.
pub const SUCCESSOR_WALK_MAX_STEPS: usize = 8;

/// The most distinct nodes a successor walk looks at. It bounds a graph that fans out.
pub const SUCCESSOR_WALK_MAX_NODES: usize = 64;

/// The live node that supersedes a retired one, and how many other live nodes the same step also found.
///
/// Several live successors happen when one retired ID is replaced twice, for example by a rename and then by a later
/// edit after a restore. The walk still names one. `others` is how many it set aside, so a caller can say so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSuccessor {
    /// The smallest live candidate of the step.
    pub canonical_id: String,
    /// The other live candidates of the same step.
    pub others: usize,
}

/// Finds the live node that supersedes a retired one, following `SUPERSEDES` edges from successor to predecessor.
///
/// `retired` holds the canonical IDs to start from. At each step the walk reads the edges that end at any copy of
/// each ID, retired copies included, because a successor edited later leaves its outgoing edge on a retired copy of
/// itself. It reads the source of each edge by ID, and stops at the first step that has a live copy. A step sorts its
/// candidates before it admits any, so the smallest live one wins. The result is the same whatever order the edge rows
/// come back in. The other live candidates of that step are counted, not dropped without a trace. The walk gives up
/// after [`SUCCESSOR_WALK_MAX_STEPS`] steps or [`SUCCESSOR_WALK_MAX_NODES`] nodes, and then reports no successor.
pub fn find_live_successor(layer: &dyn Layer, retired: &[String]) -> Result<Option<LiveSuccessor>> {
    let mut seen: HashSet<String> = retired.iter().cloned().collect();
    let mut frontier: Vec<String> = retired.to_vec();
    frontier.sort();
    frontier.dedup();
    for _ in 0..SUCCESSOR_WALK_MAX_STEPS {
        let mut sources: Vec<String> = Vec::new();
        let mut next: Vec<String> = Vec::new();
        for id in &frontier {
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), Value::String(id.as_str().into()));
            let result = layer.execute_query_with_params(
                "MATCH (s)-[:SUPERSEDES]->(t {canonical_id: $cid}) RETURN DISTINCT s.canonical_id",
                params,
            )?;
            for row in result.rows() {
                if let Some(Value::String(source)) = row.first() {
                    sources.push(source.to_string());
                }
            }
        }
        sources.sort();
        sources.dedup();
        for source in sources {
            if seen.len() < SUCCESSOR_WALK_MAX_NODES && seen.insert(source.clone()) {
                next.push(source);
            }
        }
        let mut live = Vec::new();
        for candidate in &next {
            if has_live_copy(layer, candidate)? {
                live.push(candidate.clone());
            }
        }
        if !live.is_empty() {
            let others = live.len() - 1;
            let canonical_id = live.swap_remove(0);
            return Ok(Some(LiveSuccessor { canonical_id, others }));
        }
        if next.is_empty() {
            return Ok(None);
        }
        frontier = next;
    }
    Ok(None)
}

/// The nodes that the sections of a page superseded, and whether the walk was cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagePredecessors {
    /// The IDs reached, sorted, without the starting sections.
    pub ids: Vec<String>,
    /// The walk stopped at a bound with more left to follow, so a predecessor may be missing.
    pub truncated: bool,
}

/// Finds the nodes that the sections of a page superseded, following `SUPERSEDES` edges from successor to predecessor.
///
/// The walk starts at every node whose ID is a section of `page_key`, and reads the edges that leave any copy of each
/// ID, retired copies included, because an edit leaves the edge on a retired copy. Each step follows the edges of the
/// IDs the previous step found. It stops after [`SUCCESSOR_WALK_MAX_STEPS`] steps or [`SUCCESSOR_WALK_MAX_NODES`]
/// nodes, so a long or fanned-out history is cut and not followed to its end. The result says when it was cut.
pub fn find_page_predecessors(layer: &dyn Layer, page_key: &str) -> Result<PagePredecessors> {
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(format!("{page_key}:").into()));
    params.insert("hi".to_owned(), Value::String(format!("{page_key};").into()));
    let result = layer.execute_query_with_params(
        "MATCH (s)-[:SUPERSEDES]->(t) WHERE s.canonical_id >= $lo AND s.canonical_id < $hi \
         RETURN DISTINCT s.canonical_id, t.canonical_id",
        params,
    )?;
    let own = |id: &str| parse_section_id(id).is_some_and(|parsed| parsed.page_key == page_key);
    let mut walk = PredecessorWalk::default();
    let mut frontier: Vec<String> = Vec::new();
    for row in result.rows() {
        if let (Some(Value::String(source)), Some(Value::String(target))) = (row.first(), row.get(1))
            && own(source)
        {
            walk.admit(target.to_string(), &own, &mut frontier);
        }
    }
    let superseded_by = |id: &str| -> Result<Vec<String>> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(id.into()));
        let result = layer.execute_query_with_params(
            "MATCH (s {canonical_id: $cid})-[:SUPERSEDES]->(t) RETURN DISTINCT t.canonical_id",
            params,
        )?;
        Ok(result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(Value::String(target)) => Some(target.to_string()),
                _ => None,
            })
            .collect())
    };
    let mut cut_by_steps = false;
    for step in 1..=SUCCESSOR_WALK_MAX_STEPS {
        if frontier.is_empty() {
            break;
        }
        frontier.sort();
        // Step one was the range read above. The last step only looks for more, and follows nothing.
        if step == SUCCESSOR_WALK_MAX_STEPS {
            for id in &frontier {
                if superseded_by(id)?.iter().any(|t| !own(t) && !walk.seen.contains(t)) {
                    cut_by_steps = true;
                    break;
                }
            }
            break;
        }
        let mut next: Vec<String> = Vec::new();
        for id in &frontier {
            for target in superseded_by(id)? {
                walk.admit(target, &own, &mut next);
            }
        }
        frontier = next;
    }
    walk.found.sort();
    Ok(PagePredecessors {
        ids: walk.found,
        truncated: walk.truncated || cut_by_steps,
    })
}

/// What a predecessor walk has reached.
#[derive(Default)]
struct PredecessorWalk {
    seen: HashSet<String>,
    found: Vec<String>,
    /// A new node was left out because of the node bound.
    truncated: bool,
}

impl PredecessorWalk {
    /// Admits a target that is new and not a section of the page itself. A new target past the node bound sets
    /// `truncated`.
    fn admit(&mut self, target: String, own: &dyn Fn(&str) -> bool, into: &mut Vec<String>) {
        if own(&target) || self.seen.contains(&target) {
            return;
        }
        if self.seen.len() >= SUCCESSOR_WALK_MAX_NODES {
            self.truncated = true;
            return;
        }
        self.seen.insert(target.clone());
        self.found.push(target.clone());
        into.push(target);
    }
}

fn has_live_copy(layer: &dyn Layer, canonical_id: &str) -> Result<bool> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(canonical_id.into()));
    let result = layer.execute_query_with_params(
        "MATCH (n:Memory {canonical_id: $cid}) WHERE n.retired_at IS NULL RETURN n.canonical_id",
        params,
    )?;
    Ok(!result.rows().is_empty())
}

/// Builds the property bag for a heuristic-derived edge per the settled
/// edge-property convention: `detection_method` always present;
/// `confidence` only for [`METHOD_BODY_SIMILARITY`]; `detected_at` always
/// present.
pub fn build_heuristic_edge_properties(candidate: &HeuristicCandidate, now_ms: i64) -> HashMap<String, Value> {
    let mut props = HashMap::with_capacity(3);
    props.insert(
        EDGE_PROP_DETECTION_METHOD.to_owned(),
        Value::String(candidate.method.into()),
    );
    if candidate.method == METHOD_BODY_SIMILARITY
        && let Some(score) = candidate.inputs.body_similarity_score
    {
        props.insert(EDGE_PROP_CONFIDENCE.to_owned(), Value::Float64(score));
    }
    props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_ms));
    props
}

/// Applies the rule chain to a single orphan against its namespace's live
/// candidates.
fn classify_orphan(orphan: &OrphanRow, live: &[LiveRow], config: &LineageHeuristicConfig) -> HeuristicCandidate {
    let stem = anchor_stem(&orphan.section_anchor);
    let live_candidates_considered = live.len();

    // Rule 1: anchor-stem.
    let stem_matches: Vec<&LiveRow> = live.iter().filter(|l| anchor_stem(&l.section_anchor) == stem).collect();
    let anchor_stem_matches = stem_matches.len();

    if stem_matches.len() == 1 {
        let winner = stem_matches[0];
        return HeuristicCandidate {
            orphan_canonical_id: orphan.canonical_id.clone(),
            namespace_source_dir: orphan.source_dir.clone(),
            namespace_relative_path: orphan.relative_path.clone(),
            successor_canonical_id: Some(winner.canonical_id.clone()),
            method: METHOD_ANCHOR_STEM,
            inputs: LineageHeuristicInputs {
                orphan_section_anchor: orphan.section_anchor.clone(),
                orphan_anchor_stem: stem.clone(),
                live_candidates_considered,
                anchor_stem_matches,
                body_similarity_score: None,
                body_similarity_runner_up_score: None,
            },
        };
    }

    // Rule 2: body-similarity. Score every live candidate in the namespace
    // (not just the stem-matched ones) so heading renames whose stem also
    // changed remain reachable.
    let scored = score_live_candidates(&orphan.body, live);
    let (top_score, runner_up_score) = top_and_runner_up_scores(&scored);

    let top_decisive = match (top_score, runner_up_score) {
        (Some(top), _) if top < config.body_similarity_threshold => false,
        (Some(top), Some(runner_up)) => top > runner_up,
        (Some(_), None) => true,
        (None, _) => false,
    };

    if top_decisive {
        let winner = &scored[0];
        return HeuristicCandidate {
            orphan_canonical_id: orphan.canonical_id.clone(),
            namespace_source_dir: orphan.source_dir.clone(),
            namespace_relative_path: orphan.relative_path.clone(),
            successor_canonical_id: Some(winner.0.canonical_id.clone()),
            method: METHOD_BODY_SIMILARITY,
            inputs: LineageHeuristicInputs {
                orphan_section_anchor: orphan.section_anchor.clone(),
                orphan_anchor_stem: stem,
                live_candidates_considered,
                anchor_stem_matches,
                body_similarity_score: top_score,
                body_similarity_runner_up_score: runner_up_score,
            },
        };
    }

    HeuristicCandidate {
        orphan_canonical_id: orphan.canonical_id.clone(),
        namespace_source_dir: orphan.source_dir.clone(),
        namespace_relative_path: orphan.relative_path.clone(),
        successor_canonical_id: None,
        method: METHOD_NO_MATCH,
        inputs: LineageHeuristicInputs {
            orphan_section_anchor: orphan.section_anchor.clone(),
            orphan_anchor_stem: stem,
            live_candidates_considered,
            anchor_stem_matches,
            body_similarity_score: top_score,
            body_similarity_runner_up_score: runner_up_score,
        },
    }
}

/// Scores every live candidate against the orphan body, sorted descending
/// by score. Ties are broken by `canonical_id` ascending so the runner-up
/// comparison is deterministic.
fn score_live_candidates<'a>(orphan_body: &str, live: &'a [LiveRow]) -> Vec<(&'a LiveRow, f64)> {
    let mut scored: Vec<(&LiveRow, f64)> = live
        .iter()
        .map(|l| (l, jaccard_trigram_similarity(orphan_body, &l.body)))
        .collect();
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.canonical_id.cmp(&b.0.canonical_id))
    });
    scored
}

/// Pulls the top score and the runner-up out of a sorted-descending score
/// list.
fn top_and_runner_up_scores(scored: &[(&LiveRow, f64)]) -> (Option<f64>, Option<f64>) {
    let top = scored.first().map(|(_, s)| *s);
    let runner_up = scored.get(1).map(|(_, s)| *s);
    (top, runner_up)
}

/// Returns the orphan's anchor stem: the substring up to and including the
/// final `/` in the section anchor (after stripping any `#<hash>` suffix),
/// or `""` for leaf-level anchors. The trailing `/` is preserved so callers
/// can spot "leaf-level orphan" (stem `""`) versus "nested orphan" (stem
/// ending in `/`).
fn anchor_stem(section_anchor: &str) -> String {
    let base = elastane_core::strip_sub_chunk_suffix(section_anchor);
    match base.rfind('/') {
        Some(idx) => base[..=idx].to_owned(),
        None => String::new(),
    }
}

/// Byte-trigram Jaccard similarity. Strings shorter than three bytes share
/// no trigrams and therefore return 0.0; two empty bodies also return 0.0
/// (the body-similarity rule should not fire on missing content).
fn jaccard_trigram_similarity(a: &str, b: &str) -> f64 {
    let a_set = byte_trigrams(a);
    let b_set = byte_trigrams(b);
    if a_set.is_empty() || b_set.is_empty() {
        return 0.0;
    }
    let intersection = a_set.intersection(&b_set).count();
    let union = a_set.union(&b_set).count();
    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

/// Collects byte-trigram shingles into a set.
fn byte_trigrams(s: &str) -> HashSet<[u8; 3]> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return HashSet::new();
    }
    let mut set = HashSet::with_capacity(bytes.len() - 2);
    for window in bytes.windows(3) {
        set.insert([window[0], window[1], window[2]]);
    }
    set
}

/// One parsed soft-marked orphan row.
#[derive(Debug, Clone)]
struct OrphanRow {
    canonical_id: String,
    source_dir: String,
    relative_path: String,
    section_anchor: String,
    body: String,
}

/// One parsed live-namespace row.
#[derive(Debug, Clone)]
struct LiveRow {
    canonical_id: String,
    section_anchor: String,
    body: String,
}

/// Reads `(canonical_id, body)` for every soft-marked `Memory` node with a
/// document-ingest canonical ID. The `ingest:doc:` prefix filter happens in
/// Rust to avoid binding the scanner to any particular GQL string-operator
/// dialect, mirroring [`crate::gc`].
fn read_soft_marked_orphan_rows(layer: &dyn Layer) -> Result<Vec<OrphanRow>> {
    let result = layer.execute_query(
        "MATCH (n:Memory) WHERE n.retired_at IS NOT NULL \
         RETURN n.canonical_id, n.body",
    )?;

    let mut rows = Vec::new();
    for row in result.rows() {
        let canonical_id = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        let body = match row.get(1) {
            Some(Value::String(s)) => s.to_string(),
            // Nodes without a body string are still valid orphans; they
            // simply cannot win the body-similarity rule.
            _ => String::new(),
        };
        // The page write service links the sections it retires in the same call, and only to sections it created.
        // A later scan would link a dropped section to an unchanged sibling, so it leaves `wiki:page:` orphans alone.
        if matches!(
            parse_section_id(&canonical_id),
            Some(parsed) if parsed.namespace == PageNamespace::WikiPage
        ) {
            continue;
        }
        let (source_dir, relative_path, section_anchor) = match parse_namespace_and_anchor(&canonical_id) {
            Some(parts) => parts,
            None => continue,
        };
        rows.push(OrphanRow {
            canonical_id,
            source_dir,
            relative_path,
            section_anchor,
            body,
        });
    }
    Ok(rows)
}

/// Reads `(canonical_id, body)` for every live `Memory` node whose
/// canonical ID falls in the orphan's namespace. The namespace prefix is
/// applied in Rust (rather than GQL `LIKE`) for the same dialect-portability
/// reason as the orphan read.
fn read_live_namespace_rows(layer: &dyn Layer, source_dir: &str, relative_path: &str) -> Result<Vec<LiveRow>> {
    let result = layer.execute_query(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL \
         RETURN n.canonical_id, n.body",
    )?;

    let namespace_prefix = namespace_prefix(source_dir, relative_path);
    let mut rows = Vec::new();
    for row in result.rows() {
        let canonical_id = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        if !canonical_id.starts_with(&namespace_prefix) {
            continue;
        }
        let body = match row.get(1) {
            Some(Value::String(s)) => s.to_string(),
            _ => String::new(),
        };
        let section_anchor = match parse_namespace_and_anchor(&canonical_id) {
            Some((_, _, anchor)) => anchor,
            None => continue,
        };
        rows.push(LiveRow {
            canonical_id,
            section_anchor,
            body,
        });
    }
    Ok(rows)
}

/// The ID prefix shared by every section of one namespace.
///
/// An `ingest:doc:` page has two keying segments. A `wiki:page:` page has one, the slug, and passes an empty
/// `relative_path`.
fn namespace_prefix(source_dir: &str, relative_path: &str) -> String {
    if relative_path.is_empty() {
        format!("{WIKI_PAGE_ID_PREFIX}{source_dir}:")
    } else {
        format!("{DOC_CANONICAL_ID_PREFIX}{source_dir}:{relative_path}:")
    }
}

/// Returns `(source_dir, relative_path, section_anchor)` for a page section canonical ID, by the parse the mint
/// shares. A `wiki:page:` ID has no second keying segment, so it returns `(slug, "", section_anchor)`. The section
/// anchor is returned as everything after the keying segments (still carrying any `#<hash>` suffix); callers that need
/// the hash-stripped form pass it through [`anchor_stem`]. Returns `None` for any other ID, and when a keying segment
/// or the anchor is empty.
fn parse_namespace_and_anchor(canonical_id: &str) -> Option<(String, String, String)> {
    let parsed = parse_section_id(canonical_id)?;
    let second = match parsed.namespace {
        PageNamespace::IngestDoc => parsed.second_segment?.to_owned(),
        PageNamespace::WikiPage => String::new(),
    };
    Some((
        parsed.first_segment.to_owned(),
        second,
        parsed.anchor_with_suffix.to_owned(),
    ))
}

/// The id and body of one section of a page.
#[derive(Debug, Clone)]
pub struct PageSectionText {
    pub canonical_id: String,
    pub body: String,
}

/// Classifies sections that a `wiki:page:` write retired against the sections the same write created.
///
/// `retired` holds the sections the write dropped. `created` holds the sections the write inserted under an ID the
/// page did not hold live. A section live before the write, changed or not, is never a candidate. Otherwise an
/// unchanged sibling would match by anchor stem: dropping `intro/b` would link it to the untouched `intro/a`.
///
/// One candidate comes back per retired section, in the order given. The rule chain is the one the `gc lineage` scan
/// uses. A candidate with no successor is reported as a no-match, and no edge is written for it. Pure: nothing is
/// read from a layer.
pub fn classify_page_successors(
    slug: &str,
    retired: &[PageSectionText],
    created: &[PageSectionText],
    config: &LineageHeuristicConfig,
) -> Vec<HeuristicCandidate> {
    let live: Vec<LiveRow> = created
        .iter()
        .filter_map(|section| {
            let (_, _, section_anchor) = parse_namespace_and_anchor(&section.canonical_id)?;
            Some(LiveRow {
                canonical_id: section.canonical_id.clone(),
                section_anchor,
                body: section.body.clone(),
            })
        })
        .collect();
    retired
        .iter()
        .filter_map(|section| {
            let (_, _, section_anchor) = parse_namespace_and_anchor(&section.canonical_id)?;
            let orphan = OrphanRow {
                canonical_id: section.canonical_id.clone(),
                source_dir: slug.to_owned(),
                relative_path: String::new(),
                section_anchor,
                body: section.body.clone(),
            };
            Some(classify_orphan(&orphan, &live, config))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_stem_returns_empty_for_leaf_anchor() {
        assert_eq!(anchor_stem("setup"), "");
        assert_eq!(anchor_stem("_root"), "");
    }

    #[test]
    fn anchor_stem_returns_parent_with_trailing_slash() {
        assert_eq!(anchor_stem("setup/configure-db"), "setup/");
        assert_eq!(anchor_stem("a/b/c"), "a/b/");
    }

    #[test]
    fn anchor_stem_strips_hash_suffix_before_splitting() {
        assert_eq!(anchor_stem("setup#abcd1234"), "");
        assert_eq!(anchor_stem("setup/configure#abcd1234"), "setup/");
        assert_eq!(anchor_stem("a/b/c#deadbeef"), "a/b/");
    }

    #[test]
    fn anchor_stem_keeps_a_native_hash_in_the_anchor() {
        // Only an eight-hex-character suffix is a sub-chunk suffix. Any other `#` is part of the anchor.
        assert_eq!(anchor_stem("a#b/c"), "a#b/");
        assert_eq!(anchor_stem("a#b/c#abcd1234"), "a#b/");
        assert_eq!(anchor_stem("notes#1"), "");
    }

    #[test]
    fn anchor_stem_handles_empty_input() {
        assert_eq!(anchor_stem(""), "");
        assert_eq!(anchor_stem("#abcd1234"), "");
    }

    #[test]
    fn jaccard_returns_one_for_identical_nontrivial_strings() {
        let s = "lorem ipsum dolor sit amet";
        assert!((jaccard_trigram_similarity(s, s) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn jaccard_returns_zero_for_disjoint_strings() {
        assert_eq!(jaccard_trigram_similarity("aaaaaa", "bbbbbb"), 0.0);
    }

    #[test]
    fn jaccard_returns_zero_for_short_strings() {
        assert_eq!(jaccard_trigram_similarity("ab", "ab"), 0.0);
        assert_eq!(jaccard_trigram_similarity("a", "abcdef"), 0.0);
        assert_eq!(jaccard_trigram_similarity("", ""), 0.0);
    }

    #[test]
    fn jaccard_reflects_substring_overlap() {
        let s1 = "the quick brown fox";
        let s2 = "the quick brown fox jumps";
        let score = jaccard_trigram_similarity(s1, s2);
        assert!(score > 0.5 && score < 1.0, "expected partial overlap, got {score}");
    }

    #[test]
    fn jaccard_is_symmetric() {
        let a = "alpha bravo charlie";
        let b = "bravo charlie delta";
        assert_eq!(jaccard_trigram_similarity(a, b), jaccard_trigram_similarity(b, a));
    }

    #[test]
    fn parse_namespace_and_anchor_extracts_three_segments() {
        let parts = parse_namespace_and_anchor("ingest:doc:docs:guide/intro.md:setup").unwrap();
        assert_eq!(parts.0, "docs");
        assert_eq!(parts.1, "guide/intro.md");
        assert_eq!(parts.2, "setup");
    }

    #[test]
    fn parse_namespace_and_anchor_reads_repo_and_corpus_form_ids() {
        let repo = parse_namespace_and_anchor("ingest:doc:@repo/github.com/org/web:docs/guide.md:setup/db").unwrap();
        assert_eq!(repo.0, "@repo/github.com/org/web");
        assert_eq!(repo.1, "docs/guide.md");
        assert_eq!(repo.2, "setup/db");
        let corpus = parse_namespace_and_anchor("ingest:doc:@corpus/wiki:a.md:intro").unwrap();
        assert_eq!(
            corpus,
            ("@corpus/wiki".to_owned(), "a.md".to_owned(), "intro".to_owned())
        );
    }

    #[test]
    fn parse_namespace_and_anchor_retains_hash_suffix_on_anchor() {
        let parts = parse_namespace_and_anchor("ingest:doc:docs:guide.md:setup#abcd1234").unwrap();
        assert_eq!(parts.2, "setup#abcd1234");
    }

    #[test]
    fn parse_namespace_and_anchor_rejects_short_or_empty_segments() {
        assert!(parse_namespace_and_anchor("ingest:doc:docs").is_none());
        assert!(parse_namespace_and_anchor("ingest:doc:docs:guide.md").is_none());
        assert!(parse_namespace_and_anchor("ingest:doc::guide.md:setup").is_none());
        assert!(parse_namespace_and_anchor("ingest:doc:docs::setup").is_none());
        assert!(parse_namespace_and_anchor("ingest:doc:docs:guide.md:").is_none());
    }

    #[test]
    fn parse_namespace_and_anchor_ignores_other_namespaces() {
        assert!(parse_namespace_and_anchor("ingest:commit:repo:abc123").is_none());
        assert!(parse_namespace_and_anchor("docs:guide.md:setup").is_none());
    }

    #[test]
    fn parse_namespace_and_anchor_reads_wiki_page_ids() {
        let plain = parse_namespace_and_anchor("wiki:page:my-page:setup/db").unwrap();
        assert_eq!(plain, ("my-page".to_owned(), String::new(), "setup/db".to_owned()));
        let split = parse_namespace_and_anchor("wiki:page:日本語:概要#abcd1234").unwrap();
        assert_eq!(split, ("日本語".to_owned(), String::new(), "概要#abcd1234".to_owned()));
        assert!(parse_namespace_and_anchor("wiki:page:my-page").is_none());
        assert!(parse_namespace_and_anchor("wiki:page::intro").is_none());
        assert!(parse_namespace_and_anchor("wiki:page:my-page:").is_none());
    }

    #[test]
    fn namespace_prefix_follows_the_namespace() {
        assert_eq!(namespace_prefix("docs", "guide.md"), "ingest:doc:docs:guide.md:");
        assert_eq!(namespace_prefix("my-page", ""), "wiki:page:my-page:");
    }

    fn text(canonical_id: &str, body: &str) -> PageSectionText {
        PageSectionText {
            canonical_id: canonical_id.to_owned(),
            body: body.to_owned(),
        }
    }

    #[test]
    fn a_dropped_section_links_to_a_created_one_in_its_stem() {
        let retired = [text("wiki:page:p:setup/configure-db", "old body")];
        let created = [text("wiki:page:p:setup/configure-database", "new body")];
        let found = classify_page_successors("p", &retired, &created, &LineageHeuristicConfig::default());
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].successor_canonical_id.as_deref(),
            Some("wiki:page:p:setup/configure-database")
        );
        assert_eq!(found[0].method, METHOD_ANCHOR_STEM);
        assert_eq!(found[0].namespace_source_dir, "p");
        assert_eq!(found[0].namespace_relative_path, "");
    }

    #[test]
    fn a_dropped_section_never_links_to_a_sibling_the_call_did_not_create() {
        // `intro/a` is live before the call and unchanged, so it is not in `created`.
        let retired = [text("wiki:page:p:intro/b", "the dropped sibling")];
        let found = classify_page_successors("p", &retired, &[], &LineageHeuristicConfig::default());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].successor_canonical_id, None);
        assert_eq!(found[0].method, METHOD_NO_MATCH);
    }

    #[test]
    fn an_ambiguous_stem_falls_back_to_body_similarity_or_no_match() {
        let retired = [text("wiki:page:p:setup/a", "lorem ipsum dolor sit amet")];
        let created = [
            text("wiki:page:p:setup/a-close", "lorem ipsum dolor sit consectetur"),
            text("wiki:page:p:setup/a-far", "completely different body text here"),
        ];
        let found = classify_page_successors("p", &retired, &created, &LineageHeuristicConfig::default());
        assert_eq!(
            found[0].successor_canonical_id.as_deref(),
            Some("wiki:page:p:setup/a-close")
        );
        assert_eq!(found[0].method, METHOD_BODY_SIMILARITY);

        let unrelated = [
            text("wiki:page:p:setup/x", "zzzzzzzzzz"),
            text("wiki:page:p:setup/y", "yyyyyyyyyy"),
        ];
        let found = classify_page_successors("p", &retired, &unrelated, &LineageHeuristicConfig::default());
        assert_eq!(found[0].method, METHOD_NO_MATCH);
    }

    #[test]
    fn the_orphan_scan_leaves_wiki_page_orphans_alone() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        insert_memory(layer, "wiki:page:p:intro/b", "dropped", Some(100));
        insert_memory(layer, "wiki:page:p:intro/a", "kept", None);
        insert_memory(layer, "ingest:doc:docs:g.md:intro/b", "dropped", Some(100));
        insert_memory(layer, "ingest:doc:docs:g.md:intro/a", "kept", None);

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let orphans: Vec<&str> = scan.candidates.iter().map(|c| c.orphan_canonical_id.as_str()).collect();
        assert_eq!(orphans, ["ingest:doc:docs:g.md:intro/b"]);
    }

    #[test]
    fn the_live_row_reader_reads_wiki_page_namespaces() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        insert_memory(layer, "wiki:page:p:a", "one", None);
        insert_memory(layer, "wiki:page:p:b#abcd1234", "two", None);
        insert_memory(layer, "wiki:page:p:gone", "retired", Some(5));
        insert_memory(layer, "wiki:page:other:a", "elsewhere", None);
        insert_memory(layer, "ingest:doc:p:x.md:a", "ingest", None);

        let mut rows = read_live_namespace_rows(layer, "p", "").unwrap();
        rows.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
        let seen: Vec<(&str, &str)> = rows
            .iter()
            .map(|r| (r.canonical_id.as_str(), r.section_anchor.as_str()))
            .collect();
        assert_eq!(seen, [("wiki:page:p:a", "a"), ("wiki:page:p:b#abcd1234", "b#abcd1234")]);
    }

    // ── apply_lineage_edges ────────────────────────────────────────────

    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use elastane_core::{TierHierarchy, TierName};

    use crate::DatabaseManager;

    fn test_hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("shared").unwrap(), TierName::new("user").unwrap()]).unwrap()
    }

    /// Initializes a temp DB and registers a single user-tier layer.
    fn init_layer(dir: &Path, layer_name: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, test_hierarchy()).unwrap();
        let id = elastane_core::LayerId::new(layer_name).unwrap();
        manager
            .create_layer(&id, layer_name, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    /// Inserts a Memory node carrying the canonical_id, body, and (optionally)
    /// retired_at. Mirrors the shape `read_soft_marked_orphan_rows` and
    /// `read_live_namespace_rows` expect.
    fn insert_memory(layer: &dyn Layer, canonical_id: &str, body: &str, retired_at_ms: Option<i64>) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        if let Some(ms) = retired_at_ms {
            props.insert("retired_at".to_owned(), Value::Int64(ms));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    /// Returns every outgoing edge from `canonical_id` as
    /// `(edge_type, target_canonical_id, properties)`. Bypasses the retired
    /// filter so SUPERSEDES edges (which target soft-marked orphans) are
    /// visible to assertions.
    fn outgoing_edges(layer: &dyn Layer, canonical_id: &str) -> Vec<(String, String, HashMap<String, Value>)> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid})-[r]->(t) \
                 RETURN type(r), t.canonical_id, properties(r)",
                params,
            )
            .unwrap();
        let mut out = Vec::new();
        for row in result.rows() {
            let edge_type = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            let target = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            let mut props = HashMap::new();
            if let Some(Value::Map(map)) = row.get(2) {
                for (k, v) in map.as_ref() {
                    props.insert(k.to_string(), v.clone());
                }
            }
            out.push((edge_type, target, props));
        }
        out
    }

    #[test]
    fn apply_lineage_edges_emits_supersedes_edge_for_anchor_stem_match() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        let orphan = "ingest:doc:docs:guide.md:setup/configure-db";
        let successor = "ingest:doc:docs:guide.md:setup/configure-database";
        insert_memory(layer, orphan, "old body", Some(100));
        insert_memory(layer, successor, "new body", None);

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let result = apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 555,
                dry_run: false,
            },
        )
        .unwrap();

        assert_eq!(result.edges_emitted, 1);
        assert_eq!(result.orphans_no_match, 0);
        assert_eq!(result.orphans_already_linked, 0);

        let edges = outgoing_edges(layer, successor);
        let supersedes: Vec<_> = edges.iter().filter(|(t, _, _)| t == SUPERSEDES_EDGE_TYPE).collect();
        assert_eq!(supersedes.len(), 1, "expected one SUPERSEDES edge, got {edges:?}");
        let (_, target, props) = supersedes[0];
        assert_eq!(target, orphan);
        assert_eq!(
            props.get(EDGE_PROP_DETECTION_METHOD),
            Some(&Value::String(METHOD_ANCHOR_STEM.into()))
        );
        assert_eq!(props.get(EDGE_PROP_DETECTED_AT), Some(&Value::Int64(555)));
        assert!(
            !props.contains_key(EDGE_PROP_CONFIDENCE),
            "anchor-stem edges must omit confidence; got {props:?}"
        );
    }

    #[test]
    fn apply_lineage_edges_sets_confidence_for_body_similarity() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // Two siblings sharing the parent stem so anchor-stem cannot resolve;
        // body-similarity then picks the closest live body.
        let orphan = "ingest:doc:docs:guide.md:setup/a";
        let close_live = "ingest:doc:docs:guide.md:setup/a-close";
        let far_live = "ingest:doc:docs:guide.md:setup/a-far";
        insert_memory(layer, orphan, "lorem ipsum dolor sit amet", Some(100));
        insert_memory(layer, close_live, "lorem ipsum dolor sit consectetur", None);
        insert_memory(layer, far_live, "completely different body text here", None);

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let result = apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 777,
                dry_run: false,
            },
        )
        .unwrap();

        assert_eq!(
            result.edges_emitted, 1,
            "expected exactly one edge from body-similarity"
        );

        let edges = outgoing_edges(layer, close_live);
        let supersedes: Vec<_> = edges.iter().filter(|(t, _, _)| t == SUPERSEDES_EDGE_TYPE).collect();
        assert_eq!(supersedes.len(), 1);
        let (_, target, props) = supersedes[0];
        assert_eq!(target, orphan);
        assert_eq!(
            props.get(EDGE_PROP_DETECTION_METHOD),
            Some(&Value::String(METHOD_BODY_SIMILARITY.into()))
        );
        assert!(
            matches!(props.get(EDGE_PROP_CONFIDENCE), Some(Value::Float64(s)) if *s > 0.5),
            "body-similarity edges must carry a confidence > threshold; got {:?}",
            props.get(EDGE_PROP_CONFIDENCE),
        );
    }

    #[test]
    fn apply_lineage_edges_skips_no_match_candidates() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // Lone orphan in the namespace — no live node to match against.
        let orphan = "ingest:doc:docs:guide.md:setup";
        insert_memory(layer, orphan, "abc", Some(100));

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let result = apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 1,
                dry_run: false,
            },
        )
        .unwrap();

        assert_eq!(result.edges_emitted, 0);
        assert_eq!(result.orphans_no_match, 1);
        assert_eq!(result.orphans_already_linked, 0);
    }

    #[test]
    fn apply_lineage_edges_is_idempotent_on_re_run() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        let orphan = "ingest:doc:docs:guide.md:setup/old";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        insert_memory(layer, orphan, "x", Some(100));
        insert_memory(layer, successor, "y", None);

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let first = apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 1,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(first.edges_emitted, 1);

        // Re-run should be a no-op; the candidate is reported as already-linked.
        let scan2 = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let second = apply_lineage_edges(
            &mut stack,
            &scan2,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 2,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(second.edges_emitted, 0);
        assert_eq!(second.orphans_already_linked, 1);

        // Successor still carries exactly one SUPERSEDES edge — no duplication.
        let edges = outgoing_edges(layer, successor);
        let supersedes_count = edges.iter().filter(|(t, _, _)| t == SUPERSEDES_EDGE_TYPE).count();
        assert_eq!(supersedes_count, 1);
    }

    #[test]
    fn apply_lineage_edges_handles_many_to_one_convergence() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // Two orphans converging on one live successor via anchor-stem.
        let orphan_a = "ingest:doc:docs:guide.md:setup/old-a";
        let orphan_b = "ingest:doc:docs:guide.md:setup/old-b";
        let successor = "ingest:doc:docs:guide.md:setup/new";
        // Both orphans share the same stem `setup/`, but anchor-stem requires
        // exactly one live node sharing the stem to fire. Verify the live
        // count is one.
        insert_memory(layer, orphan_a, "a", Some(100));
        insert_memory(layer, orphan_b, "b", Some(100));
        insert_memory(layer, successor, "c", None);

        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        let result = apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: 9,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(
            result.edges_emitted, 2,
            "both orphans should each get one edge to the shared successor"
        );

        let edges = outgoing_edges(layer, successor);
        let supersedes: Vec<_> = edges.iter().filter(|(t, _, _)| t == SUPERSEDES_EDGE_TYPE).collect();
        assert_eq!(supersedes.len(), 2);
        let targets: HashSet<&str> = supersedes.iter().map(|(_, t, _)| t.as_str()).collect();
        assert!(targets.contains(orphan_a));
        assert!(targets.contains(orphan_b));
    }

    #[test]
    fn scan_layer_lineage_flags_threshold_breach_against_successor_count() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // Three orphan/successor pairs across three namespaces.
        for i in 0..3 {
            let orphan = format!("ingest:doc:docs:f{i}.md:setup/old");
            let successor = format!("ingest:doc:docs:f{i}.md:setup/new");
            insert_memory(layer, &orphan, "x", Some(100));
            insert_memory(layer, &successor, "y", None);
        }

        let config = LineageScanConfig {
            heuristic: LineageHeuristicConfig::default(),
            edge_threshold_count: 2,
        };
        let scan = scan_layer_lineage(layer, &config).unwrap();
        assert_eq!(scan.successor_count, 3);
        assert_eq!(scan.threshold_count_cap, 2);
        assert!(scan.would_exceed_threshold);
    }

    /// Belt-and-suspenders: production callers pass
    /// `SystemTime::now().duration_since(UNIX_EPOCH)` for `now_ms`. Nothing in
    /// `apply_lineage_edges` depends on a specific clock; this test asserts
    /// the property is round-tripped verbatim into the edge so an injected
    /// clock works as advertised.
    #[test]
    fn apply_lineage_edges_round_trips_now_ms_into_detected_at() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        insert_memory(layer, "ingest:doc:docs:guide.md:setup/old", "x", Some(100));
        insert_memory(layer, "ingest:doc:docs:guide.md:setup/new", "y", None);

        let pinned = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let scan = scan_layer_lineage(layer, &LineageScanConfig::default()).unwrap();
        apply_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_ACTOR,
            &LineageApplyConfig {
                now_ms: pinned,
                dry_run: false,
            },
        )
        .unwrap();

        let edges = outgoing_edges(layer, "ingest:doc:docs:guide.md:setup/new");
        let (_, _, props) = edges.iter().find(|(t, _, _)| t == SUPERSEDES_EDGE_TYPE).unwrap();
        assert_eq!(props.get(EDGE_PROP_DETECTED_AT), Some(&Value::Int64(pinned)));
    }

    // ── find_live_successor ────────────────────────────────────────────

    fn link(layer: &dyn Layer, successor: &str, predecessor: &str) {
        layer
            .insert_edge(successor, predecessor, SUPERSEDES_EDGE_TYPE, HashMap::new())
            .unwrap();
    }

    fn successor(canonical_id: &str, others: usize) -> LiveSuccessor {
        LiveSuccessor {
            canonical_id: canonical_id.to_owned(),
            others,
        }
    }

    fn with_layer(check: impl FnOnce(&dyn Layer)) {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        check(stack.get_layer("alice").unwrap());
    }

    #[test]
    fn a_live_successor_is_found_from_a_retired_node() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:p:old", "x", Some(100));
            insert_memory(layer, "wiki:page:p:new", "y", None);
            link(layer, "wiki:page:p:new", "wiki:page:p:old");
            let found = find_live_successor(layer, &["wiki:page:p:old".to_owned()]).unwrap();
            assert_eq!(found, Some(successor("wiki:page:p:new", 0)));
        });
    }

    #[test]
    fn several_live_successors_of_one_step_are_counted_and_the_smallest_is_named() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:p:old", "x", Some(100));
            insert_memory(layer, "wiki:page:p:z", "y", None);
            insert_memory(layer, "wiki:page:p:a", "y", None);
            insert_memory(layer, "wiki:page:p:m", "y", None);
            insert_memory(layer, "wiki:page:p:retired", "y", Some(200));
            for source in ["wiki:page:p:z", "wiki:page:p:a", "wiki:page:p:m", "wiki:page:p:retired"] {
                link(layer, source, "wiki:page:p:old");
            }
            let found = find_live_successor(layer, &["wiki:page:p:old".to_owned()]).unwrap();
            assert_eq!(found, Some(successor("wiki:page:p:a", 2)));
        });
    }

    #[test]
    fn the_walk_follows_a_chain_of_retired_successors() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:p:a", "x", Some(100));
            insert_memory(layer, "wiki:page:p:b", "y", Some(200));
            insert_memory(layer, "wiki:page:p:c", "z", None);
            link(layer, "wiki:page:p:b", "wiki:page:p:a");
            link(layer, "wiki:page:p:c", "wiki:page:p:b");
            let found = find_live_successor(layer, &["wiki:page:p:a".to_owned()]).unwrap();
            assert_eq!(found, Some(successor("wiki:page:p:c", 0)));
        });
    }

    #[test]
    fn an_edge_left_on_a_retired_copy_of_the_successor_still_counts() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:p:old", "x", Some(100));
            insert_memory(layer, "wiki:page:p:new", "y", Some(200));
            link(layer, "wiki:page:p:new", "wiki:page:p:old");
            // The successor was edited later: its live copy has no edges.
            insert_memory(layer, "wiki:page:p:new", "y2", None);
            let found = find_live_successor(layer, &["wiki:page:p:old".to_owned()]).unwrap();
            assert_eq!(found, Some(successor("wiki:page:p:new", 0)));
        });
    }

    #[test]
    fn no_edge_and_no_live_end_both_report_no_successor() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:p:old", "x", Some(100));
            insert_memory(layer, "wiki:page:p:gone", "y", Some(200));
            assert_eq!(
                find_live_successor(layer, &["wiki:page:p:old".to_owned()]).unwrap(),
                None
            );
            link(layer, "wiki:page:p:gone", "wiki:page:p:old");
            assert_eq!(
                find_live_successor(layer, &["wiki:page:p:old".to_owned()]).unwrap(),
                None
            );
        });
    }

    #[test]
    fn page_predecessors_follow_a_rename_chain_and_read_retired_copies() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:old:intro", "x", Some(100));
            insert_memory(layer, "wiki:page:mid:intro", "y", Some(200));
            insert_memory(layer, "wiki:page:new:intro", "z", Some(300));
            link(layer, "wiki:page:mid:intro", "wiki:page:old:intro");
            link(layer, "wiki:page:new:intro", "wiki:page:mid:intro");
            // The newest section was edited later, so its edge sits on a retired copy.
            insert_memory(layer, "wiki:page:new:intro", "z2", None);
            insert_memory(layer, "wiki:page:other:intro", "w", None);
            let found = find_page_predecessors(layer, "wiki:page:new").unwrap();
            assert_eq!(
                found.ids,
                vec!["wiki:page:mid:intro".to_owned(), "wiki:page:old:intro".to_owned()]
            );
            assert!(!found.truncated);
            assert!(find_page_predecessors(layer, "wiki:page:other").unwrap().ids.is_empty());
        });
    }

    #[test]
    fn page_predecessors_stop_at_the_step_bound() {
        with_layer(|layer| {
            let ids: Vec<String> = (0..=SUCCESSOR_WALK_MAX_STEPS + 1)
                .map(|n| format!("wiki:page:p{n:02}:intro"))
                .collect();
            for id in &ids {
                insert_memory(layer, id, "x", None);
            }
            // Each page supersedes the one before it, so the last page walks back through all the others.
            for pair in ids.windows(2) {
                link(layer, &pair[1], &pair[0]);
            }
            let last = format!("wiki:page:p{:02}", SUCCESSOR_WALK_MAX_STEPS + 1);
            let found = find_page_predecessors(layer, &last).unwrap();
            assert_eq!(found.ids.len(), SUCCESSOR_WALK_MAX_STEPS);
            assert!(!found.ids.contains(&ids[0]));
            assert!(found.truncated);
        });
    }

    #[test]
    fn page_predecessors_stop_at_the_node_bound_and_say_so() {
        with_layer(|layer| {
            insert_memory(layer, "wiki:page:hub:intro", "x", None);
            for n in 0..=SUCCESSOR_WALK_MAX_NODES {
                let old = format!("wiki:page:old{n:03}:intro");
                insert_memory(layer, &old, "y", Some(100));
                link(layer, "wiki:page:hub:intro", &old);
            }
            let found = find_page_predecessors(layer, "wiki:page:hub").unwrap();
            assert_eq!(found.ids.len(), SUCCESSOR_WALK_MAX_NODES);
            assert!(found.truncated);
        });
    }

    #[test]
    fn the_walk_stops_at_the_step_bound() {
        with_layer(|layer| {
            let ids: Vec<String> = (0..=SUCCESSOR_WALK_MAX_STEPS + 1)
                .map(|n| format!("wiki:page:p:s{n:02}"))
                .collect();
            for (n, id) in ids.iter().enumerate() {
                let retired = (n <= SUCCESSOR_WALK_MAX_STEPS).then_some(100);
                insert_memory(layer, id, "x", retired);
            }
            for pair in ids.windows(2) {
                link(layer, &pair[1], &pair[0]);
            }
            // The live node is one step past the bound.
            assert_eq!(find_live_successor(layer, &ids[..1]).unwrap(), None);
            // From the node before it, the walk reaches it in one step.
            let near = &ids[SUCCESSOR_WALK_MAX_STEPS..=SUCCESSOR_WALK_MAX_STEPS];
            assert_eq!(
                find_live_successor(layer, near).unwrap(),
                ids.last().map(|id| successor(id, 0))
            );
        });
    }
}
