//! Embedding-similarity predecessor detection and `SUPERSEDES` edge
//! emission.
//!
//! Server-mode-only companion to [`crate::lineage`]. The heuristic pass
//! handles the same-namespace common case (heading rename, sub-chunk
//! re-split); this pass closes the cross-namespace gap (file move,
//! directory rename, `origin` change) using cosine-distance similarity over
//! stored `Memory.embedding` vectors.
//!
//! Disjoint by construction: this pass operates only on orphans the
//! heuristic could not classify (`method == METHOD_NO_MATCH`). That
//! restriction (a) avoids double-linking orphans the heuristic already
//! resolved, (b) skips embedding-provider work on the cheap-heuristic
//! majority, and (c) keeps the two passes' output edges disjoint.
//!
//! Per-edge cost: one `provider.embed` call per orphan plus one
//! `Layer::vector_search` per orphan. For the typical post-rename orphan
//! set (a single `git mv` of one file producing tens of orphans), this is
//! tractable; the operator-tunable similarity threshold + the threshold
//! gate (`would_exceed_threshold`) bound blast radius for misconfigured
//! invocations.

use std::collections::{HashMap, HashSet};

use grafeo::Value;

use elastane_core::{Layer, LayerId};
use elastane_inference::{EmbedKind, EmbeddingProvider};

use crate::lineage::{
    DEFAULT_LINEAGE_EDGE_THRESHOLD_COUNT, EDGE_PROP_CONFIDENCE, EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD,
    METHOD_EMBEDDING, METHOD_NO_MATCH, SUPERSEDES_EDGE_TYPE, scan_heuristic_predecessors,
};
use crate::{LayerStack, Result};

/// Reserved actor recorded on the `ChangeAction::Update` timeline entry
/// that the embedding-similarity lineage pass produces on each successor
/// node. Operators wanting "show me lineage edges added by the embedding
/// pass" join the changelog by `actor == GC_LINEAGE_EMBEDDING_ACTOR`.
pub const GC_LINEAGE_EMBEDDING_ACTOR: &str = "system:gc:lineage-embedding";

/// Default minimum cosine similarity (1.0 - cosine distance) for an
/// embedding-derived `SUPERSEDES` edge to fire. Errs high on purpose:
/// false positives in cross-namespace lineage are harder to spot than
/// false negatives, and operators tune this down only after dry-run
/// review.
pub const DEFAULT_EMBEDDING_SIMILARITY_THRESHOLD: f64 = 0.85;

/// Default `top_k` requested from [`Layer::vector_search`]. Two is the
/// minimum required to compare top vs. runner-up; raising it is operator-
/// tunable but rarely useful.
pub const DEFAULT_EMBEDDING_TOP_K: usize = 2;

/// Configuration for the embedding-similarity lineage pass.
#[derive(Debug, Clone)]
pub struct LineageEmbeddingConfig {
    /// Minimum cosine similarity for the top hit; orphans whose top hit
    /// scores below this threshold are reported but produce no edge.
    pub similarity_threshold: f64,
    /// Number of nearest-neighbor hits to request from the layer's vector
    /// index per orphan.
    pub top_k: usize,
    /// Maximum number of `SUPERSEDES` edges a single pass may emit before
    /// the gate engages.
    pub edge_threshold_count: u64,
}

impl Default for LineageEmbeddingConfig {
    fn default() -> Self {
        Self {
            similarity_threshold: DEFAULT_EMBEDDING_SIMILARITY_THRESHOLD,
            top_k: DEFAULT_EMBEDDING_TOP_K,
            edge_threshold_count: DEFAULT_LINEAGE_EDGE_THRESHOLD_COUNT,
        }
    }
}

/// One detection result from the embedding-similarity pass.
#[derive(Debug, Clone, PartialEq)]
pub struct EmbeddingCandidate {
    pub orphan_canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    /// `None` when no live node scored above [`LineageEmbeddingConfig::similarity_threshold`]
    /// or the top score did not strictly exceed the runner-up.
    pub successor_canonical_id: Option<String>,
    /// Cosine similarity (1.0 - cosine distance) of the top hit.
    pub similarity_score: Option<f64>,
    /// Cosine similarity of the runner-up, when at least two live
    /// candidates were scored.
    pub runner_up_score: Option<f64>,
}

/// Output of [`scan_layer_lineage_embedding`].
#[derive(Debug, Clone)]
pub struct LineageEmbeddingScanResult {
    pub layer_id: LayerId,
    pub candidates: Vec<EmbeddingCandidate>,
    /// Number of `METHOD_NO_MATCH` orphans the heuristic produced and the
    /// embedding pass therefore considered as input.
    pub no_match_orphans_considered: u64,
    /// Subset of `candidates` whose `successor_canonical_id` is `Some`.
    pub successor_count: u64,
    pub threshold_count_cap: u64,
    pub would_exceed_threshold: bool,
    pub similarity_threshold: f64,
}

/// Outcome of an [`apply_embedding_lineage_edges`] call. Same shape as the
/// heuristic pass's apply result so operator UX layers consume one struct
/// type regardless of which pass produced the report. `skipped_already_linked`
/// mirrors the heuristic pass's field so dry-run output and structured logs
/// can surface skipped orphans without re-walking inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageEmbeddingApplyResult {
    pub layer_id: LayerId,
    pub edges_emitted: u64,
    pub orphans_no_match: u64,
    pub orphans_already_linked: u64,
    pub skipped_already_linked: Vec<crate::lineage::SkippedOrphan>,
    /// Candidates whose state changed after the scan read it: the orphan was revived or removed, or the successor was
    /// retired or removed. No edge was written for them.
    pub orphans_stale: u64,
    pub skipped_stale: Vec<crate::lineage::SkippedOrphan>,
}

/// Configuration for the apply step. The clock is injectable so tests can
/// pin `detected_at`. When `dry_run` is `true` the apply function walks
/// candidates and populates the result as if it applied, but skips every
/// edge-insertion call (mirrors [`crate::lineage::LineageApplyConfig`]).
#[derive(Debug, Clone, Default)]
pub struct LineageEmbeddingApplyConfig {
    pub now_ms: i64,
    pub dry_run: bool,
}

/// Scans `layer` for cross-namespace `SUPERSEDES` candidates using the
/// embedding-similarity pass.
///
/// Steps:
/// 1. Run the heuristic pass and keep only its `METHOD_NO_MATCH` results.
/// 2. For each kept orphan, embed its body via `provider` and call
///    [`Layer::vector_search`] for the top `k` live neighbors.
/// 3. Convert distances to cosine similarity and emit a candidate when the
///    top score is above the configured threshold and strictly exceeds
///    the runner-up.
pub async fn scan_layer_lineage_embedding(
    layer: &dyn Layer,
    provider: &dyn EmbeddingProvider,
    config: &LineageEmbeddingConfig,
) -> Result<LineageEmbeddingScanResult> {
    let layer_id = layer.id().clone();

    let heuristic_results = scan_heuristic_predecessors(layer, &Default::default())?;
    let no_match: Vec<_> = heuristic_results
        .into_iter()
        .filter(|c| c.method == METHOD_NO_MATCH)
        .collect();
    let no_match_orphans_considered = no_match.len() as u64;

    let bodies = read_orphan_bodies(layer, no_match.iter().map(|c| c.orphan_canonical_id.as_str()))?;

    let mut candidates = Vec::with_capacity(no_match.len());
    for orphan in &no_match {
        let body = bodies.get(&orphan.orphan_canonical_id).cloned().unwrap_or_default();
        let candidate = if body.is_empty() {
            // No body to embed — report as no-match without calling the
            // provider; the operator can dry-run and notice.
            EmbeddingCandidate {
                orphan_canonical_id: orphan.orphan_canonical_id.clone(),
                namespace_source_dir: orphan.namespace_source_dir.clone(),
                namespace_relative_path: orphan.namespace_relative_path.clone(),
                successor_canonical_id: None,
                similarity_score: None,
                runner_up_score: None,
            }
        } else {
            classify_one_orphan(layer, provider, orphan, &body, config).await?
        };
        candidates.push(candidate);
    }

    let successor_count = candidates.iter().filter(|c| c.successor_canonical_id.is_some()).count() as u64;
    let threshold_count_cap = config.edge_threshold_count;
    let would_exceed_threshold = successor_count > threshold_count_cap;

    Ok(LineageEmbeddingScanResult {
        layer_id,
        candidates,
        no_match_orphans_considered,
        successor_count,
        threshold_count_cap,
        would_exceed_threshold,
        similarity_threshold: config.similarity_threshold,
    })
}

/// What the gate decided for one scan, and the apply it led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageEmbeddingOutcome {
    /// The edge cap refused the pass and `force` did not override it.
    pub gated: bool,
    /// Edges were written. False for a dry run and for a gated pass.
    pub applied: bool,
    /// The walk's result. Present when edges were written, and on a dry run, which walks without writing. A gated
    /// real run walks nothing.
    pub result: Option<LineageEmbeddingApplyResult>,
}

/// Applies one scan under the edge-cap gate. The CLI and `/admin/gc/lineage-embedding` both call it, so the two
/// surfaces cannot disagree.
///
/// The caller holds the database's write guard for the whole call: the manager lock for the server, the directory's
/// process lock for the CLI. The scan only read, so the apply re-checks each candidate against the stack it is handed
/// ([`apply_embedding_lineage_edges`]).
pub fn apply_embedding_scan(
    stack: &mut LayerStack,
    scan: &LineageEmbeddingScanResult,
    force: bool,
    dry_run: bool,
    now_ms: i64,
) -> Result<LineageEmbeddingOutcome> {
    let gated = scan.would_exceed_threshold && !force;
    let applied = !dry_run && !gated;
    let result = if applied || dry_run {
        Some(apply_embedding_lineage_edges(
            stack,
            scan,
            GC_LINEAGE_EMBEDDING_ACTOR,
            &LineageEmbeddingApplyConfig {
                now_ms,
                dry_run: !applied,
            },
        )?)
    } else {
        None
    };
    Ok(LineageEmbeddingOutcome { gated, applied, result })
}

/// Emits one `(successor)-[:SUPERSEDES]->(orphan)` edge per candidate with
/// a successor, recording a `ChangeAction::Update` timeline entry on the
/// successor under `actor` (typically [`GC_LINEAGE_EMBEDDING_ACTOR`]).
/// Idempotency mirrors the heuristic pass — the SUPERSEDES target set is
/// read once per successor and cached for the duration of the call.
///
/// The scan's view may be stale by the time the edges are written, because the scan embeds and searches without the
/// database's write guard. Each candidate is checked again here: the orphan must still be retired and the successor
/// still live. A candidate that no longer holds writes no edge and is reported in `skipped_stale`.
///
/// The edges commit in bounded transactions. The stack should be an audit-only stack.
pub fn apply_embedding_lineage_edges(
    stack: &mut LayerStack,
    scan: &LineageEmbeddingScanResult,
    actor: &str,
    apply_config: &LineageEmbeddingApplyConfig,
) -> Result<LineageEmbeddingApplyResult> {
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
    let mut skipped_already_linked: Vec<crate::lineage::SkippedOrphan> = Vec::new();
    let mut orphans_stale: u64 = 0;
    let mut skipped_stale: Vec<crate::lineage::SkippedOrphan> = Vec::new();
    let mut to_write = Vec::new();

    // One read of the layer's nodes serves every candidate, so the work held under the caller's lock is one scan and
    // not a scan per candidate.
    let states = read_node_states(
        layer,
        scan.candidates
            .iter()
            .filter(|c| c.successor_canonical_id.is_some())
            .flat_map(|c| {
                [
                    c.orphan_canonical_id.as_str(),
                    c.successor_canonical_id.as_deref().unwrap_or_default(),
                ]
            }),
    )?;
    let state_of = |cid: &str| states.get(cid).copied().unwrap_or(NodeState::Missing);

    for candidate in &scan.candidates {
        let successor_cid = match candidate.successor_canonical_id.as_deref() {
            Some(s) => s,
            None => {
                orphans_no_match += 1;
                continue;
            }
        };

        if state_of(&candidate.orphan_canonical_id) != NodeState::Retired || state_of(successor_cid) != NodeState::Live
        {
            orphans_stale += 1;
            skipped_stale.push(crate::lineage::SkippedOrphan {
                successor_canonical_id: successor_cid.to_owned(),
                orphan_canonical_id: candidate.orphan_canonical_id.clone(),
            });
            continue;
        }

        if !existing_targets.contains_key(successor_cid) {
            let set = read_existing_supersedes_targets(layer, successor_cid)?;
            existing_targets.insert(successor_cid.to_owned(), set);
        }
        let entry = existing_targets.get_mut(successor_cid).expect("cache populated above");

        if entry.contains(&candidate.orphan_canonical_id) {
            orphans_already_linked += 1;
            skipped_already_linked.push(crate::lineage::SkippedOrphan {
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
            let mut props = HashMap::with_capacity(3);
            props.insert(
                EDGE_PROP_DETECTION_METHOD.to_owned(),
                Value::String(METHOD_EMBEDDING.into()),
            );
            if let Some(score) = candidate.similarity_score {
                props.insert(EDGE_PROP_CONFIDENCE.to_owned(), Value::Float64(score));
            }
            props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(apply_config.now_ms));

            chunk_stack.insert_edge(
                layer_id_str,
                successor_cid,
                &candidate.orphan_canonical_id,
                SUPERSEDES_EDGE_TYPE,
                props,
                actor,
            )
        },
    )?;

    Ok(LineageEmbeddingApplyResult {
        layer_id: scan.layer_id.clone(),
        edges_emitted,
        orphans_no_match,
        orphans_already_linked,
        skipped_already_linked,
        orphans_stale,
        skipped_stale,
    })
}

/// Whether a node is live, soft-marked, or absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeState {
    Live,
    Retired,
    Missing,
}

/// Reads the retirement state of every `Memory` node in `canonical_ids`, in one pass over the layer.
///
/// The query names `retired_at`, which keeps the layer from hiding a retired node. Any non-null `retired_at` reads as
/// retired, as the orphan scan's `IS NOT NULL` does. An ID with no row is absent from the map.
fn read_node_states<'a>(
    layer: &dyn Layer,
    canonical_ids: impl Iterator<Item = &'a str>,
) -> Result<HashMap<String, NodeState>> {
    let want: HashSet<&str> = canonical_ids.collect();
    if want.is_empty() {
        return Ok(HashMap::new());
    }
    let result = layer.execute_query("MATCH (n:Memory) RETURN n.canonical_id, n.retired_at")?;
    let mut out = HashMap::new();
    for row in result.rows() {
        let Some(Value::String(cid)) = row.first() else {
            continue;
        };
        if !want.contains(cid.as_str()) {
            continue;
        }
        let state = match row.get(1) {
            None | Some(Value::Null) => NodeState::Live,
            Some(_) => NodeState::Retired,
        };
        out.entry(cid.to_string()).or_insert(state);
    }
    Ok(out)
}

/// Embeds a single orphan body and runs vector_search against the layer's
/// stored embeddings, returning a candidate per the threshold and decisive-
/// runner-up rules.
async fn classify_one_orphan(
    layer: &dyn Layer,
    provider: &dyn EmbeddingProvider,
    orphan: &crate::lineage::HeuristicCandidate,
    body: &str,
    config: &LineageEmbeddingConfig,
) -> Result<EmbeddingCandidate> {
    // `Document`, not `Query`: the probe compares a document's text against
    // other stored documents. Similarity comparisons are same-kind on both
    // sides; only a retrieval information-need declares `Query`.
    let embeddings = provider
        .embed(&[body], EmbedKind::Document, None)
        .await
        .map_err(|e| crate::Error::Gc(format!("embedding provider failed: {e}")))?;
    let query_vec = embeddings
        .into_iter()
        .next()
        .ok_or_else(|| crate::Error::Gc("embedding provider returned no vectors".to_owned()))?;

    let hits = layer.vector_search("Memory", "embedding", &query_vec, config.top_k.max(2), None, None)?;

    // Filter out the orphan itself (in case its embedding sits in the
    // index alongside live nodes — vector_search already excludes
    // soft-deleted, but the orphan's `retired_at` may not be visible to
    // the index without a fresh rebuild).
    let candidates: Vec<_> = hits
        .into_iter()
        .filter(|h| h.canonical_id.as_deref() != Some(orphan.orphan_canonical_id.as_str()))
        .collect();

    let top = candidates.first();
    let runner_up = candidates.get(1);

    let to_similarity = |distance: f64| 1.0 - distance;
    let top_score = top.map(|h| to_similarity(h.score));
    let runner_up_score = runner_up.map(|h| to_similarity(h.score));

    let decisive = match (top_score, runner_up_score) {
        (Some(t), _) if t < config.similarity_threshold => false,
        (Some(t), Some(r)) => t > r,
        (Some(_), None) => true,
        (None, _) => false,
    };

    let successor_canonical_id = if decisive {
        top.and_then(|h| h.canonical_id.clone())
    } else {
        None
    };

    Ok(EmbeddingCandidate {
        orphan_canonical_id: orphan.orphan_canonical_id.clone(),
        namespace_source_dir: orphan.namespace_source_dir.clone(),
        namespace_relative_path: orphan.namespace_relative_path.clone(),
        successor_canonical_id,
        similarity_score: top_score,
        runner_up_score,
    })
}

/// Reads `(canonical_id, body)` for every soft-marked orphan in
/// `canonical_ids`. The retired-filter is bypassed via an explicit
/// `retired_at IS NOT NULL` fragment so the orphan bodies are visible.
fn read_orphan_bodies<'a>(
    layer: &dyn Layer,
    canonical_ids: impl Iterator<Item = &'a str>,
) -> Result<HashMap<String, String>> {
    let want: HashSet<&str> = canonical_ids.collect();
    if want.is_empty() {
        return Ok(HashMap::new());
    }

    let result = layer.execute_query(
        "MATCH (n:Memory) WHERE n.retired_at IS NOT NULL \
         RETURN n.canonical_id, n.body",
    )?;

    let mut out = HashMap::new();
    for row in result.rows() {
        let cid = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        if !want.contains(cid.as_str()) {
            continue;
        }
        let body = match row.get(1) {
            Some(Value::String(s)) => s.to_string(),
            _ => String::new(),
        };
        out.insert(cid, body);
    }
    Ok(out)
}

/// Reads existing SUPERSEDES targets from `canonical_id`. Identical shape
/// to the helper in [`crate::lineage`]; duplicated here to keep the two
/// passes independently testable without an extra public surface.
fn read_existing_supersedes_targets(layer: &dyn Layer, canonical_id: &str) -> Result<HashSet<String>> {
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use elastane_core::{TierHierarchy, TierName};
    use elastane_inference::{EmbedProgress, EmbeddingProvider, ProgressCallback, Result as InferenceResult};

    use super::*;
    use crate::DatabaseManager;

    /// Stub provider with a fixed embedding map: each text gets a vector
    /// the test predeclared.
    struct FixedProvider {
        responses: Mutex<HashMap<String, Vec<f32>>>,
        dimensions: usize,
    }

    impl FixedProvider {
        fn new(dims: usize) -> Self {
            Self {
                responses: Mutex::new(HashMap::new()),
                dimensions: dims,
            }
        }

        fn set(&self, text: &str, vec: Vec<f32>) {
            assert_eq!(vec.len(), self.dimensions);
            self.responses.lock().unwrap().insert(text.to_owned(), vec);
        }
    }

    #[async_trait]
    impl EmbeddingProvider for FixedProvider {
        async fn embed(
            &self,
            texts: &[&str],
            _kind: EmbedKind,
            _progress: Option<&ProgressCallback>,
        ) -> InferenceResult<Vec<Vec<f32>>> {
            let map = self.responses.lock().unwrap();
            let mut out = Vec::with_capacity(texts.len());
            for &t in texts {
                let vec = map
                    .get(t)
                    .cloned()
                    .unwrap_or_else(|| panic!("test provider missing embedding for `{t}`"));
                out.push(vec);
            }
            // Touch progress callback purely to avoid the
            // unused-parameter warning on the trait signature.
            let _ = EmbedProgress {
                completed: texts.len(),
                total: texts.len(),
            };
            Ok(out)
        }

        fn model_id(&self) -> &str {
            "fixed-test-model"
        }

        fn dimensions(&self) -> usize {
            self.dimensions
        }
    }

    fn test_hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("shared").unwrap(), TierName::new("user").unwrap()]).unwrap()
    }

    fn init_layer(dir: &Path, layer_name: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, test_hierarchy()).unwrap();
        let id = elastane_core::LayerId::new(layer_name).unwrap();
        manager
            .create_layer(&id, layer_name, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_memory(
        layer: &dyn Layer,
        canonical_id: &str,
        body: &str,
        embedding: Option<&[f32]>,
        retired_at_ms: Option<i64>,
    ) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        if let Some(vec) = embedding {
            props.insert("embedding".to_owned(), Value::from(vec));
        }
        if let Some(ms) = retired_at_ms {
            props.insert("retired_at".to_owned(), Value::Int64(ms));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    fn supersedes_targets(layer: &dyn Layer, canonical_id: &str) -> Vec<String> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid})-[:SUPERSEDES]->(t) RETURN t.canonical_id",
                params,
            )
            .unwrap();
        result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn embedding_pass_only_runs_on_no_match_orphans() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // Same-namespace pair the heuristic resolves via anchor-stem.
        // The embedding pass must not consider this orphan.
        let resolved_orphan = "ingest:doc:docs:guide.md:setup/old";
        let resolved_successor = "ingest:doc:docs:guide.md:setup/new";
        insert_memory(layer, resolved_orphan, "x", None, Some(100));
        insert_memory(layer, resolved_successor, "y", None, None);

        let provider = FixedProvider::new(1);
        // Provider should never be called for the resolved orphan; deliberately
        // omit the entry so a misuse would panic.

        let scan = scan_layer_lineage_embedding(layer, &provider, &LineageEmbeddingConfig::default())
            .await
            .unwrap();
        assert_eq!(scan.no_match_orphans_considered, 0);
        assert!(scan.candidates.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn embedding_pass_emits_edge_when_top_score_above_threshold_and_decisive() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();
        layer
            .create_vector_index("Memory", "embedding", Some(2), Some("cosine"))
            .unwrap();

        // Cross-namespace orphan (different relative_path → no same-namespace
        // candidates → heuristic emits no-match).
        let orphan = "ingest:doc:docs:old.md:section";
        let close_live = "ingest:doc:docs:new.md:section";
        let far_live = "ingest:doc:other.md:elsewhere";

        // Embeddings: orphan ≈ close_live (same direction), far_live opposite.
        let orphan_vec: Vec<f32> = vec![1.0, 0.0];
        let close_vec: Vec<f32> = vec![1.0, 0.05];
        let far_vec: Vec<f32> = vec![-1.0, 0.0];

        insert_memory(layer, orphan, "abc", Some(&orphan_vec), Some(100));
        insert_memory(layer, close_live, "def", Some(&close_vec), None);
        insert_memory(layer, far_live, "ghi", Some(&far_vec), None);
        layer.rebuild_vector_index("Memory", "embedding").unwrap();

        let provider = FixedProvider::new(2);
        provider.set("abc", orphan_vec.clone());

        let scan = scan_layer_lineage_embedding(layer, &provider, &LineageEmbeddingConfig::default())
            .await
            .unwrap();

        assert_eq!(scan.no_match_orphans_considered, 1);
        assert_eq!(scan.successor_count, 1);
        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(scan.candidates[0].successor_canonical_id.as_deref(), Some(close_live));

        let result = apply_embedding_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_EMBEDDING_ACTOR,
            &LineageEmbeddingApplyConfig {
                now_ms: 42,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(result.edges_emitted, 1);

        let targets = supersedes_targets(layer, close_live);
        assert_eq!(targets, vec![orphan.to_string()]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn embedding_pass_skips_when_top_score_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");

        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();
        layer
            .create_vector_index("Memory", "embedding", Some(2), Some("cosine"))
            .unwrap();

        let orphan = "ingest:doc:docs:old.md:section";
        let weak_live = "ingest:doc:docs:new.md:section";

        // Top score will be ~0.5 cosine similarity, below the 0.85 default.
        let orphan_vec: Vec<f32> = vec![1.0, 0.0];
        let weak_vec: Vec<f32> = vec![1.0, 1.0];

        insert_memory(layer, orphan, "abc", Some(&orphan_vec), Some(100));
        insert_memory(layer, weak_live, "def", Some(&weak_vec), None);
        layer.rebuild_vector_index("Memory", "embedding").unwrap();

        let provider = FixedProvider::new(2);
        provider.set("abc", orphan_vec);

        let scan = scan_layer_lineage_embedding(layer, &provider, &LineageEmbeddingConfig::default())
            .await
            .unwrap();
        assert_eq!(scan.successor_count, 0);
        assert_eq!(scan.candidates.len(), 1);
        assert!(scan.candidates[0].successor_canonical_id.is_none());
    }

    fn candidate(orphan: &str, successor: &str) -> EmbeddingCandidate {
        EmbeddingCandidate {
            orphan_canonical_id: orphan.to_owned(),
            namespace_source_dir: "docs".to_owned(),
            namespace_relative_path: "old.md".to_owned(),
            successor_canonical_id: Some(successor.to_owned()),
            similarity_score: Some(0.99),
            runner_up_score: None,
        }
    }

    fn scan_of(layer_id: &str, candidates: Vec<EmbeddingCandidate>, cap: u64) -> LineageEmbeddingScanResult {
        let successor_count = candidates.len() as u64;
        LineageEmbeddingScanResult {
            layer_id: elastane_core::LayerId::new(layer_id).unwrap(),
            candidates,
            no_match_orphans_considered: successor_count,
            successor_count,
            threshold_count_cap: cap,
            would_exceed_threshold: successor_count > cap,
            similarity_threshold: DEFAULT_EMBEDDING_SIMILARITY_THRESHOLD,
        }
    }

    #[test]
    fn apply_skips_a_candidate_whose_state_changed_since_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();

        // The scan saw a retired orphan and a live successor. These four nodes are what the apply finds now.
        insert_memory(layer, "ingest:doc:a:orphan-revived", "x", None, None);
        insert_memory(layer, "ingest:doc:a:succ-1", "x", None, None);
        insert_memory(layer, "ingest:doc:b:orphan-ok", "x", None, Some(100));
        insert_memory(layer, "ingest:doc:b:succ-ok", "x", None, None);
        insert_memory(layer, "ingest:doc:c:orphan-retired-succ", "x", None, Some(100));
        insert_memory(layer, "ingest:doc:c:succ-retired", "x", None, Some(100));
        insert_memory(layer, "ingest:doc:d:orphan-missing-succ", "x", None, Some(100));

        let scan = scan_of(
            "alice",
            vec![
                candidate("ingest:doc:a:orphan-revived", "ingest:doc:a:succ-1"),
                candidate("ingest:doc:b:orphan-ok", "ingest:doc:b:succ-ok"),
                candidate("ingest:doc:c:orphan-retired-succ", "ingest:doc:c:succ-retired"),
                candidate("ingest:doc:d:orphan-missing-succ", "ingest:doc:d:succ-gone"),
            ],
            100,
        );

        let result = apply_embedding_lineage_edges(
            &mut stack,
            &scan,
            GC_LINEAGE_EMBEDDING_ACTOR,
            &LineageEmbeddingApplyConfig {
                now_ms: 1,
                dry_run: false,
            },
        )
        .unwrap();

        assert_eq!(result.edges_emitted, 1);
        assert_eq!(result.orphans_stale, 3);
        assert_eq!(result.skipped_stale.len(), 3);
        assert_eq!(
            supersedes_targets(layer, "ingest:doc:b:succ-ok"),
            vec!["ingest:doc:b:orphan-ok".to_string()]
        );
        assert!(supersedes_targets(layer, "ingest:doc:a:succ-1").is_empty());
        assert!(supersedes_targets(layer, "ingest:doc:c:succ-retired").is_empty());
    }

    #[test]
    fn the_gate_refuses_past_the_cap_and_force_overrides_it() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let manager = DatabaseManager::open_with_registry(dir.path(), test_hierarchy()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let reader = manager.build_unaudited_layer_stack().unwrap();
        let layer = reader.get_layer("alice").unwrap();
        for i in 0..2 {
            insert_memory(layer, &format!("ingest:doc:p{i}:orphan"), "x", None, Some(100));
            insert_memory(layer, &format!("ingest:doc:q{i}:succ"), "x", None, None);
        }
        let scan = scan_of(
            "alice",
            (0..2)
                .map(|i| candidate(&format!("ingest:doc:p{i}:orphan"), &format!("ingest:doc:q{i}:succ")))
                .collect(),
            1,
        );

        let refused = apply_embedding_scan(&mut stack, &scan, false, false, 1).unwrap();
        assert!(refused.gated && !refused.applied && refused.result.is_none());
        assert!(supersedes_targets(layer, "ingest:doc:q0:succ").is_empty());

        let dry = apply_embedding_scan(&mut stack, &scan, false, true, 1).unwrap();
        assert!(dry.gated && !dry.applied);
        assert_eq!(dry.result.unwrap().edges_emitted, 2);
        assert!(supersedes_targets(layer, "ingest:doc:q0:succ").is_empty());

        let forced = apply_embedding_scan(&mut stack, &scan, true, false, 1).unwrap();
        assert!(!forced.gated && forced.applied);
        assert_eq!(forced.result.unwrap().edges_emitted, 2);
        assert_eq!(supersedes_targets(layer, "ingest:doc:q1:succ").len(), 1);
    }
}
