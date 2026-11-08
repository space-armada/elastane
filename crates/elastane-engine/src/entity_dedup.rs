//! Batch deduplication sweep: drives the full exact -> fuzzy -> semantic match
//! ladder over a whole layer's entity set and *applies* its results, collapsing
//! co-referent entities the write-time path missed.
//!
//! This is the orchestrator the report-only scan primitives were built for. The
//! exact tier already collapsed identical keys on insert, so two distinct live
//! nodes never share a `canonical_id`; the batch sweep therefore runs the fuzzy
//! and semantic tiers and combines their candidates per the ladder:
//!
//! - [`fuzzy_scan_layer`] reports surface-overlap pairs (`Postgres` vs
//!   `PostgreSQL`), `entity_type`-partitioned, with a per-type comparison budget
//!   and a loud-error cap.
//! - [`generate_resolution_embeddings`] mints the resolution-purpose embedding
//!   for every live entity (runs even in a dry run — the embedding is an inert
//!   sidecar), then [`semantic_scan_layer`] reports overlap-free co-references
//!   (`the database` =~ `Postgres`).
//!
//! Fuzzy is the cheaper tier, so it is evaluated first and short-circuits: a
//! fuzzy auto-merge wins outright; a fuzzy review-band pair can only be *upgraded*
//! to a merge by the semantic tier, never downgraded. Auto-merge-grade pairs
//! collapse via [`merge_entities`]; review-band pairs persist as
//! `POSSIBLE_DUPLICATE` edges via [`record_possible_duplicate`]. The boundary
//! biases toward under-merge — a wrong merge is unrecoverable corruption, a
//! missed merge is a recoverable duplicate — so an ambiguous pair surfaces for
//! review rather than auto-merging.
//!
//! Merges retire their loser, so a candidate found later in the sweep may name a
//! node a prior merge already absorbed. The apply step remaps every endpoint
//! through the merge chain before acting, so chained duplicates collapse onto one
//! survivor and no stale `canonical_id` reaches [`merge_entities`].
//!
//! This is a local-only maintenance pass: it holds the exclusive advisory lock
//! for an unbounded bulk duration and needs multi-step whole-DB consistency, so
//! it is never served over HTTP.

use std::collections::{BTreeMap, HashMap};

use elastane_core::LayerId;
use elastane_inference::{EmbeddingProvider, ProgressCallback};

use crate::entity_fuzzy::{
    FuzzyDecision, FuzzyScanConfig, METHOD_FUZZY, TypeBudget, fuzzy_scan_layer, record_possible_duplicate,
};
use crate::entity_merge::merge_entities;
use crate::entity_semantic::{
    METHOD_SEMANTIC, ResolutionEmbeddingConfig, SemanticDecision, SemanticScanConfig, generate_resolution_embeddings,
    semantic_scan_layer,
};
use crate::{Error, LayerStack, Result};

/// Reserved actor recorded on the `MERGED_FROM` and `POSSIBLE_DUPLICATE` edges
/// the batch sweep writes, so an audit can tell a sweep merge from a write-time
/// or operator-driven one.
pub const DEDUP_ACTOR: &str = "entity-dedup";

/// Prometheus counter names for the entity-dedup batch sweep. Pinned next to
/// the emit site (every label is local at the sweep's wrapper, so the metrics
/// are recorded inline rather than via the `tracing`→`metrics` Layer).
const SWEEPS_METRIC: &str = "elastane_entity_dedup_sweeps_total";
const ENTITIES_EMBEDDED_METRIC: &str = "elastane_entity_dedup_entities_embedded_total";
const CANDIDATES_METRIC: &str = "elastane_entity_dedup_candidates_total";
const MERGES_METRIC: &str = "elastane_entity_dedup_merges_total";
const REVIEW_EDGES_METRIC: &str = "elastane_entity_dedup_review_edges_written_total";

/// Bounded `mode` label values: distinguishes preview-only runs from runs that
/// actually mutate the layer.
const MODE_APPLY: &str = "apply";
const MODE_PREVIEW: &str = "preview";

/// Bounded `outcome` label values on [`SWEEPS_METRIC`].
const SWEEP_OUTCOME_OK: &str = "ok";
const SWEEP_OUTCOME_ERROR: &str = "error";

/// Bounded `tier` label values on [`CANDIDATES_METRIC`].
const TIER_FUZZY: &str = "fuzzy";
const TIER_SEMANTIC: &str = "semantic";

/// Bounded `decision` label values on [`CANDIDATES_METRIC`].
const DECISION_AUTO_MERGE: &str = "auto_merge";
const DECISION_REVIEW: &str = "review";

/// Bounded `outcome` label values on [`MERGES_METRIC`]: `planned` is the upper
/// bound the ladder produced before apply collapsed chains; `applied` is what
/// actually executed.
const MERGE_OUTCOME_PLANNED: &str = "planned";
const MERGE_OUTCOME_APPLIED: &str = "applied";

/// Configuration for one [`dedup_layer`] sweep.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct DedupConfig {
    /// Fuzzy-tier blocking budget and thresholds.
    pub fuzzy: FuzzyScanConfig,
    /// Semantic-tier recall and thresholds.
    pub semantic: SemanticScanConfig,
    /// Resolution-embedding generation budget.
    pub embedding: ResolutionEmbeddingConfig,
    /// Preview what would change: still generates resolution embeddings (an inert
    /// sidecar) so semantic candidates are visible, but applies no merges and
    /// writes no `POSSIBLE_DUPLICATE` edges.
    pub dry_run: bool,
}

/// Report of one [`dedup_layer`] sweep.
#[derive(Debug, Clone, PartialEq)]
pub struct DedupLayerResult {
    /// The layer that was swept.
    pub layer_id: LayerId,
    /// Per-`entity_type` comparison budget the fuzzy tier reported.
    pub type_budgets: Vec<TypeBudget>,
    /// Live entities that received a resolution embedding.
    pub entities_embedded: u64,
    /// Fuzzy candidate pairs at or above the fuzzy auto-merge cutoff.
    pub fuzzy_auto_merges: u64,
    /// Fuzzy candidate pairs in the fuzzy review band.
    pub fuzzy_reviews: u64,
    /// Semantic candidate pairs at or above the semantic auto-merge cutoff.
    pub semantic_auto_merges: u64,
    /// Semantic candidate pairs in the semantic review band.
    pub semantic_reviews: u64,
    /// Unique pairs the combined ladder decided to merge (upper bound; some may
    /// collapse during apply when they share an endpoint).
    pub merges_planned: u64,
    /// Merges actually applied. `0` in a dry run.
    pub merges_applied: u64,
    /// Unique pairs the combined ladder decided to flag for review.
    pub review_edges_planned: u64,
    /// `POSSIBLE_DUPLICATE` edges actually written (deduped against existing
    /// edges and pairs that merged). `0` in a dry run.
    pub review_edges_written: u64,
    /// Whether this was a dry run.
    pub dry_run: bool,
}

/// What the combined ladder decided for one candidate pair.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    Merge,
    Review,
}

/// A combined-ladder decision for one ordered `(high, low)` pair.
#[derive(Debug, Clone)]
struct Planned {
    high: String,
    low: String,
    action: Action,
    score: f64,
    method: &'static str,
}

/// Runs the full deduplication ladder over `layer_id`'s live entities and applies
/// the result.
///
/// Generates resolution embeddings, scans the fuzzy and semantic tiers, combines
/// their candidates (fuzzy short-circuits; semantic may upgrade a fuzzy review to
/// a merge), then auto-merges and records review edges — remapping every endpoint
/// through the merge chain so chained duplicates collapse onto one survivor. In a
/// dry run, embeddings are still generated but no merge or edge is written.
///
/// Propagates [`Error::FuzzyBudgetExceeded`] loudly (before any mutation) when a
/// type's brute-force comparison count exceeds the configured cap.
///
/// Merges and review edges commit in bounded transactions on the layer.
///
/// The resolution embeddings are written through an unaudited view of `stack`. A vector value is exempt from the
/// audit, and the embedding calls are slow, so they never run inside a layer transaction.
#[tracing::instrument(
    level = "info",
    skip_all,
    name = "entity_dedup_layer",
    fields(layer_id, feature = "entity-resolution")
)]
pub async fn dedup_layer(
    stack: &mut LayerStack,
    layer_id: &str,
    provider: &dyn EmbeddingProvider,
    config: &DedupConfig,
    progress: Option<&ProgressCallback>,
) -> Result<DedupLayerResult> {
    let result = dedup_layer_inner(stack, layer_id, provider, config, progress).await;
    emit_sweep_metrics(layer_id, config.dry_run, &result);
    result
}

async fn dedup_layer_inner(
    stack: &mut LayerStack,
    layer_id: &str,
    provider: &dyn EmbeddingProvider,
    config: &DedupConfig,
    progress: Option<&ProgressCallback>,
) -> Result<DedupLayerResult> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let layer_id_typed = layer.id().clone();

    // Unaudited: the sweep's embedding writes are vector values and their config stamp, which every write recomputes.
    // A fed entry would push this database's vectors to a sync target that holds another model's.
    let embedding_stack = stack.unaudited_view();
    let embedding_layer = embedding_stack
        .get_layer(layer_id)
        .ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;

    // Fuzzy first and read-only, so a pathological set fails loudly before the
    // sweep mints a single embedding or moves a single edge.
    let fuzzy = fuzzy_scan_layer(stack, layer_id, &config.fuzzy)?;

    // The resolution embedding is an inert sidecar on its own index, so it is
    // generated even in a dry run to make semantic candidates previewable.
    let embed = generate_resolution_embeddings(embedding_layer, provider, &config.embedding, progress).await?;

    let semantic = semantic_scan_layer(stack, layer_id, &config.semantic)?;

    let fuzzy_auto_merges = count_merges(fuzzy.candidates.iter().map(|c| Action::from(c.decision)));
    let fuzzy_reviews = fuzzy.candidates.len() as u64 - fuzzy_auto_merges;
    let semantic_auto_merges = count_merges(semantic.candidates.iter().map(|c| Action::from(c.decision)));
    let semantic_reviews = semantic.candidates.len() as u64 - semantic_auto_merges;

    // Combine into one decision per ordered pair, keyed for deterministic apply
    // order. Fuzzy is evaluated first; semantic can only upgrade a fuzzy review
    // to a merge, never override a fuzzy auto-merge or downgrade a decision.
    let mut plan: BTreeMap<(String, String), Planned> = BTreeMap::new();
    for c in &fuzzy.candidates {
        let action = match c.decision {
            FuzzyDecision::AutoMerge(_) => Action::Merge,
            FuzzyDecision::Review(_) => Action::Review,
            FuzzyDecision::NoMatch => continue,
        };
        plan.insert(
            (c.high_canonical_id.clone(), c.low_canonical_id.clone()),
            Planned {
                high: c.high_canonical_id.clone(),
                low: c.low_canonical_id.clone(),
                action,
                score: c.score,
                method: METHOD_FUZZY,
            },
        );
    }
    for c in &semantic.candidates {
        let sem_action = match c.decision {
            SemanticDecision::AutoMerge(_) => Action::Merge,
            SemanticDecision::Review(_) => Action::Review,
            SemanticDecision::NoMatch => continue,
        };
        let key = (c.high_canonical_id.clone(), c.low_canonical_id.clone());
        match plan.get_mut(&key) {
            // Fuzzy auto-merge short-circuits; a fuzzy review stays a review
            // unless the semantic tier upgrades it to a merge.
            Some(existing) => {
                if existing.action == Action::Review && sem_action == Action::Merge {
                    existing.action = Action::Merge;
                    existing.score = c.score;
                    existing.method = METHOD_SEMANTIC;
                }
            }
            None => {
                plan.insert(
                    key,
                    Planned {
                        high: c.high_canonical_id.clone(),
                        low: c.low_canonical_id.clone(),
                        action: sem_action,
                        score: c.score,
                        method: METHOD_SEMANTIC,
                    },
                );
            }
        }
    }

    let merges: Vec<&Planned> = plan.values().filter(|p| p.action == Action::Merge).collect();
    let reviews: Vec<&Planned> = plan.values().filter(|p| p.action == Action::Review).collect();
    let merges_planned = merges.len() as u64;
    let review_edges_planned = reviews.len() as u64;

    if config.dry_run {
        return Ok(DedupLayerResult {
            layer_id: layer_id_typed,
            type_budgets: fuzzy.type_budgets,
            entities_embedded: embed.entities_embedded,
            fuzzy_auto_merges,
            fuzzy_reviews,
            semantic_auto_merges,
            semantic_reviews,
            merges_planned,
            merges_applied: 0,
            review_edges_planned,
            review_edges_written: 0,
            dry_run: true,
        });
    }

    // Apply merges first so review edges see the post-merge survivor set. Each
    // merge retires its loser; `resolve` walks the chain so a later candidate
    // naming an absorbed node acts on the live survivor instead.
    let mut merged_into: HashMap<String, String> = HashMap::new();
    let mut merges_applied = 0u64;
    stack.write_in_chunks(layer_id, &merges, |chunk_stack, _write_time, p| {
        let a = resolve(&merged_into, &p.high);
        let b = resolve(&merged_into, &p.low);
        if a == b {
            return Ok(());
        }
        let outcome = merge_entities(chunk_stack, layer_id, &a, &b, DEDUP_ACTOR)?;
        merged_into.insert(outcome.loser_canonical_id, outcome.survivor_canonical_id);
        merges_applied += 1;
        Ok(())
    })?;

    let mut review_edges_written = 0u64;
    stack.write_in_chunks(layer_id, &reviews, |chunk_stack, _write_time, p| {
        let a = resolve(&merged_into, &p.high);
        let b = resolve(&merged_into, &p.low);
        // The pair collapsed into one node, so it is no longer a possible
        // duplicate; skip it.
        if a == b {
            return Ok(());
        }
        if record_possible_duplicate(chunk_stack, layer_id, &a, &b, p.score, p.method, DEDUP_ACTOR)? {
            review_edges_written += 1;
        }
        Ok(())
    })?;

    Ok(DedupLayerResult {
        layer_id: layer_id_typed,
        type_budgets: fuzzy.type_budgets,
        entities_embedded: embed.entities_embedded,
        fuzzy_auto_merges,
        fuzzy_reviews,
        semantic_auto_merges,
        semantic_reviews,
        merges_planned,
        merges_applied,
        review_edges_planned,
        review_edges_written,
        dry_run: false,
    })
}

/// Emits the per-sweep Prometheus counters. The wrapper around
/// [`dedup_layer_inner`] funnels every return path here so the success and
/// error counters are recorded in one place.
fn emit_sweep_metrics(layer_id: &str, dry_run: bool, result: &Result<DedupLayerResult>) {
    let layer_label = layer_id.to_owned();
    let mode = if dry_run { MODE_PREVIEW } else { MODE_APPLY };

    match result {
        Ok(r) => {
            metrics::counter!(
                SWEEPS_METRIC,
                "layer" => layer_label.clone(),
                "mode" => mode,
                "outcome" => SWEEP_OUTCOME_OK,
            )
            .increment(1);

            metrics::counter!(
                ENTITIES_EMBEDDED_METRIC,
                "layer" => layer_label.clone(),
            )
            .increment(r.entities_embedded);

            metrics::counter!(
                CANDIDATES_METRIC,
                "layer" => layer_label.clone(),
                "tier" => TIER_FUZZY,
                "decision" => DECISION_AUTO_MERGE,
            )
            .increment(r.fuzzy_auto_merges);
            metrics::counter!(
                CANDIDATES_METRIC,
                "layer" => layer_label.clone(),
                "tier" => TIER_FUZZY,
                "decision" => DECISION_REVIEW,
            )
            .increment(r.fuzzy_reviews);
            metrics::counter!(
                CANDIDATES_METRIC,
                "layer" => layer_label.clone(),
                "tier" => TIER_SEMANTIC,
                "decision" => DECISION_AUTO_MERGE,
            )
            .increment(r.semantic_auto_merges);
            metrics::counter!(
                CANDIDATES_METRIC,
                "layer" => layer_label.clone(),
                "tier" => TIER_SEMANTIC,
                "decision" => DECISION_REVIEW,
            )
            .increment(r.semantic_reviews);

            metrics::counter!(
                MERGES_METRIC,
                "layer" => layer_label.clone(),
                "outcome" => MERGE_OUTCOME_PLANNED,
            )
            .increment(r.merges_planned);
            metrics::counter!(
                MERGES_METRIC,
                "layer" => layer_label.clone(),
                "outcome" => MERGE_OUTCOME_APPLIED,
            )
            .increment(r.merges_applied);

            metrics::counter!(
                REVIEW_EDGES_METRIC,
                "layer" => layer_label,
            )
            .increment(r.review_edges_written);
        }
        Err(_) => {
            metrics::counter!(
                SWEEPS_METRIC,
                "layer" => layer_label,
                "mode" => mode,
                "outcome" => SWEEP_OUTCOME_ERROR,
            )
            .increment(1);
        }
    }
}

/// Walks the merge chain to the current live representative of `cid`. A node that
/// was never a merge loser maps to itself.
fn resolve(merged_into: &HashMap<String, String>, cid: &str) -> String {
    let mut cur = cid.to_owned();
    while let Some(next) = merged_into.get(&cur) {
        cur = next.clone();
    }
    cur
}

/// Counts how many decisions are auto-merge-grade.
fn count_merges(decisions: impl Iterator<Item = Action>) -> u64 {
    decisions.filter(|a| *a == Action::Merge).count() as u64
}

impl From<FuzzyDecision> for Action {
    fn from(d: FuzzyDecision) -> Self {
        match d {
            FuzzyDecision::AutoMerge(_) => Action::Merge,
            // A review-band candidate is not a merge; NoMatch never reaches the
            // candidate list, so it folds in here harmlessly.
            FuzzyDecision::Review(_) | FuzzyDecision::NoMatch => Action::Review,
        }
    }
}

impl From<SemanticDecision> for Action {
    fn from(d: SemanticDecision) -> Self {
        match d {
            SemanticDecision::AutoMerge(_) => Action::Merge,
            SemanticDecision::Review(_) | SemanticDecision::NoMatch => Action::Review,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_walks_chain() {
        let mut m = HashMap::new();
        m.insert("c".to_owned(), "b".to_owned());
        m.insert("b".to_owned(), "a".to_owned());
        assert_eq!(resolve(&m, "c"), "a");
        assert_eq!(resolve(&m, "b"), "a");
        assert_eq!(resolve(&m, "a"), "a");
        assert_eq!(resolve(&m, "z"), "z");
    }
}
