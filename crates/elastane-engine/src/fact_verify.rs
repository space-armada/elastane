//! Verification tier for facts: gates every semantic merge behind a
//! contradiction-aware LLM-as-judge.
//!
//! Semantic candidate-generation ([`crate::fact_semantic`]) recalls
//! paraphrase-level duplicate-claim pairs over the fact-retrieval embedding, but
//! a claim and its negation sit at high cosine, so the embedding score is a
//! recall knob, never a merge decision. This module classifies each recalled
//! pair via a pluggable [`FactVerifier`] and biases toward under-merge:
//!
//! - `Same` at or above the confidence threshold → **merge-eligible**, returned
//!   to the caller, which performs the `MERGED_FROM` merge ([`crate::merge_facts`]);
//! - `Same` below the threshold, or `Ambiguous` → a `POSSIBLE_DUPLICATE`
//!   review-band edge, surfaced for human review rather than merged;
//! - `Contradiction` or `Unrelated` → no action.
//!
//! The only dangerous error is a false `Same`, so the judge gates every merge
//! and a low-confidence `Same` is downgraded to review. This module never
//! merges; it records review edges and returns the merge-eligible pairs.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::Layer;
use elastane_inference::{FactVerdict, FactVerifier};

use crate::entity_fuzzy::record_possible_duplicate;
use crate::fact_semantic::{FactCandidate, METHOD_SEMANTIC};
use crate::{Error, LayerStack, Result};

/// Actor recorded on the `POSSIBLE_DUPLICATE` edges this tier writes.
pub const FACT_DEDUP_ACTOR: &str = "fact-dedup";

/// Default minimum judge confidence for a `Same` verdict to be merge-eligible.
/// Below this, a `Same` is downgraded to a review-band edge (under-merge bias).
pub const DEFAULT_MIN_SAME_CONFIDENCE: f64 = 0.75;

/// Node label carrying facts and their bodies.
const MEMORY_LABEL: &str = "Memory";

/// Configuration for [`verify_fact_candidates`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FactVerifyConfig {
    /// Minimum confidence for a `Same` verdict to be merge-eligible. A `Same`
    /// below this threshold becomes a `POSSIBLE_DUPLICATE` review edge.
    pub min_same_confidence: f64,
    /// When set, classify and count but write no review edges.
    pub dry_run: bool,
}

impl Default for FactVerifyConfig {
    fn default() -> Self {
        Self {
            min_same_confidence: DEFAULT_MIN_SAME_CONFIDENCE,
            dry_run: false,
        }
    }
}

/// Outcome of one [`verify_fact_candidates`] sweep.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FactVerifyResult {
    /// Candidate pairs the verifier classified (both bodies were resolvable).
    pub candidates_verified: u64,
    /// Pairs skipped because one or both facts were missing or retired between
    /// candidate generation and verification — surfaced, not silently dropped.
    pub candidates_skipped_missing: u64,
    /// Verdict tallies.
    pub same: u64,
    pub contradiction: u64,
    pub unrelated: u64,
    pub ambiguous: u64,
    /// `Same` pairs at or above the confidence threshold, for the merge tier.
    pub merge_eligible: Vec<FactCandidate>,
    /// `POSSIBLE_DUPLICATE` edges that would be written (always counted).
    pub review_edges_planned: u64,
    /// `POSSIBLE_DUPLICATE` edges actually written (0 when `dry_run`).
    pub review_edges_written: u64,
}

/// Classifies each candidate pair with the verifier and applies the under-merge
/// policy: merge-eligible `Same` pairs are returned for the merge tier, ambiguous
/// and low-confidence pairs are recorded as `POSSIBLE_DUPLICATE` review edges,
/// and contradiction/unrelated pairs take no action.
///
/// Never merges. A pair whose facts are no longer live is skipped and counted.
///
/// Every verifier call finishes before the first write. The review edges then commit in bounded transactions on the
/// layer, so no layer transaction waits on the verifier.
pub async fn verify_fact_candidates(
    stack: &mut LayerStack,
    layer_id: &str,
    candidates: &[FactCandidate],
    verifier: &dyn FactVerifier,
    config: &FactVerifyConfig,
) -> Result<FactVerifyResult> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let bodies = live_fact_bodies(layer)?;

    let mut result = FactVerifyResult::default();
    let mut reviews: Vec<&FactCandidate> = Vec::new();

    for candidate in candidates {
        let (Some(high_body), Some(low_body)) = (
            bodies.get(&candidate.high_canonical_id),
            bodies.get(&candidate.low_canonical_id),
        ) else {
            result.candidates_skipped_missing += 1;
            continue;
        };

        let judgment = verifier
            .verify(high_body, low_body)
            .await
            .map_err(|e| Error::FactVerification(format!("verifier failed: {e}")))?;
        result.candidates_verified += 1;

        let review = match judgment.verdict {
            FactVerdict::Same => {
                result.same += 1;
                if judgment.confidence >= config.min_same_confidence {
                    result.merge_eligible.push(candidate.clone());
                    false
                } else {
                    // Low-confidence Same: under-merge bias sends it to review.
                    true
                }
            }
            FactVerdict::Ambiguous => {
                result.ambiguous += 1;
                true
            }
            FactVerdict::Contradiction => {
                result.contradiction += 1;
                false
            }
            FactVerdict::Unrelated => {
                result.unrelated += 1;
                false
            }
        };

        if review {
            result.review_edges_planned += 1;
            reviews.push(candidate);
        }
    }

    if !config.dry_run {
        let mut written = 0;
        stack.write_in_chunks(layer_id, &reviews, |chunk_stack, _write_time, candidate| {
            if record_possible_duplicate(
                chunk_stack,
                layer_id,
                &candidate.high_canonical_id,
                &candidate.low_canonical_id,
                candidate.score,
                METHOD_SEMANTIC,
                FACT_DEDUP_ACTOR,
            )? {
                written += 1;
            }
            Ok(())
        })?;
        result.review_edges_written = written;
    }

    Ok(result)
}

/// Loads `canonical_id -> body` for every live `Memory` fact in the layer, so
/// candidate pairs can be resolved to statement text for the judge.
fn live_fact_bodies(layer: &dyn Layer) -> Result<HashMap<String, String>> {
    let result = layer.execute_query(&format!(
        "MATCH (n:{MEMORY_LABEL}) WHERE n.retired_at IS NULL AND n.body IS NOT NULL RETURN n.canonical_id, n.body"
    ))?;
    let mut bodies = HashMap::new();
    for row in result.rows() {
        let (Some(Value::String(cid)), Some(Value::String(body))) = (row.first(), row.get(1)) else {
            continue;
        };
        bodies.insert(cid.to_string(), body.to_string());
    }
    Ok(bodies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_default_threshold() {
        let cfg = FactVerifyConfig::default();
        assert_eq!(cfg.min_same_confidence, DEFAULT_MIN_SAME_CONFIDENCE);
        assert!(!cfg.dry_run);
    }
}
