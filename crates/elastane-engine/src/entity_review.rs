//! Operator-facing duplicate-review verdicts over the `POSSIBLE_DUPLICATE` edges
//! the resolution tiers persist for review-band candidate pairs.
//!
//! Two verdicts close out a candidate pair:
//!
//! - **Accept** confirms the pair is one entity and merges it immediately via the
//!   `MERGED_FROM` primitive ([`crate::merge_entities`]), with an optional operator
//!   survivor override for cases the reference-count heuristic gets wrong.
//! - **Reject** confirms the pair is two distinct entities and **replaces** the
//!   `POSSIBLE_DUPLICATE` edge with a `NOT_DUPLICATE` symmetric peer edge. The
//!   shared `POSSIBLE_DUPLICATE` writer skips any pair already carrying a
//!   `NOT_DUPLICATE` edge, so a rejected pair does not re-surface on later sweeps.
//!
//! `NOT_DUPLICATE` mirrors `POSSIBLE_DUPLICATE` exactly: a symmetric peer edge
//! stored once in the canonical high->low `canonical_id` direction. Both go inert
//! once an endpoint is retired (the `retired_at` filter) and are deliberately not
//! re-anchored on merge, so a verdict about one pair never silently transfers to a
//! survivor the operator never reviewed.

use std::collections::HashMap;

use grafeo::Value;
use serde::Serialize;

use elastane_core::Layer;

use crate::entity_fuzzy::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, EDGE_PROP_SCORE, POSSIBLE_DUPLICATE_EDGE_TYPE, now_millis,
    ordered_pair,
};
use crate::entity_merge::{merge_entities, merge_entities_with_survivor};
use crate::{Error, LayerStack, MergeOutcome, Result};

/// Edge type linking two live entity nodes an operator has confirmed are distinct.
/// Symmetric; stored high->low, mirroring `POSSIBLE_DUPLICATE`.
pub const NOT_DUPLICATE_EDGE_TYPE: &str = "NOT_DUPLICATE";

/// One `POSSIBLE_DUPLICATE` candidate pair awaiting review, oriented high->low.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PossibleDuplicatePair {
    pub high_canonical_id: String,
    pub low_canonical_id: String,
    pub high_name: String,
    pub low_name: String,
    pub score: f64,
    pub method: String,
    pub detected_at: i64,
}

/// Returns the open `POSSIBLE_DUPLICATE` candidate pairs in `layer_id`, sorted by
/// `(high, low)` for reproducible output.
///
/// This is a direct-DB read off the server's filtered read path, so it applies the
/// `retired_at` filter to both endpoints itself: a pair with a merged/retired
/// endpoint is no longer reviewable and is omitted.
pub fn list_possible_duplicates(stack: &LayerStack, layer_id: &str) -> Result<Vec<PossibleDuplicatePair>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    let result = layer.execute_query_with_params(
        "MATCH (h)-[r:POSSIBLE_DUPLICATE]->(l) \
         WHERE h.retired_at IS NULL AND l.retired_at IS NULL \
         RETURN h.canonical_id, l.canonical_id, h.name, l.name, properties(r)",
        HashMap::new(),
    )?;

    let mut pairs: Vec<PossibleDuplicatePair> = result
        .rows()
        .iter()
        .filter_map(|row| {
            let high = string_at(row, 0)?;
            let low = string_at(row, 1)?;
            let high_name = string_at(row, 2).unwrap_or_default();
            let low_name = string_at(row, 3).unwrap_or_default();
            let (score, method, detected_at) = edge_props(row.get(4));
            Some(PossibleDuplicatePair {
                high_canonical_id: high,
                low_canonical_id: low,
                high_name,
                low_name,
                score,
                method,
                detected_at,
            })
        })
        .collect();
    pairs.sort_by(|a, b| {
        a.high_canonical_id
            .cmp(&b.high_canonical_id)
            .then_with(|| a.low_canonical_id.cmp(&b.low_canonical_id))
    });
    Ok(pairs)
}

/// Accept verdict: confirms the pair is one entity and merges it now.
///
/// With `survivor = None` the deterministic survivor is chosen
/// ([`merge_entities`]); with `survivor = Some(cid)` the operator's choice wins
/// ([`merge_entities_with_survivor`]). An override naming a node outside the pair
/// is a loud error rather than a silent fallback.
pub fn accept_duplicate(
    stack: &LayerStack,
    layer_id: &str,
    cid_a: &str,
    cid_b: &str,
    survivor: Option<&str>,
    actor: &str,
) -> Result<MergeOutcome> {
    match survivor {
        None => merge_entities(stack, layer_id, cid_a, cid_b, actor),
        Some(s) if s == cid_a => merge_entities_with_survivor(stack, layer_id, cid_a, cid_b, actor),
        Some(s) if s == cid_b => merge_entities_with_survivor(stack, layer_id, cid_b, cid_a, actor),
        Some(s) => Err(Error::InvalidMerge {
            reason: format!("survivor `{s}` is not one of the pair `{cid_a}` / `{cid_b}`"),
        }),
    }
}

/// Reject verdict: confirms the pair is distinct, replacing the
/// `POSSIBLE_DUPLICATE` edge with a `NOT_DUPLICATE` edge in the same canonical
/// high->low direction. Idempotent — re-rejecting an already-rejected pair is a
/// no-op on the `NOT_DUPLICATE` side.
pub fn reject_duplicate(stack: &LayerStack, layer_id: &str, cid_a: &str, cid_b: &str, actor: &str) -> Result<()> {
    if cid_a == cid_b {
        return Err(Error::InvalidMerge {
            reason: format!("cannot reject a node against itself: {cid_a}"),
        });
    }
    let (high, low) = ordered_pair(cid_a, cid_b);

    // The higher entity may have been merged away since the pair was flagged. A retired source has no entry to
    // carry, so its edge goes through the named raw rewrite.
    stack.remove_edge_or_rewrite(layer_id, high, low, POSSIBLE_DUPLICATE_EDGE_TYPE, actor)?;

    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    if not_duplicate_exists(layer, high, low)? {
        return Ok(());
    }

    let mut props = HashMap::with_capacity(1);
    props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_millis()));
    stack.insert_edge_or_rewrite(layer_id, high, low, NOT_DUPLICATE_EDGE_TYPE, props, actor)?;
    Ok(())
}

/// Whether a `NOT_DUPLICATE` edge already records the canonically-ordered pair as
/// distinct. The shared `POSSIBLE_DUPLICATE` writer consults this to skip rejected
/// pairs.
pub fn not_duplicate_exists(layer: &dyn Layer, high: &str, low: &str) -> Result<bool> {
    let mut params = HashMap::new();
    params.insert("high".to_owned(), Value::String(high.into()));
    params.insert("low".to_owned(), Value::String(low.into()));
    let result = layer.execute_query_with_params(
        "MATCH (h {canonical_id: $high})-[r:NOT_DUPLICATE]->(l {canonical_id: $low}) RETURN count(r)",
        params,
    )?;
    Ok(matches!(
        result.rows().first().and_then(|row| row.first()),
        Some(Value::Int64(n)) if *n > 0
    ))
}

fn string_at(row: &[Value], idx: usize) -> Option<String> {
    match row.get(idx) {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

/// Reads `(score, method, detected_at)` from a `properties(r)` map, defaulting
/// each field if absent so a malformed edge still lists.
fn edge_props(value: Option<&Value>) -> (f64, String, i64) {
    let Some(Value::Map(map)) = value else {
        return (0.0, String::new(), 0);
    };
    let mut score = 0.0;
    let mut method = String::new();
    let mut detected_at = 0;
    for (k, v) in map.as_ref().iter() {
        match (k.to_string().as_str(), v) {
            (EDGE_PROP_SCORE, Value::Float64(f)) => score = *f,
            (EDGE_PROP_DETECTION_METHOD, Value::String(s)) => method = s.to_string(),
            (EDGE_PROP_DETECTED_AT, Value::Int64(n)) => detected_at = *n,
            _ => {}
        }
    }
    (score, method, detected_at)
}
