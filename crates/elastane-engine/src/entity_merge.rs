//! Entity-merge mechanics: collapse two distinct `Entity` nodes into one.
//!
//! The exact resolution tier collapses identical keys on insert (the duplicate
//! is never minted), so it never needs this. This is the primitive the fuzzy
//! and semantic tiers and the batch deduplication sweep reuse to merge two
//! already-distinct nodes that resolved to the same entity.
//!
//! A merge follows the lineage-edge convention: the live **survivor** points at
//! the soft-marked **loser** via `(survivor)-[:MERGED_FROM]->(loser)`. The loser
//! is soft-marked with `retired_at`, so the auto-applied `retired_at IS NULL`
//! filter hides it from default search, ranking, and consensus for free — no
//! per-consumer change. Chain transitivity is free: the edge points at the
//! immediate predecessor, so a prior `(loser)-[:MERGED_FROM]->(older)` stays in
//! place and yields a walkable `survivor -> loser -> older` chain.
//!
//! The loser's `MENTIONS` (fact -> entity) and `RELATES_TO` (entity -> entity)
//! edges are re-anchored onto the survivor so traversal from live nodes does not
//! dead-end at the retired loser. Re-anchoring dedups against edges the survivor
//! already holds, and drops edges that would become self-loops on the survivor:
//! a `RELATES_TO` between loser and survivor is vacuous once the endpoints
//! collapse (e.g. "Postgres depends on Postgres"), so no queryable fact is lost
//! by dropping it. `MENTIONS` is fact -> entity and only its target end is
//! rewritten, so it can never become a self-loop.
//!
//! Survivor selection is deterministic: the most-referenced node (inbound
//! `MENTIONS` count) survives, ties broken by lexically smaller `canonical_id`,
//! so the outcome is reproducible across runs and independent of argument order.
//! Invalid arguments (self-merge, missing or retired endpoint) surface as a loud
//! error rather than a silent no-op, biasing toward under-merge.

use std::collections::HashMap;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::Value;

use elastane_core::Layer;

use crate::{Error, LayerStack, Result};

/// Edge type linking a live survivor to the soft-marked node it absorbed.
/// Reads naturally in the live -> retired direction.
pub const MERGED_FROM_EDGE_TYPE: &str = "MERGED_FROM";

/// Edge property carrying the millisecond epoch timestamp of the merge.
pub const EDGE_PROP_MERGED_AT: &str = "merged_at";

const MENTIONS_EDGE_TYPE: &str = "MENTIONS";
const RELATES_TO_EDGE_TYPE: &str = "RELATES_TO";
const RELATION_TYPE_PROP: &str = "relation_type";

/// Summary of one [`merge_entities`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    pub survivor_canonical_id: String,
    pub loser_canonical_id: String,
    /// `MENTIONS` edges moved from the loser onto the survivor (deduped).
    pub mentions_reanchored: u64,
    /// `RELATES_TO` edges moved from the loser onto the survivor (deduped,
    /// excluding dropped self-loops).
    pub relations_reanchored: u64,
    /// `RELATES_TO` edges dropped because re-anchoring would produce a
    /// survivor self-loop.
    pub self_loops_dropped: u64,
}

/// Merges the two live entity nodes identified by `cid_a` and `cid_b` in
/// `layer_id` into one.
///
/// Picks the survivor deterministically (most inbound `MENTIONS`, lexical
/// `canonical_id` tiebreak), re-anchors the loser's `MENTIONS`/`RELATES_TO`
/// edges onto the survivor (deduped; self-loops dropped), soft-marks the loser,
/// and records `(survivor)-[:MERGED_FROM]->(loser)`.
///
/// Returns a loud error when the two IDs are equal or when either endpoint is
/// missing or already retired, rather than silently no-op'ing.
pub fn merge_entities(
    stack: &LayerStack,
    layer_id: &str,
    cid_a: &str,
    cid_b: &str,
    actor: &str,
) -> Result<MergeOutcome> {
    if cid_a == cid_b {
        return Err(Error::InvalidMerge {
            reason: format!("cannot merge a node with itself: {cid_a}"),
        });
    }

    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    // Both endpoints must be live. `node_by_canonical_id` excludes retired
    // nodes, so a retired endpoint surfaces as "not found" here.
    for cid in [cid_a, cid_b] {
        if layer.node_by_canonical_id(cid)?.is_none() {
            return Err(Error::NodeNotFound {
                canonical_id: cid.to_owned(),
                layer_id: layer_id.to_owned(),
            });
        }
    }

    let a_refs = inbound_mentions_count(layer, cid_a)?;
    let b_refs = inbound_mentions_count(layer, cid_b)?;
    let (survivor, loser) = select_survivor(cid_a, a_refs, cid_b, b_refs);

    merge_with_survivor(stack, layer, layer_id, survivor, loser, actor)
}

/// Merges `loser` into the operator-chosen `survivor`, bypassing the deterministic
/// survivor selection [`merge_entities`] applies.
///
/// Used by the duplicate-review accept verdict, where the operator holds context
/// the reference-count heuristic does not and may pick the survivor explicitly.
/// Validation matches [`merge_entities`]: returns a loud error when the two IDs
/// are equal or when either endpoint is missing or already retired.
pub fn merge_entities_with_survivor(
    stack: &LayerStack,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<MergeOutcome> {
    if survivor == loser {
        return Err(Error::InvalidMerge {
            reason: format!("cannot merge a node with itself: {survivor}"),
        });
    }

    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    for cid in [survivor, loser] {
        if layer.node_by_canonical_id(cid)?.is_none() {
            return Err(Error::NodeNotFound {
                canonical_id: cid.to_owned(),
                layer_id: layer_id.to_owned(),
            });
        }
    }

    merge_with_survivor(stack, layer, layer_id, survivor, loser, actor)
}

/// Re-anchors the loser's edges onto `survivor`, soft-marks the loser, and records
/// `(survivor)-[:MERGED_FROM]->(loser)`. The survivor must already be chosen and
/// both endpoints validated live by the caller.
fn merge_with_survivor(
    stack: &LayerStack,
    layer: &dyn Layer,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<MergeOutcome> {
    // Re-anchor while the loser is still live; retire and link last so the
    // MERGED_FROM edge targets the already-retired predecessor.
    let mentions_reanchored = reanchor_mentions(stack, layer, layer_id, survivor, loser, actor)?;
    let (relations_reanchored, self_loops_dropped) =
        reanchor_relations(stack, layer, layer_id, survivor, loser, actor)?;

    stack.remove_node(layer_id, loser, actor)?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_millis() as i64;
    let mut props = HashMap::with_capacity(1);
    props.insert(EDGE_PROP_MERGED_AT.to_owned(), Value::Int64(now_ms));
    stack.insert_edge(layer_id, survivor, loser, MERGED_FROM_EDGE_TYPE, props, actor)?;

    Ok(MergeOutcome {
        survivor_canonical_id: survivor.to_owned(),
        loser_canonical_id: loser.to_owned(),
        mentions_reanchored,
        relations_reanchored,
        self_loops_dropped,
    })
}

/// Most-referenced survives; ties broken by lexically smaller `canonical_id`.
/// `a` and `b` are guaranteed distinct by the caller.
fn select_survivor<'a>(a: &'a str, a_refs: u64, b: &'a str, b_refs: u64) -> (&'a str, &'a str) {
    use std::cmp::Ordering;
    match a_refs.cmp(&b_refs) {
        Ordering::Greater => (a, b),
        Ordering::Less => (b, a),
        Ordering::Equal => {
            if a <= b {
                (a, b)
            } else {
                (b, a)
            }
        }
    }
}

/// Moves `(fact)-[:MENTIONS]->(loser)` edges onto the survivor, deduping against
/// facts that already mention the survivor. A `MENTIONS` edge cannot self-loop
/// (its source is a fact, never an entity), so only the target end is rewritten.
///
/// A retired fact has no live copy to record, so its edges go through the retired-source exemption of
/// `rewrite_retired_source_edge`, which the `_or_rewrite` calls reach.
fn reanchor_mentions(
    stack: &LayerStack,
    layer: &dyn Layer,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<u64> {
    let mut survivor_facts = inbound_mentions_sources(layer, survivor)?
        .into_iter()
        .collect::<HashSet<String>>();
    let mut moved = 0u64;
    for fact in inbound_mentions_sources(layer, loser)? {
        if !survivor_facts.contains(&fact) {
            stack.insert_edge_or_rewrite(layer_id, &fact, survivor, MENTIONS_EDGE_TYPE, HashMap::new(), actor)?;
            survivor_facts.insert(fact.clone());
        }
        stack.remove_edge_or_rewrite(layer_id, &fact, loser, MENTIONS_EDGE_TYPE, actor)?;
        moved += 1;
    }
    Ok(moved)
}

/// Moves the loser's `RELATES_TO` edges (both directions) onto the survivor.
/// Dedups against `(endpoint, relation_type)` the survivor already holds, drops
/// edges that would become survivor self-loops, and removes every `RELATES_TO`
/// edge touching the loser. Returns `(relations_reanchored, self_loops_dropped)`.
///
/// An edge whose source entity is retired goes through the retired-source exemption, as the mentions do.
fn reanchor_relations(
    stack: &LayerStack,
    layer: &dyn Layer,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<(u64, u64)> {
    let loser_out = outbound_relations(layer, loser)?;
    let loser_in = inbound_relations(layer, loser)?;

    let mut survivor_out = outbound_relations(layer, survivor)?
        .into_iter()
        .collect::<HashSet<(String, String)>>();
    let mut survivor_in = inbound_relations(layer, survivor)?
        .into_iter()
        .collect::<HashSet<(String, String)>>();

    let mut reanchored = 0u64;
    let mut self_loops = 0u64;

    // Outbound: (loser)-[:RELATES_TO {rt}]->(target).
    for (target, rt) in &loser_out {
        let new_target = if target == loser { survivor } else { target.as_str() };
        if new_target == survivor {
            self_loops += 1;
            continue;
        }
        let key = (new_target.to_owned(), rt.clone());
        if survivor_out.insert(key) {
            stack.insert_edge_or_rewrite(
                layer_id,
                survivor,
                new_target,
                RELATES_TO_EDGE_TYPE,
                relation_props(rt),
                actor,
            )?;
        }
        reanchored += 1;
    }

    // Inbound: (source)-[:RELATES_TO {rt}]->(loser). Skip source == loser: that
    // is the loser self-loop already counted via the outbound pass.
    for (source, rt) in &loser_in {
        if source == loser {
            continue;
        }
        if source == survivor {
            self_loops += 1;
            continue;
        }
        let key = (source.clone(), rt.clone());
        if survivor_in.insert(key) {
            stack.insert_edge_or_rewrite(
                layer_id,
                source,
                survivor,
                RELATES_TO_EDGE_TYPE,
                relation_props(rt),
                actor,
            )?;
        }
        reanchored += 1;
    }

    // Drop every RELATES_TO edge touching the loser. `remove_edge` removes all
    // edges of the type between the pair, so collapse to unique endpoint pairs.
    let mut removed: HashSet<(String, String)> = HashSet::new();
    for (target, _) in &loser_out {
        if removed.insert((loser.to_owned(), target.clone())) {
            stack.remove_edge_or_rewrite(layer_id, loser, target, RELATES_TO_EDGE_TYPE, actor)?;
        }
    }
    for (source, _) in &loser_in {
        if source == loser {
            continue;
        }
        if removed.insert((source.clone(), loser.to_owned())) {
            stack.remove_edge_or_rewrite(layer_id, source, loser, RELATES_TO_EDGE_TYPE, actor)?;
        }
    }

    Ok((reanchored, self_loops))
}

fn relation_props(relation_type: &str) -> HashMap<String, Value> {
    let mut props = HashMap::with_capacity(1);
    props.insert(RELATION_TYPE_PROP.to_owned(), Value::String(relation_type.into()));
    props
}

fn inbound_mentions_count(layer: &dyn Layer, cid: &str) -> Result<u64> {
    let result = layer.execute_query_with_params(
        "MATCH (s)-[:MENTIONS]->(n {canonical_id: $cid}) RETURN count(s)",
        cid_params(cid),
    )?;
    Ok(match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n as u64,
        _ => 0,
    })
}

fn inbound_mentions_sources(layer: &dyn Layer, cid: &str) -> Result<Vec<String>> {
    let result = layer.execute_query_with_params(
        "MATCH (s)-[:MENTIONS]->(n {canonical_id: $cid}) RETURN s.canonical_id",
        cid_params(cid),
    )?;
    Ok(collect_canonical_ids(&result))
}

fn outbound_relations(layer: &dyn Layer, cid: &str) -> Result<Vec<(String, String)>> {
    let result = layer.execute_query_with_params(
        "MATCH (n {canonical_id: $cid})-[r:RELATES_TO]->(t) RETURN t.canonical_id, properties(r)",
        cid_params(cid),
    )?;
    Ok(collect_relation_endpoints(&result))
}

fn inbound_relations(layer: &dyn Layer, cid: &str) -> Result<Vec<(String, String)>> {
    let result = layer.execute_query_with_params(
        "MATCH (s)-[r:RELATES_TO]->(n {canonical_id: $cid}) RETURN s.canonical_id, properties(r)",
        cid_params(cid),
    )?;
    Ok(collect_relation_endpoints(&result))
}

fn cid_params(cid: &str) -> HashMap<String, Value> {
    let mut params = HashMap::with_capacity(1);
    params.insert("cid".to_owned(), Value::String(cid.into()));
    params
}

fn collect_canonical_ids(result: &grafeo::QueryResult) -> Vec<String> {
    result
        .rows()
        .iter()
        .filter_map(|row| match row.first() {
            Some(Value::String(s)) => Some(s.to_string()),
            _ => None,
        })
        .collect()
}

/// Reads `(endpoint_canonical_id, relation_type)` pairs from a query returning
/// `(canonical_id, properties(r))`. A missing `relation_type` reads as the empty
/// string so endpoints without the property still re-anchor deterministically.
fn collect_relation_endpoints(result: &grafeo::QueryResult) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for row in result.rows() {
        let endpoint = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        let relation_type = match row.get(1) {
            Some(Value::Map(map)) => map
                .as_ref()
                .iter()
                .find(|(k, _)| k.to_string() == RELATION_TYPE_PROP)
                .and_then(|(_, v)| match v {
                    Value::String(s) => Some(s.to_string()),
                    _ => None,
                })
                .unwrap_or_default(),
            _ => String::new(),
        };
        out.push((endpoint, relation_type));
    }
    out
}
