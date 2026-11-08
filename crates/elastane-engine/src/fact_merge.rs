//! Fact-merge mechanics: collapse two co-referent `Memory` fact nodes into one.
//!
//! The exact resolution tier collapses identical keys on insert (the duplicate
//! is never minted), so it never needs this. This is the primitive the batch
//! semantic dedup sweep reuses once the verifier confirms two distinct facts
//! assert the same claim.
//!
//! A merge follows the lineage-edge convention: the live **survivor** points at
//! the soft-marked **loser** via `(survivor)-[:MERGED_FROM]->(loser)`, reusing the
//! same `MERGED_FROM` edge type entities use (the two node labels keep the chains
//! disjoint). The loser is soft-marked with `retired_at`, so the auto-applied
//! `retired_at IS NULL` filter hides it from default search, ranking, and
//! consensus for free. Chain transitivity is free: the edge points at the
//! immediate predecessor, so a prior `(loser)-[:MERGED_FROM]->(older)` stays in
//! place and yields a walkable `survivor -> loser -> older` chain.
//!
//! The loser's `MENTIONS` (fact -> entity) edges are re-anchored onto the survivor
//! so traversal from a live entity back to its facts does not dead-end at the
//! retired loser. Re-anchoring dedups against entities the survivor already
//! mentions. A `MENTIONS` edge cannot self-loop: its target is an `Entity`, never
//! the fact. The loser's `PRODUCED_BY` (fact -> run) edge is deliberately **not**
//! re-anchored — it is the loser's own provenance and stays on the retired node so
//! a derived reinforcement provenance can walk the chain and read each retired
//! member's source run. It is already inert under default queries.
//!
//! Survivor selection is deterministic and fact-specific: the survivor's `body`
//! becomes the canonical statement, so the **most-reinforced** member (the largest
//! existing `MERGED_FROM` subtree) survives, keeping an established canonical
//! sticky across re-merges. Ties break by **earliest assertion** (`created_at`),
//! then by lexically smaller `canonical_id`. The canonical statement is always a
//! real asserted fact (verbatim survivor text); no synthesis. Invalid arguments
//! (self-merge, missing or retired endpoint) surface as a loud error rather than a
//! silent no-op, biasing toward under-merge.

use std::collections::HashMap;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::Value;

use elastane_core::Layer;

use crate::entity_merge::{EDGE_PROP_MERGED_AT, MERGED_FROM_EDGE_TYPE};
use crate::{Error, LayerStack, Result};

const MENTIONS_EDGE_TYPE: &str = "MENTIONS";

/// Summary of one [`merge_facts`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMergeOutcome {
    pub survivor_canonical_id: String,
    pub loser_canonical_id: String,
    /// `MENTIONS` edges moved from the loser onto the survivor (deduped).
    pub mentions_reanchored: u64,
}

/// Merges the two live fact nodes identified by `cid_a` and `cid_b` in `layer_id`
/// into one.
///
/// Picks the survivor deterministically (largest `MERGED_FROM` subtree, then
/// earliest `created_at`, then lexical `canonical_id`), re-anchors the loser's
/// `MENTIONS` edges onto the survivor (deduped), soft-marks the loser, and records
/// `(survivor)-[:MERGED_FROM]->(loser)`.
///
/// Returns a loud error when the two IDs are equal or when either endpoint is
/// missing or already retired, rather than silently no-op'ing.
pub fn merge_facts(
    stack: &LayerStack,
    layer_id: &str,
    cid_a: &str,
    cid_b: &str,
    actor: &str,
) -> Result<FactMergeOutcome> {
    if cid_a == cid_b {
        return Err(Error::InvalidMerge {
            reason: format!("cannot merge a fact with itself: {cid_a}"),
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

    let (survivor, loser) = select_fact_survivor(layer, cid_a, cid_b)?;

    merge_with_survivor(stack, layer, layer_id, survivor, loser, actor)
}

/// Merges `loser` into the caller-chosen `survivor`, bypassing the deterministic
/// survivor selection [`merge_facts`] applies.
///
/// Parity with the entity primitive: lets a future fact accept-verdict pick the
/// survivor explicitly. Validation matches [`merge_facts`]: returns a loud error
/// when the two IDs are equal or when either endpoint is missing or already
/// retired.
pub fn merge_facts_with_survivor(
    stack: &LayerStack,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<FactMergeOutcome> {
    if survivor == loser {
        return Err(Error::InvalidMerge {
            reason: format!("cannot merge a fact with itself: {survivor}"),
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

/// Re-anchors the loser's `MENTIONS` onto `survivor`, soft-marks the loser, and
/// records `(survivor)-[:MERGED_FROM]->(loser)`. The survivor must already be
/// chosen and both endpoints validated live by the caller.
fn merge_with_survivor(
    stack: &LayerStack,
    layer: &dyn Layer,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<FactMergeOutcome> {
    // Re-anchor while the loser is still live; retire and link last so the
    // MERGED_FROM edge targets the already-retired predecessor.
    let mentions_reanchored = reanchor_mentions(stack, layer, layer_id, survivor, loser, actor)?;

    stack.remove_node(layer_id, loser, actor)?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_millis() as i64;
    let mut props = HashMap::with_capacity(1);
    props.insert(EDGE_PROP_MERGED_AT.to_owned(), Value::Int64(now_ms));
    stack.insert_edge(layer_id, survivor, loser, MERGED_FROM_EDGE_TYPE, props, actor)?;

    Ok(FactMergeOutcome {
        survivor_canonical_id: survivor.to_owned(),
        loser_canonical_id: loser.to_owned(),
        mentions_reanchored,
    })
}

/// Most-reinforced survives (largest `MERGED_FROM` subtree); ties broken by
/// earliest `created_at`, then by lexically smaller `canonical_id`. `a` and `b`
/// are guaranteed distinct and live by the caller.
fn select_fact_survivor<'a>(layer: &dyn Layer, a: &'a str, b: &'a str) -> Result<(&'a str, &'a str)> {
    use std::cmp::Ordering;

    let a_subtree = merged_from_subtree_size(layer, a)?;
    let b_subtree = merged_from_subtree_size(layer, b)?;
    let order = a_subtree.cmp(&b_subtree).reverse().then_with(|| {
        // No timestamp sorts last (i64::MAX), never beating a real assertion time.
        let a_ts = fact_created_at(layer, a).unwrap_or(i64::MAX);
        let b_ts = fact_created_at(layer, b).unwrap_or(i64::MAX);
        a_ts.cmp(&b_ts).then_with(|| a.cmp(b))
    });

    Ok(match order {
        Ordering::Greater => (b, a),
        _ => (a, b),
    })
}

/// Moves `(loser)-[:MENTIONS]->(entity)` edges onto the survivor, deduping against
/// entities the survivor already mentions. A `MENTIONS` edge cannot self-loop (its
/// target is an entity, never the fact), so only the source end is rewritten.
fn reanchor_mentions(
    stack: &LayerStack,
    layer: &dyn Layer,
    layer_id: &str,
    survivor: &str,
    loser: &str,
    actor: &str,
) -> Result<u64> {
    let mut survivor_entities = outbound_mentions_targets(layer, survivor)?
        .into_iter()
        .collect::<HashSet<String>>();
    let mut moved = 0u64;
    for entity in outbound_mentions_targets(layer, loser)? {
        if !survivor_entities.contains(&entity) {
            stack.insert_edge_or_rewrite(layer_id, survivor, &entity, MENTIONS_EDGE_TYPE, HashMap::new(), actor)?;
            survivor_entities.insert(entity.clone());
        }
        stack.remove_edge_or_rewrite(layer_id, loser, &entity, MENTIONS_EDGE_TYPE, actor)?;
        moved += 1;
    }
    Ok(moved)
}

/// Counts the nodes reachable from `cid` by walking outbound `MERGED_FROM` edges,
/// i.e. the size of the merge subtree the node already roots, excluding `cid`
/// itself. The full chain (including `cid`) is one larger.
fn merged_from_subtree_size(layer: &dyn Layer, cid: &str) -> Result<u64> {
    Ok(merged_from_chain(layer, cid)?.len() as u64 - 1)
}

/// Walks the `MERGED_FROM` chain rooted at `cid` and returns every member's
/// `canonical_id`, **including `cid` itself**, in BFS order. Walks the raw query
/// path (no auto retired filter) so retired chain members are reached — the
/// derived reinforcement count and provenance read this directly.
pub(crate) fn merged_from_chain(layer: &dyn Layer, cid: &str) -> Result<Vec<String>> {
    let mut visited: HashSet<String> = HashSet::new();
    let mut chain: Vec<String> = Vec::new();
    let mut queue: Vec<String> = vec![cid.to_owned()];
    visited.insert(cid.to_owned());
    while let Some(node) = queue.pop() {
        for child in outbound_merged_from_targets(layer, &node)? {
            if visited.insert(child.clone()) {
                chain.push(child.clone());
                queue.push(child);
            }
        }
    }
    let mut all = Vec::with_capacity(chain.len() + 1);
    all.push(cid.to_owned());
    all.extend(chain);
    Ok(all)
}

fn outbound_mentions_targets(layer: &dyn Layer, cid: &str) -> Result<Vec<String>> {
    let result = layer.execute_query_with_params(
        "MATCH (n {canonical_id: $cid})-[:MENTIONS]->(t) RETURN t.canonical_id",
        cid_params(cid),
    )?;
    Ok(collect_canonical_ids(&result))
}

fn outbound_merged_from_targets(layer: &dyn Layer, cid: &str) -> Result<Vec<String>> {
    let result = layer.execute_query_with_params(
        "MATCH (n {canonical_id: $cid})-[:MERGED_FROM]->(t) RETURN t.canonical_id",
        cid_params(cid),
    )?;
    Ok(collect_canonical_ids(&result))
}

/// Reads the `created_at` millisecond epoch of a fact, bypassing the retired
/// filter so a retired node's assertion time is still readable.
fn fact_created_at(layer: &dyn Layer, cid: &str) -> Option<i64> {
    let result = layer
        .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.created_at", cid_params(cid))
        .ok()?;
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(ts)) => Some(*ts),
        _ => None,
    }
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
