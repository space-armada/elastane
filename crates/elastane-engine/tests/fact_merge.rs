//! Verifies the fact-merge primitive: fact-specific survivor selection
//! (subtree size, then earliest assertion, then lexical id), `MENTIONS`
//! re-anchoring with dedup, `PRODUCED_BY` staying on the retired loser,
//! soft-marking, and the `MERGED_FROM` lineage edge with chain transitivity.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::entity_merge::{EDGE_PROP_MERGED_AT, MERGED_FROM_EDGE_TYPE};
use elastane_engine::{LayerStack, merge_facts, merge_facts_with_survivor};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const ACTOR: &str = "test";

fn build_stack() -> LayerStack {
    // These tests check the merge's effect on the graph. They merge outside a transaction, so the stack is declared
    // unaudited.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

/// Inserts a `Memory` fact with a body and assertion timestamp.
fn insert_fact(stack: &LayerStack, cid: &str, body: &str, created_at: i64) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("created_at".to_owned(), Value::Int64(created_at));
    layer(stack).insert_node("Memory", props).unwrap();
}

fn insert_entity(stack: &LayerStack, cid: &str, name: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("entity_type".to_owned(), Value::String("Thing".into()));
    layer(stack).insert_node("Entity", props).unwrap();
}

fn insert_run(stack: &LayerStack, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    layer(stack).insert_node("IngestionRun", props).unwrap();
}

fn mention(stack: &LayerStack, fact: &str, entity: &str) {
    layer(stack)
        .insert_edge(fact, entity, "MENTIONS", HashMap::new())
        .unwrap();
}

fn produced_by(stack: &LayerStack, fact: &str, run: &str) {
    layer(stack)
        .insert_edge(fact, run, "PRODUCED_BY", HashMap::new())
        .unwrap();
}

/// Outgoing edges of `cid` as `(edge_type, target_cid)`, bypassing the retired
/// filter so lineage edges (which target retired nodes) are visible.
fn outgoing(stack: &LayerStack, cid: &str) -> Vec<(String, String)> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[r]->(t) RETURN type(r), t.canonical_id",
            params,
        )
        .unwrap();
    let mut edges: Vec<(String, String)> = result
        .rows()
        .iter()
        .filter_map(|row| match (row.first(), row.get(1)) {
            (Some(Value::String(ty)), Some(Value::String(t))) => Some((ty.to_string(), t.to_string())),
            _ => None,
        })
        .collect();
    edges.sort();
    edges
}

fn edges_of_type(stack: &LayerStack, cid: &str, edge_type: &str) -> Vec<String> {
    outgoing(stack, cid)
        .into_iter()
        .filter(|(ty, _)| ty == edge_type)
        .map(|(_, t)| t)
        .collect()
}

/// Raw `retired_at` value of `cid` (bypasses the retired filter).
fn retired_at(stack: &LayerStack, cid: &str) -> Value {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.retired_at", params)
        .unwrap();
    result
        .rows()
        .first()
        .and_then(|row| row.first())
        .cloned()
        .unwrap_or(Value::Null)
}

fn is_live(stack: &LayerStack, cid: &str) -> bool {
    layer(stack).node_by_canonical_id(cid).unwrap().is_some()
}

/// Reads the `merged_at` property of the `(from)-[:MERGED_FROM]->(to)` edge.
fn merged_at(stack: &LayerStack, from: &str, to: &str) -> Option<i64> {
    let mut params = HashMap::new();
    params.insert("from".to_owned(), Value::String(from.into()));
    params.insert("to".to_owned(), Value::String(to.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (a {canonical_id: $from})-[r:MERGED_FROM]->(b {canonical_id: $to}) RETURN properties(r)",
            params,
        )
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Map(map)) => map
            .as_ref()
            .iter()
            .find(|(k, _)| k.to_string() == EDGE_PROP_MERGED_AT)
            .and_then(|(_, v)| match v {
                Value::Int64(n) => Some(*n),
                _ => None,
            }),
        _ => None,
    }
}

// ── Soft-mark + lineage edge ─────────────────────────────────

#[test]
fn merge_soft_marks_loser_and_records_lineage_edge() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "postgres uses mvcc", 100);
    insert_fact(&stack, "fact:b", "postgres handles concurrency with mvcc", 200);

    // Equal subtrees; fact:a asserted earlier, so it survives.
    let outcome = merge_facts(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();
    assert_eq!(outcome.survivor_canonical_id, "fact:a");
    assert_eq!(outcome.loser_canonical_id, "fact:b");

    assert!(is_live(&stack, "fact:a"));
    assert!(!is_live(&stack, "fact:b"));
    assert!(matches!(retired_at(&stack, "fact:b"), Value::Int64(_)));

    assert_eq!(
        edges_of_type(&stack, "fact:a", MERGED_FROM_EDGE_TYPE),
        vec!["fact:b".to_owned()],
        "survivor records a MERGED_FROM edge to the retired loser"
    );
    assert!(
        merged_at(&stack, "fact:a", "fact:b").is_some(),
        "the lineage edge carries a merged_at timestamp"
    );
}

// ── MENTIONS re-anchor with dedup ────────────────────────────

#[test]
fn merge_reanchors_mentions_and_dedups() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100);
    insert_fact(&stack, "fact:b", "claim b", 200);
    insert_entity(&stack, "entity:shared", "Shared");
    insert_entity(&stack, "entity:only_b", "OnlyB");
    // Survivor (fact:a) already mentions the shared entity; loser mentions the
    // shared one plus a unique one.
    mention(&stack, "fact:a", "entity:shared");
    mention(&stack, "fact:b", "entity:shared");
    mention(&stack, "fact:b", "entity:only_b");

    let outcome = merge_facts(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();
    assert_eq!(outcome.survivor_canonical_id, "fact:a");
    assert_eq!(outcome.mentions_reanchored, 2, "both loser mentions are processed");

    let mut survivor_mentions = edges_of_type(&stack, "fact:a", "MENTIONS");
    survivor_mentions.sort();
    assert_eq!(
        survivor_mentions,
        vec!["entity:only_b".to_owned(), "entity:shared".to_owned()],
        "the unique mention moves over; the shared one dedups (no duplicate edge)"
    );
    assert!(
        edges_of_type(&stack, "fact:b", "MENTIONS").is_empty(),
        "the loser keeps no MENTIONS edges"
    );
}

// ── PRODUCED_BY stays on the retired loser ───────────────────

#[test]
fn merge_leaves_produced_by_on_the_retired_loser() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100);
    insert_fact(&stack, "fact:b", "claim b", 200);
    insert_run(&stack, "run:1");
    insert_run(&stack, "run:2");
    produced_by(&stack, "fact:a", "run:1");
    produced_by(&stack, "fact:b", "run:2");

    merge_facts(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();

    assert_eq!(
        edges_of_type(&stack, "fact:a", "PRODUCED_BY"),
        vec!["run:1".to_owned()],
        "survivor keeps only its own provenance run; the loser's is not re-anchored"
    );
    assert_eq!(
        edges_of_type(&stack, "fact:b", "PRODUCED_BY"),
        vec!["run:2".to_owned()],
        "the retired loser keeps its provenance link for chain-walked provenance"
    );
}

// ── Chain transitivity ───────────────────────────────────────

#[test]
fn merge_chains_transitively_across_re_merges() {
    let stack = build_stack();
    insert_fact(&stack, "fact:old", "older claim", 100);
    insert_fact(&stack, "fact:mid", "middle claim", 200);
    insert_fact(&stack, "fact:new", "newest claim", 300);

    // Force the chain new -> mid -> old via explicit survivors.
    merge_facts_with_survivor(&stack, LAYER, "fact:mid", "fact:old", ACTOR).unwrap();
    merge_facts_with_survivor(&stack, LAYER, "fact:new", "fact:mid", ACTOR).unwrap();

    assert_eq!(
        edges_of_type(&stack, "fact:new", MERGED_FROM_EDGE_TYPE),
        vec!["fact:mid".to_owned()],
        "the live survivor points at the immediate predecessor"
    );
    assert_eq!(
        edges_of_type(&stack, "fact:mid", MERGED_FROM_EDGE_TYPE),
        vec!["fact:old".to_owned()],
        "the intermediate node keeps its own MERGED_FROM edge, forming a chain not a star"
    );
    assert!(is_live(&stack, "fact:new"));
    assert!(!is_live(&stack, "fact:mid"));
    assert!(!is_live(&stack, "fact:old"));
}

// ── Survivor selection ───────────────────────────────────────

#[test]
fn survivor_selection_prefers_larger_subtree() {
    // fact:zzz has already absorbed one fact (subtree size 1); fact:b is fresh
    // (size 0) and is both lexically smaller AND asserted earlier — yet the
    // larger subtree still wins, regardless of argument order.
    for (first, second) in [("fact:zzz", "fact:b"), ("fact:b", "fact:zzz")] {
        let stack = build_stack();
        insert_fact(&stack, "fact:zzz", "established claim", 999);
        insert_fact(&stack, "fact:absorbed", "absorbed claim", 999);
        insert_fact(&stack, "fact:b", "fresh claim", 1);
        merge_facts_with_survivor(&stack, LAYER, "fact:zzz", "fact:absorbed", ACTOR).unwrap();

        let outcome = merge_facts(&stack, LAYER, first, second, ACTOR).unwrap();
        assert_eq!(
            outcome.survivor_canonical_id, "fact:zzz",
            "the more-reinforced fact survives despite a smaller cid and earlier timestamp"
        );
    }
}

#[test]
fn survivor_selection_breaks_subtree_tie_by_earliest_assertion() {
    // Equal subtrees (both fresh). fact:late is lexically smaller but asserted
    // later, so the earlier assertion wins over the lexical tiebreak.
    for (first, second) in [("fact:early", "fact:late"), ("fact:late", "fact:early")] {
        let stack = build_stack();
        insert_fact(&stack, "fact:early", "earlier claim", 100);
        insert_fact(&stack, "fact:late", "later claim", 200);
        let outcome = merge_facts(&stack, LAYER, first, second, ACTOR).unwrap();
        assert_eq!(
            outcome.survivor_canonical_id, "fact:early",
            "earliest assertion survives on a subtree tie, regardless of argument order"
        );
    }
}

#[test]
fn survivor_selection_breaks_remaining_tie_by_lexical_id() {
    // Equal subtrees and equal assertion time → lexically smaller id survives.
    for (first, second) in [("fact:aaa", "fact:zzz"), ("fact:zzz", "fact:aaa")] {
        let stack = build_stack();
        insert_fact(&stack, "fact:aaa", "claim", 100);
        insert_fact(&stack, "fact:zzz", "claim too", 100);
        let outcome = merge_facts(&stack, LAYER, first, second, ACTOR).unwrap();
        assert_eq!(
            outcome.survivor_canonical_id, "fact:aaa",
            "lexical-min survives on a full tie, regardless of argument order"
        );
    }
}

// ── Loud errors ──────────────────────────────────────────────

#[test]
fn merge_rejects_self_merge() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim", 100);
    let err = merge_facts(&stack, LAYER, "fact:a", "fact:a", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::InvalidMerge { .. })));
}

#[test]
fn merge_rejects_missing_endpoint() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim", 100);
    let err = merge_facts(&stack, LAYER, "fact:a", "fact:missing", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::NodeNotFound { .. })));
}

#[test]
fn merge_rejects_already_retired_endpoint() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100);
    insert_fact(&stack, "fact:b", "claim b", 200);
    stack.remove_node(LAYER, "fact:b", ACTOR).unwrap();
    let err = merge_facts(&stack, LAYER, "fact:a", "fact:b", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::NodeNotFound { .. })));
}

// ── Inertness ────────────────────────────────────────────────

#[test]
fn retired_loser_drops_out_of_default_search() {
    fn seed(stack: &LayerStack) {
        insert_fact(stack, "fact:1", "rust enforces ownership", 100);
        insert_fact(stack, "fact:2", "rust enforces ownership rules", 200);
        let l = layer(stack);
        for (cid, emb) in [("fact:1", [1.0f32, 0.0, 0.0]), ("fact:2", [0.9, 0.1, 0.0])] {
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), Value::String(cid.into()));
            params.insert("emb".to_owned(), Value::from(&emb[..]));
            l.execute_query_with_params("MATCH (n {canonical_id: $cid}) SET n.embedding = $emb", params)
                .unwrap();
        }
        l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
            .unwrap();
        l.create_text_index("Memory", "body").unwrap();
    }

    let stack = build_stack();
    seed(&stack);
    let outcome = merge_facts(&stack, LAYER, "fact:1", "fact:2", ACTOR).unwrap();
    let loser = outcome.loser_canonical_id.clone();

    let hits = stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();
    let hit_ids: Vec<Option<String>> = hits.iter().map(|h| h.canonical_id.clone()).collect();
    assert!(
        !hit_ids.contains(&Some(loser.clone())),
        "the retired merge-loser is hidden from default search by the retired filter"
    );
    assert!(
        hit_ids.contains(&Some(outcome.survivor_canonical_id.clone())),
        "the survivor remains searchable"
    );
}
