//! Verifies the entity-merge primitive: deterministic survivor selection, edge
//! re-anchoring with dedup and self-loop drop, soft-marking, and the
//! `MERGED_FROM` lineage edge with chain transitivity.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::entity_merge::{EDGE_PROP_MERGED_AT, MERGED_FROM_EDGE_TYPE};
use elastane_engine::{LayerStack, merge_entities};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const ACTOR: &str = "test";

fn build_stack() -> LayerStack {
    // These tests check the merge's effect on the graph. They merge outside a transaction, so the stack is declared
    // unaudited. The merge's audit entries are covered where a transaction wraps the merge.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn insert_entity(stack: &LayerStack, cid: &str, name: &str, entity_type: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("entity_type".to_owned(), Value::String(entity_type.into()));
    layer(stack).insert_node("Entity", props).unwrap();
}

fn insert_fact(stack: &LayerStack, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(cid.into()));
    layer(stack).insert_node("Memory", props).unwrap();
}

fn mention(stack: &LayerStack, fact: &str, entity: &str) {
    layer(stack)
        .insert_edge(fact, entity, "MENTIONS", HashMap::new())
        .unwrap();
}

fn relate(stack: &LayerStack, from: &str, to: &str, relation_type: &str) {
    let mut props = HashMap::new();
    props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
    layer(stack).insert_edge(from, to, "RELATES_TO", props).unwrap();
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

/// Inbound edges of `cid` as `(edge_type, source_cid)`, bypassing the retired
/// filter.
fn incoming(stack: &LayerStack, cid: &str) -> Vec<(String, String)> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (s)-[r]->(n {canonical_id: $cid}) RETURN type(r), s.canonical_id",
            params,
        )
        .unwrap();
    let mut edges: Vec<(String, String)> = result
        .rows()
        .iter()
        .filter_map(|row| match (row.first(), row.get(1)) {
            (Some(Value::String(ty)), Some(Value::String(s))) => Some((ty.to_string(), s.to_string())),
            _ => None,
        })
        .collect();
    edges.sort();
    edges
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

// ── Soft-mark + lineage edge ─────────────────────────────────

#[test]
fn merge_soft_marks_loser_and_records_lineage_edge() {
    let stack = build_stack();
    insert_entity(&stack, "entity:a", "A", "Thing");
    insert_entity(&stack, "entity:b", "B", "Thing");
    insert_fact(&stack, "fact:1");
    mention(&stack, "fact:1", "entity:a"); // a: 1 ref, b: 0 → a survives

    let outcome = merge_entities(&stack, LAYER, "entity:a", "entity:b", ACTOR).unwrap();
    assert_eq!(outcome.survivor_canonical_id, "entity:a");
    assert_eq!(outcome.loser_canonical_id, "entity:b");

    assert!(is_live(&stack, "entity:a"), "survivor stays live");
    assert!(!is_live(&stack, "entity:b"), "loser is hidden by the retired filter");
    assert!(
        matches!(retired_at(&stack, "entity:b"), Value::Int64(_)),
        "loser carries a retired_at timestamp"
    );

    assert_eq!(
        outgoing(&stack, "entity:a"),
        vec![(MERGED_FROM_EDGE_TYPE.to_owned(), "entity:b".to_owned())],
        "survivor holds exactly one MERGED_FROM edge to the loser"
    );

    // The edge carries merged_at.
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String("entity:a".into()));
    let props = layer(&stack)
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[r:MERGED_FROM]->(t) RETURN properties(r)",
            params,
        )
        .unwrap();
    let has_merged_at = matches!(
        props.rows().first().and_then(|row| row.first()),
        Some(Value::Map(map)) if map.as_ref().iter().any(|(k, _)| k.to_string() == EDGE_PROP_MERGED_AT)
    );
    assert!(has_merged_at, "MERGED_FROM edge carries a merged_at property");
}

// ── MENTIONS re-anchor + dedup ───────────────────────────────

#[test]
fn merge_reanchors_mentions_with_dedup() {
    let stack = build_stack();
    insert_entity(&stack, "entity:s", "S", "Thing");
    insert_entity(&stack, "entity:l", "L", "Thing");
    for f in ["fact:1", "fact:2", "fact:3", "fact:4"] {
        insert_fact(&stack, f);
    }
    // s: 3 refs → survivor; l: 2 refs (one shared, one unique).
    mention(&stack, "fact:1", "entity:s");
    mention(&stack, "fact:2", "entity:s");
    mention(&stack, "fact:3", "entity:s");
    mention(&stack, "fact:2", "entity:l"); // shared with survivor
    mention(&stack, "fact:4", "entity:l"); // unique to loser

    let outcome = merge_entities(&stack, LAYER, "entity:s", "entity:l", ACTOR).unwrap();
    assert_eq!(outcome.survivor_canonical_id, "entity:s");
    assert_eq!(
        outcome.mentions_reanchored, 2,
        "both loser mentions are moved (one deduped)"
    );

    let mut survivor_mentions: Vec<String> = incoming(&stack, "entity:s")
        .into_iter()
        .filter(|(ty, _)| ty == "MENTIONS")
        .map(|(_, s)| s)
        .collect();
    survivor_mentions.sort();
    assert_eq!(
        survivor_mentions,
        vec!["fact:1", "fact:2", "fact:3", "fact:4"],
        "survivor mentioned by every fact exactly once (fact:2 deduped)"
    );
    assert!(
        incoming(&stack, "entity:l").iter().all(|(ty, _)| ty != "MENTIONS"),
        "loser holds no MENTIONS edges after re-anchoring"
    );
}

// ── RELATES_TO re-anchor, both directions + dedup ────────────

#[test]
fn merge_reanchors_relations_both_directions_with_dedup() {
    let stack = build_stack();
    for (cid, name) in [
        ("entity:s", "S"),
        ("entity:l", "L"),
        ("entity:x", "X"),
        ("entity:y", "Y"),
    ] {
        insert_entity(&stack, cid, name, "Thing");
    }
    insert_fact(&stack, "fact:1");
    insert_fact(&stack, "fact:2");
    mention(&stack, "fact:1", "entity:s");
    mention(&stack, "fact:2", "entity:s"); // s: 2 refs → survivor; l: 0

    relate(&stack, "entity:s", "entity:x", "r1"); // survivor already holds (x, r1)
    relate(&stack, "entity:l", "entity:x", "r1"); // duplicate of survivor's → deduped
    relate(&stack, "entity:l", "entity:y", "r2"); // outbound, moves to survivor
    relate(&stack, "entity:x", "entity:l", "r3"); // inbound, moves to survivor

    let outcome = merge_entities(&stack, LAYER, "entity:s", "entity:l", ACTOR).unwrap();
    assert_eq!(outcome.survivor_canonical_id, "entity:s");
    assert_eq!(outcome.self_loops_dropped, 0);
    assert_eq!(
        outcome.relations_reanchored, 3,
        "two outbound (one deduped) + one inbound counted as re-anchored"
    );

    let survivor_out: Vec<(String, String)> = outgoing(&stack, "entity:s")
        .into_iter()
        .filter(|(ty, _)| ty == "RELATES_TO")
        .collect();
    assert_eq!(
        survivor_out,
        vec![
            ("RELATES_TO".to_owned(), "entity:x".to_owned()),
            ("RELATES_TO".to_owned(), "entity:y".to_owned()),
        ],
        "survivor outbound: (x) deduped to one, (y) moved"
    );
    let survivor_in: Vec<(String, String)> = incoming(&stack, "entity:s")
        .into_iter()
        .filter(|(ty, _)| ty == "RELATES_TO")
        .collect();
    assert_eq!(
        survivor_in,
        vec![("RELATES_TO".to_owned(), "entity:x".to_owned())],
        "survivor inbound RELATES_TO from x moved off the loser"
    );

    // The loser holds no RELATES_TO edges in either direction.
    assert!(outgoing(&stack, "entity:l").iter().all(|(ty, _)| ty != "RELATES_TO"));
    assert!(incoming(&stack, "entity:l").iter().all(|(ty, _)| ty != "RELATES_TO"));

    // relation_type is preserved on the moved (y) edge.
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String("entity:y".into()));
    let props = layer(&stack)
        .execute_query_with_params(
            "MATCH (s {canonical_id: 'entity:s'})-[r:RELATES_TO]->(n {canonical_id: $cid}) RETURN properties(r)",
            params,
        )
        .unwrap();
    let rt_preserved = matches!(
        props.rows().first().and_then(|row| row.first()),
        Some(Value::Map(map)) if map.as_ref().iter().any(|(k, v)| {
            k.to_string() == "relation_type" && matches!(v, Value::String(s) if s.to_string() == "r2")
        })
    );
    assert!(rt_preserved, "relation_type r2 preserved on the moved edge");
}

// ── Self-loop drop ───────────────────────────────────────────

#[test]
fn merge_drops_relations_that_would_become_self_loops() {
    let stack = build_stack();
    insert_entity(&stack, "entity:s", "S", "Thing");
    insert_entity(&stack, "entity:l", "L", "Thing");
    insert_fact(&stack, "fact:1");
    mention(&stack, "fact:1", "entity:s"); // s survives

    relate(&stack, "entity:l", "entity:s", "r1"); // outbound loser→survivor
    relate(&stack, "entity:s", "entity:l", "r2"); // inbound survivor→loser

    let outcome = merge_entities(&stack, LAYER, "entity:s", "entity:l", ACTOR).unwrap();
    assert_eq!(outcome.self_loops_dropped, 2);
    assert_eq!(outcome.relations_reanchored, 0);

    let self_loops = outgoing(&stack, "entity:s")
        .into_iter()
        .filter(|(ty, t)| ty == "RELATES_TO" && t == "entity:s")
        .count();
    assert_eq!(self_loops, 0, "survivor holds no RELATES_TO self-loop");
}

// ── Chain transitivity ───────────────────────────────────────

#[test]
fn merge_chains_transitively_across_re_merges() {
    let stack = build_stack();
    insert_entity(&stack, "entity:x", "X", "Thing");
    insert_entity(&stack, "entity:y", "Y", "Thing");
    insert_entity(&stack, "entity:z", "Z", "Thing");
    for f in ["fact:1", "fact:2", "fact:3"] {
        insert_fact(&stack, f);
    }
    // x: 1 ref, y: 0 → x survives merge 1.
    mention(&stack, "fact:1", "entity:x");
    // z: 2 refs, more than x's 1 → z survives merge 2.
    mention(&stack, "fact:2", "entity:z");
    mention(&stack, "fact:3", "entity:z");

    let m1 = merge_entities(&stack, LAYER, "entity:x", "entity:y", ACTOR).unwrap();
    assert_eq!(m1.survivor_canonical_id, "entity:x");
    let m2 = merge_entities(&stack, LAYER, "entity:z", "entity:x", ACTOR).unwrap();
    assert_eq!(m2.survivor_canonical_id, "entity:z");

    // Walk the chain z → x → y, bypassing the retired filter.
    let z_out: Vec<(String, String)> = outgoing(&stack, "entity:z")
        .into_iter()
        .filter(|(ty, _)| ty == MERGED_FROM_EDGE_TYPE)
        .collect();
    assert_eq!(z_out, vec![(MERGED_FROM_EDGE_TYPE.to_owned(), "entity:x".to_owned())]);
    let x_out: Vec<(String, String)> = outgoing(&stack, "entity:x")
        .into_iter()
        .filter(|(ty, _)| ty == MERGED_FROM_EDGE_TYPE)
        .collect();
    assert_eq!(
        x_out,
        vec![(MERGED_FROM_EDGE_TYPE.to_owned(), "entity:y".to_owned())],
        "the intermediate node keeps its own MERGED_FROM edge, forming a chain not a star"
    );
    assert!(is_live(&stack, "entity:z"));
    assert!(!is_live(&stack, "entity:x"));
    assert!(!is_live(&stack, "entity:y"));
}

// ── Deterministic survivor selection ─────────────────────────

#[test]
fn survivor_selection_is_deterministic_and_order_independent() {
    // Equal mentions (both zero) → lexically smaller canonical_id survives.
    for (first, second) in [("entity:aaa", "entity:zzz"), ("entity:zzz", "entity:aaa")] {
        let stack = build_stack();
        insert_entity(&stack, "entity:aaa", "A", "Thing");
        insert_entity(&stack, "entity:zzz", "Z", "Thing");
        let outcome = merge_entities(&stack, LAYER, first, second, ACTOR).unwrap();
        assert_eq!(
            outcome.survivor_canonical_id, "entity:aaa",
            "lexical-min survives on a tie, regardless of argument order"
        );
    }

    // Unequal mentions → most-referenced survives, regardless of order or cid.
    for (first, second) in [("entity:aaa", "entity:zzz"), ("entity:zzz", "entity:aaa")] {
        let stack = build_stack();
        insert_entity(&stack, "entity:aaa", "A", "Thing");
        insert_entity(&stack, "entity:zzz", "Z", "Thing");
        insert_fact(&stack, "fact:1");
        mention(&stack, "fact:1", "entity:zzz"); // zzz has more refs
        let outcome = merge_entities(&stack, LAYER, first, second, ACTOR).unwrap();
        assert_eq!(
            outcome.survivor_canonical_id, "entity:zzz",
            "most-referenced survives even when it is the lexically larger id"
        );
    }
}

// ── Loud errors ──────────────────────────────────────────────

#[test]
fn merge_rejects_self_merge() {
    let stack = build_stack();
    insert_entity(&stack, "entity:a", "A", "Thing");
    let err = merge_entities(&stack, LAYER, "entity:a", "entity:a", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::InvalidMerge { .. })));
}

#[test]
fn merge_rejects_missing_endpoint() {
    let stack = build_stack();
    insert_entity(&stack, "entity:a", "A", "Thing");
    let err = merge_entities(&stack, LAYER, "entity:a", "entity:missing", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::NodeNotFound { .. })));
}

#[test]
fn merge_rejects_already_retired_endpoint() {
    let stack = build_stack();
    insert_entity(&stack, "entity:a", "A", "Thing");
    insert_entity(&stack, "entity:b", "B", "Thing");
    stack.remove_node(LAYER, "entity:b", ACTOR).unwrap();
    let err = merge_entities(&stack, LAYER, "entity:a", "entity:b", ACTOR);
    assert!(matches!(err, Err(elastane_engine::Error::NodeNotFound { .. })));
}

// ── Inertness ────────────────────────────────────────────────

#[test]
fn merge_does_not_change_default_memory_search() {
    fn seed(stack: &LayerStack) {
        insert_fact(stack, "fact:1");
        insert_fact(stack, "fact:2");
        let l = layer(stack);
        // Give the facts bodies + embeddings for hybrid search.
        for (cid, body, emb) in [
            ("fact:1", "rust enforces ownership", [1.0f32, 0.0, 0.0]),
            ("fact:2", "ownership prevents data races", [0.9, 0.1, 0.0]),
        ] {
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), Value::String(cid.into()));
            params.insert("body".to_owned(), Value::String(body.into()));
            params.insert("emb".to_owned(), Value::from(&emb[..]));
            l.execute_query_with_params(
                "MATCH (n {canonical_id: $cid}) SET n.body = $body, n.embedding = $emb",
                params,
            )
            .unwrap();
        }
        insert_entity(stack, "entity:a", "A", "Thing");
        insert_entity(stack, "entity:b", "B", "Thing");
        mention(stack, "fact:1", "entity:a");
        mention(stack, "fact:1", "entity:b");
        l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
            .unwrap();
        l.create_text_index("Memory", "body").unwrap();
    }

    let project = |hits: &[elastane_core::SearchHit]| -> Vec<(Option<String>, String)> {
        hits.iter().map(|h| (h.canonical_id.clone(), h.label.clone())).collect()
    };

    let baseline_stack = build_stack();
    seed(&baseline_stack);
    let baseline = baseline_stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let merged_stack = build_stack();
    seed(&merged_stack);
    merge_entities(&merged_stack, LAYER, "entity:a", "entity:b", ACTOR).unwrap();
    let after = merged_stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    assert_eq!(
        project(&baseline),
        project(&after),
        "a merge must not change default Memory search results"
    );
    assert!(
        !is_live(&merged_stack, "entity:b"),
        "the retired loser stays out of default reads"
    );
}
