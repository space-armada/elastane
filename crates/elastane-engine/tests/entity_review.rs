//! Verifies the duplicate-review verdicts: listing open `POSSIBLE_DUPLICATE`
//! candidate pairs (retired endpoints omitted), the reject verdict that replaces a
//! `POSSIBLE_DUPLICATE` edge with a `NOT_DUPLICATE` edge, the accept verdict that
//! merges directly (deterministic survivor and operator override), and that the
//! symmetric verdict edges are not re-anchored onto a merge survivor.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::entity_fuzzy::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, EDGE_PROP_SCORE, POSSIBLE_DUPLICATE_EDGE_TYPE,
};
use elastane_engine::{
    Error, LayerStack, NOT_DUPLICATE_EDGE_TYPE, accept_duplicate, list_possible_duplicates, reject_duplicate,
};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const ACTOR: &str = "test";

fn build_stack() -> LayerStack {
    // No audit entry is under test. The tests write verdicts outside a transaction, so the stack is declared
    // unaudited.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn insert_entity(stack: &LayerStack, cid: &str, name: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("entity_type".to_owned(), Value::String("Technology".into()));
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

/// Inserts a `POSSIBLE_DUPLICATE` edge in the canonical high->low direction, the
/// same shape the resolution sweep writes.
fn insert_possible_duplicate(stack: &LayerStack, a: &str, b: &str, score: f64, method: &str) {
    let (high, low) = if a >= b { (a, b) } else { (b, a) };
    let mut props = HashMap::new();
    props.insert(EDGE_PROP_SCORE.to_owned(), Value::Float64(score));
    props.insert(EDGE_PROP_DETECTION_METHOD.to_owned(), Value::String(method.into()));
    props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(1));
    stack
        .insert_edge(LAYER, high, low, POSSIBLE_DUPLICATE_EDGE_TYPE, props, ACTOR)
        .unwrap();
}

fn is_live(stack: &LayerStack, cid: &str) -> bool {
    layer(stack).node_by_canonical_id(cid).unwrap().is_some()
}

/// Outgoing `(edge_type, target_cid)` edges of `cid`, bypassing the retired
/// filter so a verdict edge dangling to a soft-marked node is still visible.
fn outgoing(stack: &LayerStack, cid: &str) -> Vec<(String, String)> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[r]->(t) RETURN type(r), t.canonical_id",
            params,
        )
        .unwrap();
    result
        .rows()
        .iter()
        .filter_map(|row| match (row.first(), row.get(1)) {
            (Some(Value::String(ty)), Some(Value::String(t))) => Some((ty.to_string(), t.to_string())),
            _ => None,
        })
        .collect()
}

fn has_edge(stack: &LayerStack, from: &str, to: &str, edge_type: &str) -> bool {
    outgoing(stack, from).iter().any(|(ty, t)| ty == edge_type && t == to)
}

#[test]
fn list_returns_pairs_and_omits_retired_endpoint() {
    let stack = build_stack();
    insert_entity(&stack, "e:a", "Apple");
    insert_entity(&stack, "e:b", "Apricot");
    insert_entity(&stack, "e:c", "Cherry");
    insert_possible_duplicate(&stack, "e:a", "e:b", 0.9, "fuzzy-jaro-winkler");
    insert_possible_duplicate(&stack, "e:a", "e:c", 0.88, "fuzzy-jaro-winkler");

    let pairs = list_possible_duplicates(&stack, LAYER).unwrap();
    assert_eq!(pairs.len(), 2, "both candidate pairs list");
    // Sorted by (high, low): "e:c" > "e:b" > "e:a", so e:b<->e:a comes before e:c<->e:a.
    assert_eq!(pairs[0].high_canonical_id, "e:b");
    assert_eq!(pairs[0].low_canonical_id, "e:a");
    assert_eq!(pairs[0].high_name, "Apricot");
    assert_eq!(pairs[0].low_name, "Apple");
    assert!((pairs[0].score - 0.9).abs() < 1e-9);
    assert_eq!(pairs[0].method, "fuzzy-jaro-winkler");
    assert_eq!(pairs[1].high_canonical_id, "e:c");

    // Retiring an endpoint drops the pair from review: it is no longer reviewable.
    stack.remove_node(LAYER, "e:c", ACTOR).unwrap();
    let pairs = list_possible_duplicates(&stack, LAYER).unwrap();
    assert_eq!(pairs.len(), 1, "the pair with a retired endpoint is omitted");
    assert_eq!(pairs[0].high_canonical_id, "e:b");
}

#[test]
fn reject_replaces_possible_duplicate_with_not_duplicate() {
    let stack = build_stack();
    insert_entity(&stack, "e:a", "Apple");
    insert_entity(&stack, "e:b", "Apricot");
    insert_possible_duplicate(&stack, "e:a", "e:b", 0.9, "fuzzy-jaro-winkler");

    reject_duplicate(&stack, LAYER, "e:a", "e:b", ACTOR).unwrap();

    // The edge is stored high->low: "e:b" -> "e:a".
    assert!(
        !has_edge(&stack, "e:b", "e:a", POSSIBLE_DUPLICATE_EDGE_TYPE),
        "POSSIBLE_DUPLICATE edge is removed",
    );
    assert!(
        has_edge(&stack, "e:b", "e:a", NOT_DUPLICATE_EDGE_TYPE),
        "NOT_DUPLICATE edge replaces it in the same high->low direction",
    );
    assert!(list_possible_duplicates(&stack, LAYER).unwrap().is_empty());

    // Re-rejecting is idempotent and does not error or duplicate the edge.
    reject_duplicate(&stack, LAYER, "e:b", "e:a", ACTOR).unwrap();
    let not_dup_edges = outgoing(&stack, "e:b")
        .iter()
        .filter(|(ty, t)| ty == NOT_DUPLICATE_EDGE_TYPE && t == "e:a")
        .count();
    assert_eq!(not_dup_edges, 1, "no duplicate NOT_DUPLICATE edge");
}

#[test]
fn rejected_pair_does_not_resurface_on_record() {
    use elastane_engine::not_duplicate_exists;

    let stack = build_stack();
    insert_entity(&stack, "e:a", "Apple");
    insert_entity(&stack, "e:b", "Apricot");
    insert_possible_duplicate(&stack, "e:a", "e:b", 0.9, "fuzzy-jaro-winkler");
    reject_duplicate(&stack, LAYER, "e:a", "e:b", ACTOR).unwrap();

    let (high, low) = ("e:b", "e:a");
    assert!(
        not_duplicate_exists(layer(&stack), high, low).unwrap(),
        "the canonically-ordered pair carries a NOT_DUPLICATE edge the writer consults",
    );
}

#[test]
fn accept_merges_with_deterministic_survivor() {
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres");
    insert_entity(&stack, "e:pgsql", "PostgreSQL");
    // e:pg is referenced more, so it is the deterministic survivor.
    insert_fact(&stack, "f:1");
    insert_fact(&stack, "f:2");
    mention(&stack, "f:1", "e:pg");
    mention(&stack, "f:2", "e:pg");

    let outcome = accept_duplicate(&stack, LAYER, "e:pg", "e:pgsql", None, ACTOR).unwrap();

    assert_eq!(outcome.survivor_canonical_id, "e:pg");
    assert_eq!(outcome.loser_canonical_id, "e:pgsql");
    assert!(is_live(&stack, "e:pg"));
    assert!(!is_live(&stack, "e:pgsql"));
}

#[test]
fn accept_honors_operator_survivor_override() {
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres");
    insert_entity(&stack, "e:pgsql", "PostgreSQL");
    // e:pg is referenced more, so the heuristic would pick it — the override wins.
    insert_fact(&stack, "f:1");
    mention(&stack, "f:1", "e:pg");

    let outcome = accept_duplicate(&stack, LAYER, "e:pg", "e:pgsql", Some("e:pgsql"), ACTOR).unwrap();

    assert_eq!(outcome.survivor_canonical_id, "e:pgsql");
    assert_eq!(outcome.loser_canonical_id, "e:pg");
    assert!(is_live(&stack, "e:pgsql"));
    assert!(!is_live(&stack, "e:pg"));
}

#[test]
fn accept_rejects_survivor_outside_the_pair() {
    let stack = build_stack();
    insert_entity(&stack, "e:a", "Apple");
    insert_entity(&stack, "e:b", "Apricot");

    let err = accept_duplicate(&stack, LAYER, "e:a", "e:b", Some("e:c"), ACTOR).unwrap_err();
    assert!(
        matches!(err, Error::InvalidMerge { .. }),
        "loud error, not a silent fallback"
    );
    assert!(is_live(&stack, "e:a") && is_live(&stack, "e:b"), "no merge happened");
}

#[test]
fn merge_does_not_reanchor_symmetric_verdict_edges() {
    let stack = build_stack();
    insert_entity(&stack, "e:x", "Xen");
    insert_entity(&stack, "e:y", "Yarn");
    insert_entity(&stack, "e:z", "Zephyr");
    // x is recorded distinct from y, then x is merged into z.
    insert_possible_duplicate(&stack, "e:x", "e:y", 0.9, "fuzzy-jaro-winkler");
    reject_duplicate(&stack, LAYER, "e:x", "e:y", ACTOR).unwrap();

    accept_duplicate(&stack, LAYER, "e:x", "e:z", Some("e:z"), ACTOR).unwrap();

    // The NOT_DUPLICATE verdict is about the x/y pair; it must not transfer to z.
    assert!(
        !has_edge(&stack, "e:z", "e:y", NOT_DUPLICATE_EDGE_TYPE)
            && !has_edge(&stack, "e:y", "e:z", NOT_DUPLICATE_EDGE_TYPE),
        "the verdict edge is not re-anchored onto the survivor",
    );
}
