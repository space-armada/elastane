//! Verifies the fact duplicate-review listing: review-band `POSSIBLE_DUPLICATE`
//! pairs render with their bodies, oriented high->low, and pairs with a
//! retired/merged endpoint are omitted.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::{LayerStack, list_fact_duplicates};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";

fn build_stack() -> LayerStack {
    // No audit entry is under test. The tests retire nodes outside a transaction, so the stack is declared unaudited.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn insert_fact(stack: &LayerStack, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    layer(stack).insert_node("Memory", props).unwrap();
}

/// Records a `POSSIBLE_DUPLICATE` edge high->low with review properties.
fn possible_duplicate(stack: &LayerStack, high: &str, low: &str, score: f64) {
    let mut props = HashMap::new();
    props.insert("score".to_owned(), Value::Float64(score));
    props.insert("detection_method".to_owned(), Value::String("semantic-cosine".into()));
    props.insert("detected_at".to_owned(), Value::Int64(42));
    layer(stack)
        .insert_edge(high, low, "POSSIBLE_DUPLICATE", props)
        .unwrap();
}

#[test]
fn lists_review_band_pairs_with_bodies() {
    let stack = build_stack();
    insert_fact(&stack, "fact:zzz", "postgres uses mvcc");
    insert_fact(&stack, "fact:aaa", "postgres handles concurrency with mvcc");
    // Edge stored in the canonical high->low direction.
    possible_duplicate(&stack, "fact:zzz", "fact:aaa", 0.91);

    let pairs = list_fact_duplicates(&stack, LAYER).unwrap();
    assert_eq!(pairs.len(), 1);
    let pair = &pairs[0];
    assert_eq!(pair.high_canonical_id, "fact:zzz");
    assert_eq!(pair.low_canonical_id, "fact:aaa");
    assert_eq!(pair.high_body, "postgres uses mvcc");
    assert_eq!(pair.low_body, "postgres handles concurrency with mvcc");
    assert!((pair.score - 0.91).abs() < 1e-9);
    assert_eq!(pair.method, "semantic-cosine");
}

#[test]
fn omits_pairs_with_a_retired_endpoint() {
    let stack = build_stack();
    insert_fact(&stack, "fact:zzz", "claim one");
    insert_fact(&stack, "fact:aaa", "claim two");
    possible_duplicate(&stack, "fact:zzz", "fact:aaa", 0.88);

    // Retiring one endpoint (e.g. via a merge) makes the pair unreviewable.
    stack.remove_node(LAYER, "fact:aaa", "test").unwrap();

    let pairs = list_fact_duplicates(&stack, LAYER).unwrap();
    assert!(pairs.is_empty(), "a pair with a retired endpoint is omitted");
}

#[test]
fn lists_multiple_pairs_sorted() {
    let stack = build_stack();
    for cid in ["fact:a", "fact:b", "fact:m", "fact:n"] {
        insert_fact(&stack, cid, cid);
    }
    possible_duplicate(&stack, "fact:n", "fact:m", 0.8);
    possible_duplicate(&stack, "fact:b", "fact:a", 0.9);

    let pairs = list_fact_duplicates(&stack, LAYER).unwrap();
    let ordered: Vec<(&str, &str)> = pairs
        .iter()
        .map(|p| (p.high_canonical_id.as_str(), p.low_canonical_id.as_str()))
        .collect();
    assert_eq!(
        ordered,
        vec![("fact:b", "fact:a"), ("fact:n", "fact:m")],
        "pairs sort by (high, low)"
    );
}
