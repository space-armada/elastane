//! Verifies the fact-verification tier: candidate pairs from the semantic scan
//! are classified by a pluggable verifier, merge-eligible `Same` pairs are
//! returned for the merge tier, ambiguous and low-confidence pairs are recorded
//! as `POSSIBLE_DUPLICATE` review edges, contradiction/unrelated take no action,
//! and `dry_run` writes nothing but still plans.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::{
    FactCandidate, FactRecallConfig, FactVerifyConfig, LayerStack, fact_semantic_scan_layer, verify_fact_candidates,
};
use elastane_inference::FakeFactVerifier;
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const DIMS: usize = 8;
const CONFIG: i64 = 1;

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    let l = stack.get_layer(LAYER).unwrap();
    l.create_vector_index("Memory", "embedding", Some(DIMS), Some("cosine"))
        .unwrap();
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

/// Unit vector at angle `theta`; cosine similarity between two such is
/// `cos(theta_a - theta_b)`, so a test can engineer recall scores.
fn unit(theta: f32) -> Vec<f32> {
    let mut v = vec![0.0f32; DIMS];
    v[0] = theta.cos();
    v[1] = theta.sin();
    v
}

/// Inserts a `Memory` fact with an explicit body and a near-identical embedding
/// so the semantic scan recalls it as a candidate of any other inserted fact.
fn insert_fact(stack: &LayerStack, cid: &str, body: &str, theta: f32) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("memory_type".to_owned(), Value::String("semantic".into()));
    props.insert("embedding".to_owned(), Value::from(unit(theta).as_slice()));
    props.insert("embedding_config_id".to_owned(), Value::Int64(CONFIG));
    layer(stack).insert_node("Memory", props).unwrap();
    layer(stack).rebuild_vector_index("Memory", "embedding").unwrap();
}

fn scan(stack: &LayerStack) -> Vec<FactCandidate> {
    fact_semantic_scan_layer(stack, LAYER, &FactRecallConfig::for_config(CONFIG))
        .unwrap()
        .candidates
}

fn possible_duplicate_count(stack: &LayerStack) -> i64 {
    let result = layer(stack)
        .execute_query("MATCH ()-[r:POSSIBLE_DUPLICATE]->() RETURN count(r)")
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        _ => 0,
    }
}

#[tokio::test]
async fn same_pair_is_merge_eligible_and_writes_no_edge() {
    let mut stack = build_stack();
    // Identical bodies → fake verifier returns Same @ 0.95.
    insert_fact(&stack, "f:a", "Postgres uses MVCC", 0.0);
    insert_fact(&stack, "f:b", "Postgres uses MVCC", 0.02);

    let candidates = scan(&stack);
    assert!(!candidates.is_empty(), "scan should recall the near pair");

    let result = verify_fact_candidates(
        &mut stack,
        LAYER,
        &candidates,
        &FakeFactVerifier,
        &FactVerifyConfig::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.same, 1);
    assert_eq!(result.merge_eligible.len(), 1);
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(possible_duplicate_count(&stack), 0);
}

#[tokio::test]
async fn low_confidence_same_is_downgraded_to_review() {
    let mut stack = build_stack();
    insert_fact(&stack, "f:a", "Postgres uses MVCC", 0.0);
    insert_fact(&stack, "f:b", "Postgres uses MVCC", 0.02);

    let candidates = scan(&stack);
    // Threshold above the fake's 0.95 Same confidence → under-merge downgrade.
    let config = FactVerifyConfig {
        min_same_confidence: 0.99,
        dry_run: false,
    };
    let result = verify_fact_candidates(&mut stack, LAYER, &candidates, &FakeFactVerifier, &config)
        .await
        .unwrap();

    assert_eq!(result.same, 1);
    assert!(result.merge_eligible.is_empty());
    assert_eq!(result.review_edges_written, 1);
    assert_eq!(possible_duplicate_count(&stack), 1);
}

#[tokio::test]
async fn ambiguous_pair_writes_review_edge() {
    let mut stack = build_stack();
    // Share a token but neither is a substring of the other and no negation →
    // the fake verifier returns Ambiguous.
    insert_fact(&stack, "f:a", "cats sleep often", 0.0);
    insert_fact(&stack, "f:b", "cats hunt mice", 0.02);

    let candidates = scan(&stack);
    let result = verify_fact_candidates(
        &mut stack,
        LAYER,
        &candidates,
        &FakeFactVerifier,
        &FactVerifyConfig::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.ambiguous, 1);
    assert!(result.merge_eligible.is_empty());
    assert_eq!(result.review_edges_written, 1);
    assert_eq!(possible_duplicate_count(&stack), 1);
}

#[tokio::test]
async fn contradiction_pair_takes_no_action() {
    let mut stack = build_stack();
    // Exactly one body contains "not" → the fake verifier returns Contradiction.
    insert_fact(&stack, "f:a", "the API is deprecated", 0.0);
    insert_fact(&stack, "f:b", "the API is not deprecated", 0.02);

    let candidates = scan(&stack);
    let result = verify_fact_candidates(
        &mut stack,
        LAYER,
        &candidates,
        &FakeFactVerifier,
        &FactVerifyConfig::default(),
    )
    .await
    .unwrap();

    assert_eq!(result.contradiction, 1);
    assert!(result.merge_eligible.is_empty());
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(possible_duplicate_count(&stack), 0);
}

#[tokio::test]
async fn dry_run_plans_but_writes_no_edge() {
    let mut stack = build_stack();
    insert_fact(&stack, "f:a", "cats sleep often", 0.0);
    insert_fact(&stack, "f:b", "cats hunt mice", 0.02);

    let candidates = scan(&stack);
    let config = FactVerifyConfig {
        min_same_confidence: 0.75,
        dry_run: true,
    };
    let result = verify_fact_candidates(&mut stack, LAYER, &candidates, &FakeFactVerifier, &config)
        .await
        .unwrap();

    assert_eq!(result.review_edges_planned, 1);
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(possible_duplicate_count(&stack), 0);
}
