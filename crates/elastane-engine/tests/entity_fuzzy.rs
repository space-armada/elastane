//! Verifies the fuzzy resolution tier: Jaro-Winkler classification, canonical
//! pair ordering, write-time auto-merge / review / no-match resolution against a
//! `LIKE`-blocked candidate set, `entity_type` partitioning, and the batch
//! comparison-budget cap.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::entity_fuzzy::{
    EDGE_PROP_DETECTION_METHOD, EDGE_PROP_SCORE, METHOD_FUZZY, POSSIBLE_DUPLICATE_EDGE_TYPE,
};
use elastane_engine::entity_merge::MERGED_FROM_EDGE_TYPE;
use elastane_engine::{
    FuzzyDecision, FuzzyScanConfig, FuzzyThresholds, LayerStack, WriteTimeOutcome, classify_pair, fuzzy_scan_layer,
    resolve_fuzzy_write_time,
};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const ACTOR: &str = "test";

fn build_stack() -> LayerStack {
    // No audit entry is under test. The tests resolve and merge outside a transaction, so the stack is declared
    // unaudited.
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

fn is_live(stack: &LayerStack, cid: &str) -> bool {
    layer(stack).node_by_canonical_id(cid).unwrap().is_some()
}

/// Outgoing `(edge_type, target_cid)` edges of `cid`, bypassing the retired
/// filter.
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

fn possible_duplicate_props(stack: &LayerStack, high: &str, low: &str) -> Option<HashMap<String, Value>> {
    let mut params = HashMap::new();
    params.insert("high".to_owned(), Value::String(high.into()));
    params.insert("low".to_owned(), Value::String(low.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (h {canonical_id: $high})-[r:POSSIBLE_DUPLICATE]->(l {canonical_id: $low}) RETURN properties(r)",
            params,
        )
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Map(map)) => Some(map.as_ref().iter().map(|(k, v)| (k.to_string(), v.clone())).collect()),
        _ => None,
    }
}

// ── classify_pair ────────────────────────────────────────────

#[test]
fn classify_pair_bands_by_threshold() {
    let t = FuzzyThresholds::default();
    // High surface overlap, distinct slugs: the fuzzy tier's headline case.
    assert!(matches!(
        classify_pair("Postgres", "PostgreSQL", &t),
        FuzzyDecision::AutoMerge(_) | FuzzyDecision::Review(_)
    ));
    // Unrelated names: below the review cutoff.
    assert_eq!(classify_pair("Postgres", "Kubernetes", &t), FuzzyDecision::NoMatch);
    // Case-only variants score 1.0 (case-folded scoring).
    assert!(matches!(classify_pair("postgres", "Postgres", &t), FuzzyDecision::AutoMerge(s) if s == 1.0));
}

#[test]
fn classify_pair_respects_custom_thresholds() {
    // A permissive review cutoff pulls a moderately-similar pair into review.
    let lax = FuzzyThresholds {
        auto_merge: 0.99,
        review: 0.5,
    };
    assert!(matches!(
        classify_pair("Kafka", "Kaffka", &lax),
        FuzzyDecision::Review(_) | FuzzyDecision::AutoMerge(_)
    ));
}

// ── Write-time auto-merge ─────────────────────────────────────

#[test]
fn write_time_auto_merge_collapses_near_duplicate() {
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres", "Postgres", "Technology");
    insert_entity(&stack, "entity:postgresql", "Postgresql", "Technology");
    insert_fact(&stack, "fact:1");
    // Give the existing node a mention so it survives over the new one.
    mention(&stack, "fact:1", "entity:postgres");

    let outcome = resolve_fuzzy_write_time(
        &stack,
        LAYER,
        "entity:postgresql",
        "Postgresql",
        "Technology",
        ACTOR,
        &FuzzyThresholds::default(),
    )
    .unwrap();

    assert_eq!(
        outcome,
        WriteTimeOutcome::Merged {
            survivor_canonical_id: "entity:postgres".to_owned(),
        }
    );
    assert!(is_live(&stack, "entity:postgres"));
    assert!(!is_live(&stack, "entity:postgresql"), "the near-duplicate is retired");
    assert!(
        outgoing(&stack, "entity:postgres")
            .iter()
            .any(|(ty, t)| ty == MERGED_FROM_EDGE_TYPE && t == "entity:postgresql"),
        "survivor records a MERGED_FROM edge to the loser"
    );
}

// ── Write-time review band ────────────────────────────────────

#[test]
fn write_time_review_records_canonical_possible_duplicate_edge() {
    // A review cutoff below the pair's score, auto-merge above it, lands the
    // prefix-sharing pair in the review band.
    let thresholds = FuzzyThresholds {
        auto_merge: 0.99,
        review: 0.7,
    };
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres", "Postgres", "Technology");
    insert_entity(&stack, "entity:postgresql", "Postgresql", "Technology");

    let outcome = resolve_fuzzy_write_time(
        &stack,
        LAYER,
        "entity:postgresql",
        "Postgresql",
        "Technology",
        ACTOR,
        &thresholds,
    )
    .unwrap();

    let WriteTimeOutcome::Flagged { possible_duplicates } = outcome else {
        panic!("expected Flagged, got {outcome:?}");
    };
    assert_eq!(possible_duplicates, vec!["entity:postgres".to_owned()]);

    // Both endpoints stay live; the edge is stored once, high->low.
    assert!(is_live(&stack, "entity:postgres"));
    assert!(is_live(&stack, "entity:postgresql"));
    let (high, low) = ("entity:postgresql", "entity:postgres"); // 'postgresql' > 'postgres'
    let props = possible_duplicate_props(&stack, high, low).expect("edge stored high->low");
    assert_eq!(
        props.get(EDGE_PROP_DETECTION_METHOD),
        Some(&Value::String(METHOD_FUZZY.into()))
    );
    assert!(matches!(props.get(EDGE_PROP_SCORE), Some(Value::Float64(_))));
    assert!(
        possible_duplicate_props(&stack, low, high).is_none(),
        "no reverse edge is stored"
    );
}

#[test]
fn write_time_review_edge_is_idempotent() {
    let thresholds = FuzzyThresholds {
        auto_merge: 0.99,
        review: 0.7,
    };
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres", "Postgres", "Technology");
    insert_entity(&stack, "entity:postgresql", "Postgresql", "Technology");

    let run = || {
        resolve_fuzzy_write_time(
            &stack,
            LAYER,
            "entity:postgresql",
            "Postgresql",
            "Technology",
            ACTOR,
            &thresholds,
        )
        .unwrap()
    };
    let first = run();
    assert!(matches!(first, WriteTimeOutcome::Flagged { ref possible_duplicates } if possible_duplicates.len() == 1));
    // Re-running flags nothing new — the edge already exists.
    assert_eq!(
        run(),
        WriteTimeOutcome::Flagged {
            possible_duplicates: vec![]
        }
    );

    let edges = outgoing(&stack, "entity:postgresql")
        .into_iter()
        .filter(|(ty, _)| ty == POSSIBLE_DUPLICATE_EDGE_TYPE)
        .count();
    assert_eq!(edges, 1, "only one POSSIBLE_DUPLICATE edge after two runs");
}

// ── Write-time no-match ───────────────────────────────────────

#[test]
fn write_time_no_match_leaves_both_nodes() {
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres", "Postgres", "Technology");
    insert_entity(&stack, "entity:kubernetes", "Kubernetes", "Technology");

    let outcome = resolve_fuzzy_write_time(
        &stack,
        LAYER,
        "entity:kubernetes",
        "Kubernetes",
        "Technology",
        ACTOR,
        &FuzzyThresholds::default(),
    )
    .unwrap();

    assert_eq!(outcome, WriteTimeOutcome::NoMatch);
    assert!(is_live(&stack, "entity:postgres"));
    assert!(is_live(&stack, "entity:kubernetes"));
}

#[test]
fn write_time_does_not_cross_entity_types() {
    // Same name, different type: the LIKE block is entity_type-scoped, so the
    // Company never enters the Technology's candidate set.
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres:tech", "Postgres", "Technology");
    insert_entity(&stack, "entity:postgres:co", "Postgres", "Company");

    let outcome = resolve_fuzzy_write_time(
        &stack,
        LAYER,
        "entity:postgres:co",
        "Postgres",
        "Company",
        ACTOR,
        &FuzzyThresholds::default(),
    )
    .unwrap();

    assert_eq!(outcome, WriteTimeOutcome::NoMatch);
    assert!(is_live(&stack, "entity:postgres:tech"));
    assert!(is_live(&stack, "entity:postgres:co"));
}

// ── Batch scan: budget report + partitioning ──────────────────

#[test]
fn batch_scan_reports_budget_and_partitions_by_type() {
    let stack = build_stack();
    insert_entity(&stack, "entity:postgres", "Postgres", "Technology");
    insert_entity(&stack, "entity:postgresql", "Postgresql", "Technology");
    insert_entity(&stack, "entity:acme", "Acme", "Company");

    let result = fuzzy_scan_layer(&stack, LAYER, &FuzzyScanConfig::default()).unwrap();

    // Technology: 2 entities -> 1 comparison; Company: 1 entity -> 0.
    let tech = result
        .type_budgets
        .iter()
        .find(|b| b.entity_type == "Technology")
        .unwrap();
    assert_eq!((tech.entities, tech.comparisons), (2, 1));
    let company = result.type_budgets.iter().find(|b| b.entity_type == "Company").unwrap();
    assert_eq!((company.entities, company.comparisons), (1, 0));

    // The one in-type pair is a candidate, ordered high->low.
    assert_eq!(result.candidates.len(), 1);
    let cand = &result.candidates[0];
    assert_eq!(cand.high_canonical_id, "entity:postgresql");
    assert_eq!(cand.low_canonical_id, "entity:postgres");
}

#[test]
fn batch_scan_fails_loudly_when_budget_exceeded() {
    let stack = build_stack();
    for i in 0..5 {
        insert_entity(&stack, &format!("entity:n{i}"), &format!("Name{i}"), "Technology");
    }
    // 5 entities -> 10 comparisons; a cap of 3 must trip the loud error.
    let config = FuzzyScanConfig {
        thresholds: FuzzyThresholds::default(),
        max_comparisons_per_type: 3,
    };
    let err = fuzzy_scan_layer(&stack, LAYER, &config);
    assert!(matches!(
        err,
        Err(elastane_engine::Error::FuzzyBudgetExceeded {
            entities: 5,
            comparisons: 10,
            cap: 3,
            ..
        })
    ));
}
