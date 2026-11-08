//! Verifies the derived fact reinforcement count and provenance: the chain size
//! (including the survivor) is the count, each member's stored metadata and
//! `PRODUCED_BY` run are surfaced, nothing is stored on the survivor, and an
//! unresolvable id surfaces a loud error instead of an empty count.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::{LayerStack, fact_reinforcement, merge_facts_with_survivor};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const ACTOR: &str = "test";

fn build_stack() -> LayerStack {
    // No audit entry is under test. The tests merge outside a transaction, so the stack is declared unaudited.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

/// Inserts a `Memory` fact with a body, assertion timestamp, and optional
/// `extraction_group` / `source` provenance.
fn insert_fact(stack: &LayerStack, cid: &str, body: &str, created_at: i64, group: Option<&str>, source: Option<&str>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("created_at".to_owned(), Value::Int64(created_at));
    if let Some(g) = group {
        props.insert("extraction_group".to_owned(), Value::String(g.into()));
    }
    if let Some(s) = source {
        props.insert("source".to_owned(), Value::String(s.into()));
    }
    layer(stack).insert_node("Memory", props).unwrap();
}

fn insert_run(stack: &LayerStack, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    layer(stack).insert_node("IngestionRun", props).unwrap();
}

fn produced_by(stack: &LayerStack, fact: &str, run: &str) {
    layer(stack)
        .insert_edge(fact, run, "PRODUCED_BY", HashMap::new())
        .unwrap();
}

/// Raw property read of `cid`, bypassing the retired filter.
fn raw_prop(stack: &LayerStack, cid: &str, prop: &str) -> Value {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(&format!("MATCH (n {{canonical_id: $cid}}) RETURN n.{prop}"), params)
        .unwrap();
    result
        .rows()
        .first()
        .and_then(|row| row.first())
        .cloned()
        .unwrap_or(Value::Null)
}

// ── Count ────────────────────────────────────────────────────

#[test]
fn never_merged_fact_has_count_one() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "postgres uses mvcc", 100, Some("grp-1"), None);

    let r = fact_reinforcement(&stack, LAYER, "fact:a").unwrap();
    assert_eq!(r.count, 1, "a single assertion reinforces once");
    assert_eq!(r.members.len(), 1);
    assert_eq!(r.members[0].canonical_id, "fact:a");
    assert_eq!(r.members[0].body, "postgres uses mvcc");
    assert_eq!(r.members[0].extraction_group.as_deref(), Some("grp-1"));
}

#[test]
fn chain_of_three_counts_all_assertions() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100, Some("grp-a"), None);
    insert_fact(&stack, "fact:b", "claim b", 200, Some("grp-b"), None);
    insert_fact(&stack, "fact:c", "claim c", 300, Some("grp-c"), None);

    // Build a -> b -> c by merging from the bottom up with explicit survivors.
    merge_facts_with_survivor(&stack, LAYER, "fact:b", "fact:c", ACTOR).unwrap();
    merge_facts_with_survivor(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();

    let r = fact_reinforcement(&stack, LAYER, "fact:a").unwrap();
    assert_eq!(r.count, 3, "the survivor plus two retired members");

    let ids: Vec<&str> = r.members.iter().map(|m| m.canonical_id.as_str()).collect();
    assert_eq!(ids, vec!["fact:a", "fact:b", "fact:c"], "sorted by created_at");
    let groups: Vec<Option<&str>> = r.members.iter().map(|m| m.extraction_group.as_deref()).collect();
    assert_eq!(
        groups,
        vec![Some("grp-a"), Some("grp-b"), Some("grp-c")],
        "each retired member's own extraction_group survives"
    );
}

// ── Provenance ───────────────────────────────────────────────

#[test]
fn provenance_surfaces_produced_by_run_and_source() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100, None, Some("doc-1"));
    insert_fact(&stack, "fact:b", "claim b", 200, None, None);
    insert_run(&stack, "run:1");
    // Only the loser carries a PRODUCED_BY run; the survivor carries none.
    produced_by(&stack, "fact:b", "run:1");

    merge_facts_with_survivor(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();

    let r = fact_reinforcement(&stack, LAYER, "fact:a").unwrap();
    let a = r.members.iter().find(|m| m.canonical_id == "fact:a").unwrap();
    let b = r.members.iter().find(|m| m.canonical_id == "fact:b").unwrap();

    assert_eq!(a.source.as_deref(), Some("doc-1"), "survivor source round-trips");
    assert_eq!(a.produced_by_run, None, "no PRODUCED_BY edge yields None");
    assert_eq!(
        b.produced_by_run.as_deref(),
        Some("run:1"),
        "the retired loser's PRODUCED_BY run is read off the chain"
    );
}

// ── No stored count / promotion-safety ───────────────────────

#[test]
fn count_is_derived_not_stored() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100, None, None);
    insert_fact(&stack, "fact:b", "claim b", 200, None, None);
    insert_fact(&stack, "fact:c", "claim c", 300, None, None);

    merge_facts_with_survivor(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();
    assert_eq!(fact_reinforcement(&stack, LAYER, "fact:a").unwrap().count, 2);

    // No reinforcement_count snapshot is frozen onto the survivor.
    assert_eq!(
        raw_prop(&stack, "fact:a", "reinforcement_count"),
        Value::Null,
        "the count is never written to the node"
    );

    // A further merge is reflected immediately on the next read — no stale value.
    merge_facts_with_survivor(&stack, LAYER, "fact:a", "fact:c", ACTOR).unwrap();
    assert_eq!(
        fact_reinforcement(&stack, LAYER, "fact:a").unwrap().count,
        3,
        "re-deriving picks up the deepened chain"
    );
}

// ── Loud errors ──────────────────────────────────────────────

#[test]
fn missing_id_is_a_loud_error() {
    let stack = build_stack();
    let err = fact_reinforcement(&stack, LAYER, "fact:nope").unwrap_err();
    assert!(
        matches!(err, elastane_engine::Error::NodeNotFound { .. }),
        "an unknown id errors rather than reporting count 0"
    );
}

#[test]
fn retired_loser_id_is_a_loud_error() {
    let stack = build_stack();
    insert_fact(&stack, "fact:a", "claim a", 100, None, None);
    insert_fact(&stack, "fact:b", "claim b", 200, None, None);
    merge_facts_with_survivor(&stack, LAYER, "fact:a", "fact:b", ACTOR).unwrap();

    let err = fact_reinforcement(&stack, LAYER, "fact:b").unwrap_err();
    assert!(
        matches!(err, elastane_engine::Error::NodeNotFound { .. }),
        "reinforcement reads off the live survivor, not a retired loser"
    );
}
