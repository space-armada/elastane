use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use grafeo::Value;

use elastane_core::{
    ConflictPolicy, ConsensusConfig, ContentSynthesizer, ContextTree, DecreeStrength, Layer, LayerId,
    LayerRegistration, LayeredQueryResult, MaterializationStrategy, PerLayerFusion, Priority, RankingPolicy,
    SearchRequest, Subgraph, TextQuery, TierConfig, TierConfigMap, TierHierarchy, TierName, VectorQuery,
};
use elastane_engine::{AuditMode, LayerStack};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, EntityKind, Timeline};

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

fn cdc_layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory_with_cdc(id, Priority::new(priority)).unwrap()
}

/// Builds an unaudited stack with "shared" (priority=0) and "private" (priority=10).
///
/// A test that checks what a stack operation does to the layers, and writes outside a transaction, builds this one. No
/// audit entry is under test there. A test that checks an audit entry builds an audited stack and writes in a
/// transaction.
fn build_unaudited_stack() -> LayerStack {
    let mut stack = LayerStack::with_audit_mode(AuditMode::Unaudited);
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack
}

/// Builds a stack with "shared" (priority=0) and "private" (priority=10).
fn build_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack
}

/// Runs `body` in one write transaction on `layer_id`, commits it, and copies its entries to the timeline.
fn in_transaction<T>(stack: &mut LayerStack, layer_id: &str, body: impl FnOnce(&LayerStack) -> T) -> T {
    let write = stack.begin_write(layer_id).unwrap();
    let out = body(&write);
    write.finish().unwrap();
    out
}

/// Inserts a node into a layer via the Layer trait.
fn insert_node(layer: &dyn Layer, canonical_id: &str, label: &str) {
    insert_named_node(layer, canonical_id, label, "test-node");
}

/// Inserts a node with a specific name into a layer.
fn insert_named_node(layer: &dyn Layer, canonical_id: &str, label: &str, name: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    layer.insert_node(label, props).unwrap();
}

fn insert_node_with_properties(layer: &dyn Layer, canonical_id: &str, label: &str, properties: &[(&str, Value)]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    for (key, value) in properties {
        props.insert((*key).to_owned(), value.clone());
    }
    layer.insert_node(label, props).unwrap();
}

fn assert_layer_ids(actual: &[LayerId], expected: &[&str]) {
    let actual: Vec<_> = actual.iter().map(|layer| layer.as_str()).collect();
    assert_eq!(actual, expected);
}

// ── Strict insert collision ────────────────────────────────────

#[test]
fn insert_node_collision_is_its_own_error_that_names_the_id() {
    let stack = build_unaudited_stack();
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String("note:taken".into()));
    props.insert("body".to_owned(), Value::String("first".into()));
    stack.insert_node("private", "Memory", props.clone(), "tester").unwrap();

    let err = stack.insert_node("private", "Memory", props, "tester").unwrap_err();
    match &err {
        elastane_engine::Error::Core(elastane_core::Error::NodeAlreadyExists { canonical_id }) => {
            assert_eq!(canonical_id, "note:taken");
        }
        other => panic!("expected NodeAlreadyExists, got {other:?}"),
    }
    assert!(err.to_string().contains(elastane_core::NODE_ALREADY_EXISTS_MESSAGE));

    // A missing ID is still a different error.
    let mut no_id = HashMap::new();
    no_id.insert("body".to_owned(), Value::String("x".into()));
    let missing = stack.insert_node("private", "Memory", no_id, "tester").unwrap_err();
    assert!(!matches!(
        missing,
        elastane_engine::Error::Core(elastane_core::Error::NodeAlreadyExists { .. })
    ));
}

// ── Consensus scan tests ───────────────────────────────────────

#[test]
fn scan_consensus_candidates_returns_matches_from_user_layers_only() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("private", 10)));

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "cons-1", "Concept", "shared-version");

    let team = stack.get_layer("team").unwrap();
    insert_node_with_properties(
        team,
        "cons-1",
        "Concept",
        &[
            ("name", Value::String("team-version".into())),
            ("confidence", Value::Int64(7)),
        ],
    );

    let private = stack.get_layer("private").unwrap();
    insert_node_with_properties(
        private,
        "cons-1",
        "Concept",
        &[
            ("name", Value::String("private-version".into())),
            ("source", Value::String("notes".into())),
        ],
    );

    let candidates = stack.scan_consensus_candidates("cons-1", "shared").unwrap();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].layer.as_str(), "team");
    assert_eq!(candidates[0].priority, Priority::new(5));
    assert_eq!(candidates[0].canonical_id, "cons-1");
    assert_eq!(candidates[0].label, "Concept");
    assert_eq!(
        candidates[0].properties.get("name"),
        Some(&Value::String("team-version".into()))
    );
    assert_eq!(candidates[0].properties.get("confidence"), Some(&Value::Int64(7)));
    assert!(!candidates[0].properties.contains_key("canonical_id"));

    assert_eq!(candidates[1].layer.as_str(), "private");
    assert_eq!(candidates[1].priority, Priority::new(10));
    assert_eq!(
        candidates[1].properties.get("source"),
        Some(&Value::String("notes".into()))
    );
}

#[test]
fn scan_consensus_candidates_skips_absent_and_retired_nodes() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("private_a", 10)));
    stack.add_layer(Box::new(layer("private_b", 20)));

    let team = stack.get_layer("team").unwrap();
    insert_named_node(team, "cons-2", "Concept", "team-version");
    team.remove_node("cons-2").unwrap();

    let private_a = stack.get_layer("private_a").unwrap();
    insert_named_node(private_a, "cons-2", "Concept", "private-a-version");

    let candidates = stack.scan_consensus_candidates("cons-2", "shared").unwrap();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].layer.as_str(), "private_a");
    assert_eq!(
        candidates[0].properties.get("name"),
        Some(&Value::String("private-a-version".into()))
    );
}

#[test]
fn scan_consensus_candidates_returns_empty_when_no_user_layers_match() {
    let stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "cons-3", "Concept", "shared-only");

    let candidates = stack.scan_consensus_candidates("cons-3", "shared").unwrap();

    assert!(candidates.is_empty());
}

#[test]
fn scan_consensus_candidates_errors_for_missing_shared_layer() {
    let stack = build_stack();

    let err = stack.scan_consensus_candidates("cons-4", "missing-shared").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn evaluate_consensus_returns_quorum_match_for_three_agreeing_layers() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    for layer_id in ["team", "alice", "bob"] {
        let layer = stack.get_layer(layer_id).unwrap();
        insert_node_with_properties(
            layer,
            "cons-q1",
            "Concept",
            &[
                ("name", Value::String("consensus".into())),
                ("confidence", Value::Int64(9)),
            ],
        );
    }

    let decision = stack
        .evaluate_consensus("cons-q1", "shared", ConsensusConfig::default())
        .unwrap();

    assert!(decision.quorum_met);
    assert_eq!(decision.canonical_id, "cons-q1");
    assert_eq!(decision.total_layers, 3);
    assert_eq!(decision.label.as_deref(), Some("Concept"));
    assert_eq!(
        decision.properties.as_ref().unwrap().get("confidence"),
        Some(&Value::Int64(9))
    );
    assert_layer_ids(&decision.agreeing_layers, &["team", "alice", "bob"]);
    assert!(decision.dissenting_layers.is_empty());
}

#[test]
fn evaluate_consensus_requires_winning_group_to_meet_quorum_k() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    let team = stack.get_layer("team").unwrap();
    let alice = stack.get_layer("alice").unwrap();
    let bob = stack.get_layer("bob").unwrap();

    insert_node_with_properties(team, "cons-q2", "Concept", &[("name", Value::String("winner".into()))]);
    insert_node_with_properties(alice, "cons-q2", "Concept", &[("name", Value::String("winner".into()))]);
    insert_node_with_properties(bob, "cons-q2", "Concept", &[("name", Value::String("dissent".into()))]);

    let decision = stack
        .evaluate_consensus(
            "cons-q2",
            "shared",
            ConsensusConfig {
                quorum_k: 3,
                min_layers: 3,
            },
        )
        .unwrap();

    assert!(!decision.quorum_met);
    assert_eq!(decision.label.as_deref(), Some("Concept"));
    assert!(decision.properties.is_none());
    assert_layer_ids(&decision.agreeing_layers, &["team", "alice"]);
    assert!(decision.dissenting_layers.is_empty());
}

#[test]
fn evaluate_consensus_requires_minimum_total_layers() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    for layer_id in ["alice", "bob"] {
        let layer = stack.get_layer(layer_id).unwrap();
        insert_node_with_properties(layer, "cons-q3", "Concept", &[("name", Value::String("agreed".into()))]);
    }

    let decision = stack
        .evaluate_consensus(
            "cons-q3",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 3,
            },
        )
        .unwrap();

    assert!(!decision.quorum_met);
    assert_eq!(decision.total_layers, 2);
    assert_layer_ids(&decision.agreeing_layers, &["alice", "bob"]);
}

#[test]
fn evaluate_consensus_reports_dissenting_layers_when_quorum_met() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack.add_layer(Box::new(layer("carol", 30)));

    for layer_id in ["team", "alice", "bob"] {
        let layer = stack.get_layer(layer_id).unwrap();
        insert_node_with_properties(
            layer,
            "cons-q4",
            "Concept",
            &[("name", Value::String("majority".into()))],
        );
    }
    let carol = stack.get_layer("carol").unwrap();
    insert_node_with_properties(
        carol,
        "cons-q4",
        "Concept",
        &[("name", Value::String("minority".into()))],
    );

    let decision = stack
        .evaluate_consensus("cons-q4", "shared", ConsensusConfig::default())
        .unwrap();

    assert!(decision.quorum_met);
    assert_layer_ids(&decision.agreeing_layers, &["team", "alice", "bob"]);
    assert_layer_ids(&decision.dissenting_layers, &["carol"]);
}

#[test]
fn evaluate_consensus_treats_label_mismatch_as_disagreement() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    insert_node_with_properties(
        stack.get_layer("alice").unwrap(),
        "cons-q5",
        "Concept",
        &[("name", Value::String("same".into()))],
    );
    insert_node_with_properties(
        stack.get_layer("bob").unwrap(),
        "cons-q5",
        "Topic",
        &[("name", Value::String("same".into()))],
    );

    let decision = stack
        .evaluate_consensus(
            "cons-q5",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 2,
            },
        )
        .unwrap();

    assert!(!decision.quorum_met);
    assert_eq!(decision.label.as_deref(), Some("Concept"));
    assert_layer_ids(&decision.agreeing_layers, &["alice"]);
}

#[test]
fn evaluate_consensus_ignores_system_properties_when_grouping() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    insert_node_with_properties(
        stack.get_layer("alice").unwrap(),
        "cons-q6",
        "Concept",
        &[
            ("name", Value::String("same".into())),
            ("updated_at", Value::Int64(100)),
            ("_provenance_origin_layer", Value::String("alice".into())),
        ],
    );
    insert_node_with_properties(
        stack.get_layer("bob").unwrap(),
        "cons-q6",
        "Concept",
        &[
            ("name", Value::String("same".into())),
            ("updated_at", Value::Int64(200)),
            ("_provenance_origin_layer", Value::String("bob".into())),
        ],
    );

    let decision = stack
        .evaluate_consensus(
            "cons-q6",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 2,
            },
        )
        .unwrap();

    assert!(decision.quorum_met);
    assert_eq!(
        decision.properties.as_ref().unwrap().get("name"),
        Some(&Value::String("same".into()))
    );
    assert!(!decision.properties.as_ref().unwrap().contains_key("updated_at"));
    assert_layer_ids(&decision.agreeing_layers, &["alice", "bob"]);
}

#[test]
fn evaluate_consensus_breaks_ties_by_highest_priority_group() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team_a", 5)));
    stack.add_layer(Box::new(layer("team_b", 10)));
    stack.add_layer(Box::new(layer("private_a", 20)));
    stack.add_layer(Box::new(layer("private_b", 30)));

    for layer_id in ["team_a", "team_b"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cons-q7",
            "Concept",
            &[("name", Value::String("alpha".into()))],
        );
    }
    for layer_id in ["private_a", "private_b"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cons-q7",
            "Concept",
            &[("name", Value::String("beta".into()))],
        );
    }

    let decision = stack
        .evaluate_consensus(
            "cons-q7",
            "shared",
            ConsensusConfig {
                quorum_k: 3,
                min_layers: 3,
            },
        )
        .unwrap();

    assert!(!decision.quorum_met);
    assert_layer_ids(&decision.agreeing_layers, &["team_a", "team_b"]);
    assert_eq!(decision.label.as_deref(), Some("Concept"));
}

#[test]
fn evaluate_consensus_errors_for_missing_shared_layer() {
    let stack = build_stack();

    let err = stack
        .evaluate_consensus("cons-q8", "missing-shared", ConsensusConfig::default())
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

// ── Consensus promotion tests ────────────────────────────────────

/// Builds a stack with shared (0) and three user layers for consensus tests.
fn build_consensus_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack
}

#[test]
fn promote_by_consensus_succeeds_when_quorum_met() {
    let mut stack = build_consensus_stack();

    for layer_id in ["team", "alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cp-1",
            "Concept",
            &[
                ("name", Value::String("agreed".into())),
                ("confidence", Value::Int64(9)),
            ],
        );
    }

    let result = stack
        .promote_by_consensus("cp-1", "shared", ConsensusConfig::default(), "system")
        .unwrap();

    let (decision, import) = result.expect("quorum should be met");
    assert!(decision.quorum_met);
    assert_eq!(import.canonical_id, "cp-1");

    // Node exists in shared layer.
    let shared = stack.get_layer("shared").unwrap();
    let sg = shared.export_subgraph("cp-1").unwrap();
    assert_eq!(sg.label, "Concept");

    // Provenance fields are correct.
    assert_eq!(
        sg.properties.get("_provenance_promoted_from"),
        Some(&Value::String("team".into()))
    );
    assert_eq!(
        sg.properties.get("_provenance_promoted_by"),
        Some(&Value::String("system".into()))
    );
    assert_eq!(
        sg.properties.get("_provenance_agreeing_layers"),
        Some(&Value::String("team,alice,bob".into()))
    );
    assert!(
        !sg.properties.contains_key("_provenance_dissenting_layers"),
        "no dissenters expected"
    );
}

#[test]
fn promote_by_consensus_returns_none_when_quorum_not_met() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    insert_named_node(stack.get_layer("alice").unwrap(), "cp-2", "Concept", "v1");

    let result = stack
        .promote_by_consensus(
            "cp-2",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 2,
            },
            "system",
        )
        .unwrap();

    assert!(result.is_none());

    // Node should NOT exist in shared layer.
    let shared = stack.get_layer("shared").unwrap();
    assert!(shared.node_by_canonical_id("cp-2").unwrap().is_none());
}

#[test]
fn promote_by_consensus_records_dissenting_layers() {
    let mut stack = build_consensus_stack();
    stack.add_layer(Box::new(layer("carol", 30)));

    for layer_id in ["team", "alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cp-3",
            "Concept",
            &[("name", Value::String("majority".into()))],
        );
    }
    insert_node_with_properties(
        stack.get_layer("carol").unwrap(),
        "cp-3",
        "Concept",
        &[("name", Value::String("minority".into()))],
    );

    let (decision, _) = stack
        .promote_by_consensus("cp-3", "shared", ConsensusConfig::default(), "system")
        .unwrap()
        .expect("quorum should be met");

    assert_layer_ids(&decision.dissenting_layers, &["carol"]);
    assert_layer_ids(&decision.agreeing_layers, &["team", "alice", "bob"]);

    // Verify provenance on the shared node.
    let shared = stack.get_layer("shared").unwrap();
    let sg = shared.export_subgraph("cp-3").unwrap();
    assert_eq!(
        sg.properties.get("_provenance_agreeing_layers"),
        Some(&Value::String("team,alice,bob".into()))
    );
    assert_eq!(
        sg.properties.get("_provenance_dissenting_layers"),
        Some(&Value::String("carol".into()))
    );
}

#[test]
fn promote_by_consensus_source_nodes_remain() {
    let mut stack = build_consensus_stack();

    for layer_id in ["team", "alice", "bob"] {
        insert_named_node(stack.get_layer(layer_id).unwrap(), "cp-4", "Concept", "same");
    }

    stack
        .promote_by_consensus("cp-4", "shared", ConsensusConfig::default(), "system")
        .unwrap()
        .expect("quorum should be met");

    // All source nodes still exist (copy semantics).
    for layer_id in ["team", "alice", "bob"] {
        let layer = stack.get_layer(layer_id).unwrap();
        assert!(
            layer.node_by_canonical_id("cp-4").unwrap().is_some(),
            "node should still exist in {layer_id}"
        );
    }
}

#[test]
fn promote_by_consensus_records_timeline_entry() {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("shared", 0)));
    stack.add_layer(Box::new(cdc_layer("team", 5)));
    stack.add_layer(Box::new(cdc_layer("alice", 10)));
    stack.add_layer(Box::new(cdc_layer("bob", 20)));

    for layer_id in ["team", "alice", "bob"] {
        insert_named_node(stack.get_layer(layer_id).unwrap(), "cp-5", "Concept", "agreed");
    }

    stack
        .promote_by_consensus("cp-5", "shared", ConsensusConfig::default(), "system")
        .unwrap()
        .expect("quorum should be met");

    let entries = timeline.query_entity("cp-5").unwrap();
    assert_eq!(entries.len(), 1);

    let entry = &entries[0];
    assert_eq!(entry.actor, "system");
    assert_eq!(entry.entity_id, "cp-5");
    assert_eq!(entry.entity_kind, EntityKind::Node);
    assert_eq!(
        entry.action,
        ChangeAction::ConsensusPromote {
            from: LayerId::new("team").unwrap(),
            to: LayerId::new("shared").unwrap(),
        }
    );
    assert!(entry.before.is_some());
    assert!(entry.after.is_some());
}

#[test]
fn promote_by_consensus_on_an_audited_stack_with_no_timeline_is_refused_before_it_writes() {
    let mut stack = LayerStack::new();
    for (id, priority) in [("shared", 0), ("team", 5), ("alice", 10), ("bob", 20)] {
        stack.add_layer(Box::new(cdc_layer(id, priority)));
    }

    for layer_id in ["team", "alice", "bob"] {
        insert_named_node(stack.get_layer(layer_id).unwrap(), "cp-6", "Concept", "agreed");
    }

    let error = stack
        .promote_by_consensus("cp-6", "shared", ConsensusConfig::default(), "system")
        .unwrap_err();

    assert!(
        matches!(error, elastane_engine::Error::AuditUnavailable { .. }),
        "{error}"
    );
    assert!(
        stack
            .get_layer("shared")
            .unwrap()
            .node_by_canonical_id("cp-6")
            .unwrap()
            .is_none()
    );
}

#[test]
fn promote_by_consensus_errors_for_missing_shared_layer() {
    let mut stack = build_consensus_stack();

    let err = stack
        .promote_by_consensus("cp-7", "missing-shared", ConsensusConfig::default(), "system")
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

// ── Conflict reporting tests ────────────────────────────────────

#[test]
fn report_conflicts_shows_all_groups_when_quorum_met() {
    let mut stack = build_consensus_stack();
    stack.add_layer(Box::new(layer("carol", 30)));

    for layer_id in ["team", "alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cr-1",
            "Concept",
            &[("name", Value::String("majority".into()))],
        );
    }
    insert_node_with_properties(
        stack.get_layer("carol").unwrap(),
        "cr-1",
        "Concept",
        &[("name", Value::String("minority".into()))],
    );

    let report = stack
        .report_conflicts("cr-1", "shared", ConsensusConfig::default())
        .unwrap();

    assert!(report.quorum_met);
    assert_eq!(report.total_layers, 4);
    assert_eq!(report.groups.len(), 2);

    // First group is the winner.
    let winner = &report.groups[0];
    assert!(winner.is_winner);
    assert_eq!(winner.layer_count, 3);
    assert_eq!(winner.properties.get("name"), Some(&Value::String("majority".into())));
    assert_layer_ids(&winner.layers, &["team", "alice", "bob"]);

    // Second group is the dissenter.
    let dissenter = &report.groups[1];
    assert!(!dissenter.is_winner);
    assert_eq!(dissenter.layer_count, 1);
    assert_eq!(
        dissenter.properties.get("name"),
        Some(&Value::String("minority".into()))
    );
    assert_layer_ids(&dissenter.layers, &["carol"]);
}

#[test]
fn report_conflicts_shows_competing_groups_when_quorum_not_met() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team_a", 5)));
    stack.add_layer(Box::new(layer("team_b", 10)));
    stack.add_layer(Box::new(layer("private_a", 20)));
    stack.add_layer(Box::new(layer("private_b", 30)));

    for layer_id in ["team_a", "team_b"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cr-2",
            "Concept",
            &[("name", Value::String("alpha".into()))],
        );
    }
    for layer_id in ["private_a", "private_b"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cr-2",
            "Concept",
            &[("name", Value::String("beta".into()))],
        );
    }

    let report = stack
        .report_conflicts(
            "cr-2",
            "shared",
            ConsensusConfig {
                quorum_k: 3,
                min_layers: 3,
            },
        )
        .unwrap();

    assert!(!report.quorum_met);
    assert_eq!(report.total_layers, 4);
    assert_eq!(report.groups.len(), 2);

    // Winner is the higher-priority group (team_a has priority 5).
    let winner = &report.groups[0];
    assert!(winner.is_winner);
    assert_eq!(winner.properties.get("name"), Some(&Value::String("alpha".into())));
    assert_layer_ids(&winner.layers, &["team_a", "team_b"]);

    let other = &report.groups[1];
    assert!(!other.is_winner);
    assert_eq!(other.properties.get("name"), Some(&Value::String("beta".into())));
    assert_layer_ids(&other.layers, &["private_a", "private_b"]);
}

#[test]
fn report_conflicts_single_group_unanimous() {
    let stack = build_consensus_stack();

    for layer_id in ["team", "alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cr-3",
            "Concept",
            &[("name", Value::String("agreed".into()))],
        );
    }

    let report = stack
        .report_conflicts("cr-3", "shared", ConsensusConfig::default())
        .unwrap();

    assert!(report.quorum_met);
    assert_eq!(report.groups.len(), 1);

    let group = &report.groups[0];
    assert!(group.is_winner);
    assert_eq!(group.layer_count, 3);
    assert_layer_ids(&group.layers, &["team", "alice", "bob"]);
}

#[test]
fn report_conflicts_no_candidates() {
    let stack = build_consensus_stack();

    let report = stack
        .report_conflicts("cr-4", "shared", ConsensusConfig::default())
        .unwrap();

    assert!(!report.quorum_met);
    assert_eq!(report.total_layers, 0);
    assert!(report.groups.is_empty());
}

#[test]
fn report_conflicts_three_way_split() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack.add_layer(Box::new(layer("carol", 30)));

    insert_node_with_properties(
        stack.get_layer("alice").unwrap(),
        "cr-5",
        "Concept",
        &[("name", Value::String("version-a".into()))],
    );
    insert_node_with_properties(
        stack.get_layer("bob").unwrap(),
        "cr-5",
        "Concept",
        &[("name", Value::String("version-b".into()))],
    );
    insert_node_with_properties(
        stack.get_layer("carol").unwrap(),
        "cr-5",
        "Concept",
        &[("name", Value::String("version-c".into()))],
    );

    let report = stack
        .report_conflicts(
            "cr-5",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 2,
            },
        )
        .unwrap();

    assert!(!report.quorum_met);
    assert_eq!(report.groups.len(), 3);

    // Winner is the group with highest priority (alice, priority 10).
    assert!(report.groups[0].is_winner);
    assert_layer_ids(&report.groups[0].layers, &["alice"]);
    assert!(!report.groups[1].is_winner);
    assert!(!report.groups[2].is_winner);
}

#[test]
fn report_conflicts_group_properties_exclude_system_fields() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));

    insert_node_with_properties(
        stack.get_layer("alice").unwrap(),
        "cr-6",
        "Concept",
        &[
            ("name", Value::String("same".into())),
            ("updated_at", Value::Int64(100)),
            ("_provenance_origin_layer", Value::String("alice".into())),
        ],
    );
    insert_node_with_properties(
        stack.get_layer("bob").unwrap(),
        "cr-6",
        "Concept",
        &[
            ("name", Value::String("same".into())),
            ("updated_at", Value::Int64(200)),
            ("_provenance_origin_layer", Value::String("bob".into())),
        ],
    );

    let report = stack
        .report_conflicts(
            "cr-6",
            "shared",
            ConsensusConfig {
                quorum_k: 2,
                min_layers: 2,
            },
        )
        .unwrap();

    assert!(report.quorum_met);
    assert_eq!(report.groups.len(), 1);

    let group = &report.groups[0];
    assert_eq!(group.properties.get("name"), Some(&Value::String("same".into())));
    assert!(!group.properties.contains_key("updated_at"));
    assert!(!group.properties.contains_key("_provenance_origin_layer"));
}

#[test]
fn report_conflicts_decision_matches_evaluate_consensus() {
    let mut stack = build_consensus_stack();
    stack.add_layer(Box::new(layer("carol", 30)));

    for layer_id in ["team", "alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "cr-7",
            "Concept",
            &[("name", Value::String("majority".into()))],
        );
    }
    insert_node_with_properties(
        stack.get_layer("carol").unwrap(),
        "cr-7",
        "Concept",
        &[("name", Value::String("minority".into()))],
    );

    let decision = stack
        .evaluate_consensus("cr-7", "shared", ConsensusConfig::default())
        .unwrap();
    let report = stack
        .report_conflicts("cr-7", "shared", ConsensusConfig::default())
        .unwrap();

    assert_eq!(report.decision, decision);
}

#[test]
fn report_conflicts_errors_for_missing_shared_layer() {
    let stack = build_consensus_stack();

    let err = stack
        .report_conflicts("cr-8", "missing-shared", ConsensusConfig::default())
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

// ── Promote tests ────────────────────────────────────────────────

#[test]
fn promote_copies_node_to_target() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "node-1", "Concept");

    let result = stack.promote("node-1", "private", "shared", "alice").unwrap();
    assert_eq!(result.canonical_id, "node-1");

    // Node exists in target.
    let shared = stack.get_layer("shared").unwrap();
    assert!(shared.node_by_canonical_id("node-1").unwrap().is_some());

    // Node still exists in source (copy semantics).
    let private = stack.get_layer("private").unwrap();
    assert!(private.node_by_canonical_id("node-1").unwrap().is_some());
}

#[test]
fn promote_sets_provenance_fields() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "node-2", "Concept");

    stack.promote("node-2", "private", "shared", "alice").unwrap();

    let shared = stack.get_layer("shared").unwrap();
    let subgraph = shared.export_subgraph("node-2").unwrap();

    let props = &subgraph.properties;
    assert_eq!(
        props.get("_provenance_origin_layer"),
        Some(&Value::String("private".into()))
    );
    assert_eq!(
        props.get("_provenance_promoted_from"),
        Some(&Value::String("private".into()))
    );
    assert_eq!(
        props.get("_provenance_promoted_by"),
        Some(&Value::String("alice".into()))
    );
    assert!(props.contains_key("_provenance_transferred_at"));
    assert!(props.contains_key("_provenance_created_at"));
    assert_eq!(
        props.get("_provenance_created_by"),
        Some(&Value::String("alice".into()))
    );
    // Demotion fields should not be present.
    assert!(!props.contains_key("_provenance_demoted_from"));
    assert!(!props.contains_key("_provenance_demoted_by"));
}

#[test]
fn promote_wrong_direction_errors() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "node-3", "Concept");

    let err = stack.promote("node-3", "shared", "private", "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("invalid transfer direction"), "got: {msg}");
}

#[test]
fn promote_nonexistent_source_layer_errors() {
    let mut stack = build_stack();

    let err = stack.promote("node-4", "nonexistent", "shared", "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn promote_nonexistent_target_layer_errors() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "node-5", "Concept");

    let err = stack.promote("node-5", "private", "nonexistent", "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn promote_nonexistent_node_errors() {
    let mut stack = build_stack();

    let err = stack.promote("no-such-node", "private", "shared", "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("node not found"), "got: {msg}");
}

#[test]
fn promote_reports_dropped_edges() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "src-node", "Concept");
    insert_node(private, "tgt-node", "Concept");
    private
        .insert_edge("src-node", "tgt-node", "RELATES_TO", HashMap::new())
        .unwrap();

    // Target node does not exist in "shared", so edge should be dropped.
    let result = stack.promote("src-node", "private", "shared", "alice").unwrap();
    assert_eq!(result.edges_imported, 0);
    assert_eq!(result.dropped_edges.len(), 1);
    assert_eq!(result.dropped_edges[0].0, "tgt-node");
    assert_eq!(result.dropped_edges[0].1, "RELATES_TO");
}

#[test]
fn promote_imports_edges_to_existing_targets() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "a", "Concept");
    insert_node(private, "b", "Concept");
    private.insert_edge("a", "b", "LINKS_TO", HashMap::new()).unwrap();

    // Pre-create target "b" in shared so edge can be imported.
    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "b", "Concept");

    let result = stack.promote("a", "private", "shared", "alice").unwrap();
    assert_eq!(result.edges_imported, 1);
    assert!(result.dropped_edges.is_empty());
}

// ── Demote tests ─────────────────────────────────────────────────

#[test]
fn demote_copies_node_to_target() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "node-d1", "Concept");

    let result = stack.demote("node-d1", "shared", "private", "bob").unwrap();
    assert_eq!(result.canonical_id, "node-d1");

    // Node exists in target.
    let private = stack.get_layer("private").unwrap();
    assert!(private.node_by_canonical_id("node-d1").unwrap().is_some());

    // Node still exists in source.
    let shared = stack.get_layer("shared").unwrap();
    assert!(shared.node_by_canonical_id("node-d1").unwrap().is_some());
}

#[test]
fn demote_sets_provenance_fields() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "node-d2", "Concept");

    stack.demote("node-d2", "shared", "private", "bob").unwrap();

    let private = stack.get_layer("private").unwrap();
    let subgraph = private.export_subgraph("node-d2").unwrap();

    let props = &subgraph.properties;
    assert_eq!(
        props.get("_provenance_origin_layer"),
        Some(&Value::String("shared".into()))
    );
    assert_eq!(
        props.get("_provenance_demoted_from"),
        Some(&Value::String("shared".into()))
    );
    assert_eq!(props.get("_provenance_demoted_by"), Some(&Value::String("bob".into())));
    assert!(props.contains_key("_provenance_transferred_at"));
    // Promotion fields should not be present.
    assert!(!props.contains_key("_provenance_promoted_from"));
    assert!(!props.contains_key("_provenance_promoted_by"));
}

#[test]
fn demote_wrong_direction_errors() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "node-d3", "Concept");

    let err = stack.demote("node-d3", "private", "shared", "bob").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("invalid transfer direction"), "got: {msg}");
}

#[test]
fn demote_reports_dropped_edges() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "d-src", "Concept");
    insert_node(shared, "d-tgt", "Concept");
    shared
        .insert_edge("d-src", "d-tgt", "DEPENDS_ON", HashMap::new())
        .unwrap();

    // Target does not exist in "private", so edge should be dropped.
    let result = stack.demote("d-src", "shared", "private", "bob").unwrap();
    assert_eq!(result.edges_imported, 0);
    assert_eq!(result.dropped_edges.len(), 1);
    assert_eq!(result.dropped_edges[0].0, "d-tgt");
    assert_eq!(result.dropped_edges[0].1, "DEPENDS_ON");
}

// ── Upsert tests ────────────────────────────────────────────────

fn upsert_props(canonical_id: &str, body: &str) -> HashMap<String, Value> {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props
}

#[test]
fn upsert_node_creates_when_absent() {
    let stack = build_unaudited_stack();

    let (cid, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("up-1", "first"), &[], "alice")
        .unwrap();

    assert_eq!(cid, "up-1");
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Created);

    let private = stack.get_layer("private").unwrap();
    assert!(private.node_by_canonical_id("up-1").unwrap().is_some());
    let exported = private.export_subgraph("up-1").unwrap();
    assert_eq!(exported.properties.get("body"), Some(&Value::String("first".into())));
}

#[test]
fn upsert_node_returns_unchanged_when_diff_is_empty() {
    let stack = build_unaudited_stack();

    stack
        .upsert_node("private", "Memory", upsert_props("up-2", "same"), &[], "alice")
        .unwrap();
    let (_, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("up-2", "same"), &[], "alice")
        .unwrap();

    assert_eq!(outcome, elastane_engine::UpsertOutcome::Unchanged);
}

#[test]
fn upsert_node_returns_unchanged_when_only_non_diffable_keys_differ() {
    let stack = build_unaudited_stack();

    let mut first = upsert_props("up-3", "stable");
    first.insert("embedding".to_owned(), Value::from(vec![1.0_f32, 2.0, 3.0].as_slice()));
    stack
        .upsert_node("private", "Memory", first, &["embedding"], "alice")
        .unwrap();

    let mut second = upsert_props("up-3", "stable");
    second.insert("embedding".to_owned(), Value::from(vec![9.0_f32, 9.0, 9.0].as_slice()));
    let (_, outcome) = stack
        .upsert_node("private", "Memory", second, &["embedding"], "alice")
        .unwrap();

    assert_eq!(outcome, elastane_engine::UpsertOutcome::Unchanged);

    // No write happened on the no-op path: stored embedding is still the original.
    let private = stack.get_layer("private").unwrap();
    let exported = private.export_subgraph("up-3").unwrap();
    let stored = exported.properties.get("embedding").expect("embedding present");
    assert_eq!(
        stored,
        &Value::from(vec![1.0_f32, 2.0, 3.0].as_slice()),
        "no-op upsert must not overwrite non_diffable properties"
    );
}

#[test]
fn upsert_node_replaces_properties_on_real_update() {
    let stack = build_unaudited_stack();

    stack
        .upsert_node("private", "Memory", upsert_props("up-4", "old"), &[], "alice")
        .unwrap();
    let (_, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("up-4", "new"), &[], "alice")
        .unwrap();

    assert_eq!(outcome, elastane_engine::UpsertOutcome::Updated);

    let private = stack.get_layer("private").unwrap();
    let exported = private.export_subgraph("up-4").unwrap();
    assert_eq!(exported.properties.get("body"), Some(&Value::String("new".into())));
}

#[test]
fn upsert_node_is_layer_scoped() {
    let stack = build_unaudited_stack();

    insert_node_with_properties(
        stack.get_layer("shared").unwrap(),
        "up-5",
        "Memory",
        &[("body", Value::String("shared-body".into()))],
    );
    insert_node_with_properties(
        stack.get_layer("private").unwrap(),
        "up-5",
        "Memory",
        &[("body", Value::String("private-body".into()))],
    );

    let (_, outcome) = stack
        .upsert_node(
            "private",
            "Memory",
            upsert_props("up-5", "private-body-new"),
            &[],
            "alice",
        )
        .unwrap();
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Updated);

    let shared = stack.get_layer("shared").unwrap();
    let shared_props = shared.export_subgraph("up-5").unwrap();
    assert_eq!(
        shared_props.properties.get("body"),
        Some(&Value::String("shared-body".into())),
        "sibling layer's node must not be touched"
    );

    let private = stack.get_layer("private").unwrap();
    let private_props = private.export_subgraph("up-5").unwrap();
    assert_eq!(
        private_props.properties.get("body"),
        Some(&Value::String("private-body-new".into())),
    );
}

#[test]
fn upsert_node_returns_layer_not_found_for_unknown_layer() {
    let stack = build_stack();

    let err = stack
        .upsert_node("nonexistent", "Memory", upsert_props("up-6", "x"), &[], "alice")
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn upsert_node_returns_invalid_canonical_id_when_missing() {
    let stack = build_unaudited_stack();

    let mut props = HashMap::new();
    props.insert("body".to_owned(), Value::String("orphan".into()));

    let err = stack.upsert_node("private", "Memory", props, &[], "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("missing canonical_id"), "got: {msg}");
}

#[test]
fn upsert_node_records_create_timeline_entry_on_first_insert() {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("private", 10)));

    let (_, outcome) = in_transaction(&mut stack, "private", |tx| {
        tx.upsert_node("private", "Memory", upsert_props("up-tl1", "first"), &[], "alice")
            .unwrap()
    });
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Created);

    let entries = timeline.query_entity("up-tl1").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, ChangeAction::Create);
    assert_eq!(entries[0].actor, "alice");
}

#[test]
fn upsert_node_records_no_timeline_entry_on_unchanged() {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("private", 10)));

    in_transaction(&mut stack, "private", |tx| {
        tx.upsert_node("private", "Memory", upsert_props("up-tl2", "same"), &[], "alice")
            .unwrap();
    });
    // The first transaction copied its Create entry, so the next assertion reflects only the no-op call.
    let before = timeline.query_entity("up-tl2").unwrap().len();
    let (_, outcome) = in_transaction(&mut stack, "private", |tx| {
        tx.upsert_node("private", "Memory", upsert_props("up-tl2", "same"), &[], "alice")
            .unwrap()
    });
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Unchanged);

    let after = timeline.query_entity("up-tl2").unwrap().len();
    assert_eq!(before, after, "no-op upsert must not append timeline entries");
}

#[test]
fn upsert_node_records_update_timeline_entry_on_real_change() {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("private", 10)));

    in_transaction(&mut stack, "private", |tx| {
        tx.upsert_node("private", "Memory", upsert_props("up-tl3", "old"), &[], "alice")
            .unwrap();
    });
    let (_, outcome) = in_transaction(&mut stack, "private", |tx| {
        tx.upsert_node("private", "Memory", upsert_props("up-tl3", "new"), &[], "alice")
            .unwrap()
    });
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Updated);

    let entries = timeline.query_entity("up-tl3").unwrap();
    assert_eq!(entries.len(), 2, "expected one Create + one Update entry");
    assert_eq!(entries[0].action, ChangeAction::Create);
    assert_eq!(entries[1].action, ChangeAction::Update);
    assert_eq!(entries[1].actor, "alice");

    // grafeo::Value serializes as tagged enum: {"String": "value"}
    let before = entries[1].before.as_ref().expect("Update entry must have before");
    let before_obj = before.as_object().unwrap();
    assert_eq!(before_obj.get("body"), Some(&serde_json::json!({"String": "old"})));

    let after = entries[1].after.as_ref().expect("Update entry must have after");
    let after_obj = after.as_object().unwrap();
    assert_eq!(after_obj.get("body"), Some(&serde_json::json!({"String": "new"})));
}

/// Reads a stored property from every copy of `canonical_id` in `layer`, ordered by `inserted_at`.
fn copies_property(layer: &dyn Layer, canonical_id: &str, key: &str) -> Vec<Value> {
    let result = layer
        .execute_query(&format!(
            "MATCH (n {{canonical_id: '{canonical_id}'}}) RETURN n.inserted_at AS stamp, n.{key} AS stored ORDER BY stamp"
        ))
        .unwrap();
    result.rows().iter().map(|row| row[1].clone()).collect()
}

#[test]
fn upsert_node_at_stamps_the_new_copy_and_retires_the_old_one_at_one_time() {
    let stack = build_unaudited_stack();
    let private = stack.get_layer("private").unwrap();

    stack
        .upsert_node_at("private", "Memory", upsert_props("wt-1", "v1"), &[], "alice", Some(100))
        .unwrap();
    stack
        .upsert_node_at("private", "Memory", upsert_props("wt-1", "v2"), &[], "alice", Some(200))
        .unwrap();
    stack
        .upsert_node_at("private", "Memory", upsert_props("wt-1", "v3"), &[], "alice", Some(300))
        .unwrap();

    // Each copy is retired when its successor is inserted, and the live copy has no retire time.
    assert_eq!(
        copies_property(private, "wt-1", "retired_at"),
        vec![Value::Int64(200), Value::Int64(300), Value::Null]
    );
    assert_eq!(
        copies_property(private, "wt-1", "inserted_at"),
        vec![Value::Int64(100), Value::Int64(200), Value::Int64(300)]
    );
}

#[test]
fn upsert_node_without_a_write_time_uses_one_clock_reading_for_both_stamps() {
    let stack = build_unaudited_stack();
    let private = stack.get_layer("private").unwrap();

    stack
        .upsert_node("private", "Memory", upsert_props("wt-2", "v1"), &[], "alice")
        .unwrap();
    stack
        .upsert_node("private", "Memory", upsert_props("wt-2", "v2"), &[], "alice")
        .unwrap();

    let retired = copies_property(private, "wt-2", "retired_at");
    let inserted = copies_property(private, "wt-2", "inserted_at");
    assert_eq!(
        retired[0], inserted[1],
        "the old copy's span ends where the new one's begins"
    );
    assert_eq!(retired[1], Value::Null);
}

#[test]
fn an_unchanged_upsert_adds_no_copy_and_keeps_inserted_at() {
    let stack = build_unaudited_stack();
    let private = stack.get_layer("private").unwrap();

    stack
        .upsert_node_at(
            "private",
            "Memory",
            upsert_props("wt-3", "same"),
            &[],
            "alice",
            Some(100),
        )
        .unwrap();
    let (_, outcome) = stack
        .upsert_node_at(
            "private",
            "Memory",
            upsert_props("wt-3", "same"),
            &[],
            "alice",
            Some(200),
        )
        .unwrap();

    assert_eq!(outcome, elastane_engine::UpsertOutcome::Unchanged);
    assert_eq!(copies_property(private, "wt-3", "inserted_at"), vec![Value::Int64(100)]);
}

#[test]
fn insert_node_at_and_remove_node_at_take_the_callers_write_time() {
    let stack = build_unaudited_stack();
    let private = stack.get_layer("private").unwrap();

    stack
        .insert_node_at("private", "Memory", upsert_props("wt-4", "v1"), "alice", Some(100))
        .unwrap();
    assert!(stack.remove_node_at("private", "wt-4", "alice", Some(250)).unwrap());

    assert_eq!(copies_property(private, "wt-4", "inserted_at"), vec![Value::Int64(100)]);
    assert_eq!(copies_property(private, "wt-4", "retired_at"), vec![Value::Int64(250)]);
}

#[test]
fn two_rewrites_at_one_requested_time_still_get_distinct_stamps() {
    let stack = build_unaudited_stack();
    let private = stack.get_layer("private").unwrap();

    for version in ["v1", "v2", "v3"] {
        stack
            .upsert_node_at(
                "private",
                "Memory",
                upsert_props("wt-5", version),
                &[],
                "alice",
                Some(100),
            )
            .unwrap();
    }

    // The requested time is honored for the first copy and raised for each later rewrite.
    assert_eq!(
        copies_property(private, "wt-5", "inserted_at"),
        vec![Value::Int64(100), Value::Int64(101), Value::Int64(102)]
    );
    assert_eq!(
        copies_property(private, "wt-5", "retired_at"),
        vec![Value::Int64(101), Value::Int64(102), Value::Null]
    );
    assert!(stack.remove_node("private", "wt-5", "alice").unwrap());
    assert!(
        stack.unretire_node("private", "wt-5", "alice").unwrap(),
        "the copies are told apart, so a revive does not meet a tie"
    );
}

#[test]
fn rewrites_stamp_above_a_copy_inserted_in_the_future() {
    let ahead = elastane_core::now_epoch_millis() + 3_600_000;
    let stack = build_unaudited_stack();
    let shared = stack.get_layer("shared").unwrap();

    shared
        .insert_node_at("Memory", upsert_props("wt-6", "v1"), Some(ahead))
        .unwrap();
    stack.certify("wt-6", "shared", "alice", None).unwrap();
    stack.revoke_certification("wt-6", "shared", "alice").unwrap();

    // Each rewrite lands above everything stamped before it, whatever the clock reads.
    let inserted: Vec<i64> = copies_property(shared, "wt-6", "inserted_at")
        .into_iter()
        .map(|v| match v {
            Value::Int64(at) => at,
            other => panic!("unexpected stamp {other:?}"),
        })
        .collect();
    assert_eq!(inserted, vec![ahead, ahead + 1, ahead + 2]);
    assert_eq!(
        copies_property(shared, "wt-6", "retired_at"),
        vec![Value::Int64(ahead + 1), Value::Int64(ahead + 2), Value::Null]
    );
}

#[test]
fn clear_decree_stamps_above_a_copy_inserted_in_the_future() {
    let ahead = elastane_core::now_epoch_millis() + 3_600_000;
    let stack = build_unaudited_stack();
    let shared = stack.get_layer("shared").unwrap();

    let mut properties = upsert_props("wt-7", "v1");
    properties.insert("_decree_strength".to_owned(), Value::String("binding".into()));
    shared.insert_node_at("Memory", properties, Some(ahead)).unwrap();
    stack.clear_decree("wt-7", "shared", "alice").unwrap();

    assert_eq!(
        copies_property(shared, "wt-7", "inserted_at"),
        vec![Value::Int64(ahead), Value::Int64(ahead + 1)]
    );
    assert_eq!(
        copies_property(shared, "wt-7", "retired_at"),
        vec![Value::Int64(ahead + 1), Value::Null]
    );
}

#[test]
fn insert_edge_between_instances_through_the_stack_records_the_source_update() {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("private", 10)));

    in_transaction(&mut stack, "private", |tx| {
        for (version, at) in [("old", 100), ("new", 200)] {
            tx.upsert_node_at(
                "private",
                "Memory",
                upsert_props("sec", version),
                &[],
                "alice",
                Some(at),
            )
            .unwrap();
        }
        tx.upsert_node_at("private", "Memory", upsert_props("gone", "v1"), &[], "alice", Some(100))
            .unwrap();
        tx.remove_node_at("private", "gone", "alice", Some(150)).unwrap();
    });

    let from = elastane_core::NodeInstance {
        canonical_id: "sec",
        inserted_at: 200,
    };
    let to = elastane_core::NodeInstance {
        canonical_id: "gone",
        inserted_at: 100,
    };
    let stale = elastane_core::NodeInstance {
        canonical_id: "gone",
        inserted_at: 101,
    };
    in_transaction(&mut stack, "private", |tx| {
        assert!(
            tx.insert_edge_between_instances("private", &from, &to, "SUPERSEDES", HashMap::new(), "alice")
                .unwrap()
        );
        assert!(
            !tx.insert_edge_between_instances("private", &from, &stale, "SUPERSEDES", HashMap::new(), "alice")
                .unwrap()
        );
    });

    let private = stack.get_layer("private").unwrap();
    let edges = private
        .execute_query("MATCH (a)-[r:SUPERSEDES]->(b) RETURN a.body, b.canonical_id")
        .unwrap();
    assert_eq!(edges.row_count(), 1, "the edge leaves only the instance it names");
    assert_eq!(edges.rows()[0][0], Value::String("new".into()));
    assert_eq!(edges.rows()[0][1], Value::String("gone".into()));
}

// ── Transaction safety tests ────────────────────────────────────

#[test]
fn double_promote_succeeds() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "dp-1", "Concept");

    let r1 = stack.promote("dp-1", "private", "shared", "alice").unwrap();
    assert_eq!(r1.canonical_id, "dp-1");

    // Second promotion of the same node should also succeed.
    let r2 = stack.promote("dp-1", "private", "shared", "alice").unwrap();
    assert_eq!(r2.canonical_id, "dp-1");

    let shared = stack.get_layer("shared").unwrap();
    assert!(shared.node_by_canonical_id("dp-1").unwrap().is_some());
}

#[test]
fn promote_then_demote_roundtrip_preserves_data() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private_a", 10)));
    stack.add_layer(Box::new(layer("private_b", 20)));

    // Insert in private_a and promote to shared.
    let pa = stack.get_layer("private_a").unwrap();
    insert_node(pa, "rt-1", "Concept");

    stack.promote("rt-1", "private_a", "shared", "alice").unwrap();

    // Demote from shared to private_b.
    stack.demote("rt-1", "shared", "private_b", "bob").unwrap();

    // Node exists in all three layers.
    assert!(
        stack
            .get_layer("private_a")
            .unwrap()
            .node_by_canonical_id("rt-1")
            .unwrap()
            .is_some()
    );
    assert!(
        stack
            .get_layer("shared")
            .unwrap()
            .node_by_canonical_id("rt-1")
            .unwrap()
            .is_some()
    );
    assert!(
        stack
            .get_layer("private_b")
            .unwrap()
            .node_by_canonical_id("rt-1")
            .unwrap()
            .is_some()
    );

    // Demoted copy carries demotion provenance from the latest transfer.
    let pb = stack.get_layer("private_b").unwrap();
    let sg = pb.export_subgraph("rt-1").unwrap();
    let props = &sg.properties;
    assert_eq!(
        props.get("_provenance_demoted_from"),
        Some(&Value::String("shared".into()))
    );
    assert_eq!(props.get("_provenance_demoted_by"), Some(&Value::String("bob".into())));
    // The promoted_from field is inherited from the shared-layer copy's
    // properties (set during the first promote). import_subgraph merges
    // exported properties with the new provenance, so both are present.
    assert_eq!(
        props.get("_provenance_promoted_from"),
        Some(&Value::String("private_a".into()))
    );
}

#[test]
fn promote_after_edge_target_retired() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "ret-a", "Concept");
    insert_node(private, "ret-b", "Concept");
    private
        .insert_edge("ret-a", "ret-b", "LINKS_TO", HashMap::new())
        .unwrap();

    // Soft-delete the edge target.
    private.remove_node("ret-b").unwrap();

    // Promote the source node. The edge to the retired target should be
    // excluded at export time, so no dropped edges are reported either.
    let result = stack.promote("ret-a", "private", "shared", "alice").unwrap();
    assert_eq!(result.edges_imported, 0);
    assert!(result.dropped_edges.is_empty());
}

#[test]
fn promote_retired_node_errors() {
    let mut stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "gone-1", "Concept");
    private.remove_node("gone-1").unwrap();

    let err = stack.promote("gone-1", "private", "shared", "alice").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("node not found"), "got: {msg}");
}

#[test]
fn concurrent_promotions_from_different_sources() {
    let stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    for i in 0..8 {
        insert_node(private, &format!("cp-{i}"), "Concept");
    }

    // A transfer needs the stack exclusively, so the threads take turns the way the manager's lock makes them.
    let stack = std::sync::Mutex::new(stack);
    std::thread::scope(|s| {
        for i in 0..8 {
            let stack = &stack;
            s.spawn(move || {
                let mut stack = stack.lock().unwrap();
                stack.promote(&format!("cp-{i}"), "private", "shared", "alice").unwrap();
            });
        }
    });

    let stack = stack.into_inner().unwrap();
    let shared = stack.get_layer("shared").unwrap();
    for i in 0..8 {
        assert!(
            shared.node_by_canonical_id(&format!("cp-{i}")).unwrap().is_some(),
            "cp-{i} missing from shared"
        );
    }
}

#[test]
fn concurrent_promote_same_node() {
    let stack = build_stack();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "race-1", "Concept");

    let stack = std::sync::Mutex::new(stack);
    std::thread::scope(|s| {
        for _ in 0..4 {
            let stack = &stack;
            s.spawn(move || {
                let mut stack = stack.lock().unwrap();
                stack.promote("race-1", "private", "shared", "alice").unwrap();
            });
        }
    });

    let stack = stack.into_inner().unwrap();
    let shared = stack.get_layer("shared").unwrap();
    assert!(shared.node_by_canonical_id("race-1").unwrap().is_some());

    // Provenance should be valid regardless of which thread won.
    let sg = shared.export_subgraph("race-1").unwrap();
    assert_eq!(
        sg.properties.get("_provenance_origin_layer"),
        Some(&Value::String("private".into()))
    );
}

// ── Federated query tests ───────────────────────────────────────

/// Helper: find the name value for an entity with the given canonical_id.
fn find_entity_name(result: &LayeredQueryResult, canonical_id: &str) -> Option<String> {
    // Assumes columns are [canonical_id, name].
    let cid_col = result
        .columns
        .iter()
        .position(|c| c == "n.canonical_id" || c == "canonical_id")?;
    let name_col = result.columns.iter().position(|c| c == "n.name" || c == "name")?;
    for entity in &result.entities {
        if let Value::String(cid) = &entity.row[cid_col]
            && cid.as_str() == canonical_id
            && let Value::String(name) = &entity.row[name_col]
        {
            return Some(name.to_string());
        }
    }
    None
}

#[test]
fn query_returns_results_from_single_layer() {
    let stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "q-1", "Concept");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "shared");
    assert_eq!(result.entities[0].priority, Priority::new(0));
}

#[test]
fn query_deduplicates_by_canonical_id() {
    let stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "dup-1", "Concept", "shared-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "dup-1", "Concept", "private-version");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // Only one entity should be returned (deduped by canonical_id).
    assert_eq!(result.entities.len(), 1);
}

#[test]
fn query_higher_priority_wins() {
    let stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "hp-1", "Concept", "shared-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "hp-1", "Concept", "private-version");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    // Shared has priority 0 (higher), private has priority 10 (lower).
    assert_eq!(result.entities[0].layer.as_str(), "shared");
    assert_eq!(find_entity_name(&result, "hp-1"), Some("shared-version".to_string()));
}

// ── Decree resolution tests (query path) ───────────────────────

/// Inserts a Concept carrying a name and a `_decree_strength` marker.
fn insert_decree_concept(layer: &dyn Layer, canonical_id: &str, name: &str, strength: &str) {
    insert_node_with_properties(
        layer,
        canonical_id,
        "Concept",
        &[
            ("name", Value::String(name.into())),
            ("_decree_strength", Value::String(strength.into())),
        ],
    );
}

#[test]
fn query_decree_wins_under_higher_priority_wins() {
    let stack = build_stack();

    // Non-decree in shared (priority 0); binding decree in private (priority 10).
    insert_named_node(stack.get_layer("shared").unwrap(), "dq-hpw", "Concept", "shared-plain");
    insert_decree_concept(
        stack.get_layer("private").unwrap(),
        "dq-hpw",
        "private-decree",
        "binding",
    );

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(
        result.entities[0].layer.as_str(),
        "private",
        "the decree wins over the higher-authority copy"
    );
    assert_eq!(find_entity_name(&result, "dq-hpw"), Some("private-decree".to_string()));
}

#[test]
fn query_decree_wins_under_most_recent_wins() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    // Decree in shared (older); newer non-decree in private.
    insert_node_with_properties(
        stack.get_layer("shared").unwrap(),
        "dq-mrw",
        "Concept",
        &[
            ("name", Value::String("shared-decree".into())),
            ("_decree_strength", Value::String("binding".into())),
            ("updated_at", Value::Int64(1000)),
        ],
    );
    insert_timestamped_node(
        stack.get_layer("private").unwrap(),
        "dq-mrw",
        "Concept",
        "private-new",
        2000,
    );

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name, n.updated_at")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(
        result.entities[0].layer.as_str(),
        "shared",
        "the decree wins over the newer copy"
    );
}

#[test]
fn query_decree_overrides_custom_resolver() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    // A resolver that would always pick the private copy.
    stack.set_conflict_policy(ConflictPolicy::Custom(Arc::new(|candidates| {
        candidates
            .iter()
            .find(|e| e.layer.as_str() == "private")
            .cloned()
            .unwrap_or_else(|| candidates[0].clone())
    })));

    insert_decree_concept(
        stack.get_layer("shared").unwrap(),
        "dq-cust",
        "shared-decree",
        "advisory",
    );
    insert_named_node(
        stack.get_layer("private").unwrap(),
        "dq-cust",
        "Concept",
        "private-plain",
    );

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(
        result.entities[0].layer.as_str(),
        "shared",
        "the decree overrides the custom resolver"
    );
    assert_eq!(find_entity_name(&result, "dq-cust"), Some("shared-decree".to_string()));
}

#[test]
fn query_return_all_keeps_shadowed_decree_copies() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::ReturnAll);

    insert_named_node(stack.get_layer("shared").unwrap(), "dq-all", "Concept", "shared-plain");
    insert_decree_concept(
        stack.get_layer("private").unwrap(),
        "dq-all",
        "private-decree",
        "binding",
    );

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 2, "ReturnAll is exempt from the decree pre-pass");
}

#[test]
fn query_unknown_decree_strength_is_a_loud_error() {
    let stack = build_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dq-bad", "bad", "mandatory");

    let err = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid _decree_strength value `mandatory`"),
        "unexpected error: {err}"
    );
}

#[test]
fn query_returns_results_from_all_layers() {
    let stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "all-1", "Concept");

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "all-2", "Concept");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 2);

    let layer_ids: Vec<&str> = result.entities.iter().map(|e| e.layer.as_str()).collect();
    assert!(layer_ids.contains(&"shared"));
    assert!(layer_ids.contains(&"private"));
}

#[test]
fn query_empty_stack_returns_empty() {
    let stack = LayerStack::in_memory_audited();

    let result = stack.query("MATCH (n) RETURN n.canonical_id").unwrap();

    assert!(result.entities.is_empty());
    assert!(result.columns.is_empty());
}

#[test]
fn query_three_layers_priority_ordering() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("private", 10)));

    // Same canonical_id in all three layers with different names.
    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "tri-1", "Concept", "shared-version");

    let team = stack.get_layer("team").unwrap();
    insert_named_node(team, "tri-1", "Concept", "team-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "tri-1", "Concept", "private-version");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "shared");
    assert_eq!(find_entity_name(&result, "tri-1"), Some("shared-version".to_string()));
}

#[test]
fn query_entities_without_canonical_id_always_included() {
    let stack = build_stack();

    // Insert nodes using raw GQL (bypassing insert_node which requires canonical_id).
    let shared = stack.get_layer("shared").unwrap();
    shared.execute_query("INSERT (:Tag {label: 'important'})").unwrap();

    let private = stack.get_layer("private").unwrap();
    private.execute_query("INSERT (:Tag {label: 'urgent'})").unwrap();

    let result = stack.query("MATCH (n:Tag) RETURN n.label").unwrap();

    // Both should appear since there's no canonical_id to dedup on.
    assert_eq!(result.entities.len(), 2);
}

#[test]
fn query_mixed_dedup_and_no_dedup() {
    let stack = build_stack();

    // Nodes with canonical_id in both layers (same id = will dedup).
    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "mix-1", "Concept", "shared-mix");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "mix-1", "Concept", "private-mix");

    // Nodes without canonical_id in both layers (no dedup).
    shared.execute_query("INSERT (:Tag {label: 'shared-tag'})").unwrap();
    private.execute_query("INSERT (:Tag {label: 'private-tag'})").unwrap();

    // Query all nodes.
    let result = stack
        .query("MATCH (n) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // mix-1 deduped to 1, plus 2 Tag nodes without canonical_id = 3 total.
    assert_eq!(result.entities.len(), 3);
}

// ── MostRecentWins tests ───────────────────────────────────────

/// Inserts a node with a name and an `updated_at` timestamp.
fn insert_timestamped_node(layer: &dyn Layer, canonical_id: &str, label: &str, name: &str, updated_at: i64) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("updated_at".to_owned(), Value::Int64(updated_at));
    layer.insert_node(label, props).unwrap();
}

#[test]
fn query_most_recent_wins() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    // Shared has older timestamp; private has newer.
    let shared = stack.get_layer("shared").unwrap();
    insert_timestamped_node(shared, "mrw-1", "Concept", "shared-old", 1000);

    let private = stack.get_layer("private").unwrap();
    insert_timestamped_node(private, "mrw-1", "Concept", "private-new", 2000);

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name, n.updated_at")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    // Private layer has newer updated_at, so it should win despite lower priority.
    assert_eq!(result.entities[0].layer.as_str(), "private");
    assert_eq!(find_entity_name(&result, "mrw-1"), Some("private-new".to_string()));
}

#[test]
fn query_most_recent_wins_higher_priority_breaks_tie() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    // Same timestamp in both layers — higher priority (shared) should win.
    let shared = stack.get_layer("shared").unwrap();
    insert_timestamped_node(shared, "tie-1", "Concept", "shared-ver", 1000);

    let private = stack.get_layer("private").unwrap();
    insert_timestamped_node(private, "tie-1", "Concept", "private-ver", 1000);

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name, n.updated_at")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "shared");
}

#[test]
fn query_most_recent_wins_falls_back_without_timestamps() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    // Neither has updated_at — both get i64::MIN, so priority breaks the tie.
    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "fb-1", "Concept", "shared-ver");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "fb-1", "Concept", "private-ver");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "shared");
}

// ── ReturnAll tests ────────────────────────────────────────────

#[test]
fn query_return_all() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::ReturnAll);

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "ra-1", "Concept", "shared-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "ra-1", "Concept", "private-version");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // Both versions returned (no dedup).
    assert_eq!(result.entities.len(), 2);

    let layers: Vec<&str> = result.entities.iter().map(|e| e.layer.as_str()).collect();
    assert!(layers.contains(&"shared"));
    assert!(layers.contains(&"private"));
}

#[test]
fn query_return_all_preserves_no_canonical_id() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));
    stack.set_conflict_policy(ConflictPolicy::ReturnAll);

    let shared = stack.get_layer("shared").unwrap();
    shared.execute_query("INSERT (:Tag {label: 'important'})").unwrap();

    let private = stack.get_layer("private").unwrap();
    private.execute_query("INSERT (:Tag {label: 'urgent'})").unwrap();

    let result = stack.query("MATCH (n:Tag) RETURN n.label").unwrap();
    assert_eq!(result.entities.len(), 2);
}

// ── Custom policy tests ────────────────────────────────────────

#[test]
fn query_custom_policy() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));

    // Custom resolver that always picks the entity from the "private" layer.
    stack.set_conflict_policy(ConflictPolicy::Custom(Arc::new(|candidates| {
        candidates
            .iter()
            .find(|e| e.layer.as_str() == "private")
            .cloned()
            .unwrap_or_else(|| candidates[0].clone())
    })));

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "cust-1", "Concept", "shared-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "cust-1", "Concept", "private-version");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "private");
    assert_eq!(find_entity_name(&result, "cust-1"), Some("private-version".to_string()));
}

#[test]
fn query_custom_policy_skips_single_entity_groups() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));

    let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_clone = Arc::clone(&called);

    stack.set_conflict_policy(ConflictPolicy::Custom(Arc::new(move |candidates| {
        called_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        candidates[0].clone()
    })));

    // Only one layer has the entity — no conflict to resolve.
    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "solo-1", "Concept", "shared-only");

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
}

// ── Parallel fan-out tests ─────────────────────────────────────

#[test]
fn query_parallel_many_layers() {
    let mut stack = LayerStack::in_memory_audited();

    // 10 layers, each with a unique node.
    for i in 0..10 {
        let name = format!("layer-{i}");
        stack.add_layer(Box::new(layer(&name, i)));

        let l = stack.get_layer(&name).unwrap();
        insert_named_node(l, &format!("par-{i}"), "Concept", &format!("node-{i}"));
    }

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // Each node has a unique canonical_id, so all 10 should appear.
    assert_eq!(result.entities.len(), 10);
}

#[test]
fn query_parallel_dedup_across_many_layers() {
    let mut stack = LayerStack::in_memory_audited();

    // 10 layers, all containing the same canonical_id.
    for i in 0..10 {
        let name = format!("layer-{i}");
        stack.add_layer(Box::new(layer(&name, i)));

        let l = stack.get_layer(&name).unwrap();
        insert_named_node(l, "shared-id", "Concept", &format!("version-{i}"));
    }

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // HigherPriorityWins: only one entity (from layer-0, priority 0).
    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "layer-0");
    assert_eq!(find_entity_name(&result, "shared-id"), Some("version-0".to_string()));
}

#[test]
fn query_parallel_return_all_many_layers() {
    let mut stack = LayerStack::in_memory_audited();

    for i in 0..10 {
        let name = format!("layer-{i}");
        stack.add_layer(Box::new(layer(&name, i)));

        let l = stack.get_layer(&name).unwrap();
        insert_named_node(l, "same-id", "Concept", &format!("version-{i}"));
    }

    stack.set_conflict_policy(ConflictPolicy::ReturnAll);

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name")
        .unwrap();

    // ReturnAll: all 10 versions returned.
    assert_eq!(result.entities.len(), 10);
}

#[test]
fn query_parallel_most_recent_wins_many_layers() {
    let mut stack = LayerStack::in_memory_audited();

    for i in 0..10 {
        let name = format!("layer-{i}");
        stack.add_layer(Box::new(layer(&name, i)));

        let l = stack.get_layer(&name).unwrap();
        // Layer with the highest index has the newest timestamp.
        insert_timestamped_node(l, "ts-id", "Concept", &format!("version-{i}"), (i * 1000) as i64);
    }

    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    let result = stack
        .query("MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name, n.updated_at")
        .unwrap();

    assert_eq!(result.entities.len(), 1);
    // layer-9 has the newest timestamp (9000).
    assert_eq!(result.entities[0].layer.as_str(), "layer-9");
    assert_eq!(find_entity_name(&result, "ts-id"), Some("version-9".to_string()));
}

// ── Policy switch test ─────────────────────────────────────────

#[test]
fn query_policy_switch() {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("private", 10)));

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "sw-1", "Concept", "shared-version");

    let private = stack.get_layer("private").unwrap();
    insert_named_node(private, "sw-1", "Concept", "private-version");

    let gql = "MATCH (n:Concept) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name";

    // HigherPriorityWins: 1 result.
    stack.set_conflict_policy(ConflictPolicy::HigherPriorityWins);
    let result = stack.query(gql).unwrap();
    assert_eq!(result.entities.len(), 1);
    assert_eq!(result.entities[0].layer.as_str(), "shared");

    // ReturnAll: 2 results.
    stack.set_conflict_policy(ConflictPolicy::ReturnAll);
    let result = stack.query(gql).unwrap();
    assert_eq!(result.entities.len(), 2);
}

// ── Timeline integration tests ────────────────────────────────

fn build_stack_with_timeline() -> (LayerStack, Arc<Timeline>) {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    stack.add_layer(Box::new(cdc_layer("shared", 0)));
    stack.add_layer(Box::new(cdc_layer("private", 10)));
    (stack, timeline)
}

#[test]
fn promote_records_changelog_entry() {
    let (mut stack, timeline) = build_stack_with_timeline();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "tl-p1", "Concept");

    stack.promote("tl-p1", "private", "shared", "alice").unwrap();

    let entries = timeline.query_entity("tl-p1").unwrap();
    assert_eq!(entries.len(), 1);

    let entry = &entries[0];
    assert_eq!(entry.actor, "alice");
    assert_eq!(entry.entity_id, "tl-p1");
    assert_eq!(entry.entity_kind, EntityKind::Node);
    assert_eq!(
        entry.action,
        ChangeAction::Promote {
            from: LayerId::new("private").unwrap(),
            to: LayerId::new("shared").unwrap(),
        }
    );
    assert!(entry.before.is_some());
    assert!(entry.after.is_some());
}

#[test]
fn demote_records_changelog_entry() {
    let (mut stack, timeline) = build_stack_with_timeline();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "tl-d1", "Concept");

    stack.demote("tl-d1", "shared", "private", "bob").unwrap();

    let entries = timeline.query_entity("tl-d1").unwrap();
    assert_eq!(entries.len(), 1);

    let entry = &entries[0];
    assert_eq!(entry.actor, "bob");
    assert_eq!(entry.entity_id, "tl-d1");
    assert_eq!(entry.entity_kind, EntityKind::Node);
    assert_eq!(
        entry.action,
        ChangeAction::Demote {
            from: LayerId::new("shared").unwrap(),
            to: LayerId::new("private").unwrap(),
        }
    );
}

#[test]
fn transfer_on_an_audited_stack_with_no_timeline_is_refused_before_it_writes() {
    let mut stack = LayerStack::new();
    stack.add_layer(Box::new(cdc_layer("shared", 0)));
    stack.add_layer(Box::new(cdc_layer("private", 10)));
    insert_node(stack.get_layer("private").unwrap(), "no-tl-1", "Concept");

    let error = stack.promote("no-tl-1", "private", "shared", "alice").unwrap_err();

    assert!(
        matches!(error, elastane_engine::Error::AuditUnavailable { .. }),
        "{error}"
    );
    assert!(
        stack
            .get_layer("shared")
            .unwrap()
            .node_by_canonical_id("no-tl-1")
            .unwrap()
            .is_none(),
        "a refused transfer must leave the target as it was"
    );
}

#[test]
fn promote_changelog_captures_provenance_in_after() {
    let (mut stack, timeline) = build_stack_with_timeline();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "tl-prov1", "Concept");

    stack.promote("tl-prov1", "private", "shared", "alice").unwrap();

    let entries = timeline.query_entity("tl-prov1").unwrap();
    assert_eq!(entries.len(), 1);

    let after = entries[0].after.as_ref().unwrap();
    let after_obj = after.as_object().unwrap();
    // grafeo::Value serializes as tagged enum: {"String": "value"}
    assert_eq!(
        after_obj.get("_provenance_promoted_from"),
        Some(&serde_json::json!({"String": "private"}))
    );
    assert_eq!(
        after_obj.get("_provenance_promoted_by"),
        Some(&serde_json::json!({"String": "alice"}))
    );
}

#[test]
fn double_promote_records_two_entries() {
    let (mut stack, timeline) = build_stack_with_timeline();

    let private = stack.get_layer("private").unwrap();
    insert_node(private, "tl-dp1", "Concept");

    stack.promote("tl-dp1", "private", "shared", "alice").unwrap();
    stack.promote("tl-dp1", "private", "shared", "bob").unwrap();

    let entries = timeline.query_entity("tl-dp1").unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].actor, "alice");
    assert_eq!(entries[1].actor, "bob");
}

// ── Federated search tests ───────────────────────────────────

/// Inserts a node with a vector embedding property into a layer.
fn insert_search_vector(layer: &dyn Layer, canonical_id: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer.insert_node("Doc", props).unwrap();
}

/// Inserts a node with both text and vector properties into a layer.
fn insert_search_hybrid(layer: &dyn Layer, canonical_id: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer.insert_node("Doc", props).unwrap();
}

/// Inserts a node with text, vector, and updated_at properties.
fn insert_search_hybrid_timestamped(
    layer: &dyn Layer,
    canonical_id: &str,
    body: &str,
    embedding: &[f32],
    updated_at: i64,
) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    props.insert("updated_at".to_owned(), Value::Int64(updated_at));
    layer.insert_node("Doc", props).unwrap();
}

/// Inserts a hybrid Doc carrying a `_decree_strength` marker.
fn insert_search_hybrid_decree(layer: &dyn Layer, canonical_id: &str, body: &str, embedding: &[f32], strength: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    props.insert("_decree_strength".to_owned(), Value::String(strength.into()));
    layer.insert_node("Doc", props).unwrap();
}

/// Builds a `SearchRequest` over the `Doc` label with the given cross-layer
/// ranking policy, matching the shared body/embedding used by decree tests.
fn decree_search_request(ranking: RankingPolicy) -> SearchRequest {
    SearchRequest {
        label: "Doc".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: vec![1.0, 0.0, 0.0],
            ef: None,
        }),
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "decree resolution test".to_owned(),
        }),
        k: 10,
        ranking,
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    }
}

/// Creates search indexes on a layer for the `Doc` label.
fn create_search_indexes(layer: &dyn Layer) {
    layer
        .create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();
    layer.create_text_index("Doc", "body").unwrap();
}

/// Builds a 3-layer stack for federated search tests (indexes created separately after data).
fn build_search_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("personal", 10)));
    stack
}

/// Creates search indexes on all layers in the search stack.
/// Must be called AFTER inserting data (Grafeo builds indexes over existing data).
fn create_search_indexes_all(stack: &LayerStack) {
    for name in &["shared", "team", "personal"] {
        create_search_indexes(stack.get_layer(name).unwrap());
    }
}

#[test]
fn federated_vector_search_dedup_higher_priority_wins() {
    let stack = build_search_stack();

    // doc-1 in shared (priority 0) and personal (priority 10).
    insert_search_vector(stack.get_layer("shared").unwrap(), "doc-1", &[1.0, 0.0, 0.0]);
    insert_search_vector(stack.get_layer("personal").unwrap(), "doc-1", &[0.5, 0.5, 0.0]);

    // doc-2 only in team.
    insert_search_vector(stack.get_layer("team").unwrap(), "doc-2", &[0.9, 0.1, 0.0]);

    // Indexes must be created after data insertion.
    for name in &["shared", "team", "personal"] {
        stack
            .get_layer(name)
            .unwrap()
            .create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
            .unwrap();
    }

    let hits = stack
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 10, None, None)
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(cids.contains(&"doc-1"), "doc-1 should appear");
    assert!(cids.contains(&"doc-2"), "doc-2 should appear");
    // doc-1 should appear exactly once (deduped).
    assert_eq!(cids.iter().filter(|c| **c == "doc-1").count(), 1);
    // Results should be sorted by score descending.
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score, "results should be sorted by score descending");
    }
}

#[test]
fn federated_text_search_dedup_higher_priority_wins() {
    let stack = build_search_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_search_hybrid(shared, "txt-1", "the quick brown fox jumps", &[0.0, 0.0, 0.0]);

    let team = stack.get_layer("team").unwrap();
    insert_search_hybrid(team, "txt-1", "a quick red fox leaps", &[0.0, 0.0, 0.0]);
    insert_search_hybrid(team, "txt-2", "the quick rabbit hops", &[0.0, 0.0, 0.0]);

    create_search_indexes_all(&stack);

    let hits = stack.text_search("Doc", "body", "quick fox", 10).unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    // txt-1 should appear only once (higher priority = shared wins).
    assert_eq!(cids.iter().filter(|c| **c == "txt-1").count(), 1);
}

#[test]
fn federated_hybrid_search_dedup_higher_priority_wins() {
    let stack = build_search_stack();

    // Same canonical_id across shared and personal.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "hy-1",
        "machine learning algorithms",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "hy-1",
        "deep learning techniques",
        &[0.8, 0.2, 0.0],
    );

    // Unique doc in team.
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "hy-2",
        "neural network training",
        &[0.9, 0.1, 0.0],
    );

    // Unique doc in personal.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "hy-3",
        "cooking recipes for beginners",
        &[0.0, 0.0, 1.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search("Doc", "body", "embedding", "learning", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    // hy-1 should be deduped to a single hit.
    assert_eq!(cids.iter().filter(|c| **c == "hy-1").count(), 1);
    // hy-2 and hy-3 should be present.
    assert!(cids.contains(&"hy-2"));
    assert!(cids.contains(&"hy-3"));
    // Score ordering.
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score, "results should be sorted by score descending");
    }
}

#[test]
fn federated_hybrid_search_most_recent_wins() {
    let mut stack = build_search_stack();
    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);

    // Same canonical_id in shared (older) and personal (newer).
    insert_search_hybrid_timestamped(
        stack.get_layer("shared").unwrap(),
        "mr-1",
        "old version of the document",
        &[1.0, 0.0, 0.0],
        1000,
    );
    insert_search_hybrid_timestamped(
        stack.get_layer("personal").unwrap(),
        "mr-1",
        "new version of the document",
        &[0.9, 0.1, 0.0],
        2000,
    );

    // Unique doc in team for baseline.
    insert_search_hybrid_timestamped(
        stack.get_layer("team").unwrap(),
        "mr-2",
        "another relevant document",
        &[0.8, 0.2, 0.0],
        1500,
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search("Doc", "body", "embedding", "document", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    // mr-1 should appear once — the newer version (personal, updated_at=2000).
    assert_eq!(cids.iter().filter(|c| **c == "mr-1").count(), 1);

    let mr1 = hits.iter().find(|h| h.canonical_id.as_deref() == Some("mr-1")).unwrap();
    let body = mr1.properties.get("body").unwrap();
    assert_eq!(body, &Value::String("new version of the document".into()));
}

#[test]
fn federated_hybrid_search_return_all() {
    let mut stack = build_search_stack();
    stack.set_conflict_policy(ConflictPolicy::ReturnAll);

    // Same canonical_id in two layers.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "ra-1",
        "shared version of content",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "ra-1",
        "personal version of content",
        &[0.9, 0.1, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "version content",
            &[1.0, 0.0, 0.0],
            10,
            None,
        )
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    // ReturnAll: both copies should be present.
    assert_eq!(
        cids.iter().filter(|c| **c == "ra-1").count(),
        2,
        "ReturnAll should keep both copies"
    );
    // Score ordering still applies.
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score, "results should be sorted by score descending");
    }
}

#[test]
fn federated_search_includes_hits_without_canonical_id() {
    let stack = build_search_stack();

    // Nodes without canonical_id inserted via raw GQL.
    stack
        .get_layer("shared")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'orphan document alpha', embedding: [1.0, 0.0, 0.0]})")
        .unwrap();

    stack
        .get_layer("team")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'orphan document beta', embedding: [0.9, 0.1, 0.0]})")
        .unwrap();

    // Also insert a normal node with canonical_id.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "nc-1",
        "normal document gamma",
        &[0.8, 0.2, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search("Doc", "body", "embedding", "document", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let without_cid = hits.iter().filter(|h| h.canonical_id.is_none()).count();
    assert!(without_cid >= 2, "hits without canonical_id should always be included");
}

#[test]
fn federated_search_excludes_soft_deleted_nodes() {
    let stack = build_search_stack();

    // Insert in shared and then soft-delete.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "sd-1",
        "deleted content here",
        &[1.0, 0.0, 0.0],
    );
    stack.get_layer("shared").unwrap().remove_node("sd-1").unwrap();

    // Same canonical_id alive in team.
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "sd-1",
        "alive content here",
        &[0.9, 0.1, 0.0],
    );

    // Another doc alive in personal.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "sd-2",
        "other alive content",
        &[0.8, 0.2, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search("Doc", "body", "embedding", "content", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(cids.contains(&"sd-1"), "non-deleted sd-1 from team should appear");
    assert!(cids.contains(&"sd-2"), "sd-2 should appear");
    // sd-1 should appear exactly once (the team version; shared's is retired).
    assert_eq!(cids.iter().filter(|c| **c == "sd-1").count(), 1);
}

#[test]
fn federated_search_after_promotion() {
    let mut stack = build_search_stack();

    // Insert in personal, then promote to shared.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "promo-1",
        "promoted document content",
        &[1.0, 0.0, 0.0],
    );

    stack.promote("promo-1", "personal", "shared", "alice").unwrap();

    create_search_indexes_all(&stack);

    let hits = stack
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "promoted document",
            &[1.0, 0.0, 0.0],
            10,
            None,
        )
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    // The promoted copy in shared should be found; the original in personal is retired.
    assert_eq!(
        cids.iter().filter(|c| **c == "promo-1").count(),
        1,
        "promoted doc should appear exactly once"
    );
    // Verify it was found in shared (properties should include provenance).
    let hit = hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("promo-1"))
        .unwrap();
    assert_eq!(
        hit.properties.get("_provenance_promoted_from"),
        Some(&Value::String("personal".into())),
    );
}

// ── LayerStack::search() with RankingPolicy tests ───────────

#[test]
fn search_rrf_boosts_cross_layer_hits() {
    let stack = build_search_stack();

    // "boost-1" appears in shared and team — should get RRF cross-layer boost.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "boost-1",
        "machine learning overview",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "boost-1",
        "machine learning overview",
        &[1.0, 0.0, 0.0],
    );

    // "single-1" only in personal with a comparable raw score.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "single-1",
        "machine learning tutorial",
        &[0.95, 0.05, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(!hits.is_empty(), "should return results");

    // boost-1 appears in 2 layers so RRF should rank it above single-1.
    let boost_pos = hits.iter().position(|h| h.canonical_id.as_deref() == Some("boost-1"));
    let single_pos = hits.iter().position(|h| h.canonical_id.as_deref() == Some("single-1"));
    assert!(
        boost_pos.unwrap() < single_pos.unwrap(),
        "cross-layer hit should rank higher than single-layer hit"
    );
}

#[test]
fn search_rrf_deduplicates_by_canonical_id() {
    let stack = build_search_stack();

    // Same canonical_id in all 3 layers.
    for name in &["shared", "team", "personal"] {
        insert_search_hybrid(
            stack.get_layer(name).unwrap(),
            "dup-1",
            "duplicate document content",
            &[1.0, 0.0, 0.0],
        );
    }

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "duplicate document".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let dup_count = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dup-1"))
        .count();
    assert_eq!(dup_count, 1, "canonical_id should be deduplicated to one hit");
}

#[test]
fn search_rrf_vector_only() {
    let stack = build_search_stack();

    insert_search_vector(stack.get_layer("shared").unwrap(), "v-1", &[1.0, 0.0, 0.0]);
    insert_search_vector(stack.get_layer("team").unwrap(), "v-2", &[0.9, 0.1, 0.0]);

    for name in &["shared", "team", "personal"] {
        stack
            .get_layer(name)
            .unwrap()
            .create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
            .unwrap();
    }

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: None,
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(cids.contains(&"v-1"));
    assert!(cids.contains(&"v-2"));
    // Scores should be descending.
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score);
    }
}

#[test]
fn search_rrf_text_only() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "t-1",
        "the quick brown fox jumps",
        &[0.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "t-2",
        "a quick rabbit hops around",
        &[0.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: None,
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "quick".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(cids.contains(&"t-1"));
    assert!(cids.contains(&"t-2"));
}

#[test]
fn search_rrf_hybrid() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "h-1",
        "neural network training methods",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "h-2",
        "network architecture design",
        &[0.8, 0.2, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "network".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(hits.len() >= 2, "hybrid search should find both docs");
    // source_layer should be populated.
    for h in &hits {
        assert!(!h.source_layer.as_str().is_empty());
    }
}

#[test]
fn search_relevance_only_ignores_layer_priority() {
    let stack = build_search_stack();

    // Shared layer (high priority): one relevant hit.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "ro-shared",
        "machine learning overview",
        &[0.7, 0.3, 0.0],
    );

    // Personal layer (low priority): one relevant hit.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "ro-personal",
        "machine learning overview",
        &[0.7, 0.3, 0.0],
    );

    create_search_indexes_all(&stack);

    // With PriorityWeighted, the shared layer gets a higher weight, so
    // its hit should rank above the personal hit.
    let pw_hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.8 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let pw_shared = pw_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("ro-shared"))
        .unwrap();
    let pw_personal = pw_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("ro-personal"))
        .unwrap();
    assert!(
        pw_shared.score > pw_personal.score,
        "PriorityWeighted should favor the higher-priority layer"
    );

    // With RelevanceOnly, equal-quality hits should get equal scores
    // regardless of layer priority.
    let ro_hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::RelevanceOnly,
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let ro_shared = ro_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("ro-shared"))
        .unwrap();
    let ro_personal = ro_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("ro-personal"))
        .unwrap();
    assert!(
        (ro_shared.score - ro_personal.score).abs() < 1e-6,
        "RelevanceOnly should give equal scores to equal-quality hits regardless of layer priority"
    );
}

#[test]
fn search_relevance_only_deduplicates_by_canonical_id() {
    let stack = build_search_stack();

    // Same canonical_id in shared (low score) and personal (high score).
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "ro-dup",
        "cooking recipes overview",
        &[0.1, 0.0, 0.9],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "ro-dup",
        "machine learning algorithms",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::RelevanceOnly,
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let dup_count = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("ro-dup"))
        .count();
    assert_eq!(dup_count, 1, "should deduplicate by canonical_id");
}

// PriorityWeighted integration tests

#[test]
fn search_priority_weighted_favors_higher_priority() {
    let stack = build_search_stack();

    // "pw-shared" in shared with moderate relevance.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-shared",
        "machine learning overview",
        &[0.9, 0.1, 0.0],
    );
    // Filler in shared so normalization spreads scores.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-filler-s",
        "cooking recipes unrelated",
        &[0.1, 0.0, 0.9],
    );

    // "pw-personal" in personal with slightly higher relevance.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-personal",
        "machine learning tutorial advanced",
        &[0.95, 0.05, 0.0],
    );
    // Filler in personal.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-filler-p",
        "cooking basics unrelated",
        &[0.1, 0.0, 0.9],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(!hits.is_empty(), "should return results");

    // Shared layer has weight 0.6 vs personal's lower weight, so pw-shared
    // should rank at or above pw-personal despite slightly lower raw score.
    let shared_pos = hits.iter().position(|h| h.canonical_id.as_deref() == Some("pw-shared"));
    let personal_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("pw-personal"));
    assert!(
        shared_pos.unwrap() < personal_pos.unwrap(),
        "higher-priority layer hit should rank first with PriorityWeighted"
    );
}

#[test]
fn search_priority_weighted_high_relevance_overcomes_low_priority() {
    let stack = build_search_stack();

    // Weak hit in shared layer.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-weak",
        "cooking recipes overview",
        &[0.1, 0.0, 0.9],
    );
    // Filler in shared.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-filler-s2",
        "cooking basics",
        &[0.05, 0.0, 0.95],
    );

    // Strong hit in personal layer — highly relevant to the query.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-strong",
        "machine learning algorithms",
        &[1.0, 0.0, 0.0],
    );
    // Filler in personal.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-filler-p2",
        "cooking unrelated topic",
        &[0.1, 0.0, 0.9],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(!hits.is_empty(), "should return results");

    // pw-strong should not be suppressed — it should appear in results.
    let strong_present = hits.iter().any(|h| h.canonical_id.as_deref() == Some("pw-strong"));
    assert!(
        strong_present,
        "highly relevant hit from low-priority layer should not be suppressed"
    );
}

#[test]
fn search_priority_weighted_deduplicates_by_canonical_id() {
    let stack = build_search_stack();

    // Same canonical_id across all 3 layers.
    for name in &["shared", "team", "personal"] {
        insert_search_hybrid(
            stack.get_layer(name).unwrap(),
            "pw-dup",
            "machine learning primer",
            &[1.0, 0.0, 0.0],
        );
        // Filler so normalization isn't degenerate.
        insert_search_hybrid(
            stack.get_layer(name).unwrap(),
            &format!("pw-filler-{}", name),
            "cooking unrelated",
            &[0.1, 0.0, 0.9],
        );
    }

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "machine learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let dup_count = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("pw-dup"))
        .count();
    assert_eq!(dup_count, 1, "should deduplicate by canonical_id");
}

#[test]
fn search_priority_weighted_hybrid() {
    let stack = build_search_stack();

    // Insert docs across layers with both text and vector properties.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-h1",
        "deep learning neural networks",
        &[0.9, 0.1, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "pw-h2",
        "deep learning frameworks",
        &[0.85, 0.15, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-h3",
        "deep learning applications",
        &[0.8, 0.2, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "deep learning".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert_eq!(hits.len(), 3, "all three docs should appear");
    // All scores should be positive and finite.
    for hit in &hits {
        assert!(hit.score > 0.0, "score should be positive");
        assert!(hit.score.is_finite(), "score should be finite");
    }
    // Results should be sorted by descending score.
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score, "results should be sorted by descending score");
    }
}

#[test]
fn search_empty_request_returns_empty() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "e-1",
        "some document",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: None,
            text: None,
            k: 10,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(hits.is_empty(), "no search type set should return empty results");
}

#[test]
fn search_respects_k_limit() {
    let stack = build_search_stack();

    // Insert several docs across layers.
    for i in 0..5 {
        insert_search_hybrid(
            stack.get_layer("shared").unwrap(),
            &format!("k-{}", i),
            &format!("document number {}", i),
            &[1.0 - (i as f32 * 0.1), i as f32 * 0.1, 0.0],
        );
    }

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "document".to_owned(),
            }),
            k: 2,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(hits.len() <= 2, "should respect k limit");
}

// ── LayerStack::search() with RankingPolicy::ConflictPolicy tests ────

#[test]
fn search_conflict_policy_higher_priority_wins_dedup() {
    let stack = build_search_stack();

    // Same canonical_id in shared (priority 0) and personal (priority 10).
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "cp-dup",
        "conflict policy dedup test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "cp-dup",
        "conflict policy dedup test",
        &[0.95, 0.05, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "conflict policy dedup".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let dup_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("cp-dup"))
        .collect();
    assert_eq!(dup_hits.len(), 1, "HigherPriorityWins should deduplicate to one hit");
    assert_eq!(
        dup_hits[0].source_layer.as_str(),
        "shared",
        "should keep hit from highest-priority layer"
    );
}

#[test]
fn search_conflict_policy_return_all() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "cp-all",
        "return all versions test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "cp-all",
        "return all versions test",
        &[0.95, 0.05, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "return all versions".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::ConflictPolicy(ConflictPolicy::ReturnAll),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let all_hits = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("cp-all"))
        .count();
    assert_eq!(all_hits, 2, "ReturnAll should keep both versions");
}

#[test]
fn search_conflict_policy_most_recent_wins() {
    let stack = build_search_stack();

    // Shared: older timestamp.
    insert_search_hybrid_timestamped(
        stack.get_layer("shared").unwrap(),
        "cp-recent",
        "most recent wins test",
        &[1.0, 0.0, 0.0],
        1000,
    );
    // Personal: newer timestamp.
    insert_search_hybrid_timestamped(
        stack.get_layer("personal").unwrap(),
        "cp-recent",
        "most recent wins test",
        &[0.95, 0.05, 0.0],
        2000,
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "most recent wins".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::ConflictPolicy(ConflictPolicy::MostRecentWins),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let recent_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("cp-recent"))
        .collect();
    assert_eq!(recent_hits.len(), 1, "MostRecentWins should deduplicate to one hit");
    assert_eq!(
        recent_hits[0].source_layer.as_str(),
        "personal",
        "should keep hit from layer with newer timestamp"
    );
}

// ── Decree resolution tests (search path) ──────────────────────

#[test]
fn search_decree_beats_higher_authority_under_rrf() {
    let stack = build_search_stack();

    // Non-decree copy in the most-authoritative layer; a binding decree in a
    // mid-tier layer. Under RRF the highest-authority copy would ordinarily
    // represent the id; the decree pre-pass makes the decree win instead.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "dec-rrf",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid_decree(
        stack.get_layer("team").unwrap(),
        "dec-rrf",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        "binding",
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&decree_search_request(RankingPolicy::Rrf { k: 60 }))
        .unwrap();

    let dup: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-rrf"))
        .collect();
    assert_eq!(dup.len(), 1, "decree collapses the id to a single winner");
    assert_eq!(
        dup[0].source_layer.as_str(),
        "team",
        "the decree copy wins over the higher-authority copy"
    );
    assert!(dup[0].is_decree(), "the surviving copy is the decree");
}

#[test]
fn search_decree_wins_under_higher_priority_wins() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "dec-hpw",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid_decree(
        stack.get_layer("personal").unwrap(),
        "dec-hpw",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        "advisory",
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&decree_search_request(RankingPolicy::ConflictPolicy(
            ConflictPolicy::HigherPriorityWins,
        )))
        .unwrap();

    let dup: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-hpw"))
        .collect();
    assert_eq!(dup.len(), 1);
    assert_eq!(
        dup[0].source_layer.as_str(),
        "personal",
        "the decree wins even though it sits in the lower-authority layer"
    );
    assert!(dup[0].is_decree());
}

#[test]
fn search_decree_wins_under_most_recent_wins() {
    let stack = build_search_stack();

    // Decree in shared (no timestamp); a newer non-decree copy in personal.
    insert_search_hybrid_decree(
        stack.get_layer("shared").unwrap(),
        "dec-mrw",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
        "binding",
    );
    insert_search_hybrid_timestamped(
        stack.get_layer("personal").unwrap(),
        "dec-mrw",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        2000,
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&decree_search_request(RankingPolicy::ConflictPolicy(
            ConflictPolicy::MostRecentWins,
        )))
        .unwrap();

    let dup: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-mrw"))
        .collect();
    assert_eq!(dup.len(), 1);
    assert_eq!(
        dup[0].source_layer.as_str(),
        "shared",
        "the decree wins over the newer non-decree copy"
    );
    assert!(dup[0].is_decree());
}

#[test]
fn search_highest_authority_decree_wins_among_decrees() {
    let stack = build_search_stack();

    // Decree copies in two layers; the higher-authority one wins.
    insert_search_hybrid_decree(
        stack.get_layer("shared").unwrap(),
        "dec-multi",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
        "binding",
    );
    insert_search_hybrid_decree(
        stack.get_layer("personal").unwrap(),
        "dec-multi",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        "advisory",
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&decree_search_request(RankingPolicy::Rrf { k: 60 }))
        .unwrap();

    let dup: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-multi"))
        .collect();
    assert_eq!(dup.len(), 1);
    assert_eq!(dup[0].source_layer.as_str(), "shared", "highest-authority decree wins");
}

#[test]
fn search_return_all_keeps_shadowed_decree_copies() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "dec-all",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid_decree(
        stack.get_layer("personal").unwrap(),
        "dec-all",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        "advisory",
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&decree_search_request(RankingPolicy::ConflictPolicy(
            ConflictPolicy::ReturnAll,
        )))
        .unwrap();

    let dup = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-all"))
        .count();
    assert_eq!(dup, 2, "ReturnAll is exempt from the decree pre-pass");
}

#[test]
fn search_include_derivations_keeps_shadowed_decree_copies() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "dec-deriv",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid_decree(
        stack.get_layer("personal").unwrap(),
        "dec-deriv",
        "decree resolution test",
        &[0.95, 0.05, 0.0],
        "binding",
    );

    create_search_indexes_all(&stack);

    let mut request = decree_search_request(RankingPolicy::Rrf { k: 60 });
    request.include_derivations = true;
    let hits = stack.search(&request).unwrap();

    let dup = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("dec-deriv"))
        .count();
    assert_eq!(dup, 2, "derivation listings are exempt from the decree pre-pass");
}

#[test]
fn search_unknown_decree_strength_is_a_loud_error() {
    let stack = build_search_stack();

    insert_search_hybrid_decree(
        stack.get_layer("shared").unwrap(),
        "dec-bad",
        "decree resolution test",
        &[1.0, 0.0, 0.0],
        "mandatory",
    );

    create_search_indexes_all(&stack);

    let err = stack
        .search(&decree_search_request(RankingPolicy::Rrf { k: 60 }))
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid _decree_strength value `mandatory`"),
        "unexpected error: {err}"
    );
}

#[test]
fn search_conflict_policy_no_cid_never_deduped() {
    let stack = build_search_stack();

    // Insert nodes without canonical_id in two layers.
    stack
        .get_layer("shared")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'orphan alpha for conflict policy', embedding: [1.0, 0.0, 0.0]})")
        .unwrap();
    stack
        .get_layer("personal")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'orphan beta for conflict policy', embedding: [0.9, 0.1, 0.0]})")
        .unwrap();

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "orphan".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let without_cid = hits.iter().filter(|h| h.canonical_id.is_none()).count();
    assert!(
        without_cid >= 2,
        "hits without canonical_id should never be deduplicated"
    );
}

#[test]
fn search_conflict_policy_results_sorted_by_score() {
    let stack = build_search_stack();

    // Insert distinct docs with varying relevance across layers.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "cp-s1",
        "sorting test alpha document",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "cp-s2",
        "sorting test beta document",
        &[0.7, 0.3, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "cp-s3",
        "sorting test gamma document",
        &[0.4, 0.6, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "sorting test".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(hits.len() >= 2, "should return multiple results");
    for w in hits.windows(2) {
        assert!(w[0].score >= w[1].score, "results should be sorted by descending score");
    }
}

// ── Integration tests — 3-layer, all ranking policies ─────

/// Populates all 3 layers of the search stack with a shared dataset for
/// integration tests. Returns the stack with indexes already created.
fn build_integration_search_stack() -> LayerStack {
    let stack = build_search_stack();

    // Cross-layer entity: same canonical_id in all 3 layers, varying relevance.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-cross",
        "integration cross layer document",
        &[0.9, 0.1, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "int-cross",
        "integration cross layer document",
        &[0.85, 0.15, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "int-cross",
        "integration cross layer document",
        &[0.8, 0.2, 0.0],
    );

    // Layer-exclusive entities: unique docs in each layer.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-shared-only",
        "integration shared exclusive topic",
        &[0.7, 0.3, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "int-team-only",
        "integration team exclusive topic",
        &[0.6, 0.4, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "int-personal-only",
        "integration personal exclusive topic",
        &[0.5, 0.5, 0.0],
    );

    // Filler docs for normalization spread.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-filler-s",
        "unrelated cooking recipe filler",
        &[0.05, 0.05, 0.9],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "int-filler-t",
        "unrelated gardening guide filler",
        &[0.05, 0.05, 0.9],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "int-filler-p",
        "unrelated music theory filler",
        &[0.05, 0.05, 0.9],
    );

    create_search_indexes_all(&stack);
    stack
}

/// Helper to build a hybrid SearchRequest for integration tests.
fn integration_request(ranking: RankingPolicy) -> SearchRequest {
    SearchRequest {
        label: "Doc".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: vec![1.0, 0.0, 0.0],
            ef: None,
        }),
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "integration".to_owned(),
        }),
        k: 20,
        ranking,
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    }
}

#[test]
fn integration_all_policies_same_data() {
    let stack = build_integration_search_stack();

    let policies: Vec<(&str, RankingPolicy)> = vec![
        ("Rrf", RankingPolicy::Rrf { k: 60 }),
        ("PriorityWeighted", RankingPolicy::PriorityWeighted { base_weight: 0.6 }),
        ("RelevanceOnly", RankingPolicy::RelevanceOnly),
        (
            "ConflictPolicy(HPW)",
            RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
        ),
    ];

    for (name, policy) in &policies {
        let hits = stack.search(&integration_request(policy.clone())).unwrap();

        // Results are non-empty.
        assert!(!hits.is_empty(), "{}: should return results", name);

        // All scores are non-negative and finite.
        for hit in &hits {
            assert!(
                hit.score >= 0.0,
                "{}: score should be non-negative, got {}",
                name,
                hit.score
            );
            assert!(hit.score.is_finite(), "{}: score should be finite", name);
        }

        // Results are sorted by descending score.
        for w in hits.windows(2) {
            assert!(
                w[0].score >= w[1].score,
                "{}: results should be sorted by descending score ({} >= {})",
                name,
                w[0].score,
                w[1].score,
            );
        }

        // source_layer is one of the known layers.
        let valid_layers = ["shared", "team", "personal"];
        for hit in &hits {
            assert!(
                valid_layers.contains(&hit.source_layer.as_str()),
                "{}: source_layer '{}' should be one of {:?}",
                name,
                hit.source_layer,
                valid_layers,
            );
        }

        // source_priority matches the layer's priority.
        for hit in &hits {
            let expected_priority = match hit.source_layer.as_str() {
                "shared" => 0,
                "team" => 5,
                "personal" => 10,
                _ => unreachable!(),
            };
            assert_eq!(
                hit.source_priority,
                Priority::new(expected_priority),
                "{}: source_priority mismatch for layer '{}'",
                name,
                hit.source_layer,
            );
        }

        // Cross-layer entity is deduplicated to exactly 1 hit (all dedup policies).
        let cross_count = hits
            .iter()
            .filter(|h| h.canonical_id.as_deref() == Some("int-cross"))
            .count();
        assert_eq!(
            cross_count, 1,
            "{}: cross-layer entity should be deduplicated to 1 hit, got {}",
            name, cross_count,
        );
    }
}

#[test]
fn integration_score_comparability_across_policies() {
    let stack = build_integration_search_stack();

    let policies: Vec<RankingPolicy> = vec![
        RankingPolicy::Rrf { k: 60 },
        RankingPolicy::PriorityWeighted { base_weight: 0.6 },
        RankingPolicy::RelevanceOnly,
        RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
    ];

    for policy in &policies {
        let hits = stack.search(&integration_request(policy.clone())).unwrap();

        // No NaN or infinite scores.
        for hit in &hits {
            assert!(!hit.score.is_nan(), "score should not be NaN: {:?}", policy);
            assert!(!hit.score.is_infinite(), "score should not be infinite: {:?}", policy);
        }

        // Monotonically non-increasing (sorted descending).
        for w in hits.windows(2) {
            assert!(
                w[0].score >= w[1].score,
                "scores should be monotonically non-increasing: {:?}",
                policy,
            );
        }

        // All scores non-negative.
        for hit in &hits {
            assert!(hit.score >= 0.0, "score should be non-negative: {:?}", policy);
        }
    }
}

#[test]
fn integration_rrf_cross_layer_boost() {
    let stack = build_search_stack();

    // "boost-target" in all 3 layers — should get RRF cross-layer boost.
    for name in &["shared", "team", "personal"] {
        insert_search_hybrid(
            stack.get_layer(name).unwrap(),
            "boost-target",
            "boosted cross layer document",
            &[0.7, 0.3, 0.0],
        );
    }

    // "single-layer" only in shared — no cross-layer boost.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "single-layer",
        "boosted single layer only document",
        &[0.9, 0.1, 0.0],
    );

    // Filler for normalization.
    for name in &["shared", "team", "personal"] {
        insert_search_hybrid(
            stack.get_layer(name).unwrap(),
            &format!("boost-filler-{}", name),
            "unrelated filler content",
            &[0.05, 0.05, 0.9],
        );
    }

    create_search_indexes_all(&stack);

    // With RRF, the cross-layer entity should be boosted above the single-layer one
    // because it appears in all 3 layers.
    let rrf_hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "boosted".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let rrf_boost_pos = rrf_hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("boost-target"))
        .expect("boost-target should appear in RRF results");
    let rrf_single_pos = rrf_hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("single-layer"))
        .expect("single-layer should appear in RRF results");
    assert!(
        rrf_boost_pos < rrf_single_pos,
        "RRF should boost the cross-layer entity above the single-layer one"
    );

    // Cross-layer entity should be deduplicated to exactly 1 hit.
    let boost_count = rrf_hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("boost-target"))
        .count();
    assert_eq!(boost_count, 1, "cross-layer entity should be deduplicated");

    // Verify score comparability: the boosted entity's fused score should be
    // strictly greater than the single-layer entity's score.
    let rrf_boost_score = rrf_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("boost-target"))
        .unwrap()
        .score;
    let rrf_single_score = rrf_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("single-layer"))
        .unwrap()
        .score;
    assert!(
        rrf_boost_score > rrf_single_score,
        "cross-layer entity should have higher fused score than single-layer entity"
    );
}

#[test]
fn integration_priority_weighted_vs_relevance_only_ordering() {
    let stack = build_search_stack();

    // Equal-quality hits in shared (high priority) and personal (low priority).
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-eq-shared",
        "priority comparison document",
        &[0.8, 0.2, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-eq-personal",
        "priority comparison document",
        &[0.8, 0.2, 0.0],
    );

    // Filler for normalization spread.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "pw-eq-filler-s",
        "unrelated filler content",
        &[0.05, 0.05, 0.9],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "pw-eq-filler-p",
        "unrelated filler content",
        &[0.05, 0.05, 0.9],
    );

    create_search_indexes_all(&stack);

    // PriorityWeighted: shared-layer hit should rank above personal.
    let pw_hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "priority comparison".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.8 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let pw_shared = pw_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("pw-eq-shared"))
        .expect("shared hit should appear");
    let pw_personal = pw_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("pw-eq-personal"))
        .expect("personal hit should appear");
    assert!(
        pw_shared.score > pw_personal.score,
        "PriorityWeighted should favor higher-priority layer for equal-quality hits"
    );

    // RelevanceOnly: equal-quality hits should get equal scores.
    let ro_hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "priority comparison".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::RelevanceOnly,
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let ro_shared = ro_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("pw-eq-shared"))
        .expect("shared hit should appear");
    let ro_personal = ro_hits
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("pw-eq-personal"))
        .expect("personal hit should appear");
    assert!(
        (ro_shared.score - ro_personal.score).abs() < 1e-6,
        "RelevanceOnly should give equal scores to equal-quality hits regardless of priority"
    );
}

#[test]
fn integration_soft_delete_filtered_before_fusion() {
    let stack = build_search_stack();

    // Insert in shared and soft-delete.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-sd",
        "soft deleted integration document",
        &[1.0, 0.0, 0.0],
    );
    stack.get_layer("shared").unwrap().remove_node("int-sd").unwrap();

    // Same canonical_id alive in personal.
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "int-sd",
        "alive integration document",
        &[0.9, 0.1, 0.0],
    );

    // Filler for normalization.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-sd-filler-s",
        "filler content shared",
        &[0.5, 0.5, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "int-sd-filler-p",
        "filler content personal",
        &[0.5, 0.5, 0.0],
    );

    create_search_indexes_all(&stack);

    let policies: Vec<RankingPolicy> = vec![
        RankingPolicy::Rrf { k: 60 },
        RankingPolicy::PriorityWeighted { base_weight: 0.6 },
        RankingPolicy::RelevanceOnly,
        RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
    ];

    for policy in &policies {
        let hits = stack
            .search(&SearchRequest {
                label: "Doc".to_owned(),
                vector: Some(VectorQuery {
                    property: "embedding".to_owned(),
                    query_vector: vec![1.0, 0.0, 0.0],
                    ef: None,
                }),
                text: Some(TextQuery {
                    property: "body".to_owned(),
                    query_text: "integration document".to_owned(),
                }),
                k: 10,
                ranking: policy.clone(),
                per_layer_fusion: None,
                include_derivations: false,
                diversity: None,
                expansion: None,
                filter: None,
            })
            .unwrap();

        let sd_hits: Vec<_> = hits
            .iter()
            .filter(|h| h.canonical_id.as_deref() == Some("int-sd"))
            .collect();

        assert_eq!(
            sd_hits.len(),
            1,
            "{:?}: soft-deleted entity should appear exactly once (from personal)",
            policy,
        );
        assert_eq!(
            sd_hits[0].source_layer.as_str(),
            "personal",
            "{:?}: surviving hit should come from personal, not soft-deleted shared",
            policy,
        );
    }
}

#[test]
fn integration_no_canonical_id_never_deduped() {
    let stack = build_search_stack();

    // Nodes without canonical_id in two layers.
    stack
        .get_layer("shared")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'integration orphan alpha document', embedding: [1.0, 0.0, 0.0]})")
        .unwrap();
    stack
        .get_layer("personal")
        .unwrap()
        .execute_query("INSERT (:Doc {body: 'integration orphan beta document', embedding: [0.9, 0.1, 0.0]})")
        .unwrap();

    // Also add a normal doc for normalization.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "int-orphan-filler",
        "filler with canonical id",
        &[0.5, 0.5, 0.0],
    );

    create_search_indexes_all(&stack);

    let policies: Vec<(&str, RankingPolicy)> = vec![
        ("Rrf", RankingPolicy::Rrf { k: 60 }),
        ("PriorityWeighted", RankingPolicy::PriorityWeighted { base_weight: 0.6 }),
        ("RelevanceOnly", RankingPolicy::RelevanceOnly),
        (
            "ConflictPolicy(HPW)",
            RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
        ),
    ];

    for (name, policy) in &policies {
        let hits = stack
            .search(&SearchRequest {
                label: "Doc".to_owned(),
                vector: Some(VectorQuery {
                    property: "embedding".to_owned(),
                    query_vector: vec![1.0, 0.0, 0.0],
                    ef: None,
                }),
                text: Some(TextQuery {
                    property: "body".to_owned(),
                    query_text: "integration orphan".to_owned(),
                }),
                k: 10,
                ranking: policy.clone(),
                per_layer_fusion: None,
                include_derivations: false,
                diversity: None,
                expansion: None,
                filter: None,
            })
            .unwrap();

        let without_cid = hits.iter().filter(|h| h.canonical_id.is_none()).count();
        assert!(
            without_cid >= 2,
            "{}: hits without canonical_id should never be deduplicated, got {}",
            name,
            without_cid,
        );
    }
}

#[test]
fn integration_source_layer_and_priority_populated() {
    let stack = build_integration_search_stack();

    let policies: Vec<RankingPolicy> = vec![
        RankingPolicy::Rrf { k: 60 },
        RankingPolicy::PriorityWeighted { base_weight: 0.6 },
        RankingPolicy::RelevanceOnly,
        RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
    ];

    let priority_map: HashMap<&str, i32> = [("shared", 0), ("team", 5), ("personal", 10)].iter().cloned().collect();

    for policy in &policies {
        let hits = stack.search(&integration_request(policy.clone())).unwrap();

        assert!(!hits.is_empty(), "{:?}: should return results", policy);

        for hit in &hits {
            // source_layer should be a known layer.
            let layer_name = hit.source_layer.as_str();
            assert!(
                priority_map.contains_key(layer_name),
                "{:?}: unknown source_layer '{}'",
                policy,
                layer_name,
            );

            // source_priority should match the layer's configured priority.
            let expected = Priority::new(priority_map[layer_name]);
            assert_eq!(
                hit.source_priority, expected,
                "{:?}: source_priority mismatch for layer '{}'",
                policy, layer_name,
            );
        }

        // At least 2 different source layers should appear (we have data in all 3).
        let unique_layers: std::collections::HashSet<&str> = hits.iter().map(|h| h.source_layer.as_str()).collect();
        assert!(
            unique_layers.len() >= 2,
            "{:?}: results should come from at least 2 layers, got {:?}",
            policy,
            unique_layers,
        );
    }
}

// ── Per-layer fusion (stage-1) through LayerStack::search ────

#[test]
fn search_per_layer_fusion_rrf_custom_k() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-rrf-1",
        "per layer fusion rrf test document",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-rrf-2",
        "per layer fusion rrf filler",
        &[0.5, 0.5, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "per layer fusion rrf".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Rrf { k: 1 }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(!hits.is_empty(), "should return results with custom RRF k");
    assert!(
        hits.iter().any(|h| h.canonical_id.as_deref() == Some("plf-rrf-1")),
        "expected hit should be present",
    );
}

#[test]
fn search_per_layer_fusion_weighted() {
    let stack = build_search_stack();

    // Text-strong hit: good text match, weak vector match.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-w-text",
        "weighted fusion text dominant document",
        &[0.1, 0.1, 0.9],
    );
    // Vector-strong hit: weak text match, strong vector match.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-w-vec",
        "unrelated filler content here",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    // Heavily weight text (0.9) over vector (0.1).
    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "weighted fusion text dominant".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Weighted {
                text_weight: 0.9,
                vector_weight: 0.1,
            }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(!hits.is_empty(), "should return results with weighted fusion");

    let text_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("plf-w-text"));
    let vec_pos = hits.iter().position(|h| h.canonical_id.as_deref() == Some("plf-w-vec"));

    assert!(text_pos.is_some() && vec_pos.is_some(), "both hits should be present",);
    assert!(
        text_pos.unwrap() < vec_pos.unwrap(),
        "text-dominant hit should rank above vector-dominant hit when text_weight=0.9",
    );
}

#[test]
fn search_per_layer_fusion_none_uses_default() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-default-1",
        "default fusion behavior document",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-default-2",
        "default fusion filler content",
        &[0.5, 0.5, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "default fusion".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(
        !hits.is_empty(),
        "None fusion should use default RRF and return results"
    );
    assert!(
        hits.iter().any(|h| h.canonical_id.as_deref() == Some("plf-default-1")),
        "expected hit should be present with default fusion",
    );
}

#[test]
fn search_per_layer_fusion_ignored_for_vector_only() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-vonly-1",
        "vector only fusion ignored",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: None,
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Rrf { k: 1 }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(
        !hits.is_empty(),
        "per_layer_fusion should be silently ignored for vector-only search"
    );
}

#[test]
fn search_per_layer_fusion_ignored_for_text_only() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-tonly-1",
        "text only fusion ignored document",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: None,
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "text only fusion ignored".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Weighted {
                text_weight: 0.8,
                vector_weight: 0.2,
            }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(
        !hits.is_empty(),
        "per_layer_fusion should be silently ignored for text-only search"
    );
}

// ── Per-layer fusion: multi-layer integration tests ─────────

#[test]
fn search_per_layer_fusion_rrf_across_layers() {
    let stack = build_search_stack();

    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-ml-rrf-s",
        "multi layer rrf fusion shared document",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "plf-ml-rrf-t",
        "multi layer rrf fusion team document",
        &[0.0, 1.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![0.7, 0.7, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "multi layer rrf fusion".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Rrf { k: 1 }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let has_shared = hits.iter().any(|h| h.canonical_id.as_deref() == Some("plf-ml-rrf-s"));
    let has_team = hits.iter().any(|h| h.canonical_id.as_deref() == Some("plf-ml-rrf-t"));
    assert!(has_shared, "shared layer hit should be present");
    assert!(has_team, "team layer hit should be present");
}

#[test]
fn search_per_layer_fusion_weighted_across_layers() {
    let stack = build_search_stack();

    // Both competing docs in shared layer — stage-1 weighted fusion ranks them.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-ml-w-text",
        "weighted cross layer text dominant document",
        &[0.1, 0.1, 0.9],
    );
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-ml-w-vec",
        "unrelated filler noise here",
        &[1.0, 0.0, 0.0],
    );
    // Additional doc in team layer proves cross-layer fusion is active.
    insert_search_hybrid(
        stack.get_layer("team").unwrap(),
        "plf-ml-w-team",
        "weighted cross layer team entry",
        &[0.5, 0.5, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "weighted cross layer text dominant".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Weighted {
                text_weight: 0.9,
                vector_weight: 0.1,
            }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    assert!(
        !hits.is_empty(),
        "should return results with weighted fusion across layers"
    );

    let text_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("plf-ml-w-text"));
    let vec_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("plf-ml-w-vec"));
    let team_hit = hits.iter().any(|h| h.canonical_id.as_deref() == Some("plf-ml-w-team"));

    assert!(text_pos.is_some(), "text-dominant hit should be present");
    assert!(vec_pos.is_some(), "vector-dominant hit should be present");
    assert!(team_hit, "team layer hit should be present (cross-layer fusion active)");
    assert!(
        text_pos.unwrap() < vec_pos.unwrap(),
        "text-dominant hit should rank above vector-dominant hit when text_weight=0.9",
    );
}

#[test]
fn search_per_layer_fusion_with_cross_layer_dedup() {
    let stack = build_search_stack();

    // Same canonical_id in two layers.
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-ml-dup",
        "cross layer dedup fusion document",
        &[1.0, 0.0, 0.0],
    );
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "plf-ml-dup",
        "cross layer dedup fusion document",
        &[1.0, 0.0, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "cross layer dedup fusion".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::Rrf { k: 60 },
            per_layer_fusion: Some(PerLayerFusion::Rrf { k: 1 }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let dup_count = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("plf-ml-dup"))
        .count();
    assert_eq!(
        dup_count, 1,
        "duplicate canonical_id should be deduplicated across layers"
    );
}

#[test]
fn search_per_layer_fusion_weighted_with_priority_weighted_ranking() {
    let stack = build_search_stack();

    // Unique doc in shared (priority 0).
    insert_search_hybrid(
        stack.get_layer("shared").unwrap(),
        "plf-ml-pw-s",
        "priority weighted fusion shared entry",
        &[0.9, 0.1, 0.0],
    );
    // Unique doc in personal (priority 10).
    insert_search_hybrid(
        stack.get_layer("personal").unwrap(),
        "plf-ml-pw-p",
        "priority weighted fusion personal entry",
        &[0.9, 0.1, 0.0],
    );

    create_search_indexes_all(&stack);

    let hits = stack
        .search(&SearchRequest {
            label: "Doc".to_owned(),
            vector: Some(VectorQuery {
                property: "embedding".to_owned(),
                query_vector: vec![1.0, 0.0, 0.0],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "body".to_owned(),
                query_text: "priority weighted fusion".to_owned(),
            }),
            k: 10,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.8 },
            per_layer_fusion: Some(PerLayerFusion::Weighted {
                text_weight: 0.5,
                vector_weight: 0.5,
            }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        })
        .unwrap();

    let shared_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("plf-ml-pw-s"));
    let personal_pos = hits
        .iter()
        .position(|h| h.canonical_id.as_deref() == Some("plf-ml-pw-p"));

    assert!(shared_pos.is_some(), "shared layer hit should be present");
    assert!(personal_pos.is_some(), "personal layer hit should be present");
    assert!(
        shared_pos.unwrap() < personal_pos.unwrap(),
        "shared layer hit (priority 0) should rank above personal (priority 10) with PriorityWeighted base_weight=0.8",
    );
}

// ── Per-tier consensus threshold tests ────────────────────────

fn tier(name: &str) -> TierName {
    TierName::new(name).unwrap()
}

/// Builds a stack with tier-aware layers and per-tier config.
fn build_tiered_stack(user_threshold: usize) -> LayerStack {
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: user_threshold,
            ..TierConfig::default()
        },
    );

    let mut stack = LayerStack::in_memory_audited();
    stack.set_tier_configs(configs);
    stack.add_layer_with_tier(Box::new(layer("shared", 0)), tier("shared"));
    stack.add_layer_with_tier(Box::new(layer("alice", 10)), tier("user"));
    stack.add_layer_with_tier(Box::new(layer("bob", 20)), tier("user"));
    stack.add_layer_with_tier(Box::new(layer("charlie", 30)), tier("user"));
    stack
}

#[test]
fn evaluate_consensus_for_tier_uses_per_tier_threshold_k2() {
    let stack = build_tiered_stack(2);

    // Insert identical nodes in alice and bob only (2 agreeing layers).
    for id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "tier-k2",
            "Concept",
            &[("name", Value::String("shared-fact".into()))],
        );
    }

    let decision = stack
        .evaluate_consensus_for_tier("tier-k2", "shared", &tier("user"))
        .unwrap();

    assert!(decision.quorum_met, "K=2 should be met with 2 agreeing layers");
    assert_eq!(decision.quorum_k, 2);
    assert_eq!(decision.min_layers, 2);
    assert_layer_ids(&decision.agreeing_layers, &["alice", "bob"]);
}

#[test]
fn evaluate_consensus_for_tier_uses_per_tier_threshold_k3() {
    let stack = build_tiered_stack(3);

    // Insert identical nodes in alice and bob only (2 agreeing layers).
    for id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "tier-k3",
            "Concept",
            &[("name", Value::String("shared-fact".into()))],
        );
    }

    let decision = stack
        .evaluate_consensus_for_tier("tier-k3", "shared", &tier("user"))
        .unwrap();

    assert!(
        !decision.quorum_met,
        "K=3 should not be met with only 2 agreeing layers"
    );
}

#[test]
fn evaluate_consensus_for_tier_k3_passes_with_three_agreeing() {
    let stack = build_tiered_stack(3);

    for id in ["alice", "bob", "charlie"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "tier-k3-pass",
            "Concept",
            &[("name", Value::String("shared-fact".into()))],
        );
    }

    let decision = stack
        .evaluate_consensus_for_tier("tier-k3-pass", "shared", &tier("user"))
        .unwrap();

    assert!(decision.quorum_met, "K=3 should be met with 3 agreeing layers");
    assert_eq!(decision.quorum_k, 3);
    assert_layer_ids(&decision.agreeing_layers, &["alice", "bob", "charlie"]);
}

#[test]
fn evaluate_consensus_for_tier_falls_back_to_default() {
    let stack = build_tiered_stack(3); // only "user" tier configured

    // "shared" tier has no explicit config — should use default K=2.
    // We need layers in a non-shared tier to evaluate. Let's test with
    // the "user" tier having explicit K=3 and verify "shared" tier uses
    // the default by looking up the config directly.
    let config = stack.tier_configs_for_test();
    assert_eq!(config.get(&tier("shared")).consensus_threshold, 2);
    assert_eq!(config.get(&tier("user")).consensus_threshold, 3);
}

#[test]
fn promote_by_consensus_for_tier_promotes_with_k2() {
    let mut stack = LayerStack::in_memory_audited();
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    stack.add_layer_with_tier(Box::new(cdc_layer("shared", 0)), tier("shared"));
    stack.add_layer_with_tier(Box::new(cdc_layer("alice", 10)), tier("user"));
    stack.add_layer_with_tier(Box::new(cdc_layer("bob", 20)), tier("user"));

    for id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "promo-tier-1",
            "Concept",
            &[("name", Value::String("promoted-fact".into()))],
        );
    }

    let result = stack
        .promote_by_consensus_for_tier("promo-tier-1", "shared", &tier("user"), "system")
        .unwrap();

    assert!(result.is_some(), "promotion should succeed with K=2 and 2 agreeing");
    let (decision, _import) = result.unwrap();
    assert!(decision.quorum_met);
    assert_eq!(decision.quorum_k, 2);
}

#[test]
fn promote_by_consensus_for_tier_skips_with_insufficient_agreement() {
    let mut stack = LayerStack::in_memory_audited();
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 3,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    stack.add_layer_with_tier(Box::new(cdc_layer("shared", 0)), tier("shared"));
    stack.add_layer_with_tier(Box::new(cdc_layer("alice", 10)), tier("user"));
    stack.add_layer_with_tier(Box::new(cdc_layer("bob", 20)), tier("user"));

    for id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "promo-tier-2",
            "Concept",
            &[("name", Value::String("not-enough".into()))],
        );
    }

    let result = stack
        .promote_by_consensus_for_tier("promo-tier-2", "shared", &tier("user"), "system")
        .unwrap();

    assert!(
        result.is_none(),
        "promotion should not happen with K=3 and only 2 agreeing"
    );
}

#[test]
fn report_conflicts_for_tier_uses_per_tier_threshold() {
    let stack = build_tiered_stack(2);

    for id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(id).unwrap(),
            "cr-tier-1",
            "Concept",
            &[("name", Value::String("agreed".into()))],
        );
    }

    let report = stack
        .report_conflicts_for_tier("cr-tier-1", "shared", &tier("user"))
        .unwrap();

    assert!(report.quorum_met);
    assert_eq!(report.config.quorum_k, 2);
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].layer_count, 2);
}

// ── Context-scoped consensus tests ────────────────────────────

fn reg(id: &str, tier_name: &str, parent: Option<&str>) -> LayerRegistration {
    LayerRegistration {
        layer_id: LayerId::new(id).unwrap(),
        name: id.to_string(),
        tier: tier(tier_name),
        created_at: 1,
        parent_layer_id: parent.map(|v| LayerId::new(v).unwrap()),
        filename: format!("{id}.db"),
        selectors: BTreeMap::new(),
    }
}

/// Builds a stack with context tree:
///
/// ```text
/// global (priority=0, tier=global)
/// ├── team-foo (priority=5, tier=team)
/// │   ├── alice (priority=10, tier=user)
/// │   └── bob (priority=20, tier=user)
/// └── team-bar (priority=5, tier=team)
///     └── charlie (priority=15, tier=user)
/// ```
fn build_context_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("global", 0)));
    stack.add_layer(Box::new(layer("team-foo", 5)));
    stack.add_layer(Box::new(layer("team-bar", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack.add_layer(Box::new(layer("charlie", 15)));

    let hierarchy = TierHierarchy::new(vec![tier("global"), tier("team"), tier("user")]).unwrap();
    let registrations = vec![
        reg("global", "global", None),
        reg("team-foo", "team", Some("global")),
        reg("team-bar", "team", Some("global")),
        reg("alice", "user", Some("team-foo")),
        reg("bob", "user", Some("team-foo")),
        reg("charlie", "user", Some("team-bar")),
    ];
    let tree = ContextTree::build(&registrations, &hierarchy).unwrap();
    stack.set_context_tree(tree);

    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    configs.insert(
        tier("team"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    stack
}

#[test]
fn scan_in_context_returns_only_siblings() {
    let stack = build_context_stack();

    for id in ["alice", "bob", "charlie"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-1", "Concept");
    }

    let candidates = stack.scan_consensus_candidates_in_context("ctx-1", "alice").unwrap();

    let layer_ids: Vec<&str> = candidates.iter().map(|c| c.layer.as_str()).collect();
    assert_eq!(layer_ids, vec!["alice", "bob"]);
}

#[test]
fn scan_in_context_cross_context_isolation() {
    let stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "ctx-2", "Concept");
    let charlie = stack.get_layer("charlie").unwrap();
    insert_node(charlie, "ctx-2", "Concept");

    let candidates = stack.scan_consensus_candidates_in_context("ctx-2", "alice").unwrap();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].layer.as_str(), "alice");
}

#[test]
fn evaluate_consensus_in_context_quorum_met_with_siblings() {
    let stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-3", "Concept");
    }

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let decision = stack.evaluate_consensus_in_context("ctx-3", "alice", config).unwrap();

    assert!(decision.quorum_met);
    assert_eq!(decision.agreeing_layers.len(), 2);
}

#[test]
fn evaluate_consensus_in_context_quorum_not_met_without_cross_context() {
    let stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "ctx-4", "Concept");
    let charlie = stack.get_layer("charlie").unwrap();
    insert_node(charlie, "ctx-4", "Concept");

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let decision = stack.evaluate_consensus_in_context("ctx-4", "alice", config).unwrap();

    assert!(!decision.quorum_met);
    assert_eq!(decision.total_layers, 1);
}

#[test]
fn evaluate_consensus_in_context_for_tier_uses_tier_from_tree() {
    let stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-5", "Concept");
    }

    let decision = stack.evaluate_consensus_in_context_for_tier("ctx-5", "alice").unwrap();

    assert!(decision.quorum_met);
    assert_eq!(decision.quorum_k, 2);
}

#[test]
fn report_conflicts_in_context_groups_only_siblings() {
    let stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_named_node(alice, "ctx-6", "Concept", "version-a");
    let bob = stack.get_layer("bob").unwrap();
    insert_named_node(bob, "ctx-6", "Concept", "version-b");
    let charlie = stack.get_layer("charlie").unwrap();
    insert_named_node(charlie, "ctx-6", "Concept", "version-c");

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let report = stack.report_conflicts_in_context("ctx-6", "alice", config).unwrap();

    assert!(!report.quorum_met);
    assert_eq!(report.total_layers, 2);
    assert_eq!(report.groups.len(), 2);

    let all_layers: Vec<&str> = report
        .groups
        .iter()
        .flat_map(|g| g.layers.iter().map(|l| l.as_str()))
        .collect();
    assert!(!all_layers.contains(&"charlie"));
}

#[test]
fn promote_in_context_targets_parent() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-7", "Concept");
    }

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let result = stack
        .promote_by_consensus_in_context("ctx-7", "alice", config, "test-actor")
        .unwrap();

    assert!(result.is_some());

    let team_foo = stack.get_layer("team-foo").unwrap();
    let node = team_foo.node_by_canonical_id("ctx-7").unwrap();
    assert!(node.is_some(), "node should exist in parent layer team-foo");

    let global = stack.get_layer("global").unwrap();
    let node = global.node_by_canonical_id("ctx-7").unwrap();
    assert!(node.is_none(), "node should not exist in global");
}

#[test]
fn promote_in_context_errors_for_root_layer() {
    let mut stack = build_context_stack();

    let global = stack.get_layer("global").unwrap();
    insert_node(global, "ctx-8", "Concept");

    let config = ConsensusConfig {
        quorum_k: 1,
        min_layers: 1,
    };
    let err = stack
        .promote_by_consensus_in_context("ctx-8", "global", config, "test-actor")
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("no parent"), "got: {msg}");
}

#[test]
fn context_consensus_errors_without_context_tree() {
    let stack = build_stack();

    let err = stack.scan_consensus_candidates_in_context("x", "private").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("context tree not configured"), "got: {msg}");
}

#[test]
fn context_consensus_errors_for_unknown_trigger_layer() {
    let stack = build_context_stack();

    let err = stack
        .scan_consensus_candidates_in_context("x", "unknown-layer")
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("not found in the context tree") || msg.contains("not in"),
        "got: {msg}"
    );
}

#[test]
fn scan_in_context_trigger_layer_included_in_candidates() {
    let stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "ctx-10", "Concept");

    let candidates = stack.scan_consensus_candidates_in_context("ctx-10", "alice").unwrap();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].layer.as_str(), "alice");
}

#[test]
fn promote_in_context_records_provenance() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-11", "Concept");
    }

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    stack
        .promote_by_consensus_in_context("ctx-11", "alice", config, "test-actor")
        .unwrap();

    let team_foo = stack.get_layer("team-foo").unwrap();
    let subgraph = team_foo.export_subgraph("ctx-11").unwrap();

    assert!(
        subgraph.properties.contains_key("_provenance_agreeing_layers"),
        "provenance should record agreeing layers"
    );
    assert!(
        subgraph.properties.contains_key("_provenance_promoted_from"),
        "provenance should record source layer"
    );
}

#[test]
fn promote_in_context_for_tier_works() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "ctx-12", "Concept");
    }

    let result = stack
        .promote_by_consensus_in_context_for_tier("ctx-12", "alice", "test-actor")
        .unwrap();

    assert!(result.is_some());
    let (decision, _) = result.unwrap();
    assert!(decision.quorum_met);
    assert_eq!(decision.quorum_k, 2);

    let team_foo = stack.get_layer("team-foo").unwrap();
    let node = team_foo.node_by_canonical_id("ctx-12").unwrap();
    assert!(node.is_some());
}

// --- Ancestry-based target resolution (18.3) ---

#[test]
fn resolve_target_returns_parent_for_siblings() {
    let stack = build_context_stack();
    let alice = LayerId::new("alice").unwrap();
    let bob = LayerId::new("bob").unwrap();

    let target = stack.resolve_materialization_target("anc-1", &[alice, bob]).unwrap();
    assert_eq!(target.as_str(), "team-foo");
}

#[test]
fn resolve_target_returns_grandparent_for_cross_team() {
    let stack = build_context_stack();
    let team_foo = LayerId::new("team-foo").unwrap();
    let team_bar = LayerId::new("team-bar").unwrap();

    let target = stack
        .resolve_materialization_target("anc-2", &[team_foo, team_bar])
        .unwrap();
    assert_eq!(target.as_str(), "global");
}

#[test]
fn resolve_target_errors_for_root_layers() {
    let stack = build_context_stack();
    let global = LayerId::new("global").unwrap();
    let team_foo = LayerId::new("team-foo").unwrap();

    // global is the ancestor, but it's also one of the agreeing layers
    let err = stack
        .resolve_materialization_target("anc-3", &[global, team_foo])
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("no parent"), "got: {msg}");
}

#[test]
fn resolve_target_errors_without_context_tree() {
    let stack = build_stack();
    let alice = LayerId::new("alice").unwrap();
    let bob = LayerId::new("bob").unwrap();

    let err = stack
        .resolve_materialization_target("anc-4", &[alice, bob])
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("context tree not configured"), "got: {msg}");
}

#[test]
fn resolve_target_errors_for_no_shared_ancestor() {
    // Build a forest with two independent roots.
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("root-a", 0)));
    stack.add_layer(Box::new(layer("root-b", 0)));
    stack.add_layer(Box::new(layer("child-a", 10)));
    stack.add_layer(Box::new(layer("child-b", 10)));

    let hierarchy = TierHierarchy::new(vec![tier("root"), tier("leaf")]).unwrap();
    let registrations = vec![
        reg("root-a", "root", None),
        reg("root-b", "root", None),
        reg("child-a", "leaf", Some("root-a")),
        reg("child-b", "leaf", Some("root-b")),
    ];
    let tree = ContextTree::build(&registrations, &hierarchy).unwrap();
    stack.set_context_tree(tree);

    let child_a = LayerId::new("child-a").unwrap();
    let child_b = LayerId::new("child-b").unwrap();

    let err = stack
        .resolve_materialization_target("anc-5", &[child_a, child_b])
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("no shared ancestor"), "got: {msg}");
}

#[test]
fn promote_in_context_uses_ancestry_target() {
    let mut stack = build_context_stack();

    // Insert the same fact in team-foo and team-bar (team-tier layers).
    let team_foo = stack.get_layer("team-foo").unwrap();
    insert_node(team_foo, "anc-6", "Concept");
    let team_bar = stack.get_layer("team-bar").unwrap();
    insert_node(team_bar, "anc-6", "Concept");

    // Use team-foo as the trigger; the two team layers are siblings under global.
    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let result = stack
        .promote_by_consensus_in_context("anc-6", "team-foo", config, "test-actor")
        .unwrap();

    assert!(result.is_some());

    // The nearest common ancestor of team-foo and team-bar is global.
    let global = stack.get_layer("global").unwrap();
    let node = global.node_by_canonical_id("anc-6").unwrap();
    assert!(node.is_some(), "node should exist in global (nearest common ancestor)");
}

// ── Materialization tests ─────────────────────────────────────

#[test]
fn materialize_creates_entity_in_target_with_own_identity() {
    let mut stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "mat-1", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "mat-1", "Concept");

    let result = stack
        .materialize_by_consensus("mat-1", "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_some(), "materialization should succeed");

    // Materialized entity exists in parent (team-foo).
    let team_foo = stack.get_layer("team-foo").unwrap();
    let node = team_foo.node_by_canonical_id("mat-1").unwrap();
    assert!(node.is_some(), "materialized entity should exist in team-foo");

    // Source entities remain untouched.
    let alice = stack.get_layer("alice").unwrap();
    let bob = stack.get_layer("bob").unwrap();
    assert!(alice.node_by_canonical_id("mat-1").unwrap().is_some());
    assert!(bob.node_by_canonical_id("mat-1").unwrap().is_some());
}

#[test]
fn materialize_records_materialization_provenance() {
    let mut stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "mat-2", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "mat-2", "Concept");

    stack
        .materialize_by_consensus("mat-2", "alice", "test-actor", None)
        .unwrap();

    let team_foo = stack.get_layer("team-foo").unwrap();
    let sg = team_foo.export_subgraph("mat-2").unwrap();

    // Materialization-specific provenance.
    assert_eq!(
        sg.properties.get("_provenance_materialization_type"),
        Some(&Value::String("consensus".into())),
    );
    let materialized_from = sg.properties.get("_provenance_materialized_from").unwrap();
    if let Value::String(s) = materialized_from {
        let s: &str = s.as_ref();
        let layers: Vec<&str> = s.split(',').collect();
        assert!(layers.contains(&"alice"), "materialized_from should include alice");
        assert!(layers.contains(&"bob"), "materialized_from should include bob");
    } else {
        panic!("expected string for _provenance_materialized_from");
    }

    // Origin layer is the target (team-foo) — this is a new entity.
    assert_eq!(
        sg.properties.get("_provenance_origin_layer"),
        Some(&Value::String("team-foo".into())),
    );
}

#[test]
fn materialize_copy_winner_uses_highest_priority() {
    let mut stack = build_context_stack();

    // Both layers agree on the same properties (required for consensus).
    // alice has priority 10 (higher priority = lower number), bob has 20.
    // We add a system property (updated_at) that differs — it's excluded
    // from consensus comparison but lets us verify which layer was used.
    let alice = stack.get_layer("alice").unwrap();
    insert_node_with_properties(
        alice,
        "mat-3",
        "Concept",
        &[
            ("name", Value::String("shared-fact".into())),
            ("updated_at", Value::Int64(100)),
        ],
    );
    let bob = stack.get_layer("bob").unwrap();
    insert_node_with_properties(
        bob,
        "mat-3",
        "Concept",
        &[
            ("name", Value::String("shared-fact".into())),
            ("updated_at", Value::Int64(200)),
        ],
    );

    stack
        .materialize_by_consensus("mat-3", "alice", "test-actor", None)
        .unwrap();

    let team_foo = stack.get_layer("team-foo").unwrap();
    let sg = team_foo.export_subgraph("mat-3").unwrap();

    // Copy-winner should use alice's version (higher priority = lower number).
    // alice's updated_at was 100.
    assert_eq!(sg.properties.get("name"), Some(&Value::String("shared-fact".into())));
    assert_eq!(sg.properties.get("updated_at"), Some(&Value::Int64(100)));
}

/// A mock ContentSynthesizer that merges updated_at values from sources.
struct MockSynthesizer;

impl ContentSynthesizer for MockSynthesizer {
    fn synthesize(&self, sources: &[&Subgraph]) -> elastane_core::Result<Subgraph> {
        // Collect all updated_at values and sum them to prove synthesis used all sources.
        let sum: i64 = sources
            .iter()
            .filter_map(|sg| match sg.properties.get("updated_at") {
                Some(Value::Int64(v)) => Some(*v),
                _ => None,
            })
            .sum();

        let mut props = sources[0].properties.clone();
        props.insert("synthesized".to_owned(), Value::Int64(sum));

        Ok(Subgraph {
            canonical_id: sources[0].canonical_id.clone(),
            label: sources[0].label.clone(),
            properties: props,
            edges: vec![],
        })
    }
}

#[test]
fn materialize_llm_synthesis_calls_synthesizer() {
    let mut stack = build_context_stack();

    // Configure user tier to use LLM synthesis.
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            materialization_strategy: MaterializationStrategy::LlmSynthesis,
            auto_materialize: false,
        },
    );
    configs.insert(
        tier("team"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    // Both layers agree on name (consensus match), differ on updated_at (system field).
    let alice = stack.get_layer("alice").unwrap();
    insert_node_with_properties(
        alice,
        "mat-4",
        "Concept",
        &[
            ("name", Value::String("shared".into())),
            ("updated_at", Value::Int64(100)),
        ],
    );
    let bob = stack.get_layer("bob").unwrap();
    insert_node_with_properties(
        bob,
        "mat-4",
        "Concept",
        &[
            ("name", Value::String("shared".into())),
            ("updated_at", Value::Int64(200)),
        ],
    );

    let synth = MockSynthesizer;
    let result = stack
        .materialize_by_consensus("mat-4", "alice", "test-actor", Some(&synth))
        .unwrap();

    assert!(result.is_some());

    let team_foo = stack.get_layer("team-foo").unwrap();
    let sg = team_foo.export_subgraph("mat-4").unwrap();

    // Synthesizer summed updated_at values: 100 + 200 = 300.
    assert_eq!(sg.properties.get("synthesized"), Some(&Value::Int64(300)));
}

#[test]
fn materialize_rejects_synthesis_without_synthesizer() {
    let mut stack = build_context_stack();

    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            materialization_strategy: MaterializationStrategy::LlmSynthesis,
            auto_materialize: false,
        },
    );
    stack.set_tier_configs(configs);

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "mat-5", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "mat-5", "Concept");

    let err = stack
        .materialize_by_consensus("mat-5", "alice", "test-actor", None)
        .unwrap_err();

    assert!(
        err.to_string().contains("ContentSynthesizer"),
        "error should mention missing synthesizer, got: {err}"
    );
}

#[test]
fn materialize_source_entities_unchanged() {
    let mut stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node_with_properties(alice, "mat-6", "Concept", &[("name", Value::String("original".into()))]);
    let bob = stack.get_layer("bob").unwrap();
    insert_node_with_properties(bob, "mat-6", "Concept", &[("name", Value::String("original".into()))]);

    // Capture source subgraphs before materialization.
    let alice_before = alice.export_subgraph("mat-6").unwrap();
    let bob_before = bob.export_subgraph("mat-6").unwrap();

    stack
        .materialize_by_consensus("mat-6", "alice", "test-actor", None)
        .unwrap();

    // Source entities are identical after materialization.
    let alice_after = stack.get_layer("alice").unwrap().export_subgraph("mat-6").unwrap();
    let bob_after = stack.get_layer("bob").unwrap().export_subgraph("mat-6").unwrap();

    assert_eq!(alice_before.properties, alice_after.properties);
    assert_eq!(bob_before.properties, bob_after.properties);
}

#[test]
fn materialize_no_quorum_returns_none() {
    let mut stack = build_context_stack();

    // Only one layer has the entity — quorum not met.
    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "mat-7", "Concept");

    let result = stack
        .materialize_by_consensus("mat-7", "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_none(), "should return None when quorum not met");
}

// ---------------------------------------------------------------------------
// Cascading materialization tests
// ---------------------------------------------------------------------------

/// Builds a stack with context tree that supports cascading:
///
/// ```text
/// global (priority=0, tier=global)
/// ├── team-foo (priority=5, tier=team)
/// │   ├── alice (priority=10, tier=user)
/// │   └── bob (priority=20, tier=user)
/// └── team-bar (priority=5, tier=team)
///     ├── charlie (priority=15, tier=user)
///     └── dave (priority=25, tier=user)
/// ```
fn build_cascade_context_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("global", 0)));
    stack.add_layer(Box::new(layer("team-foo", 5)));
    stack.add_layer(Box::new(layer("team-bar", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack.add_layer(Box::new(layer("charlie", 15)));
    stack.add_layer(Box::new(layer("dave", 25)));

    let hierarchy = TierHierarchy::new(vec![tier("global"), tier("team"), tier("user")]).unwrap();
    let registrations = vec![
        reg("global", "global", None),
        reg("team-foo", "team", Some("global")),
        reg("team-bar", "team", Some("global")),
        reg("alice", "user", Some("team-foo")),
        reg("bob", "user", Some("team-foo")),
        reg("charlie", "user", Some("team-bar")),
        reg("dave", "user", Some("team-bar")),
    ];
    let tree = ContextTree::build(&registrations, &hierarchy).unwrap();
    stack.set_context_tree(tree);

    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    configs.insert(
        tier("team"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    stack
}

#[test]
fn cascade_materializes_through_two_tiers() {
    let mut stack = build_cascade_context_stack();

    // Insert directly into team-foo and team-bar (simulating prior user-tier
    // materialization) to test team-tier cascading in isolation.
    let team_foo = stack.get_layer("team-foo").unwrap();
    insert_node(team_foo, "casc-1", "Concept");
    let team_bar = stack.get_layer("team-bar").unwrap();
    insert_node(team_bar, "casc-1", "Concept");

    let result = stack
        .materialize_by_consensus("casc-1", "team-foo", "test-actor", None)
        .unwrap();

    assert!(result.is_some(), "cascade should succeed");
    let cascade = result.unwrap();
    assert_eq!(cascade.tiers.len(), 1, "one tier materialized (team → global)");

    // Entity exists in global.
    let global = stack.get_layer("global").unwrap();
    assert!(global.node_by_canonical_id("casc-1").unwrap().is_some());
}

#[test]
fn cascade_full_three_level() {
    let mut stack = build_cascade_context_stack();

    // All four user layers agree.
    for id in ["alice", "bob", "charlie", "dave"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "casc-2", "Concept");
    }

    // Trigger from alice — should cascade: user→team-foo, then team→global.
    let result = stack
        .materialize_by_consensus("casc-2", "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_some());
    let cascade = result.unwrap();

    // First tier: user-tier materialization into team-foo.
    assert!(!cascade.tiers.is_empty());
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(
        team_foo.node_by_canonical_id("casc-2").unwrap().is_some(),
        "team-foo should have materialized entity"
    );

    // For the cascade to reach global, team-bar must also have the entity.
    // charlie+dave agree → materialize into team-bar.
    let _bar_result = stack
        .materialize_by_consensus("casc-2", "charlie", "test-actor", None)
        .unwrap();

    // Now team-foo AND team-bar have it. Trigger team-tier cascade.
    let result2 = stack
        .materialize_by_consensus("casc-2", "team-foo", "test-actor", None)
        .unwrap();

    assert!(result2.is_some());
    let global = stack.get_layer("global").unwrap();
    assert!(
        global.node_by_canonical_id("casc-2").unwrap().is_some(),
        "global should have cascaded entity"
    );
}

#[test]
fn cascade_stops_when_parent_quorum_not_met() {
    let mut stack = build_cascade_context_stack();

    // Only alice and bob agree — team-bar has nothing.
    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "casc-3", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "casc-3", "Concept");

    let result = stack
        .materialize_by_consensus("casc-3", "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_some());
    let cascade = result.unwrap();
    assert_eq!(cascade.tiers.len(), 1, "only user tier should materialize");

    // team-foo has the entity but global does not (team-tier quorum not met).
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("casc-3").unwrap().is_some());
    let global = stack.get_layer("global").unwrap();
    assert!(
        global.node_by_canonical_id("casc-3").unwrap().is_none(),
        "global should not have entity (team-tier quorum not met)"
    );
}

#[test]
fn cascade_stops_at_root() {
    // Two-tier hierarchy: global and user (no intermediate team tier).
    let mut stack = LayerStack::in_memory_audited();
    stack.add_layer(Box::new(layer("root", 0)));
    stack.add_layer(Box::new(layer("u1", 10)));
    stack.add_layer(Box::new(layer("u2", 20)));

    let hierarchy = TierHierarchy::new(vec![tier("root"), tier("user")]).unwrap();
    let registrations = vec![
        reg("root", "root", None),
        reg("u1", "user", Some("root")),
        reg("u2", "user", Some("root")),
    ];
    let tree = ContextTree::build(&registrations, &hierarchy).unwrap();
    stack.set_context_tree(tree);

    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);

    let u1 = stack.get_layer("u1").unwrap();
    insert_node(u1, "casc-4", "Concept");
    let u2 = stack.get_layer("u2").unwrap();
    insert_node(u2, "casc-4", "Concept");

    let result = stack
        .materialize_by_consensus("casc-4", "u1", "test-actor", None)
        .unwrap();

    assert!(result.is_some());
    let cascade = result.unwrap();
    assert_eq!(
        cascade.tiers.len(),
        1,
        "only user tier materializes (root has no parent)"
    );

    let root = stack.get_layer("root").unwrap();
    assert!(root.node_by_canonical_id("casc-4").unwrap().is_some());
}

// ── Automatic-trigger gating tests ────────────────────────────

/// Builds the cascade stack, overriding tier configs so the team and global
/// tiers carry the given `auto_materialize` values. The user tier stays off
/// (it is never a destination in this hierarchy).
fn build_auto_gate_stack(team_auto: bool, global_auto: bool) -> LayerStack {
    let mut stack = build_cascade_context_stack();
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    configs.insert(
        tier("team"),
        TierConfig {
            consensus_threshold: 2,
            auto_materialize: team_auto,
            ..TierConfig::default()
        },
    );
    configs.insert(
        tier("global"),
        TierConfig {
            consensus_threshold: 2,
            auto_materialize: global_auto,
            ..TierConfig::default()
        },
    );
    stack.set_tier_configs(configs);
    stack
}

#[test]
fn auto_materialize_on_write_promotes_when_destination_tier_enabled() {
    // Destination of a user-tier write is the team tier; enable it.
    let mut stack = build_auto_gate_stack(true, false);

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "auto-1", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "auto-1", "Concept");

    let result = stack
        .auto_materialize_on_write("auto-1", "alice", "test-actor", None)
        .unwrap();

    assert!(
        result.is_some(),
        "materialization should fire when team tier is enabled"
    );
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("auto-1").unwrap().is_some());
}

#[test]
fn auto_materialize_on_write_suppressed_when_destination_tier_disabled() {
    // Team tier (the destination) has auto off — the trigger is suppressed even
    // though quorum is met.
    let mut stack = build_auto_gate_stack(false, false);

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "auto-2", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "auto-2", "Concept");

    let result = stack
        .auto_materialize_on_write("auto-2", "alice", "test-actor", None)
        .unwrap();

    assert!(
        result.is_none(),
        "materialization should be suppressed when team tier is off"
    );
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(
        team_foo.node_by_canonical_id("auto-2").unwrap().is_none(),
        "no entity should be materialized into team-foo"
    );
}

#[test]
fn auto_materialize_per_step_gate_stops_cascade_at_disabled_tier() {
    // team tier enabled, global tier disabled: the user→team step fires but the
    // team→global cascade step is blocked.
    let mut stack = build_auto_gate_stack(true, false);

    // Populate both team layers so team-tier quorum would otherwise be met, and
    // both alice/bob so the user-tier step fires.
    for id in ["alice", "bob"] {
        insert_node(stack.get_layer(id).unwrap(), "auto-3", "Concept");
    }
    insert_node(stack.get_layer("team-bar").unwrap(), "auto-3", "Concept");

    let result = stack
        .auto_materialize_on_write("auto-3", "alice", "test-actor", None)
        .unwrap()
        .expect("first step should materialize");
    assert_eq!(result.tiers.len(), 1, "cascade should stop after the user→team step");

    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("auto-3").unwrap().is_some());
    let global = stack.get_layer("global").unwrap();
    assert!(
        global.node_by_canonical_id("auto-3").unwrap().is_none(),
        "global should not receive the entity (its tier has auto off)"
    );
}

#[test]
fn auto_materialize_per_step_gate_allows_full_cascade_when_all_enabled() {
    let mut stack = build_auto_gate_stack(true, true);

    for id in ["alice", "bob"] {
        insert_node(stack.get_layer(id).unwrap(), "auto-4", "Concept");
    }
    insert_node(stack.get_layer("team-bar").unwrap(), "auto-4", "Concept");

    let result = stack
        .auto_materialize_on_write("auto-4", "alice", "test-actor", None)
        .unwrap()
        .expect("cascade should materialize");
    assert_eq!(result.tiers.len(), 2, "user→team and team→global steps both fire");

    let global = stack.get_layer("global").unwrap();
    assert!(global.node_by_canonical_id("auto-4").unwrap().is_some());
}

#[test]
fn manual_materialize_ignores_auto_gate() {
    // Both destination tiers have auto off, yet the manual entry still promotes.
    let mut stack = build_auto_gate_stack(false, false);

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "auto-5", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "auto-5", "Concept");

    let result = stack
        .materialize_by_consensus("auto-5", "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_some(), "manual materialization is never gated");
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("auto-5").unwrap().is_some());
}

#[test]
fn cascade_different_strategies_per_tier() {
    let mut stack = build_cascade_context_stack();

    // user tier: CopyWinner (default), team tier: LlmSynthesis.
    let mut configs = TierConfigMap::new();
    configs.insert(
        tier("user"),
        TierConfig {
            consensus_threshold: 2,
            ..TierConfig::default()
        },
    );
    configs.insert(
        tier("team"),
        TierConfig {
            consensus_threshold: 2,
            materialization_strategy: MaterializationStrategy::LlmSynthesis,
            auto_materialize: false,
        },
    );
    stack.set_tier_configs(configs);

    // Insert in team-foo and team-bar with differing updated_at.
    let team_foo = stack.get_layer("team-foo").unwrap();
    insert_node_with_properties(
        team_foo,
        "casc-5",
        "Concept",
        &[
            ("name", Value::String("shared".into())),
            ("updated_at", Value::Int64(100)),
        ],
    );
    let team_bar = stack.get_layer("team-bar").unwrap();
    insert_node_with_properties(
        team_bar,
        "casc-5",
        "Concept",
        &[
            ("name", Value::String("shared".into())),
            ("updated_at", Value::Int64(200)),
        ],
    );

    let synth = MockSynthesizer;
    let result = stack
        .materialize_by_consensus("casc-5", "team-foo", "test-actor", Some(&synth))
        .unwrap();

    assert!(result.is_some());

    let global = stack.get_layer("global").unwrap();
    let sg = global.export_subgraph("casc-5").unwrap();

    // Team tier uses LlmSynthesis — MockSynthesizer sums updated_at: 100+200=300.
    assert_eq!(sg.properties.get("synthesized"), Some(&Value::Int64(300)));
}

#[test]
fn cascade_guard_prevents_same_tier_reentry() {
    let mut stack = build_cascade_context_stack();

    let team_foo = stack.get_layer("team-foo").unwrap();
    insert_node(team_foo, "casc-6", "Concept");
    let team_bar = stack.get_layer("team-bar").unwrap();
    insert_node(team_bar, "casc-6", "Concept");

    // Externally hold the guard for (casc-6, team).
    {
        let mut guards = stack.materialization_guards().lock().unwrap();
        guards.insert(("casc-6".to_owned(), "team".to_owned()));
    }

    let result = stack
        .materialize_by_consensus("casc-6", "team-foo", "test-actor", None)
        .unwrap();

    // Guard blocks at team tier — returns None (quorum evaluated but guard held).
    assert!(result.is_none(), "should return None when guard is held");

    // Clean up the guard.
    {
        let mut guards = stack.materialization_guards().lock().unwrap();
        guards.remove(&("casc-6".to_owned(), "team".to_owned()));
    }
}

#[test]
fn a_write_transaction_shares_the_materialization_guards_of_its_stack() {
    let mut stack = build_cascade_context_stack();
    let key = ("casc-7".to_owned(), "team".to_owned());
    stack.materialization_guards().lock().unwrap().insert(key.clone());

    let write = stack.begin_write("global").unwrap();
    assert!(
        write.materialization_guards().lock().unwrap().contains(&key),
        "a cascade writes one tier per transaction, so the guards it holds must survive each begin_write"
    );
    write.materialization_guards().lock().unwrap().remove(&key);
    write.commit().unwrap();

    assert!(stack.materialization_guards().lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Re-materialization tests
// ---------------------------------------------------------------------------

#[test]
fn rematerialize_updates_content_when_consensus_holds() {
    let mut stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node_with_properties(alice, "remat-1", "Concept", &[("name", Value::String("v1".into()))]);
    let bob = stack.get_layer("bob").unwrap();
    insert_node_with_properties(bob, "remat-1", "Concept", &[("name", Value::String("v1".into()))]);

    // Initial materialization.
    stack
        .materialize_by_consensus("remat-1", "alice", "test-actor", None)
        .unwrap();

    // Update alice's entity — consensus should still hold (alice and bob both
    // have "name" but we update a system field that's excluded from consensus).
    let alice = stack.get_layer("alice").unwrap();
    alice.remove_node("remat-1").unwrap();
    insert_node_with_properties(
        alice,
        "remat-1",
        "Concept",
        &[("name", Value::String("v1".into())), ("updated_at", Value::Int64(999))],
    );

    let outcome = stack
        .rematerialize_on_update("remat-1", "alice", "test-actor", None)
        .unwrap();

    match outcome {
        elastane_core::RematerializationOutcome::Updated(cascade) => {
            assert!(!cascade.tiers.is_empty());
        }
        other => panic!("expected Updated, got: {other:?}"),
    }

    // Verify team-foo entity was refreshed (has updated_at from alice since
    // she's highest priority via copy-winner).
    let team_foo = stack.get_layer("team-foo").unwrap();
    let sg = team_foo.export_subgraph("remat-1").unwrap();
    assert_eq!(sg.properties.get("updated_at"), Some(&Value::Int64(999)));
}

#[test]
fn rematerialize_retires_when_consensus_breaks() {
    let mut stack = build_context_stack();

    let alice = stack.get_layer("alice").unwrap();
    insert_node(alice, "remat-2", "Concept");
    let bob = stack.get_layer("bob").unwrap();
    insert_node(bob, "remat-2", "Concept");

    // Initial materialization.
    stack
        .materialize_by_consensus("remat-2", "alice", "test-actor", None)
        .unwrap();

    // Verify entity exists in team-foo.
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("remat-2").unwrap().is_some());

    // Remove bob's entity — breaks consensus.
    let bob = stack.get_layer("bob").unwrap();
    bob.remove_node("remat-2").unwrap();

    let outcome = stack
        .rematerialize_on_update("remat-2", "alice", "test-actor", None)
        .unwrap();

    match outcome {
        elastane_core::RematerializationOutcome::Retired(layers) => {
            assert_eq!(layers.len(), 1);
            assert_eq!(layers[0].as_str(), "team-foo");
        }
        other => panic!("expected Retired, got: {other:?}"),
    }

    // team-foo entity is soft-deleted (excluded from reads).
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("remat-2").unwrap().is_none());
}

#[test]
fn retirement_cascades_upward() {
    let mut stack = build_cascade_context_stack();

    // Build materialization at two tiers:
    // 1. User tier: alice+bob → team-foo, charlie+dave → team-bar.
    for id in ["alice", "bob", "charlie", "dave"] {
        let l = stack.get_layer(id).unwrap();
        insert_node(l, "remat-3", "Concept");
    }
    stack
        .materialize_by_consensus("remat-3", "alice", "test-actor", None)
        .unwrap();
    stack
        .materialize_by_consensus("remat-3", "charlie", "test-actor", None)
        .unwrap();

    // 2. Team tier: team-foo+team-bar → global.
    let result = stack
        .materialize_by_consensus("remat-3", "team-foo", "test-actor", None)
        .unwrap();
    assert!(result.is_some(), "team-tier materialization should succeed");

    assert!(
        stack
            .get_layer("global")
            .unwrap()
            .node_by_canonical_id("remat-3")
            .unwrap()
            .is_some()
    );

    // Break consensus at user tier under team-foo: remove bob's entity.
    let bob = stack.get_layer("bob").unwrap();
    bob.remove_node("remat-3").unwrap();

    let outcome = stack
        .rematerialize_on_update("remat-3", "alice", "test-actor", None)
        .unwrap();

    match outcome {
        elastane_core::RematerializationOutcome::Retired(layers) => {
            // team-foo retired (user-tier consensus broke), global retired
            // (team-tier consensus broke because team-foo no longer has entity).
            assert!(
                layers.len() >= 2,
                "expected at least 2 retirements, got {}",
                layers.len()
            );
            let layer_strs: Vec<&str> = layers.iter().map(|l| l.as_str()).collect();
            assert!(layer_strs.contains(&"team-foo"));
            assert!(layer_strs.contains(&"global"));
        }
        other => panic!("expected Retired, got: {other:?}"),
    }

    // Both team-foo and global entities are soft-deleted.
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id("remat-3").unwrap().is_none());
    let global = stack.get_layer("global").unwrap();
    assert!(global.node_by_canonical_id("remat-3").unwrap().is_none());
}

// ── Internalization tests ─────────────────────────────────────

#[test]
fn internalize_copies_node_to_target() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "int-1", "Concept", "shared fact");
    shared
        .execute_query("MATCH (n {canonical_id: 'int-1'}) SET n._sync_edges_complete = true")
        .unwrap();

    let result = stack.internalize("int-1", "shared", "private", "alice", None).unwrap();
    assert_eq!(result.canonical_id, "int-1");

    // Node exists in target.
    let private = stack.get_layer("private").unwrap();
    assert!(private.node_by_canonical_id("int-1").unwrap().is_some());
    assert!(
        !private
            .export_subgraph("int-1")
            .unwrap()
            .properties
            .contains_key(elastane_core::SYNC_EDGES_COMPLETE)
    );
}

#[test]
fn internalize_does_not_modify_source() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "int-2", "Concept", "original text");

    stack.internalize("int-2", "shared", "private", "alice", None).unwrap();

    // Source entity is unchanged.
    let shared = stack.get_layer("shared").unwrap();
    let source_sg = shared.export_subgraph("int-2").unwrap();
    assert_eq!(
        source_sg.properties.get("name"),
        Some(&Value::String("original text".into()))
    );
    // Source has no internalization provenance.
    assert!(
        !source_sg
            .properties
            .contains_key("_provenance_internalized_from_entity")
    );
}

#[test]
fn internalize_sets_provenance_fields() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "int-3", "Concept");

    stack.internalize("int-3", "shared", "private", "bob", None).unwrap();

    let private = stack.get_layer("private").unwrap();
    let subgraph = private.export_subgraph("int-3").unwrap();
    let props = &subgraph.properties;

    assert_eq!(
        props.get("_provenance_internalized_from_entity"),
        Some(&Value::String("int-3".into()))
    );
    assert_eq!(
        props.get("_provenance_internalized_from_layer"),
        Some(&Value::String("shared".into()))
    );
    assert_eq!(
        props.get("_provenance_internalized_by"),
        Some(&Value::String("bob".into()))
    );
    assert!(props.contains_key("_provenance_internalized_at"));
    assert_eq!(
        props.get("_provenance_origin_layer"),
        Some(&Value::String("private".into()))
    );
    // Promotion/demotion fields should not be present.
    assert!(!props.contains_key("_provenance_promoted_from"));
    assert!(!props.contains_key("_provenance_demoted_from"));
}

#[test]
fn internalize_with_text_override() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_named_node(shared, "int-4", "Concept", "original");

    stack
        .internalize("int-4", "shared", "private", "alice", Some("refined version"))
        .unwrap();

    // Target has overridden text.
    let private = stack.get_layer("private").unwrap();
    let target_sg = private.export_subgraph("int-4").unwrap();
    assert_eq!(
        target_sg.properties.get("name"),
        Some(&Value::String("refined version".into()))
    );

    // Source retains original text.
    let shared = stack.get_layer("shared").unwrap();
    let source_sg = shared.export_subgraph("int-4").unwrap();
    assert_eq!(
        source_sg.properties.get("name"),
        Some(&Value::String("original".into()))
    );
}

#[test]
fn internalize_nonexistent_source_layer_errors() {
    let mut stack = build_stack();

    let err = stack
        .internalize("int-5", "nonexistent", "private", "alice", None)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn internalize_nonexistent_target_layer_errors() {
    let mut stack = build_stack();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "int-6", "Concept");

    let err = stack
        .internalize("int-6", "shared", "nonexistent", "alice", None)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("layer not found in stack"), "got: {msg}");
}

#[test]
fn internalize_nonexistent_node_errors() {
    let mut stack = build_stack();

    let err = stack
        .internalize("no-such-node", "shared", "private", "alice", None)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("node not found"), "got: {msg}");
}

#[test]
fn internalize_records_changelog_entry() {
    let (mut stack, timeline) = build_stack_with_timeline();

    let shared = stack.get_layer("shared").unwrap();
    insert_node(shared, "int-tl1", "Concept");

    stack
        .internalize("int-tl1", "shared", "private", "carol", None)
        .unwrap();

    let entries = timeline.query_entity("int-tl1").unwrap();
    assert_eq!(entries.len(), 1);

    let entry = &entries[0];
    assert_eq!(entry.actor, "carol");
    assert_eq!(entry.entity_id, "int-tl1");
    assert_eq!(entry.entity_kind, EntityKind::Node);
    assert_eq!(
        entry.action,
        ChangeAction::Internalize {
            from: LayerId::new("shared").unwrap(),
            to: LayerId::new("private").unwrap(),
        }
    );
    assert!(entry.before.is_some());
    assert!(entry.after.is_some());
}

// ── Decree enforcement (lower-layer writes + internalization) ──────────────

/// A binding decree in a higher-authority layer refuses an insert of the same
/// canonical_id into a lower-authority layer, and no copy is created.
#[test]
fn insert_blocked_by_higher_binding_decree() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dw-1", "policy", "binding");

    let err = stack
        .insert_node("private", "Memory", upsert_props("dw-1", "override"), "alice")
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("write refused") && msg.contains("dw-1"), "got: {msg}");
    assert!(
        stack
            .get_layer("private")
            .unwrap()
            .node_by_canonical_id("dw-1")
            .unwrap()
            .is_none(),
        "no contradicting copy should be created"
    );
}

/// A binding decree refuses an upsert that would create a fresh lower-layer copy.
#[test]
fn upsert_create_blocked_by_higher_binding_decree() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dw-2", "policy", "binding");

    let err = stack
        .upsert_node("private", "Memory", upsert_props("dw-2", "override"), &[], "alice")
        .unwrap_err();
    assert!(err.to_string().contains("write refused"), "got: {err}");
}

/// A binding decree also refuses an upsert that would rewrite a pre-existing
/// lower-layer copy of the same canonical_id.
#[test]
fn upsert_update_blocked_by_higher_binding_decree() {
    let stack = build_unaudited_stack();
    // A lower copy already exists (seeded directly, before any decree).
    insert_named_node(stack.get_layer("private").unwrap(), "dw-3", "Memory", "old");
    // A binding decree later appears in a higher layer.
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dw-3", "policy", "binding");

    let err = stack
        .upsert_node("private", "Memory", upsert_props("dw-3", "new"), &[], "alice")
        .unwrap_err();
    assert!(err.to_string().contains("write refused"), "got: {err}");
}

/// An advisory decree does not block a lower-layer write.
#[test]
fn advisory_decree_does_not_block_write() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dw-4", "advice", "advisory");

    let (_, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("dw-4", "mine"), &[], "alice")
        .unwrap();
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Created);
}

/// With no higher decree, an ordinary lower-layer write still succeeds.
#[test]
fn write_succeeds_without_higher_decree() {
    let stack = build_unaudited_stack();

    let cid = stack
        .insert_node("private", "Memory", upsert_props("dw-5", "free"), "alice")
        .unwrap();
    assert_eq!(cid, "dw-5");
}

/// A write into the decree's own layer is never blocked: the check inspects
/// only strictly higher-authority layers, so a same-layer revise is allowed.
#[test]
fn write_into_decree_own_layer_is_not_blocked() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dw-6", "policy", "binding");

    let mut props = upsert_props("dw-6", "revised");
    props.insert("_decree_strength".to_owned(), Value::String("binding".into()));
    let (_, outcome) = stack.upsert_node("shared", "Concept", props, &[], "svc").unwrap();
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Updated);
}

/// A binding decree source refuses internalization into a lower-authority
/// layer; no copy lands in the target.
#[test]
fn internalize_binding_decree_is_refused() {
    let mut stack = build_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "di-1", "policy", "binding");

    let err = stack
        .internalize("di-1", "shared", "private", "alice", None)
        .unwrap_err();
    assert!(err.to_string().contains("internalization refused"), "got: {err}");
    assert!(
        stack
            .get_layer("private")
            .unwrap()
            .node_by_canonical_id("di-1")
            .unwrap()
            .is_none(),
        "no derived copy should be created"
    );
}

/// An advisory decree may be internalized, but the derived copy carries no
/// `_decree_*` property and records a decree-derived provenance mark.
#[test]
fn internalize_advisory_decree_strips_status_and_marks_provenance() {
    let mut stack = build_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "di-2", "advice", "advisory");

    stack.internalize("di-2", "shared", "private", "bob", None).unwrap();

    let sg = stack.get_layer("private").unwrap().export_subgraph("di-2").unwrap();
    assert!(
        !sg.properties.contains_key("_decree_strength"),
        "decree status must not leak into the personal layer"
    );
    assert_eq!(
        sg.properties.get("_provenance_derived_from_decree"),
        Some(&Value::String("advisory".into()))
    );
}

// ── Decree lifecycle: clear (un-decree) ────────────────────────────────────

/// Clearing a decree strips every `_decree_*` property, keeps the other
/// properties (the knowledge survives), and returns the cleared strength.
#[test]
fn clear_decree_strips_status_and_keeps_other_props() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dc-1", "policy", "binding");

    let cleared = stack.clear_decree("dc-1", "shared", "svc").unwrap();
    assert_eq!(cleared, DecreeStrength::Binding);

    let sg = stack.get_layer("shared").unwrap().export_subgraph("dc-1").unwrap();
    assert!(
        !sg.properties.contains_key("_decree_strength"),
        "decree status must be stripped"
    );
    assert_eq!(
        sg.properties.get("name"),
        Some(&Value::String("policy".into())),
        "non-decree properties must survive the demotion"
    );
}

/// After a binding decree is cleared, a lower-layer write for the same
/// canonical_id is no longer refused: the node is now an ordinary fact.
#[test]
fn clear_decree_demotes_so_lower_write_is_no_longer_blocked() {
    let stack = build_unaudited_stack();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dc-2", "policy", "binding");

    // While the binding decree stands, the lower-layer write is refused.
    assert!(
        stack
            .upsert_node("private", "Memory", upsert_props("dc-2", "override"), &[], "alice")
            .is_err()
    );

    stack.clear_decree("dc-2", "shared", "svc").unwrap();

    let (_, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("dc-2", "override"), &[], "alice")
        .unwrap();
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Created);
}

/// Clearing a node that carries no decree is a loud error, not a silent no-op.
#[test]
fn clear_decree_on_non_decree_is_a_loud_error() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "dc-3", "Concept", "plain");

    let err = stack.clear_decree("dc-3", "shared", "svc").unwrap_err();
    assert!(err.to_string().contains("not a decree"), "got: {err}");
}

/// Clearing a decree that does not exist surfaces a not-found error.
#[test]
fn clear_decree_missing_node_is_not_found() {
    let stack = build_unaudited_stack();

    let err = stack.clear_decree("dc-missing", "shared", "svc").unwrap_err();
    assert!(err.to_string().contains("node not found"), "got: {err}");
}

/// Clearing a decree records a dedicated `ClearDecree` timeline entry with
/// before/after snapshots, so the audit shows an explicit un-decree.
#[test]
fn clear_decree_records_changelog_entry() {
    let (mut stack, timeline) = build_stack_with_timeline();
    insert_decree_concept(stack.get_layer("shared").unwrap(), "dc-4", "policy", "binding");

    in_transaction(&mut stack, "shared", |tx| {
        tx.clear_decree("dc-4", "shared", "svc").unwrap();
    });

    let entries = timeline.query_entity("dc-4").unwrap();
    let entry = entries.last().expect("a changelog entry should exist");
    assert_eq!(entry.actor, "svc");
    assert_eq!(entry.entity_id, "dc-4");
    assert_eq!(entry.entity_kind, EntityKind::Node);
    assert_eq!(entry.action, ChangeAction::ClearDecree);
    assert_eq!(entry.layer, LayerId::new("shared").unwrap());
    assert!(entry.before.is_some());
    assert!(entry.after.is_some());
}

// ── Certification lifecycle tests ──────────────────────────────

/// Certifying stamps the reserved `_certification_*` properties with a
/// content-matching fingerprint and leaves the fact's own properties intact.
#[test]
fn certify_stamps_current_certification() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-1", "Memory", "runbook");

    let cert = stack.certify("cert-1", "shared", "alice", None).unwrap();
    assert_eq!(cert.certified_by, "alice");
    assert_eq!(cert.reference, None);
    assert_eq!(cert.source_instance, None);

    let sg = stack.get_layer("shared").unwrap().export_subgraph("cert-1").unwrap();
    assert_eq!(
        sg.properties.get("name"),
        Some(&Value::String("runbook".into())),
        "the fact's own properties must survive certification"
    );
    let read = elastane_core::certification_from(&sg.properties).unwrap().unwrap();
    assert_eq!(read.certified_by, "alice");
    assert_eq!(read.fingerprint, cert.fingerprint);
    // The stored fingerprint matches the current content: the certification is
    // current, not stale.
    assert_eq!(
        read.fingerprint,
        elastane_core::content_fingerprint(&sg.label, &sg.properties)
    );
}

/// An optional external review reference is stored when supplied.
#[test]
fn certify_records_optional_reference() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-ref", "Memory", "api contract");

    stack
        .certify("cert-ref", "shared", "bob", Some("https://tracker/REVIEW-9"))
        .unwrap();

    let sg = stack.get_layer("shared").unwrap().export_subgraph("cert-ref").unwrap();
    let read = elastane_core::certification_from(&sg.properties).unwrap().unwrap();
    assert_eq!(read.reference.as_deref(), Some("https://tracker/REVIEW-9"));
}

/// Re-certifying overwrites the singular current certification rather than
/// accumulating markers.
#[test]
fn certify_replaces_existing_certification() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-2", "Memory", "policy");

    stack.certify("cert-2", "shared", "alice", Some("REVIEW-1")).unwrap();
    let second = stack.certify("cert-2", "shared", "bob", None).unwrap();

    let sg = stack.get_layer("shared").unwrap().export_subgraph("cert-2").unwrap();
    let read = elastane_core::certification_from(&sg.properties).unwrap().unwrap();
    assert_eq!(read.certified_by, "bob");
    assert_eq!(read.certified_at, second.certified_at);
    // The prior reference is gone: the certification is singular and current.
    assert_eq!(read.reference, None);
}

/// Certifying a fact does not change resolution: a lower-layer write for the
/// same canonical_id still succeeds.
#[test]
fn certify_is_inert_to_resolution() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-3", "Memory", "shared fact");

    stack.certify("cert-3", "shared", "alice", None).unwrap();

    let (_, outcome) = stack
        .upsert_node("private", "Memory", upsert_props("cert-3", "override"), &[], "carol")
        .unwrap();
    assert_eq!(outcome, elastane_engine::UpsertOutcome::Created);
}

/// Revoking strips every `_certification_*` property and keeps the fact.
#[test]
fn revoke_certification_strips_marker_and_keeps_fact() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-4", "Memory", "runbook");
    stack.certify("cert-4", "shared", "alice", Some("REVIEW-1")).unwrap();

    stack.revoke_certification("cert-4", "shared", "alice").unwrap();

    let sg = stack.get_layer("shared").unwrap().export_subgraph("cert-4").unwrap();
    assert!(
        !sg.properties.keys().any(|k| k.starts_with("_certification_")),
        "certification properties must be stripped"
    );
    assert_eq!(
        sg.properties.get("name"),
        Some(&Value::String("runbook".into())),
        "the fact must survive revocation"
    );
    assert!(elastane_core::certification_from(&sg.properties).unwrap().is_none());
}

/// Revoking a fact that carries no certification is a loud error.
#[test]
fn revoke_certification_on_uncertified_is_a_loud_error() {
    let stack = build_unaudited_stack();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-5", "Memory", "plain");

    let err = stack.revoke_certification("cert-5", "shared", "alice").unwrap_err();
    assert!(err.to_string().contains("not certified"), "got: {err}");
}

/// Revoking a certification on a missing node surfaces a not-found error.
#[test]
fn revoke_certification_missing_node_is_not_found() {
    let stack = build_unaudited_stack();

    let err = stack
        .revoke_certification("cert-missing", "shared", "alice")
        .unwrap_err();
    assert!(err.to_string().contains("node not found"), "got: {err}");
}

/// Certify and revoke each record a dedicated timeline entry with the
/// server-derived actor and before/after snapshots.
#[test]
fn certify_and_revoke_record_changelog_entries() {
    let (mut stack, timeline) = build_stack_with_timeline();
    insert_named_node(stack.get_layer("shared").unwrap(), "cert-6", "Memory", "runbook");

    in_transaction(&mut stack, "shared", |tx| {
        tx.certify("cert-6", "shared", "alice", None).unwrap();
    });
    let after_certify = timeline.query_entity("cert-6").unwrap();
    let entry = after_certify.last().expect("a certify entry should exist");
    assert_eq!(entry.actor, "alice");
    assert_eq!(entry.action, ChangeAction::CertifyFact);
    assert_eq!(entry.layer, LayerId::new("shared").unwrap());
    assert!(entry.before.is_some());
    assert!(entry.after.is_some());

    in_transaction(&mut stack, "shared", |tx| {
        tx.revoke_certification("cert-6", "shared", "bob").unwrap();
    });
    let after_revoke = timeline.query_entity("cert-6").unwrap();
    let entry = after_revoke.last().expect("a revoke entry should exist");
    assert_eq!(entry.actor, "bob");
    assert_eq!(entry.action, ChangeAction::RevokeCertification);
}

// ── Certification staleness across materialization ─────────────

/// Reports whether a layer's node carries a current certification. `None` means
/// uncertified; `Some(true)` current; `Some(false)` stale (present but the
/// content no longer hashes to the stored fingerprint).
fn certification_state(stack: &LayerStack, layer_id: &str, canonical_id: &str) -> Option<bool> {
    let sg = stack
        .get_layer(layer_id)
        .unwrap()
        .export_subgraph(canonical_id)
        .unwrap();
    let cert = elastane_core::certification_from(&sg.properties).unwrap()?;
    Some(cert.fingerprint == elastane_core::content_fingerprint(&sg.label, &sg.properties))
}

/// Certifying one source must not change consensus grouping: a certified fact
/// and an uncertified sibling with the same content still agree.
#[test]
fn certifying_a_source_does_not_break_consensus() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node_with_properties(l, "cert-consensus", "Concept", &[("name", Value::String("v1".into()))]);
    }
    in_transaction(&mut stack, "alice", |tx| {
        tx.certify("cert-consensus", "alice", "reviewer", None).unwrap();
    });

    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let decision = stack
        .evaluate_consensus_in_context("cert-consensus", "alice", config)
        .unwrap();
    assert!(
        decision.quorum_met,
        "a certified source must still reach consensus with an uncertified sibling"
    );
}

/// A materialized fact starts uncertified: a source's certification is not
/// silently inherited by the derived fact.
#[test]
fn materialize_does_not_inherit_source_certification() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node_with_properties(l, "mat-cert", "Concept", &[("name", Value::String("v1".into()))]);
    }
    // Certify both sources so the winner carries a certification regardless of
    // agreeing-layer ordering.
    for id in ["alice", "bob"] {
        in_transaction(&mut stack, id, |tx| {
            tx.certify("mat-cert", id, "reviewer", None).unwrap();
        });
    }

    stack
        .materialize_by_consensus("mat-cert", "alice", "test-actor", None)
        .unwrap()
        .expect("consensus should materialize the fact");

    let sg = stack
        .get_layer("team-foo")
        .unwrap()
        .export_subgraph("mat-cert")
        .unwrap();
    assert!(
        !sg.properties.keys().any(|k| k.starts_with("_certification_")),
        "the materialized fact must not inherit a source's certification; got {:?}",
        sg.properties.keys().collect::<Vec<_>>()
    );
}

/// Re-materializing with semantically unchanged content keeps the materialized
/// fact's own certification current.
#[test]
fn rematerialize_keeps_certification_current_when_content_unchanged() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node_with_properties(l, "remat-cert-cur", "Concept", &[("name", Value::String("v1".into()))]);
    }
    stack
        .materialize_by_consensus("remat-cert-cur", "alice", "test-actor", None)
        .unwrap();

    // A reviewer certifies the materialized fact itself.
    in_transaction(&mut stack, "team-foo", |tx| {
        tx.certify("remat-cert-cur", "team-foo", "reviewer", None).unwrap();
    });
    assert_eq!(certification_state(&stack, "team-foo", "remat-cert-cur"), Some(true));

    // Touch only an excluded field on the winner, so the semantic content is
    // unchanged and consensus still holds.
    let alice = stack.get_layer("alice").unwrap();
    alice.remove_node("remat-cert-cur").unwrap();
    insert_node_with_properties(
        alice,
        "remat-cert-cur",
        "Concept",
        &[("name", Value::String("v1".into())), ("updated_at", Value::Int64(999))],
    );

    stack
        .rematerialize_on_update("remat-cert-cur", "alice", "test-actor", None)
        .unwrap();

    assert_eq!(
        certification_state(&stack, "team-foo", "remat-cert-cur"),
        Some(true),
        "unchanged content must keep the materialized certification current"
    );
}

/// Re-materializing with changed content keeps the certification metadata but
/// marks it stale: the fingerprint no longer matches the refreshed content.
#[test]
fn rematerialize_marks_certification_stale_when_content_changes() {
    let mut stack = build_context_stack();

    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        insert_node_with_properties(
            l,
            "remat-cert-stale",
            "Concept",
            &[("name", Value::String("v1".into()))],
        );
    }
    stack
        .materialize_by_consensus("remat-cert-stale", "alice", "test-actor", None)
        .unwrap();

    in_transaction(&mut stack, "team-foo", |tx| {
        tx.certify("remat-cert-stale", "team-foo", "reviewer", None).unwrap();
    });
    assert_eq!(certification_state(&stack, "team-foo", "remat-cert-stale"), Some(true));

    // Change the semantic content on both sources so consensus still holds but
    // the materialized fact now carries different content.
    for id in ["alice", "bob"] {
        let l = stack.get_layer(id).unwrap();
        l.remove_node("remat-cert-stale").unwrap();
        insert_node_with_properties(
            l,
            "remat-cert-stale",
            "Concept",
            &[("name", Value::String("v2".into()))],
        );
    }

    stack
        .rematerialize_on_update("remat-cert-stale", "alice", "test-actor", None)
        .unwrap();

    assert_eq!(
        certification_state(&stack, "team-foo", "remat-cert-stale"),
        Some(false),
        "changed content must mark the materialized certification stale while retaining it"
    );
}

// ---------------------------------------------------------------------------
// Page-owned IDs stay out of consensus
// ---------------------------------------------------------------------------

const PAGE_SECTION_ID: &str = "ingest:doc:docs:guide.md:intro";

/// Puts the same page-owned ID into alice and bob, which would reach quorum for any other ID.
fn stack_with_agreeing_page_sections(team_auto: bool) -> LayerStack {
    let stack = build_auto_gate_stack(team_auto, false);
    for id in ["alice", "bob"] {
        insert_node(stack.get_layer(id).unwrap(), PAGE_SECTION_ID, "Memory");
    }
    stack
}

#[test]
fn page_owned_ids_are_never_consensus_candidates() {
    let stack = build_auto_gate_stack(true, false);
    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    for id in [PAGE_SECTION_ID, "wiki:page:slug:a", "page:x"] {
        for layer_id in ["alice", "bob"] {
            insert_node(stack.get_layer(layer_id).unwrap(), id, "Memory");
        }
        assert!(
            stack
                .scan_consensus_candidates_in_context(id, "alice")
                .unwrap()
                .is_empty()
        );
        assert!(stack.scan_consensus_candidates(id, "global").unwrap().is_empty());
        let decision = stack.evaluate_consensus_in_context(id, "alice", config).unwrap();
        assert!(!decision.quorum_met, "{id}");
    }
}

#[test]
fn automatic_materialization_skips_a_page_owned_id_without_error() {
    let mut stack = stack_with_agreeing_page_sections(true);

    let result = stack
        .auto_materialize_on_write(PAGE_SECTION_ID, "alice", "test-actor", None)
        .unwrap();

    assert!(result.is_none());
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id(PAGE_SECTION_ID).unwrap().is_none());
}

#[test]
fn manual_materialization_refuses_a_page_owned_id_before_any_scan() {
    // No node exists anywhere. An empty scan would otherwise read as "quorum not met".
    let mut stack = build_auto_gate_stack(false, false);

    let err = stack
        .materialize_by_consensus(PAGE_SECTION_ID, "alice", "test-actor", None)
        .unwrap_err();
    assert!(matches!(err, elastane_engine::Error::PageOwnedId { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(
        msg.contains("ingest the source into the target layer directly"),
        "{msg}"
    );

    let err = stack
        .materialize_by_consensus("wiki:page:slug:a", "alice", "test-actor", None)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("explicit page operation"), "{msg}");
    assert!(!msg.contains("ingest the source"), "{msg}");
}

#[test]
fn dry_run_and_status_refuse_a_page_owned_id() {
    let stack = stack_with_agreeing_page_sections(false);

    let err = stack
        .evaluate_consensus_in_context_for_tier(PAGE_SECTION_ID, "alice")
        .unwrap_err();
    assert!(matches!(err, elastane_engine::Error::PageOwnedId { .. }), "{err:?}");
    let err = stack
        .report_conflicts_in_context_for_tier(PAGE_SECTION_ID, "alice")
        .unwrap_err();
    assert!(matches!(err, elastane_engine::Error::PageOwnedId { .. }), "{err:?}");
}

#[test]
fn every_manual_promotion_entry_refuses_a_page_owned_id() {
    let mut stack = stack_with_agreeing_page_sections(false);
    let config = ConsensusConfig {
        quorum_k: 2,
        min_layers: 2,
    };
    let refused = |err: elastane_engine::Error| matches!(err, elastane_engine::Error::PageOwnedId { .. });

    assert!(refused(
        stack
            .promote_by_consensus(PAGE_SECTION_ID, "global", config, "a")
            .unwrap_err()
    ));
    assert!(refused(
        stack
            .promote_by_consensus_in_context(PAGE_SECTION_ID, "alice", config, "a")
            .unwrap_err()
    ));
    assert!(refused(
        stack.evaluate_consensus(PAGE_SECTION_ID, "global", config).unwrap_err()
    ));
    assert!(refused(
        stack.report_conflicts(PAGE_SECTION_ID, "global", config).unwrap_err()
    ));
    assert!(refused(
        stack
            .report_conflicts_in_context(PAGE_SECTION_ID, "alice", config)
            .unwrap_err()
    ));
    let global = stack.get_layer("global").unwrap();
    assert!(global.node_by_canonical_id(PAGE_SECTION_ID).unwrap().is_none());
}

#[test]
fn rematerialize_refuses_a_page_owned_id_and_keeps_the_copy() {
    let mut stack = stack_with_agreeing_page_sections(false);
    insert_node(stack.get_layer("team-foo").unwrap(), PAGE_SECTION_ID, "Memory");

    let err = stack
        .rematerialize_on_update(PAGE_SECTION_ID, "alice", "test-actor", None)
        .unwrap_err();
    assert!(matches!(err, elastane_engine::Error::PageOwnedId { .. }), "{err:?}");
    let team_foo = stack.get_layer("team-foo").unwrap();
    assert!(team_foo.node_by_canonical_id(PAGE_SECTION_ID).unwrap().is_some());
}

#[test]
fn non_page_ids_still_materialize() {
    let mut stack = build_auto_gate_stack(true, false);
    let ids = ["5f0e0f6c-0000-0000-0000-000000000001", "fact:abc"];
    for layer_id in ["alice", "bob"] {
        for id in ids {
            insert_node(stack.get_layer(layer_id).unwrap(), id, "Memory");
        }
    }

    for id in ids {
        let result = stack
            .auto_materialize_on_write(id, "alice", "test-actor", None)
            .unwrap();
        assert!(result.is_some(), "{id}");
        let team_foo = stack.get_layer("team-foo").unwrap();
        assert!(team_foo.node_by_canonical_id(id).unwrap().is_some(), "{id}");
    }

    // The manual path accepts them too.
    let mut stack = build_auto_gate_stack(false, false);
    for layer_id in ["alice", "bob"] {
        insert_node(stack.get_layer(layer_id).unwrap(), "fact:def", "Memory");
    }
    let result = stack
        .materialize_by_consensus("fact:def", "alice", "test-actor", None)
        .unwrap();
    assert!(result.is_some());
}

#[test]
fn page_copies_report_finds_provenance_and_timeline_only_copies() {
    use elastane_core::{ImportMetadata, Provenance};

    let stack = build_context_stack();
    let timeline = Timeline::in_memory().unwrap();
    let team_foo = stack.get_layer("team-foo").unwrap();
    let team_foo_id = LayerId::new("team-foo").unwrap();
    let alice_id = LayerId::new("alice").unwrap();
    let bob_id = LayerId::new("bob").unwrap();

    // A copy that still carries consensus provenance.
    let mut provenance = Provenance::new(team_foo_id.clone(), "test-actor", 1);
    provenance.materialized_from = vec![alice_id.clone(), bob_id.clone()];
    provenance.materialization_type = Some("consensus".to_owned());
    let with_provenance = Subgraph {
        canonical_id: "ingest:doc:docs:guide.md:with-provenance".to_owned(),
        label: "Memory".to_owned(),
        properties: HashMap::new(),
        edges: vec![],
    };
    team_foo
        .import_subgraph(
            &with_provenance,
            &ImportMetadata {
                provenance: Some(provenance),
                sync: None,
            },
        )
        .unwrap();

    // A copy whose provenance keys a later edit dropped. Only the timeline remembers it.
    insert_node(team_foo, "ingest:doc:docs:guide.md:timeline-only", "Memory");
    let record_materialize = |canonical_id: &str, sources: Vec<LayerId>| {
        timeline
            .record(
                "test-actor",
                &team_foo_id,
                ChangeAction::Materialize {
                    sources,
                    target: team_foo_id.clone(),
                },
                EntityKind::Node,
                canonical_id,
                None,
                None,
                None,
            )
            .unwrap();
    };
    record_materialize(
        "ingest:doc:docs:guide.md:timeline-only",
        vec![alice_id.clone(), bob_id.clone()],
    );

    // A stamp older than the entry still reads as the copy. A stamp newer than the entry is a re-ingest after the
    // operator removed the copy, so the old entry must not flag it.
    for (id, stamp) in [("old-stamp", 1), ("re-ingested", i64::MAX)] {
        let id = format!("ingest:doc:docs:guide.md:{id}");
        insert_node_with_properties(team_foo, &id, "Memory", &[("last_ingested_at", Value::Int64(stamp))]);
        record_materialize(&id, vec![alice_id.clone(), bob_id.clone()]);
    }

    // Not copies: a page-owned node written directly, and a materialized non-page ID.
    insert_node(team_foo, "ingest:doc:docs:guide.md:direct", "Memory");
    insert_node(team_foo, "fact:materialized", "Memory");
    record_materialize("fact:materialized", vec![LayerId::new("alice").unwrap()]);

    let layer_ids = vec!["team-foo".to_owned(), "alice".to_owned()];
    let copies = elastane_engine::list_page_copies(&stack, Some(&timeline), &layer_ids).unwrap();
    let rows: Vec<(&str, &str, Vec<&str>, Option<&str>)> = copies
        .iter()
        .map(|c| {
            (
                c.layer.as_str(),
                c.canonical_id.as_str(),
                c.signals.iter().map(String::as_str).collect(),
                c.materialized_from.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                "team-foo",
                "ingest:doc:docs:guide.md:old-stamp",
                vec!["timeline"],
                Some("alice,bob")
            ),
            (
                "team-foo",
                "ingest:doc:docs:guide.md:timeline-only",
                vec!["timeline"],
                Some("alice,bob")
            ),
            (
                "team-foo",
                "ingest:doc:docs:guide.md:with-provenance",
                vec!["provenance"],
                Some("alice,bob")
            ),
        ]
    );

    // Without a timeline only the provenance signal runs.
    let copies = elastane_engine::list_page_copies(&stack, None, &layer_ids).unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].canonical_id, "ingest:doc:docs:guide.md:with-provenance");

    // Removing a copy drops it from the report.
    team_foo
        .remove_node("ingest:doc:docs:guide.md:with-provenance")
        .unwrap();
    let copies = elastane_engine::list_page_copies(&stack, Some(&timeline), &layer_ids).unwrap();
    assert_eq!(copies.len(), 2);

    let err = elastane_engine::list_page_copies(&stack, None, &["nope".to_owned()]).unwrap_err();
    assert!(matches!(err, elastane_engine::Error::LayerNotFound { .. }));
}

// ── Transfer-family writes commit their entries with their data ────────────

fn stack_timeline(stack: &LayerStack) -> Arc<Timeline> {
    stack.existing_timeline().unwrap().expect("the stack holds a timeline")
}

fn actions(timeline: &Timeline, entity: &str) -> Vec<ChangeAction> {
    timeline
        .query_entity(entity)
        .unwrap()
        .into_iter()
        .map(|entry| entry.action)
        .collect()
}

fn assert_no_recovery_entry(timeline: &Timeline, entity: &str) {
    for entry in timeline.query_entity(entity).unwrap() {
        assert_ne!(entry.actor, "outbox-recovery", "{entity}: {:?}", entry.action);
    }
}

fn grant() -> elastane_timeline::WriteProvenance {
    elastane_timeline::WriteProvenance {
        principal_type: "interactive".to_owned(),
        grant_id: "grant-1".to_owned(),
        grantee_kind: "identity".to_owned(),
        grantee_key: "identity".to_owned(),
        grantee_value: "alice".to_owned(),
    }
}

struct TransferCase {
    name: &'static str,
    build: fn() -> LayerStack,
    run: fn(&mut LayerStack),
    entity: &'static str,
    target: &'static str,
    action: fn(&ChangeAction) -> bool,
}

/// Catches a transfer-family write that records straight to the timeline, outside the transaction that holds its data.
/// Such a write leaves no entry to roll back with the data, or a recovery entry when the copier finds the two apart.
/// It cannot prove that a failed after-image read rolls the write back, since no fixture makes that read fail.
#[test]
fn each_transfer_family_write_commits_one_entry_without_grant_provenance() {
    let cases = [
        TransferCase {
            name: "promote",
            build: build_stack,
            run: |stack| {
                insert_node(stack.get_layer("private").unwrap(), "dir-1", "Concept");
                stack.promote("dir-1", "private", "shared", "actor").unwrap();
            },
            entity: "dir-1",
            target: "shared",
            action: |action| matches!(action, ChangeAction::Promote { .. }),
        },
        TransferCase {
            name: "demote",
            build: build_stack,
            run: |stack| {
                insert_node(stack.get_layer("shared").unwrap(), "dir-2", "Concept");
                stack.demote("dir-2", "shared", "private", "actor").unwrap();
            },
            entity: "dir-2",
            target: "private",
            action: |action| matches!(action, ChangeAction::Demote { .. }),
        },
        TransferCase {
            name: "internalize",
            build: build_stack,
            run: |stack| {
                insert_node(stack.get_layer("shared").unwrap(), "dir-3", "Concept");
                stack.internalize("dir-3", "shared", "private", "actor", None).unwrap();
            },
            entity: "dir-3",
            target: "private",
            action: |action| matches!(action, ChangeAction::Internalize { .. }),
        },
        TransferCase {
            name: "promote by consensus",
            build: build_consensus_stack,
            run: |stack| {
                for layer_id in ["team", "alice", "bob"] {
                    insert_named_node(stack.get_layer(layer_id).unwrap(), "dir-4", "Concept", "agreed");
                }
                stack
                    .promote_by_consensus("dir-4", "shared", ConsensusConfig::default(), "actor")
                    .unwrap()
                    .expect("quorum is met");
            },
            entity: "dir-4",
            target: "shared",
            action: |action| matches!(action, ChangeAction::ConsensusPromote { .. }),
        },
        TransferCase {
            name: "materialize",
            build: build_context_stack,
            run: |stack| {
                for layer_id in ["alice", "bob"] {
                    insert_node(stack.get_layer(layer_id).unwrap(), "dir-5", "Concept");
                }
                stack
                    .materialize_by_consensus("dir-5", "alice", "actor", None)
                    .unwrap()
                    .expect("quorum is met");
            },
            entity: "dir-5",
            target: "team-foo",
            action: |action| matches!(action, ChangeAction::Materialize { .. }),
        },
    ];

    for case in cases {
        let mut stack = (case.build)();
        stack.set_write_provenance(Some(grant()));

        (case.run)(&mut stack);

        let timeline = stack_timeline(&stack);
        let entries = timeline.query_entity(case.entity).unwrap();
        assert_eq!(entries.len(), 1, "{}: {entries:?}", case.name);
        assert!(
            (case.action)(&entries[0].action),
            "{}: {:?}",
            case.name,
            entries[0].action
        );
        assert_eq!(entries[0].actor, "actor", "{}", case.name);
        assert_eq!(entries[0].layer.as_str(), case.target, "{}", case.name);
        assert!(entries[0].provenance.is_none(), "{}: no grant authorized it", case.name);
        assert!(!entries[0].audit_only, "{}", case.name);
        assert_eq!(
            elastane_engine::pending_outbox_count(stack.get_layer(case.target).unwrap()).unwrap(),
            0,
            "{}: the entry was copied after the commit",
            case.name
        );
    }
}

/// Catches a cascade that writes every tier through one transaction, or records a tier outside its own.
#[test]
fn a_cascade_commits_each_tier_in_its_own_transaction_with_its_own_entry() {
    let mut stack = build_cascade_context_stack();
    for layer_id in ["alice", "bob", "team-bar"] {
        insert_node(stack.get_layer(layer_id).unwrap(), "cas-e", "Concept");
    }

    let cascade = stack
        .materialize_by_consensus("cas-e", "alice", "actor", None)
        .unwrap()
        .expect("the cascade materializes");
    assert_eq!(cascade.tiers.len(), 2, "user to team, then team to global");

    let timeline = stack_timeline(&stack);
    let entries = timeline.query_entity("cas-e").unwrap();
    let layers: Vec<&str> = entries.iter().map(|entry| entry.layer.as_str()).collect();
    assert_eq!(layers, ["team-foo", "global"]);
    assert!(
        entries
            .iter()
            .all(|entry| matches!(entry.action, ChangeAction::Materialize { .. }))
    );
    assert_no_recovery_entry(&timeline, "cas-e");
    assert_eq!(stack.materialization_guards().lock().unwrap().len(), 0);
}

/// Catches a rematerialization whose retirement and rebuild land apart, which draws a recovery entry at the copy.
#[test]
fn a_rematerialization_retires_and_rebuilds_in_one_transaction() {
    let mut stack = build_context_stack();
    for layer_id in ["alice", "bob"] {
        insert_node_with_properties(
            stack.get_layer(layer_id).unwrap(),
            "rm-a",
            "Concept",
            &[("name", Value::String("v1".into()))],
        );
    }
    stack.materialize_by_consensus("rm-a", "alice", "actor", None).unwrap();

    let alice = stack.get_layer("alice").unwrap();
    alice.remove_node("rm-a").unwrap();
    insert_node_with_properties(
        alice,
        "rm-a",
        "Concept",
        &[("name", Value::String("v1".into())), ("updated_at", Value::Int64(999))],
    );
    let outcome = stack.rematerialize_on_update("rm-a", "alice", "actor", None).unwrap();
    assert!(matches!(outcome, elastane_core::RematerializationOutcome::Updated(_)));

    let timeline = stack_timeline(&stack);
    let recorded = actions(&timeline, "rm-a");
    assert!(matches!(recorded[0], ChangeAction::Materialize { .. }), "{recorded:?}");
    assert_eq!(recorded[1], ChangeAction::Delete, "{recorded:?}");
    assert!(matches!(recorded[2], ChangeAction::Materialize { .. }), "{recorded:?}");
    assert_eq!(recorded.len(), 3, "{recorded:?}");
    assert_no_recovery_entry(&timeline, "rm-a");
}

/// Catches a retirement with no new copy after it that goes unrecorded.
#[test]
fn a_rematerialization_that_loses_consensus_records_a_delete_for_each_retired_parent() {
    let mut stack = build_cascade_context_stack();
    for id in ["alice", "bob", "charlie", "dave"] {
        insert_node(stack.get_layer(id).unwrap(), "rm-b", "Concept");
    }
    stack.materialize_by_consensus("rm-b", "alice", "actor", None).unwrap();
    stack
        .materialize_by_consensus("rm-b", "charlie", "actor", None)
        .unwrap();
    stack
        .materialize_by_consensus("rm-b", "team-foo", "actor", None)
        .unwrap();

    stack.get_layer("bob").unwrap().remove_node("rm-b").unwrap();
    let outcome = stack.rematerialize_on_update("rm-b", "alice", "actor", None).unwrap();
    assert!(matches!(outcome, elastane_core::RematerializationOutcome::Retired(_)));

    let timeline = stack_timeline(&stack);
    let deletes: Vec<String> = timeline
        .query_entity("rm-b")
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == ChangeAction::Delete)
        .map(|entry| entry.layer.as_str().to_owned())
        .collect();
    assert_eq!(deletes, ["team-foo", "global"]);
    assert_no_recovery_entry(&timeline, "rm-b");
}

/// Catches a held re-entrancy guard that leaves the stale copy retired without a record of it.
#[test]
fn a_held_guard_still_commits_and_records_the_retirement() {
    let mut stack = build_context_stack();
    for layer_id in ["alice", "bob"] {
        insert_node(stack.get_layer(layer_id).unwrap(), "rm-g", "Concept");
    }
    stack.materialize_by_consensus("rm-g", "alice", "actor", None).unwrap();
    stack
        .materialization_guards()
        .lock()
        .unwrap()
        .insert(("rm-g".to_owned(), "user".to_owned()));

    let outcome = stack.rematerialize_on_update("rm-g", "alice", "actor", None).unwrap();

    assert!(matches!(outcome, elastane_core::RematerializationOutcome::NoChange));
    assert!(
        stack
            .get_layer("team-foo")
            .unwrap()
            .node_by_canonical_id("rm-g")
            .unwrap()
            .is_none()
    );
    let timeline = stack_timeline(&stack);
    let recorded = actions(&timeline, "rm-g");
    assert!(matches!(recorded[0], ChangeAction::Materialize { .. }), "{recorded:?}");
    assert_eq!(recorded[1..], [ChangeAction::Delete]);
    assert_no_recovery_entry(&timeline, "rm-g");
}

// ── Named per-write methods ────────────────────────────────────────────────

fn memory_properties(canonical_id: &str) -> HashMap<String, Value> {
    HashMap::from([
        ("canonical_id".to_owned(), Value::String(canonical_id.into())),
        ("name".to_owned(), Value::String("fact".into())),
    ])
}

fn live_property(stack: &LayerStack, layer_id: &str, canonical_id: &str, key: &str) -> Option<Value> {
    stack
        .get_layer(layer_id)
        .unwrap()
        .export_subgraph(canonical_id)
        .unwrap()
        .properties
        .get(key)
        .cloned()
}

/// Catches a touch that writes content unrecorded, writes a retired copy, or draws a recovery entry when it follows
/// a Create that is still pending in the same transaction.
#[test]
fn touch_recomputed_keys_writes_only_recomputed_keys_on_live_copies_and_records_nothing() {
    let mut stack = build_stack();
    insert_node(stack.get_layer("private").unwrap(), "tk-old", "Memory");
    stack.get_layer("private").unwrap().remove_node("tk-old").unwrap();

    let write = stack.begin_write("private").unwrap();
    write
        .insert_node("private", "Memory", memory_properties("tk-1"), "actor")
        .unwrap();

    assert!(
        write
            .touch_recomputed_keys("private", "tk-1", &[("last_ingested_at", Value::Int64(5))])
            .unwrap()
    );
    for key in ["body", "name", "_coord_path", "updated_at"] {
        let error = write
            .touch_recomputed_keys("private", "tk-1", &[(key, Value::Int64(1))])
            .unwrap_err();
        assert!(
            matches!(error, elastane_engine::Error::KeyNotServed { .. }),
            "{key}: {error}"
        );
    }
    assert!(
        !write
            .touch_recomputed_keys("private", "tk-old", &[("last_ingested_at", Value::Int64(5))])
            .unwrap(),
        "a retired copy is not touched"
    );
    write.finish().unwrap();

    assert_eq!(
        live_property(&stack, "private", "tk-1", "last_ingested_at"),
        Some(Value::Int64(5))
    );
    let timeline = stack_timeline(&stack);
    assert_eq!(actions(&timeline, "tk-1"), [ChangeAction::Create]);
    assert!(actions(&timeline, "tk-old").is_empty());
    assert_no_recovery_entry(&timeline, "tk-1");
}

/// Catches a coordinate write that records an Update for a value that did not change, writes a key it does not serve,
/// or draws a recovery entry when it follows a Create in the same transaction.
#[test]
fn set_server_keys_serves_coordinates_only_and_records_an_update_only_on_change() {
    let mut stack = build_stack();
    let mut properties = memory_properties("sk-1");
    properties.insert("_coord_source".to_owned(), Value::String("repo".into()));
    properties.insert("_coord_path".to_owned(), Value::String("a.md".into()));
    in_transaction(&mut stack, "private", |tx| {
        tx.insert_node_at("private", "Memory", properties, "actor", None)
            .unwrap();
    });
    let timeline = stack_timeline(&stack);

    let write = stack.begin_write("private").unwrap();
    assert!(
        !write
            .set_server_keys(
                "private",
                "sk-1",
                &[("_coord_source", Value::String("repo".into()))],
                &[],
                "actor",
            )
            .unwrap(),
        "the same value changes nothing"
    );
    assert!(
        !write
            .set_server_keys("private", "sk-1", &[], &["_coord_base_url"], "actor")
            .unwrap(),
        "removing an absent key changes nothing"
    );
    for key in [
        "body",
        "embedding",
        "inserted_at",
        "_sync_edges_complete",
        "updated_at",
        "last_ingested_at",
        "name",
    ] {
        let error = write
            .set_server_keys("private", "sk-1", &[(key, Value::Int64(1))], &[], "actor")
            .unwrap_err();
        assert!(
            matches!(error, elastane_engine::Error::KeyNotServed { .. }),
            "{key}: {error}"
        );
    }
    assert!(
        write
            .set_server_keys(
                "private",
                "sk-1",
                &[("_coord_path", Value::String("b.md".into()))],
                &["_coord_source"],
                "actor",
            )
            .unwrap()
    );
    write.finish().unwrap();

    assert_eq!(
        live_property(&stack, "private", "sk-1", "_coord_path"),
        Some(Value::String("b.md".into()))
    );
    assert_eq!(live_property(&stack, "private", "sk-1", "_coord_source"), None);
    assert_eq!(actions(&timeline, "sk-1"), [ChangeAction::Create, ChangeAction::Update]);

    let write = stack.begin_write("private").unwrap();
    write
        .insert_node("private", "Memory", memory_properties("sk-2"), "actor")
        .unwrap();
    write
        .set_server_keys(
            "private",
            "sk-2",
            &[("_coord_path", Value::String("c.md".into()))],
            &[],
            "actor",
        )
        .unwrap();
    write.finish().unwrap();
    assert_eq!(actions(&timeline, "sk-2"), [ChangeAction::Create, ChangeAction::Update]);
    assert_no_recovery_entry(&timeline, "sk-2");
}

/// Catches a property write that sets a key the server owns, or records an Update for an unchanged value.
#[test]
fn set_caller_properties_refuses_server_keys_and_records_an_update_only_on_change() {
    let mut stack = build_stack();
    in_transaction(&mut stack, "private", |tx| {
        tx.insert_node_at("private", "Run", memory_properties("cp-run"), "actor", None)
            .unwrap();
    });
    let timeline = stack_timeline(&stack);

    let write = stack.begin_write("private").unwrap();
    for key in ["body", "_coord_path", "last_ingested_at", "inserted_at"] {
        let error = write
            .set_caller_properties("private", "cp-run", &[(key, Value::Int64(1))], "actor")
            .unwrap_err();
        assert!(
            matches!(error, elastane_engine::Error::KeyNotServed { .. }),
            "{key}: {error}"
        );
    }
    let report = [("report", Value::String("{}".into()))];
    assert!(
        write
            .set_caller_properties("private", "cp-run", &report, "actor")
            .unwrap()
    );
    assert!(
        !write
            .set_caller_properties("private", "cp-run", &report, "actor")
            .unwrap(),
        "the same value changes nothing"
    );
    write.finish().unwrap();

    assert_eq!(
        live_property(&stack, "private", "cp-run", "report"),
        Some(Value::String("{}".into()))
    );
    assert_eq!(
        actions(&timeline, "cp-run"),
        [ChangeAction::Create, ChangeAction::Update]
    );
}

/// Catches a coordinate write on a synced copy that the change feed would serve. A fed write to a copy that arrived by
/// sync replaces the origin's own node over a two-way rule. A native node still gets the fed form.
#[test]
fn set_server_keys_files_the_audit_only_form_for_a_synced_copy_and_the_fed_form_for_a_native_one() {
    let mut stack = build_stack();
    let mut synced = memory_properties("sk-synced");
    synced.insert(
        "_provenance_sync_source_instance".to_owned(),
        Value::String("origin".into()),
    );
    in_transaction(&mut stack, "private", |tx| {
        tx.insert_node_at("private", "Memory", synced, "actor", None).unwrap();
        tx.insert_node_at("private", "Memory", memory_properties("sk-native"), "actor", None)
            .unwrap();
    });
    let timeline = stack_timeline(&stack);

    let write = stack.begin_write("private").unwrap();
    for id in ["sk-synced", "sk-native"] {
        assert!(
            write
                .set_server_keys(
                    "private",
                    id,
                    &[("_coord_path", Value::String("moved.md".into()))],
                    &[],
                    "actor",
                )
                .unwrap()
        );
    }
    write.finish().unwrap();

    let fed: Vec<String> = timeline
        .query_layer_after_entry_id(&LayerId::new("private").unwrap(), 0)
        .unwrap()
        .into_iter()
        .map(|entry| entry.entity_id)
        .collect();
    assert_eq!(fed.iter().filter(|id| *id == "sk-native").count(), 2, "{fed:?}");
    assert_eq!(
        fed.iter().filter(|id| *id == "sk-synced").count(),
        1,
        "only its create is fed: {fed:?}"
    );

    let history = timeline.query_entity("sk-synced").unwrap();
    assert_eq!(history.len(), 2, "{history:?}");
    assert_eq!(history[1].action, ChangeAction::Update);
    assert!(history[1].audit_only);
}

// ── Commit source stamp ────────────────────────────────────────────────────

const COMMIT_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn commit_id(repository: &str, sha: &str) -> String {
    format!("ingest:commit:{repository}:{sha}")
}

fn commit_properties(repository: Option<&str>, sha: Option<&str>, canonical_id: &str) -> HashMap<String, Value> {
    let mut properties = memory_properties(canonical_id);
    if let Some(repository) = repository {
        properties.insert("repository".to_owned(), Value::String(repository.into()));
    }
    if let Some(sha) = sha {
        properties.insert("commit_sha".to_owned(), Value::String(sha.into()));
    }
    properties
}

fn source_of(stack: &LayerStack, canonical_id: &str) -> Option<Value> {
    live_property(stack, "private", canonical_id, "_coord_source")
}

/// The write paths that create a node from new properties. Each one must stamp, refuse and predict alike.
#[derive(Clone, Copy, Debug)]
enum WritePath {
    Insert,
    UpsertCreate,
    TransactionInsert,
    TransactionUpsert,
}

const WRITE_PATHS: [WritePath; 4] = [
    WritePath::Insert,
    WritePath::UpsertCreate,
    WritePath::TransactionInsert,
    WritePath::TransactionUpsert,
];

/// A stack the path can write on. A write outside a transaction needs an unaudited stack.
fn stack_for(path: WritePath) -> LayerStack {
    match path {
        WritePath::Insert | WritePath::UpsertCreate => build_unaudited_stack(),
        WritePath::TransactionInsert | WritePath::TransactionUpsert => build_stack(),
    }
}

fn write_on(
    stack: &mut LayerStack,
    path: WritePath,
    properties: HashMap<String, Value>,
) -> Result<(), Box<elastane_engine::Error>> {
    match path {
        WritePath::Insert => stack
            .insert_node("private", "Memory", properties, "actor")
            .map(|_| ())
            .map_err(Box::new),
        WritePath::UpsertCreate => stack
            .upsert_node("private", "Memory", properties, &[], "actor")
            .map(|_| ())
            .map_err(Box::new),
        WritePath::TransactionInsert => {
            let write = stack.begin_write("private").unwrap();
            write.insert_node("private", "Memory", properties, "actor")?;
            write.finish().unwrap();
            Ok(())
        }
        WritePath::TransactionUpsert => {
            let write = stack.begin_write("private").unwrap();
            write.upsert_node("private", "Memory", properties, &[], "actor")?;
            write.finish().unwrap();
            Ok(())
        }
    }
}

/// Catches a write path that creates a commit without its source, which a source retire would then miss.
#[test]
fn every_create_path_stamps_a_commit_whose_values_rebuild_its_id() {
    for path in WRITE_PATHS {
        let mut stack = stack_for(path);
        let id = commit_id("github.com/org/web", COMMIT_SHA);
        let properties = commit_properties(Some("github.com/org/web"), Some(COMMIT_SHA), &id);
        write_on(&mut stack, path, properties).unwrap();
        assert_eq!(
            source_of(&stack, &id),
            Some(Value::String("@repo/github.com/org/web".into())),
            "{path:?}"
        );
    }
}

/// Catches a write path that lets a caller label one repo's commit as another's. The refusal names both IDs and the
/// node is not written.
#[test]
fn every_write_path_refuses_a_full_sha_commit_that_does_not_rebuild_its_id() {
    for path in WRITE_PATHS {
        let mut stack = stack_for(path);
        let id = commit_id("github.com/org/web", COMMIT_SHA);
        let properties = commit_properties(Some("github.com/org/api"), Some(COMMIT_SHA), &id);
        let error = *write_on(&mut stack, path, properties).unwrap_err();
        assert!(
            matches!(error, elastane_engine::Error::CommitSourceMismatch(_)),
            "{path:?}: {error}"
        );
        let text = error.to_string();
        assert!(text.contains(&id), "{path:?}: {text}");
        assert!(
            text.contains(&commit_id("github.com/org/api", COMMIT_SHA)),
            "{path:?}: {text}"
        );
        assert!(
            stack
                .get_layer("private")
                .unwrap()
                .node_by_canonical_id(&id)
                .unwrap()
                .is_none()
        );
    }
}

/// Catches a stamp on a commit the rule cannot vouch for, and a refusal of a write that works today.
#[test]
fn a_commit_the_rule_cannot_vouch_for_writes_without_a_source() {
    let upper = COMMIT_SHA.to_uppercase();
    let cases: Vec<(&str, HashMap<String, Value>)> = vec![
        (
            "short sha",
            commit_properties(Some("a"), Some("abc1234"), &commit_id("a", "abc1234")),
        ),
        (
            "uppercase sha",
            commit_properties(Some("a"), Some(&upper), &commit_id("a", &upper)),
        ),
        (
            "sha holding a colon",
            commit_properties(Some("a"), Some("b:c"), &commit_id("a:b", "c")),
        ),
        (
            "no repository",
            commit_properties(None, Some(COMMIT_SHA), &commit_id("a", COMMIT_SHA)),
        ),
        (
            "no sha",
            commit_properties(Some("a"), None, &commit_id("a", COMMIT_SHA)),
        ),
        (
            "padded repository",
            commit_properties(Some(" a"), Some(COMMIT_SHA), &commit_id(" a", COMMIT_SHA)),
        ),
        (
            "repo marker",
            commit_properties(Some("@repo/a"), Some(COMMIT_SHA), &commit_id("@repo/a", COMMIT_SHA)),
        ),
        (
            "corpus marker",
            commit_properties(Some("@corpus/a"), Some(COMMIT_SHA), &commit_id("@corpus/a", COMMIT_SHA)),
        ),
    ];
    for (name, properties) in cases {
        let mut stack = build_unaudited_stack();
        let id = match properties.get("canonical_id") {
            Some(Value::String(id)) => id.to_string(),
            _ => unreachable!(),
        };
        write_on(&mut stack, WritePath::Insert, properties).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(source_of(&stack, &id), None, "{name}");
    }
}

/// Catches a forged key that rides a rewrite. The stack sets the derived value, or removes a key it does not derive.
#[test]
fn a_write_replaces_a_carried_source_with_the_derived_one_or_removes_it() {
    let stack = build_unaudited_stack();
    let id = commit_id("a", COMMIT_SHA);
    let mut properties = commit_properties(Some("a"), Some(COMMIT_SHA), &id);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/forged".into()));
    stack.insert_node("private", "Memory", properties, "actor").unwrap();
    assert_eq!(source_of(&stack, &id), Some(Value::String("@repo/a".into())));

    let short_id = commit_id("a", "abc1234");
    let mut properties = commit_properties(Some("a"), Some("abc1234"), &short_id);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/forged".into()));
    stack.insert_node("private", "Memory", properties, "actor").unwrap();
    assert_eq!(source_of(&stack, &short_id), None);
}

fn upsert_changed(
    stack: &mut LayerStack,
    transactional: bool,
    properties: HashMap<String, Value>,
) -> Result<elastane_engine::UpsertOutcome, Box<elastane_engine::Error>> {
    let mut properties = properties;
    properties.insert("name".to_owned(), Value::String("changed".into()));
    if transactional {
        let write = stack.begin_write("private").unwrap();
        let (_, outcome) = write.upsert_node("private", "Memory", properties, &[], "actor")?;
        write.finish().unwrap();
        Ok(outcome)
    } else {
        let (_, outcome) = stack.upsert_node("private", "Memory", properties, &[], "actor")?;
        Ok(outcome)
    }
}

fn raw_forged_commit(stack: &LayerStack, id: &str, repository: &str, sha: &str) {
    let mut properties = commit_properties(Some(repository), Some(sha), id);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/forged".into()));
    raw_unstamped_commit(stack, properties);
}

/// Catches the replace branch of an upsert, direct and in a transaction, that carries a stored forged source over to
/// the new copy, or that writes a commit the create paths would refuse.
#[test]
fn an_upsert_that_replaces_a_commit_restamps_it_or_refuses_it_on_both_paths() {
    for transactional in [false, true] {
        let mut stack = if transactional {
            build_stack()
        } else {
            build_unaudited_stack()
        };

        let id = commit_id("a", COMMIT_SHA);
        raw_forged_commit(&stack, &id, "a", COMMIT_SHA);
        let outcome = upsert_changed(
            &mut stack,
            transactional,
            commit_properties(Some("a"), Some(COMMIT_SHA), &id),
        );
        assert_eq!(outcome.unwrap(), elastane_engine::UpsertOutcome::Updated);
        assert_eq!(
            source_of(&stack, &id),
            Some(Value::String("@repo/a".into())),
            "{transactional}"
        );

        let short_id = commit_id("a", "abc1234");
        raw_forged_commit(&stack, &short_id, "a", "abc1234");
        let outcome = upsert_changed(
            &mut stack,
            transactional,
            commit_properties(Some("a"), Some("abc1234"), &short_id),
        );
        assert_eq!(outcome.unwrap(), elastane_engine::UpsertOutcome::Updated);
        assert_eq!(source_of(&stack, &short_id), None, "{transactional}");

        let web_id = commit_id("web", COMMIT_SHA);
        raw_forged_commit(&stack, &web_id, "web", COMMIT_SHA);
        let error = *upsert_changed(
            &mut stack,
            transactional,
            commit_properties(Some("api"), Some(COMMIT_SHA), &web_id),
        )
        .unwrap_err();
        assert!(
            matches!(error, elastane_engine::Error::CommitSourceMismatch(_)),
            "{error}"
        );
        assert_eq!(
            live_property(&stack, "private", &web_id, "name"),
            Some(Value::String("fact".into())),
            "a refused replace leaves the stored commit as it was"
        );
    }
}

/// The three copies of one origin commit that the copy rule treats differently, as raw nodes in `private`.
fn raw_copy_origins(stack: &LayerStack) -> [(String, &'static str); 3] {
    let stamped = commit_id("a", COMMIT_SHA);
    let mut properties = commit_properties(Some("a"), Some(COMMIT_SHA), &stamped);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/a".into()));
    raw_unstamped_commit(stack, properties);

    let unstamped_sha = "d".repeat(40);
    let unstamped = commit_id("a", &unstamped_sha);
    raw_unstamped_commit(stack, commit_properties(Some("a"), Some(&unstamped_sha), &unstamped));

    let forged_sha = "c".repeat(40);
    let forged = commit_id("a", &forged_sha);
    let mut properties = commit_properties(Some("b"), Some(&forged_sha), &forged);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/b".into()));
    raw_unstamped_commit(stack, properties);

    [
        (stamped, "stamped origin"),
        (unstamped, "unstamped origin"),
        (forged, "forged value on a copy that derives nothing"),
    ]
}

fn copied_source(stack: &LayerStack, id: &str) -> Option<Value> {
    live_property(stack, "shared", id, "_coord_source")
}

/// Catches a promote that carries its origin's source as it found it. A stamped origin gives the same value, an
/// unstamped origin gains one, and a forged value is dropped and counted. No copy is refused.
#[test]
fn promote_re_derives_the_source_of_a_commit_copy_and_counts_what_it_discards() {
    let mut stack = build_stack();
    let [stamped, unstamped, forged] = raw_copy_origins(&stack).map(|(id, _)| id);

    let kept = stack.promote(&stamped, "private", "shared", "alice").unwrap();
    assert_eq!(copied_source(&stack, &stamped), Some(Value::String("@repo/a".into())));
    assert_eq!(kept.discarded_commit_sources, 0);

    let gained = stack.promote(&unstamped, "private", "shared", "alice").unwrap();
    assert_eq!(copied_source(&stack, &unstamped), Some(Value::String("@repo/a".into())));
    assert_eq!(gained.discarded_commit_sources, 0);

    let dropped = stack.promote(&forged, "private", "shared", "alice").unwrap();
    assert_eq!(copied_source(&stack, &forged), None);
    assert_eq!(dropped.discarded_commit_sources, 1);
}

/// Catches an import, which `/memory/import` and sync-style copies share, that stores a carried source unchecked. A
/// source the copy derives differently is replaced and counted.
#[test]
fn import_re_derives_the_source_of_a_commit_copy_and_counts_what_it_discards() {
    let mut stack = build_stack();
    let [stamped, unstamped, forged] = raw_copy_origins(&stack).map(|(id, _)| id);
    let replaced_sha = "b".repeat(40);
    let replaced = commit_id("a", &replaced_sha);
    let mut properties = commit_properties(Some("a"), Some(&replaced_sha), &replaced);
    properties.insert("_coord_source".to_owned(), Value::String("@repo/other".into()));
    raw_unstamped_commit(&stack, properties);

    let results = in_transaction(&mut stack, "shared", |write| {
        [&stamped, &unstamped, &forged, &replaced].map(|id| {
            let subgraph = write.get_layer("private").unwrap().export_subgraph(id).unwrap();
            write
                .import_subgraph_recorded("shared", &subgraph, &elastane_core::ImportMetadata::empty(), "alice")
                .unwrap()
        })
    });

    let counts: Vec<usize> = results.iter().map(|r| r.discarded_commit_sources).collect();
    assert_eq!(counts, [0, 0, 1, 1]);
    assert_eq!(copied_source(&stack, &stamped), Some(Value::String("@repo/a".into())));
    assert_eq!(copied_source(&stack, &unstamped), Some(Value::String("@repo/a".into())));
    assert_eq!(copied_source(&stack, &forged), None);
    assert_eq!(copied_source(&stack, &replaced), Some(Value::String("@repo/a".into())));
}

/// Catches a dry run that predicts a write the real run would refuse.
#[test]
fn the_dry_run_predicts_the_refusal_and_the_outcome_of_the_real_write() {
    let stack = build_unaudited_stack();
    let id = commit_id("a", COMMIT_SHA);
    let bad = commit_properties(Some("b"), Some(COMMIT_SHA), &id);
    let error = stack.predict_upsert_outcome("private", &bad, &[]).unwrap_err();
    assert!(
        matches!(error, elastane_engine::Error::CommitSourceMismatch(_)),
        "{error}"
    );

    let good = commit_properties(Some("a"), Some(COMMIT_SHA), &id);
    let (_, predicted) = stack.predict_upsert_outcome("private", &good, &[]).unwrap();
    let (_, written) = stack
        .upsert_node("private", "Memory", good.clone(), &[], "actor")
        .unwrap();
    assert_eq!(predicted, written);

    let (_, predicted) = stack.predict_upsert_outcome("private", &good, &[]).unwrap();
    assert_eq!(predicted, elastane_engine::UpsertOutcome::Unchanged);
}

/// Catches a diff that reads a missing `_coord_source` as a content change, which would rewrite every resent commit
/// and risk its vector.
#[test]
fn a_resend_that_differs_only_in_the_source_is_unchanged_on_every_caller() {
    let existing = commit_properties(Some("a"), Some(COMMIT_SHA), &commit_id("a", COMMIT_SHA));
    let mut incoming = existing.clone();
    incoming.insert("_coord_source".to_owned(), Value::String("@repo/a".into()));
    assert!(elastane_engine::diff_properties_match(&existing, &incoming, &[]));
    assert!(elastane_engine::diff_properties_match(&incoming, &existing, &[]));
}

fn raw_unstamped_commit(stack: &LayerStack, properties: HashMap<String, Value>) {
    stack
        .get_layer("private")
        .unwrap()
        .insert_node("Memory", properties)
        .unwrap();
}

/// The keys a sync import puts on a copy, plus the timestamps a stamp must leave alone.
const COPY_KEYS: [&str; 7] = [
    "_provenance_sync_source_instance",
    "_provenance_sync_source_db_id",
    "_provenance_sync_source_layer",
    "_sync_edges_complete",
    "inserted_at",
    "updated_at",
    "body",
];

fn synced_commit_properties(repository: &str, sha: &str) -> HashMap<String, Value> {
    let mut properties = commit_properties(Some(repository), Some(sha), &commit_id(repository, sha));
    for (key, value) in [
        ("_provenance_sync_source_instance", Value::String("origin".into())),
        ("_provenance_sync_source_db_id", Value::String("origin-db".into())),
        ("_provenance_sync_source_layer", Value::String("alice".into())),
        ("_sync_edges_complete", Value::Bool(true)),
        ("inserted_at", Value::Int64(1_000)),
        ("updated_at", Value::Int64(2_000)),
    ] {
        properties.insert(key.to_owned(), value);
    }
    properties
}

fn copy_keys_of(stack: &LayerStack, canonical_id: &str) -> Vec<Option<Value>> {
    COPY_KEYS
        .iter()
        .map(|key| live_property(stack, "private", canonical_id, key))
        .collect()
}

/// Catches a resend that rewrites the node, drops its vector, or records an Update for a value that did not change. A
/// synced copy is stamped too, in the audit-only form, and keeps its sync stamps and timestamps.
#[test]
fn a_resend_gains_the_source_without_a_rewrite_and_a_synced_copy_is_stamped_audit_only() {
    let mut stack = build_stack();
    let id = commit_id("a", COMMIT_SHA);
    let mut native = commit_properties(Some("a"), Some(COMMIT_SHA), &id);
    native.insert("embedding".to_owned(), Value::from(&[1.0_f32, 0.0][..]));
    raw_unstamped_commit(&stack, native);

    let synced_sha = "f".repeat(40);
    let synced_id = commit_id("a", &synced_sha);
    let mut synced = synced_commit_properties("a", &synced_sha);
    synced.insert("embedding".to_owned(), Value::from(&[0.0_f32, 1.0][..]));
    raw_unstamped_commit(&stack, synced);

    let before = live_property(&stack, "private", &id, "embedding");
    assert!(before.is_some());
    let synced_before = copy_keys_of(&stack, &synced_id);
    let synced_embedding = live_property(&stack, "private", &synced_id, "embedding");
    assert!(synced_embedding.is_some());

    let write = stack.begin_write("private").unwrap();
    assert!(write.stamp_commit_source("private", &id, "actor").unwrap());
    assert!(
        !write.stamp_commit_source("private", &id, "actor").unwrap(),
        "idempotent"
    );
    assert!(write.stamp_commit_source("private", &synced_id, "actor").unwrap());
    assert!(
        !write.stamp_commit_source("private", &synced_id, "actor").unwrap(),
        "idempotent on a synced copy"
    );
    assert!(!write.stamp_commit_source("private", "wiki:page:x:y", "actor").unwrap());
    write.finish().unwrap();

    assert_eq!(source_of(&stack, &id), Some(Value::String("@repo/a".into())));
    assert_eq!(live_property(&stack, "private", &id, "embedding"), before);
    assert_eq!(source_of(&stack, &synced_id), Some(Value::String("@repo/a".into())));
    assert_eq!(
        live_property(&stack, "private", &synced_id, "embedding"),
        synced_embedding
    );
    assert_eq!(
        copy_keys_of(&stack, &synced_id),
        synced_before,
        "sync stamps and timestamps"
    );

    let timeline = stack_timeline(&stack);
    assert_eq!(actions(&timeline, &id), [ChangeAction::Update]);
    let native_history = timeline.query_entity(&id).unwrap();
    assert!(!native_history[0].audit_only, "a native commit is stamped fed");
    let synced_history = timeline.query_entity(&synced_id).unwrap();
    assert_eq!(synced_history.len(), 1, "{synced_history:?}");
    assert_eq!(synced_history[0].action, ChangeAction::Update);
    assert!(synced_history[0].audit_only, "a synced copy is stamped audit-only");
}

/// Records what the stamp does to a synced copy that already has a fed entry pending in the same transaction. The
/// entry is filed fed, as the update rule says. The pending entry is served whatever the stamp does, and the copy's key
/// is the one an import re-derives, so the stamp adds nothing a copier would not already hold.
#[test]
fn a_stamp_beside_a_pending_fed_entry_on_a_synced_copy_files_the_fed_form() {
    let mut stack = build_stack();
    let sha = "d".repeat(40);
    let id = commit_id("a", &sha);
    raw_unstamped_commit(&stack, synced_commit_properties("a", &sha));
    let timeline = stack_timeline(&stack);

    in_transaction(&mut stack, "private", |write| {
        assert!(
            write
                .set_caller_properties("private", &id, &[("note", Value::String("edited".into()))], "alice")
                .unwrap()
        );
        assert!(write.stamp_commit_source("private", &id, "backfill").unwrap());
    });

    let history = timeline.query_entity(&id).unwrap();
    let flags: Vec<bool> = history.iter().map(|entry| entry.audit_only).collect();
    assert_eq!(flags, [false, false], "{history:?}");
    assert_eq!(source_of(&stack, &id), Some(Value::String("@repo/a".into())));
}

/// Catches a stamp that leaves a stored key the node does not derive.
#[test]
fn stamping_a_stored_commit_corrects_or_removes_a_key_its_values_do_not_derive() {
    let mut stack = build_stack();
    let id = commit_id("a", COMMIT_SHA);
    let mut wrong = commit_properties(Some("a"), Some(COMMIT_SHA), &id);
    wrong.insert("_coord_source".to_owned(), Value::String("@repo/forged".into()));
    raw_unstamped_commit(&stack, wrong);

    let other_sha = "e".repeat(40);
    let mismatched = commit_id("a", &other_sha);
    let mut forged = commit_properties(Some("b"), Some(&other_sha), &mismatched);
    forged.insert("_coord_source".to_owned(), Value::String("@repo/b".into()));
    raw_unstamped_commit(&stack, forged);

    let write = stack.begin_write("private").unwrap();
    assert!(write.stamp_commit_source("private", &id, "actor").unwrap());
    assert!(write.stamp_commit_source("private", &mismatched, "actor").unwrap());
    write.finish().unwrap();

    assert_eq!(source_of(&stack, &id), Some(Value::String("@repo/a".into())));
    assert_eq!(source_of(&stack, &mismatched), None);
}
