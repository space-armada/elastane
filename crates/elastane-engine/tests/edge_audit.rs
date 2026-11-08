//! Edge writes record one node update on their source, and the named exceptions stay confined.

use std::collections::HashMap;
use std::sync::Arc;

use grafeo::Value;

use elastane_core::{LayerId, Priority};
use elastane_engine::{AuditMode, EdgeRewrite, Error, LayerStack, merge_entities_with_survivor};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, Timeline};

const LAYER: &str = "team";
const ACTOR: &str = "tester";

fn stack_in(mode: AuditMode) -> (LayerStack, Arc<Timeline>) {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(mode, Arc::clone(&timeline));
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
        LayerId::new(LAYER).unwrap(),
        Priority::new(5),
    )));
    (stack, timeline)
}

fn in_transaction<T>(stack: &mut LayerStack, body: impl FnOnce(&LayerStack) -> T) -> T {
    let write = stack.begin_write(LAYER).unwrap();
    let out = body(&write);
    write.finish().unwrap();
    out
}

fn node(cid: &str) -> HashMap<String, Value> {
    HashMap::from([
        ("canonical_id".to_owned(), Value::String(cid.into())),
        ("body".to_owned(), Value::String(cid.into())),
    ])
}

fn insert(stack: &LayerStack, label: &str, cid: &str) {
    stack.insert_node(LAYER, label, node(cid), ACTOR).unwrap();
}

fn actions(timeline: &Timeline, cid: &str) -> Vec<ChangeAction> {
    timeline
        .query_entity(cid)
        .unwrap()
        .into_iter()
        .map(|entry| entry.action)
        .collect()
}

fn edge_targets(stack: &LayerStack, from: &str) -> Vec<String> {
    let rows = stack
        .get_layer(LAYER)
        .unwrap()
        .execute_query_with_params(
            "MATCH (a {canonical_id: $from})-[r:MENTIONS]->(b) RETURN b.canonical_id",
            HashMap::from([("from".to_owned(), Value::String(from.into()))]),
        )
        .unwrap();
    let mut targets: Vec<String> = rows
        .rows()
        .iter()
        .filter_map(|row| match row.first() {
            Some(Value::String(target)) => Some(target.to_string()),
            _ => None,
        })
        .collect();
    targets.sort();
    targets
}

/// Catches an edge write that records nothing, one that records for a write that changed no edge, and a removal that
/// records for an edge that was never there. Each edge change must leave one update on its source, and the update
/// carries the node's whole state. It cannot show how a sync target treats the update.
#[test]
fn an_edge_write_records_one_update_on_its_source_and_a_write_that_changes_no_edge_records_nothing() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);

    in_transaction(&mut stack, |tx| {
        insert(tx, "Memory", "fact");
        insert(tx, "Entity", "entity");
        tx.insert_edge(LAYER, "fact", "entity", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.insert_edge(LAYER, "fact", "ghost", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        assert_eq!(tx.remove_edge(LAYER, "fact", "ghost", "MENTIONS", ACTOR).unwrap(), 0);
    });
    assert_eq!(
        actions(&timeline, "fact"),
        [ChangeAction::Create, ChangeAction::Update],
        "only the edge that exists records"
    );
    assert!(actions(&timeline, "ghost").is_empty());

    in_transaction(&mut stack, |tx| {
        assert_eq!(tx.remove_edge(LAYER, "fact", "entity", "MENTIONS", ACTOR).unwrap(), 1);
    });
    let history = timeline.query_entity("fact").unwrap();
    assert_eq!(history.len(), 3, "{history:?}");
    assert_eq!(history[2].action, ChangeAction::Update);
    assert_eq!(history[2].actor, ACTOR);
    assert!(history[2].after.is_some(), "the update carries the node's state");
    assert!(edge_targets(&stack, "fact").is_empty());
}

/// Catches an edge write on a retired source that rolls the whole transaction back with a vague message, or that
/// writes the edge and leaves an entry with no after-image. The error must name the method to use.
#[test]
fn an_audited_edge_write_on_a_source_with_no_live_copy_is_refused_and_names_the_raw_rewrite() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);
    in_transaction(&mut stack, |tx| {
        insert(tx, "Memory", "old");
        insert(tx, "Entity", "entity");
        tx.remove_node(LAYER, "old", ACTOR).unwrap();
    });

    let write = stack.begin_write(LAYER).unwrap();
    let error = write
        .insert_edge(LAYER, "old", "entity", "MENTIONS", HashMap::new(), ACTOR)
        .unwrap_err();

    assert!(matches!(error, Error::EdgeSourceNotLive { .. }), "{error:?}");
    assert!(error.to_string().contains("rewrite_retired_source_edge"), "{error}");
    drop(write);
    assert!(edge_targets(&stack, "old").is_empty(), "the refused write rolled back");
    assert_eq!(actions(&timeline, "old").len(), 2);
}

/// Catches a raw rewrite that records an entry, that serves a source with a live copy, or that is free to write
/// anything but an edge. The rewrite must change the retired source's edges and leave no new entry.
#[test]
fn the_retired_source_rewrite_writes_raw_records_nothing_and_refuses_a_live_source() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);
    in_transaction(&mut stack, |tx| {
        insert(tx, "Memory", "old");
        insert(tx, "Memory", "live");
        insert(tx, "Entity", "loser");
        insert(tx, "Entity", "survivor");
        tx.insert_edge(LAYER, "old", "loser", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.insert_edge(LAYER, "live", "loser", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.remove_node(LAYER, "old", ACTOR).unwrap();
    });
    let entries_before = timeline.query_entity("old").unwrap().len();

    let (inserted, removed, refusal) = in_transaction(&mut stack, |tx| {
        let inserted = tx
            .rewrite_retired_source_edge(
                LAYER,
                "old",
                "MENTIONS",
                EdgeRewrite::Insert {
                    to: "survivor",
                    properties: HashMap::new(),
                },
            )
            .unwrap();
        let removed = tx
            .rewrite_retired_source_edge(LAYER, "old", "MENTIONS", EdgeRewrite::Remove { to: "loser" })
            .unwrap();
        let refusal = tx
            .rewrite_retired_source_edge(LAYER, "live", "MENTIONS", EdgeRewrite::Remove { to: "loser" })
            .unwrap_err();
        (inserted, removed, refusal)
    });

    assert_eq!((inserted, removed), (1, 1));
    assert!(matches!(refusal, Error::LiveSourceEdgeRewrite { .. }), "{refusal:?}");
    assert_eq!(edge_targets(&stack, "old"), ["survivor"]);
    assert_eq!(edge_targets(&stack, "live"), ["loser"], "the live source kept its edge");
    assert_eq!(timeline.query_entity("old").unwrap().len(), entries_before);
}

/// Catches a merge that rolls back, or that leaves the retired fact mentioning the loser, when a retired fact
/// mentions the loser. The retired fact ends up mentioning the survivor, the live fact's rewrite is recorded, and the
/// retired fact gains no entry.
#[test]
fn an_entity_merge_commits_when_a_retired_fact_mentions_the_loser() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);
    in_transaction(&mut stack, |tx| {
        insert(tx, "Entity", "survivor");
        insert(tx, "Entity", "loser");
        insert(tx, "Memory", "live");
        insert(tx, "Memory", "retired");
        tx.insert_edge(LAYER, "live", "loser", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.insert_edge(LAYER, "retired", "loser", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.remove_node(LAYER, "retired", ACTOR).unwrap();
    });
    let retired_entries = timeline.query_entity("retired").unwrap().len();
    let live_entries = timeline.query_entity("live").unwrap().len();

    in_transaction(&mut stack, |tx| {
        merge_entities_with_survivor(tx, LAYER, "survivor", "loser", ACTOR).unwrap();
    });

    assert_eq!(edge_targets(&stack, "retired"), ["survivor"]);
    assert_eq!(edge_targets(&stack, "live"), ["survivor"]);
    assert_eq!(timeline.query_entity("retired").unwrap().len(), retired_entries);
    assert_eq!(
        timeline.query_entity("live").unwrap().len(),
        live_entries + 2,
        "one update for the added mention and one for the removed one"
    );
    assert_eq!(
        actions(&timeline, "loser").last(),
        Some(&ChangeAction::Delete),
        "the loser's last entry is its retirement"
    );
    assert!(
        timeline
            .query_actor("outbox-recovery", std::time::UNIX_EPOCH)
            .unwrap()
            .is_empty(),
        "no earlier entry of the merge is judged late"
    );
}

/// Catches an edge write that lands before the stack finds its source has no live copy. An unaudited stack records
/// nothing, so it writes freely. An audited stack must refuse before any data changes, since a caller that keeps the
/// transaction open would otherwise commit the edge with no entry.
#[test]
fn a_retired_source_edge_is_written_unaudited_and_refused_before_any_write_when_audited() {
    let (unaudited, _) = stack_in(AuditMode::Unaudited);
    insert(&unaudited, "Memory", "old");
    insert(&unaudited, "Entity", "entity");
    unaudited.remove_node(LAYER, "old", ACTOR).unwrap();
    unaudited
        .insert_edge(LAYER, "old", "entity", "MENTIONS", HashMap::new(), ACTOR)
        .unwrap();
    assert_eq!(edge_targets(&unaudited, "old"), ["entity"]);

    let (mut audited, _) = stack_in(AuditMode::Audited);
    in_transaction(&mut audited, |tx| {
        insert(tx, "Memory", "old");
        insert(tx, "Entity", "entity");
        tx.insert_edge(LAYER, "old", "entity", "MENTIONS", HashMap::new(), ACTOR)
            .unwrap();
        tx.remove_node(LAYER, "old", ACTOR).unwrap();
    });
    let write = audited.begin_write(LAYER).unwrap();
    let insert_refusal = write
        .insert_edge(LAYER, "old", "entity", "RELATES_TO", HashMap::new(), ACTOR)
        .unwrap_err();
    let remove_refusal = write
        .remove_edge(LAYER, "old", "entity", "MENTIONS", ACTOR)
        .unwrap_err();

    assert!(
        matches!(insert_refusal, Error::EdgeSourceNotLive { .. }),
        "{insert_refusal:?}"
    );
    assert!(
        matches!(remove_refusal, Error::EdgeSourceNotLive { .. }),
        "{remove_refusal:?}"
    );
    assert_eq!(
        edge_targets(&write, "old"),
        ["entity"],
        "the refused removal left the edge"
    );
    let relates: u64 = write
        .get_layer(LAYER)
        .unwrap()
        .execute_query("MATCH ()-[r:RELATES_TO]->() RETURN count(r)")
        .map(|rows| match rows.rows().first().and_then(|row| row.first()) {
            Some(Value::Int64(n)) => *n as u64,
            _ => 0,
        })
        .unwrap();
    assert_eq!(relates, 0, "the refused insert wrote no edge");
}

/// Catches review verdicts and a lineage revert that fail when their source has been retired since the edge was
/// written. Each must still succeed, through the raw rewrite, and leave no entry for the retired source.
#[test]
fn verdicts_and_a_lineage_revert_keep_working_when_the_source_was_retired() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);
    in_transaction(&mut stack, |tx| {
        for cid in ["e:high", "e:low", "e:alice", "e:billing", "succ", "pred"] {
            insert(tx, "Entity", cid);
        }
        tx.insert_edge(LAYER, "e:high", "e:low", "POSSIBLE_DUPLICATE", HashMap::new(), ACTOR)
            .unwrap();
        tx.insert_edge(
            LAYER,
            "e:alice",
            "e:billing",
            "RELATES_TO",
            HashMap::from([("relation_type".to_owned(), Value::String("owns".into()))]),
            ACTOR,
        )
        .unwrap();
        tx.insert_edge(LAYER, "succ", "pred", "SUPERSEDES", HashMap::new(), ACTOR)
            .unwrap();
        for cid in ["e:high", "e:alice", "succ"] {
            tx.remove_node(LAYER, cid, ACTOR).unwrap();
        }
    });
    let before: usize = ["e:high", "e:alice", "succ"]
        .iter()
        .map(|cid| timeline.query_entity(cid).unwrap().len())
        .sum();

    in_transaction(&mut stack, |tx| {
        elastane_engine::reject_duplicate(tx, LAYER, "e:high", "e:low", ACTOR).unwrap();
        elastane_engine::reject_relation(tx, LAYER, "e:alice", "owns", "e:billing", ACTOR).unwrap();
    });
    let result = elastane_engine::lineage::revert_lineage_edges(&mut stack, LAYER, "succ", Some("pred")).unwrap();

    assert_eq!(result.edges_dropped, 1);
    let layer = stack.get_layer(LAYER).unwrap();
    assert!(elastane_engine::not_relates_to_exists(layer, "e:alice", "owns", "e:billing").unwrap());
    let after: usize = ["e:high", "e:alice", "succ"]
        .iter()
        .map(|cid| timeline.query_entity(cid).unwrap().len())
        .sum();
    assert_eq!(after, before, "a retired source gains no entry");
}

/// Catches the run link filed in a form the change feed serves, an edge type the method was not made for, and a
/// target that is not a run node. The link must be audit-only inside a fed transaction.
#[test]
fn the_run_link_is_audit_only_inside_a_fed_transaction_and_serves_nothing_else() {
    let (mut stack, timeline) = stack_in(AuditMode::Audited);
    in_transaction(&mut stack, |tx| {
        insert(tx, "Memory", "item");
        insert(tx, "IngestionRun", "run");
        insert(tx, "Entity", "entity");
    });

    let (refused_type, refused_target) = in_transaction(&mut stack, |tx| {
        tx.insert_produced_by_edge(LAYER, "item", "run", "PRODUCED_BY", ACTOR)
            .unwrap();
        (
            tx.insert_produced_by_edge(LAYER, "item", "run", "MENTIONS", ACTOR)
                .unwrap_err(),
            tx.insert_produced_by_edge(LAYER, "item", "entity", "PRODUCED_BY", ACTOR)
                .unwrap_err(),
        )
    });

    assert!(matches!(refused_type, Error::EdgeNotServed { .. }), "{refused_type:?}");
    assert!(
        matches!(refused_target, Error::EdgeNotServed { .. }),
        "{refused_target:?}"
    );
    let history = timeline.query_entity("item").unwrap();
    assert_eq!(history.len(), 2, "{history:?}");
    assert!(!history[0].audit_only, "the create is fed");
    assert_eq!(history[1].action, ChangeAction::Update);
    assert!(history[1].audit_only, "the link is audit-only");
    let layer = LayerId::new(LAYER).unwrap();
    let served: Vec<_> = timeline
        .query_layer_after_entry_id(&layer, 0)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.entity_id == "item")
        .map(|entry| entry.action)
        .collect();
    assert_eq!(
        served,
        [ChangeAction::Create],
        "the feed serves the create and never the link"
    );
}

/// Catches a sync write that a fed stack could reach, which would echo the write back over a two-way rule.
#[test]
fn the_sync_writes_serve_an_audit_only_stack_only() {
    let (mut stack, _timeline) = stack_in(AuditMode::Audited);
    let write = stack.begin_write(LAYER).unwrap();
    let subgraph = elastane_core::Subgraph {
        canonical_id: "a".into(),
        label: "Concept".into(),
        properties: HashMap::new(),
        edges: Vec::new(),
    };
    let metadata = elastane_core::ImportMetadata::empty();

    let error = write
        .import_sync_copy(LAYER, &subgraph, &metadata, false, "sync:rule")
        .unwrap_err();

    assert!(matches!(error, Error::WrongAuditMode { .. }), "{error:?}");
    assert!(error.to_string().contains("audit-only"), "{error}");
}
