//! Revert command tests for `SUPERSEDES` lineage edges. Complements the
//! detection tests in `lineage_heuristic.rs` and the inertness tests in
//! `lineage_inertness.rs` by exercising the drop-and-audit path: a
//! reserved `system:gc:lineage-revert` actor records a `ChangeAction::Update`
//! timeline entry on the source node, the edge is actually gone from the
//! graph after the call, and re-runs are no-ops.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::lineage::{
    GC_LINEAGE_ACTOR, GC_LINEAGE_REVERT_ACTOR, LineageApplyConfig, LineageScanConfig, apply_lineage_edges,
    revert_lineage_edges, scan_layer_lineage,
};
use elastane_engine::{AuditMode, LayerStack};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, Timeline};

fn stack_with_timeline(layer_name: &str) -> (LayerStack, Arc<Timeline>) {
    let mut stack = LayerStack::with_audit_mode(AuditMode::AuditOnly);
    let id = LayerId::new(layer_name).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(0))));
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    stack.set_timeline(Arc::clone(&timeline));
    (stack, timeline)
}

fn insert_doc_node(l: &dyn Layer, canonical_id: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    l.insert_node("Memory", props).unwrap();
}

fn insert_soft_marked_orphan(l: &dyn Layer, canonical_id: &str, body: &str) {
    insert_doc_node(l, canonical_id, body);
    let removed = l.remove_node(canonical_id).unwrap();
    assert!(removed);
}

fn count_supersedes_edges(l: &dyn Layer, from: &str) -> usize {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(from.into()));
    let result = l
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[:SUPERSEDES]->(t) RETURN t.canonical_id",
            params,
        )
        .unwrap();
    result.rows().len()
}

fn seed_one_edge(layer_name: &str) -> (LayerStack, Arc<Timeline>, &'static str, &'static str) {
    let orphan: &'static str = "ingest:doc:docs:guide.md:setup/old";
    let successor: &'static str = "ingest:doc:docs:guide.md:setup/new";
    let (mut stack, timeline) = stack_with_timeline(layer_name);
    {
        let l = stack.get_layer(layer_name).unwrap();
        insert_soft_marked_orphan(l, orphan, "x");
        insert_doc_node(l, successor, "y");
    }
    let l = stack.get_layer(layer_name).unwrap();
    let scan = scan_layer_lineage(l, &LineageScanConfig::default()).unwrap();
    let result = apply_lineage_edges(
        &mut stack,
        &scan,
        GC_LINEAGE_ACTOR,
        &LineageApplyConfig {
            now_ms: 1,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(result.edges_emitted, 1);
    (stack, timeline, orphan, successor)
}

#[test]
fn revert_drops_specific_edge_and_records_timeline() {
    let (mut stack, timeline, orphan, successor) = seed_one_edge("rv_specific");
    let l = stack.get_layer("rv_specific").unwrap();
    assert_eq!(count_supersedes_edges(l, successor), 1);

    let result = revert_lineage_edges(&mut stack, "rv_specific", successor, Some(orphan)).unwrap();
    assert_eq!(result.edges_dropped, 1);
    assert_eq!(result.not_found, 0);
    assert_eq!(result.dropped.len(), 1);
    assert_eq!(result.dropped[0].from_canonical_id, successor);
    assert_eq!(result.dropped[0].to_canonical_id, orphan);

    let l = stack.get_layer("rv_specific").unwrap();
    assert_eq!(count_supersedes_edges(l, successor), 0, "edge must be gone");

    let entries = timeline.query_entity(successor).unwrap();
    let revert_entries: Vec<_> = entries.iter().filter(|e| e.actor == GC_LINEAGE_REVERT_ACTOR).collect();
    assert_eq!(revert_entries.len(), 1, "one revert-actor entry");
    assert_eq!(revert_entries[0].action, ChangeAction::Update);
    assert_eq!(revert_entries[0].entity_id, successor);
}

#[test]
fn revert_drops_all_outgoing_edges_when_target_omitted() {
    let successor = "ingest:doc:docs:guide.md:setup/new";
    let (mut stack, timeline) = stack_with_timeline("rv_bulk");
    {
        let l = stack.get_layer("rv_bulk").unwrap();
        insert_doc_node(l, successor, "new");
        for i in 0..3 {
            let orphan = format!("ingest:doc:docs:guide.md:setup/old-{i}");
            insert_soft_marked_orphan(l, &orphan, &format!("body-{i}"));
        }
    }
    let l = stack.get_layer("rv_bulk").unwrap();
    let scan = scan_layer_lineage(l, &LineageScanConfig::default()).unwrap();
    let apply = apply_lineage_edges(
        &mut stack,
        &scan,
        GC_LINEAGE_ACTOR,
        &LineageApplyConfig {
            now_ms: 1,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(apply.edges_emitted, 3);

    let result = revert_lineage_edges(&mut stack, "rv_bulk", successor, None).unwrap();
    assert_eq!(result.edges_dropped, 3);
    assert_eq!(result.not_found, 0);
    assert_eq!(result.dropped.len(), 3);

    let l = stack.get_layer("rv_bulk").unwrap();
    assert_eq!(count_supersedes_edges(l, successor), 0);

    let entries = timeline.query_entity(successor).unwrap();
    let revert_entries: Vec<_> = entries.iter().filter(|e| e.actor == GC_LINEAGE_REVERT_ACTOR).collect();
    assert_eq!(revert_entries.len(), 3, "one entry per dropped edge");
}

#[test]
fn revert_is_noop_on_missing_edge_and_records_no_timeline_entry() {
    let successor = "ingest:doc:docs:guide.md:setup/new";
    let orphan = "ingest:doc:docs:guide.md:setup/old";
    let (mut stack, timeline) = stack_with_timeline("rv_missing");
    {
        let l = stack.get_layer("rv_missing").unwrap();
        insert_doc_node(l, successor, "new");
        insert_soft_marked_orphan(l, orphan, "old");
    }

    let result = revert_lineage_edges(&mut stack, "rv_missing", successor, Some(orphan)).unwrap();
    assert_eq!(result.edges_dropped, 0);
    assert_eq!(result.not_found, 1);
    assert!(result.dropped.is_empty());

    let entries = timeline.query_actor(GC_LINEAGE_REVERT_ACTOR, UNIX_EPOCH).unwrap();
    assert!(entries.is_empty(), "revert actor must record nothing on no-op",);
}

#[test]
fn revert_bulk_noop_when_source_has_no_outgoing_edges() {
    let successor = "ingest:doc:docs:guide.md:setup/new";
    let (mut stack, timeline) = stack_with_timeline("rv_bulk_empty");
    {
        let l = stack.get_layer("rv_bulk_empty").unwrap();
        insert_doc_node(l, successor, "new");
    }

    let result = revert_lineage_edges(&mut stack, "rv_bulk_empty", successor, None).unwrap();
    assert_eq!(result.edges_dropped, 0);
    assert_eq!(result.not_found, 1);
    assert!(result.dropped.is_empty());
    assert!(
        timeline
            .query_actor(GC_LINEAGE_REVERT_ACTOR, UNIX_EPOCH)
            .unwrap()
            .is_empty(),
    );
}

#[test]
fn revert_is_idempotent_when_re_run() {
    let (mut stack, _timeline, orphan, successor) = seed_one_edge("rv_idempotent");

    let first = revert_lineage_edges(&mut stack, "rv_idempotent", successor, Some(orphan)).unwrap();
    assert_eq!(first.edges_dropped, 1);

    let second = revert_lineage_edges(&mut stack, "rv_idempotent", successor, Some(orphan)).unwrap();
    assert_eq!(second.edges_dropped, 0);
    assert_eq!(second.not_found, 1);
}

#[test]
fn apply_dry_run_populates_skipped_already_linked_without_inserting() {
    let (mut stack, _timeline, orphan, successor) = seed_one_edge("rv_dry_run_skip");
    let l = stack.get_layer("rv_dry_run_skip").unwrap();
    assert_eq!(count_supersedes_edges(l, successor), 1);

    // Re-scan and apply in dry_run mode — the orphan is already linked,
    // so it should appear in the skipped list and no additional edge
    // should be inserted.
    let scan = scan_layer_lineage(l, &LineageScanConfig::default()).unwrap();
    let result = apply_lineage_edges(
        &mut stack,
        &scan,
        GC_LINEAGE_ACTOR,
        &LineageApplyConfig {
            now_ms: 2,
            dry_run: true,
        },
    )
    .unwrap();

    assert_eq!(result.edges_emitted, 0);
    assert_eq!(result.orphans_already_linked, 1);
    assert_eq!(result.skipped_already_linked.len(), 1);
    assert_eq!(result.skipped_already_linked[0].successor_canonical_id, successor);
    assert_eq!(result.skipped_already_linked[0].orphan_canonical_id, orphan);

    let l = stack.get_layer("rv_dry_run_skip").unwrap();
    assert_eq!(count_supersedes_edges(l, successor), 1, "no duplicate edge");
}
