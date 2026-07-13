use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elastane_core::{Layer, LayerId, Priority};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, EntityKind, Timeline};
use grafeo::Value;

fn cdc_layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory_with_cdc(id, Priority::new(priority)).unwrap()
}

#[test]
fn record_after_node_insert() {
    let l = cdc_layer("scratch", 0);
    let tl = Timeline::in_memory().unwrap();

    // Insert a node via the layer.
    let mut props = HashMap::new();
    props.insert("canonical_id".to_string(), Value::from("int-node"));
    props.insert("name".to_string(), Value::from("Integration"));
    l.insert_node("Concept", props).unwrap();

    // Record the corresponding changelog entry.
    let entry = tl
        .record(
            "test-user",
            l.id(),
            ChangeAction::Create,
            EntityKind::Node,
            "int-node",
            None,
            Some(serde_json::json!({"name": "Integration"})),
            None,
        )
        .unwrap();

    assert_eq!(entry.id, 1);
    assert_eq!(entry.actor, "test-user");
    assert_eq!(entry.entity_id, "int-node");

    // Verify the changelog entry is persisted in the timeline database.
    let session = tl.db().session();
    let result = session.execute("MATCH (n:ChangelogEntry) RETURN count(n)").unwrap();

    let count = match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        _ => 0,
    };
    assert_eq!(count, 1);
}

#[test]
fn record_populates_epoch_map() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    assert!(tl.epoch_map().lock().unwrap().is_empty());

    tl.record(
        "user",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "n1",
        None,
        None,
        None,
    )
    .unwrap();

    let map = tl.epoch_map().lock().unwrap();
    assert!(!map.is_empty());
    assert!(map.latest().is_some());
}

#[test]
fn multiple_records_are_queryable() {
    let layer_id = LayerId::new("scratch").unwrap();
    let tl = Timeline::in_memory().unwrap();

    // Record several entries.
    for i in 0..5 {
        let cid = format!("node-{i}");
        tl.record(
            "batch-user",
            &layer_id,
            ChangeAction::Create,
            EntityKind::Node,
            &cid,
            None,
            None,
            None,
        )
        .unwrap();
    }

    // Query all changelog entries in the timeline database.
    let session = tl.db().session();
    let result = session.execute("MATCH (n:ChangelogEntry) RETURN count(n)").unwrap();

    let count = match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        _ => 0,
    };
    assert_eq!(count, 5);
}

// ---------------------------------------------------------------------------
// Query method tests
// ---------------------------------------------------------------------------

#[test]
fn query_range_returns_entries_in_time_window() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    let before = SystemTime::now();

    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qr-node-1",
        None,
        Some(serde_json::json!({"name": "one"})),
        None,
    )
    .unwrap();

    tl.record(
        "bob",
        &layer_id,
        ChangeAction::Update,
        EntityKind::Node,
        "qr-node-1",
        Some(serde_json::json!({"name": "one"})),
        Some(serde_json::json!({"name": "ONE"})),
        None,
    )
    .unwrap();

    let after = SystemTime::now() + Duration::from_secs(1);

    let entries = tl.query_range(before, after).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].actor, "alice");
    assert_eq!(entries[0].action, ChangeAction::Create);
    assert_eq!(entries[1].actor, "bob");
    assert_eq!(entries[1].action, ChangeAction::Update);
    assert_eq!(entries[1].before, Some(serde_json::json!({"name": "one"})));
    assert_eq!(entries[1].after, Some(serde_json::json!({"name": "ONE"})));
}

#[test]
fn query_range_excludes_outside_window() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qr-excl",
        None,
        None,
        None,
    )
    .unwrap();

    // Query a time range far in the past.
    let ancient = UNIX_EPOCH + Duration::from_secs(1_000_000);
    let also_ancient = UNIX_EPOCH + Duration::from_secs(1_000_001);

    let entries = tl.query_range(ancient, also_ancient).unwrap();
    assert!(entries.is_empty());
}

#[test]
fn query_layer_filters_by_layer() {
    let tl = Timeline::in_memory().unwrap();
    let scratch = LayerId::new("scratch").unwrap();
    let shared = LayerId::new("shared").unwrap();

    let before = SystemTime::now();

    tl.record(
        "alice",
        &scratch,
        ChangeAction::Create,
        EntityKind::Node,
        "ql-1",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "alice",
        &shared,
        ChangeAction::Create,
        EntityKind::Node,
        "ql-2",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "bob",
        &scratch,
        ChangeAction::Update,
        EntityKind::Node,
        "ql-1",
        None,
        None,
        None,
    )
    .unwrap();

    let entries = tl.query_layer(&scratch, before).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.layer.as_str() == "scratch"));
}

#[test]
fn query_layer_after_entry_id_returns_only_newer_entries() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "n-1",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Update,
        EntityKind::Node,
        "n-1",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "n-2",
        None,
        None,
        None,
    )
    .unwrap();

    let entries = tl.query_layer_after_entry_id(&layer_id, 1).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, 2);
    assert_eq!(entries[1].id, 3);
}

#[test]
fn open_resumes_monotonic_entry_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("_timeline.db");
    let layer_id = LayerId::new("scratch").unwrap();

    let tl = Timeline::open(&path).unwrap();
    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "n-1",
        None,
        None,
        None,
    )
    .unwrap();
    drop(tl);

    let reopened = Timeline::open(&path).unwrap();
    let entry = reopened
        .record(
            "alice",
            &layer_id,
            ChangeAction::Create,
            EntityKind::Node,
            "n-2",
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(entry.id, 2);
}

#[test]
fn query_actor_filters_by_actor() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    let before = SystemTime::now();

    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qa-1",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "bob",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qa-2",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Update,
        EntityKind::Node,
        "qa-1",
        None,
        None,
        None,
    )
    .unwrap();

    let entries = tl.query_actor("alice", before).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.actor == "alice"));
}

#[test]
fn query_entity_returns_full_history() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qe-target",
        None,
        Some(serde_json::json!({"v": 1})),
        None,
    )
    .unwrap();
    tl.record(
        "bob",
        &layer_id,
        ChangeAction::Create,
        EntityKind::Node,
        "qe-other",
        None,
        None,
        None,
    )
    .unwrap();
    tl.record(
        "alice",
        &layer_id,
        ChangeAction::Update,
        EntityKind::Node,
        "qe-target",
        Some(serde_json::json!({"v": 1})),
        Some(serde_json::json!({"v": 2})),
        None,
    )
    .unwrap();
    tl.record(
        "carol",
        &layer_id,
        ChangeAction::Delete,
        EntityKind::Node,
        "qe-target",
        Some(serde_json::json!({"v": 2})),
        None,
        None,
    )
    .unwrap();

    let entries = tl.query_entity("qe-target").unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].action, ChangeAction::Create);
    assert_eq!(entries[1].action, ChangeAction::Update);
    assert_eq!(entries[2].action, ChangeAction::Delete);
}

#[test]
fn query_methods_return_empty_for_no_matches() {
    let tl = Timeline::in_memory().unwrap();
    let layer_id = LayerId::new("scratch").unwrap();

    let ancient = UNIX_EPOCH + Duration::from_secs(1_000_000);

    assert!(tl.query_range(ancient, ancient).unwrap().is_empty());
    assert!(tl.query_layer(&layer_id, SystemTime::now()).unwrap().is_empty());
    assert!(tl.query_actor("nobody", SystemTime::now()).unwrap().is_empty());
    assert!(tl.query_entity("nonexistent").unwrap().is_empty());
}

#[test]
fn query_range_preserves_promote_demote_layers() {
    let tl = Timeline::in_memory().unwrap();
    let draft = LayerId::new("draft").unwrap();
    let shared = LayerId::new("shared").unwrap();

    let before = SystemTime::now();

    tl.record(
        "admin",
        &shared,
        ChangeAction::Promote {
            from: draft.clone(),
            to: shared.clone(),
        },
        EntityKind::Node,
        "promo-node",
        None,
        None,
        None,
    )
    .unwrap();

    tl.record(
        "admin",
        &draft,
        ChangeAction::Demote {
            from: shared.clone(),
            to: draft.clone(),
        },
        EntityKind::Node,
        "demo-node",
        None,
        None,
        None,
    )
    .unwrap();

    let after = SystemTime::now() + Duration::from_secs(1);
    let entries = tl.query_range(before, after).unwrap();
    assert_eq!(entries.len(), 2);

    match &entries[0].action {
        ChangeAction::Promote { from, to } => {
            assert_eq!(from.as_str(), "draft");
            assert_eq!(to.as_str(), "shared");
        }
        other => panic!("expected Promote, got {other:?}"),
    }

    match &entries[1].action {
        ChangeAction::Demote { from, to } => {
            assert_eq!(from.as_str(), "shared");
            assert_eq!(to.as_str(), "draft");
        }
        other => panic!("expected Demote, got {other:?}"),
    }
}
