//! The manager owns one timeline, opens it on the first write, and every stack it builds records into it.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::UNIX_EPOCH;

use grafeo::Value;

use elastane_core::{LayerId, TierHierarchy, TierName};
use elastane_engine::{AuditMode, DatabaseManager, Error, LayerStack};

fn hierarchy() -> TierHierarchy {
    TierHierarchy::new(
        ["shared", "user"]
            .into_iter()
            .map(|name| TierName::new(name).unwrap())
            .collect(),
    )
    .unwrap()
}

fn manager(dir: &Path) -> DatabaseManager {
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    manager
        .create_layer(
            &LayerId::new("alice").unwrap(),
            "alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
    manager
}

fn node(id: &str) -> HashMap<String, Value> {
    HashMap::from([
        ("canonical_id".to_owned(), Value::String(id.into())),
        ("body".to_owned(), Value::String("text".into())),
    ])
}

fn timeline_exists(dir: &Path) -> bool {
    dir.join("_timeline.grafeo").exists() || dir.join("_timeline.db").exists()
}

/// Writes one node to `alice` in its own transaction, the way every audited writer does.
fn try_write_node(stack: &mut LayerStack, id: &str) -> Result<(), String> {
    let write = stack.begin_write("alice").map_err(|error| error.to_string())?;
    let write_time = write.write_time();
    write
        .insert_node_at("alice", "Memory", node(id), "writer", Some(write_time))
        .map_err(|error| error.to_string())?;
    write.finish().map_err(|error| error.to_string())
}

fn write_node(stack: &mut LayerStack, id: &str) {
    try_write_node(stack, id).unwrap();
}

/// Catches two stacks from one manager minting the same entry ID. It cannot show that handlers outside the manager
/// share the instance.
#[test]
fn stacks_from_one_manager_share_one_entry_id_counter() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let mut first = manager.build_layer_stack().unwrap();
    let mut second = manager.build_layer_stack().unwrap();

    write_node(&mut first, "a");
    write_node(&mut second, "b");
    write_node(&mut first, "c");

    let timeline = manager
        .existing_timeline()
        .unwrap()
        .expect("a write creates the timeline");
    let ids: Vec<u64> = timeline
        .query_actor("writer", UNIX_EPOCH)
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(ids, vec![1, 2, 3]);
}

/// Catches a path that creates the timeline file without a write: a stack build, a read, backup, outbox recovery or
/// the startup certification step.
#[test]
fn only_a_write_creates_the_timeline_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = manager(dir.path());
    let stack = manager.build_layer_stack().unwrap();
    assert!(
        stack
            .get_layer("alice")
            .unwrap()
            .list_canonical_ids()
            .unwrap()
            .is_empty()
    );
    assert!(manager.existing_timeline().unwrap().is_none());
    manager.drain_page_outboxes().unwrap();
    manager.backup_full(&dir.path().join("backups")).unwrap();
    assert!(!timeline_exists(dir.path()));
    drop(stack);
    drop(manager);

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    assert!(
        !timeline_exists(dir.path()),
        "startup certification creates no timeline"
    );

    let mut stack = manager.build_layer_stack().unwrap();
    write_node(&mut stack, "a");
    assert!(timeline_exists(dir.path()));
}

/// Catches a backstop that keys on the attached timeline instead of the mode, and a mode that still records.
#[test]
fn the_manager_builds_audited_audit_only_and_unaudited_stacks() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());

    let mut audited = manager.build_layer_stack().unwrap();
    let mut audit_only = manager.build_audit_only_layer_stack().unwrap();
    let unaudited = manager.build_unaudited_layer_stack().unwrap();
    assert_eq!(audited.audit_mode(), AuditMode::Audited);
    assert_eq!(audit_only.audit_mode(), AuditMode::AuditOnly);
    assert_eq!(unaudited.audit_mode(), AuditMode::Unaudited);

    unaudited
        .insert_node("alice", "Memory", node("quiet"), "writer")
        .unwrap();
    assert!(!timeline_exists(dir.path()), "an unaudited write records nothing");

    write_node(&mut audited, "loud");
    write_node(&mut audit_only, "hidden");
    let timeline = manager.existing_timeline().unwrap().unwrap();
    let alice = LayerId::new("alice").unwrap();
    let all = timeline.query_layer(&alice, UNIX_EPOCH).unwrap();
    assert_eq!(
        all.iter()
            .map(|e| (e.entity_id.as_str(), e.audit_only))
            .collect::<Vec<_>>(),
        vec![("loud", false), ("hidden", true)]
    );
    assert_eq!(timeline.query_layer_after_entry_id(&alice, 0).unwrap().len(), 1);
}

/// Catches a write after a timeline fence that goes through. The fence group is shared, so the timeline's fence
/// stops the layers too.
#[test]
fn a_write_after_a_timeline_fence_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let mut stack = manager.build_layer_stack().unwrap();
    write_node(&mut stack, "before");

    manager.timeline().unwrap().db().fence("timeline sync failed");

    let error = try_write_node(&mut stack, "after").unwrap_err();
    assert!(error.contains("fenced"), "{error}");
    assert!(
        manager
            .build_layer_stack()
            .unwrap()
            .get_layer("alice")
            .unwrap()
            .node_by_canonical_id("after")
            .unwrap()
            .is_none()
    );
}

/// Catches a transaction that does not move the sentinel stamp, and a list or count that reads the sentinel as data.
#[test]
fn the_sentinel_carries_the_mark_and_no_data_read_counts_it() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let mut stack = manager.build_layer_stack().unwrap();

    let write = stack.begin_write("alice").unwrap();
    let write_time = write.write_time();
    write
        .insert_node_at("alice", "Memory", node("a"), "writer", Some(write_time))
        .unwrap();
    write.commit().unwrap();
    stack.drain_page_outbox("alice").unwrap();

    let layer = stack.get_layer("alice").unwrap();
    let sentinel = layer
        .execute_query("MATCH (m:_ElastaneMeta) RETURN m.layer_name, m.inserted_at")
        .unwrap();
    assert_eq!(
        sentinel.rows(),
        &[vec![Value::String("alice".into()), Value::Int64(write_time)]],
        "the layer keeps the name its initialization wrote and gains the mark"
    );
    assert_eq!(layer.node_count().unwrap(), 1);
    assert_eq!(layer.list_canonical_ids().unwrap(), vec!["a".to_owned()]);
    assert_eq!(layer.latest_layer_write_time().unwrap(), Some(write_time));
    drop(stack);

    let mut fresh = manager.build_layer_stack().unwrap();
    let again = fresh.begin_write("alice").unwrap();
    assert!(again.write_time() > write_time);
}

/// Catches a transactional stack that writes a layer other than its own.
#[test]
fn a_transactional_stack_names_both_layers_when_it_refuses_a_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = manager(dir.path());
    manager
        .create_layer(
            &LayerId::new("team").unwrap(),
            "team",
            &TierName::new("shared").unwrap(),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
    let mut stack = manager.build_layer_stack().unwrap();
    let write = stack.begin_write("alice").unwrap();

    let error = write.insert_node("team", "Memory", node("a"), "writer").unwrap_err();

    assert!(
        matches!(&error, Error::WrongTransactionLayer { transaction_layer, target_layer }
            if transaction_layer == "alice" && target_layer == "team"),
        "{error:?}"
    );
    assert!(
        write
            .get_layer("team")
            .unwrap()
            .node_by_canonical_id("a")
            .unwrap()
            .is_none()
    );
}
