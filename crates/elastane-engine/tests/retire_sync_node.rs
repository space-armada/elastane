//! Retiring a sync copy commits its deletion entry with the retirement.

use std::collections::{BTreeMap, HashMap};

use grafeo::Value;

use elastane_core::{LayerId, TierHierarchy, TierName};
use elastane_engine::{DatabaseManager, SyncRetirement, pending_outbox_count};
use elastane_timeline::ChangeAction;

fn alice() -> LayerId {
    LayerId::new("alice").unwrap()
}

fn manager_with_one_copy(dir: &std::path::Path, canonical_id: &str) -> DatabaseManager {
    let hierarchy = TierHierarchy::new(["shared", "user"].map(|t| TierName::new(t).unwrap()).to_vec()).unwrap();
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
    manager
        .create_layer(
            &alice(),
            "Alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::from([("handle".to_owned(), "alice".to_owned())]),
        )
        .unwrap();

    // Unaudited: the fixture seeds a copy the way a sync import leaves one, so only the retirement is under test.
    let stack = manager.build_unaudited_layer_stack().unwrap();
    stack
        .get_layer("alice")
        .unwrap()
        .insert_node(
            "Memory",
            HashMap::from([("canonical_id".to_owned(), Value::String(canonical_id.into()))]),
        )
        .unwrap();
    drop(stack);
    manager
}

#[test]
fn a_removal_pass_retirement_commits_a_fed_delete_with_the_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = manager_with_one_copy(dir.path(), "sync-1");

    let removed = manager
        .retire_sync_node(&alice(), "sync-1", "sync:rule-a", SyncRetirement::RemovalPass)
        .unwrap();
    assert!(removed);

    let timeline = manager.existing_timeline().unwrap().unwrap();
    let entries = timeline.query_entity("sync-1").unwrap();
    assert_eq!(entries.len(), 1, "the retirement needs no recovery entry");
    assert_eq!(entries[0].actor, "sync:rule-a");
    assert_eq!(entries[0].action, ChangeAction::Delete);
    assert!(!entries[0].audit_only);

    let fed = timeline.query_layer_after_entry_id(&alice(), 0).unwrap();
    assert!(
        fed.iter().any(|entry| entry.entity_id == "sync-1"),
        "the removal pass chains"
    );

    let stack = manager.build_layer_stack().unwrap();
    assert_eq!(pending_outbox_count(stack.get_layer("alice").unwrap()).unwrap(), 0);
}

#[test]
fn an_overwrite_retirement_commits_an_audit_only_delete_the_feed_never_serves() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = manager_with_one_copy(dir.path(), "sync-2");

    let removed = manager
        .retire_sync_node(&alice(), "sync-2", "sync:rule-a", SyncRetirement::Overwrite)
        .unwrap();
    assert!(removed);

    let timeline = manager.existing_timeline().unwrap().unwrap();
    let entries = timeline.query_entity("sync-2").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, ChangeAction::Delete);
    assert!(entries[0].audit_only);

    let fed = timeline.query_layer_after_entry_id(&alice(), 0).unwrap();
    assert!(
        fed.iter().all(|entry| entry.entity_id != "sync-2"),
        "a fed delete beside a replacement copy would remove the replacement downstream"
    );
}

/// Catches an operator recorded on a fed delete, which would change the shape of an entry the feed serves, and an
/// audit-only delete that forgets who ran the request. The actor names a rule the client chose, so the operator field
/// is the verified record of the caller.
#[test]
fn only_the_audit_only_form_records_the_operator() {
    let operator = || elastane_timeline::EntryOperator {
        identity: "alice@example.com".to_owned(),
        source: elastane_timeline::OperatorSource::Authenticated,
    };
    for (form, id) in [
        (SyncRetirement::RemovalPass, "op-1"),
        (SyncRetirement::Overwrite, "op-2"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager_with_one_copy(dir.path(), id);
        let retired = manager
            .retire_sync_nodes(&alice(), &[id.to_owned()], "sync:rule-a", form, Some(operator()))
            .unwrap();
        assert_eq!(retired, [id]);

        let timeline = manager.existing_timeline().unwrap().unwrap();
        let entries = timeline.query_entity(id).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].audit_only, form == SyncRetirement::Overwrite);
        assert_eq!(
            entries[0].operator,
            (form == SyncRetirement::Overwrite).then(operator),
            "{id}"
        );
    }
}

#[test]
fn retiring_a_copy_that_is_not_there_records_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = manager_with_one_copy(dir.path(), "sync-3");

    let removed = manager
        .retire_sync_node(&alice(), "absent", "sync:rule-a", SyncRetirement::RemovalPass)
        .unwrap();
    assert!(!removed);

    let timeline = manager.existing_timeline().unwrap();
    assert!(timeline.is_none_or(|timeline| timeline.query_entity("absent").unwrap().is_empty()));
}
