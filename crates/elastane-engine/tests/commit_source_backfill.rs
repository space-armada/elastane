//! Stored commits get the source key their own properties derive when a database opens.

// The stack-builder closures return the engine error, which is large by design. Boxing it would change every caller.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use elastane_core::Database as GrafeoDB;
use grafeo::Value;

use elastane_core::{COMMIT_SOURCE_BACKFILL_ACTOR, COMMIT_SOURCE_BACKFILL_VERSION, LayerId, TierHierarchy, TierName};
use elastane_engine::DatabaseManager;
use elastane_engine::commit_source_backfill::{
    UnmatchedReason, backfill_layer, preview_layer, read_backfill_marker, write_backfill_marker,
};
use elastane_timeline::ChangeAction;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_SHA: &str = "89abcdef0123456789abcdef0123456789abcdef";
const THIRD_SHA: &str = "fedcba9876543210fedcba9876543210fedcba98";

fn hierarchy() -> TierHierarchy {
    let names = ["shared", "user"].map(|t| TierName::new(t).unwrap());
    TierHierarchy::new(names.to_vec()).unwrap()
}

fn alice() -> LayerId {
    LayerId::new("alice").unwrap()
}

fn create(dir: &Path) -> DatabaseManager {
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    manager
        .create_layer(
            &alice(),
            "Alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::from([("handle".to_owned(), "alice".to_owned())]),
        )
        .unwrap();
    manager
}

fn commit_id(repository: &str, sha: &str) -> String {
    format!("ingest:commit:{repository}:{sha}")
}

fn text(value: &str) -> Value {
    Value::String(value.into())
}

/// Inserts a live commit node straight into the database, the way an older build stored it.
fn insert_commit(db: &GrafeoDB, id: &str, repository: &str, sha: &str, extra: &[(&str, Value)]) {
    let mut properties: HashMap<String, Value> = HashMap::from([
        ("canonical_id".to_owned(), text(id)),
        ("repository".to_owned(), text(repository)),
        ("commit_sha".to_owned(), text(sha)),
        ("body".to_owned(), text(&format!("commit {sha}"))),
        ("embedding_config_id".to_owned(), Value::Int64(4)),
        ("embedding".to_owned(), Value::from([0.1_f32, 0.2, 0.3].as_slice())),
    ]);
    for (key, value) in extra {
        properties.insert((*key).to_owned(), value.clone());
    }

    let mut params = HashMap::new();
    let mut parts = Vec::new();
    for (i, (key, value)) in properties.iter().enumerate() {
        parts.push(format!("`{key}`: $p{i}"));
        params.insert(format!("p{i}"), value.clone());
    }
    db.session()
        .execute_with_params(&format!("INSERT (:Memory {{{}}})", parts.join(", ")), params)
        .unwrap();
}

fn read_property(db: &GrafeoDB, id: &str, key: &str) -> Option<Value> {
    let params = HashMap::from([("cid".to_owned(), text(id))]);
    let result = db
        .session()
        .execute_with_params(
            &format!("MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL RETURN n.{key}"),
            params,
        )
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Null) | None => None,
        Some(value) => Some(value.clone()),
    }
}

fn source_of(db: &GrafeoDB, id: &str) -> Option<String> {
    match read_property(db, id, "_coord_source") {
        Some(Value::String(source)) => Some(source.to_string()),
        Some(other) => panic!("{id} holds a non-text source {other:?}"),
        None => None,
    }
}

/// The body, embedding and config of a node, as Debug text so vectors compare.
fn content_of(db: &GrafeoDB, id: &str) -> Vec<String> {
    ["body", "embedding", "embedding_config_id"]
        .iter()
        .map(|key| format!("{:?}", read_property(db, id, key)))
        .collect()
}

fn timeline_path(dir: &Path) -> std::path::PathBuf {
    dir.join("_timeline.grafeo")
}

/// The actors and actions the timeline holds for a node.
fn entries(manager: &DatabaseManager, id: &str) -> Vec<(String, ChangeAction)> {
    let timeline = manager.timeline().unwrap();
    timeline
        .query_entity(id)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.actor, entry.action))
        .collect()
}

/// The stamps a sync import leaves on a copy, and the timestamps a stamp must not move.
const SYNC_KEYS: [&str; 6] = [
    "_provenance_sync_source_instance",
    "_provenance_sync_source_db_id",
    "_provenance_sync_source_layer",
    "_sync_edges_complete",
    "inserted_at",
    "updated_at",
];

fn synced() -> [(&'static str, Value); 6] {
    [
        ("_provenance_sync_source_instance", text("origin")),
        ("_provenance_sync_source_db_id", text("origin-db")),
        ("_provenance_sync_source_layer", text("alice")),
        ("_sync_edges_complete", Value::Bool(true)),
        ("inserted_at", Value::Int64(1_000)),
        ("updated_at", Value::Int64(2_000)),
    ]
}

fn sync_keys_of(db: &GrafeoDB, id: &str) -> Vec<Option<Value>> {
    SYNC_KEYS.iter().map(|key| read_property(db, id, key)).collect()
}

/// Whether every timeline entry for the node is audit-only, so the change feed never serves it.
fn all_audit_only(manager: &DatabaseManager, id: &str) -> bool {
    let history = manager.timeline().unwrap().query_entity(id).unwrap();
    !history.is_empty() && history.iter().all(|entry| entry.audit_only)
}

/// A layer from before the backfill: every kind of stored commit, and no marker.
struct Fixture {
    dir: tempfile::TempDir,
    unstamped: String,
    forged: String,
    short_sha: String,
    mismatched: String,
    current: String,
    synced_bare: String,
    synced_wrong: String,
    synced_right: String,
    retired: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let manager = create(dir.path());
    let db = manager.get_layer(&alice()).unwrap();

    let unstamped = commit_id("github.com/org/a", SHA);
    insert_commit(&db, &unstamped, "github.com/org/a", SHA, &[]);

    let forged = commit_id("github.com/org/a", OTHER_SHA);
    insert_commit(
        &db,
        &forged,
        "github.com/org/a",
        OTHER_SHA,
        &[("_coord_source", text("@repo/github.com/org/forged"))],
    );

    let short_sha = commit_id("github.com/org/a", "abc1234");
    insert_commit(
        &db,
        &short_sha,
        "github.com/org/a",
        "abc1234",
        &[("_coord_source", text("@repo/github.com/org/a"))],
    );

    let mismatched = commit_id("github.com/org/a", THIRD_SHA);
    insert_commit(
        &db,
        &mismatched,
        "github.com/org/b",
        THIRD_SHA,
        &[("_coord_source", text("@repo/github.com/org/b"))],
    );

    let current = commit_id("github.com/org/c", SHA);
    insert_commit(
        &db,
        &current,
        "github.com/org/c",
        SHA,
        &[("_coord_source", text("@repo/github.com/org/c"))],
    );

    let synced_bare = commit_id("github.com/org/d", SHA);
    insert_commit(&db, &synced_bare, "github.com/org/d", SHA, &synced());

    let synced_wrong = commit_id("github.com/org/d", OTHER_SHA);
    let mut wrong = synced().to_vec();
    wrong.push(("_coord_source", text("@repo/github.com/org/other")));
    insert_commit(&db, &synced_wrong, "github.com/org/d", OTHER_SHA, &wrong);

    let synced_right = commit_id("github.com/org/d", THIRD_SHA);
    let mut right = synced().to_vec();
    right.push(("_coord_source", text("@repo/github.com/org/d")));
    insert_commit(&db, &synced_right, "github.com/org/d", THIRD_SHA, &right);

    let retired = commit_id("github.com/org/e", SHA);
    insert_commit(
        &db,
        &retired,
        "github.com/org/e",
        SHA,
        &[("retired_at", Value::Int64(5))],
    );

    assert!(write_backfill_marker(&db, None).unwrap());
    drop(manager);

    Fixture {
        dir,
        unstamped,
        forged,
        short_sha,
        mismatched,
        current,
        synced_bare,
        synced_wrong,
        synced_right,
        retired,
    }
}

#[test]
fn open_stamps_corrects_and_removes_and_leaves_every_other_node_alone() {
    let f = fixture();
    let before = {
        let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        [&f.unstamped, &f.forged, &f.short_sha, &f.mismatched, &f.current]
            .map(|id| content_of(&db, id))
            .to_vec()
    };

    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    assert_eq!(source_of(&db, &f.unstamped).as_deref(), Some("@repo/github.com/org/a"));
    assert_eq!(source_of(&db, &f.forged).as_deref(), Some("@repo/github.com/org/a"));
    assert_eq!(source_of(&db, &f.short_sha), None, "no full SHA derives nothing");
    assert_eq!(
        source_of(&db, &f.mismatched),
        None,
        "a re-mint mismatch derives nothing"
    );
    assert_eq!(source_of(&db, &f.current).as_deref(), Some("@repo/github.com/org/c"));

    let after = [&f.unstamped, &f.forged, &f.short_sha, &f.mismatched, &f.current].map(|id| content_of(&db, id));
    assert_eq!(after.to_vec(), before, "body, embedding and config stay as they were");
    assert!(
        !content_of(&db, &f.unstamped)[1].contains("None"),
        "the fixture holds an embedding to keep"
    );

    let stamped = vec![(COMMIT_SOURCE_BACKFILL_ACTOR.to_owned(), ChangeAction::Update)];
    for id in [&f.unstamped, &f.forged, &f.short_sha, &f.mismatched] {
        assert_eq!(entries(&manager, id), stamped, "{id}");
    }
    for id in [&f.synced_bare, &f.synced_wrong] {
        assert_eq!(entries(&manager, id), stamped, "{id}");
    }
    for id in [&f.current, &f.synced_right, &f.retired] {
        assert!(entries(&manager, id).is_empty(), "{id} recorded an entry");
    }

    assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    assert!(db.fence_cause().is_none());
}

/// Catches a backfill that skips a stored synced copy, files its stamp fed, or moves the sync stamps. A fed stamp on a
/// copy would be served to a two-way peer. The copy keeps its content, its sync stamps and its timestamps.
#[test]
fn a_backfill_stamps_every_stored_synced_copy_audit_only_and_keeps_its_sync_stamps() {
    let f = fixture();
    let (before, content_before) = {
        let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        let ids = [&f.synced_bare, &f.synced_wrong, &f.synced_right];
        (ids.map(|id| sync_keys_of(&db, id)), ids.map(|id| content_of(&db, id)))
    };

    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    for id in [&f.synced_bare, &f.synced_wrong, &f.synced_right] {
        assert_eq!(source_of(&db, id).as_deref(), Some("@repo/github.com/org/d"), "{id}");
    }
    assert_eq!(
        [&f.synced_bare, &f.synced_wrong, &f.synced_right].map(|id| sync_keys_of(&db, id)),
        before,
        "sync stamps, inserted_at, updated_at and the edges flag stay as they were"
    );
    assert_eq!(
        [&f.synced_bare, &f.synced_wrong, &f.synced_right].map(|id| content_of(&db, id)),
        content_before,
        "body, embedding and config stay as they were"
    );
    for id in [&f.synced_bare, &f.synced_wrong] {
        assert!(all_audit_only(&manager, id), "{id} was filed fed");
    }
}

/// Catches a marker bump that does not reach a layer the earlier build marked. That build skipped synced copies, so
/// the layer is marked and still holds a synced copy without the key.
#[test]
fn a_layer_marked_by_the_build_that_skipped_synced_copies_runs_the_pass_again() {
    let dir = tempfile::tempdir().unwrap();
    let id = commit_id("github.com/org/d", SHA);
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        insert_commit(&db, &id, "github.com/org/d", SHA, &synced());
        assert!(write_backfill_marker(&db, Some(1)).unwrap());
    }
    assert_ne!(COMMIT_SOURCE_BACKFILL_VERSION, 1);

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    assert_eq!(source_of(&db, &id).as_deref(), Some("@repo/github.com/org/d"));
    assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
}

#[test]
fn a_retired_commit_is_not_touched() {
    let f = fixture();
    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    let result = db
        .session()
        .execute_with_params(
            "MATCH (n) WHERE n.canonical_id = $cid RETURN n._coord_source",
            HashMap::from([("cid".to_owned(), text(&f.retired))]),
        )
        .unwrap();
    assert_eq!(result.rows().first().and_then(|row| row.first()), Some(&Value::Null));
}

#[test]
fn a_second_run_changes_nothing() {
    let f = fixture();
    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    let first: Vec<_> = [&f.unstamped, &f.forged, &f.short_sha, &f.mismatched]
        .map(|id| entries(&manager, id))
        .to_vec();

    let report = backfill_layer(&db, &alice(), true, || manager.build_layer_stack()).unwrap();

    assert_eq!(report.changed(), 0);
    assert!(report.is_clean());
    let second: Vec<_> = [&f.unstamped, &f.forged, &f.short_sha, &f.mismatched]
        .map(|id| entries(&manager, id))
        .to_vec();
    assert_eq!(second, first, "no node recorded another entry");
}

#[test]
fn the_preview_counts_each_category_and_names_the_unmatched() {
    let f = fixture();
    let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    let report = preview_layer(&db).unwrap();

    assert_eq!(report.scanned, 8, "the retired commit is not read");
    assert_eq!(report.set, 2, "a plain commit and a synced copy");
    assert_eq!(report.corrected, 2, "a forged key and a wrong key on a synced copy");
    assert_eq!(report.removed, 2);
    assert_eq!(
        report.unchanged, 2,
        "a native commit and a synced copy that hold their key"
    );
    assert_eq!(report.synced_audit_only, 2, "the two synced copies the pass changes");

    let mut unmatched: Vec<_> = report
        .unmatched
        .iter()
        .map(|commit| (commit.canonical_id.as_str(), commit.reason))
        .collect();
    unmatched.sort();
    let mut expected = vec![
        (f.short_sha.as_str(), UnmatchedReason::NotDerivable),
        (f.mismatched.as_str(), UnmatchedReason::Mismatch),
    ];
    expected.sort();
    assert_eq!(unmatched, expected);

    assert_eq!(
        source_of(&db, &f.forged).as_deref(),
        Some("@repo/github.com/org/forged")
    );
    drop(manager);
    assert!(!timeline_path(f.dir.path()).exists(), "a preview records nothing");
}

#[test]
fn the_pass_never_moves_a_catch_up_tip() {
    let f = fixture();
    let tip = "a".repeat(40);
    let parent = "1".repeat(40);
    let tips_before = {
        let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        registry
            .add_ingest_tip(&alice(), "r", &tip, std::slice::from_ref(&parent), &[])
            .unwrap();
        format!("{:?}", registry.list_ingest_tips(&alice(), "r").unwrap())
    };

    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let registry = manager.registry().unwrap();

    assert_eq!(
        format!("{:?}", registry.list_ingest_tips(&alice(), "r").unwrap()),
        tips_before
    );
}

#[test]
fn a_new_layer_is_created_already_marked_and_opens_without_a_timeline() {
    let dir = tempfile::tempdir().unwrap();
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    drop(manager);
    assert!(!timeline_path(dir.path()).exists());
}

#[test]
fn a_layer_with_nothing_to_stamp_is_marked_and_creates_no_timeline() {
    let dir = tempfile::tempdir().unwrap();
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        insert_commit(
            &db,
            &commit_id("github.com/org/c", SHA),
            "github.com/org/c",
            SHA,
            &[("_coord_source", text("@repo/github.com/org/c"))],
        );
        assert!(write_backfill_marker(&db, None).unwrap());
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    drop(manager);
    assert!(!timeline_path(dir.path()).exists());
}

#[test]
fn a_marker_of_another_version_runs_the_pass_again_and_this_version_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let id = commit_id("github.com/org/a", SHA);
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        insert_commit(&db, &id, "github.com/org/a", SHA, &[]);
    }

    // The marker already says this build's version, so the commit is left as it is.
    {
        let manager = DatabaseManager::open_existing(dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(source_of(&db, &id), None);
    }

    for other in [COMMIT_SOURCE_BACKFILL_VERSION + 1, COMMIT_SOURCE_BACKFILL_VERSION - 1] {
        {
            let manager = DatabaseManager::open_existing_unconverted(dir.path()).unwrap();
            let db = manager.get_layer(&alice()).unwrap();
            db.session()
                .execute(&format!(
                    "MATCH (n:_ElastaneMeta) SET n.commit_source_backfill = {other}"
                ))
                .unwrap();
            db.session()
                .execute_with_params(
                    "MATCH (n) WHERE n.canonical_id = $cid REMOVE n._coord_source",
                    HashMap::from([("cid".to_owned(), text(&id))]),
                )
                .unwrap();
        }

        let manager = DatabaseManager::open_existing(dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(
            source_of(&db, &id).as_deref(),
            Some("@repo/github.com/org/a"),
            "marker {other}"
        );
        assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    }
}

#[test]
fn a_stamp_that_cannot_be_recorded_leaves_the_layer_unmarked_and_unfenced_and_the_next_open_retries() {
    let f = fixture();
    // A timeline file that is not a database makes the audit copy fail after each stamp commits.
    std::fs::write(timeline_path(f.dir.path()), b"not a database").unwrap();

    {
        let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert!(
            db.fence_cause().is_none(),
            "a missed stamp costs coverage, never service"
        );
        assert_ne!(
            read_backfill_marker(&db).unwrap(),
            Some(COMMIT_SOURCE_BACKFILL_VERSION),
            "the marker is written last, and only after a clean pass"
        );
    }

    std::fs::remove_file(timeline_path(f.dir.path())).unwrap();

    let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
    assert_eq!(source_of(&db, &f.unstamped).as_deref(), Some("@repo/github.com/org/a"));
    assert_eq!(source_of(&db, &f.forged).as_deref(), Some("@repo/github.com/org/a"));
    assert_eq!(source_of(&db, &f.short_sha), None);
}

/// Pins what a rollback relies on: the lookup index a pass builds is tolerated by a reopen that does not build it, and
/// a write through the reopened layer is found by an indexed lookup. It cannot show how an older build's own code
/// treats the file, only that the engine they share does.
#[test]
fn the_lookup_index_a_pass_builds_is_tolerated_by_a_reopen_and_kept_current_by_later_writes() {
    let f = fixture();
    {
        let manager = DatabaseManager::open_existing(f.dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert!(db.has_property_index("canonical_id"), "the pass built the index");
    }

    let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert!(
        db.has_property_index("canonical_id"),
        "the index does not survive a reopen"
    );

    let late = commit_id("github.com/org/late", SHA);
    insert_commit(&db, &late, "github.com/org/late", SHA, &[]);
    assert_eq!(
        read_property(&db, &late, "repository"),
        Some(text("github.com/org/late"))
    );
    assert_eq!(
        read_property(&db, &f.unstamped, "repository"),
        Some(text("github.com/org/a")),
        "an earlier node is still found"
    );
}

#[test]
fn a_pass_that_cannot_build_its_stack_reports_the_error_and_writes_no_marker() {
    let f = fixture();
    let manager = DatabaseManager::open_existing_unconverted(f.dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();

    let result = backfill_layer(&db, &alice(), true, || {
        Err(elastane_engine::Error::LayerNotFound { id: "alice".into() })
    });

    assert!(result.is_err());
    assert_eq!(read_backfill_marker(&db).unwrap(), None);
}
