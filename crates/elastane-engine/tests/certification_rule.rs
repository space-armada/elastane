//! Certification fingerprints move to the current rule when a database opens.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use elastane_core::Database as GrafeoDB;
use grafeo::Value;

use elastane_core::{
    CERTIFICATION_RECOVERY_ACTOR, FINGERPRINT_RULE_VERSION, Layer, LayerId, TierHierarchy, TierName,
    content_fingerprint, legacy_content_fingerprint,
};
use elastane_engine::DatabaseManager;
use elastane_engine::certification_rule::{read_rule_marker, write_rule_marker};
use elastane_timeline::{ChangeAction, Timeline};

fn hierarchy() -> TierHierarchy {
    let names = ["shared", "user"].map(|t| TierName::new(t).unwrap());
    TierHierarchy::new(names.to_vec()).unwrap()
}

fn alice() -> LayerId {
    LayerId::new("alice").unwrap()
}

/// Creates the database with one layer and hands back the open manager.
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

/// Inserts a node with `properties`, mapping each as a query parameter.
fn insert_node(db: &GrafeoDB, label: &str, properties: &HashMap<String, Value>) {
    let mut params = HashMap::new();
    let mut parts = Vec::new();
    for (i, (key, value)) in properties.iter().enumerate() {
        parts.push(format!("`{key}`: $p{i}"));
        params.insert(format!("p{i}"), value.clone());
    }
    db.session()
        .execute_with_params(&format!("INSERT (:{label} {{{}}})", parts.join(", ")), params)
        .unwrap();
}

fn set_property(db: &GrafeoDB, cid: &str, key: &str, value: Value) {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    params.insert("v".to_owned(), value);
    db.session()
        .execute_with_params(
            &format!("MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL SET n.{key} = $v"),
            params,
        )
        .unwrap();
}

fn read_property(db: &GrafeoDB, cid: &str, key: &str) -> Option<Value> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = db
        .session()
        .execute_with_params(
            &format!("MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL RETURN n.{key}"),
            params,
        )
        .unwrap();
    result.rows().first().and_then(|row| row.first()).cloned()
}

fn fingerprint(db: &GrafeoDB, cid: &str) -> String {
    match read_property(db, cid, "_certification_fingerprint") {
        Some(Value::String(s)) => s.to_string(),
        other => panic!("no fingerprint on {cid}: {other:?}"),
    }
}

/// The content of a node as the fingerprint sees it.
fn content(body: &str, ingested_at: i64) -> HashMap<String, Value> {
    let mut props = HashMap::new();
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("last_ingested_at".to_owned(), Value::Int64(ingested_at));
    props.insert("embedding_config_id".to_owned(), Value::Int64(4));
    props.insert("embedding".to_owned(), Value::from([0.1_f32, 0.2, 0.3].as_slice()));
    props
}

/// Inserts a certified node whose stored fingerprint is `fingerprint`.
fn insert_certified(db: &GrafeoDB, cid: &str, mut props: HashMap<String, Value>, fingerprint: &str) {
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert(
        "_certification_fingerprint".to_owned(),
        Value::String(fingerprint.into()),
    );
    props.insert("_certification_certified_by".to_owned(), Value::String("alice".into()));
    props.insert("_certification_certified_at".to_owned(), Value::Int64(1));
    insert_node(db, "Memory", &props);
}

fn timeline_entries(dir: &Path, cid: &str) -> Vec<elastane_timeline::ChangelogEntry> {
    let mut manager = DatabaseManager::open_existing(dir).unwrap();
    let timeline = Timeline::from_db(manager.open_timeline().unwrap()).unwrap();
    timeline.query_entity(cid).unwrap()
}

#[test]
fn a_new_layer_is_marked_with_the_current_rule() {
    let dir = tempfile::tempdir().unwrap();
    let manager = create(dir.path());
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(read_rule_marker(&db).unwrap(), Some(FINGERPRINT_RULE_VERSION));
}

#[test]
fn open_converts_an_earlier_fingerprint_and_touches_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        let props = content("db failover", 30);
        let earlier = legacy_content_fingerprint("Memory", &props);
        insert_certified(&db, "c1", props, &earlier);
        // A layer from before the marker existed.
        assert!(write_rule_marker(&db, None).unwrap());
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(
        fingerprint(&db, "c1"),
        content_fingerprint("Memory", &content("db failover", 30))
    );
    assert_eq!(read_property(&db, "c1", "embedding_config_id"), Some(Value::Int64(4)));
    assert!(matches!(read_property(&db, "c1", "embedding"), Some(Value::Vector(_))));
    assert_eq!(read_rule_marker(&db).unwrap(), Some(FINGERPRINT_RULE_VERSION));
    drop(manager);

    // A current certification stays current, so conversion writes no entry. It
    // does not even create a timeline.
    assert!(!dir.path().join("_timeline.grafeo").exists());
}

/// Reads the fingerprint of the retired node with this canonical ID.
fn retired_fingerprint(db: &GrafeoDB, cid: &str) -> String {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = db
        .session()
        .execute_with_params(
            "MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NOT NULL \
             RETURN n._certification_fingerprint",
            params,
        )
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::String(s)) => s.to_string(),
        other => panic!("no retired fingerprint on {cid}: {other:?}"),
    }
}

/// `gc revive` can bring a retired node back in a layer that is already marked.
/// So a retired node converts too, and never through its live twin.
#[test]
fn open_converts_a_retired_node_apart_from_its_live_twin() {
    let dir = tempfile::tempdir().unwrap();
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        let live = content("new body", 30);
        insert_certified(&db, "c1", live.clone(), &legacy_content_fingerprint("Memory", &live));

        let mut retired = content("old body", 20);
        retired.insert("retired_at".to_owned(), Value::Int64(5));
        insert_certified(
            &db,
            "c1",
            retired.clone(),
            &legacy_content_fingerprint("Memory", &retired),
        );
        write_rule_marker(&db, None).unwrap();
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(
        fingerprint(&db, "c1"),
        content_fingerprint("Memory", &content("new body", 30))
    );
    assert_eq!(
        retired_fingerprint(&db, "c1"),
        content_fingerprint("Memory", &content("old body", 20))
    );
}

#[test]
fn open_leaves_a_stale_certification_stale() {
    let dir = tempfile::tempdir().unwrap();
    {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        // Certified over other content, so the stored value matches neither rule.
        let earlier = legacy_content_fingerprint("Memory", &content("old claim", 30));
        insert_certified(&db, "c1", content("new claim", 30), &earlier);
        write_rule_marker(&db, None).unwrap();
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(
        fingerprint(&db, "c1"),
        legacy_content_fingerprint("Memory", &content("old claim", 30))
    );
    // No timeline exists, so nothing could prove otherwise. Opening is still fine.
    assert_eq!(read_rule_marker(&db).unwrap(), Some(FINGERPRINT_RULE_VERSION));
}

#[test]
fn a_marked_layer_is_not_rescanned() {
    let dir = tempfile::tempdir().unwrap();
    let earlier = {
        let manager = create(dir.path());
        let db = manager.get_layer(&alice()).unwrap();
        let props = content("db failover", 30);
        let earlier = legacy_content_fingerprint("Memory", &props);
        insert_certified(&db, "c1", props, &earlier);
        earlier
    };

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let db = manager.get_layer(&alice()).unwrap();
    assert_eq!(fingerprint(&db, "c1"), earlier);
}

/// Certifies `c1` through a layer stack that records to the timeline, with the
/// node as it stood at certification time.
fn certify_with_timeline(manager: &mut DatabaseManager, at_certification: HashMap<String, Value>) {
    let db = manager.get_layer(&alice()).unwrap();
    let mut props = at_certification;
    props.insert("canonical_id".to_owned(), Value::String("c1".into()));
    insert_node(&db, "Memory", &props);

    let mut stack = manager.build_layer_stack().unwrap();
    let write = stack.begin_write("alice").unwrap();
    write.certify("c1", "alice", "reviewer", None).unwrap();
    write.finish().unwrap();
}

/// Rewrites the certification the way the earlier rule stamped it, then
/// clears the marker.
fn make_earlier_rule(manager: &DatabaseManager, at_certification: &HashMap<String, Value>) {
    let db = manager.get_layer(&alice()).unwrap();
    set_property(
        &db,
        "c1",
        "_certification_fingerprint",
        Value::String(legacy_content_fingerprint("Memory", at_certification).into()),
    );
    write_rule_marker(&db, None).unwrap();
}

#[test]
fn recovery_restamps_a_certification_that_a_reingest_made_stale() {
    let dir = tempfile::tempdir().unwrap();
    let at_certification = content("db failover", 20);
    {
        let mut manager = create(dir.path());
        certify_with_timeline(&mut manager, at_certification.clone());
        make_earlier_rule(&manager, &at_certification);
        // An identical re-ingest moved the stamp. The stored fingerprint now
        // matches neither rule over the current properties.
        let db = manager.get_layer(&alice()).unwrap();
        set_property(&db, "c1", "last_ingested_at", Value::Int64(30));
    }

    {
        let manager = DatabaseManager::open_existing(dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(
            fingerprint(&db, "c1"),
            content_fingerprint("Memory", &content("db failover", 30))
        );
        // The vector and its config ID are untouched.
        assert_eq!(read_property(&db, "c1", "embedding_config_id"), Some(Value::Int64(4)));
        assert!(matches!(read_property(&db, "c1", "embedding"), Some(Value::Vector(_))));
    }

    let entries = timeline_entries(dir.path(), "c1");
    let recoveries: Vec<_> = entries
        .iter()
        .filter(|e| e.actor == CERTIFICATION_RECOVERY_ACTOR)
        .collect();
    assert_eq!(recoveries.len(), 1);
    assert_eq!(recoveries[0].action, ChangeAction::CertifyFact);
    assert_eq!(recoveries[0].layer, alice());
    assert!(recoveries[0].before.is_some());
    assert!(recoveries[0].after.is_some());

    // The entry committed with the fingerprint through the layer's outbox. Nothing waits to be copied, and the copy
    // needed no recovery entry of its own.
    assert!(entries.iter().all(|e| e.actor != "outbox-recovery"));
    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let stack = manager.build_layer_stack().unwrap();
    assert_eq!(
        elastane_engine::pending_outbox_count(stack.get_layer("alice").unwrap()).unwrap(),
        0
    );
    drop(stack);
    drop(manager);

    // Opening again recovers nothing more.
    let again = timeline_entries(dir.path(), "c1");
    assert_eq!(again.len(), entries.len());
}

#[test]
fn recovery_leaves_an_edited_certification_stale() {
    let dir = tempfile::tempdir().unwrap();
    let at_certification = content("db failover", 20);
    {
        let mut manager = create(dir.path());
        certify_with_timeline(&mut manager, at_certification.clone());
        make_earlier_rule(&manager, &at_certification);
        let db = manager.get_layer(&alice()).unwrap();
        set_property(&db, "c1", "last_ingested_at", Value::Int64(30));
        set_property(&db, "c1", "body", Value::String("db recovery".into()));
    }

    {
        let manager = DatabaseManager::open_existing(dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(
            fingerprint(&db, "c1"),
            legacy_content_fingerprint("Memory", &at_certification)
        );
    }

    let entries = timeline_entries(dir.path(), "c1");
    assert!(entries.iter().all(|e| e.actor != CERTIFICATION_RECOVERY_ACTOR));
}

#[test]
fn recovery_ignores_a_certification_in_another_layer() {
    let dir = tempfile::tempdir().unwrap();
    let at_certification = content("db failover", 20);
    {
        let mut manager = create(dir.path());
        certify_with_timeline(&mut manager, at_certification.clone());
        // Move the node and its history into a layer the entry does not name.
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "Bob",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::from([("handle".to_owned(), "bob".to_owned())]),
            )
            .unwrap();
        let bob = manager.get_layer(&LayerId::new("bob").unwrap()).unwrap();
        let earlier = legacy_content_fingerprint("Memory", &at_certification);
        insert_certified(&bob, "c1", content("db failover", 30), &earlier);
        write_rule_marker(&bob, None).unwrap();
    }

    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let bob = manager.get_layer(&LayerId::new("bob").unwrap()).unwrap();
    // Bob has no certify entry of its own, so the certification stays stale.
    assert_eq!(
        fingerprint(&bob, "c1"),
        legacy_content_fingerprint("Memory", &at_certification)
    );
}

#[test]
fn a_fresh_certifications_after_snapshot_reproduces_its_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = create(dir.path());
    certify_with_timeline(&mut manager, content("db failover", 20));

    let timeline = Timeline::from_db(manager.open_timeline().unwrap()).unwrap();
    let entry = timeline
        .query_entity("c1")
        .unwrap()
        .into_iter()
        .rev()
        .find(|e| e.action == ChangeAction::CertifyFact)
        .expect("certify records an entry");
    let snapshot: HashMap<String, Value> = serde_json::from_value(entry.after.unwrap()).unwrap();

    let db = manager.get_layer(&alice()).unwrap();
    let stored = fingerprint(&db, "c1");
    // The snapshot has no label, so hash it with the node's own.
    let layer = elastane_layer::SeparateDbLayer::from_db(Arc::clone(&db), alice(), elastane_core::Priority::new(0));
    let label = layer.export_subgraph("c1").unwrap().label;
    assert_eq!(content_fingerprint(&label, &snapshot), stored);
    // Fresh certifications follow the current rule, not the earlier one.
    assert_ne!(legacy_content_fingerprint(&label, &snapshot), stored);
}
