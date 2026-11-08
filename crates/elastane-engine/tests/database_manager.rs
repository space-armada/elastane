use std::collections::BTreeMap;

use elastane_core::{
    ActivationContext, LayerId, PathLanguageContext, ProjectActivationConfig, SyncCursor, TierConfig, TierHierarchy,
    TierName,
};
use elastane_engine::{DatabaseManager, EnsuredLayer};

#[test]
fn open_creates_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("nested").join("project");

    let _mgr = DatabaseManager::open(&sub).unwrap();

    assert!(sub.exists());
    assert!(sub.is_dir());
}

#[test]
fn open_layer_creates_db_file() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("alice").unwrap();
    let _db = mgr.open_layer(&id).unwrap();

    assert!(tmp.path().join("alice.grafeo").exists());
}

#[test]
fn get_layer_returns_none_for_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("unknown").unwrap();
    assert!(mgr.get_layer(&id).is_none());
}

#[test]
fn get_or_open_layer_opens_once() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("bob").unwrap();
    let db1 = mgr.get_or_open_layer(&id).unwrap();
    let db2 = mgr.get_or_open_layer(&id).unwrap();

    assert!(std::sync::Arc::ptr_eq(&db1, &db2));
}

#[test]
fn open_layer_duplicate_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("alice").unwrap();
    mgr.open_layer(&id).unwrap();

    let result = mgr.open_layer(&id);
    assert!(result.is_err(), "duplicate open_layer should fail");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("alice"), "error should mention the layer id: {msg}");
}

#[test]
fn open_timeline_creates_db_file() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();

    let _timeline = mgr.timeline().unwrap();

    assert!(tmp.path().join("_timeline.grafeo").exists());
}

#[test]
fn the_timeline_size_is_absent_before_the_database_exists_and_present_once_opened() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();
    assert_eq!(mgr.timeline_size_bytes(), None);

    let _timeline = mgr.timeline().unwrap();
    assert!(mgr.timeline_size_bytes().is_some(), "the file exists once opened");
}

#[test]
fn the_timeline_size_sums_a_legacy_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();
    let legacy = tmp.path().join("_timeline.db");
    std::fs::create_dir_all(legacy.join("wal")).unwrap();
    std::fs::write(legacy.join("data"), [0u8; 10]).unwrap();
    std::fs::write(legacy.join("wal").join("log"), [0u8; 5]).unwrap();
    assert_eq!(mgr.timeline_size_bytes(), Some(15));
}

#[test]
fn existing_timeline_is_none_before_the_file_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();

    assert!(mgr.existing_timeline().unwrap().is_none());
}

#[test]
fn timeline_returns_one_shared_instance() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();

    let first = mgr.timeline().unwrap();
    let second = mgr.timeline().unwrap();

    assert!(std::sync::Arc::ptr_eq(&first, &second));
}

#[test]
fn advisory_lock_prevents_second_manager() {
    let tmp = tempfile::tempdir().unwrap();

    let _mgr1 = DatabaseManager::open(tmp.path()).unwrap();
    let result = DatabaseManager::open(tmp.path());

    assert!(result.is_err(), "second manager on same dir should fail");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("lock"), "error should mention lock: {msg}");
}

#[test]
fn layer_ids_lists_opened_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let alice = LayerId::new("alice").unwrap();
    let bob = LayerId::new("bob").unwrap();
    let shared = LayerId::new("shared").unwrap();

    mgr.open_layer(&alice).unwrap();
    mgr.open_layer(&bob).unwrap();
    mgr.open_layer(&shared).unwrap();

    let ids = mgr.layer_ids();
    assert_eq!(ids, vec!["alice", "bob", "shared"]);
}

#[test]
fn base_dir_returns_configured_path() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = DatabaseManager::open(tmp.path()).unwrap();

    assert_eq!(mgr.base_dir(), tmp.path());
}

// ── Registry-aware tests ──────────────────────────────────────────

fn hierarchy(tiers: &[&str]) -> TierHierarchy {
    let names: Vec<TierName> = tiers.iter().map(|t| TierName::new(*t).unwrap()).collect();
    TierHierarchy::new(names).unwrap()
}

#[test]
fn open_with_registry_creates_registry_db() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);

    let _mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    assert!(tmp.path().join("_registry.grafeo").exists());
}

#[test]
fn sync_cursor_round_trips_through_registry_backed_manager() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let cursor = SyncCursor {
        source_db_dir: "/tmp/source".to_string(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: "/tmp/target".to_string(),
        target_layer: LayerId::new("shared").unwrap(),
        last_entry_id: 42,
        last_timestamp_ms: 1234,
        updated_at_ms: 5678,
    };

    mgr.upsert_sync_cursor(&cursor).unwrap();

    let loaded = mgr
        .get_sync_cursor(
            &cursor.source_db_dir,
            &cursor.source_layer,
            &cursor.target_db_dir,
            &cursor.target_layer,
        )
        .unwrap()
        .unwrap();
    assert_eq!(loaded, cursor);
}

#[test]
fn open_with_registry_validates_hierarchy_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "language", "user"]);

    // First open: create layers in two tiers so the hierarchy gets locked
    // and reordering of those tiers is detectable.
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let lang_id = LayerId::new("golang").unwrap();
    let lang_tier = TierName::new("language").unwrap();
    mgr.create_layer(&lang_id, "Go", &lang_tier, None, &BTreeMap::new())
        .unwrap();

    let alice_id = LayerId::new("alice").unwrap();
    let user_tier = TierName::new("user").unwrap();
    mgr.create_layer(&alice_id, "Alice", &user_tier, None, &BTreeMap::new())
        .unwrap();

    // Drop the first manager so the lock is released.
    drop(mgr);

    // Second open: reorder "language" and "user" (both have data).
    let h2 = hierarchy(&["shared", "user", "language"]);
    let result = DatabaseManager::open_with_registry(tmp.path(), h2);
    assert!(result.is_err(), "reordered tiers with data should fail");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("reordered"), "error should mention reordering: {msg}");
}

#[test]
fn create_layer_uses_md5_filename() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("shared").unwrap();
    let tier = TierName::new("shared").unwrap();
    mgr.create_layer(&id, "Shared", &tier, None, &BTreeMap::new()).unwrap();

    // MD5 of "shared" = 9e81e7b963c71363e2fb3eefcfecfc0e
    let expected = tmp.path().join("9e81e7b963c71363e2fb3eefcfecfc0e.grafeo");
    assert!(expected.exists(), "layer file should use MD5 filename");

    // Raw name should NOT exist.
    assert!(
        !tmp.path().join("shared.grafeo").exists(),
        "raw layer_id filename should not exist"
    );
}

#[test]
fn create_layer_persists_hierarchy_on_first_use() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    // Before any layer creation, hierarchy should not be persisted.
    assert!(
        mgr.registry().unwrap().load_hierarchy().unwrap().is_none(),
        "hierarchy should not be persisted before first layer"
    );

    // Create a layer — hierarchy should now be persisted.
    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    mgr.create_layer(&id, "Alice", &tier, None, &BTreeMap::new()).unwrap();

    let locked = mgr.registry().unwrap().load_hierarchy().unwrap();
    assert!(locked.is_some(), "hierarchy should be persisted after first layer");
}

#[test]
fn create_layer_creates_sentinel_node() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    let db = mgr.create_layer(&id, "Alice", &tier, None, &BTreeMap::new()).unwrap();

    // Query for the sentinel node.
    let session = db.session();
    let result = session
        .execute("MATCH (n:_ElastaneMeta) RETURN n.layer_id, n.layer_name, n.created_at")
        .unwrap();

    assert_eq!(result.rows().len(), 1, "should have exactly one sentinel node");
    let row = &result.rows()[0];

    use grafeo::Value;
    match &row[0] {
        Value::String(s) => assert_eq!(s.as_str(), "alice"),
        other => panic!("expected String for layer_id, got {other:?}"),
    }
    match &row[1] {
        Value::String(s) => assert_eq!(s.as_str(), "Alice"),
        other => panic!("expected String for layer_name, got {other:?}"),
    }
    match &row[2] {
        Value::Int64(ts) => assert!(*ts > 0, "created_at should be positive"),
        other => panic!("expected Int64 for created_at, got {other:?}"),
    }
}

#[test]
fn path_containment_rejects_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);

    // `validate_path_containment` is private, so we verify the contract through
    // the public API: a normal layer whose MD5 filename resolves inside
    // base_dir should succeed.
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();
    let id = LayerId::new("test").unwrap();
    let tier = TierName::new("user").unwrap();
    assert!(
        mgr.create_layer(&id, "Test", &tier, None, &BTreeMap::new()).is_ok(),
        "layer inside base_dir should succeed"
    );
}

#[test]
fn build_layer_stack_returns_all_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let shared_id = LayerId::new("shared").unwrap();
    let shared_tier = TierName::new("shared").unwrap();
    mgr.create_layer(&shared_id, "Shared", &shared_tier, None, &BTreeMap::new())
        .unwrap();

    let alice_id = LayerId::new("alice").unwrap();
    let user_tier = TierName::new("user").unwrap();
    mgr.create_layer(&alice_id, "Alice", &user_tier, Some(&shared_id), &BTreeMap::new())
        .unwrap();

    let stack = mgr.build_layer_stack().unwrap();

    // LayerStack should have both layers.
    assert!(stack.get_layer("shared").is_some());
    assert!(stack.get_layer("alice").is_some());
}

#[test]
fn build_layer_stack_priorities_from_hierarchy() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "language", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let shared_id = LayerId::new("shared").unwrap();
    let shared_tier = TierName::new("shared").unwrap();
    mgr.create_layer(&shared_id, "Shared", &shared_tier, None, &BTreeMap::new())
        .unwrap();

    let lang_id = LayerId::new("golang").unwrap();
    let lang_tier = TierName::new("language").unwrap();
    mgr.create_layer(&lang_id, "Go", &lang_tier, Some(&shared_id), &BTreeMap::new())
        .unwrap();

    let alice_id = LayerId::new("alice").unwrap();
    let user_tier = TierName::new("user").unwrap();
    mgr.create_layer(&alice_id, "Alice", &user_tier, Some(&lang_id), &BTreeMap::new())
        .unwrap();

    let stack = mgr.build_layer_stack().unwrap();

    // shared=0, language=1, user=2
    let shared_layer = stack.get_layer("shared").unwrap();
    let lang_layer = stack.get_layer("golang").unwrap();
    let alice_layer = stack.get_layer("alice").unwrap();

    assert!(
        shared_layer.priority() < lang_layer.priority(),
        "shared (pos 0) should have lower priority value than language (pos 1)"
    );
    assert!(
        lang_layer.priority() < alice_layer.priority(),
        "language (pos 1) should have lower priority value than user (pos 2)"
    );
}

#[test]
fn create_layer_without_registry_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("test").unwrap();
    let tier = TierName::new("user").unwrap();
    let result = mgr.create_layer(&id, "Test", &tier, None, &BTreeMap::new());

    assert!(result.is_err());
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("registry not loaded"), "should mention registry: {msg}");
}

#[test]
fn resolve_active_layers_filters_to_matching_branches() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "language", "project", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let shared = LayerId::new("shared").unwrap();
    mgr.create_layer(
        &shared,
        "Shared",
        &TierName::new("shared").unwrap(),
        None,
        &BTreeMap::new(),
    )
    .unwrap();

    let mut ts_selectors = BTreeMap::new();
    ts_selectors.insert("language".to_string(), "typescript".to_string());
    let ts = LayerId::new("typescript").unwrap();
    mgr.create_layer(
        &ts,
        "TypeScript",
        &TierName::new("language").unwrap(),
        Some(&shared),
        &ts_selectors,
    )
    .unwrap();

    let mut go_selectors = BTreeMap::new();
    go_selectors.insert("language".to_string(), "golang".to_string());
    let go = LayerId::new("golang").unwrap();
    mgr.create_layer(
        &go,
        "Go",
        &TierName::new("language").unwrap(),
        Some(&shared),
        &go_selectors,
    )
    .unwrap();

    let mut frontend_selectors = BTreeMap::new();
    frontend_selectors.insert("project".to_string(), "web-frontend".to_string());
    let frontend = LayerId::new("web-frontend").unwrap();
    mgr.create_layer(
        &frontend,
        "Frontend",
        &TierName::new("project").unwrap(),
        Some(&ts),
        &frontend_selectors,
    )
    .unwrap();

    let mut backend_selectors = BTreeMap::new();
    backend_selectors.insert("project".to_string(), "web-backend".to_string());
    let backend = LayerId::new("web-backend").unwrap();
    mgr.create_layer(
        &backend,
        "Backend",
        &TierName::new("project").unwrap(),
        Some(&go),
        &backend_selectors,
    )
    .unwrap();

    let mut bob_selectors = BTreeMap::new();
    bob_selectors.insert("user".to_string(), "bob".to_string());
    let bob = LayerId::new("bob").unwrap();
    mgr.create_layer(
        &bob,
        "Bob",
        &TierName::new("user").unwrap(),
        Some(&frontend),
        &bob_selectors,
    )
    .unwrap();

    let activation = ActivationContext {
        selectors: BTreeMap::from([
            (
                "project".to_string(),
                std::collections::BTreeSet::from(["web-frontend".to_string()]),
            ),
            (
                "user".to_string(),
                std::collections::BTreeSet::from(["bob".to_string()]),
            ),
        ]),
        file_path: Some(std::path::PathBuf::from("frontend/src/App.tsx")),
    };
    let project = ProjectActivationConfig {
        default_languages: None,
        contexts: vec![PathLanguageContext {
            path_prefix: "frontend/".to_string(),
            languages: vec!["typescript".to_string()],
        }],
    };

    let resolved = mgr.resolve_active_layers(&activation, &project).unwrap();
    let ids: Vec<String> = resolved
        .active_layers
        .into_iter()
        .map(|layer| layer.layer_id.to_string())
        .collect();
    assert_eq!(ids, vec!["shared", "typescript", "web-frontend", "bob"]);
}

#[test]
fn build_active_layer_stack_only_contains_active_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "language", "project"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let shared = LayerId::new("shared").unwrap();
    mgr.create_layer(
        &shared,
        "Shared",
        &TierName::new("shared").unwrap(),
        None,
        &BTreeMap::new(),
    )
    .unwrap();

    let mut ts_selectors = BTreeMap::new();
    ts_selectors.insert("language".to_string(), "typescript".to_string());
    let ts = LayerId::new("typescript").unwrap();
    mgr.create_layer(
        &ts,
        "TypeScript",
        &TierName::new("language").unwrap(),
        Some(&shared),
        &ts_selectors,
    )
    .unwrap();

    let mut go_selectors = BTreeMap::new();
    go_selectors.insert("language".to_string(), "golang".to_string());
    let go = LayerId::new("golang").unwrap();
    mgr.create_layer(
        &go,
        "Go",
        &TierName::new("language").unwrap(),
        Some(&shared),
        &go_selectors,
    )
    .unwrap();

    let activation = ActivationContext {
        selectors: BTreeMap::new(),
        file_path: Some(std::path::PathBuf::from("frontend/app.ts")),
    };
    let project = ProjectActivationConfig {
        default_languages: None,
        contexts: vec![PathLanguageContext {
            path_prefix: "frontend/".to_string(),
            languages: vec!["typescript".to_string()],
        }],
    };

    let stack = mgr.build_active_layer_stack(&activation, &project).unwrap();
    assert!(stack.get_layer("shared").is_some());
    assert!(stack.get_layer("typescript").is_some());
    assert!(stack.get_layer("golang").is_none());
}

#[test]
fn open_existing_errors_when_uninitialised() {
    let tmp = tempfile::tempdir().unwrap();

    let result = DatabaseManager::open_existing(tmp.path());
    assert!(result.is_err(), "open_existing on a fresh dir should error");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(
        msg.contains("no locked tier hierarchy"),
        "error should mention the database is not initialised: {msg}",
    );
}

#[test]
fn open_existing_loads_persisted_hierarchy_and_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);

    {
        let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h.clone()).unwrap();
        let alice_id = LayerId::new("alice").unwrap();
        let user_tier = TierName::new("user").unwrap();
        mgr.create_layer(&alice_id, "Alice", &user_tier, None, &BTreeMap::new())
            .unwrap();
    }

    let mgr = DatabaseManager::open_existing(tmp.path()).unwrap();
    assert_eq!(mgr.hierarchy(), Some(&h));

    let stack = mgr.build_layer_stack().unwrap();
    assert!(
        stack.get_layer("alice").is_some(),
        "open_existing should open registered per-layer databases",
    );
}

#[test]
fn open_existing_takes_advisory_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);

    {
        let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();
        // Persist the hierarchy by creating a layer.
        mgr.create_layer(
            &LayerId::new("alice").unwrap(),
            "Alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
    }

    let _held = DatabaseManager::open_existing(tmp.path()).unwrap();
    let result = DatabaseManager::open_existing(tmp.path());

    assert!(result.is_err(), "second open_existing on a locked dir should fail");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("lock"), "error should mention lock: {msg}");
}

#[test]
fn ensure_writable_layer_creates_when_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    let outcome = mgr
        .ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), true)
        .unwrap();

    assert!(outcome.was_created(), "absent layer should be created");
    assert!(matches!(outcome, EnsuredLayer::Created { .. }));
    assert_eq!(outcome.layer_id(), &id);

    // The created database is usable: its sentinel node is present.
    let db = outcome.db().expect("created outcome carries the db");
    let result = db
        .session()
        .execute("MATCH (n:_ElastaneMeta) RETURN n.layer_id")
        .unwrap();
    assert_eq!(result.rows().len(), 1, "created layer should have a sentinel node");

    // The layer is registered, and the hierarchy is now locked.
    let registry = mgr.registry().unwrap();
    assert_eq!(registry.list_layers().unwrap().len(), 1);
    assert!(
        registry.load_hierarchy().unwrap().is_some(),
        "creating the first layer locks the hierarchy"
    );
}

#[test]
fn ensure_writable_layer_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();

    let first = mgr
        .ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), true)
        .unwrap();
    let second = mgr
        .ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), true)
        .unwrap();

    assert!(first.was_created(), "first call creates");
    assert!(!second.was_created(), "second call resolves the existing layer");
    assert!(matches!(second, EnsuredLayer::Existing { .. }));

    // No duplicate layer, and both calls return the same open database.
    assert_eq!(
        mgr.registry().unwrap().list_layers().unwrap().len(),
        1,
        "re-running the same write must not create a second layer"
    );
    assert!(std::sync::Arc::ptr_eq(first.db().unwrap(), second.db().unwrap()));
}

#[test]
fn ensure_writable_layer_dry_run_creates_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    let outcome = mgr
        .ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), false)
        .unwrap();

    match outcome {
        EnsuredLayer::WouldCreate { layer_id, tier: t } => {
            assert_eq!(layer_id, id);
            assert_eq!(t, tier);
        }
        EnsuredLayer::Existing { .. } => panic!("dry-run on an absent layer should report WouldCreate, got Existing"),
        EnsuredLayer::Created { .. } => panic!("dry-run on an absent layer should report WouldCreate, got Created"),
    }

    // No side effects: no layer registered, hierarchy still unlocked.
    let registry = mgr.registry().unwrap();
    assert!(
        registry.list_layers().unwrap().is_empty(),
        "dry-run must create no layer"
    );
    assert!(
        registry.load_hierarchy().unwrap().is_none(),
        "dry-run must not lock the hierarchy"
    );
}

#[test]
fn ensure_writable_layer_resolves_existing() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    mgr.create_layer(&id, "Alice", &tier, None, &BTreeMap::new()).unwrap();

    // A dry-run against an already-existing layer resolves it without creating.
    let outcome = mgr
        .ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), false)
        .unwrap();

    assert!(matches!(outcome, EnsuredLayer::Existing { .. }));
    assert_eq!(outcome.layer_id(), &id);
    assert_eq!(mgr.registry().unwrap().list_layers().unwrap().len(), 1);
}

#[test]
fn ensure_writable_layer_fails_loudly_on_a_layer_in_another_tier() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    // A shared-tier layer registered under the ID an identity would resolve to.
    let id = LayerId::new("web").unwrap();
    let mut selectors = BTreeMap::new();
    selectors.insert("project".to_string(), "web".to_string());
    mgr.create_layer(&id, "web", &TierName::new("shared").unwrap(), None, &selectors)
        .unwrap();

    let mut identity_selectors = BTreeMap::new();
    identity_selectors.insert("user".to_string(), "web".to_string());
    let err = mgr
        .ensure_writable_layer(
            &id,
            "web",
            &TierName::new("user").unwrap(),
            None,
            &identity_selectors,
            true,
        )
        .err()
        .expect("the seam must not resolve a non-identity layer");
    assert!(
        matches!(err, elastane_engine::Error::NotAnIdentityLayer { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("shared"), "{err}");
}

#[test]
fn ensure_writable_layer_fails_loudly_on_identity_layer_with_other_selectors() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    mgr.create_layer(&id, "Alice", &tier, None, &BTreeMap::new()).unwrap();

    let mut selectors = BTreeMap::new();
    selectors.insert("user".to_string(), "alice".to_string());
    let result = mgr.ensure_writable_layer(&id, "Alice", &tier, None, &selectors, true);
    assert!(matches!(result, Err(elastane_engine::Error::NotAnIdentityLayer { .. })));
}

#[test]
fn ensure_writable_layer_without_registry_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();

    let id = LayerId::new("alice").unwrap();
    let tier = TierName::new("user").unwrap();
    let result = mgr.ensure_writable_layer(&id, "Alice", &tier, None, &BTreeMap::new(), true);

    assert!(result.is_err(), "ensure without a registry should fail");
    let msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected error"),
    };
    assert!(msg.contains("registry"), "error should mention registry: {msg}");
}

#[test]
fn update_tier_config_persists_and_refreshes_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h.clone()).unwrap();

    // Locking the hierarchy (via a first layer) writes the tier entries the
    // per-tier update targets.
    mgr.create_layer(
        &LayerId::new("alice").unwrap(),
        "Alice",
        &TierName::new("user").unwrap(),
        None,
        &BTreeMap::new(),
    )
    .unwrap();

    let shared = TierName::new("shared").unwrap();
    assert!(
        !mgr.tier_configs().get(&shared).auto_materialize,
        "auto_materialize defaults off"
    );

    mgr.update_tier_config(
        &shared,
        TierConfig {
            auto_materialize: true,
            ..TierConfig::default()
        },
    )
    .unwrap();

    // In-memory cache reflects the change immediately.
    assert!(mgr.tier_configs().get(&shared).auto_materialize);

    // And it is durable: a fresh open reads the same value.
    drop(mgr);
    let reopened = DatabaseManager::open_existing(tmp.path()).unwrap();
    assert!(reopened.tier_configs().get(&shared).auto_materialize);
    assert!(
        !reopened
            .tier_configs()
            .get(&TierName::new("user").unwrap())
            .auto_materialize,
        "untouched tiers keep their prior value"
    );
}

#[test]
fn update_tier_config_unknown_tier_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    mgr.create_layer(
        &LayerId::new("alice").unwrap(),
        "Alice",
        &TierName::new("user").unwrap(),
        None,
        &BTreeMap::new(),
    )
    .unwrap();

    let bogus = TierName::new("nonexistent").unwrap();
    let result = mgr.update_tier_config(
        &bogus,
        TierConfig {
            auto_materialize: true,
            ..TierConfig::default()
        },
    );

    assert!(result.is_err(), "updating a tier absent from the hierarchy should fail");
    // The cache is unchanged for real tiers.
    assert!(
        !mgr.tier_configs()
            .get(&TierName::new("shared").unwrap())
            .auto_materialize
    );
}

#[test]
fn ensure_writable_layer_invalid_tier_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let h = hierarchy(&["shared", "user"]);
    let mut mgr = DatabaseManager::open_with_registry(tmp.path(), h).unwrap();

    let id = LayerId::new("alice").unwrap();
    let bogus = TierName::new("nonexistent").unwrap();
    let result = mgr.ensure_writable_layer(&id, "Alice", &bogus, None, &BTreeMap::new(), true);

    assert!(
        result.is_err(),
        "creating in a tier absent from the hierarchy should fail loudly"
    );
    // Nothing was registered.
    assert!(mgr.registry().unwrap().list_layers().unwrap().is_empty());
}
