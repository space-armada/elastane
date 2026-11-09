use std::collections::{BTreeMap, HashMap};

use grafeo::Value;

use elastane_core::{Layer, LayerId, TierHierarchy, TierName};
use elastane_engine::{
    DatabaseManager, Error, LayerStack, SyncConflictStrategy, SyncMode, SyncOptions, sync_local_layers,
};

fn hierarchy() -> TierHierarchy {
    TierHierarchy::new(
        ["shared", "user"]
            .into_iter()
            .map(|name| TierName::new(name).unwrap())
            .collect(),
    )
    .unwrap()
}

#[test]
fn sync_repairs_interrupted_edges_and_respects_completion() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "a", "a", None);
        insert_node(layer, "b", "b", None);
        layer.insert_edge("a", "b", "RELATES_TO", HashMap::new()).unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        layer.remove_edge("a", "b", "RELATES_TO").unwrap();
        layer
            .execute_query("MATCH (n {canonical_id: 'a'}) REMOVE n._sync_edges_complete")
            .unwrap();
    });
    options.conflict = SyncConflictStrategy::TargetWins;
    let preview = elastane_engine::sync_local_layers_with_options(
        &options,
        elastane_engine::SyncRunOptions {
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(preview.edge_repairs, vec!["a"]);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.export_subgraph("a").unwrap().edges.is_empty())
    });
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        assert_eq!(layer.export_subgraph("a").unwrap().edges.len(), 1);
        layer.remove_edge("a", "b", "RELATES_TO").unwrap();
    });
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.export_subgraph("a").unwrap().edges.is_empty());
    });
}

#[test]
fn sync_edge_repair_keeps_page_decree_refusals_untouched() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    let id = "wiki:page:notes:intro";
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, id, "section", None);
        insert_node(layer, "b", "b", None);
        layer.insert_edge(id, "b", "RELATES_TO", HashMap::new()).unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    with_layer(source.path(), "alice", |layer| {
        layer
            .execute_query("MATCH (n {canonical_id: 'wiki:page:notes:intro'}) SET n._decree_strength = 'binding'")
            .unwrap();
    });
    with_layer(target.path(), "shared", |layer| {
        layer.remove_edge(id, "b", "RELATES_TO").unwrap();
        layer
            .execute_query("MATCH (n {canonical_id: 'wiki:page:notes:intro'}) REMOVE n._sync_edges_complete")
            .unwrap();
    });
    options.conflict = SyncConflictStrategy::TargetWins;
    let report = sync_local_layers(&options).unwrap();
    assert_eq!(report.page_decrees_skipped, vec![id]);
    assert!(report.edge_repairs.is_empty());
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.export_subgraph(id).unwrap().edges.is_empty())
    });
}

#[test]
fn sync_leaves_native_and_other_source_edges_untouched() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        for id in ["native", "other", "b"] {
            insert_node(layer, id, id, None);
        }
        for id in ["native", "other"] {
            layer.insert_edge(id, "b", "RELATES_TO", HashMap::new()).unwrap();
        }
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "native", "native", None);
        insert_node(layer, "other", "other", None);
        layer.execute_query("MATCH (n {canonical_id: 'other'}) SET n._provenance_sync_source_db_id = 'another', n._provenance_sync_source_layer = 'alice'").unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    options.conflict = SyncConflictStrategy::TargetWins;
    let report = sync_local_layers(&options).unwrap();
    assert!(report.edge_repairs.is_empty());
    with_layer(target.path(), "shared", |layer| {
        for id in ["native", "other"] {
            assert!(layer.export_subgraph(id).unwrap().edges.is_empty());
        }
    });
}

#[test]
fn sync_edge_completion_is_property_aware_and_pins_live_copies() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "a", "a", None);
        insert_node(layer, "b", "b", None);
        for kind in ["one", "two"] {
            layer
                .insert_edge(
                    "a",
                    "b",
                    "RELATES_TO",
                    HashMap::from([("relation_type".into(), Value::String(kind.into()))]),
                )
                .unwrap();
        }
    });
    let options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    sync_local_layers(&options).unwrap();
    let source_db_id = DatabaseManager::open_existing(source.path())
        .unwrap()
        .database_id()
        .unwrap();
    with_sync_transaction(target.path(), "shared", |stack| {
        let layer = stack.get_layer("shared").unwrap();
        let copy = layer.export_subgraph("a").unwrap();
        assert_eq!(copy.edges.len(), 2);
        let completion = elastane_core::SyncEdgeCompletion {
            inserted_at: match copy.properties.get("inserted_at") {
                Some(Value::Int64(at)) => Some(*at),
                _ => None,
            },
            edges: copy.edges,
        };
        let filter = elastane_core::SyncProvenanceFilter {
            source_db_id,
            source_instance: source.path().display().to_string(),
            source_layer: LayerId::new("alice").unwrap(),
        };
        stack
            .complete_sync_edges_recorded("shared", "a", &filter, &completion, "sync:test")
            .unwrap();
        assert_eq!(layer.export_subgraph("a").unwrap().edges.len(), 2);
        let retired_new_edges = layer
            .execute_query("MATCH (a)-[r]->(b) WHERE a.retired_at IS NOT NULL AND b.retired_at IS NULL RETURN type(r)")
            .unwrap();
        assert_eq!(retired_new_edges.rows().len(), 0);
        let stale = elastane_core::SyncEdgeCompletion {
            inserted_at: Some(-1),
            edges: Vec::new(),
        };
        assert!(
            stack
                .complete_sync_edges_recorded("shared", "a", &filter, &stale, "sync:test")
                .is_err()
        );
        layer
            .execute_query("MATCH (n {canonical_id: 'a'}) REMOVE n._sync_edges_complete")
            .unwrap();
        let mut interrupted = completion.clone();
        interrupted.edges.push(elastane_core::SubgraphEdge {
            target_canonical_id: "missing".into(),
            edge_type: "RELATES_TO".into(),
            properties: HashMap::new(),
        });
        assert!(
            stack
                .complete_sync_edges_recorded("shared", "a", &filter, &interrupted, "sync:test")
                .is_err()
        );
        assert!(
            !layer
                .export_subgraph("a")
                .unwrap()
                .properties
                .contains_key(elastane_core::SYNC_EDGES_COMPLETE)
        );
        stack
            .complete_sync_edges_recorded("shared", "a", &filter, &completion, "sync:test")
            .unwrap();
        assert_eq!(layer.export_subgraph("a").unwrap().edges.len(), 2);
    });
}

#[test]
fn sync_repairs_legacy_copies_without_insertion_stamps() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        for id in ["a", "b"] {
            insert_node(layer, id, id, None);
        }
        layer.insert_edge("a", "b", "RELATES_TO", HashMap::new()).unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        layer.remove_edge("a", "b", "RELATES_TO").unwrap();
        layer
            .execute_query("MATCH (n) REMOVE n.inserted_at, n._sync_edges_complete")
            .unwrap();
    });
    options.conflict = SyncConflictStrategy::TargetWins;
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        assert_eq!(layer.export_subgraph("a").unwrap().edges.len(), 1)
    });
}

#[test]
fn sync_preserves_peer_incoming_edges_without_retargeting_retired_lineage() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| insert_node(layer, "a", "new", None));
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "a", "old", None);
        insert_node(layer, "native", "native", None);
        for kind in [
            "SUPERSEDES",
            "MERGED_FROM",
            "REPLACES",
            "DERIVED_FROM",
            "RELATES_TO",
            "RELATES_TO",
        ] {
            layer.insert_edge("native", "a", kind, HashMap::new()).unwrap();
        }
        layer.remove_node("a").unwrap();
    });
    sync_local_layers(&full_options(source.path(), target.path())).unwrap();
    with_layer(target.path(), "shared", |layer| {
        let mut kinds: Vec<_> = layer
            .export_subgraph("native")
            .unwrap()
            .edges
            .into_iter()
            .map(|edge| edge.edge_type)
            .collect();
        kinds.sort();
        assert_eq!(kinds, vec!["DERIVED_FROM", "RELATES_TO"]);
        let history = layer.execute_query("MATCH (s {canonical_id: 'native'})-[r]->(n {canonical_id: 'a'}) WHERE n.retired_at IS NOT NULL RETURN type(r)").unwrap();
        assert_eq!(history.rows().len(), 6);
    });
}

#[test]
fn sync_keeps_future_copy_spans_ordered_across_overwrites() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| insert_node(layer, "a", "new", None));
    let future = elastane_core::now_epoch_millis() + 60_000;
    with_layer(target.path(), "shared", |layer| {
        layer
            .insert_node_at(
                "Concept",
                HashMap::from([("canonical_id".into(), Value::String("a".into()))]),
                Some(future),
            )
            .unwrap();
        layer.remove_node_at("a", Some(future + 1)).unwrap();
    });
    let options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        let copies = layer
            .execute_query(
                "MATCH (n {canonical_id: 'a'}) WHERE n.retired_at IS NOT NULL RETURN n.inserted_at, n.retired_at",
            )
            .unwrap();
        assert_eq!(copies.rows().len(), 2);
        for row in copies.rows() {
            let [Value::Int64(inserted), Value::Int64(retired)] = row.as_slice() else {
                panic!("missing copy span")
            };
            assert!(retired >= inserted, "retired {retired} before insertion {inserted}");
        }
    });
}

#[test]
fn sync_refuses_exhausted_copy_timestamps_without_inserting_a_duplicate_pin() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| insert_node(layer, "a", "new", None));
    with_layer(target.path(), "shared", |layer| {
        layer
            .insert_node_at(
                "Concept",
                HashMap::from([("canonical_id".into(), Value::String("a".into()))]),
                Some(i64::MAX - 1),
            )
            .unwrap();
        layer.remove_node_at("a", Some(i64::MAX)).unwrap();
    });
    let error = sync_local_layers(&full_options(source.path(), target.path())).unwrap_err();
    assert!(
        error.to_string().contains("cannot advance the layer's write time"),
        "{error}"
    );
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("a").unwrap().is_none())
    });
}

fn incoming_failure_retry(conflict: SyncConflictStrategy) {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| insert_node(layer, "a", "new", None));
    let source_db_id = DatabaseManager::open_existing(source.path())
        .unwrap()
        .database_id()
        .unwrap();
    let metadata = elastane_core::ImportMetadata {
        provenance: None,
        sync: Some(elastane_core::SyncMetadata {
            source_db_id: Some(source_db_id),
            source_instance: source.path().canonicalize().unwrap().display().to_string(),
            source_layer: LayerId::new("alice").unwrap(),
            rule_id: Some("rule".into()),
            imported_at: 1,
        }),
    };
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "a", "old", None);
        layer
            .insert_node_at(
                "Concept",
                HashMap::from([("canonical_id".into(), Value::String("native".into()))]),
                Some(1),
            )
            .unwrap();
        layer.insert_edge("native", "a", "RELATES_TO", HashMap::new()).unwrap();
        layer.remove_node("a").unwrap();
        layer
            .execute_query("INSERT (:Concept {canonical_id: 'native', inserted_at: 1, duplicate: true})")
            .unwrap();
    });
    with_sync_transaction(target.path(), "shared", |stack| {
        let result = stack.import_sync_copy(
            "shared",
            &elastane_core::Subgraph {
                canonical_id: "a".into(),
                label: "Concept".into(),
                properties: HashMap::new(),
                edges: Vec::new(),
            },
            &metadata,
            true,
            "sync:test",
        );
        let error = result.unwrap_err();
        assert!(error.to_string().contains("ambiguous"), "{error}");
    });
    with_layer(target.path(), "shared", |layer| {
        layer
            .execute_query("MATCH (n {canonical_id: 'native'}) WHERE n.duplicate = true DELETE n")
            .unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    options.conflict = conflict;
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        assert_eq!(layer.export_subgraph("native").unwrap().edges.len(), 1)
    });
}

#[test]
fn sync_incoming_failure_then_target_wins_retry_preserves_native_edges() {
    incoming_failure_retry(SyncConflictStrategy::TargetWins);
}

#[test]
fn sync_incoming_failure_then_source_wins_retry_preserves_native_edges() {
    incoming_failure_retry(SyncConflictStrategy::SourceWins);
}

#[test]
fn sync_supports_delimited_peer_edge_types() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        for id in ["a", "b"] {
            insert_node(layer, id, id, None);
        }
        layer.execute_query("MATCH (a {canonical_id: 'a'}), (b {canonical_id: 'b'}) INSERT (a)-[:`peer relation`]->(b), (a)-[:`odd``kind`]->(b)").unwrap();
    });
    sync_local_layers(&full_options(source.path(), target.path())).unwrap();
    with_layer(target.path(), "shared", |layer| {
        let mut kinds: Vec<_> = layer
            .export_subgraph("a")
            .unwrap()
            .edges
            .into_iter()
            .map(|edge| edge.edge_type)
            .collect();
        kinds.sort();
        assert_eq!(kinds, vec!["odd`kind", "peer relation"]);
    });
}

#[test]
fn sync_overwrite_preserves_incoming_edges_on_the_new_copy() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| insert_node(layer, "a", "new", None));
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "a", "old", None);
        insert_node(layer, "native", "native", None);
        layer.insert_edge("native", "a", "RELATES_TO", HashMap::new()).unwrap();
    });
    sync_local_layers(&full_options(source.path(), target.path())).unwrap();
    with_layer(target.path(), "shared", |layer| {
        assert_eq!(layer.export_subgraph("native").unwrap().edges.len(), 1);
        let copies = layer
            .execute_query("MATCH (n {canonical_id: 'native'})-[r]->(t {canonical_id: 'a'}) RETURN t.retired_at")
            .unwrap();
        assert_eq!(copies.rows().len(), 2);
    });
}

fn source_key(source: &std::path::Path, manager: &DatabaseManager, rule: &str) -> elastane_core::SyncKey {
    let source_db_id = DatabaseManager::open_existing(source).unwrap().database_id().unwrap();
    elastane_core::SyncKey {
        source_db_id,
        source_layer: LayerId::new("alice").unwrap(),
        target_db_id: manager.database_id().unwrap(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: (rule != "one-shot").then(|| rule.to_owned()),
    }
}

/// Runs `f` in one audit-only write transaction on `layer_id`, the way a sync run writes, and commits it.
fn with_sync_transaction<T>(dir: &std::path::Path, layer_id: &str, f: impl FnOnce(&LayerStack) -> T) -> T {
    let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    let mut stack = manager.build_audit_only_layer_stack().unwrap();
    let transaction = stack.begin_write(layer_id).unwrap();
    let out = f(&transaction);
    transaction.finish().unwrap();
    out
}

fn init_db(dir: &std::path::Path, layer_id: &str) {
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    let id = LayerId::new(layer_id).unwrap();
    manager
        .create_layer(&id, layer_id, &TierName::new("user").unwrap(), None, &BTreeMap::new())
        .unwrap();
}

fn with_layer<F>(dir: &std::path::Path, layer_id: &str, f: F)
where
    F: FnOnce(&dyn Layer),
{
    let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    let stack = manager.build_layer_stack().unwrap();
    let layer = stack.get_layer(layer_id).unwrap();
    f(layer);
}

/// Runs `f` in one fed write transaction on `layer_id`, so its entries reach the timeline the change feed serves.
fn with_timeline_stack<F>(dir: &std::path::Path, layer_id: &str, f: F)
where
    F: FnOnce(&LayerStack),
{
    let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    let mut stack = manager.build_layer_stack().unwrap();
    let write = stack.begin_write(layer_id).unwrap();
    f(&write);
    write.finish().unwrap();
}

fn insert_node(layer: &dyn Layer, canonical_id: &str, name: &str, updated_at: Option<i64>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    if let Some(updated_at) = updated_at {
        props.insert("updated_at".to_owned(), Value::Int64(updated_at));
    }
    layer.insert_node("Concept", props).unwrap();
}

fn stack_insert_node(dir: &std::path::Path, layer_id: &str, canonical_id: &str, name: &str, updated_at: Option<i64>) {
    with_timeline_stack(dir, layer_id, |stack| {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        if let Some(updated_at) = updated_at {
            props.insert("updated_at".to_owned(), Value::Int64(updated_at));
        }
        stack.insert_node(layer_id, "Concept", props, "alice").unwrap();
    });
}

fn stack_remove_node(dir: &std::path::Path, layer_id: &str, canonical_id: &str) {
    with_timeline_stack(dir, layer_id, |stack| {
        assert!(stack.remove_node(layer_id, canonical_id, "alice").unwrap());
    });
}

fn stack_insert_edge(dir: &std::path::Path, layer_id: &str, from: &str, to: &str, edge_type: &str) {
    with_timeline_stack(dir, layer_id, |stack| {
        stack
            .insert_edge(layer_id, from, to, edge_type, HashMap::new(), "alice")
            .unwrap();
    });
}

#[test]
fn sync_imports_all_source_only_nodes() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "go-1", "golang", Some(100));
        insert_node(layer, "rs-1", "rust", Some(200));
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.scanned, 2);
    assert_eq!(report.imported, 2);
    assert_eq!(report.skipped, 0);

    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("go-1").unwrap().is_some());
        assert!(layer.node_by_canonical_id("rs-1").unwrap().is_some());
    });
}

#[test]
fn sync_never_copies_the_listing_state_of_a_layer_registration() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "go-1", "golang", Some(100));
    });

    // The source layer's registration holds a finished listing and a pending run.
    {
        let manager = DatabaseManager::open_existing(source.path()).unwrap();
        let registry = manager.registry().unwrap();
        let alice = LayerId::new("alice").unwrap();
        for run in ["done", "pending"] {
            registry.start_pending_run(&alice, run, "alice", 1).unwrap();
            registry
                .store_listing_page(
                    &alice,
                    run,
                    "alice",
                    0,
                    &[elastane_core::ListingEntryRow {
                        path: "docs/a.md".to_owned(),
                        tracked: Some(true),
                    }],
                )
                .unwrap();
        }
        registry
            .complete_listing(
                &alice,
                elastane_core::ListingHead {
                    run_uuid: "done".to_owned(),
                    principal: "alice".to_owned(),
                    kind: "doc".to_owned(),
                    source: "@repo/x".to_owned(),
                    scope: String::new(),
                    revision: None,
                    base_url: None,
                    pages: 1,
                    entries: 1,
                    started_at_ms: 0,
                    completed_at_ms: 0,
                    extra: serde_json::Map::new(),
                },
                2,
            )
            .unwrap();
        assert!(registry.holds_listing_state(&alice).unwrap());
    }

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();
    assert_eq!(report.imported, 1, "the content syncs");

    // Neither layer's registration in the target database holds any, and the layer holds no node for them.
    let manager = DatabaseManager::open_existing(target.path()).unwrap();
    let registry = manager.registry().unwrap();
    for layer in ["alice", "shared"] {
        let layer = LayerId::new(layer).unwrap();
        assert!(!registry.holds_listing_state(&layer).unwrap(), "{layer}");
    }
    let stack = manager.build_layer_stack().unwrap();
    let shared = stack.get_layer("shared").unwrap();
    let canonical_ids = shared.list_canonical_ids().unwrap();
    assert_eq!(canonical_ids, ["go-1"], "only the content crossed");
}

#[test]
fn sync_converts_an_earlier_rule_certification_fingerprint() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    // A node certified by a release that counted `last_ingested_at`.
    let mut content = HashMap::new();
    content.insert("name".to_owned(), Value::String("golang".into()));
    content.insert("last_ingested_at".to_owned(), Value::Int64(30));
    let earlier = elastane_core::legacy_content_fingerprint("Concept", &content);
    assert_ne!(earlier, elastane_core::content_fingerprint("Concept", &content));

    with_layer(source.path(), "alice", |layer| {
        let mut props = content.clone();
        props.insert("canonical_id".to_owned(), Value::String("cert-1".into()));
        props.insert(
            elastane_core::CERTIFICATION_FINGERPRINT.to_owned(),
            Value::String(earlier.clone().into()),
        );
        props.insert(
            elastane_core::CERTIFICATION_CERTIFIED_BY.to_owned(),
            Value::String("reviewer".into()),
        );
        props.insert(elastane_core::CERTIFICATION_CERTIFIED_AT.to_owned(), Value::Int64(1));
        layer.insert_node("Concept", props).unwrap();
    });

    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("cert-1").unwrap();
        let cert = elastane_core::certification_from(&sg.properties).unwrap().unwrap();
        assert_eq!(
            cert.fingerprint,
            elastane_core::content_fingerprint(&sg.label, &sg.properties)
        );
        assert_ne!(cert.fingerprint, earlier);
    });
    // The source is untouched.
    with_layer(source.path(), "alice", |layer| {
        let sg = layer.export_subgraph("cert-1").unwrap();
        let cert = elastane_core::certification_from(&sg.properties).unwrap().unwrap();
        assert_eq!(cert.fingerprint, earlier);
    });
}

#[test]
fn sync_preserves_existing_derivation_provenance_and_adds_sync_metadata() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String("prov-1".into()));
        props.insert(
            "_provenance_origin_layer".to_owned(),
            Value::String("language:golang".into()),
        );
        props.insert("_provenance_created_by".to_owned(), Value::String("system".into()));
        props.insert("_provenance_created_at".to_owned(), Value::Int64(123));
        layer.insert_node("Concept", props).unwrap();
    });

    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: Some("personal-to-work".to_string()),
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("prov-1").unwrap();
        assert_eq!(
            sg.properties.get("_provenance_origin_layer"),
            Some(&Value::String("language:golang".into()))
        );
        assert_eq!(
            sg.properties.get("_provenance_created_by"),
            Some(&Value::String("system".into()))
        );
        assert_eq!(sg.properties.get("_provenance_created_at"), Some(&Value::Int64(123)));
        assert_eq!(
            sg.properties.get("_provenance_sync_source_layer"),
            Some(&Value::String("alice".into()))
        );
        assert_eq!(
            sg.properties.get("_provenance_sync_rule_id"),
            Some(&Value::String("personal-to-work".into()))
        );
        assert!(sg.properties.contains_key("_provenance_sync_source_instance"));
        assert!(sg.properties.contains_key("_provenance_sync_imported_at"));
    });
}

#[test]
fn sync_adds_sync_metadata_without_inventing_derivation_provenance() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "plain-1", "plain", Some(100));
    });

    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: Some("plain-sync".to_string()),
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("plain-1").unwrap();
        assert!(!sg.properties.contains_key("_provenance_origin_layer"));
        assert!(!sg.properties.contains_key("_provenance_created_by"));
        assert!(!sg.properties.contains_key("_provenance_created_at"));
        assert_eq!(
            sg.properties.get("_provenance_sync_source_layer"),
            Some(&Value::String("alice".into()))
        );
        assert_eq!(
            sg.properties.get("_provenance_sync_rule_id"),
            Some(&Value::String("plain-sync".into()))
        );
    });
}

#[test]
fn sync_errors_for_missing_layer() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    let err = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("missing").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap_err();

    assert!(matches!(err, Error::LayerNotFound { .. }));
}

#[test]
fn source_wins_overwrites_target_version() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "n-1", "source", Some(200))
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "n-1", "target", Some(100))
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.imported, 1);
    assert_eq!(report.overwritten, 1);

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("n-1").unwrap();
        assert_eq!(sg.properties.get("name"), Some(&Value::String("source".into())));
    });
}

/// Inserts a page section with an optional decree strength.
fn insert_page_section(layer: &dyn Layer, canonical_id: &str, body: &str, decree: Option<&str>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("updated_at".to_owned(), Value::Int64(200));
    if let Some(strength) = decree {
        props.insert("_decree_strength".to_owned(), Value::String(strength.into()));
    }
    layer.insert_node("Memory", props).unwrap();
}

fn body_of(layer: &dyn Layer, canonical_id: &str) -> Value {
    layer
        .export_subgraph(canonical_id)
        .unwrap()
        .properties
        .get("body")
        .cloned()
        .unwrap()
}

#[test]
fn a_binding_decree_on_a_page_section_is_skipped_and_the_target_copy_is_kept() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    for id in ["wiki:page:notes:intro", "ingest:doc:docs:g.md:intro"] {
        with_layer(source.path(), "alice", |layer| {
            insert_page_section(layer, id, "source text", Some("binding"));
        });
        with_layer(target.path(), "shared", |layer| {
            insert_page_section(layer, id, "target text", None);
        });
    }
    // A decree that cannot be read is skipped as well, and the target's copy survives the overwrite it would have been.
    with_layer(source.path(), "alice", |layer| {
        insert_page_section(layer, "wiki:page:notes:bad", "source text", Some("mandatory"));
    });
    with_layer(target.path(), "shared", |layer| {
        insert_page_section(layer, "wiki:page:notes:bad", "target text", None);
    });
    // An advisory decree, and a plain node, still sync.
    with_layer(source.path(), "alice", |layer| {
        insert_page_section(layer, "wiki:page:notes:advisory", "advisory text", Some("advisory"));
        insert_page_section(layer, "notes:plain", "plain text", Some("binding"));
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    let mut skipped = report.page_decrees_skipped.clone();
    skipped.sort();
    assert_eq!(skipped, ["ingest:doc:docs:g.md:intro", "wiki:page:notes:intro"]);
    assert_eq!(report.page_decrees_malformed, ["wiki:page:notes:bad"]);
    assert_eq!(report.imported, 2, "the advisory page section and the plain node");
    assert_eq!(report.overwritten, 0, "no skipped candidate retires the target copy");
    with_layer(target.path(), "shared", |layer| {
        for id in [
            "wiki:page:notes:intro",
            "ingest:doc:docs:g.md:intro",
            "wiki:page:notes:bad",
        ] {
            assert_eq!(body_of(layer, id), Value::String("target text".into()), "{id}");
        }
        assert_eq!(
            body_of(layer, "wiki:page:notes:advisory"),
            Value::String("advisory text".into())
        );
        // The local peer strips an advisory decree and marks the copy, as the receiving route does.
        let advisory = layer.export_subgraph("wiki:page:notes:advisory").unwrap();
        assert!(advisory.properties.keys().all(|k| !k.starts_with("_decree_")));
        assert_eq!(
            advisory.properties.get("_provenance_derived_from_decree"),
            Some(&Value::String("advisory".into()))
        );
        // A node that is not page-owned keeps its decree.
        assert!(
            layer
                .export_subgraph("notes:plain")
                .unwrap()
                .properties
                .contains_key("_decree_strength")
        );
        assert_eq!(body_of(layer, "notes:plain"), Value::String("plain text".into()));
    });
}

#[test]
fn target_wins_preserves_target_version() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "n-1", "source", Some(200))
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "n-1", "target", Some(100))
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::TargetWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.imported, 0);
    assert_eq!(report.skipped, 1);

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("n-1").unwrap();
        assert_eq!(sg.properties.get("name"), Some(&Value::String("target".into())));
    });
}

#[test]
fn newest_wins_uses_updated_at_and_ties_keep_target() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "newer", "source-newer", Some(300))
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "newer", "target-older", Some(100))
    });
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "tie", "source-tie", Some(100))
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "tie", "target-tie", Some(100))
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::NewestWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.imported, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.overwritten, 1);

    with_layer(target.path(), "shared", |layer| {
        let newer = layer.export_subgraph("newer").unwrap();
        assert_eq!(
            newer.properties.get("name"),
            Some(&Value::String("source-newer".into()))
        );

        let tie = layer.export_subgraph("tie").unwrap();
        assert_eq!(tie.properties.get("name"), Some(&Value::String("target-tie".into())));
    });
}

#[test]
fn sync_imports_edges_after_all_nodes_exist() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "a", "alpha", Some(100));
        insert_node(layer, "b", "beta", Some(100));
        layer.insert_edge("a", "b", "LINKS_TO", HashMap::new()).unwrap();
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.edges_imported, 1);
    assert!(report.dropped_edges.is_empty());

    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("a").unwrap();
        assert_eq!(sg.edges.len(), 1);
        assert_eq!(sg.edges[0].target_canonical_id, "b");
    });
}

#[test]
fn sync_skips_retired_source_nodes() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "gone", "to-retire", Some(100));
        layer.remove_node("gone").unwrap();
    });

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap();

    assert_eq!(report.scanned, 0);

    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("gone").unwrap().is_none());
    });
}

#[test]
fn sync_errors_for_uninitialized_database() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");

    let err = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap_err();

    assert!(matches!(err, Error::UninitializedDatabase { .. }));
}

#[test]
fn sync_errors_for_same_database_directory() {
    let db = tempfile::tempdir().unwrap();
    init_db(db.path(), "alice");

    let err = sync_local_layers(&SyncOptions {
        source_db_dir: db.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: db.path().to_path_buf(),
        target_layer: LayerId::new("alice").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    })
    .unwrap_err();

    assert!(matches!(err, Error::InvalidSyncEndpoints { .. }));
}

#[test]
fn full_sync_persists_the_source_checkpoint_before_incremental_replay() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    stack_insert_node(source.path(), "alice", "go-1", "golang", None);

    let mut options = SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: Some("personal-to-work".to_owned()),
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    };
    sync_local_layers(&options).unwrap();

    {
        let manager = DatabaseManager::open_existing(target.path()).unwrap();
        let cursor = manager
            .get_database_sync_cursor(&source_key(source.path(), &manager, "personal-to-work"))
            .unwrap()
            .expect("full sync persists its checkpoint");
        assert_eq!(cursor.checkpoint.as_ref().unwrap().entry_id, 1);
        let source_manager = DatabaseManager::open_existing(source.path()).unwrap();
        let timeline = source_manager.timeline().unwrap();
        let entries = timeline.query_layer_after_entry_id(&options.source_layer, 0).unwrap();
        assert_eq!(
            cursor.checkpoint.as_ref().unwrap().timestamp_ms,
            entries[0]
                .timestamp
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        );
    }

    options.mode = SyncMode::Incremental;
    let report = sync_local_layers(&options).unwrap();
    assert_eq!(report.scanned, 0);
    assert_eq!(report.imported, 0);
}

#[test]
fn incremental_sync_without_cursor_falls_back_to_full_and_persists_cursor() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "go-1", "golang", Some(100));
    stack_insert_node(source.path(), "alice", "rs-1", "rust", Some(200));

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.imported, 2);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("go-1").unwrap().is_some());
        assert!(layer.node_by_canonical_id("rs-1").unwrap().is_some());
    });

    let manager = DatabaseManager::open_with_registry(target.path(), hierarchy()).unwrap();
    let cursor = manager
        .get_database_sync_cursor(&source_key(source.path(), &manager, "one-shot"))
        .unwrap()
        .unwrap();
    assert_eq!(cursor.checkpoint.as_ref().unwrap().entry_id, 2);
}

#[test]
fn incremental_sync_only_replays_changes_after_cursor() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "go-1", "golang", Some(100));
    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    stack_insert_node(source.path(), "alice", "rs-1", "rust", Some(200));

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.scanned, 1);
    assert_eq!(report.imported, 1);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("go-1").unwrap().is_some());
        assert!(layer.node_by_canonical_id("rs-1").unwrap().is_some());
    });
}

#[test]
fn incremental_sync_source_wins_propagates_deletes() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "gone", "to-retire", Some(100));
    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    stack_remove_node(source.path(), "alice", "gone");

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.deleted, 1);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("gone").unwrap().is_none());
    });
}

#[test]
fn incremental_sync_target_wins_preserves_deleted_target() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "keep", "source", Some(100));
    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    stack_remove_node(source.path(), "alice", "keep");

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::TargetWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.deleted, 0);
    assert_eq!(report.skipped, 1);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("keep").unwrap().is_some());
    });
}

#[test]
fn incremental_sync_newest_wins_compares_delete_timestamp_to_target_copy_write_time() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "newest", "source", Some(100));
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "newest", "target", Some(i64::MAX));
        layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: 'newest'}) SET n.inserted_at = $time",
                HashMap::from([("time".into(), Value::Int64(i64::MAX))]),
            )
            .unwrap();
    });

    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::TargetWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    stack_remove_node(source.path(), "alice", "newest");

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::NewestWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.deleted, 0);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("newest").unwrap().is_some());
    });
}

#[test]
fn incremental_sync_replays_edge_changes_by_reimporting_source_node() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "a", "alpha", Some(100));
    stack_insert_node(source.path(), "alice", "b", "beta", Some(100));
    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    stack_insert_edge(source.path(), "alice", "a", "b", "LINKS_TO");

    let report = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    assert_eq!(report.imported, 1);
    assert_eq!(report.edges_imported, 1);
    with_layer(target.path(), "shared", |layer| {
        let sg = layer.export_subgraph("a").unwrap();
        assert_eq!(sg.edges.len(), 1);
        assert_eq!(sg.edges[0].target_canonical_id, "b");
    });
}

#[test]
fn incremental_sync_fails_loudly_when_cursor_is_ahead_of_source_timeline() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");

    stack_insert_node(source.path(), "alice", "go-1", "golang", Some(100));
    sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap();

    let manager = DatabaseManager::open_with_registry(target.path(), hierarchy()).unwrap();
    manager
        .save_database_sync_cursor(
            &elastane_core::DatabaseSyncCursor {
                key: source_key(source.path(), &manager, "one-shot"),
                checkpoint: Some(elastane_core::SyncCheckpoint {
                    entry_id: 999,
                    timestamp_ms: 0,
                    action: "Delete".into(),
                    entity_id: "gone".into(),
                }),
                updated_at_ms: 0,
            },
            false,
        )
        .unwrap();
    drop(manager);

    let err = sync_local_layers(&SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Incremental,
    })
    .unwrap_err();

    assert!(matches!(err, Error::InvalidSyncCursor { .. }));
}

#[test]
fn full_sync_repairs_source_removals_without_touching_native_nodes() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "removed", "old", None)
    });
    let options = SyncOptions {
        source_db_dir: source.path().to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.path().to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: None,
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    };
    sync_local_layers(&options).unwrap();
    with_layer(source.path(), "alice", |layer| {
        layer.remove_node("removed").unwrap();
    });
    with_layer(target.path(), "shared", |layer| {
        insert_node(layer, "native", "keep", None)
    });
    let report = sync_local_layers(&options).unwrap();
    assert_eq!(report.deleted, 1);
    with_layer(target.path(), "shared", |layer| {
        assert!(layer.node_by_canonical_id("removed").unwrap().is_none());
        assert!(layer.node_by_canonical_id("native").unwrap().is_some());
    });
}

fn full_options(source: &std::path::Path, target: &std::path::Path) -> SyncOptions {
    SyncOptions {
        source_db_dir: source.to_path_buf(),
        source_layer: LayerId::new("alice").unwrap(),
        target_db_dir: target.to_path_buf(),
        target_layer: LayerId::new("shared").unwrap(),
        rule_id: Some("rule".into()),
        conflict: SyncConflictStrategy::SourceWins,
        mode: SyncMode::Full,
    }
}

#[test]
fn full_removal_cap_and_preview_leave_imports_cursor_and_watermark_unchanged() {
    use elastane_engine::{SyncRunOptions, sync_local_layers_with_options};
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_layer(source.path(), "alice", |layer| {
        for id in 0..20 {
            insert_node(layer, &format!("node-{id}"), "old", None);
        }
    });
    let options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    with_layer(source.path(), "alice", |layer| {
        for id in 0..3 {
            layer.remove_node(&format!("node-{id}")).unwrap();
        }
        insert_node(layer, "new", "new", None);
    });
    let before = {
        let manager = DatabaseManager::open_existing(target.path()).unwrap();
        let key = source_key(source.path(), &manager, "rule");
        (
            manager.get_database_sync_cursor(&key).unwrap(),
            manager
                .get_sync_watermark(&key.source_db_id, &key.source_layer)
                .unwrap(),
        )
    };
    let error = sync_local_layers(&options).unwrap_err().to_string();
    assert!(error.contains("cap 2"), "{error}");
    assert!(error.contains("--dry-run"));
    assert!(error.contains("--force"));
    let preview = sync_local_layers_with_options(
        &options,
        SyncRunOptions {
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(preview.removed_ids.len(), 3);
    assert!(preview.imported_ids.contains(&"new".into()));
    with_layer(target.path(), "shared", |layer| {
        assert_eq!(layer.list_canonical_ids().unwrap().len(), 20);
        assert!(layer.node_by_canonical_id("new").unwrap().is_none());
    });
    {
        let manager = DatabaseManager::open_existing(target.path()).unwrap();
        let key = source_key(source.path(), &manager, "rule");
        assert_eq!(manager.get_database_sync_cursor(&key).unwrap(), before.0);
        assert_eq!(
            manager
                .get_sync_watermark(&key.source_db_id, &key.source_layer)
                .unwrap(),
            before.1
        );
    }
    let report = sync_local_layers_with_options(
        &options,
        SyncRunOptions {
            force: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.deleted, 3);
    let manager = DatabaseManager::open_existing(target.path()).unwrap();
    let timeline = manager.timeline().unwrap();
    let entries = timeline.query_layer_after_entry_id(&options.target_layer, 0).unwrap();
    assert_eq!(entries.len(), 3);
    assert!(
        entries
            .iter()
            .all(|entry| entry.actor == "sync:rule" && entry.action == elastane_timeline::ChangeAction::Delete)
    );
}

#[test]
fn removal_strategies_compare_the_target_copy_write_time() {
    for (strategy, expected) in [
        (SyncConflictStrategy::SourceWins, 1),
        (SyncConflictStrategy::TargetWins, 0),
        (SyncConflictStrategy::NewestWins, 1),
    ] {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");
        with_layer(source.path(), "alice", |layer| {
            insert_node(layer, "gone", "old", Some(i64::MAX))
        });
        let mut options = full_options(source.path(), target.path());
        sync_local_layers(&options).unwrap();
        with_layer(source.path(), "alice", |layer| {
            layer.remove_node_at("gone", Some(i64::MAX)).unwrap();
        });
        options.conflict = strategy;
        assert_eq!(sync_local_layers(&options).unwrap().deleted, expected);
    }
}

#[test]
fn legacy_copies_need_deletion_evidence_and_only_matching_skips_get_restamped() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    let options = full_options(source.path(), target.path());
    with_layer(source.path(), "alice", |layer| {
        insert_node(layer, "live", "keep", None);
        insert_node(layer, "deleted", "gone", None);
        layer.remove_node("deleted").unwrap();
    });
    let instance = source.path().canonicalize().unwrap().display().to_string();
    with_layer(target.path(), "shared", |layer| {
        for id in ["live", "deleted", "unknown"] {
            let props = HashMap::from([
                ("canonical_id".into(), Value::String(id.into())),
                (
                    "_provenance_sync_source_instance".into(),
                    Value::String(instance.clone().into()),
                ),
                ("_provenance_sync_source_layer".into(), Value::String("alice".into())),
            ]);
            layer.insert_node("Concept", props).unwrap();
        }
    });
    let report = sync_local_layers(&options).unwrap();
    assert_eq!(report.deleted, 1);
    assert_eq!(report.kept_removals, vec!["unknown"]);
    let mut options = options;
    options.conflict = SyncConflictStrategy::TargetWins;
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        let copy = layer.export_subgraph("live").unwrap();
        assert!(copy.properties.contains_key("_provenance_sync_source_db_id"));
        assert!(layer.node_by_canonical_id("unknown").unwrap().is_some());
    });
}

#[test]
fn fork_watermark_guards_other_rules_before_writes_and_accept_fork_resets_it() {
    use elastane_engine::{SyncRunOptions, sync_local_layers_with_options};
    for field in ["timestamp_ms", "action", "entity_id"] {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");
        stack_insert_node(source.path(), "alice", "first", "one", None);
        let mut options = full_options(source.path(), target.path());
        sync_local_layers(&options).unwrap();
        {
            let manager = DatabaseManager::open_existing(source.path()).unwrap();
            let timeline = manager.timeline().unwrap();
            let db = timeline.db();
            let value = if field == "timestamp_ms" {
                Value::Int64(1)
            } else {
                Value::String(if field == "action" { "Delete" } else { "other" }.into())
            };
            db.session()
                .execute_with_params(
                    &format!("MATCH (n:ChangelogEntry) SET n.{field} = $value"),
                    HashMap::from([("value".into(), value)]),
                )
                .unwrap();
        }
        with_layer(source.path(), "alice", |layer| insert_node(layer, "new", "new", None));
        options.rule_id = Some("other-rule".into());
        let error = sync_local_layers(&options).unwrap_err().to_string();
        assert!(error.contains("timeline fork"), "{error}");
        assert!(error.contains("regenerate-id"));
        assert!(error.contains("--accept-fork"));
        with_layer(target.path(), "shared", |layer| {
            assert!(layer.node_by_canonical_id("new").unwrap().is_none())
        });
        let report = sync_local_layers_with_options(
            &options,
            SyncRunOptions {
                accept_fork: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(report.imported, 2);
        sync_local_layers(&options).unwrap();
    }
}

#[test]
fn source_database_id_stays_stable_and_rules_do_not_share_cursors() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    let first = DatabaseManager::open_existing(source.path())
        .unwrap()
        .database_id()
        .unwrap();
    assert_eq!(
        DatabaseManager::open_existing(source.path())
            .unwrap()
            .database_id()
            .unwrap(),
        first
    );
    stack_insert_node(source.path(), "alice", "first", "one", None);
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    options.mode = SyncMode::Incremental;
    options.rule_id = None;
    assert_eq!(sync_local_layers(&options).unwrap().scanned, 1);
    options.rule_id = Some("rule".into());
    assert_eq!(sync_local_layers(&options).unwrap().scanned, 0);
    options.rule_id = Some("one-shot".into());
    assert_eq!(sync_local_layers(&options).unwrap().scanned, 1);
    let manager = DatabaseManager::open_existing(source.path()).unwrap();
    assert_ne!(manager.regenerate_database_id().unwrap(), first);
}

#[test]
fn watermark_only_advances_and_zero_is_no_watermark() {
    use elastane_core::{DatabaseSyncCursor, SyncCheckpoint};
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    let manager = DatabaseManager::open_existing(target.path()).unwrap();
    let key = source_key(source.path(), &manager, "rule");
    let cursor = |id| DatabaseSyncCursor {
        key: key.clone(),
        checkpoint: Some(SyncCheckpoint {
            entry_id: id,
            timestamp_ms: id as i64,
            action: "Create".into(),
            entity_id: "a".into(),
        }),
        updated_at_ms: 0,
    };
    manager.save_database_sync_cursor(&cursor(4), false).unwrap();
    manager.save_database_sync_cursor(&cursor(3), false).unwrap();
    assert_eq!(
        manager
            .get_sync_watermark(&key.source_db_id, &key.source_layer)
            .unwrap()
            .unwrap()
            .entry_id,
        4
    );
    manager.save_database_sync_cursor(&cursor(0), false).unwrap();
    assert_eq!(
        manager
            .get_sync_watermark(&key.source_db_id, &key.source_layer)
            .unwrap()
            .unwrap()
            .entry_id,
        4
    );
    manager.save_database_sync_cursor(&cursor(0), true).unwrap();
    assert!(
        manager
            .get_sync_watermark(&key.source_db_id, &key.source_layer)
            .unwrap()
            .is_none()
    );
}

#[test]
fn newest_delete_keeps_missing_write_time_and_uses_legacy_import_time() {
    for legacy_time in [None, Some(0)] {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");
        stack_insert_node(source.path(), "alice", "gone", "old", Some(i64::MAX));
        let mut options = full_options(source.path(), target.path());
        sync_local_layers(&options).unwrap();
        with_layer(target.path(), "shared", |layer| {
            layer
                .execute_query_with_params(
                    "MATCH (n {canonical_id: 'gone'}) SET n.inserted_at = null, n._provenance_sync_imported_at = $time",
                    HashMap::from([("time".into(), legacy_time.map_or(Value::Null, Value::Int64))]),
                )
                .unwrap();
        });
        stack_remove_node(source.path(), "alice", "gone");
        options.conflict = SyncConflictStrategy::NewestWins;
        options.mode = SyncMode::Incremental;
        let report = sync_local_layers(&options).unwrap();
        assert_eq!(report.deleted, usize::from(legacy_time.is_some()));
        if legacy_time.is_none() {
            assert_eq!(report.kept_removals, vec!["gone"]);
        }
    }
}

#[test]
fn preview_does_not_create_a_source_timeline_or_target_cursor() {
    use elastane_engine::{SyncRunOptions, sync_local_layers_with_options};
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    let options = full_options(source.path(), target.path());
    let source_id = DatabaseManager::open_existing(source.path())
        .unwrap()
        .database_id()
        .unwrap();
    assert!(!source.path().join("_timeline.grafeo").exists());
    sync_local_layers_with_options(
        &options,
        SyncRunOptions {
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!source.path().join("_timeline.grafeo").exists());
    assert!(!target.path().join("_timeline.grafeo").exists());
    let manager = DatabaseManager::open_existing(target.path()).unwrap();
    let key = source_key(source.path(), &manager, "rule");
    assert_eq!(key.source_db_id, source_id);
    assert!(manager.get_database_sync_cursor(&key).unwrap().is_none());
    assert!(
        manager
            .get_sync_watermark(&source_id, &options.source_layer)
            .unwrap()
            .is_none()
    );
}

// ── Audit-only sync writes ──────────────────────────────────────────────────

fn route(
    from: &std::path::Path,
    from_layer: &str,
    to: &std::path::Path,
    to_layer: &str,
    rule: &str,
    mode: SyncMode,
) -> SyncOptions {
    SyncOptions {
        source_db_dir: from.to_path_buf(),
        source_layer: LayerId::new(from_layer).unwrap(),
        target_db_dir: to.to_path_buf(),
        target_layer: LayerId::new(to_layer).unwrap(),
        rule_id: Some(rule.into()),
        conflict: SyncConflictStrategy::SourceWins,
        mode,
    }
}

fn stack_upsert_node(dir: &std::path::Path, layer_id: &str, canonical_id: &str, name: &str) {
    with_timeline_stack(dir, layer_id, |stack| {
        let props = HashMap::from([
            ("canonical_id".to_owned(), Value::String(canonical_id.into())),
            ("name".to_owned(), Value::String(name.into())),
        ]);
        stack.upsert_node(layer_id, "Concept", props, &[], "alice").unwrap();
    });
}

/// Writes one node the way GC does: audit-only, so the change feed never serves it.
fn audit_only_insert_node(dir: &std::path::Path, layer_id: &str, canonical_id: &str) {
    let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    let mut stack = manager.build_audit_only_layer_stack().unwrap();
    let write = stack.begin_write(layer_id).unwrap();
    let props = HashMap::from([
        ("canonical_id".to_owned(), Value::String(canonical_id.into())),
        ("name".to_owned(), Value::String("hidden".into())),
    ]);
    write
        .insert_node(layer_id, "Concept", props, "system:gc:orphan-scan")
        .unwrap();
    write.finish().unwrap();
}

fn name_of(dir: &std::path::Path, layer_id: &str, canonical_id: &str) -> Value {
    let mut name = Value::Null;
    with_layer(dir, layer_id, |layer| {
        name = layer
            .export_subgraph(canonical_id)
            .unwrap()
            .properties
            .get("name")
            .cloned()
            .unwrap_or(Value::Null);
    });
    name
}

/// Catches an import that the target's change feed serves. Two rules make a pair, A to B and B to A. If B's import of
/// A's node were fed, the reverse rule would export B's stale copy and, under `SourceWins`, overwrite the edit A made
/// since. The test cannot show a three-database chain, which does not pass imports on by design.
#[test]
fn a_two_way_pair_under_source_wins_does_not_echo_an_import_back() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    init_db(a.path(), "alice");
    init_db(b.path(), "shared");
    stack_insert_node(a.path(), "alice", "go-1", "golang", None);
    let forward = |mode| route(a.path(), "alice", b.path(), "shared", "a-to-b", mode);
    let reverse = |mode| route(b.path(), "shared", a.path(), "alice", "b-to-a", mode);

    sync_local_layers(&reverse(SyncMode::Full)).unwrap();
    assert_eq!(sync_local_layers(&forward(SyncMode::Full)).unwrap().imported, 1);
    stack_upsert_node(a.path(), "alice", "go-1", "golang-v2");

    let back = sync_local_layers(&reverse(SyncMode::Incremental)).unwrap();

    assert_eq!(back.scanned, 0, "B's feed serves nothing for the imported node");
    assert_eq!(back.imported, 0);
    assert_eq!(
        name_of(a.path(), "alice", "go-1"),
        Value::String("golang-v2".into()),
        "A's newer edit is not overwritten"
    );
    let b_manager = DatabaseManager::open_existing(b.path()).unwrap();
    let timeline = b_manager.existing_timeline().unwrap().expect("B recorded the import");
    let shared = LayerId::new("shared").unwrap();
    assert!(timeline.query_layer_after_entry_id(&shared, 0).unwrap().is_empty());
    let history = timeline.query_entity("go-1").unwrap();
    assert!(!history.is_empty());
    assert!(
        history
            .iter()
            .all(|entry| entry.audit_only && entry.actor == "sync:a-to-b"),
        "{history:?}"
    );
}

const SYNC_COMMIT_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn raw_commit(dir: &std::path::Path, layer_id: &str, repository: &str, id_repository: &str, carried: Option<&str>) {
    with_layer(dir, layer_id, |layer| {
        let mut props = HashMap::from([
            (
                "canonical_id".to_owned(),
                Value::String(format!("ingest:commit:{id_repository}:{SYNC_COMMIT_SHA}").into()),
            ),
            ("repository".to_owned(), Value::String(repository.into())),
            ("commit_sha".to_owned(), Value::String(SYNC_COMMIT_SHA.into())),
            ("body".to_owned(), Value::String("a commit".into())),
        ]);
        if let Some(carried) = carried {
            props.insert("_coord_source".to_owned(), Value::String(carried.into()));
        }
        layer.insert_node("Memory", props).unwrap();
    });
}

fn commit_property(dir: &std::path::Path, layer_id: &str, repository: &str, key: &str) -> Option<Value> {
    let mut found = None;
    with_layer(dir, layer_id, |layer| {
        found = layer
            .export_subgraph(&format!("ingest:commit:{repository}:{SYNC_COMMIT_SHA}"))
            .unwrap()
            .properties
            .get(key)
            .cloned();
    });
    found
}

/// Catches a stamp that turns an origin's native commit into a copy. A stamp on the origin is a fed Update. The target
/// imports it, and its own stamp is audit-only. If the target's write were fed, the reverse rule would send the
/// target's copy back over the origin's commit under `SourceWins`, and the origin's commit would carry the target's
/// sync stamps.
#[test]
fn a_stamp_on_a_native_commit_does_not_turn_it_into_a_copy_over_a_two_way_pair() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    init_db(a.path(), "alice");
    init_db(b.path(), "shared");
    raw_commit(a.path(), "alice", "a", "a", None);
    let forward = |mode| route(a.path(), "alice", b.path(), "shared", "a-to-b", mode);
    let reverse = |mode| route(b.path(), "shared", a.path(), "alice", "b-to-a", mode);

    sync_local_layers(&reverse(SyncMode::Full)).unwrap();
    assert_eq!(sync_local_layers(&forward(SyncMode::Full)).unwrap().imported, 1);
    assert_eq!(
        commit_property(b.path(), "shared", "a", "_coord_source"),
        Some(Value::String("@repo/a".into())),
        "a copy of an unstamped origin gains the source on arrival"
    );

    with_timeline_stack(a.path(), "alice", |tx| {
        assert!(
            tx.stamp_commit_source("alice", &format!("ingest:commit:a:{SYNC_COMMIT_SHA}"), "alice")
                .unwrap()
        );
    });
    assert_eq!(sync_local_layers(&forward(SyncMode::Incremental)).unwrap().imported, 1);

    let back = sync_local_layers(&reverse(SyncMode::Incremental)).unwrap();

    assert_eq!(back.scanned, 0, "B's feed serves nothing for the imported commit");
    assert_eq!(
        commit_property(a.path(), "alice", "a", "_coord_source"),
        Some(Value::String("@repo/a".into()))
    );
    assert_eq!(
        commit_property(a.path(), "alice", "a", "_provenance_sync_source_instance"),
        None,
        "A's commit is still native"
    );
}

const COPY_STAMP_KEYS: [&str; 6] = [
    "_provenance_sync_source_instance",
    "_provenance_sync_source_db_id",
    "_provenance_sync_source_layer",
    "_sync_edges_complete",
    "inserted_at",
    "updated_at",
];

/// Catches a stamp on a stored synced copy that the change feed serves. B holds a copy of A's commit from before the
/// copy rule existed, so it has no source key. The stamp is the audit-only form. If it were fed, the reverse rule would
/// export B's copy and, under `SourceWins`, replace A's own commit with it, and A's commit would carry B's sync stamps.
#[test]
fn a_stamp_on_a_stored_synced_copy_does_not_echo_back_over_a_two_way_pair() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    init_db(a.path(), "alice");
    init_db(b.path(), "shared");
    raw_commit(a.path(), "alice", "a", "a", Some("@repo/a"));
    let reverse = |mode| route(b.path(), "shared", a.path(), "alice", "b-to-a", mode);
    sync_local_layers(&reverse(SyncMode::Full)).unwrap();

    with_layer(b.path(), "shared", |layer| {
        let mut props = HashMap::from([
            (
                "canonical_id".to_owned(),
                Value::String(format!("ingest:commit:a:{SYNC_COMMIT_SHA}").into()),
            ),
            ("repository".to_owned(), Value::String("a".into())),
            ("commit_sha".to_owned(), Value::String(SYNC_COMMIT_SHA.into())),
            ("body".to_owned(), Value::String("a commit".into())),
            ("_sync_edges_complete".to_owned(), Value::Bool(true)),
            ("inserted_at".to_owned(), Value::Int64(1_000)),
            ("updated_at".to_owned(), Value::Int64(2_000)),
        ]);
        for (key, value) in [
            ("_provenance_sync_source_instance", "a-instance"),
            ("_provenance_sync_source_db_id", "a-db"),
            ("_provenance_sync_source_layer", "alice"),
        ] {
            props.insert(key.to_owned(), Value::String(value.into()));
        }
        layer.insert_node("Memory", props).unwrap();
    });
    assert_eq!(commit_property(b.path(), "shared", "a", "_coord_source"), None);
    let before: Vec<_> = COPY_STAMP_KEYS
        .iter()
        .map(|key| commit_property(b.path(), "shared", "a", key))
        .collect();

    with_timeline_stack(b.path(), "shared", |tx| {
        assert!(
            tx.stamp_commit_source("shared", &format!("ingest:commit:a:{SYNC_COMMIT_SHA}"), "backfill")
                .unwrap()
        );
    });

    assert_eq!(
        commit_property(b.path(), "shared", "a", "_coord_source"),
        Some(Value::String("@repo/a".into()))
    );
    let after: Vec<_> = COPY_STAMP_KEYS
        .iter()
        .map(|key| commit_property(b.path(), "shared", "a", key))
        .collect();
    assert_eq!(after, before, "sync stamps, inserted_at, updated_at and the edges flag");

    let back = sync_local_layers(&reverse(SyncMode::Incremental)).unwrap();

    assert_eq!(back.scanned, 0, "B's feed serves nothing for the stamped copy");
    assert_eq!(back.imported, 0);
    assert_eq!(
        commit_property(a.path(), "alice", "a", "_provenance_sync_source_instance"),
        None,
        "A's commit is still native"
    );
    let b_manager = DatabaseManager::open_existing(b.path()).unwrap();
    let timeline = b_manager.existing_timeline().unwrap().expect("B recorded the stamp");
    let history = timeline
        .query_entity(&format!("ingest:commit:a:{SYNC_COMMIT_SHA}"))
        .unwrap();
    assert_eq!(history.len(), 1, "{history:?}");
    assert!(history[0].audit_only, "{history:?}");
}

/// Records what the reverse rule serves when a caller edits a stored synced copy and the copy is stamped in the same
/// transaction. The stamp is filed fed beside the edit's pending fed entry. The edit is served either way, and the stamp
/// adds no key to the origin that the copy rule would not derive there.
#[test]
fn a_stamp_beside_a_caller_edit_of_a_synced_copy_adds_nothing_the_reverse_rule_would_not_serve() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    init_db(a.path(), "alice");
    init_db(b.path(), "shared");
    raw_commit(a.path(), "alice", "a", "a", Some("@repo/a"));
    let reverse = |mode| route(b.path(), "shared", a.path(), "alice", "b-to-a", mode);
    sync_local_layers(&reverse(SyncMode::Full)).unwrap();

    let id = format!("ingest:commit:a:{SYNC_COMMIT_SHA}");
    with_layer(b.path(), "shared", |layer| {
        let mut props = HashMap::from([
            ("canonical_id".to_owned(), Value::String(id.as_str().into())),
            ("repository".to_owned(), Value::String("a".into())),
            ("commit_sha".to_owned(), Value::String(SYNC_COMMIT_SHA.into())),
            ("body".to_owned(), Value::String("a commit".into())),
        ]);
        props.insert(
            "_provenance_sync_source_instance".to_owned(),
            Value::String("a-instance".into()),
        );
        layer.insert_node("Memory", props).unwrap();
    });

    with_timeline_stack(b.path(), "shared", |tx| {
        assert!(
            tx.set_caller_properties("shared", &id, &[("note", Value::String("edited".into()))], "bob")
                .unwrap()
        );
        assert!(tx.stamp_commit_source("shared", &id, "backfill").unwrap());
    });
    let back = sync_local_layers(&reverse(SyncMode::Incremental)).unwrap();

    assert_eq!(back.imported, 1, "the edit is served, as it is without the stamp");
    assert_eq!(
        commit_property(a.path(), "alice", "a", "_coord_source"),
        Some(Value::String("@repo/a".into())),
        "the origin holds the key its own properties derive"
    );
    assert_eq!(
        commit_property(a.path(), "alice", "a", "note"),
        Some(Value::String("edited".into()))
    );

    let b_manager = DatabaseManager::open_existing(b.path()).unwrap();
    let timeline = b_manager.existing_timeline().unwrap().expect("B recorded the edit");
    let flags: Vec<bool> = timeline
        .query_entity(&id)
        .unwrap()
        .iter()
        .map(|entry| entry.audit_only)
        .collect();
    assert_eq!(flags, [false, false], "the edit and the stamp are both fed");
}

/// Catches a sync that stores a forged source on a copy, or hides the drop. The copy arrives, is stored without the
/// key, and the report counts it.
#[test]
fn a_synced_commit_copy_drops_a_carried_source_its_values_do_not_derive_and_counts_it() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    init_db(a.path(), "alice");
    init_db(b.path(), "shared");
    raw_commit(a.path(), "alice", "other", "a", Some("@repo/other"));

    let report = sync_local_layers(&route(a.path(), "alice", b.path(), "shared", "a-to-b", SyncMode::Full)).unwrap();

    assert_eq!(report.imported, 1);
    assert_eq!(report.discarded_commit_sources, 1);
    assert_eq!(commit_property(b.path(), "shared", "a", "_coord_source"), None);
}

/// Catches a fork check that lands on an audit-only entry, or a cursor that names one. The source holds an audit-only
/// entry between two fed ones, so the cursor's checkpoint sits beside it. A rule that has not run yet checks the
/// shared watermark against the source's timeline before it writes. It cannot show the duplicate IDs an older build
/// can mint after a rollback.
#[test]
fn fork_check_holds_beside_audit_only_entries_and_still_catches_a_tampered_checkpoint() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    stack_insert_node(source.path(), "alice", "first", "one", None);
    audit_only_insert_node(source.path(), "alice", "quiet");
    stack_insert_node(source.path(), "alice", "second", "two", None);
    audit_only_insert_node(source.path(), "alice", "trailing");
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();

    {
        let manager = DatabaseManager::open_existing(target.path()).unwrap();
        let cursor = manager
            .get_database_sync_cursor(&source_key(source.path(), &manager, "rule"))
            .unwrap()
            .expect("the full sync saved a cursor");
        let checkpoint = cursor.checkpoint.expect("the source has fed entries");
        assert_eq!(checkpoint.entity_id, "second");
        assert_eq!(
            checkpoint.entry_id, 3,
            "the audit-only entries hold IDs 2 and 4 and are never a checkpoint, even the newest entry"
        );
    }

    options.rule_id = Some("other-rule".into());
    options.mode = SyncMode::Incremental;
    sync_local_layers(&options).unwrap();

    {
        let manager = DatabaseManager::open_existing(source.path()).unwrap();
        manager
            .timeline()
            .unwrap()
            .db()
            .session()
            .execute("MATCH (n:ChangelogEntry) SET n.timestamp_ms = 1")
            .unwrap();
    }
    options.rule_id = Some("third-rule".into());
    let error = sync_local_layers(&options).unwrap_err().to_string();
    assert!(error.contains("timeline fork"), "{error}");
}

/// Catches an entity merge whose re-anchored mentions never reach a target. The merge rewrites the facts that mentioned
/// the loser. If those rewrites record nothing, an incremental sync has no entry for the facts, and the target's facts
/// keep mentioning the removed loser.
#[test]
fn an_entity_merge_on_a_source_reaches_the_target_facts_by_incremental_sync() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    init_db(source.path(), "alice");
    init_db(target.path(), "shared");
    with_timeline_stack(source.path(), "alice", |tx| {
        for (label, cid) in [("Entity", "e:survivor"), ("Entity", "e:loser"), ("Memory", "fact:1")] {
            let props = HashMap::from([
                ("canonical_id".to_owned(), Value::String(cid.into())),
                ("name".to_owned(), Value::String(cid.into())),
            ]);
            tx.insert_node("alice", label, props, "alice").unwrap();
        }
        tx.insert_edge("alice", "fact:1", "e:loser", "MENTIONS", HashMap::new(), "alice")
            .unwrap();
    });
    let mut options = full_options(source.path(), target.path());
    sync_local_layers(&options).unwrap();
    with_layer(target.path(), "shared", |layer| {
        let mentioned: Vec<_> = layer
            .export_subgraph("fact:1")
            .unwrap()
            .edges
            .into_iter()
            .map(|edge| edge.target_canonical_id)
            .collect();
        assert_eq!(mentioned, ["e:loser"]);
    });

    with_timeline_stack(source.path(), "alice", |tx| {
        elastane_engine::merge_entities_with_survivor(tx, "alice", "e:survivor", "e:loser", "alice").unwrap();
    });
    options.mode = SyncMode::Incremental;
    sync_local_layers(&options).unwrap();

    with_layer(target.path(), "shared", |layer| {
        let mentioned: Vec<_> = layer
            .export_subgraph("fact:1")
            .unwrap()
            .edges
            .into_iter()
            .map(|edge| edge.target_canonical_id)
            .collect();
        assert_eq!(mentioned, ["e:survivor"], "the fact follows the merge");
        assert!(layer.node_by_canonical_id("e:loser").unwrap().is_none());
    });
}
