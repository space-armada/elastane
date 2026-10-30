use std::collections::HashMap;
use std::sync::Arc;

use elastane_core::{
    ImportMetadata, Layer, LayerId, NodeInstance, PerLayerFusion, Priority, Provenance, Subgraph, SubgraphEdge,
};
use elastane_layer::SeparateDbLayer;

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

// ── Send + Sync compile-time check ──────────────────────────────

fn _assert_send_sync<T: Send + Sync>() {}

#[test]
fn separate_db_layer_is_send_sync() {
    _assert_send_sync::<SeparateDbLayer>();
}

// ── Basic creation ──────────────────────────────────────────────

#[test]
fn id_and_priority_are_correct() {
    let l = layer("alice", 5);

    assert_eq!(l.id().as_str(), "alice");
    assert_eq!(l.priority().value(), 5);
}

// ── Graph isolation ─────────────────────────────────────────────

#[test]
fn inserts_are_isolated_between_layers() {
    let a = layer("alpha", 0);
    let b = layer("beta", 0);

    a.insert("INSERT (:Person {name: 'Alix'})").unwrap();

    assert_eq!(a.node_count().unwrap(), 1);
    assert_eq!(b.node_count().unwrap(), 0);
}

// ── node_count ──────────────────────────────────────────────────

#[test]
fn node_count_reflects_inserts() {
    let l = layer("counts", 0);

    assert_eq!(l.node_count().unwrap(), 0);

    l.insert("INSERT (:A {canonical_id: 'a1'})").unwrap();
    l.insert("INSERT (:B {canonical_id: 'b1'})").unwrap();

    assert_eq!(l.node_count().unwrap(), 2);
}

// ── nodes_by_label ──────────────────────────────────────────────

#[test]
fn nodes_by_label_returns_matching_nodes() {
    let l = layer("labels", 0);

    l.insert("INSERT (:Person {name: 'Alix'})").unwrap();
    l.insert("INSERT (:Person {name: 'Gus'})").unwrap();
    l.insert("INSERT (:Animal {species: 'Cat'})").unwrap();

    let result = l.nodes_by_label("Person").unwrap();
    assert_eq!(result.row_count(), 2);

    let result = l.nodes_by_label("Animal").unwrap();
    assert_eq!(result.row_count(), 1);

    let result = l.nodes_by_label("Missing").unwrap();
    assert_eq!(result.row_count(), 0);
}

// ── node_by_canonical_id ────────────────────────────────────────

#[test]
fn node_by_canonical_id_finds_existing() {
    let l = layer("canonical", 0);

    l.insert("INSERT (:Concept {canonical_id: 'c-001', title: 'Rust'})")
        .unwrap();

    let result = l.node_by_canonical_id("c-001").unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap().row_count(), 1);
}

#[test]
fn node_by_canonical_id_returns_none_for_missing() {
    let l = layer("canonical_miss", 0);

    let result = l.node_by_canonical_id("does-not-exist").unwrap();
    assert!(result.is_none());
}

// ── list_canonical_ids ──────────────────────────────────────────

#[test]
fn list_canonical_ids_returns_all_ids() {
    let l = layer("list_ids", 0);

    l.insert("INSERT (:A {canonical_id: 'id-1'})").unwrap();
    l.insert("INSERT (:B {canonical_id: 'id-2'})").unwrap();
    l.insert("INSERT (:C {name: 'no-canonical-id'})").unwrap();

    let mut ids = l.list_canonical_ids().unwrap();
    ids.sort();

    assert_eq!(ids, vec!["id-1", "id-2"]);
}

// ── execute_query / execute_query_with_params ───────────────────

#[test]
fn execute_query_runs_gql() {
    let l = layer("raw_query", 0);

    l.insert("INSERT (:Item {val: 42})").unwrap();

    let result = l.execute_query("MATCH (n:Item) RETURN n.val").unwrap();
    assert_eq!(result.row_count(), 1);
}

#[test]
fn execute_query_with_params_works() {
    let l = layer("params_query", 0);

    l.insert("INSERT (:Item {name: 'widget'})").unwrap();
    l.insert("INSERT (:Item {name: 'gadget'})").unwrap();

    let mut params = HashMap::new();
    params.insert("target".to_owned(), grafeo::Value::String("widget".into()));

    let result = l
        .execute_query_with_params("MATCH (n:Item {name: $target}) RETURN n", params)
        .unwrap();
    assert_eq!(result.row_count(), 1);
}

// ── Concurrent sessions ────────────────────────────────────────

#[test]
fn concurrent_reads_from_different_threads() {
    let l = layer("concurrent_read", 0);

    for i in 0..10 {
        l.insert(&format!("INSERT (:N {{idx: {i}}})")).unwrap();
    }

    let l = Arc::new(l);
    let mut handles = vec![];

    for _ in 0..4 {
        let l2 = Arc::clone(&l);
        handles.push(std::thread::spawn(move || l2.node_count().unwrap()));
    }

    for h in handles {
        assert_eq!(h.join().unwrap(), 10);
    }
}

// ── insert_node ────────────────────────────────────────────────

#[test]
fn insert_node_persists_with_correct_label_and_properties() {
    let l = layer("insert_node", 0);

    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String("n-001".into()));
    props.insert("title".to_owned(), grafeo::Value::String("Rust".into()));

    let cid = l.insert_node("Concept", props).unwrap();
    assert_eq!(cid, "n-001");

    let result = l.node_by_canonical_id("n-001").unwrap();
    assert!(result.is_some());

    let result = l.nodes_by_label("Concept").unwrap();
    assert_eq!(result.row_count(), 1);
}

#[test]
fn insert_node_persists_dotted_and_typed_property_keys() {
    let l = layer("insert_node_dotted", 0);

    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String("n-dot".into()));
    // A namespaced key with a `.` would break an unquoted GQL identifier.
    props.insert("frontmatter.priority".to_owned(), grafeo::Value::Int64(7));
    props.insert(
        "frontmatter.tags".to_owned(),
        grafeo::Value::List(vec![grafeo::Value::String("alpha".into())].into()),
    );

    let cid = l.insert_node("Memory", props).unwrap();
    assert_eq!(cid, "n-dot");

    let sg = l.export_subgraph("n-dot").unwrap();
    assert_eq!(
        sg.properties.get("frontmatter.priority"),
        Some(&grafeo::Value::Int64(7))
    );
    assert_eq!(
        sg.properties.get("frontmatter.tags"),
        Some(&grafeo::Value::List(vec![grafeo::Value::String("alpha".into())].into()))
    );
}

#[test]
fn insert_node_requires_canonical_id() {
    let l = layer("insert_node_no_cid", 0);

    let mut props = HashMap::new();
    props.insert("title".to_owned(), grafeo::Value::String("Orphan".into()));

    let result = l.insert_node("Thing", props);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("canonical_id"));
}

#[test]
fn insert_node_is_isolated_between_layers() {
    let a = layer("iso_a", 0);
    let b = layer("iso_b", 0);

    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String("x-1".into()));

    a.insert_node("Item", props).unwrap();

    assert_eq!(a.node_count().unwrap(), 1);
    assert_eq!(b.node_count().unwrap(), 0);
}

// ── insert_edge ────────────────────────────────────────────────

#[test]
fn insert_edge_connects_two_nodes() {
    let l = layer("insert_edge", 0);

    l.insert("INSERT (:Person {canonical_id: 'p-1', name: 'Alice'})")
        .unwrap();
    l.insert("INSERT (:Person {canonical_id: 'p-2', name: 'Bob'})").unwrap();

    l.insert_edge("p-1", "p-2", "KNOWS", HashMap::new()).unwrap();

    let result = l
        .execute_query("MATCH (a)-[:KNOWS]->(b) RETURN a.name, b.name")
        .unwrap();
    assert_eq!(result.row_count(), 1);
}

#[test]
fn insert_edge_with_properties() {
    let l = layer("edge_props", 0);

    l.insert("INSERT (:Node {canonical_id: 'a'})").unwrap();
    l.insert("INSERT (:Node {canonical_id: 'b'})").unwrap();

    let mut props = HashMap::new();
    props.insert("weight".to_owned(), grafeo::Value::Int64(42));

    l.insert_edge("a", "b", "LINKS_TO", props).unwrap();

    let result = l.execute_query("MATCH ()-[r:LINKS_TO]->() RETURN r.weight").unwrap();
    assert_eq!(result.row_count(), 1);
}

// ── remove_node (soft delete) ──────────────────────────────────

#[test]
fn remove_node_sets_retired_at() {
    let l = layer("remove_node", 0);

    l.insert("INSERT (:Item {canonical_id: 'rm-1', title: 'Gone'})")
        .unwrap();

    let removed = l.remove_node("rm-1").unwrap();
    assert!(removed);

    assert!(l.node_by_canonical_id("rm-1").unwrap().is_none());
    assert_eq!(l.node_count().unwrap(), 0);

    let result = l
        .execute_query("MATCH (n {canonical_id: 'rm-1'}) RETURN n.retired_at")
        .unwrap();
    assert_eq!(result.row_count(), 1);
}

#[test]
fn remove_node_returns_false_for_missing() {
    let l = layer("remove_miss", 0);

    let removed = l.remove_node("does-not-exist").unwrap();
    assert!(!removed);
}

#[test]
fn removed_node_excluded_from_counts_and_lists() {
    let l = layer("remove_filter", 0);

    l.insert("INSERT (:A {canonical_id: 'keep-1'})").unwrap();
    l.insert("INSERT (:A {canonical_id: 'drop-1'})").unwrap();

    assert_eq!(l.node_count().unwrap(), 2);
    assert_eq!(l.list_canonical_ids().unwrap().len(), 2);

    l.remove_node("drop-1").unwrap();

    assert_eq!(l.node_count().unwrap(), 1);

    let ids = l.list_canonical_ids().unwrap();
    assert_eq!(ids, vec!["keep-1"]);

    let result = l.nodes_by_label("A").unwrap();
    assert_eq!(result.row_count(), 1);
}

// ── per-copy retire ─────────────────────────────────────────────

/// A property map for one copy of `canonical_id`, tagged with `gen` so a test can tell the copies apart.
fn copy_props(canonical_id: &str, gen_no: i64) -> HashMap<String, grafeo::Value> {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String(canonical_id.into()));
    props.insert("gen".to_owned(), grafeo::Value::Int64(gen_no));
    props
}

/// Reads one stored property of the copy of `canonical_id` tagged `gen_no`.
fn copy_property(l: &SeparateDbLayer, canonical_id: &str, gen_no: i64, key: &str) -> grafeo::Value {
    let result = l
        .execute_query(&format!(
            "MATCH (n {{canonical_id: '{canonical_id}'}}) WHERE n.gen = {gen_no} RETURN n.{key}"
        ))
        .unwrap();
    assert_eq!(result.row_count(), 1, "one copy of {canonical_id} has gen {gen_no}");
    result.rows()[0][0].clone()
}

/// Inserts copies of `canonical_id` that were each inserted and retired in turn: copy `n` spans
/// `(10 * n, 10 * (n + 1))`, and the last copy stays live when `leave_live` is set.
fn insert_edited_copies(l: &SeparateDbLayer, canonical_id: &str, copies: i64, leave_live: bool) {
    for gen_no in 1..=copies {
        l.insert_node_at("Item", copy_props(canonical_id, gen_no), Some(10 * gen_no))
            .unwrap();
        if gen_no < copies || !leave_live {
            assert!(l.remove_node_at(canonical_id, Some(10 * (gen_no + 1))).unwrap());
        }
    }
}

#[test]
fn retire_does_not_restamp_earlier_copies() {
    let l = layer("retire_restamp", 0);
    insert_edited_copies(&l, "c", 3, false);

    // Each copy keeps the time at which it, and only it, was retired.
    for gen_no in 1..=3 {
        assert_eq!(
            copy_property(&l, "c", gen_no, "inserted_at"),
            grafeo::Value::Int64(10 * gen_no)
        );
        assert_eq!(
            copy_property(&l, "c", gen_no, "retired_at"),
            grafeo::Value::Int64(10 * (gen_no + 1))
        );
    }
}

#[test]
fn insert_node_stamps_inserted_at_over_a_carried_value() {
    let l = layer("insert_stamp", 0);

    let mut carried = copy_props("a", 1);
    carried.insert("inserted_at".to_owned(), grafeo::Value::Int64(1));
    l.insert_node_at("Item", carried, Some(500)).unwrap();
    assert_eq!(copy_property(&l, "a", 1, "inserted_at"), grafeo::Value::Int64(500));

    let mut carried = copy_props("b", 1);
    carried.insert("inserted_at".to_owned(), grafeo::Value::Int64(1));
    l.insert_node("Item", carried).unwrap();
    match copy_property(&l, "b", 1, "inserted_at") {
        grafeo::Value::Int64(at) => assert!(at > 1_000_000_000_000, "stamped with the clock, got {at}"),
        other => panic!("expected an integer stamp, got {other:?}"),
    }
}

#[test]
fn import_subgraph_stamps_inserted_at_over_an_exported_value() {
    let source = layer("stamp_source", 0);
    source.insert_node_at("Item", copy_props("n", 1), Some(7)).unwrap();
    let exported = source.export_subgraph("n").unwrap();
    assert_eq!(
        exported.properties.get("inserted_at"),
        Some(&grafeo::Value::Int64(7)),
        "an export carries the source copy's stamp"
    );

    let target = layer("stamp_target", 0);
    target.import_subgraph(&exported, &ImportMetadata::empty()).unwrap();

    match copy_property(&target, "n", 1, "inserted_at") {
        grafeo::Value::Int64(at) => assert!(at > 1_000_000_000_000, "the target stamps its own copy, got {at}"),
        other => panic!("expected an integer stamp, got {other:?}"),
    }
}

#[test]
fn remove_node_leaves_earlier_retired_copies_alone() {
    let l = layer("retire_live", 0);
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 1, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 2})").unwrap();

    assert!(l.remove_node("c").unwrap());

    assert!(l.node_by_canonical_id("c").unwrap().is_none(), "no live copy remains");
    let first = l
        .execute_query("MATCH (n {canonical_id: 'c'}) WHERE n.gen = 1 RETURN n.retired_at")
        .unwrap();
    assert_eq!(
        first.rows()[0][0],
        grafeo::Value::Int64(100),
        "the earlier copy keeps its own time"
    );
    let second = l
        .execute_query("MATCH (n {canonical_id: 'c'}) WHERE n.gen = 2 RETURN n.retired_at")
        .unwrap();
    assert_ne!(second.rows()[0][0], grafeo::Value::Int64(100));
    assert_ne!(second.rows()[0][0], grafeo::Value::Null, "the live copy is retired now");

    assert!(!l.remove_node("c").unwrap(), "a second retire finds no live copy");
    assert!(!l.remove_node("missing").unwrap());
}

// ── revive (unretire_node) ──────────────────────────────────────

#[test]
fn revive_restores_only_the_newest_retired_copy() {
    let l = layer("revive_newest", 0);
    insert_edited_copies(&l, "c", 4, false);

    assert!(l.unretire_node("c").unwrap());

    assert_eq!(l.node_count().unwrap(), 1, "one live copy, not four");
    assert_eq!(copy_property(&l, "c", 4, "retired_at"), grafeo::Value::Null);
    for gen_no in 1..=3 {
        assert_eq!(
            copy_property(&l, "c", gen_no, "retired_at"),
            grafeo::Value::Int64(10 * (gen_no + 1)),
            "copy {gen_no} stays retired"
        );
    }
}

#[test]
fn revive_refuses_when_a_live_copy_exists() {
    let l = layer("revive_live", 0);
    insert_edited_copies(&l, "c", 3, true);

    let err = l.unretire_node("c").unwrap_err();
    assert!(
        matches!(&err, elastane_core::Error::ReviveBlockedByLiveCopy { canonical_id } if canonical_id == "c"),
        "{err:?}"
    );
    assert_eq!(l.node_count().unwrap(), 1, "nothing was revived");
    assert_eq!(copy_property(&l, "c", 2, "retired_at"), grafeo::Value::Int64(30));
}

#[test]
fn revive_refuses_a_tie_on_the_newest_retire_time() {
    let l = layer("revive_tie", 0);
    // Copies stored before per-copy retire times all carry one retire time.
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 1, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 2, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 3, retired_at: 100})")
        .unwrap();

    let err = l.unretire_node("c").unwrap_err();
    assert!(
        matches!(
            &err,
            elastane_core::Error::ReviveTiedRetiredCopies { canonical_id, retired_at: 100, copies: 3 }
                if canonical_id == "c"
        ),
        "{err:?}"
    );
    assert_eq!(l.node_count().unwrap(), 0, "no copy was guessed");
}

#[test]
fn revive_with_an_older_tie_still_restores_the_unique_newest() {
    let l = layer("revive_old_tie", 0);
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 1, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 2, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'c', gen: 3, retired_at: 200})")
        .unwrap();

    assert!(l.unretire_node("c").unwrap());
    assert_eq!(copy_property(&l, "c", 3, "retired_at"), grafeo::Value::Null);
    assert_eq!(copy_property(&l, "c", 1, "retired_at"), grafeo::Value::Int64(100));
}

// ── insert_edge_between_instances ───────────────────────────────

fn instance(canonical_id: &str, inserted_at: i64) -> NodeInstance<'_> {
    NodeInstance {
        canonical_id,
        inserted_at,
    }
}

#[test]
fn insert_edge_between_instances_pins_each_end_to_one_copy() {
    let l = layer("edge_instances", 0);
    // `x` has a retired copy (inserted 10) and a live one (inserted 20). So does `y`.
    insert_edited_copies(&l, "x", 2, true);
    insert_edited_copies(&l, "y", 2, true);

    // From the live `x` to the retired `y`: the shape of a successor pointing at what it replaced.
    let from = NodeInstance {
        canonical_id: "x",
        inserted_at: 20,
    };
    let to = NodeInstance {
        canonical_id: "y",
        inserted_at: 10,
    };
    assert!(
        l.insert_edge_between_instances(&from, &to, "SUPERSEDES", HashMap::new())
            .unwrap()
    );

    let all = l
        .execute_query("MATCH (a)-[r:SUPERSEDES]->(b) RETURN a.canonical_id, a.gen, b.canonical_id, b.gen")
        .unwrap();
    assert_eq!(all.row_count(), 1, "one edge, not one per copy pair");
    assert_eq!(
        all.rows()[0],
        vec![
            grafeo::Value::String("x".into()),
            grafeo::Value::Int64(2),
            grafeo::Value::String("y".into()),
            grafeo::Value::Int64(1),
        ]
    );
}

#[test]
fn insert_edge_between_instances_carries_edge_properties() {
    let l = layer("edge_instance_props", 0);
    insert_edited_copies(&l, "x", 1, true);
    insert_edited_copies(&l, "y", 1, true);

    let mut props = HashMap::new();
    props.insert("detection_method".to_owned(), grafeo::Value::String("test".into()));
    assert!(
        l.insert_edge_between_instances(&instance("x", 10), &instance("y", 10), "SUPERSEDES", props)
            .unwrap()
    );

    let edges = l
        .execute_query("MATCH (:Item)-[r:SUPERSEDES]->(:Item) RETURN r.detection_method")
        .unwrap();
    assert_eq!(edges.row_count(), 1);
    assert_eq!(edges.rows()[0][0], grafeo::Value::String("test".into()));
}

#[test]
fn insert_edge_between_instances_writes_nothing_for_a_missing_end() {
    let l = layer("edge_instances_missing", 0);
    insert_edited_copies(&l, "x", 1, true);

    let known = NodeInstance {
        canonical_id: "x",
        inserted_at: 10,
    };
    let wrong_stamp = NodeInstance {
        canonical_id: "x",
        inserted_at: 11,
    };
    let absent = NodeInstance {
        canonical_id: "nobody",
        inserted_at: 10,
    };
    assert!(
        !l.insert_edge_between_instances(&known, &wrong_stamp, "SUPERSEDES", HashMap::new())
            .unwrap()
    );
    assert!(
        !l.insert_edge_between_instances(&absent, &known, "SUPERSEDES", HashMap::new())
            .unwrap()
    );
    let edges = l.execute_query("MATCH ()-[r:SUPERSEDES]->() RETURN r").unwrap();
    assert_eq!(edges.row_count(), 0);
}

#[test]
fn insert_edge_between_instances_refuses_an_end_that_names_two_copies() {
    let l = layer("edge_instances_ambiguous", 0);
    l.insert_node_at("Item", copy_props("x", 1), Some(10)).unwrap();
    l.insert_node_at("Item", copy_props("x", 2), Some(10)).unwrap();
    l.insert_node_at("Item", copy_props("y", 1), Some(10)).unwrap();

    let err = l
        .insert_edge_between_instances(&instance("x", 10), &instance("y", 10), "SUPERSEDES", HashMap::new())
        .unwrap_err();
    assert!(
        matches!(&err, elastane_core::Error::AmbiguousNodeInstance { copies: 2, .. }),
        "{err:?}"
    );
}

#[test]
fn insert_edge_between_live_pins_both_ends_to_the_live_copy() {
    let l = layer("edge_live", 0);
    l.insert("INSERT (:Item {canonical_id: 'x'})").unwrap();
    l.insert("INSERT (:Item {canonical_id: 'y', gen: 1, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'y', gen: 2})").unwrap();

    assert!(l.insert_edge_between_live("x", "y", "LINK", HashMap::new()).unwrap());

    let edges = l
        .execute_query("MATCH (a {canonical_id: 'x'})-[r:LINK]->(b) RETURN b.gen")
        .unwrap();
    assert_eq!(edges.row_count(), 1, "only the live copy gains an edge");
    assert_eq!(edges.rows()[0][0], grafeo::Value::Int64(2));

    // An end with no live copy writes nothing.
    l.remove_node("y").unwrap();
    assert!(!l.insert_edge_between_live("x", "y", "LINK", HashMap::new()).unwrap());
    assert!(
        !l.insert_edge_between_live("nobody", "x", "LINK", HashMap::new())
            .unwrap()
    );
}

#[test]
fn remove_edge_from_live_keeps_the_edges_of_a_retired_source_copy() {
    let l = layer("remove_edge_live", 0);
    l.insert("INSERT (:Item {canonical_id: 'x', gen: 1, retired_at: 100})")
        .unwrap();
    l.insert("INSERT (:Item {canonical_id: 'y'})").unwrap();
    // The bare insert attaches an edge to the retired copy of `x` too.
    l.insert_edge("x", "y", "LINK", HashMap::new()).unwrap();
    l.insert("INSERT (:Item {canonical_id: 'x', gen: 2})").unwrap();
    l.insert_edge_between_live("x", "y", "LINK", HashMap::new()).unwrap();

    assert_eq!(l.remove_edge_from_live("x", "y", "LINK").unwrap(), 1);

    let edges = l
        .execute_query("MATCH (a {canonical_id: 'x'})-[r:LINK]->(b) RETURN a.gen")
        .unwrap();
    assert_eq!(edges.row_count(), 1, "the retired copy keeps its edge");
    assert_eq!(edges.rows()[0][0], grafeo::Value::Int64(1));

    assert_eq!(
        l.remove_edge_from_live("x", "y", "LINK").unwrap(),
        0,
        "nothing left to remove"
    );
}

// ── export_subgraph ─────────────────────────────────────────────

#[test]
fn export_subgraph_returns_node_with_properties() {
    let l = layer("export_props", 0);

    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String("n-1".into()));
    props.insert("title".to_owned(), grafeo::Value::String("Rust".into()));
    props.insert("score".to_owned(), grafeo::Value::Int64(42));
    l.insert_node("Concept", props).unwrap();

    let sg = l.export_subgraph("n-1").unwrap();
    assert_eq!(sg.canonical_id, "n-1");
    assert_eq!(sg.label, "Concept");
    assert_eq!(sg.properties.get("title"), Some(&grafeo::Value::String("Rust".into())));
    assert_eq!(sg.properties.get("score"), Some(&grafeo::Value::Int64(42)));
    assert!(!sg.properties.contains_key("canonical_id"));
    assert!(sg.edges.is_empty());
}

#[test]
fn export_subgraph_includes_outgoing_edges() {
    let l = layer("export_edges", 0);

    l.insert("INSERT (:Node {canonical_id: 'a', name: 'A'})").unwrap();
    l.insert("INSERT (:Node {canonical_id: 'b', name: 'B'})").unwrap();

    let mut edge_props = HashMap::new();
    edge_props.insert("weight".to_owned(), grafeo::Value::Int64(10));
    l.insert_edge("a", "b", "LINKS_TO", edge_props).unwrap();

    let sg = l.export_subgraph("a").unwrap();
    assert_eq!(sg.edges.len(), 1);
    assert_eq!(sg.edges[0].target_canonical_id, "b");
    assert_eq!(sg.edges[0].edge_type, "LINKS_TO");
    assert_eq!(sg.edges[0].properties.get("weight"), Some(&grafeo::Value::Int64(10)));
}

#[test]
fn export_subgraph_excludes_retired_nodes() {
    let l = layer("export_retired", 0);

    l.insert("INSERT (:Item {canonical_id: 'gone'})").unwrap();
    l.remove_node("gone").unwrap();

    let result = l.export_subgraph("gone");
    assert!(result.is_err());
}

#[test]
fn export_subgraph_returns_error_for_missing_node() {
    let l = layer("export_missing", 0);

    let result = l.export_subgraph("nonexistent");
    assert!(result.is_err());
}

// ── import_subgraph ─────────────────────────────────────────────

#[test]
fn import_subgraph_inserts_node_with_provenance() {
    let l = layer("import_prov", 0);

    let sg = Subgraph {
        canonical_id: "imp-1".to_string(),
        label: "Concept".to_string(),
        properties: {
            let mut m = HashMap::new();
            m.insert("title".to_owned(), grafeo::Value::String("Imported".into()));
            m
        },
        edges: vec![],
    };

    let mut prov = Provenance::new(LayerId::new("source_layer").unwrap(), "alice", 1_000_000);
    prov.promoted_from = Some(LayerId::new("source_layer").unwrap());
    prov.promoted_by = Some("alice".to_string());
    prov.transferred_at = Some(2_000_000);

    let result = l
        .import_subgraph(
            &sg,
            &ImportMetadata {
                provenance: Some(prov),
                sync: None,
            },
        )
        .unwrap();
    assert_eq!(result.canonical_id, "imp-1");
    assert_eq!(result.edges_imported, 0);
    assert!(result.dropped_edges.is_empty());

    assert!(l.node_by_canonical_id("imp-1").unwrap().is_some());

    let qr = l
        .execute_query(
            "MATCH (n {canonical_id: 'imp-1'}) \
             RETURN n._provenance_origin_layer, n._provenance_created_by, \
                    n._provenance_created_at, n._provenance_promoted_from, \
                    n._provenance_promoted_by, n._provenance_transferred_at",
        )
        .unwrap();
    assert_eq!(qr.row_count(), 1);
    let row = &qr.rows()[0];
    assert_eq!(row[0], grafeo::Value::String("source_layer".into()));
    assert_eq!(row[1], grafeo::Value::String("alice".into()));
    assert_eq!(row[2], grafeo::Value::Int64(1_000_000));
    assert_eq!(row[3], grafeo::Value::String("source_layer".into()));
    assert_eq!(row[4], grafeo::Value::String("alice".into()));
    assert_eq!(row[5], grafeo::Value::Int64(2_000_000));
}

#[test]
fn import_subgraph_preserves_exported_provenance_when_not_overridden() {
    let l = layer("import_preserve_prov", 0);

    let sg = Subgraph {
        canonical_id: "imp-preserve".to_string(),
        label: "Concept".to_string(),
        properties: {
            let mut m = HashMap::new();
            m.insert(
                "_provenance_origin_layer".to_owned(),
                grafeo::Value::String("shared".into()),
            );
            m.insert(
                "_provenance_created_by".to_owned(),
                grafeo::Value::String("system".into()),
            );
            m.insert("_provenance_created_at".to_owned(), grafeo::Value::Int64(123));
            m
        },
        edges: vec![],
    };

    l.import_subgraph(&sg, &ImportMetadata::empty()).unwrap();

    let qr = l
        .execute_query(
            "MATCH (n {canonical_id: 'imp-preserve'}) \
             RETURN n._provenance_origin_layer, n._provenance_created_by, n._provenance_created_at",
        )
        .unwrap();
    let row = &qr.rows()[0];
    assert_eq!(row[0], grafeo::Value::String("shared".into()));
    assert_eq!(row[1], grafeo::Value::String("system".into()));
    assert_eq!(row[2], grafeo::Value::Int64(123));
}

#[test]
fn import_subgraph_adds_sync_metadata_without_inventing_derivation_provenance() {
    let l = layer("import_sync_only", 0);

    let sg = Subgraph {
        canonical_id: "imp-sync".to_string(),
        label: "Concept".to_string(),
        properties: HashMap::new(),
        edges: vec![],
    };

    l.import_subgraph(
        &sg,
        &ImportMetadata {
            provenance: None,
            sync: Some(elastane_core::SyncMetadata {
                source_db_id: None,
                source_instance: "local://personal".to_string(),
                source_layer: LayerId::new("alice").unwrap(),
                rule_id: Some("personal-to-shared".to_string()),
                imported_at: 999,
            }),
        },
    )
    .unwrap();

    let qr = l
        .execute_query(
            "MATCH (n {canonical_id: 'imp-sync'}) \
             RETURN n._provenance_origin_layer, n._provenance_created_by, n._provenance_created_at, \
                    n._provenance_sync_source_instance, n._provenance_sync_source_layer, \
                    n._provenance_sync_rule_id, n._provenance_sync_imported_at",
        )
        .unwrap();
    let row = &qr.rows()[0];
    assert_eq!(row[0], grafeo::Value::Null);
    assert_eq!(row[1], grafeo::Value::Null);
    assert_eq!(row[2], grafeo::Value::Null);
    assert_eq!(row[3], grafeo::Value::String("local://personal".into()));
    assert_eq!(row[4], grafeo::Value::String("alice".into()));
    assert_eq!(row[5], grafeo::Value::String("personal-to-shared".into()));
    assert_eq!(row[6], grafeo::Value::Int64(999));
}

#[test]
fn import_subgraph_copies_edges_to_existing_targets() {
    let l = layer("import_edges", 0);

    l.insert("INSERT (:Node {canonical_id: 'target-1', name: 'Target'})")
        .unwrap();

    let sg = Subgraph {
        canonical_id: "src-1".to_string(),
        label: "Node".to_string(),
        properties: HashMap::new(),
        edges: vec![SubgraphEdge {
            target_canonical_id: "target-1".to_string(),
            edge_type: "REFERENCES".to_string(),
            properties: HashMap::new(),
        }],
    };

    let prov = Provenance::new(LayerId::new("origin").unwrap(), "bob", 100);
    let result = l
        .import_subgraph(
            &sg,
            &ImportMetadata {
                provenance: Some(prov),
                sync: None,
            },
        )
        .unwrap();

    assert_eq!(result.edges_imported, 1);
    assert!(result.dropped_edges.is_empty());

    let qr = l
        .execute_query("MATCH (a {canonical_id: 'src-1'})-[:REFERENCES]->(b) RETURN b.canonical_id")
        .unwrap();
    assert_eq!(qr.row_count(), 1);
}

#[test]
fn import_subgraph_drops_edges_to_missing_targets() {
    let l = layer("import_drop", 0);

    l.insert("INSERT (:Node {canonical_id: 'exists'})").unwrap();

    let sg = Subgraph {
        canonical_id: "src-2".to_string(),
        label: "Node".to_string(),
        properties: HashMap::new(),
        edges: vec![
            SubgraphEdge {
                target_canonical_id: "exists".to_string(),
                edge_type: "LINKS".to_string(),
                properties: HashMap::new(),
            },
            SubgraphEdge {
                target_canonical_id: "missing".to_string(),
                edge_type: "REFS".to_string(),
                properties: HashMap::new(),
            },
        ],
    };

    let prov = Provenance::new(LayerId::new("origin").unwrap(), "carol", 200);
    let result = l
        .import_subgraph(
            &sg,
            &ImportMetadata {
                provenance: Some(prov),
                sync: None,
            },
        )
        .unwrap();

    assert_eq!(result.edges_imported, 1);
    assert_eq!(result.dropped_edges, vec![("missing".to_string(), "REFS".to_string())]);
}

#[test]
fn export_then_import_roundtrip() {
    let src = layer("rt_source", 0);
    let dst = layer("rt_dest", 1);

    src.insert("INSERT (:Concept {canonical_id: 'c-1', title: 'Knowledge'})")
        .unwrap();
    src.insert("INSERT (:Concept {canonical_id: 'c-2', title: 'Graphs'})")
        .unwrap();
    src.insert_edge("c-1", "c-2", "RELATED_TO", HashMap::new()).unwrap();

    dst.insert("INSERT (:Concept {canonical_id: 'c-2', title: 'Graphs'})")
        .unwrap();

    let sg = src.export_subgraph("c-1").unwrap();
    assert_eq!(sg.canonical_id, "c-1");
    assert_eq!(sg.edges.len(), 1);

    let mut prov = Provenance::new(LayerId::new("rt_source").unwrap(), "system", 500);
    prov.promoted_from = Some(LayerId::new("rt_source").unwrap());
    prov.promoted_by = Some("system".to_string());
    prov.transferred_at = Some(600);

    let result = dst
        .import_subgraph(
            &sg,
            &ImportMetadata {
                provenance: Some(prov),
                sync: None,
            },
        )
        .unwrap();
    assert_eq!(result.edges_imported, 1);
    assert!(result.dropped_edges.is_empty());

    assert!(dst.node_by_canonical_id("c-1").unwrap().is_some());

    let qr = dst
        .execute_query("MATCH (a {canonical_id: 'c-1'})-[:RELATED_TO]->(b) RETURN b.canonical_id")
        .unwrap();
    assert_eq!(qr.row_count(), 1);

    // Source is unchanged (copy semantics).
    assert!(src.node_by_canonical_id("c-1").unwrap().is_some());
    assert_eq!(src.node_count().unwrap(), 2);
}

// ── vector_search ──────────────────────────────────────────────

/// Inserts a node with a vector embedding property (GQL lists are not `Value::Vector`).
fn insert_with_vector(l: &SeparateDbLayer, label: &str, canonical_id: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String(canonical_id.into()));
    props.insert("embedding".to_owned(), grafeo::Value::from(embedding));
    l.insert_node(label, props).unwrap();
}

#[test]
fn vector_search_returns_nearest_neighbors() {
    let l = layer("vec_search", 0);

    insert_with_vector(&l, "Doc", "d-1", &[1.0, 0.0, 0.0]);
    insert_with_vector(&l, "Doc", "d-2", &[0.0, 1.0, 0.0]);
    insert_with_vector(&l, "Doc", "d-3", &[0.9, 0.1, 0.0]);

    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 2, None, None)
        .unwrap();

    assert_eq!(hits.len(), 2);
    // Closest to [1,0,0] should be d-1, then d-3.
    assert_eq!(hits[0].canonical_id.as_deref(), Some("d-1"));
    assert_eq!(hits[1].canonical_id.as_deref(), Some("d-3"));
    assert!(
        hits[0].score <= hits[1].score,
        "results should be sorted by distance ascending"
    );
}

#[test]
fn vector_search_excludes_soft_deleted_nodes() {
    let l = layer("vec_retired", 0);

    insert_with_vector(&l, "Doc", "d-a", &[1.0, 0.0, 0.0]);
    insert_with_vector(&l, "Doc", "d-b", &[0.9, 0.1, 0.0]);

    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    l.remove_node("d-a").unwrap();

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 10, None, None)
        .unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].canonical_id.as_deref(), Some("d-b"));
}

#[test]
fn vector_search_returns_at_most_k_results() {
    let l = layer("vec_k_limit", 0);

    for i in 0..5 {
        insert_with_vector(&l, "Doc", &format!("v-{i}"), &[(i + 1) as f32, 0.0, 0.0]);
    }

    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 2, None, None)
        .unwrap();
    assert!(hits.len() <= 2);
}

// ── text_search ────────────────────────────────────────────────

#[test]
fn text_search_returns_bm25_results() {
    let l = layer("text_search", 0);

    l.insert("INSERT (:Article {canonical_id: 'a-1', body: 'the quick brown fox jumps over the lazy dog'})")
        .unwrap();
    l.insert("INSERT (:Article {canonical_id: 'a-2', body: 'a lazy cat sleeps on the mat'})")
        .unwrap();
    l.insert("INSERT (:Article {canonical_id: 'a-3', body: 'the fox and the hound'})")
        .unwrap();

    l.create_text_index("Article", "body").unwrap();

    let hits = l.text_search("Article", "body", "lazy fox", 10).unwrap();

    assert!(!hits.is_empty());
    // All returned hits should have valid canonical IDs.
    for hit in &hits {
        assert!(hit.canonical_id.is_some());
    }
}

#[test]
fn text_search_excludes_soft_deleted_nodes() {
    let l = layer("text_retired", 0);

    l.insert("INSERT (:Article {canonical_id: 'a-del', body: 'unique searchable content here'})")
        .unwrap();
    l.insert("INSERT (:Article {canonical_id: 'a-keep', body: 'other unique searchable content'})")
        .unwrap();

    l.create_text_index("Article", "body").unwrap();

    l.remove_node("a-del").unwrap();

    let hits = l.text_search("Article", "body", "unique searchable", 10).unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(!cids.contains(&"a-del"), "soft-deleted node should be excluded");
}

// ── hybrid_search ──────────────────────────────────────────────

/// Inserts a node with both text and vector properties.
fn insert_with_text_and_vector(l: &SeparateDbLayer, label: &str, canonical_id: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), grafeo::Value::String(canonical_id.into()));
    props.insert("body".to_owned(), grafeo::Value::String(body.into()));
    props.insert("embedding".to_owned(), grafeo::Value::from(embedding));
    l.insert_node(label, props).unwrap();
}

#[test]
fn hybrid_search_combines_text_and_vector() {
    let l = layer("hybrid", 0);

    insert_with_text_and_vector(&l, "Doc", "h-1", "machine learning algorithms", &[1.0, 0.0, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "h-2", "deep learning neural networks", &[0.9, 0.1, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "h-3", "cooking recipes for beginners", &[0.0, 0.0, 1.0]);

    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let hits = l
        .hybrid_search("Doc", "body", "embedding", "learning", &[1.0, 0.0, 0.0], 3, None)
        .unwrap();

    assert!(!hits.is_empty());
    // h-1 and h-2 should rank higher than h-3 (relevant both textually and by vector).
    let top_cids: Vec<_> = hits.iter().take(2).filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        top_cids.contains(&"h-1") || top_cids.contains(&"h-2"),
        "relevant documents should appear in top results"
    );
}

#[test]
fn hybrid_search_excludes_soft_deleted_nodes() {
    let l = layer("hybrid_retired", 0);

    insert_with_text_and_vector(&l, "Doc", "hd-1", "target content", &[1.0, 0.0, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hd-2", "other target content", &[0.9, 0.1, 0.0]);

    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    l.remove_node("hd-1").unwrap();

    let hits = l
        .hybrid_search("Doc", "body", "embedding", "target", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(!cids.contains(&"hd-1"), "soft-deleted node should be excluded");
}

#[test]
fn hybrid_search_with_custom_rrf() {
    let l = layer("hybrid_rrf", 0);

    insert_with_text_and_vector(&l, "Doc", "hr-1", "machine learning algorithms", &[1.0, 0.0, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hr-2", "deep learning neural networks", &[0.9, 0.1, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hr-3", "cooking recipes for beginners", &[0.0, 0.0, 1.0]);

    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let fusion = PerLayerFusion::Rrf { k: 30 };
    let hits = l
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "learning",
            &[1.0, 0.0, 0.0],
            3,
            Some(&fusion),
        )
        .unwrap();

    assert!(!hits.is_empty());
    let top_cids: Vec<_> = hits.iter().take(2).filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        top_cids.contains(&"hr-1") || top_cids.contains(&"hr-2"),
        "relevant documents should appear in top results with custom RRF"
    );
}

#[test]
fn hybrid_search_with_weighted_fusion() {
    let l = layer("hybrid_weighted", 0);

    insert_with_text_and_vector(&l, "Doc", "hw-1", "machine learning algorithms", &[1.0, 0.0, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hw-2", "deep learning neural networks", &[0.9, 0.1, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hw-3", "cooking recipes for beginners", &[0.0, 0.0, 1.0]);

    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let fusion = PerLayerFusion::Weighted {
        text_weight: 0.8,
        vector_weight: 0.2,
    };
    let hits = l
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "learning",
            &[1.0, 0.0, 0.0],
            3,
            Some(&fusion),
        )
        .unwrap();

    assert!(!hits.is_empty());
    let top_cids: Vec<_> = hits.iter().take(2).filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        top_cids.contains(&"hw-1") || top_cids.contains(&"hw-2"),
        "relevant documents should appear in top results with weighted fusion"
    );
}

#[test]
fn hybrid_search_fusion_none_uses_default() {
    let l = layer("hybrid_default", 0);

    insert_with_text_and_vector(&l, "Doc", "hd-1", "machine learning algorithms", &[1.0, 0.0, 0.0]);
    insert_with_text_and_vector(&l, "Doc", "hd-2", "cooking recipes for beginners", &[0.0, 0.0, 1.0]);

    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let hits = l
        .hybrid_search("Doc", "body", "embedding", "learning", &[1.0, 0.0, 0.0], 3, None)
        .unwrap();

    assert!(!hits.is_empty());
    let top_cid = hits[0].canonical_id.as_deref();
    assert_eq!(
        top_cid,
        Some("hd-1"),
        "default fusion should rank relevant document first"
    );
}

// ── index lifecycle ───────────────────────────────────────────

#[test]
fn create_vector_index_succeeds() {
    let l = layer("idx_vec", 0);

    insert_with_vector(&l, "Doc", "iv-1", &[1.0, 0.0, 0.0]);

    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 1, None, None)
        .unwrap();
    assert_eq!(hits.len(), 1);
}

#[test]
fn create_vector_index_is_idempotent() {
    let l = layer("idx_vec_idem", 0);

    insert_with_vector(&l, "Doc", "iv-2", &[1.0, 0.0, 0.0]);

    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();
}

#[test]
fn create_text_index_succeeds() {
    let l = layer("idx_text", 0);

    l.insert("INSERT (:Article {canonical_id: 'it-1', body: 'hello world'})")
        .unwrap();

    l.create_text_index("Article", "body").unwrap();

    let hits = l.text_search("Article", "body", "hello", 1).unwrap();
    assert_eq!(hits.len(), 1);
}

#[test]
fn create_text_index_is_idempotent() {
    let l = layer("idx_text_idem", 0);

    l.insert("INSERT (:Article {canonical_id: 'it-2', body: 'hello world'})")
        .unwrap();

    l.create_text_index("Article", "body").unwrap();
    l.create_text_index("Article", "body").unwrap();
}

#[test]
fn remove_vector_index_drops_existing() {
    let l = layer("idx_vec_drop", 0);

    insert_with_vector(&l, "Doc", "rd-1", &[1.0, 0.0, 0.0]);
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let removed = l.remove_vector_index("Doc", "embedding").unwrap();
    assert!(removed);
}

#[test]
fn remove_vector_index_returns_false_when_missing() {
    let l = layer("idx_vec_drop_miss", 0);

    let removed = l.remove_vector_index("Doc", "embedding").unwrap();
    assert!(!removed);
}

#[test]
fn rebuild_vector_index_preserves_search() {
    let l = layer("idx_vec_rebuild", 0);

    insert_with_vector(&l, "Doc", "rb-1", &[1.0, 0.0, 0.0]);
    insert_with_vector(&l, "Doc", "rb-2", &[0.0, 1.0, 0.0]);
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    l.rebuild_vector_index("Doc", "embedding").unwrap();

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 1, None, None)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].canonical_id.as_deref(), Some("rb-1"));
}

// ── materialization provenance serialization ────────────────────

#[test]
fn import_subgraph_serializes_materialization_provenance() {
    let l = layer("import_mat_prov", 0);

    let sg = Subgraph {
        canonical_id: "mat-p1".to_string(),
        label: "Concept".to_string(),
        properties: {
            let mut m = HashMap::new();
            m.insert("title".to_owned(), grafeo::Value::String("Materialized".into()));
            m
        },
        edges: vec![],
    };

    let mut prov = Provenance::new(LayerId::new("team-foo").unwrap(), "system", 1_000_000);
    prov.transferred_at = Some(2_000_000);
    prov.materialized_from = vec![LayerId::new("alice").unwrap(), LayerId::new("bob").unwrap()];
    prov.materialization_type = Some("consensus".to_string());
    prov.agreeing_layers = vec![LayerId::new("alice").unwrap(), LayerId::new("bob").unwrap()];

    l.import_subgraph(
        &sg,
        &ImportMetadata {
            provenance: Some(prov),
            sync: None,
        },
    )
    .unwrap();

    let exported = l.export_subgraph("mat-p1").unwrap();

    assert_eq!(
        exported.properties.get("_provenance_materialized_from"),
        Some(&grafeo::Value::String("alice,bob".into())),
    );
    assert_eq!(
        exported.properties.get("_provenance_materialization_type"),
        Some(&grafeo::Value::String("consensus".into())),
    );
    assert_eq!(
        exported.properties.get("_provenance_origin_layer"),
        Some(&grafeo::Value::String("team-foo".into())),
    );
    assert_eq!(
        exported.properties.get("_provenance_agreeing_layers"),
        Some(&grafeo::Value::String("alice,bob".into())),
    );
}
