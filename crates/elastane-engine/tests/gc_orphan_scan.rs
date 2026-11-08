use std::collections::HashMap;
use std::sync::Arc;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::gc::{
    GC_ORPHAN_SCAN_ACTOR, GC_REVIVE_ACTOR, OrphanCandidate, OrphanScanConfig, OrphanScanResult, apply_orphan_marks,
    revive_orphan, revive_orphans, scan_layer_orphans,
};
use elastane_engine::{AuditMode, LayerStack, WRITE_CHUNK_SIZE};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, EntryOperator, OperatorSource, Timeline};

fn layer(name: &str) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(0))
}

/// Builds a single-layer stack with an in-memory timeline attached, mirroring
/// the pattern used in `tests/layer_stack.rs` for timeline-aware mutation
/// tests.
fn stack_with_timeline(layer_name: &str) -> (LayerStack, Arc<Timeline>) {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    let mut stack = LayerStack::with_timeline(AuditMode::AuditOnly, Arc::clone(&timeline));
    stack.add_layer(Box::new(layer(layer_name)));
    (stack, timeline)
}

/// Reads `n.retired_at` for a canonical_id, returning `Some(ms)` if the node
/// has been soft-deleted. The query bypasses the auto-applied
/// `retired_at IS NULL` filter because we want to observe the marker
/// directly.
fn read_retired_at(layer: &dyn Layer, canonical_id: &str) -> Option<i64> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(canonical_id.into()));
    let result = layer
        .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.retired_at", params)
        .unwrap();
    let row = result.rows().first()?;
    match row.first() {
        Some(Value::Int64(ms)) => Some(*ms),
        _ => None,
    }
}

/// Counts live `Memory` nodes with the given canonical_id via the existing
/// `retired_at IS NULL` filter. Soft-marked orphans must be invisible to
/// this default-shape query.
fn count_live(layer: &dyn Layer, canonical_id: &str) -> u64 {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(canonical_id.into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n.canonical_id = $cid \
             RETURN n.canonical_id",
            params,
        )
        .unwrap();
    result.rows().len() as u64
}

/// Insert a Memory node, optionally stamping `last_ingested_at`.
fn insert_doc_node(l: &dyn Layer, canonical_id: &str, last_ingested_at_ms: Option<i64>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    if let Some(ts) = last_ingested_at_ms {
        props.insert("last_ingested_at".to_owned(), Value::Int64(ts));
    }
    l.insert_node("Memory", props).unwrap();
}

#[test]
fn picks_stale_node_against_namespace_high_water_mark() {
    let l = layer("gc_basic");
    // Namespace A: one fresh, one stale.
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", Some(10));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup#deadbeef", Some(20));
    // Namespace B: both at the same timestamp, no candidates.
    insert_doc_node(&l, "ingest:doc:docs:reference.md:install", Some(5));
    insert_doc_node(&l, "ingest:doc:docs:reference.md:upgrade", Some(5));

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.candidates.len(), 1);
    let c = &result.candidates[0];
    assert_eq!(c.canonical_id, "ingest:doc:docs:guide.md:setup");
    assert_eq!(c.namespace_source_dir, "docs");
    assert_eq!(c.namespace_relative_path, "guide.md");
    assert_eq!(c.node_last_ingested_at_ms, 10);
    assert_eq!(c.namespace_high_water_mark_ms, 20);
}

#[test]
fn skips_nodes_without_last_ingested_at() {
    let l = layer("gc_legacy");
    // A node with no `last_ingested_at` does not contribute evidence and is
    // never itself a candidate, even when other nodes in the same namespace
    // have been freshly ingested.
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", None);
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup#deadbeef", Some(50));

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    // Only the second (timestamped) node is considered; it is the only
    // member of its namespace's high-water set and has no peer below it.
    assert!(result.candidates.is_empty());
    assert_eq!(result.ingest_doc_node_count, 1);
}

#[test]
fn excludes_soft_deleted_nodes() {
    let l = layer("gc_retired");
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", Some(10));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:install", Some(20));
    // Retire the older node. Once retired it is invisible to the scanner.
    let removed = l.remove_node("ingest:doc:docs:guide.md:setup").unwrap();
    assert!(removed);

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert!(result.candidates.is_empty());
    assert_eq!(result.ingest_doc_node_count, 1);
    assert_eq!(result.total_live_nodes, 1);
}

#[test]
fn ignores_non_doc_prefix_nodes() {
    let l = layer("gc_non_doc");
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", Some(10));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:install", Some(20));
    // A node whose canonical_id is not a document-ingest ID: it must not be
    // grouped into any document namespace.
    insert_doc_node(&l, "ingest:commit:repo:sha", Some(1));
    insert_doc_node(&l, "manual:fact:42", Some(1));

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.candidates.len(), 1);
    assert_eq!(result.candidates[0].canonical_id, "ingest:doc:docs:guide.md:setup");
    assert_eq!(result.ingest_doc_node_count, 2);
}

#[test]
fn empty_layer_returns_empty_result() {
    let l = layer("gc_empty");

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.total_live_nodes, 0);
    assert_eq!(result.ingest_doc_node_count, 0);
    assert!(result.candidates.is_empty());
    assert_eq!(result.threshold_count_cap, 0);
    assert!(!result.would_exceed_threshold);
}

#[test]
fn threshold_gate_fires_when_candidates_exceed_ten_percent() {
    let l = layer("gc_threshold");
    // Eleven distinct files, each with a stale predecessor and a fresh
    // successor. That makes 11 candidates against 22 live nodes — 50%,
    // well above the 10% default cap of 3.
    for i in 0..11 {
        insert_doc_node(&l, &format!("ingest:doc:docs:f{i}.md:setup"), Some(1));
        insert_doc_node(&l, &format!("ingest:doc:docs:f{i}.md:setup#fresh"), Some(2));
    }

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.total_live_nodes, 22);
    assert_eq!(result.threshold_count_cap, 3); // ceil(22 * 0.10) = 3
    assert_eq!(result.candidates.len(), 11);
    assert!(result.would_exceed_threshold);
}

#[test]
fn threshold_gate_clear_when_candidates_within_cap() {
    let l = layer("gc_threshold_ok");
    // One namespace with one stale node out of 100 live nodes.
    for i in 0..99 {
        insert_doc_node(&l, &format!("ingest:doc:docs:f{i}.md:setup"), Some(10));
    }
    // Plus a single stale+fresh pair.
    insert_doc_node(&l, "ingest:doc:docs:drift.md:setup", Some(1));
    insert_doc_node(&l, "ingest:doc:docs:drift.md:setup#fresh", Some(2));

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.total_live_nodes, 101);
    assert_eq!(result.threshold_count_cap, 11); // ceil(101 * 0.10) = 11
    assert_eq!(result.candidates.len(), 1);
    assert!(!result.would_exceed_threshold);
}

#[test]
fn tolerance_window_suppresses_candidates_within_window() {
    let l = layer("gc_tolerance");
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", Some(95));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup#fresh", Some(100));

    // Zero-tolerance default: the older node is stale.
    let strict = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();
    assert_eq!(strict.candidates.len(), 1);

    // Generous tolerance: 95 + 10 = 105 >= 100, so the older node is not stale.
    let lenient = scan_layer_orphans(
        &l,
        &OrphanScanConfig {
            tolerance_ms: 10,
            threshold_fraction: 0.10,
            ..OrphanScanConfig::default()
        },
    )
    .unwrap();
    assert!(lenient.candidates.is_empty());
}

#[test]
fn apply_orphan_marks_sets_retired_at_with_gc_actor() {
    let (mut stack, timeline) = stack_with_timeline("gc_mark");
    let l = stack.get_layer("gc_mark").unwrap();

    let stale_cid = "ingest:doc:docs:guide.md:setup";
    let fresh_cid = "ingest:doc:docs:guide.md:setup#fresh";
    insert_doc_node(l, stale_cid, Some(10));
    insert_doc_node(l, fresh_cid, Some(20));

    let scan = scan_layer_orphans(l, &OrphanScanConfig::default()).unwrap();
    assert_eq!(scan.candidates.len(), 1);

    let mark = apply_orphan_marks(&mut stack, &scan).unwrap();
    assert_eq!(mark.marked, 1);
    assert_eq!(mark.already_retired, 0);
    assert_eq!(mark.layer_id.as_str(), "gc_mark");

    let l = stack.get_layer("gc_mark").unwrap();
    assert!(
        read_retired_at(l, stale_cid).is_some(),
        "stale node must have retired_at stamped"
    );
    assert!(
        read_retired_at(l, fresh_cid).is_none(),
        "fresh node must not be touched"
    );

    let entries = timeline.query_entity(stale_cid).unwrap();
    assert_eq!(entries.len(), 1, "exactly one timeline entry for the marked node");
    assert_eq!(entries[0].action, ChangeAction::Delete);
    assert_eq!(entries[0].actor, GC_ORPHAN_SCAN_ACTOR);
    assert!(entries[0].audit_only, "a GC mark is audit-only");
    assert!(
        timeline
            .query_layer_after_entry_id(&LayerId::new("gc_mark").unwrap(), 0)
            .unwrap()
            .is_empty(),
        "the change feed never serves a GC mark"
    );
    assert_eq!(entries[0].entity_id, stale_cid);

    assert!(
        timeline.query_entity(fresh_cid).unwrap().is_empty(),
        "fresh node must have no timeline entry"
    );
}

/// Catches a pass that marks every node in one transaction, and an entry that does not name who ran the pass. It
/// cannot show how long a chunk takes. The drain bench does.
#[test]
fn a_large_mark_commits_in_bounded_chunks_and_every_entry_names_the_operator() {
    let (mut stack, timeline) = stack_with_timeline("gc_chunks");
    stack.set_operator(Some(EntryOperator {
        identity: "ops@example.com".into(),
        source: OperatorSource::Authenticated,
    }));
    let total = WRITE_CHUNK_SIZE + 1;
    let ids: Vec<String> = (0..total).map(|i| format!("ingest:doc:docs:f{i}.md:setup")).collect();
    let l = stack.get_layer("gc_chunks").unwrap();
    for id in &ids {
        insert_doc_node(l, id, Some(10));
    }
    let scan = OrphanScanResult {
        layer_id: LayerId::new("gc_chunks").unwrap(),
        total_live_nodes: total as u64,
        ingest_doc_node_count: total as u64,
        candidates: ids
            .iter()
            .map(|id| OrphanCandidate {
                canonical_id: id.clone(),
                namespace_source_dir: "docs".to_owned(),
                namespace_relative_path: "x.md".to_owned(),
                node_last_ingested_at_ms: 10,
                namespace_high_water_mark_ms: 20,
            })
            .collect(),
        threshold_count_cap: total as u64,
        would_exceed_threshold: false,
        presence_candidates: Vec::new(),
        presence_page_count: 0,
        presence_refusals: Vec::new(),
    };

    let mark = apply_orphan_marks(&mut stack, &scan).unwrap();

    assert_eq!(mark.marked, total as u64);
    let entries = timeline
        .query_actor(GC_ORPHAN_SCAN_ACTOR, std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(entries.len(), total);
    assert!(entries.iter().all(|e| e.audit_only));
    assert!(entries.iter().all(|e| {
        e.operator
            .as_ref()
            .is_some_and(|o| o.identity == "ops@example.com" && o.source == OperatorSource::Authenticated)
    }));
    let l = stack.get_layer("gc_chunks").unwrap();
    let times = l
        .execute_query("MATCH (n:Memory) RETURN n.retired_at")
        .unwrap()
        .rows()
        .iter()
        .map(|row| row[0].clone())
        .collect::<Vec<_>>();
    let distinct: std::collections::BTreeSet<String> = times.iter().map(|t| format!("{t:?}")).collect();
    assert_eq!(distinct.len(), 2, "one write time per chunk");
    assert_eq!(elastane_engine::pending_outbox_count(l).unwrap(), 0);
}

/// Catches a batch revive that commits all or nothing, or one that fails without saying how far it got.
#[test]
fn a_batch_revive_commits_in_chunks_and_a_failed_chunk_stops_the_pass() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive_batch");
    let l = stack.get_layer("gc_revive_batch").unwrap();
    let mut ids: Vec<String> = (0..WRITE_CHUNK_SIZE)
        .map(|i| format!("ingest:doc:docs:f{i}.md:setup"))
        .collect();
    for id in &ids {
        insert_doc_node(l, id, Some(10));
        assert!(l.remove_node(id).unwrap());
    }
    // The last ID has a live copy beside its retired one, which refuses a revive.
    let blocked = "ingest:doc:docs:blocked.md:setup".to_owned();
    insert_doc_node(l, &blocked, Some(10));
    assert!(l.remove_node(&blocked).unwrap());
    insert_doc_node(l, &blocked, Some(10));
    ids.push(blocked);

    let error = revive_orphans(&mut stack, "gc_revive_batch", &ids).unwrap_err();

    assert!(error.to_string().contains("500 of 501 items committed"), "{error}");
    let revived = timeline.query_actor(GC_REVIVE_ACTOR, std::time::UNIX_EPOCH).unwrap();
    assert_eq!(revived.len(), WRITE_CHUNK_SIZE, "the first chunk stays committed");
    assert!(revived.iter().all(|e| e.audit_only));

    let outcomes = revive_orphans(&mut stack, "gc_revive_batch", &ids[..WRITE_CHUNK_SIZE]).unwrap();
    assert!(
        outcomes.iter().all(|revived| !revived),
        "a second pass finds nothing retired"
    );
}

#[test]
fn default_queries_hide_marked_orphans() {
    let (mut stack, _timeline) = stack_with_timeline("gc_filter");
    let l = stack.get_layer("gc_filter").unwrap();

    let stale_cid = "ingest:doc:docs:guide.md:setup";
    let fresh_cid = "ingest:doc:docs:guide.md:setup#fresh";
    insert_doc_node(l, stale_cid, Some(10));
    insert_doc_node(l, fresh_cid, Some(20));

    let scan = scan_layer_orphans(l, &OrphanScanConfig::default()).unwrap();
    apply_orphan_marks(&mut stack, &scan).unwrap();
    let l = stack.get_layer("gc_filter").unwrap();

    // The existing `retired_at IS NULL` filter — same expression as every
    // federation / ranking / consensus query — must now hide the marked
    // orphan. No new filter site is introduced by the GC pass.
    assert_eq!(count_live(l, stale_cid), 0);
    assert_eq!(count_live(l, fresh_cid), 1);

    // The Layer trait's default-shape lookup must also miss the marked node.
    assert!(l.node_by_canonical_id(stale_cid).unwrap().is_none());
    assert!(l.node_by_canonical_id(fresh_cid).unwrap().is_some());
}

#[test]
fn apply_orphan_marks_records_no_timeline_entry_for_already_retired_node() {
    let (mut stack, timeline) = stack_with_timeline("gc_idempotent");
    let l = stack.get_layer("gc_idempotent").unwrap();

    let stale_cid = "ingest:doc:docs:guide.md:setup";
    let fresh_cid = "ingest:doc:docs:guide.md:setup#fresh";
    insert_doc_node(l, stale_cid, Some(10));
    insert_doc_node(l, fresh_cid, Some(20));

    // Pre-retire the stale node, simulating a prior pass or an out-of-band
    // user delete.
    assert!(l.remove_node(stale_cid).unwrap());

    // A live scan would now find no candidates because retired nodes are
    // filtered out. Construct an `OrphanScanResult` by hand to exercise the
    // `already_retired` accounting branch when `LayerStack::remove_node`
    // returns `false`.
    let scan = OrphanScanResult {
        layer_id: LayerId::new("gc_idempotent").unwrap(),
        total_live_nodes: 1,
        ingest_doc_node_count: 1,
        candidates: vec![OrphanCandidate {
            canonical_id: stale_cid.to_owned(),
            namespace_source_dir: "docs".to_owned(),
            namespace_relative_path: "guide.md".to_owned(),
            node_last_ingested_at_ms: 10,
            namespace_high_water_mark_ms: 20,
        }],
        threshold_count_cap: 1,
        would_exceed_threshold: false,
        presence_candidates: Vec::new(),
        presence_page_count: 0,
        presence_refusals: Vec::new(),
    };

    let mark = apply_orphan_marks(&mut stack, &scan).unwrap();
    assert_eq!(mark.marked, 0);
    assert_eq!(mark.already_retired, 1);

    // The earlier direct `Layer::remove_node` call bypasses the stack and
    // therefore does not record a timeline entry; the gc pass must not have
    // added one either.
    assert!(
        timeline.query_entity(stale_cid).unwrap().is_empty(),
        "no-op gc call must not append a Delete entry"
    );
}

#[test]
fn apply_orphan_marks_is_noop_when_candidates_empty() {
    let (mut stack, timeline) = stack_with_timeline("gc_empty_apply");
    let l = stack.get_layer("gc_empty_apply").unwrap();

    let scan = scan_layer_orphans(l, &OrphanScanConfig::default()).unwrap();
    assert!(scan.candidates.is_empty());

    let mark = apply_orphan_marks(&mut stack, &scan).unwrap();
    assert_eq!(mark.marked, 0);
    assert_eq!(mark.already_retired, 0);
    assert_eq!(mark.layer_id.as_str(), "gc_empty_apply");

    // Nothing was marked, so the timeline must be empty.
    let entries = timeline
        .query_layer(&LayerId::new("gc_empty_apply").unwrap(), std::time::UNIX_EPOCH)
        .unwrap();
    assert!(entries.is_empty(), "no candidates → no timeline activity");
}

#[test]
fn unretire_node_clears_retired_at_and_returns_true_once() {
    let l = layer("gc_unretire");
    let cid = "ingest:doc:docs:guide.md:setup";
    insert_doc_node(&l, cid, Some(10));

    assert!(l.remove_node(cid).unwrap());
    assert!(read_retired_at(&l, cid).is_some());

    let first = l.unretire_node(cid).unwrap();
    assert!(first, "first unretire on a retired node must return true");
    assert!(
        read_retired_at(&l, cid).is_none(),
        "retired_at must be cleared after unretire"
    );
    assert!(
        l.node_by_canonical_id(cid).unwrap().is_some(),
        "default-shape lookup must see the revived node"
    );

    let second = l.unretire_node(cid).unwrap();
    assert!(!second, "second unretire is a no-op");
}

#[test]
fn unretire_node_returns_false_for_never_retired_node() {
    let l = layer("gc_unretire_never");
    let cid = "ingest:doc:docs:guide.md:setup";
    insert_doc_node(&l, cid, Some(10));

    let result = l.unretire_node(cid).unwrap();
    assert!(!result, "unretiring a node that was never retired is a no-op");
}

#[test]
fn unretire_node_returns_false_for_missing_node() {
    let l = layer("gc_unretire_missing");
    let result = l.unretire_node("nonexistent:cid").unwrap();
    assert!(!result);
}

#[test]
fn revive_orphan_records_update_timeline_entry_with_revive_actor() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive");
    let l = stack.get_layer("gc_revive").unwrap();

    let stale_cid = "ingest:doc:docs:guide.md:setup";
    let fresh_cid = "ingest:doc:docs:guide.md:setup#fresh";
    insert_doc_node(l, stale_cid, Some(10));
    insert_doc_node(l, fresh_cid, Some(20));

    let scan = scan_layer_orphans(l, &OrphanScanConfig::default()).unwrap();
    apply_orphan_marks(&mut stack, &scan).unwrap();

    let revived = revive_orphan(&mut stack, "gc_revive", stale_cid).unwrap();
    let l = stack.get_layer("gc_revive").unwrap();
    assert!(revived, "first revive on a soft-marked node must return true");
    assert!(
        read_retired_at(l, stale_cid).is_none(),
        "retired_at must be cleared after revive"
    );

    let entries = timeline.query_entity(stale_cid).unwrap();
    assert_eq!(
        entries.len(),
        2,
        "timeline must carry the original mark and the revive (Update)"
    );
    let revive_entry = entries
        .iter()
        .find(|e| e.actor == GC_REVIVE_ACTOR)
        .expect("exactly one timeline entry must carry GC_REVIVE_ACTOR after revive_orphan");
    assert_eq!(revive_entry.action, ChangeAction::Update);
}

/// Writes `bodies` in turn through the stack's upsert, so each one retires the copy before it. Each version is its own
/// transaction.
fn upsert_versions(stack: &mut LayerStack, layer_id: &str, canonical_id: &str, bodies: &[&str]) {
    for (i, body) in bodies.iter().enumerate() {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String((*body).into()));
        // Distinct write times keep the copies' retire times apart.
        let at = 1_000 * (i as i64 + 1);
        let write = stack.begin_write(layer_id).unwrap();
        write
            .upsert_node_at(layer_id, "Memory", props, &[], "test", Some(at))
            .unwrap();
        write.finish().unwrap();
    }
}

/// Retires the live copy of `canonical_id` in its own transaction.
fn remove_in_transaction(stack: &mut LayerStack, layer_id: &str, canonical_id: &str) -> bool {
    let write = stack.begin_write(layer_id).unwrap();
    let removed = write.remove_node(layer_id, canonical_id, "test").unwrap();
    write.finish().unwrap();
    removed
}

#[test]
fn revive_orphan_restores_one_copy_after_several_edits() {
    let (mut stack, _timeline) = stack_with_timeline("gc_revive_edits");
    let cid = "ingest:doc:docs:guide.md:setup";
    upsert_versions(&mut stack, "gc_revive_edits", cid, &["v1", "v2", "v3"]);
    assert!(remove_in_transaction(&mut stack, "gc_revive_edits", cid));

    assert!(revive_orphan(&mut stack, "gc_revive_edits", cid).unwrap());

    let l = stack.get_layer("gc_revive_edits").unwrap();
    assert_eq!(count_live(l, cid), 1, "one live copy, not three");
    let result = l
        .execute_query("MATCH (n:Memory {canonical_id: 'ingest:doc:docs:guide.md:setup'}) WHERE n.retired_at IS NULL RETURN n.body")
        .unwrap();
    assert_eq!(
        result.rows()[0][0],
        Value::String("v3".into()),
        "the newest copy returns"
    );
}

#[test]
fn revive_orphan_refuses_when_a_live_copy_exists() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive_live");
    let cid = "ingest:doc:docs:guide.md:setup";
    upsert_versions(&mut stack, "gc_revive_live", cid, &["v1", "v2"]);
    let entries_before = timeline.query_entity(cid).unwrap().len();

    let err = revive_orphan(&mut stack, "gc_revive_live", cid).unwrap_err();

    assert!(
        matches!(
            &err,
            elastane_engine::Error::Core(elastane_core::Error::ReviveBlockedByLiveCopy { canonical_id })
                if canonical_id == cid
        ),
        "{err:?}"
    );
    assert_eq!(
        timeline.query_entity(cid).unwrap().len(),
        entries_before,
        "a refusal records nothing"
    );
}

#[test]
fn revive_orphan_refuses_a_tie_on_the_newest_retire_time() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive_tie");
    let l = stack.get_layer("gc_revive_tie").unwrap();
    let cid = "ingest:doc:docs:guide.md:setup";
    // Legacy copies: every retired copy carries the one time the old retire stamped on all of them.
    for body in ["v1", "v2"] {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        props.insert("retired_at".to_owned(), Value::Int64(500));
        l.insert_node("Memory", props).unwrap();
    }

    let err = revive_orphan(&mut stack, "gc_revive_tie", cid).unwrap_err();
    let l = stack.get_layer("gc_revive_tie").unwrap();

    assert!(
        matches!(
            &err,
            elastane_engine::Error::Core(elastane_core::Error::ReviveTiedRetiredCopies {
                retired_at: 500,
                copies: 2,
                ..
            })
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("tie"), "the message names the tie: {err}");
    assert_eq!(count_live(l, cid), 0);
    assert!(timeline.query_entity(cid).unwrap().is_empty());
}

#[test]
fn revive_orphan_refuses_a_wiki_page_section_and_names_the_page_restore() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive_wiki");
    let l = stack.get_layer("gc_revive_wiki").unwrap();
    let cid = "wiki:page:notes:intro";
    insert_doc_node(l, cid, Some(10));
    assert!(remove_in_transaction(&mut stack, "gc_revive_wiki", cid));
    let entries_before = timeline.query_entity(cid).unwrap().len();

    let err = revive_orphan(&mut stack, "gc_revive_wiki", cid).unwrap_err();
    let l = stack.get_layer("gc_revive_wiki").unwrap();

    assert!(
        matches!(
            &err,
            elastane_engine::Error::PageOwnedOperation {
                operation: "revive",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("page_restore"), "{err}");
    assert_eq!(count_live(l, cid), 0, "nothing came back");
    assert_eq!(timeline.query_entity(cid).unwrap().len(), entries_before);
}

#[test]
fn the_orphan_scan_skips_wiki_page_sections() {
    let l = layer("gc_wiki_skip");
    // The page tools retire what a new version drops, so a stale `last_ingested_at` is not an orphan sign here.
    insert_doc_node(&l, "wiki:page:notes:intro", Some(10));
    insert_doc_node(&l, "wiki:page:notes:setup", Some(20));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:setup", Some(10));
    insert_doc_node(&l, "ingest:doc:docs:guide.md:install", Some(20));

    let result = scan_layer_orphans(&l, &OrphanScanConfig::default()).unwrap();

    assert_eq!(result.ingest_doc_node_count, 2, "only the ingested document is counted");
    let ids: Vec<&str> = result.candidates.iter().map(|c| c.canonical_id.as_str()).collect();
    assert_eq!(ids, vec!["ingest:doc:docs:guide.md:setup"]);
}

#[test]
fn revive_orphan_is_noop_on_never_retired_node() {
    let (mut stack, timeline) = stack_with_timeline("gc_revive_noop");
    let l = stack.get_layer("gc_revive_noop").unwrap();

    let cid = "ingest:doc:docs:guide.md:setup";
    insert_doc_node(l, cid, Some(10));

    let revived = revive_orphan(&mut stack, "gc_revive_noop", cid).unwrap();
    assert!(!revived);
    assert!(
        timeline.query_entity(cid).unwrap().is_empty(),
        "no-op revive must not append a timeline entry"
    );
}
