//! The presence check: pages that their source's listings judged absent.

use std::collections::{BTreeMap, HashMap};

use grafeo::Value;

use elastane_core::{
    CompletionInputs, GitInputs, GitLineage, Layer, LayerId, LayerRegistry, ListingEntryRow, ListingHead,
    TierHierarchy, TierName,
};
use elastane_engine::DatabaseManager;
use elastane_engine::gc::{
    OrphanScanConfig, OrphanScanResult, PresenceInputs, PresenceRefusalReason, scan_layer_orphans,
};

const CORPUS: &str = "@corpus/wiki";

fn hierarchy() -> TierHierarchy {
    TierHierarchy::new(
        ["shared", "user"]
            .into_iter()
            .map(|name| TierName::new(name).unwrap())
            .collect(),
    )
    .unwrap()
}

fn layer_id() -> LayerId {
    LayerId::new("alice").unwrap()
}

fn manager(dir: &std::path::Path) -> DatabaseManager {
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    manager
        .create_layer(
            &layer_id(),
            "alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
    manager
}

/// Inserts one chunk. `inserted_at` is the stamp the copy takes.
fn chunk(layer: &dyn Layer, canonical_id: &str, source: Option<&str>, path: Option<&str>, inserted_at: i64) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("last_ingested_at".to_owned(), Value::Int64(inserted_at));
    if let Some(source) = source {
        props.insert("_coord_source".to_owned(), Value::String(source.into()));
    }
    if let Some(path) = path {
        props.insert("_coord_path".to_owned(), Value::String(path.into()));
    }
    layer.insert_node_at("Memory", props, Some(inserted_at)).unwrap();
}

/// A chunk of the corpus page at `path`, with the section named `anchor`.
fn corpus_chunk(layer: &dyn Layer, path: &str, anchor: &str, inserted_at: i64) {
    chunk(
        layer,
        &format!("ingest:doc:{CORPUS}:{path}:{anchor}"),
        Some(CORPUS),
        Some(path),
        inserted_at,
    );
}

fn head(run: &str, source: &str, scope: &str, revision: Option<&str>, entries: u64) -> ListingHead {
    ListingHead {
        run_uuid: run.to_string(),
        principal: "p".to_string(),
        kind: "doc".to_string(),
        source: source.to_string(),
        scope: scope.to_string(),
        revision: revision.map(str::to_string),
        base_url: None,
        pages: 1,
        entries,
        started_at_ms: 0,
        completed_at_ms: 0,
        extra: serde_json::Map::new(),
    }
}

fn rows(paths: &[&str], tracked: Option<bool>) -> Vec<ListingEntryRow> {
    paths
        .iter()
        .map(|path| ListingEntryRow {
            path: (*path).to_string(),
            tracked,
        })
        .collect()
}

/// Stores a finished listing whose run started at `started`.
fn complete(registry: &LayerRegistry, run: &str, scope: &str, paths: &[&str], started: i64) {
    let layer = layer_id();
    registry.start_pending_run(&layer, run, "p", started).unwrap();
    registry
        .store_listing_page(&layer, run, "p", 0, &rows(paths, None))
        .unwrap();
    registry
        .complete_listing(&layer, head(run, CORPUS, scope, None, paths.len() as u64), started + 1)
        .unwrap();
}

fn scan(manager: &DatabaseManager, force_sources: &[String]) -> OrphanScanResult {
    let stack = manager.build_layer_stack().unwrap();
    let layer = stack.get_layer("alice").unwrap();
    let presence = PresenceInputs::load(manager.registry().unwrap(), &layer_id(), force_sources).unwrap();
    scan_layer_orphans(
        layer,
        &OrphanScanConfig {
            presence,
            ..OrphanScanConfig::default()
        },
    )
    .unwrap()
}

fn flagged_paths(scan: &OrphanScanResult) -> Vec<String> {
    let mut paths: Vec<String> = scan.presence_candidates.iter().map(|c| c.path.clone()).collect();
    paths.sort();
    paths.dedup();
    paths
}

/// A corpus with two pages, then a second listing that drops one. Returns the manager.
fn corpus_with_one_deletion(dir: &std::path::Path) -> DatabaseManager {
    let manager = manager(dir);
    let registry = manager.registry().unwrap();
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "a.md", "intro", 50);
        corpus_chunk(layer, "a.md", "usage", 50);
        corpus_chunk(layer, "b.md", "intro", 50);
    }
    complete(registry, "r1", "", &["a.md", "b.md"], 100);
    complete(registry, "r2", "", &["b.md"], 200);
    manager
}

#[test]
fn flags_every_chunk_of_a_page_its_source_listing_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());

    let result = scan(&manager, &[]);

    assert_eq!(flagged_paths(&result), vec!["a.md".to_string()]);
    assert_eq!(result.presence_page_count, 1);
    assert_eq!(result.presence_candidates.len(), 2, "the page goes as a unit");
    assert!(result.presence_refusals.is_empty());
    assert!(result.candidates.is_empty(), "the high-water scan sees nothing");
    assert!(result.presence_candidates.iter().all(|c| c.source == CORPUS));
    assert!(
        result
            .presence_candidates
            .iter()
            .all(|c| c.judged_run_started_at_ms == 200)
    );
}

/// Whether the copy of `canonical_id` is retired.
fn is_retired(manager: &DatabaseManager, canonical_id: &str) -> bool {
    let stack = manager.build_layer_stack().unwrap();
    let layer = stack.get_layer("alice").unwrap();
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(canonical_id.into()));
    let result = layer
        .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.retired_at", params)
        .unwrap();
    matches!(result.rows().first().and_then(|r| r.first()), Some(Value::Int64(_)))
}

#[test]
fn a_page_is_retired_whole_when_the_layer_cap_holds_back_its_high_water_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        // A newer section of the same page lifts the page's high-water mark over its two older sections.
        corpus_chunk(layer, "a.md", "newer", 60);
    }
    let mut result = scan(&manager, &[]);
    assert_eq!(
        result.candidates.len(),
        2,
        "the older sections are high-water candidates"
    );

    // The layer cap refuses the high-water candidates. The page was judged deleted, and goes whole.
    result.candidates.clear();
    let mut stack = manager.build_audit_only_layer_stack().unwrap();
    elastane_engine::gc::apply_orphan_marks(&mut stack, &result).unwrap();

    for anchor in ["intro", "usage", "newer"] {
        assert!(
            is_retired(&manager, &format!("ingest:doc:{CORPUS}:a.md:{anchor}")),
            "{anchor} stayed live while the rest of its page went"
        );
    }
    assert!(!is_retired(&manager, &format!("ingest:doc:{CORPUS}:b.md:intro")));
}

#[test]
fn a_chunk_flagged_by_both_passes_is_marked_once() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "a.md", "newer", 60);
    }
    let result = scan(&manager, &[]);
    let mut stack = manager.build_audit_only_layer_stack().unwrap();

    let mark = elastane_engine::gc::apply_orphan_marks(&mut stack, &result).unwrap();

    assert_eq!((mark.marked, mark.already_retired), (3, 0));
}

#[test]
fn a_page_written_after_the_judging_run_started_is_spared() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        // One section of the page was re-written while the listing was being taken.
        corpus_chunk(layer, "a.md", "new-section", 250);
    }

    let result = scan(&manager, &[]);

    assert!(result.presence_candidates.is_empty());
}

#[test]
fn a_chunk_stamped_exactly_at_the_run_start_is_spared() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "a.md", "edge", 200);
    }

    assert!(scan(&manager, &[]).presence_candidates.is_empty());
}

#[test]
fn a_page_sent_again_unchanged_after_the_judging_run_started_is_spared() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        // An unchanged re-send keeps `inserted_at` and moves only `last_ingested_at`.
        layer
            .execute_query("MATCH (n:Memory) WHERE n._coord_path = 'a.md' SET n.last_ingested_at = 250")
            .unwrap();
    }

    assert!(scan(&manager, &[]).presence_candidates.is_empty());
}

#[test]
fn a_chunk_without_coordinates_keeps_its_page_live() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        // A section written before coordinates shipped.
        chunk(layer, &format!("ingest:doc:{CORPUS}:a.md:legacy"), None, None, 10);
    }

    assert!(
        scan(&manager, &[]).presence_candidates.is_empty(),
        "a page is never retired in part"
    );
}

/// Catches a presence scan that groups a commit by its source key. A commit has no page key, so it must never become
/// a page the listings judged absent, nor make a refusal, even when its source names a listed one.
#[test]
fn a_commit_carrying_a_source_never_enters_the_presence_scan() {
    let dir = tempfile::tempdir().unwrap();
    let manager = corpus_with_one_deletion(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        let mut props = HashMap::new();
        props.insert(
            "canonical_id".to_owned(),
            Value::String(format!("ingest:commit:{CORPUS}:{}", "0".repeat(40)).into()),
        );
        props.insert("_coord_source".to_owned(), Value::String(CORPUS.into()));
        props.insert("last_ingested_at".to_owned(), Value::Int64(10));
        layer.insert_node_at("Memory", props, Some(10)).unwrap();
    }

    let result = scan(&manager, &[]);

    assert_eq!(flagged_paths(&result), vec!["a.md".to_string()]);
    assert_eq!(result.presence_page_count, 1);
    assert_eq!(result.presence_candidates.len(), 2, "only the dropped page's chunks");
    assert!(result.presence_refusals.is_empty());
    assert!(result.candidates.is_empty());
}

#[test]
fn a_synced_copy_is_never_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "b.md", "intro", 50);
        let mut props = HashMap::new();
        props.insert(
            "canonical_id".to_owned(),
            Value::String(format!("ingest:doc:{CORPUS}:a.md:intro").into()),
        );
        props.insert("_coord_source".to_owned(), Value::String(CORPUS.into()));
        props.insert("_coord_path".to_owned(), Value::String("a.md".into()));
        props.insert(
            "_provenance_sync_source_instance".to_owned(),
            Value::String("other".into()),
        );
        layer.insert_node_at("Memory", props, Some(50)).unwrap();
    }
    complete(registry, "r1", "", &["a.md", "b.md"], 100);
    complete(registry, "r2", "", &["b.md"], 200);

    assert!(scan(&manager, &[]).presence_candidates.is_empty());
}

#[test]
fn a_page_with_no_absence_record_is_never_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "a.md", "intro", 50);
        corpus_chunk(layer, "b.md", "intro", 50);
    }
    complete(registry, "r1", "", &["b.md"], 100);

    assert!(scan(&manager, &[]).presence_candidates.is_empty());
}

#[test]
fn a_newer_listing_of_a_nested_scope_that_lists_the_page_protects_it() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "docs/a.md", "intro", 50);
        corpus_chunk(layer, "b.md", "intro", 50);
    }
    complete(registry, "r1", "", &["docs/a.md", "b.md"], 100);
    // A listing of `docs` that started later finishes before the root listing that started between them.
    complete(registry, "r3", "docs", &["docs/a.md"], 300);
    complete(registry, "r2", "", &["b.md"], 200);

    let result = scan(&manager, &[]);

    assert!(
        result.presence_candidates.is_empty(),
        "presence on any covering scope wins: {result:?}"
    );
}

#[test]
fn the_same_history_without_the_nested_listing_flags_the_page() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "docs/a.md", "intro", 50);
        corpus_chunk(layer, "b.md", "intro", 50);
    }
    complete(registry, "r1", "", &["docs/a.md", "b.md"], 100);
    complete(registry, "r2", "", &["b.md"], 200);

    assert_eq!(flagged_paths(&scan(&manager, &[])), vec!["docs/a.md".to_string()]);
}

#[test]
fn a_source_past_its_cap_is_refused_and_force_source_overrides_it() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    let paths = ["a.md", "b.md", "c.md", "d.md"];
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        for path in paths {
            corpus_chunk(layer, path, "intro", 50);
        }
    }
    complete(registry, "r1", "", &paths, 100);
    // The second listing keeps none of them, so four of four live pages are gone. The cap of a source this small is 3.
    complete(registry, "r2", "", &["other.md"], 200);

    let refused = scan(&manager, &[]);

    assert!(refused.presence_candidates.is_empty());
    assert_eq!(refused.presence_refusals.len(), 1);
    let refusal = &refused.presence_refusals[0];
    assert_eq!(refusal.source, CORPUS);
    assert_eq!(refusal.reason, PresenceRefusalReason::OverCap);
    assert_eq!((refusal.live_pages, refusal.cap), (4, 3));
    assert_eq!(refusal.paths.len(), 4);
    assert!(
        refusal.message("alice").contains(&format!("--force-source '{CORPUS}'")),
        "the refusal prints the exact argument: {}",
        refusal.message("alice")
    );

    let forced = scan(&manager, &[CORPUS.to_string()]);

    assert_eq!(forced.presence_page_count, 4);
    assert!(forced.presence_refusals.is_empty());
}

#[test]
fn a_force_for_another_source_does_not_override() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    let paths = ["a.md", "b.md", "c.md", "d.md"];
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        for path in paths {
            corpus_chunk(layer, path, "intro", 50);
        }
    }
    complete(registry, "r1", "", &paths, 100);
    complete(registry, "r2", "", &["other.md"], 200);

    let result = scan(&manager, &["@corpus/elsewhere".to_string()]);

    assert!(result.presence_candidates.is_empty());
    assert_eq!(result.presence_refusals.len(), 1);
}

#[test]
fn a_full_protecting_set_refuses_flagging_and_names_the_drop_command() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    let registry = manager.registry().unwrap();
    let source = "@repo/github.com/org/web";
    let layer = layer_id();
    let sha = |n: u32| format!("{n:040x}");
    let lineage = |branch: &str| GitLineage {
        remote: "github.com/org/web".to_string(),
        branch: branch.to_string(),
    };
    {
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        for path in ["a.md", "keep.md"] {
            chunk(
                l,
                &format!("ingest:doc:{source}:{path}:intro"),
                Some(source),
                Some(path),
                50,
            );
        }
    }
    let finish = |run: &str, branch: &str, revision: String, ancestors: Vec<String>, paths: &[&str], started: i64| {
        registry.start_pending_run(&layer, run, "p", started).unwrap();
        registry
            .store_listing_page(&layer, run, "p", 0, &rows(paths, Some(true)))
            .unwrap();
        registry
            .complete_listing_with(
                &layer,
                head(run, source, "", Some(&revision), paths.len() as u64),
                started + 1,
                &CompletionInputs {
                    git: Some(GitInputs {
                        lineage: lineage(branch),
                        ancestors,
                        closeouts: Vec::new(),
                    }),
                    default_branch: None,
                },
            )
            .unwrap();
    };
    // `main` tracked `a.md`, then deleted it. Its first listing is released by the second.
    finish("m0", "main", sha(1), Vec::new(), &["a.md", "keep.md"], 100);
    finish("m1", "main", sha(2), vec![sha(1)], &["keep.md"], 200);
    assert_eq!(flagged_paths(&scan(&manager, &[])), vec!["a.md".to_string()]);

    // Sixteen other branches each hold a protecting listing, so the root scope holds seventeen.
    for n in 0..16u32 {
        finish(
            &format!("o{n}"),
            &format!("branch-{n}"),
            sha(100 + n),
            Vec::new(),
            &["keep.md"],
            300 + i64::from(n),
        );
    }

    let result = scan(&manager, &[source.to_string()]);

    assert!(
        result.presence_candidates.is_empty(),
        "a force does not lift a full set"
    );
    assert_eq!(result.presence_refusals.len(), 1);
    let refusal = &result.presence_refusals[0];
    assert!(matches!(refusal.reason, PresenceRefusalReason::FullSet { .. }));
    assert_eq!(refusal.source, source);
    assert!(!refusal.forceable());
    assert!(
        refusal.message("alice").contains("db gc listings drop"),
        "{}",
        refusal.message("alice")
    );
}

#[test]
fn the_check_is_off_without_listing_state() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path());
    {
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("alice").unwrap();
        corpus_chunk(layer, "a.md", "intro", 50);
    }
    let stack = manager.build_layer_stack().unwrap();
    let result = scan_layer_orphans(stack.get_layer("alice").unwrap(), &OrphanScanConfig::default()).unwrap();
    assert!(result.presence_candidates.is_empty() && result.presence_refusals.is_empty());
}
