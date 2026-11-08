//! Faults exercise the service's real statements, not a second copy of its GQL.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use elastane_core::testing::{Boundary, with_observer};
use elastane_core::{Database, FenceGroup, LayerId};
use elastane_engine::{AuditMode, DatabaseManager};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, Timeline};
use grafeo::{Config, DurabilityMode};
use grafeo_common::storage::{SectionType, TierOverride};
use grafeo_common::testing::crash::{disable_crash, enable_crash_at, with_failure_at};

use super::*;

const LAYER: &str = "alice";
const SLUG: &str = "atomic";
const OLD: &str = "# Atomic\n\nStable root.\n\n## Kept\n\nunchangedneedle stays exactly as it is.\n\n## Changed\n\noldneedle documents the earlier content.\n\n## Moving\n\nThe moving section preserves this exact paragraph for successor detection.\n";
const NEW: &str = "# Atomic\n\nStable root.\n\n## Kept\n\nunchangedneedle stays exactly as it is.\n\n## Changed\n\nnewneedle documents the replacement content.\n\n## Moved\n\nThe moving section preserves this exact paragraph for successor detection.\n";
const CHILD_FILTER: &str = "page_write_service::fault_tests::page_fault_child";
const DIR_ENV: &str = "ELASTANE_PAGE_FAULT_DIRECTORY";
const TOOL_ENV: &str = "ELASTANE_PAGE_FAULT_TOOL";
const STEP_ENV: &str = "ELASTANE_PAGE_FAULT_STEP";
const ROLE_ENV: &str = "ELASTANE_PAGE_FAULT_ROLE";

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
enum Tool {
    Put,
    Delete,
    Rename,
    Restore,
    Publish,
}

const TOOLS: [Tool; 5] = [Tool::Put, Tool::Delete, Tool::Rename, Tool::Restore, Tool::Publish];

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Delete => "delete",
            Self::Rename => "rename",
            Self::Restore => "restore",
            Self::Publish => "publish",
        }
    }
}

struct Embedder;

#[async_trait]
impl EmbeddingProvider for Embedder {
    async fn embed(
        &self,
        texts: &[&str],
        _kind: EmbedKind,
        _progress: Option<&elastane_inference::ProgressCallback>,
    ) -> elastane_inference::Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|text| vec![text.len() as f32, 1.0, 0.0, 0.5])
            .collect())
    }

    fn model_id(&self) -> &str {
        "fault-test"
    }

    fn dimensions(&self) -> usize {
        4
    }
}

fn prepare(markdown: &str) -> PreparedPage {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime
        .block_on(prepare_page_put(&PagePutInput {
            slug: SLUG,
            markdown,
            scan: ScanSettings {
                allowlist: &Allowlist::empty(),
                policy: SecretScanPolicy::Reject,
                context_chars: 32,
            },
            embedder: Some(&Embedder),
            embedding_config_id: Some(7),
        }))
        .unwrap()
}

fn config(path: &Path, durability: DurabilityMode) -> Config {
    Config::persistent(path)
        .with_wal_durability(durability)
        .with_section_tier(SectionType::VectorStore, TierOverride::ForceRam)
        .with_spill_path(elastane_core::spill_dir_for(path))
}

fn batch() -> DurabilityMode {
    DurabilityMode::batch(Duration::from_secs(3600), u64::MAX)
}

fn inline_sync() -> DurabilityMode {
    DurabilityMode::batch(Duration::from_secs(3600), 1)
}

struct Fixture {
    stack: LayerStack,
    db: Arc<Database>,
    timeline: Arc<Timeline>,
}

impl Fixture {
    fn open(dir: &Path, durability: DurabilityMode) -> Self {
        let group = Arc::new(FenceGroup::default());
        let db = Arc::new(Database::with_config(config(&dir.join("alice.grafeo"), durability)).unwrap());
        db.attach_fence_group(Arc::clone(&group), false);
        let timeline_db = Arc::new(Database::with_config(config(&dir.join("_timeline.grafeo"), durability)).unwrap());
        timeline_db.attach_fence_group(Arc::clone(&group), true);
        let timeline = Arc::new(Timeline::from_db(timeline_db).unwrap());
        let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
        for (name, database, priority) in [
            (LAYER, Arc::clone(&db), 10),
            (
                "shared",
                Arc::new(Database::with_config(config(&dir.join("shared.grafeo"), durability)).unwrap()),
                0,
            ),
        ] {
            database.attach_fence_group(Arc::clone(&group), false);
            let layer = SeparateDbLayer::from_db(database, LayerId::new(name).unwrap(), Priority::new(priority));
            layer.create_text_index("Memory", "body").unwrap();
            layer.create_vector_index("Memory", "embedding", Some(4), None).unwrap();
            stack.add_layer(Box::new(layer));
        }
        Self { stack, db, timeline }
    }

    fn target(&mut self) -> PageWriteCommitTarget<'_> {
        PageWriteCommitTarget {
            stack: &mut self.stack,
            layer_id: LAYER,
            actor: "fault-test",
        }
    }

    fn seed(&mut self, tool: Tool) -> Work {
        let first = commit_page_put(&mut self.target(), ABSENT_VERSION, &prepare(OLD)).unwrap();
        let mut work = Work {
            tool,
            expected: first.version.clone(),
            first: first.version,
            page: prepare(NEW),
            scanned: Vec::new(),
            source: String::new(),
        };
        let visible = vec![LAYER.into(), "shared".into()];
        match tool {
            Tool::Restore => {
                work.expected = commit_page_put(&mut self.target(), &work.expected, &work.page)
                    .unwrap()
                    .version;
                work.scanned = plan_page_restore(&self.target().view(), SLUG, &work.first).unwrap();
            }
            Tool::Rename => work.scanned = plan_page_rename(&self.target().view(), SLUG, "renamed").unwrap(),
            Tool::Publish => {
                work.source = commit_page_put(
                    &mut PageWriteCommitTarget {
                        stack: &mut self.stack,
                        layer_id: "shared",
                        actor: "source",
                    },
                    ABSENT_VERSION,
                    &work.page,
                )
                .unwrap()
                .version;
                work.scanned = plan_page_publish(
                    &self.target().view(),
                    &PublishSource {
                        layer_id: "shared",
                        visible: &visible,
                    },
                    SLUG,
                )
                .unwrap();
            }
            Tool::Put | Tool::Delete => {}
        }
        work
    }

    fn execute(&mut self, work: &Work) -> Result<(), PageWriteError> {
        let visible = vec![LAYER.into(), "shared".into()];
        match work.tool {
            Tool::Put => commit_page_put(&mut self.target(), &work.expected, &work.page).map(|_| ()),
            Tool::Delete => commit_page_delete(&mut self.target(), &visible, SLUG, &work.expected).map(|_| ()),
            Tool::Rename => commit_page_rename(
                &mut self.target(),
                &visible,
                SLUG,
                "renamed",
                &work.expected,
                &work.scanned,
            )
            .map(|_| ()),
            Tool::Restore => {
                commit_page_restore(&mut self.target(), SLUG, &work.first, &work.expected, &work.scanned).map(|_| ())
            }
            Tool::Publish => commit_page_publish(
                &mut self.target(),
                &PublishRequest {
                    slug: SLUG,
                    source: PublishSource {
                        layer_id: "shared",
                        visible: &visible,
                    },
                    expected_version: &work.expected,
                    expected_source_version: &work.source,
                },
                &work.scanned,
            )
            .map(|_| ()),
        }
    }
}

#[derive(serde::Serialize)]
struct Work {
    tool: Tool,
    expected: String,
    first: String,
    source: String,
    page: PreparedPage,
    scanned: Vec<PreparedSection>,
}

#[derive(serde::Deserialize)]
struct SavedSection {
    canonical_id: String,
    body: String,
    caller_keys: HashMap<String, Value>,
    embedding: Option<Vec<f32>>,
    embedding_config_id: Option<i64>,
    scan: Option<(String, String)>,
    carry: Option<HashMap<String, Value>>,
    origin: Option<HashMap<String, Value>>,
}

impl SavedSection {
    fn prepared(self) -> PreparedSection {
        assert!(self.scan.is_none(), "fault fixtures contain no secrets");
        PreparedSection {
            canonical_id: self.canonical_id,
            body: self.body,
            caller_keys: self.caller_keys,
            embedding: self.embedding,
            embedding_config_id: self.embedding_config_id,
            scan: None,
            carry: self.carry,
            origin: self.origin,
        }
    }
}

#[derive(serde::Deserialize)]
struct SavedPage {
    slug: String,
    page_key: String,
    title: String,
    sections: Vec<SavedSection>,
    token: String,
}

#[derive(serde::Deserialize)]
struct SavedWork {
    tool: Tool,
    expected: String,
    first: String,
    source: String,
    page: SavedPage,
    scanned: Vec<SavedSection>,
}

impl SavedWork {
    fn prepared(self) -> Work {
        Work {
            tool: self.tool,
            expected: self.expected,
            first: self.first,
            source: self.source,
            page: PreparedPage {
                slug: self.page.slug,
                page_key: self.page.page_key,
                title: self.page.title,
                sections: self.page.sections.into_iter().map(SavedSection::prepared).collect(),
                token: self.page.token,
            },
            scanned: self.scanned.into_iter().map(SavedSection::prepared).collect(),
        }
    }
}

fn crash_seed(tool: Tool, durability: DurabilityMode) -> (tempfile::TempDir, Work, Snapshot) {
    let started = Instant::now();
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::open(dir.path(), durability);
    let work = fixture.seed(tool);
    let before = snapshot(layer(&fixture));
    drop(fixture);
    let encoded = serde_json::to_vec(&work).unwrap();
    let restored: SavedWork = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        serde_json::to_value(restored.prepared()).unwrap(),
        serde_json::to_value(&work).unwrap()
    );
    std::fs::write(dir.path().join("prepared-work.json"), encoded).unwrap();
    eprintln!(
        "{}: prepared immutable seed and scanned work in {:?}",
        tool.name(),
        started.elapsed()
    );
    (dir, work, before)
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    nodes: Vec<(String, String, bool)>,
    edges: Vec<(String, String, String)>,
}

fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.to_string(),
        other => panic!("expected text, got {other:?}"),
    }
}

fn snapshot(layer: &dyn Layer) -> Snapshot {
    let rows = layer
        .execute_query("MATCH (n:Memory) RETURN n.canonical_id, n.body, n.retired_at")
        .unwrap();
    let mut nodes: Vec<_> = rows
        .rows()
        .iter()
        .map(|row| (text(&row[0]), text(&row[1]), !matches!(row[2], Value::Null)))
        .collect();
    nodes.sort();
    let rows = layer
        .execute_query("MATCH (a:Memory)-[r]->(b:Memory) RETURN a.canonical_id, b.canonical_id, type(r)")
        .unwrap();
    let mut edges: Vec<_> = rows
        .rows()
        .iter()
        .map(|row| (text(&row[0]), text(&row[1]), text(&row[2])))
        .collect();
    edges.sort();
    Snapshot { nodes, edges }
}

fn layer(fixture: &Fixture) -> &dyn Layer {
    fixture.stack.get_layer(LAYER).unwrap()
}

fn stamped_nodes(layer: &dyn Layer) -> Vec<Vec<Value>> {
    layer.execute_query(
        "MATCH (n:Memory) RETURN n.canonical_id, n.body, n.inserted_at, n.retired_at, n.last_ingested_at, n.embedding ORDER BY n.canonical_id, n.inserted_at",
    ).unwrap().rows().to_vec()
}

fn event_name(event: &Boundary<'_>) -> Option<String> {
    let database = event.path?.file_name()?.to_str()?;
    let kind = match event.statement {
        Some(query) if query.contains("INSERT ") || query.contains(" SET ") || query.contains(" DELETE ") => {
            if query.contains("_ElastaneOutbox") && query.contains("INSERT ") {
                "outbox.insert"
            } else if query.contains("_ElastaneOutbox") {
                "outbox.delete"
            } else if query.contains("ChangelogEntry") {
                "timeline.insert"
            } else if query.contains("SET n.retired_at") {
                "section.retire"
            } else if query.contains("last_ingested_at =") {
                "section.touch"
            } else if query.contains("SUPERSEDES") {
                "lineage.insert"
            } else {
                "section.insert"
            }
        }
        Some(_) => return None,
        None => "",
    };
    Some(format!("{database}:{}:{kind}", event.point))
}

fn trace(fixture: &mut Fixture, work: &Work) -> Vec<String> {
    let source_before = stamped_nodes(fixture.stack.get_layer("shared").unwrap());
    let events = Rc::new(RefCell::new(Vec::new()));
    let output = Rc::clone(&events);
    with_observer(
        move |event| {
            if let Some(name) = event_name(event) {
                output.borrow_mut().push(name);
            }
            Ok(())
        },
        || fixture.execute(work),
    )
    .unwrap();
    assert_eq!(
        stamped_nodes(fixture.stack.get_layer("shared").unwrap()),
        source_before,
        "page commit changed its read-only source layer"
    );
    Rc::try_unwrap(events).unwrap().into_inner()
}

fn assert_indexes_match_graph(fixture: &Fixture) {
    let layer = layer(fixture);
    for needle in ["oldneedle", "newneedle", "unchangedneedle"] {
        let expected: std::collections::BTreeSet<_> = snapshot(layer)
            .nodes
            .into_iter()
            .filter(|(_, body, retired)| !retired && body.contains(needle))
            .map(|(id, _, _)| id)
            .collect();
        let hits: std::collections::BTreeSet<_> = layer
            .text_search("Memory", "body", needle, 100)
            .unwrap()
            .into_iter()
            .map(|hit| hit.canonical_id.expect("page hit has a canonical ID"))
            .collect();
        assert_eq!(hits, expected, "text index for {needle}");
    }
    for hit in layer
        .vector_search("Memory", "embedding", &[1.0, 1.0, 0.0, 0.5], 100, None, None)
        .unwrap()
    {
        assert!(
            layer
                .node_by_canonical_id(hit.canonical_id.as_deref().unwrap())
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn actual_page_tools_roll_back_at_every_transaction_mutation() {
    for tool in TOOLS {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::open(directory.path(), batch());
        let work = fixture.seed(tool);
        let points = trace(&mut fixture, &work);
        assert!(!points.is_empty(), "{tool:?}");
        if matches!(tool, Tool::Put) {
            for required in [
                "section.retire",
                "section.insert",
                "section.touch",
                "lineage.insert",
                "outbox.insert",
            ] {
                assert!(
                    points.iter().any(|name| name.ends_with(required)),
                    "missing {required}: {points:?}"
                );
            }
        }
        let failures: Vec<_> = points
            .iter()
            .enumerate()
            .filter(|(_, name)| name.starts_with("alice.grafeo:statement.after:") && !name.ends_with("outbox.delete"))
            .map(|(index, _)| index)
            .collect();
        eprintln!(
            "{}: testing {} transactional mutation failures",
            tool.name(),
            failures.len()
        );
        for point in failures {
            let directory = tempfile::tempdir().unwrap();
            let mut fixture = Fixture::open(directory.path(), batch());
            let work = fixture.seed(tool);
            let before = snapshot(layer(&fixture));
            let stamped_before = stamped_nodes(layer(&fixture));
            let vectors_before = fixture.db.vector_index("Memory", "embedding").unwrap().unwrap().len();
            let timeline_before = fixture
                .timeline
                .query_layer_after_entry_id(&LayerId::new(LAYER).unwrap(), 0)
                .unwrap()
                .len();
            let observed = Rc::new(RefCell::new(None));
            let output = Rc::clone(&observed);
            let mut index = 0;
            let result = with_observer(
                move |event| {
                    if let Some(name) = event_name(event) {
                        let current = index;
                        index += 1;
                        if current == point {
                            assert!(event.transaction, "only transactional mutations fail here: {name}");
                            *output.borrow_mut() = Some(name);
                            return Err(grafeo::Error::Internal("injected page statement failure".into()));
                        }
                    }
                    Ok(())
                },
                || fixture.execute(&work),
            );
            assert!(result.is_err(), "{tool:?} point {point}");
            assert_eq!(observed.borrow().as_ref(), Some(&points[point]));
            assert_eq!(snapshot(layer(&fixture)), before, "{tool:?} point {point}");
            assert_eq!(
                stamped_nodes(layer(&fixture)),
                stamped_before,
                "{tool:?} point {point}: stamps and vectors"
            );
            assert_eq!(
                fixture.db.vector_index("Memory", "embedding").unwrap().unwrap().len(),
                vectors_before,
                "{tool:?} point {point}: vector index entries"
            );
            assert_eq!(elastane_engine::pending_outbox_count(layer(&fixture)).unwrap(), 0);
            assert_eq!(
                fixture
                    .timeline
                    .query_layer_after_entry_id(&LayerId::new(LAYER).unwrap(), 0)
                    .unwrap()
                    .len(),
                timeline_before
            );
            assert!(fixture.db.fence_cause().is_none());
            assert_indexes_match_graph(&fixture);
        }
    }
}

fn spawn_child(dir: &Path, tool: Tool, role: &str, point: usize) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD_FILTER, "--nocapture"])
        .env(DIR_ENV, dir)
        .env(TOOL_ENV, tool.name())
        .env(ROLE_ENV, role)
        .env(STEP_ENV, point.to_string())
        .output()
        .unwrap()
}

#[test]
fn page_fault_child() {
    let Ok(dir) = std::env::var(DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let role = std::env::var(ROLE_ENV).unwrap();
    if role == "second-crash" {
        let mut manager = DatabaseManager::open(&dir).unwrap();
        let db = manager.open_layer(&LayerId::new(LAYER).unwrap()).unwrap();
        db.execute("INSERT (:Kept {canonical_id: 'other-write'})").unwrap();
        db.sync_log().unwrap();
        std::process::abort();
    }
    let tool = TOOLS
        .into_iter()
        .find(|tool| tool.name() == std::env::var(TOOL_ENV).unwrap())
        .unwrap();
    let point: usize = std::env::var(STEP_ENV).unwrap().parse().unwrap();
    let mut fixture = Fixture::open(
        &dir,
        if role == "engine-inline-crash" {
            inline_sync()
        } else {
            batch()
        },
    );
    // Preparation is outside the atomic boundary.
    // Reuse its real result rather than recompiling scanner rules in every child.
    let work: SavedWork = serde_json::from_slice(&std::fs::read(dir.join("prepared-work.json")).unwrap()).unwrap();
    let work = work.prepared();
    assert_eq!(work.tool.name(), tool.name());
    if role == "engine-crash" || role == "engine-inline-crash" {
        let observed = dir.clone();
        std::panic::set_hook(Box::new(move |info| {
            let message = info
                .payload()
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| info.payload().downcast_ref::<&str>().copied())
                .unwrap_or("non-string panic");
            std::fs::write(observed.join("crashed-at"), message).unwrap();
            std::process::abort();
        }));
        enable_crash_at(point as u64);
        fixture.execute(&work).unwrap();
        disable_crash();
        std::process::exit(3);
    }
    let mut index = 0;
    with_observer(
        move |event| {
            if let Some(name) = event_name(event) {
                if index == point {
                    std::fs::write(dir.join("crashed-at"), name).unwrap();
                    std::process::abort();
                }
                index += 1;
            }
            Ok(())
        },
        || fixture.execute(&work),
    )
    .unwrap();
    panic!("crash point was not reached");
}

fn recover(dir: &Path) -> (DatabaseManager, Fixture) {
    let mut manager = DatabaseManager::open(dir).unwrap();
    let db = manager.open_layer(&LayerId::new(LAYER).unwrap()).unwrap();
    manager.open_layer(&LayerId::new("shared").unwrap()).unwrap();
    let timeline = manager.timeline().unwrap();
    let mut stack = LayerStack::with_timeline(AuditMode::Audited, Arc::clone(&timeline));
    for (name, priority) in [(LAYER, 10), ("shared", 0)] {
        let database = manager.get_layer(&LayerId::new(name).unwrap()).unwrap();
        let layer = SeparateDbLayer::from_db(database, LayerId::new(name).unwrap(), Priority::new(priority));
        layer.create_text_index("Memory", "body").unwrap();
        layer.create_vector_index("Memory", "embedding", Some(4), None).unwrap();
        stack.add_layer(Box::new(layer));
    }
    manager.drain_page_outboxes().unwrap();
    (manager, Fixture { stack, db, timeline })
}

fn assert_timeline_matches_current(fixture: &Fixture) {
    let mut latest = BTreeMap::new();
    for event in fixture
        .timeline
        .query_layer_after_entry_id(&LayerId::new(LAYER).unwrap(), 0)
        .unwrap()
    {
        latest.insert(event.entity_id.clone(), event);
    }
    // A live section with no audit event at all is a lost event, not a stale one.
    for (id, _, retired) in snapshot(layer(fixture)).nodes {
        if !retired {
            assert!(latest.contains_key(&id), "live section {id} has no audit event");
        }
    }
    for (id, event) in latest {
        let live = layer(fixture).node_by_canonical_id(&id).unwrap().is_some();
        assert_eq!(
            event.action != ChangeAction::Delete,
            live,
            "latest audit event for {id}"
        );
        if live {
            let properties = layer(fixture).export_subgraph(&id).unwrap().properties;
            assert_eq!(
                event.after.as_ref().and_then(|after| after.get("body")),
                Some(&serde_json::to_value(&properties["body"]).unwrap()),
                "latest audit body for {id}",
            );
        }
    }
    assert_eq!(elastane_engine::pending_outbox_count(layer(fixture)).unwrap(), 0);
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn check_recovery(dir: &Path, tool: Tool, name: &str, before: &Snapshot, after: &Snapshot) {
    {
        // Inspect a copy so the original log reaches its second crash without a clean close.
        let copy = tempfile::tempdir().unwrap();
        copy_tree(dir, copy.path());
        let (_manager, fixture) = recover(copy.path());
        let state = snapshot(layer(&fixture));
        assert!(
            state == *before || state == *after,
            "mixed {tool:?} at {name}: {state:?}"
        );
        assert_indexes_match_graph(&fixture);
        assert_timeline_matches_current(&fixture);
    }
    let output = spawn_child(dir, tool, "second-crash", 0);
    assert_eq!(output.status.signal(), Some(6));
    let (_manager, fixture) = recover(dir);
    let state = snapshot(layer(&fixture));
    assert!(
        state == *before || state == *after,
        "mixed after second crash {tool:?} at {name}"
    );
    assert_indexes_match_graph(&fixture);
    assert_timeline_matches_current(&fixture);
}

#[test]
fn actual_page_tools_recover_whole_versions_at_every_commit_and_copy_boundary() {
    for tool in TOOLS {
        let (seed, work, before) = crash_seed(tool, batch());
        let directory = tempfile::tempdir().unwrap();
        copy_tree(seed.path(), directory.path());
        let mut fixture = Fixture::open(directory.path(), batch());
        let points = trace(&mut fixture, &work);
        let after = snapshot(layer(&fixture));
        drop(fixture);
        eprintln!(
            "{}: testing {} crash boundaries, each followed by a second unclean exit",
            tool.name(),
            points.len()
        );
        for (point, name) in points.iter().enumerate() {
            let directory = tempfile::tempdir().unwrap();
            copy_tree(seed.path(), directory.path());
            let output = spawn_child(directory.path(), tool, "first-crash", point);
            assert_eq!(output.status.signal(), Some(6), "{tool:?} {name}: {output:?}");
            assert_eq!(
                std::fs::read_to_string(directory.path().join("crashed-at")).unwrap(),
                *name
            );
            check_recovery(directory.path(), tool, name, &before, &after);
        }
    }
}

#[test]
fn actual_page_write_recovers_across_engine_log_and_commit_crash_points() {
    for (mode, durability, role) in [
        ("batch", batch(), "engine-crash"),
        ("inline", inline_sync(), "engine-inline-crash"),
    ] {
        let (seed, work, before) = crash_seed(Tool::Put, durability);
        let dir = tempfile::tempdir().unwrap();
        copy_tree(seed.path(), dir.path());
        let mut fixture = Fixture::open(dir.path(), durability);
        fixture.execute(&work).unwrap();
        let after = snapshot(layer(&fixture));
        drop(fixture);
        let mut points = std::collections::BTreeSet::new();
        for step in 1..=300 {
            let dir = tempfile::tempdir().unwrap();
            copy_tree(seed.path(), dir.path());
            let output = spawn_child(dir.path(), Tool::Put, role, step);
            if output.status.code() == Some(3) {
                assert!(!points.is_empty(), "engine crash hooks were never reached");
                for required in ["wal:after_frame", "wal:before_sync", "wal:after_sync"] {
                    assert!(
                        points.iter().any(|point: &String| point.ends_with(required)),
                        "missing {required}: {points:?}"
                    );
                }
                if mode == "inline" {
                    assert!(
                        points.iter().any(|point| point.ends_with("commit:before_sync")),
                        "inline commit sync hook missing: {points:?}"
                    );
                }
                eprintln!(
                    "page_put/{mode}: tested {} engine crash occurrences at {} distinct points",
                    step - 1,
                    points.len()
                );
                break;
            }
            assert_eq!(output.status.signal(), Some(6), "{step}: {output:?}");
            let name = std::fs::read_to_string(dir.path().join("crashed-at")).unwrap();
            assert!(
                name.starts_with("crash injection at:"),
                "unexpected child panic: {name}"
            );
            points.insert(name.clone());
            check_recovery(dir.path(), Tool::Put, &name, &before, &after);
            assert!(
                step < 300,
                "{mode} engine crash sweep never reached a completed call: {points:?}"
            );
        }
    }
}

#[test]
fn actual_page_commit_and_sync_report_real_io_failures_and_fence_only_uncertain_outcomes() {
    let mut found = std::collections::BTreeSet::new();
    for (mode, durability) in [("batch", batch()), ("inline", inline_sync())] {
        let mut completed = false;
        for step in 1..=128 {
            let directory = tempfile::tempdir().unwrap();
            let mut fixture = Fixture::open(directory.path(), durability);
            let work = fixture.seed(Tool::Put);
            let before = snapshot(layer(&fixture));
            let result = with_failure_at(step, || fixture.execute(&work));
            let Err(error) = result else {
                completed = true;
                break;
            };
            let message = error.message();
            assert!(message.contains("injected failure"), "{mode} {step}: {message}");
            match error {
                PageWriteError::RolledBack(_) | PageWriteError::Storage(_) => {
                    assert_eq!(snapshot(layer(&fixture)), before);
                    assert!(fixture.db.fence_cause().is_none(), "{message}");
                    assert!(message.contains("nothing was written"));
                    assert_eq!(elastane_engine::pending_outbox_count(layer(&fixture)).unwrap(), 0);
                    assert_indexes_match_graph(&fixture);
                    assert_timeline_matches_current(&fixture);
                    found.insert(format!("{mode}-cut-back"));
                    fixture.execute(&work).unwrap();
                }
                PageWriteError::WrittenNotDurable(_) => {
                    assert!(fixture.db.fence_cause().is_some(), "{message}");
                    assert!(message.contains(&work.page.token));
                    if message.contains("not visible yet") {
                        assert_eq!(snapshot(layer(&fixture)), before);
                        found.insert("inline-fsync".to_string());
                    } else {
                        assert_ne!(snapshot(layer(&fixture)), before);
                        found.insert("postcommit-fsync".to_string());
                    }
                    assert!(matches!(fixture.execute(&work), Err(PageWriteError::Fenced(_))));
                    assert!(
                        fixture
                            .db
                            .execute("INSERT (:Memory {canonical_id: 'refused'})")
                            .is_err()
                    );
                    assert!(
                        fixture
                            .db
                            .backup_full(&directory.path().join("refused-backup"))
                            .is_err()
                    );
                    assert!(
                        fixture
                            .db
                            .backup_incremental(&directory.path().join("refused-incremental"))
                            .is_err()
                    );
                    let refusal = fixture.stack.drain_page_outbox(LAYER).unwrap_err().to_string();
                    assert!(refusal.contains("fenced"), "{refusal}");
                    drop(fixture);
                    let (_manager, mut reopened) = recover(directory.path());
                    assert!(reopened.db.fence_cause().is_none());
                    assert_indexes_match_graph(&reopened);
                    assert_timeline_matches_current(&reopened);
                    let retry = commit_page_put(&mut reopened.target(), &work.expected, &work.page).unwrap();
                    assert_eq!(retry.status, PutStatus::AlreadyApplied);
                }
                PageWriteError::WrittenAuditPending(_) => {
                    assert_ne!(snapshot(layer(&fixture)), before);
                    assert!(elastane_engine::pending_outbox_count(layer(&fixture)).unwrap() > 0);
                    found.insert("audit-pending".to_string());
                }
                other => panic!("unexpected {mode} {step}: {other:?}"),
            }
        }
        assert!(
            completed,
            "{mode} failure sweep never reached an unfailed complete call"
        );
    }
    for outcome in ["batch-cut-back", "inline-fsync", "postcommit-fsync"] {
        assert!(found.contains(outcome), "{outcome} missing from {found:?}");
    }
}

fn is_database(event: &Boundary<'_>, name: &str) -> bool {
    event.path.and_then(Path::file_name).is_some_and(|file| file == name)
}

#[test]
fn a_timeline_sync_failure_after_the_commit_reports_audit_pending_and_fences_everything_until_restart() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::open(directory.path(), batch());
    let work = fixture.seed(Tool::Put);
    let before = snapshot(layer(&fixture));
    let timeline = Arc::clone(&fixture.timeline);
    // A failed sync fences the timeline before it reports. The observer does the same, so the real fence path runs.
    let result = with_observer(
        move |event| {
            if event.point == "sync.before" && is_database(event, "_timeline.grafeo") {
                timeline.db().fence("injected timeline sync failure");
                return Err(grafeo::Error::Internal("injected timeline sync failure".into()));
            }
            Ok(())
        },
        || fixture.execute(&work),
    );
    let Err(PageWriteError::WrittenAuditPending(message)) = result else {
        panic!("expected audit-pending, got {result:?}");
    };
    assert!(message.contains(&work.page.token), "{message}");
    assert!(message.contains("Stop the server and start it again"), "{message}");

    // The write is live and durable. The timeline and every layer refuse writes until a restart.
    assert_ne!(snapshot(layer(&fixture)), before);
    assert!(fixture.timeline.db().fence_cause().is_some());
    assert!(fixture.db.fence_cause().is_some());
    assert!(fixture.stack.get_layer("shared").unwrap().fence_cause().is_some());
    let refused = fixture.execute(&work).unwrap_err();
    assert!(matches!(refused, PageWriteError::Fenced(_)), "{refused:?}");

    // The audit events stay in the outbox, and neither the copier nor a backup moves while fenced.
    let pending = elastane_engine::pending_outbox_count(layer(&fixture)).unwrap();
    assert!(pending > 0);
    let refusal = fixture.stack.drain_page_outbox(LAYER).unwrap_err().to_string();
    assert!(refusal.contains("fenced"), "{refusal}");
    assert!(
        fixture
            .db
            .backup_incremental(&directory.path().join("refused-incremental"))
            .is_err()
    );
    assert_eq!(elastane_engine::pending_outbox_count(layer(&fixture)).unwrap(), pending);

    // A restart opens unfenced and copies each event once.
    drop(fixture);
    let (_manager, mut reopened) = recover(directory.path());
    assert!(reopened.db.fence_cause().is_none());
    assert!(reopened.timeline.db().fence_cause().is_none());
    assert_eq!(elastane_engine::pending_outbox_count(layer(&reopened)).unwrap(), 0);
    let keys: Vec<_> = reopened
        .timeline
        .query_layer_after_entry_id(&LayerId::new(LAYER).unwrap(), 0)
        .unwrap()
        .into_iter()
        .filter_map(|entry| entry.outbox_key)
        .collect();
    let distinct: std::collections::BTreeSet<_> = keys.iter().collect();
    assert_eq!(keys.len(), distinct.len(), "an event was copied twice: {keys:?}");
    assert_timeline_matches_current(&reopened);
    let retry = commit_page_put(&mut reopened.target(), &work.expected, &work.page).unwrap();
    assert_eq!(retry.status, PutStatus::AlreadyApplied);
}

#[test]
fn an_already_applied_retry_syncs_the_layer_before_it_replies() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::open(directory.path(), batch());
    let work = fixture.seed(Tool::Put);
    fixture.execute(&work).unwrap();
    let synced = Rc::new(RefCell::new(false));
    let seen = Rc::clone(&synced);
    // The first reply may have been lost before its sync. The retry must not confirm a write that is not durable.
    let result = with_observer(
        move |event| {
            if event.point == "sync.before" && is_database(event, "alice.grafeo") {
                *seen.borrow_mut() = true;
                return Err(grafeo::Error::Internal("injected layer sync failure".into()));
            }
            Ok(())
        },
        || fixture.execute(&work),
    );
    assert!(*synced.borrow(), "the retry replied without syncing");
    let Err(PageWriteError::WrittenNotDurable(message)) = result else {
        panic!("expected written-not-durable, got {result:?}");
    };
    assert!(message.contains(&work.page.token), "{message}");
}

/// Catches a writer whose follow-on work is skipped when the layer sync fails after the commit. The data has landed,
/// so the follow-on runs and the sync error still comes back. The audit entries are not copied for data that may not
/// be durable, so they stay in the outbox.
#[test]
fn a_layer_sync_failure_after_the_commit_still_runs_the_follow_on_and_reports_the_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::open(directory.path(), batch());
    let followed = Rc::new(RefCell::new(false));
    let ran = Rc::clone(&followed);
    let id = "memory:sync-failure";
    let properties = std::collections::HashMap::from([
        ("canonical_id".to_owned(), grafeo::Value::String(id.into())),
        ("body".to_owned(), grafeo::Value::String("body".into())),
    ]);

    let result = with_observer(
        |event| {
            if event.point == "sync.before" && is_database(event, "alice.grafeo") {
                return Err(grafeo::Error::Internal("injected layer sync failure".into()));
            }
            Ok(())
        },
        || {
            let transaction = fixture.stack.begin_write(LAYER).unwrap();
            transaction.insert_node(LAYER, "Memory", properties, "actor").unwrap();
            transaction.finish_then(|| *ran.borrow_mut() = true)
        },
    );

    assert!(result.is_err(), "the sync failure must come back");
    assert!(*followed.borrow(), "the data landed, so the follow-on work runs");
    assert!(layer(&fixture).node_by_canonical_id(id).unwrap().is_some());
    assert!(elastane_engine::pending_outbox_count(layer(&fixture)).unwrap() > 0);
    assert!(fixture.timeline.query_entity(id).unwrap().is_empty());
}

#[test]
fn an_uninterrupted_page_write_copies_each_event_once_and_adds_no_recovery_entry() {
    for tool in TOOLS {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::open(directory.path(), batch());
        let work = fixture.seed(tool);
        let layer_id = LayerId::new(LAYER).unwrap();
        let last = fixture
            .timeline
            .query_layer_after_entry_id(&layer_id, 0)
            .unwrap()
            .iter()
            .map(|entry| entry.id)
            .max()
            .unwrap_or(0);
        let events = Rc::new(RefCell::new(0usize));
        let counted = Rc::clone(&events);
        with_observer(
            move |event| {
                if event_name(event).as_deref() == Some("alice.grafeo:statement.after:outbox.insert") {
                    *counted.borrow_mut() += 1;
                }
                Ok(())
            },
            || fixture.execute(&work),
        )
        .unwrap();
        let events = *events.borrow();
        let added = fixture.timeline.query_layer_after_entry_id(&layer_id, last).unwrap();
        assert!(events > 0, "{tool:?}");
        assert_eq!(added.len(), events, "{tool:?}: one timeline entry per outbox event");
        assert!(
            added.iter().all(|entry| entry.actor == "fault-test"),
            "{tool:?}: a late-copy entry was added: {added:?}"
        );
    }
}
