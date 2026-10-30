//! Shared plumbing for the page-write tests: the statements one page write makes, a fixture page,
//! database opens, and the child-process pattern that stops a process with no drop running.
//!
//! The statement text mirrors `SeparateDbLayer`. Its primitives open a fresh session per call, so
//! they cannot run inside one transaction. [`Stmts`] takes the session as a parameter instead, and
//! one body serves both shapes: a fresh session per statement (many commits) or one shared session
//! (one transaction). `one_transaction_carries_every_read_and_write_of_a_page_write` compares the
//! final graph with one built through the real layer primitives. It guards the outcome of the
//! mirrored statements, for the small fixture only. It does not guard the page service's own
//! statement order or its lineage edge properties.
//!
//! Databases open with Grafeo directly, with `elastane_core::open_database`'s vector pin, because
//! that helper takes no durability setting and the tests need to choose one. That helper's refusal
//! over leftover `vectors_*.bin` spill files is private, so these opens do not apply it. The test
//! directories never hold spill files.

#![allow(dead_code, reason = "each test binary uses a different subset of these helpers")]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grafeo::{Config, DurabilityMode, GrafeoDB, QueryResult, Session, Value};
use grafeo_common::storage::{SectionType, TierOverride};

pub const ROLE_VAR: &str = "ELASTANE_PAGE_TX_ROLE";
pub const DIR_VAR: &str = "ELASTANE_PAGE_TX_DIR";
pub const STEP_VAR: &str = "ELASTANE_PAGE_TX_STEP";
pub const SIGABRT: i32 = 6;
/// The exit code of a child that ran to its end without being stopped.
pub const FINISHED: i32 = 3;

pub const PAGE: &str = "wiki:page:spike";
/// The write time of the first version.
pub const T1: i64 = 1_000;
/// The write time of the second version.
pub const T2: i64 = 2_000;
/// The wall-clock stamp an unchanged section gets. Fixed so two paths can be compared.
pub const NOW: i64 = 3_000;

// ---------------------------------------------------------------------------------------------
// Opens
// ---------------------------------------------------------------------------------------------

pub fn db_path(dir: &Path) -> PathBuf {
    dir.join("layer.grafeo")
}

/// The sidecar log directory of the database in `dir`.
pub fn wal_dir(dir: &Path) -> PathBuf {
    let mut path = db_path(dir).into_os_string();
    path.push(".wal");
    PathBuf::from(path)
}

fn pinned(config: Config, path: &Path) -> Config {
    config
        .with_section_tier(SectionType::VectorStore, TierOverride::ForceRam)
        .with_spill_path(elastane_core::spill_dir_for(path))
}

/// A read-write configuration, as the server opens a layer, with an optional durability mode.
pub fn config(dir: &Path, durability: Option<DurabilityMode>) -> Config {
    let path = db_path(dir);
    let config = pinned(Config::persistent(&path), &path);
    match durability {
        Some(mode) => config.with_wal_durability(mode),
        None => config,
    }
}

pub fn try_open(dir: &Path, durability: Option<DurabilityMode>) -> grafeo::Result<GrafeoDB> {
    GrafeoDB::with_config(config(dir, durability))
}

pub fn open(dir: &Path) -> GrafeoDB {
    try_open(dir, None).expect("open the layer database")
}

pub fn open_with(dir: &Path, durability: DurabilityMode) -> GrafeoDB {
    try_open(dir, Some(durability)).expect("open the layer database")
}

pub fn open_read_only(dir: &Path) -> grafeo::Result<GrafeoDB> {
    let path = db_path(dir);
    GrafeoDB::with_config(pinned(Config::read_only(&path), &path))
}

/// A mode that fsyncs at every commit, so a fault at the sync is reachable.
///
/// Batch only syncs at a commit once a record or time threshold is met. One record makes every
/// commit meet it.
pub fn sync_every_commit() -> DurabilityMode {
    DurabilityMode::batch(std::time::Duration::from_secs(3600), 1)
}

// ---------------------------------------------------------------------------------------------
// Scratch directories and queries
// ---------------------------------------------------------------------------------------------

pub fn scratch_dir(prefix: &str, test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{prefix}_{test}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create the scratch directory");
    dir
}

/// Copies a directory tree, so one crashed state can be opened several ways.
pub fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create the copy");
    for entry in fs::read_dir(from).expect("read the directory").flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy a file");
        }
    }
}

/// Every file under `dir` with its length and a hash of its bytes.
pub fn snapshot(dir: &Path) -> BTreeMap<String, (u64, u64)> {
    use std::hash::{Hash, Hasher};
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, (u64, u64)>) {
        for entry in fs::read_dir(dir).expect("read the directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let bytes = fs::read(&path).expect("read a file");
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                bytes.hash(&mut hasher);
                let name = path.strip_prefix(root).unwrap().display().to_string();
                out.insert(name, (bytes.len() as u64, hasher.finish()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

pub fn count(db: &GrafeoDB, query: &str) -> i64 {
    let result = db.session().execute(query).expect("count query");
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        other => panic!("expected a count, got {other:?}"),
    }
}

pub fn s(text: &str) -> Value {
    Value::String(text.into())
}

// ---------------------------------------------------------------------------------------------
// The fixture page and the statements of a write
// ---------------------------------------------------------------------------------------------

/// The shape of a page and of the write that replaces it.
///
/// The first version holds `unchanged + changed + dropped` live sections. The second keeps the
/// unchanged ones, rewrites the changed ones, retires the dropped ones and creates new ones. Each
/// created section supersedes one dropped section, as a lineage edge.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub unchanged: usize,
    pub changed: usize,
    pub dropped: usize,
    pub created: usize,
    /// Width of each section's embedding. Zero writes none.
    pub dims: usize,
}

impl Spec {
    pub const SMALL: Spec = Spec {
        unchanged: 2,
        changed: 2,
        dropped: 2,
        created: 2,
        dims: 0,
    };

    pub fn first_version_len(&self) -> usize {
        self.unchanged + self.changed + self.dropped
    }
}

pub fn old_id(i: usize) -> String {
    format!("{PAGE}:s{i:04}")
}

pub fn new_id(j: usize) -> String {
    format!("{PAGE}:n{j:04}")
}

fn embedding(seed: usize, dims: usize) -> Value {
    let mut state = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let vector: Vec<f32> = (0..dims)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 2000) as f32 / 1000.0 - 1.0
        })
        .collect();
    Value::Vector(vector.into())
}

fn body(version: u8, id: &str) -> String {
    format!("version {version} of {id} explains one part of the design and why it was chosen. ").repeat(7)
}

/// The properties of one stored section.
pub fn section_props(id: &str, version: u8, at: i64, dims: usize, seed: usize) -> Vec<(&'static str, Value)> {
    let mut props: Vec<(&str, Value)> = vec![
        ("canonical_id", s(id)),
        ("body", s(&body(version, id))),
        ("title", s("Spike page")),
        ("memory_type", s("section")),
        ("inserted_at", Value::Int64(at)),
        ("created_at", Value::Int64(at)),
        ("last_ingested_at", Value::Int64(at)),
    ];
    if dims > 0 {
        props.push(("embedding", embedding(seed, dims)));
    }
    props
}

pub type Params = Vec<(String, Value)>;

pub fn params(pairs: &[(&str, Value)]) -> Params {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
}

/// Runs statements on a fresh session each (many commits) or on one shared session.
pub struct Stmts<'a> {
    db: &'a GrafeoDB,
    shared: Option<&'a Session>,
}

/// One section's stored form, as the page read sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageCopy {
    pub canonical_id: String,
    pub inserted_at: Option<i64>,
    pub retired_at: Option<i64>,
}

/// What a write observed about its own earlier writes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Lineage edges written.
    pub linked: usize,
    /// Created sections that `count_instances` found once, right after their insert.
    pub own_inserts_seen: usize,
    /// Created sections that a fresh session's `count_instances` found, right after their insert.
    /// It is zero inside a transaction and one with many commits.
    pub own_inserts_seen_by_others: usize,
    /// Edge inserts that matched no pair of nodes and wrote nothing.
    pub edges_missed: usize,
}

impl<'a> Stmts<'a> {
    /// Every statement is its own commit, as the layer primitives run.
    pub fn auto_commit(db: &'a GrafeoDB) -> Self {
        Self { db, shared: None }
    }

    /// Every statement runs on `session`, which holds the open transaction.
    pub fn shared(db: &'a GrafeoDB, session: &'a Session) -> Self {
        Self {
            db,
            shared: Some(session),
        }
    }

    pub fn run(&self, query: &str, params: Params) -> grafeo::Result<QueryResult> {
        let map: HashMap<String, Value> = params.into_iter().collect();
        match self.shared {
            Some(session) => session.execute_with_params(query, map),
            None => self.db.session().execute_with_params(query, map),
        }
    }

    /// A statement on a fresh session, whichever shape this is. It reads committed state.
    pub fn run_outside(&self, query: &str, params: Params) -> grafeo::Result<QueryResult> {
        let map: HashMap<String, Value> = params.into_iter().collect();
        self.db.session().execute_with_params(query, map)
    }

    /// The layer scan of a page: every copy in the page's id range.
    pub fn page_copies(&self) -> grafeo::Result<Vec<PageCopy>> {
        let result = self.run(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi \
             RETURN n.canonical_id, n.inserted_at, n.retired_at",
            params(&[("lo", s("wiki:page:")), ("hi", s("wiki:page;"))]),
        )?;
        let at = |value: Option<&Value>| match value {
            Some(Value::Int64(n)) => Some(*n),
            _ => None,
        };
        Ok(result
            .rows()
            .iter()
            .map(|row| PageCopy {
                canonical_id: match &row[0] {
                    Value::String(id) => id.to_string(),
                    other => panic!("a canonical id, got {other:?}"),
                },
                inserted_at: at(row.get(1)),
                retired_at: at(row.get(2)),
            })
            .collect())
    }

    pub fn live_node(&self, id: &str) -> grafeo::Result<bool> {
        let result = self.run(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL RETURN n",
            params(&[("cid", s(id))]),
        )?;
        Ok(!result.is_empty())
    }

    /// The two statements of `export_subgraph`. Returns the number of live edges out of the node.
    pub fn export(&self, id: &str) -> grafeo::Result<usize> {
        let p = params(&[("cid", s(id))]);
        self.run(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL RETURN labels(n), properties(n)",
            p.clone(),
        )?;
        let edges = self.run(
            "MATCH (n {canonical_id: $cid})-[r]->(t) \
             WHERE n.retired_at IS NULL AND t.retired_at IS NULL \
             RETURN t.canonical_id, type(r), properties(r)",
            p,
        )?;
        Ok(edges.rows().len())
    }

    pub fn latest_write_time(&self, id: &str) -> grafeo::Result<Option<i64>> {
        let result = self.run(
            "MATCH (n {canonical_id: $cid}) RETURN n.inserted_at, n.retired_at",
            params(&[("cid", s(id))]),
        )?;
        Ok(result
            .rows()
            .iter()
            .flat_map(|row| row.iter())
            .filter_map(|v| match v {
                Value::Int64(at) => Some(*at),
                _ => None,
            })
            .max())
    }

    pub fn retire(&self, id: &str, at: i64) -> grafeo::Result<()> {
        self.run(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL SET n.retired_at = $retired",
            params(&[("cid", s(id)), ("retired", Value::Int64(at))]),
        )?;
        Ok(())
    }

    pub fn insert(&self, id: &str, version: u8, at: i64, dims: usize, seed: usize) -> grafeo::Result<()> {
        let props = section_props(id, version, at, dims, seed);
        let mut parts = Vec::new();
        let mut p = Vec::new();
        for (i, (key, value)) in props.iter().enumerate() {
            parts.push(format!("`{key}`: $p{i}"));
            p.push((format!("p{i}"), value.clone()));
        }
        self.run(&format!("INSERT (:Memory {{{}}})", parts.join(", ")), p)?;
        Ok(())
    }

    /// Copies of `id` stamped `at`, live or retired.
    pub fn count_instances(&self, id: &str, at: i64) -> grafeo::Result<usize> {
        let result = self.run(
            "MATCH (n {canonical_id: $cid, inserted_at: $at}) RETURN n.canonical_id",
            params(&[("cid", s(id)), ("at", Value::Int64(at))]),
        )?;
        Ok(result.rows().len())
    }

    /// `insert_edge_between_instances`: counts both ends, then inserts. False when an end is missing.
    pub fn link(&self, from: (&str, i64), to: (&str, i64)) -> grafeo::Result<bool> {
        for (id, at) in [from, to] {
            if self.count_instances(id, at)? != 1 {
                return Ok(false);
            }
        }
        self.run(
            "MATCH (a {canonical_id: $from_cid, inserted_at: $from_at}), \
             (b {canonical_id: $to_cid, inserted_at: $to_at}) \
             INSERT (a)-[:SUPERSEDES {method: $m}]->(b)",
            params(&[
                ("from_cid", s(from.0)),
                ("from_at", Value::Int64(from.1)),
                ("to_cid", s(to.0)),
                ("to_at", Value::Int64(to.1)),
                ("m", s("heuristic")),
            ]),
        )?;
        Ok(true)
    }

    pub fn touch(&self, id: &str, now: i64) -> grafeo::Result<()> {
        self.run(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL SET n.last_ingested_at = $now",
            params(&[("cid", s(id)), ("now", Value::Int64(now))]),
        )?;
        Ok(())
    }

    /// Writes the first version of the page. Each section is its own commit.
    pub fn seed(&self, spec: &Spec) -> grafeo::Result<()> {
        for i in 0..spec.first_version_len() {
            self.insert(&old_id(i), 1, T1, spec.dims, i)?;
        }
        Ok(())
    }

    /// Writes the second version, in the order the page commit does: read the page, upsert every
    /// section, retire the absent ones, then write the lineage edges.
    pub fn write_second_version(&self, spec: &Spec) -> grafeo::Result<Observed> {
        let mut seen = Observed::default();
        let before = self.page_copies()?;
        assert_eq!(
            before.iter().filter(|c| c.retired_at.is_none()).count(),
            spec.first_version_len(),
            "the page read sees the first version"
        );
        let changed = spec.unchanged..spec.unchanged + spec.changed;
        let dropped = spec.unchanged + spec.changed..spec.first_version_len();
        for i in 0..spec.unchanged {
            let id = old_id(i);
            assert!(self.live_node(&id)?);
            self.export(&id)?;
            self.touch(&id, NOW)?;
        }
        for i in changed {
            let id = old_id(i);
            assert!(self.live_node(&id)?);
            self.export(&id)?;
            assert!(self.latest_write_time(&id)?.is_some());
            self.retire(&id, T2)?;
            self.insert(&id, 2, T2, spec.dims, 1000 + i)?;
        }
        for j in 0..spec.created {
            let id = new_id(j);
            assert!(!self.live_node(&id)?);
            self.insert(&id, 2, T2, spec.dims, 2000 + j)?;
            if self.count_instances(&id, T2)? == 1 {
                seen.own_inserts_seen += 1;
            }
            let outside = self.run_outside(
                "MATCH (n {canonical_id: $cid, inserted_at: $at}) RETURN n.canonical_id",
                params(&[("cid", s(&id)), ("at", Value::Int64(T2))]),
            )?;
            seen.own_inserts_seen_by_others += outside.rows().len();
        }
        for i in dropped.clone() {
            let id = old_id(i);
            assert!(self.live_node(&id)?);
            self.retire(&id, T2)?;
        }
        for (j, i) in (0..spec.created).zip(dropped) {
            if self.link((&new_id(j), T2), (&old_id(i), T1))? {
                seen.linked += 1;
            } else {
                seen.edges_missed += 1;
            }
        }
        Ok(seen)
    }
}

/// Everything a reader can tell apart about the page, ids and ordering aside.
pub fn digest(db: &GrafeoDB) -> Vec<String> {
    digest_with(|query| db.session().execute(query).expect("read page digest"))
}

pub fn digest_with(query: impl Fn(&str) -> grafeo::QueryResult) -> Vec<String> {
    let mut lines = Vec::new();
    let nodes =
        query("MATCH (n:Memory) RETURN n.canonical_id, n.body, n.inserted_at, n.retired_at, n.last_ingested_at");
    for row in nodes.rows() {
        lines.push(format!("node {row:?}"));
    }
    let edges = query(
        "MATCH (a)-[r:SUPERSEDES]->(b) \
             RETURN a.canonical_id, a.inserted_at, b.canonical_id, b.inserted_at",
    );
    for row in edges.rows() {
        lines.push(format!("edge {row:?}"));
    }
    lines.sort();
    lines
}

/// Which complete version a database holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Version {
    First,
    Second,
    /// Neither. The digest is kept for the failure message.
    Mixed(Vec<String>),
}

/// The digests of the two complete versions, built in memory.
pub struct Versions {
    first: Vec<String>,
    second: Vec<String>,
}

impl Versions {
    pub fn of(spec: &Spec) -> Self {
        let db = GrafeoDB::new_in_memory();
        Stmts::auto_commit(&db).seed(spec).expect("seed");
        let first = digest(&db);
        Stmts::auto_commit(&db).write_second_version(spec).expect("write");
        Self {
            first,
            second: digest(&db),
        }
    }

    pub fn classify(&self, db: &GrafeoDB) -> Version {
        let now = digest(db);
        if now == self.first {
            Version::First
        } else if now == self.second {
            Version::Second
        } else {
            Version::Mixed(now)
        }
    }
}

/// Seeds the first version into a fresh database in `dir` and closes it cleanly.
pub fn seed_dir(dir: &Path, spec: &Spec) {
    let db = open(dir);
    Stmts::auto_commit(&db).seed(spec).expect("seed");
    db.close().expect("close the seeded database");
}

// ---------------------------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------------------------

pub struct Child {
    pub role: String,
    pub dir: PathBuf,
    pub step: u64,
}

/// Returns the role, directory and step when this process is a child, else `None`.
pub fn child_role() -> Option<Child> {
    let role = std::env::var(ROLE_VAR).ok()?;
    let dir = PathBuf::from(std::env::var(DIR_VAR).ok()?);
    let step = std::env::var(STEP_VAR).ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(Child { role, dir, step })
}

/// Re-executes this test binary as a child that runs only `test` under `role`.
pub fn run_child(test: &str, role: &str, dir: &Path, step: u64) -> Output {
    Command::new(std::env::current_exe().expect("the path of this test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads=1", "--include-ignored"])
        .env(ROLE_VAR, role)
        .env(DIR_VAR, dir)
        .env(STEP_VAR, step.to_string())
        .output()
        .expect("spawn the child")
}

pub fn describe(out: &Output) -> String {
    format!(
        "{:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Runs a child that must be stopped by `abort()`, and returns what it observed.
pub fn crash(test: &str, role: &str, dir: &Path, step: u64) -> BTreeMap<String, String> {
    let out = run_child(test, role, dir, step);
    assert_eq!(
        out.status.signal(),
        Some(SIGABRT),
        "child `{role}` step {step} should die by abort, got {}",
        describe(&out)
    );
    read_outcome(dir)
}

/// Runs a child that is stopped by `abort()` or finishes with [`FINISHED`]. `None` means finished.
pub fn crash_or_finish(test: &str, role: &str, dir: &Path, step: u64) -> Option<BTreeMap<String, String>> {
    let out = run_child(test, role, dir, step);
    if out.status.code() == Some(FINISHED) {
        return None;
    }
    assert_eq!(
        out.status.signal(),
        Some(SIGABRT),
        "child `{role}` step {step} should die by abort or finish, got {}",
        describe(&out)
    );
    Some(read_outcome(dir))
}

/// Appends one observation for the parent.
pub fn observe(dir: &Path, key: &str, value: impl std::fmt::Display) {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("outcome"))
        .expect("open the outcome file");
    writeln!(file, "{key}={}", value.to_string().replace('\n', " ")).expect("write the outcome");
}

pub fn read_outcome(dir: &Path) -> BTreeMap<String, String> {
    let text = fs::read_to_string(dir.join("outcome")).unwrap_or_default();
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

pub fn clear_outcome(dir: &Path) {
    let _ = fs::remove_file(dir.join("outcome"));
}

/// Makes a panic stop the process at once, recording where, with no unwinding and so no drop.
///
/// The engine's crash points panic. Unwinding would drop the database and close it cleanly, which
/// is not a crash.
pub fn abort_on_panic(dir: &Path) {
    let dir = dir.to_path_buf();
    std::panic::set_hook(Box::new(move |info| {
        let text = info.to_string();
        let point = text
            .split_once("crash injection at: ")
            .map_or("not a crash point", |(_, rest)| rest.lines().next().unwrap_or(""));
        observe(&dir, "stopped_at", point);
        observe(&dir, "panic", &text);
        std::process::abort();
    }));
}

/// The point an injected failure names, if the text carries one.
pub fn injected_point(text: &str) -> Option<String> {
    let (_, rest) = text.split_once("injected failure at: ")?;
    Some(
        rest.split(|c: char| c.is_whitespace() || c == ')' || c == '"')
            .next()?
            .to_owned(),
    )
}

/// Peak resident memory of this process so far, in bytes.
pub fn peak_rss_bytes() -> u64 {
    // SAFETY: `getrusage` fills a zeroed struct for the calling process.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        usage
    };
    let raw = usage.ru_maxrss as u64;
    // macOS reports bytes, Linux kilobytes.
    if cfg!(target_os = "macos") { raw } else { raw * 1024 }
}
