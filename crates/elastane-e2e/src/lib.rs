//! End-to-end test harness for the elastane CLI.
//!
//! Each test stands up a hermetic project under a tempdir-backed `HOME`,
//! invokes the real `elastane` binary via [`assert_cmd`], and asserts on
//! observable CLI output and filesystem state. Subsystem-internal semantics
//! (numeric scores, rank order, fusion weights, extraction-content shape)
//! are out of scope per the e2e scope guard.

use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use elastane_core::StarterTemplate;
use elastane_engine::DatabaseManager;
use insta::Settings;

pub mod wiki_eval;

/// Project slug used by the harness. Stable across all e2e tests so snapshots
/// can hard-code it; uniqueness is provided by the per-test tempdir's `HOME`.
pub const PROJECT_SLUG: &str = "e2e";

/// Cargo package name of the elastane CLI.
pub const CLI_BIN_PKG: &str = "elastane-cli";

/// Name of the binary the CLI package produces.
pub const CLI_BIN_NAME: &str = "elastane";

/// Environment variable naming a prebuilt `test-fakes` binary for the suite.
pub const CLI_BIN_ENV: &str = "ELASTANE_E2E_BIN";

/// Returns the path of the `test-fakes` build of the `elastane` binary.
///
/// When `ELASTANE_E2E_BIN` names an existing file, that file is used. The
/// Makefile points it at a private copy. No test process then rebuilds or
/// re-links the binary while other tests spawn it.
///
/// Otherwise this builds `elastane-cli` with the `test-fakes` feature through
/// `escargot`, once per test process. That build lands in the shared
/// `target/debug/`, where cargo re-links the binary. Concurrent test
/// processes can then see it missing. `assert_cmd::Command::cargo_bin` is not
/// an option. It finds whichever build was written last, with whatever
/// features that build had.
///
/// Exposed for the wiki-eval bench, which drives the same `test-fakes`
/// binary for the ingestion half of the harness. The journey tests use
/// [`Project::cmd`], which wraps this path.
pub fn cli_binary_path() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let prebuilt = std::env::var_os(CLI_BIN_ENV).map(PathBuf::from).filter(|p| p.is_file());
        if let Some(p) = prebuilt {
            return p;
        }
        escargot::CargoBuild::new()
            .package(CLI_BIN_PKG)
            .bin(CLI_BIN_NAME)
            .features("test-fakes")
            .run()
            .expect("build elastane-cli with test-fakes")
            .path()
            .to_path_buf()
    })
    .as_path()
}

/// A bootstrapped elastane project rooted at a tempdir.
///
/// Holds the resolved `HOME` and database directory paths. Drop the owning
/// [`tempfile::TempDir`] last; the [`DatabaseManager`] used during bootstrap
/// is dropped before [`Self`] returns, so its advisory lock is released
/// before any child process runs.
pub struct Project {
    home: PathBuf,
    db_dir: PathBuf,
    slug: String,
}

impl Project {
    /// Create a project under `tempdir`, pre-populating
    /// `<tempdir>/home/.local/share/elastane/dbs/<slug>/` with the `personal`
    /// starter template's tier hierarchy. The `DatabaseManager` is dropped
    /// before this returns so its advisory lock is released.
    ///
    /// The result is a *tiers-only* database — the realistic state of a freshly
    /// `init`-ed project. No writable layer is seeded: the product creates the
    /// principal's own writable layer on the first write, and journeys exercise
    /// that path rather than a pre-baked layer.
    pub fn bootstrap(tempdir: &Path) -> Self {
        Self::bootstrap_with_slug(tempdir, PROJECT_SLUG)
    }

    /// Like [`Self::bootstrap`] but with a caller-supplied slug. Use only
    /// when a journey needs two distinct projects under the same tempdir
    /// (e.g. the sync journey).
    ///
    /// Harness scope guard: bootstrap must not create state the product does
    /// not create on its own. It installs only the tier hierarchy (what `init`
    /// writes); the writable layer is left to be created by the first write
    /// through `DatabaseManager::ensure_writable_layer`. Do not re-introduce a
    /// manual `create_layer` here — doing so masks the create-on-first-write
    /// path the suite exists to cover.
    pub fn bootstrap_with_slug(tempdir: &Path, slug: &str) -> Self {
        let home = tempdir.join("home");
        let db_dir = home.join(".local/share/elastane/dbs").join(slug);
        fs::create_dir_all(&db_dir).expect("create db_dir");

        let template = StarterTemplate::from_name("personal").expect("personal template exists");
        let hierarchy = template.tier_hierarchy();
        let tier_configs = template.tier_config_map();

        let manager =
            DatabaseManager::open_with_registry(&db_dir, hierarchy.clone()).expect("bootstrap project database");
        if let Some(registry) = manager.registry() {
            registry
                .store_hierarchy(&hierarchy, &tier_configs)
                .expect("store tier hierarchy");
        }
        drop(manager);

        Self {
            home,
            db_dir,
            slug: slug.to_owned(),
        }
    }

    /// Handle for a project whose database was created by a real `elastane init`
    /// run (see [`init_cmd`]), rather than by [`Self::bootstrap`]. Computes the
    /// standard `HOME`-relative db directory for `slug` without creating or
    /// seeding anything; the caller is responsible for having run `init` first.
    pub fn existing(home: &Path, slug: &str) -> Self {
        let db_dir = home.join(".local/share/elastane/dbs").join(slug);
        Self {
            home: home.to_path_buf(),
            db_dir,
            slug: slug.to_owned(),
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn db_dir(&self) -> &Path {
        &self.db_dir
    }

    pub fn slug(&self) -> &str {
        &self.slug
    }

    /// Pre-configured `assert_cmd::Command` pointing at the elastane binary
    /// with `HOME` set to this project's tempdir-backed home and any
    /// dev-environment instance/credential env vars cleared. `ELASTANE_USER`
    /// is pinned to `"e2e"` so the actor that keys the writable layer is stable
    /// across runs and machines; the first write creates an identity-tier layer
    /// `user = "e2e"`, and later writes resolve the same layer.
    pub fn cmd(&self) -> Command {
        let mut cmd = Command::new(cli_binary_path());
        cmd.env("HOME", &self.home);
        cmd.env("ELASTANE_USER", "e2e");
        cmd.env_remove("ELASTANE_INSTANCE");
        cmd.env_remove("ELASTANE_API_KEY");
        cmd.env_remove("XDG_CACHE_HOME");
        cmd
    }
}

/// Returns the ids of all layers registered in the database at `db_dir`,
/// sorted for stable assertions.
///
/// Opens the database with [`DatabaseManager::open_existing`], which takes the
/// advisory lock — call this only when the database is quiescent (no running
/// `serve` child holding the lock).
pub fn layer_ids(db_dir: &Path) -> Vec<String> {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let registry = manager.registry().expect("database has a registry");
    let mut ids: Vec<String> = registry
        .list_layers()
        .expect("list layers")
        .into_iter()
        .map(|layer| layer.layer_id.as_str().to_owned())
        .collect();
    ids.sort();
    ids
}

/// Creates a tempdir suitable for [`Project::bootstrap`].
///
/// Picks `/tmp` when writable (macOS default `$TMPDIR` lives under
/// `/var/folders/...` which exceeds the 104-byte sun_path limit on Unix
/// sockets bound at `<db_dir>/.elastane.sock`). Falls back to the system
/// tempdir when `/tmp` is not writable.
pub fn tempdir() -> tempfile::TempDir {
    let short = Path::new("/tmp");
    if short.exists()
        && let Ok(td) = tempfile::Builder::new().prefix("elastane-e2e-").tempdir_in(short)
    {
        return td;
    }
    tempfile::Builder::new()
        .prefix("elastane-e2e-")
        .tempdir()
        .expect("create tempdir")
}

/// Reserves an ephemeral TCP port on `127.0.0.1` and returns it.
///
/// Binds to port `0` so the OS assigns a free port, reads it, then drops the
/// listener. A small window exists before the caller re-binds the port, which
/// is acceptable for hermetic, per-process e2e tests; it avoids hard-coding a
/// port that could collide with a parallel test or a host service.
pub fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("read local addr").port()
}

/// `insta::Settings` pre-loaded with the canonical e2e redaction set.
///
/// Each call returns a fresh settings clone; tests can chain
/// `.add_filter(...)` for per-journey additions before binding the settings
/// with `.bind(|| { ... })`. Path filters are keyed off the project's actual
/// `home`/`db_dir` so snapshots are stable across machines.
pub fn redact_e2e(project: &Project) -> Settings {
    let mut settings = Settings::clone_current();

    let home = project.home().display().to_string();
    let db_dir = project.db_dir().display().to_string();

    settings.add_filter(&regex_escape(&db_dir), "[DB_DIR]");
    settings.add_filter(&regex_escape(&home), "[HOME]");

    // ISO-8601 timestamps with optional fractional seconds and timezone offset.
    settings.add_filter(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
        "[TIMESTAMP]",
    );

    // RFC-4122 UUIDs.
    settings.add_filter(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "[UUID]",
    );

    settings
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Initializes a fixture git repository at `path` with deterministic author
/// and committer identity, pinned `--initial-branch=main`, and no GPG
/// signing. Use [`commit_file`] to add commits.
pub fn git_repo(path: &Path) {
    fs::create_dir_all(path).expect("create git repo dir");
    run_git(path, ["init", "--initial-branch=main", "--quiet"]);
    run_git(path, ["config", "commit.gpgsign", "false"]);
    run_git(path, ["config", "tag.gpgsign", "false"]);
}

/// Adds the `origin` remote to a fixture repo. The URL is never contacted. Ingestion reads it for the repo identity.
pub fn git_add_origin(repo: &Path, url: &str) {
    run_git(repo, ["remote", "add", "origin", url]);
}

/// Removes the `origin` remote from a fixture repo.
pub fn git_remove_origin(repo: &Path) {
    run_git(repo, ["remote", "remove", "origin"]);
}

/// The canonical IDs of the live ingested-doc nodes in one layer, sorted.
///
/// Opens the database with [`DatabaseManager::open_existing`], which takes the advisory lock. Call it only when the
/// database is quiescent, with no running `serve` child.
pub fn live_doc_ids(db_dir: &Path, layer_id: &str) -> Vec<String> {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let stack = manager.build_layer_stack().expect("build layer stack");
    let layer = stack
        .get_layer(layer_id)
        .unwrap_or_else(|| panic!("no layer `{layer_id}`"));
    let mut ids: Vec<String> = layer
        .list_canonical_ids()
        .expect("list canonical ids")
        .into_iter()
        .filter(|id| id.starts_with("ingest:doc:"))
        .collect();
    ids.sort();
    ids
}

/// How many `IngestionRun` nodes one layer holds.
///
/// Call it only when the database is quiescent, as [`live_doc_ids`].
pub fn ingestion_run_count(db_dir: &Path, layer_id: &str) -> usize {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let stack = manager.build_layer_stack().expect("build layer stack");
    let layer = stack
        .get_layer(layer_id)
        .unwrap_or_else(|| panic!("no layer `{layer_id}`"));
    layer
        .list_canonical_ids()
        .expect("list canonical ids")
        .into_iter()
        .filter(|id| id.starts_with("ingest:run:"))
        .count()
}

/// The source listings a layer's registration holds, and the pending runs it still waits on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingState {
    /// The finished listings, oldest first.
    pub heads: Vec<elastane_core::ListingHead>,
    /// The runs that started and did not finish.
    pub pending: Vec<elastane_core::PendingRun>,
}

impl ListingState {
    /// The entries of one finished listing as `(path, tracked)`, sorted.
    pub fn entries(&self, db_dir: &Path, layer_id: &str, run_uuid: &str) -> Vec<(String, Option<bool>)> {
        let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
        let registry = manager.registry().expect("database has a registry");
        let layer = elastane_core::LayerId::new(layer_id).expect("a layer id");
        let mut entries: Vec<(String, Option<bool>)> = registry
            .load_listing_entries(&layer, run_uuid)
            .expect("load the listing entries")
            .into_iter()
            .map(|entry| (entry.path, entry.tracked))
            .collect();
        entries.sort();
        entries
    }
}

/// Reads the listing state of one layer from the registry.
///
/// Call it only when the database is quiescent, as [`live_doc_ids`].
pub fn listing_state(db_dir: &Path, layer_id: &str) -> ListingState {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let registry = manager.registry().expect("database has a registry");
    let layer = elastane_core::LayerId::new(layer_id).expect("a layer id");
    ListingState {
        heads: registry.list_listing_heads(&layer).expect("list the listing heads"),
        pending: registry.list_pending_runs(&layer).expect("list the pending runs"),
    }
}

/// The paths a layer's listings judged absent for one source, as `(scope, path)` sorted.
///
/// Call it only when the database is quiescent, as [`live_doc_ids`].
pub fn absence_paths(db_dir: &Path, layer_id: &str, source: &str) -> Vec<(String, String)> {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let registry = manager.registry().expect("database has a registry");
    let layer = elastane_core::LayerId::new(layer_id).expect("a layer id");
    let mut records: Vec<(String, String)> = registry
        .absence_records(&layer, source)
        .expect("read the absence records")
        .into_iter()
        .map(|record| (record.scope, record.path))
        .collect();
    records.sort();
    records
}

/// One property of a live node, as plain JSON, or `None` when the node lacks it.
///
/// A list becomes an array, a map an object and a null a JSON null, so a test compares the stored shape with `json!`.
/// Call it only when the database is quiescent, as [`live_doc_ids`].
pub fn live_property(db_dir: &Path, layer_id: &str, canonical_id: &str, key: &str) -> Option<serde_json::Value> {
    fn plain(value: &grafeo::Value) -> serde_json::Value {
        match value {
            grafeo::Value::Null => serde_json::Value::Null,
            grafeo::Value::Bool(b) => serde_json::Value::Bool(*b),
            grafeo::Value::Int64(n) => serde_json::json!(n),
            grafeo::Value::String(s) => serde_json::Value::String(s.to_string()),
            grafeo::Value::List(items) => serde_json::Value::Array(items.iter().map(plain).collect()),
            grafeo::Value::Map(map) => {
                serde_json::Value::Object(map.iter().map(|(k, v)| (k.as_str().to_owned(), plain(v))).collect())
            }
            other => panic!("a property of a kind the harness does not read: {other:?}"),
        }
    }
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let stack = manager.build_layer_stack().expect("build layer stack");
    let layer = stack
        .get_layer(layer_id)
        .unwrap_or_else(|| panic!("no layer `{layer_id}`"));
    let subgraph = layer.export_subgraph(canonical_id).expect("export the node");
    subgraph.properties.get(key).map(plain)
}

/// Every `SUPERSEDES` edge in one layer as `(from, to)` canonical IDs, sorted. Retired targets are included, since
/// that is where such an edge points.
///
/// Call it only when the database is quiescent, as [`live_doc_ids`].
pub fn supersedes_edges(db_dir: &Path, layer_id: &str) -> Vec<(String, String)> {
    let manager = DatabaseManager::open_existing(db_dir).expect("open existing database");
    let stack = manager.build_layer_stack().expect("build layer stack");
    let layer = stack
        .get_layer(layer_id)
        .unwrap_or_else(|| panic!("no layer `{layer_id}`"));
    let result = layer
        .execute_query("MATCH (a)-[:SUPERSEDES]->(b) RETURN a.canonical_id, b.canonical_id")
        .expect("query SUPERSEDES edges");
    let text = |value: &grafeo::Value| match value {
        grafeo::Value::String(s) => s.to_string(),
        other => panic!("canonical_id is not a string: {other:?}"),
    };
    let mut edges: Vec<(String, String)> = result.rows().iter().map(|row| (text(&row[0]), text(&row[1]))).collect();
    edges.sort();
    edges.dedup();
    edges
}

/// Writes `contents` to `<repo>/<name>`, stages it, and creates a commit
/// with `message`. Pins author/committer identity and timestamps via the
/// `GIT_AUTHOR_*` / `GIT_COMMITTER_*` env vars so user-global config and
/// system-clock drift cannot destabilize fixtures.
pub fn commit_file(repo: &Path, name: &str, contents: &str, message: &str) {
    let target = repo.join(name);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).expect("create commit-file parent dir");
    }
    fs::write(&target, contents).expect("write commit-file contents");

    run_git(repo, ["add", name]);
    run_git_with_identity(repo, ["commit", "--quiet", "-m", message]);
}

/// Runs any git command in `repo` with the fixture author and committer identity, and fails the test when git does.
/// Use it for what [`commit_file`] does not cover: removing and moving files, branches, merges and worktrees.
pub fn git(repo: &Path, args: &[&str]) {
    run_git_with_identity(repo, args.iter().copied());
}

fn run_git<I, S>(repo: &Path, args: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = StdCommand::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git failed in {}: {}",
        repo.display(),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn run_git_with_identity<I, S>(repo: &Path, args: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = StdCommand::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Elastane Test")
        .env("GIT_AUTHOR_EMAIL", "test@elastane.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00+00:00")
        .env("GIT_COMMITTER_NAME", "Elastane Test")
        .env("GIT_COMMITTER_EMAIL", "test@elastane.invalid")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00+00:00")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git failed in {}: {}",
        repo.display(),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Writes a small directory tree under `root` from the given
/// `(relative_path, contents)` pairs, creating parent directories as needed.
/// Used as a fixture for `ingest docs`.
pub fn doc_tree(root: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(root).expect("create doc-tree root");
    for (rel, contents) in files {
        let target = root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create doc-tree parent dir");
        }
        let mut handle = fs::File::create(&target).expect("create doc-tree file");
        handle.write_all(contents.as_bytes()).expect("write doc-tree contents");
    }
}

/// Recursively copies the directory tree at `src` into `dst`, creating `dst`
/// and any intermediate directories. Used to obtain a mutable working copy of a
/// read-only fixture corpus so a test can edit it (e.g. removing a section) and
/// re-ingest without touching the committed fixtures.
pub fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create copy-dir destination");
    for entry in fs::read_dir(src).expect("read copy-dir source") {
        let entry = entry.expect("read copy-dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("stat copy-dir entry").is_dir() {
            copy_dir_all(&from, &to);
        } else {
            fs::copy(&from, &to).expect("copy fixture file");
        }
    }
}

/// A running `elastane serve` child for journeys that drive the server
/// lifecycle directly. Spawns either a Unix-socket data plane ([`Self::spawn`],
/// used by SIGTERM and first-write journeys) or a TCP data plane
/// ([`Self::spawn_http`], used by the remote-ingest mode-parity journey).
///
/// Other journeys talk to the server via `--instance local://<slug>`, which
/// auto-launches a server process via the production `transport::launch_server`
/// path; those tests use [`shutdown_auto_launched`] for cleanup instead of
/// owning a [`ServeChild`] directly.
pub struct ServeChild {
    child: Child,
    sock_path: PathBuf,
    /// `Some(addr)` for a TCP data plane (`--bind <addr>`); `None` for the
    /// Unix-socket data plane. Drives which endpoint readiness polling targets.
    bind_addr: Option<String>,
    stderr_collector: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl ServeChild {
    /// Spawns `elastane serve --db-dir <project.db_dir()> --socket --insecure`
    /// with the project's `HOME` and a piped stderr drained by a background
    /// thread (the kernel pipe would otherwise block the child once full).
    pub fn spawn(project: &Project) -> Self {
        Self::spawn_inner(project, &["--socket", "--insecure"], None)
    }

    /// Spawns `elastane serve --db-dir <project.db_dir()> --bind <bind>
    /// --insecure`, exposing a TCP data plane reachable at `http://<bind>`. Use
    /// [`Self::base_url`] for the `--instance` value and [`free_tcp_port`] to
    /// pick a non-conflicting `bind` like `127.0.0.1:<port>`.
    pub fn spawn_http(project: &Project, bind: &str) -> Self {
        Self::spawn_inner(project, &["--bind", bind, "--insecure"], Some(bind.to_owned()))
    }

    /// Shared spawn body: pins `HOME`/`ELASTANE_USER`, clears dev-env vars,
    /// appends `serve_args` after `serve --db-dir <db_dir>`, and drains stderr
    /// on a background thread.
    fn spawn_inner(project: &Project, serve_args: &[&str], bind_addr: Option<String>) -> Self {
        let mut cmd = StdCommand::new(cli_binary_path());
        cmd.env("HOME", project.home());
        // Pin the server-side actor so a no-session first write creates a
        // deterministic `user = "e2e"` layer, matching the client convention in
        // [`Project::cmd`].
        cmd.env("ELASTANE_USER", "e2e");
        cmd.env_remove("ELASTANE_INSTANCE");
        cmd.env_remove("ELASTANE_API_KEY");
        cmd.env_remove("XDG_CACHE_HOME");
        cmd.args(["serve", "--db-dir"]).arg(project.db_dir()).args(serve_args);
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn elastane serve");
        let sock_path = project.db_dir().join(".elastane.sock");

        let stderr_collector = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_thread = child.stderr.take().map(|mut stderr| {
            let collector = std::sync::Arc::clone(&stderr_collector);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut g) = collector.lock() {
                                g.extend_from_slice(&buf[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
        });

        Self {
            child,
            sock_path,
            bind_addr,
            stderr_collector,
            stderr_thread,
        }
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// The `http://<bind>` base URL for a TCP server spawned via
    /// [`Self::spawn_http`]. Panics if this child runs on a Unix socket.
    pub fn base_url(&self) -> String {
        let bind = self
            .bind_addr
            .as_ref()
            .expect("base_url called on a socket-mode ServeChild");
        format!("http://{bind}")
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Polls the data-plane endpoint (TCP for [`Self::spawn_http`], Unix socket
    /// otherwise) via blocking `connect` every 25 ms up to `timeout`
    /// (default 5 s). Returns `Ok(())` on first successful connect.
    pub fn wait_until_ready(&self) -> std::io::Result<()> {
        self.wait_until_ready_with_timeout(Duration::from_secs(5))
    }

    pub fn wait_until_ready_with_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.is_ready() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let endpoint = match &self.bind_addr {
                    Some(addr) => addr.clone(),
                    None => self.sock_path.display().to_string(),
                };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("serve did not become ready at {endpoint}"),
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn is_ready(&self) -> bool {
        match &self.bind_addr {
            Some(addr) => TcpStream::connect(addr).is_ok(),
            None => self.sock_path.exists() && UnixStream::connect(&self.sock_path).is_ok(),
        }
    }

    /// Sends `SIGTERM` to the child via `libc::kill`. No `nix` dep needed.
    pub fn send_sigterm(&self) -> std::io::Result<()> {
        let rc = unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        if rc != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Polls `try_wait` until the child exits or `timeout` elapses. On exit,
    /// joins the stderr drain thread so [`Self::stderr_buffer`] reflects the
    /// final state, and returns the exit status.
    pub fn wait_with_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        };
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        status
    }

    /// Returns a snapshot of the captured stderr bytes. Safe to call any
    /// time; the drain thread runs concurrently with the child.
    pub fn stderr_buffer(&self) -> Vec<u8> {
        self.stderr_collector.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for ServeChild {
    fn drop(&mut self) {
        // Best-effort: SIGTERM, brief wait, SIGKILL on timeout.
        let _ = self.send_sigterm();
        if self.wait_with_timeout(Duration::from_secs(1)).is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Pre-configured `assert_cmd::Command` invoking `elastane init` with
/// `--project-dir <project_dir> --json` and stdin pre-filled to accept the
/// two interactive prompts (slug, instance) at their defaults.
///
/// `home` and `project_dir` must already exist. This helper does NOT call
/// [`Project::bootstrap`]: journey #1 exists to verify that `init` itself
/// creates the project database, so it must run against an empty `HOME`.
pub fn init_cmd(home: &Path, project_dir: &Path) -> Command {
    let mut cmd = Command::new(cli_binary_path());
    cmd.env("HOME", home);
    cmd.env_remove("ELASTANE_INSTANCE");
    cmd.env_remove("ELASTANE_API_KEY");
    cmd.env_remove("XDG_CACHE_HOME");
    cmd.args(["init", "--project-dir"]).arg(project_dir).arg("--json");
    cmd.write_stdin("\n\n");
    cmd
}

/// `insta::Settings` pre-loaded with the canonical e2e redaction set tuned
/// for journey #1, where no [`Project`] exists yet (journey #1 verifies
/// `init` itself creates the project database). The `home` and
/// `project_dir` paths are filtered to stable placeholders.
pub fn redact_e2e_init(home: &Path, project_dir: &Path) -> Settings {
    let mut settings = Settings::clone_current();
    settings.add_filter(&regex_escape(&project_dir.display().to_string()), "[PROJECT_DIR]");
    settings.add_filter(&regex_escape(&home.display().to_string()), "[HOME]");
    settings.add_filter(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
        "[TIMESTAMP]",
    );
    settings.add_filter(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "[UUID]",
    );
    settings
}

/// Sends `SIGTERM` to any `elastane serve` child that the production
/// `transport::launch_server` path may have spawned for a project, identified
/// by matching `serve --socket --db-dir <project.db_dir>` in the process
/// command line. Best-effort: failures are logged to stderr but never panic.
///
/// Tests that connect via `--instance local://<slug>` should call this before
/// the tempdir backing the project goes out of scope so the auto-launched
/// server (which detaches its process group) does not survive the test.
pub fn shutdown_auto_launched(project: &Project) {
    let needle = format!("--db-dir {}", project.db_dir().display());
    let output = StdCommand::new("pgrep").args(["-f", &needle]).output();
    let pids: Vec<i32> = match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<i32>().ok())
            .collect(),
        _ => return,
    };
    for pid in pids {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    // Brief poll so the OS can reap before tempdir cleanup runs.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && project.db_dir().join(".elastane.sock").exists() {
        thread::sleep(Duration::from_millis(50));
    }
}
