//! What a layer database holds after its process dies with no drop running.
//!
//! Grafeo's own crash points are in-process panics. A panic unwinds, the session drop writes an
//! abort marker, and dropping the database checkpoints and removes the write-ahead log. A test built
//! on them never sees a torn log. These tests re-execute this test binary as a child process, and the
//! child calls `abort()`. Nothing is dropped, the way a kill leaves it.
//!
//! Databases are opened with Grafeo directly, not through `elastane_core::open_database`. That is a
//! single `.grafeo` file with a sidecar `.grafeo.wal` directory and the default durability mode, as
//! the server configures it. The elastane open function cleans up after a recovered open, which
//! would hide the defects these tests pin.
//!
//! The ignored tests show known defects in the storage engine. They assert the behavior a database
//! should have, so they fail today. Run them on demand, for example after a Grafeo upgrade:
//! `cargo test -p elastane-layer --test grafeo_wal_crash_recovery -- --include-ignored`

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grafeo::{GrafeoDB, Value};

const ROLE_VAR: &str = "ELASTANE_WAL_CRASH_ROLE";
const DIR_VAR: &str = "ELASTANE_WAL_CRASH_DIR";
const SIGABRT: i32 = 6;
/// The exit code of a child whose work finished before it could be killed.
const FINISHED_EARLY: i32 = 3;
/// Nodes the split-statement tests seed. One `SET` then writes one record per node.
const SEEDED_NODES: usize = 3_000;
/// The child kills itself once the log has grown this far during the statement.
const KILL_AFTER_LOG_BYTES: u64 = 2048;

fn db_path(dir: &Path) -> PathBuf {
    dir.join("crash.grafeo")
}

/// Opens with Grafeo directly, so the engine's own recovery shows.
///
/// `elastane_core::open_database` cleans up after a recovered open and hides the first defect. These
/// tests pin the engine's behavior for a Grafeo upgrade. `wal_recovery_cleanup.rs` covers elastane's.
fn open(dir: &Path) -> GrafeoDB {
    GrafeoDB::with_config(grafeo::Config::persistent(db_path(dir))).expect("open the layer database")
}

/// A fresh directory for one test.
fn scratch_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("wal_crash_{test}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create the scratch directory");
    dir
}

/// The newest log file in the sidecar log directory.
fn active_log(dir: &Path) -> PathBuf {
    let mut wal_dir = db_path(dir).into_os_string();
    wal_dir.push(".wal");
    let mut logs: Vec<PathBuf> = fs::read_dir(PathBuf::from(wal_dir))
        .expect("the sidecar log directory exists")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
        .collect();
    logs.sort();
    logs.pop().expect("the sidecar log directory holds a log file")
}

fn count(db: &GrafeoDB, query: &str) -> i64 {
    let result = db.session().execute(query).expect("count query");
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        other => panic!("expected a count, got {other:?}"),
    }
}

fn insert(session: &grafeo::Session, query: &str) {
    session.execute(query).expect("insert");
}

/// Re-executes this test binary as a child that runs only `test` under `role`.
fn run_child(test: &str, role: &str, dir: &Path) -> Output {
    Command::new(std::env::current_exe().expect("the path of this test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads=1", "--include-ignored"])
        .env(ROLE_VAR, role)
        .env(DIR_VAR, dir)
        .output()
        .expect("spawn the child")
}

/// Asserts that the child was stopped by `abort()`, not by a panic or a clean exit.
fn assert_aborted(role: &str, out: &Output) {
    assert_eq!(
        out.status.signal(),
        Some(SIGABRT),
        "child `{role}` should die by abort, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn crash(test: &str, role: &str, dir: &Path) {
    assert_aborted(role, &run_child(test, role, dir));
}

/// The child half of every test. It never returns.
fn child_main(role: &str, dir: &Path) -> ! {
    match role {
        "commit_one" => {
            let db = open(dir);
            insert(&db.session(), "INSERT (:Kept {name: 'kept'})");
            std::process::abort();
        }
        "orphan_tx" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().expect("begin");
            for i in 0..3 {
                insert(&session, &format!("INSERT (:Orphan {{name: 'orphan{i}'}})"));
            }
            std::process::abort();
        }
        "split_statement" => {
            let db = open(dir);
            let log = active_log(dir);
            let start = fs::metadata(&log).map_or(0, |m| m.len());
            // A watcher kills the process while the one statement below is still writing records.
            std::thread::spawn(move || {
                loop {
                    if fs::metadata(&log).map_or(0, |m| m.len()) >= start + KILL_AFTER_LOG_BYTES {
                        std::process::abort();
                    }
                }
            });
            db.session()
                .execute("MATCH (n:N) SET n.v = 1")
                .expect("the statement runs");
            std::process::exit(FINISHED_EARLY);
        }
        "drop_record" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().expect("begin");
            insert(&session, "INSERT (:Kept {name: 'first'})");
            let log = break_log(&db, dir);
            let second = session.execute("INSERT (:Dropped {name: 'second'})");
            fix_log(&log);
            let commit = session.commit();
            fs::write(
                dir.join("outcome"),
                format!("statement_ok={} commit_ok={}", second.is_ok(), commit.is_ok()),
            )
            .expect("write the outcome");
            std::process::abort();
        }
        "drop_marker" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().expect("begin");
            insert(&session, "INSERT (:Lost {name: 'lost'})");
            let log = break_log(&db, dir);
            let commit = session.commit();
            fix_log(&log);
            fs::write(dir.join("outcome"), format!("commit_ok={}", commit.is_ok())).expect("write the outcome");
            std::process::abort();
        }
        other => panic!("unknown child role {other}"),
    }
}

/// Makes the next log write fail, through public calls and file permissions only.
///
/// Closing the active log makes the next write reopen it. The reopen fails on a read-only file. As
/// root the reopen succeeds and the tests that use this pass without showing anything.
fn break_log(db: &GrafeoDB, dir: &Path) -> PathBuf {
    let log = active_log(dir);
    db.wal().expect("the database has a log").close_active_log();
    fs::set_permissions(&log, fs::Permissions::from_mode(0o444)).expect("make the log read-only");
    log
}

fn fix_log(log: &Path) {
    fs::set_permissions(log, fs::Permissions::from_mode(0o644)).expect("make the log writable");
}

/// Returns the role and directory when this process is a child, else `None`.
fn child_role() -> Option<(String, PathBuf)> {
    let role = std::env::var(ROLE_VAR).ok()?;
    let dir = std::env::var(DIR_VAR).ok()?;
    Some((role, PathBuf::from(dir)))
}

/// Seeds `SEEDED_NODES` nodes, then closes cleanly so the log is checkpointed away.
fn seed_nodes(dir: &Path) {
    let db = open(dir);
    let mut session = db.session();
    session.begin_transaction().expect("begin");
    for i in 0..SEEDED_NODES {
        insert(&session, &format!("INSERT (:N {{i: {i}}})"));
    }
    session.commit().expect("commit the seed");
    drop(session);
    drop(db);
}

#[test]
fn a_committed_write_survives_a_killed_process() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("committed");
    crash("a_committed_write_survives_a_killed_process", "commit_one", &dir);

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
}

#[test]
fn an_open_transaction_is_gone_after_one_crash() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("one_crash");
    crash("an_open_transaction_is_gone_after_one_crash", "orphan_tx", &dir);

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Orphan) RETURN count(n)"), 0);
}

#[test]
fn a_statement_killed_midway_is_gone_after_one_crash() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("one_split");
    seed_nodes(&dir);
    crash(
        "a_statement_killed_midway_is_gone_after_one_crash",
        "split_statement",
        &dir,
    );

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:N) RETURN count(n)") as usize, SEEDED_NODES);
    assert_eq!(count(&db, "MATCH (n:N) WHERE n.v IS NOT NULL RETURN count(n)"), 0);
}

#[test]
#[ignore = "shows a known storage engine defect: recovery replays an earlier crash's orphans after a later commit"]
fn an_open_transaction_stays_gone_after_a_second_crash() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("two_crashes");
    let test = "an_open_transaction_stays_gone_after_a_second_crash";
    crash(test, "orphan_tx", &dir);
    crash(test, "commit_one", &dir);

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
    assert_eq!(
        count(&db, "MATCH (n:Orphan) RETURN count(n)"),
        0,
        "the first crash's uncommitted records came back"
    );
}

#[test]
#[ignore = "shows a known storage engine defect: recovery replays an earlier crash's orphans after a later commit"]
fn a_statement_killed_midway_stays_gone_after_a_second_crash() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("two_split");
    let test = "a_statement_killed_midway_stays_gone_after_a_second_crash";
    seed_nodes(&dir);
    crash(test, "split_statement", &dir);
    crash(test, "commit_one", &dir);

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
    let partial = count(&db, "MATCH (n:N) WHERE n.v IS NOT NULL RETURN count(n)");
    assert_eq!(partial, 0, "{partial} of {SEEDED_NODES} nodes carry a half-applied SET");
}

#[test]
#[ignore = "shows a known storage engine defect: a failed log write for a data record is not reported"]
fn a_dropped_data_record_is_reported_to_the_caller() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("drop_record");
    crash("a_dropped_data_record_is_reported_to_the_caller", "drop_record", &dir);
    let outcome = fs::read_to_string(dir.join("outcome")).expect("the child wrote its outcome");

    let db = open(&dir);
    let kept = count(&db, "MATCH (n:Kept) RETURN count(n)");
    let dropped = count(&db, "MATCH (n:Dropped) RETURN count(n)");
    // The caller may be told of the failure. If it is told of none, both writes must be durable.
    if outcome == "statement_ok=true commit_ok=true" {
        assert_eq!(
            (kept, dropped),
            (1, 1),
            "the caller saw success, but only {kept} Kept and {dropped} Dropped survive"
        );
    }
}

#[test]
#[ignore = "shows a known storage engine defect: a failed log write for the commit marker is not reported"]
fn a_dropped_commit_marker_is_reported_to_the_caller() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("drop_marker");
    crash("a_dropped_commit_marker_is_reported_to_the_caller", "drop_marker", &dir);
    let outcome = fs::read_to_string(dir.join("outcome")).expect("the child wrote its outcome");

    let db = open(&dir);
    let lost = count(&db, "MATCH (n:Lost) RETURN count(n)");
    if outcome == "commit_ok=true" {
        assert_eq!(lost, 1, "commit returned Ok, but the committed node did not survive");
    }
}
