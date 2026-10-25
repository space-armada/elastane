//! The open path drops records orphaned by an earlier unclean exit.
//!
//! Grafeo replays the sidecar log on open but leaves it in place. A later commit marker then
//! commits the orphans too, if a second unclean exit follows. `elastane_core::open_database` closes
//! and reopens a recovered database to prevent that. These tests re-run the two-crash sequence from
//! `grafeo_wal_crash_recovery.rs` through that open function. Each child process ends with `abort()`,
//! so no drop runs.

#![cfg(unix)]

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grafeo::{GrafeoDB, Value};

const ROLE_VAR: &str = "ELASTANE_WAL_CLEANUP_ROLE";
const DIR_VAR: &str = "ELASTANE_WAL_CLEANUP_DIR";
const SIGABRT: i32 = 6;
const FINISHED_EARLY: i32 = 3;
const SEEDED_NODES: usize = 3_000;
const KILL_AFTER_LOG_BYTES: u64 = 2048;

fn db_path(dir: &Path) -> PathBuf {
    dir.join("cleanup.grafeo")
}

fn sidecar(dir: &Path) -> PathBuf {
    let mut path = db_path(dir).into_os_string();
    path.push(".wal");
    PathBuf::from(path)
}

fn open(dir: &Path) -> GrafeoDB {
    elastane_core::open_database(&db_path(dir)).expect("open the database")
}

fn scratch_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("wal_cleanup_{test}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create the scratch directory");
    dir
}

fn active_log(dir: &Path) -> PathBuf {
    let mut logs: Vec<PathBuf> = fs::read_dir(sidecar(dir))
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

fn run_child(test: &str, role: &str, dir: &Path) -> Output {
    Command::new(std::env::current_exe().expect("the path of this test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE_VAR, role)
        .env(DIR_VAR, dir)
        .output()
        .expect("spawn the child")
}

fn crash(test: &str, role: &str, dir: &Path) {
    let out = run_child(test, role, dir);
    assert_eq!(
        out.status.signal(),
        Some(SIGABRT),
        "child `{role}` should die by abort, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn child_role() -> Option<(String, PathBuf)> {
    let role = std::env::var(ROLE_VAR).ok()?;
    let dir = std::env::var(DIR_VAR).ok()?;
    Some((role, PathBuf::from(dir)))
}

fn child_main(role: &str, dir: &Path) -> ! {
    match role {
        "commit_one" => {
            let db = open(dir);
            db.session().execute("INSERT (:Kept {name: 'kept'})").expect("insert");
            std::process::abort();
        }
        "orphan_tx" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().expect("begin");
            for i in 0..3 {
                session
                    .execute(&format!("INSERT (:Orphan {{name: 'orphan{i}'}})"))
                    .expect("insert");
            }
            std::process::abort();
        }
        "split_statement" => {
            let db = open(dir);
            let log = active_log(dir);
            let start = fs::metadata(&log).map_or(0, |m| m.len());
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
        "split_insert" => {
            let db = open(dir);
            let log = active_log(dir);
            let start = fs::metadata(&log).map_or(0, |m| m.len());
            std::thread::spawn(move || {
                loop {
                    if fs::metadata(&log).map_or(0, |m| m.len()) >= start + KILL_AFTER_LOG_BYTES {
                        std::process::abort();
                    }
                }
            });
            let patterns: Vec<String> = (0..SEEDED_NODES).map(|i| format!("(:N {{i: {i}}})")).collect();
            db.session()
                .execute(&format!("INSERT {}", patterns.join(", ")))
                .expect("the statement runs");
            std::process::exit(FINISHED_EARLY);
        }
        other => panic!("unknown child role {other}"),
    }
}

/// Seeds `SEEDED_NODES` nodes, then closes cleanly so the log is checkpointed away.
fn seed_nodes(dir: &Path) {
    let db = open(dir);
    let mut session = db.session();
    session.begin_transaction().expect("begin");
    for i in 0..SEEDED_NODES {
        session.execute(&format!("INSERT (:N {{i: {i}}})")).expect("insert");
    }
    session.commit().expect("commit the seed");
    drop(session);
    drop(db);
}

/// A brand-new database whose first write dies leaves a log of orphans and nothing committed.
/// The next open must still succeed, and it must show none of them.
#[test]
fn a_first_transaction_killed_on_an_empty_database_leaves_it_openable() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("empty_tx");
    crash(
        "a_first_transaction_killed_on_an_empty_database_leaves_it_openable",
        "orphan_tx",
        &dir,
    );

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Orphan) RETURN count(n)"), 0);
    drop(db);
    assert!(!sidecar(&dir).exists(), "a clean close leaves no log behind");
    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Orphan) RETURN count(n)"), 0);
}

#[test]
fn a_first_statement_killed_midway_on_an_empty_database_leaves_it_openable() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("empty_statement");
    crash(
        "a_first_statement_killed_midway_on_an_empty_database_leaves_it_openable",
        "split_insert",
        &dir,
    );

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:N) RETURN count(n)"), 0);
    drop(db);
    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:N) RETURN count(n)"), 0);
    db.session().execute("INSERT (:Kept {name: 'kept'})").expect("write");
}

#[test]
fn an_open_transaction_stays_gone_after_a_second_crash() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("two_tx");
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
    assert_eq!(count(&db, "MATCH (n:N) RETURN count(n)") as usize, SEEDED_NODES);
    let partial = count(&db, "MATCH (n:N) WHERE n.v IS NOT NULL RETURN count(n)");
    assert_eq!(partial, 0, "{partial} of {SEEDED_NODES} nodes carry a half-applied SET");
}

#[test]
fn committed_work_survives_the_cleanup_and_the_log_starts_empty() {
    if let Some((role, dir)) = child_role() {
        child_main(&role, &dir);
    }
    let dir = scratch_dir("committed");
    crash(
        "committed_work_survives_the_cleanup_and_the_log_starts_empty",
        "commit_one",
        &dir,
    );
    assert!(sidecar(&dir).exists(), "the killed child leaves its log behind");

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
    // The reopened handle starts a fresh log, so no recovered record remains in it.
    assert_eq!(db.wal().map_or(0, |wal| wal.record_count()), 0);
}
