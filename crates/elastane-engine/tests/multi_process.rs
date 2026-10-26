//! Integration tests for multi-process database behavior.
//!
//! These tests spawn child processes to verify that:
//! 1. Grafeo rejects concurrent opens of the same database path
//! 2. `DatabaseManager`'s advisory lock prevents a second process from managing
//!    the same project directory

use std::process::Command;

use elastane_engine::DatabaseManager;

/// Helper: returns the path to the current test binary so we can re-exec it
/// with a specific test function via `--exact`.
fn test_binary() -> std::path::PathBuf {
    std::env::current_exe().expect("cannot determine test binary path")
}

// ── Grafeo dual-open behavior ───────────────────────────────────

/// Child entry point: opens a GrafeoDB at the path given by `GRAFEO_TEST_DB_PATH`
/// and writes to it. Panics when the open fails.
#[test]
fn grafeo_child_open_db() {
    let Some(db_path) = std::env::var_os("GRAFEO_TEST_DB_PATH") else {
        // Not the child invocation — skip.
        return;
    };

    let db = grafeo::GrafeoDB::open(std::path::Path::new(&db_path)).expect("child: failed to open database");
    let session = db.session();
    session
        .execute("INSERT (:ChildNode {name: 'from_child'})")
        .expect("child: failed to insert");
}

/// Documents that Grafeo **rejects** a second OS process that opens a database
/// path another process holds open for writing.
///
/// Observed: `GrafeoDB::open()` succeeds in the parent. The child fails with an
/// error that says the database file cannot be locked. Elastane's
/// `DatabaseManager` advisory lock still guards the whole project directory,
/// which holds more than one database file.
#[test]
fn grafeo_dual_open_same_path() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("test.db");

    // Parent opens the database first.
    let db = grafeo::GrafeoDB::open(&db_path).expect("parent: failed to open database");
    let session = db.session();
    session
        .execute("INSERT (:ParentNode {name: 'from_parent'})")
        .expect("parent: failed to insert");

    // Spawn child process that also opens the same path.
    let output = Command::new(test_binary())
        .arg("--exact")
        .arg("grafeo_child_open_db")
        .arg("--nocapture")
        .env("GRAFEO_TEST_DB_PATH", &db_path)
        .output()
        .expect("failed to spawn child process");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    eprintln!("--- grafeo dual-open result ---");
    eprintln!("child exit status: {}", output.status);
    eprintln!("child stdout: {stdout}");
    eprintln!("child stderr: {stderr}");

    // Grafeo locks the database file — the child fails.
    assert!(
        !output.status.success(),
        "expected child to fail opening a database the parent holds, \
         but it succeeded. stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("cannot be locked"),
        "the child's error should say the file cannot be locked: {stderr}"
    );
}

// ── DatabaseManager advisory lock across processes ──────────────

/// Child entry point: tries to open a DatabaseManager at the path given by
/// `DB_MANAGER_TEST_PATH`. Exits 0 on success, non-zero on error.
#[test]
fn database_manager_child_open() {
    let Some(base_dir) = std::env::var_os("DB_MANAGER_TEST_PATH") else {
        return;
    };

    let path = std::path::Path::new(&base_dir);
    match DatabaseManager::open(path) {
        Ok(_mgr) => {
            // Managed to acquire lock — this is unexpected when parent holds it.
            eprintln!("child: successfully opened DatabaseManager (unexpected)");
        }
        Err(e) => {
            eprintln!("child: DatabaseManager::open failed as expected: {e}");
            std::process::exit(1);
        }
    }
}

/// Verifies that `DatabaseManager`'s advisory lock prevents a second OS process
/// from managing the same project directory.
#[test]
fn database_manager_lock_prevents_second_process() {
    let tmp = tempfile::tempdir().unwrap();
    let _mgr = DatabaseManager::open(tmp.path()).unwrap();

    let output = Command::new(test_binary())
        .arg("--exact")
        .arg("database_manager_child_open")
        .arg("--nocapture")
        .env("DB_MANAGER_TEST_PATH", tmp.path())
        .output()
        .expect("failed to spawn child process");

    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("--- advisory lock result ---");
    eprintln!("child exit status: {}", output.status);
    eprintln!("child stderr: {stderr}");

    assert!(
        !output.status.success(),
        "expected child to fail acquiring lock held by parent, \
         but it succeeded. stderr={stderr}"
    );
    assert!(stderr.contains("lock"), "error message should mention lock: {stderr}");
}
