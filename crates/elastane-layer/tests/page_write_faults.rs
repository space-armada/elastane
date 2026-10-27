//! What the engine does when the log or the checkpoint fails under a page-sized write.
//!
//! Failures come from the engine's own injection hooks, which return real `io::Error`s through the
//! real error paths: a write, an fsync, a directory fsync, a truncation, and each step of a
//! checkpoint. The hooks count every call on the thread, not calls at a named point, so no test
//! hardcodes a count. Each test sweeps the count from one upward on a fresh database, reads which
//! point fired from the error text or the log's poison reason, and fails loudly when a point it
//! needs is never reached.
//!
//! Crashes are child processes that call `abort()`, so no drop runs. The engine's crash points
//! panic, so the child installs a panic hook that records the point and aborts without unwinding.
//!
//! A fault leaves the bytes it was meant to lose in the file, because only the call fails. These
//! tests cover what the engine reports and what a restart recovers. They cannot reproduce a power
//! cut that drops pages the operating system had not written.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use grafeo::{DurabilityMode, GrafeoDB};
use grafeo_common::testing::crash::{enable_crash_at, with_failure_at};
use grafeo_common::utils::error::{Error, TransactionError};
use support::*;

const SPEC: Spec = Spec::SMALL;
/// A page whose second version is larger than one log frame, so a crash can land between frames.
const BIG: Spec = Spec {
    unchanged: 4,
    changed: 6,
    dropped: 2,
    created: 6,
    dims: 1536,
};
const THIS_FILE: &str = "page_write_faults";
const MAX_STEPS: u64 = 60;

fn kind(error: &Error) -> &'static str {
    match error {
        Error::Transaction(TransactionError::LogWriteFailed(_)) => "log_write_failed",
        Error::Transaction(TransactionError::CommitOutcomeUnknown(_)) => "outcome_unknown",
        Error::Transaction(TransactionError::LogUnavailable(_)) => "log_unavailable",
        Error::Transaction(TransactionError::IncompleteCommit) => "incomplete_commit",
        _ => "other",
    }
}

fn label(version: &Version) -> &'static str {
    match version {
        Version::First => "first",
        Version::Second => "second",
        Version::Mixed(_) => "mixed",
    }
}

fn state(db: &GrafeoDB, spec: &Spec) -> &'static str {
    label(&Versions::of(spec).classify(db))
}

/// Observes the outcome of an operation that may carry an injected failure.
fn observe_result<T>(dir: &Path, name: &str, result: &Result<T, Error>) {
    match result {
        Ok(_) => observe(dir, name, "ok"),
        Err(error) => {
            observe(dir, name, "err");
            observe(dir, &format!("{name}_kind"), kind(error));
            observe(dir, &format!("{name}_error"), error);
            if let Some(point) = injected_point(&error.to_string()) {
                observe(dir, &format!("{name}_point"), point);
            }
        }
    }
}

/// Observes the log's health and whether a later commit still works.
fn observe_log(dir: &Path, db: &GrafeoDB) {
    let wal = db.wal().expect("the database has a log");
    observe(dir, "poisoned", wal.is_poisoned());
    observe(dir, "poison_reason", wal.poison_reason().unwrap_or_default());
    let mut session = db.session();
    let later = session
        .begin_transaction()
        .and_then(|()| session.execute("INSERT (:Kept {name: 'kept'})").map(|_| ()))
        .and_then(|()| session.commit());
    observe_result(dir, "later_commit", &later);
}

// ---------------------------------------------------------------------------------------------
// Child roles
// ---------------------------------------------------------------------------------------------

fn child_main(child: &Child) -> ! {
    let dir = child.dir.as_path();
    let step = child.step;
    match child.role.as_str() {
        // Commit a page write with the failure armed around the commit alone.
        "commit_fault" | "commit_fault_then_close" => {
            let db = open_with(dir, sync_every_commit());
            let versions = Versions::of(&SPEC);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            let wal = db.wal().unwrap();
            let end = wal.end_lsn();
            let result = with_failure_at(step, || session.commit());
            observe_result(dir, "commit", &result);
            observe(dir, "in_tx", session.in_transaction());
            observe(dir, "end_lsn_moved", wal.end_lsn() != end);
            observe(dir, "visible", label(&versions.classify(&db)));
            observe(dir, "poisoned", wal.is_poisoned());
            observe(dir, "poison_reason", wal.poison_reason().unwrap_or_default());
            let fired = result.is_err() || wal.is_poisoned();
            observe(dir, "fired", fired);
            if child.role == "commit_fault" && fired {
                if wal.is_poisoned() {
                    observe_log(dir, &db);
                } else {
                    let retry = session
                        .begin_transaction()
                        .and_then(|()| Stmts::shared(&db, &session).write_second_version(&SPEC).map(|_| ()))
                        .and_then(|()| session.commit());
                    observe_result(dir, "retry", &retry);
                    observe(dir, "visible_after_retry", label(&versions.classify(&db)));
                }
            }
            if child.role == "commit_fault_then_close" {
                observe_result(dir, "close", &db.close());
            }
            std::process::abort();
        }
        // Crash at the n-th crash point of a commit.
        "commit_crash" => {
            let db = open_with(dir, sync_every_commit());
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            abort_on_panic(dir);
            enable_crash_at(step);
            session.commit().unwrap();
            observe(dir, "acked", true);
            std::process::exit(FINISHED);
        }
        // Commit, then crash at the n-th crash point of the checkpoint a clean close makes.
        "checkpoint_crash" => {
            let db = open_with(dir, sync_every_commit());
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
            observe(dir, "acked", true);
            abort_on_panic(dir);
            enable_crash_at(step);
            db.close().unwrap();
            std::process::exit(FINISHED);
        }
        // Commit, then fail the n-th fallible call of a checkpoint or a close.
        "checkpoint_fault" | "close_fault" => {
            let db = open_with(dir, sync_every_commit());
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
            let result = if child.role == "close_fault" {
                with_failure_at(step, || db.close())
            } else {
                with_failure_at(step, || db.wal_checkpoint())
            };
            observe_result(dir, "operation", &result);
            let wal = db.wal().unwrap();
            // A close poisons the log on purpose, so only the error says a fault fired.
            let closing = child.role == "close_fault";
            let fired = result.is_err() || (!closing && wal.is_poisoned());
            observe(dir, "fired", fired);
            if fired && !closing {
                observe_log(dir, &db);
            }
            std::process::abort();
        }
        // Fail the n-th fallible call of a log rotation.
        "rotate_fault" => {
            let db = open_with(dir, sync_every_commit());
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
            let wal = db.wal().unwrap();
            let rotated = with_failure_at(step, || wal.rotate());
            match &rotated {
                Ok(lsn) => observe(dir, "rotate", format!("ok at {lsn}")),
                Err(error) => {
                    observe(dir, "rotate", "err");
                    observe(dir, "rotate_error", error);
                    if let Some(point) = injected_point(&error.to_string()) {
                        observe(dir, "rotate_point", point);
                    }
                }
            }
            let fired = rotated.is_err() || wal.is_poisoned();
            observe(dir, "fired", fired);
            if fired {
                observe(
                    dir,
                    "sync_after",
                    format!("{:?}", wal.sync().map_err(|e| e.to_string())),
                );
                observe_log(dir, &db);
            }
            std::process::abort();
        }
        // Commit a page write whose second version spans several log frames, and crash after the first.
        "torn_commit" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&BIG).unwrap();
            abort_on_panic(dir);
            enable_crash_at(step);
            session.commit().unwrap();
            std::process::exit(FINISHED);
        }
        "write_committed" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
            std::process::abort();
        }
        other => panic!("unknown child role {other}"),
    }
}

fn run_as_child_if_asked() {
    if let Some(child) = child_role() {
        child_main(&child);
    }
}

fn dir_for(role: &str, step: u64) -> PathBuf {
    scratch_dir(THIS_FILE, &format!("{role}_{step}"))
}

struct Run {
    step: u64,
    dir: PathBuf,
    outcome: BTreeMap<String, String>,
}

impl Run {
    fn get(&self, key: &str) -> &str {
        self.outcome.get(key).map_or("", String::as_str)
    }
}

/// Runs `role` for step one, two and so on until the child reports that no fault fired.
///
/// The last run is the one past the end. A sweep that never ends fails.
fn sweep_faults(test: &str, role: &str, spec: &Spec) -> Vec<Run> {
    let mut runs = Vec::new();
    for step in 1..=MAX_STEPS {
        let dir = dir_for(role, step);
        seed_dir(&dir, spec);
        let outcome = crash(test, role, &dir, step);
        let done = outcome.get("fired").map(String::as_str) == Some("false");
        println!(
            "SWEEP {role} step={step} {}",
            outcome
                .iter()
                .filter(|(k, _)| !k.ends_with("_error") && *k != "poison_reason")
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        runs.push(Run { step, dir, outcome });
        if done {
            return runs;
        }
    }
    panic!("`{role}` still injected a fault at step {MAX_STEPS}: the sweep never ended");
}

/// The run whose fault fired at `point`, found by the point's name. Fails when none did.
fn at_point<'a>(runs: &'a [Run], key: &str, point: &str) -> &'a Run {
    runs.iter().find(|run| run.get(key) == point).unwrap_or_else(|| {
        let seen: Vec<_> = runs.iter().map(|run| run.get(key)).collect();
        panic!("no step reached `{point}` ({key}); points seen: {seen:?}")
    })
}

/// Runs `role` at step one, two and so on until the child finishes. Each stop is a crash point.
fn sweep_crashes(test: &str, role: &str, spec: &Spec) -> Vec<Run> {
    let mut runs = Vec::new();
    for step in 1..=MAX_STEPS {
        let dir = dir_for(role, step);
        seed_dir(&dir, spec);
        match crash_or_finish(test, role, &dir, step) {
            Some(outcome) => {
                println!(
                    "CRASH {role} step={step} stopped_at={} acked={}",
                    outcome.get("stopped_at").map_or("", String::as_str),
                    outcome.get("acked").map_or("", String::as_str)
                );
                let stopped = outcome.get("stopped_at").map_or("", String::as_str);
                assert!(
                    !stopped.is_empty() && stopped != "not a crash point",
                    "`{role}` step {step} stopped on a panic that is not a crash point: {:?}",
                    outcome.get("panic")
                );
                runs.push(Run { step, dir, outcome });
            }
            None => return runs,
        }
    }
    panic!("`{role}` still crashed at step {MAX_STEPS}: the sweep never ended");
}

fn points(runs: &[Run]) -> Vec<&str> {
    let mut points: Vec<&str> = runs.iter().map(|run| run.get("stopped_at")).collect();
    points.sort_unstable();
    points.dedup();
    points
}

fn require_points(runs: &[Run], needed: &[&str]) {
    let seen = points(runs);
    for point in needed {
        assert!(
            seen.contains(point),
            "no crash reached `{point}`; points seen: {seen:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Commit failures
// ---------------------------------------------------------------------------------------------

/// Under a mode that syncs at every commit, a failed write and a failed fsync are both returned.
/// A failed write is cut back, rolled back and retryable. A failed fsync leaves the outcome
/// unknown, poisons the log and leaves the commit unpublished. The unknown outcome resolves to the
/// whole second version at the next open, because the complete group is in the file.
#[test]
fn a_failed_log_write_or_fsync_at_commit_is_returned() {
    run_as_child_if_asked();
    let test = "a_failed_log_write_or_fsync_at_commit_is_returned";
    let runs = sweep_faults(test, "commit_fault", &SPEC);

    let write = at_point(&runs, "commit_point", "wal:write");
    assert_eq!(write.get("commit_kind"), "log_write_failed");
    assert_eq!(write.get("poisoned"), "false");
    assert_eq!(write.get("in_tx"), "false", "the failed commit ended the transaction");
    assert_eq!(write.get("end_lsn_moved"), "false", "the failed group was cut back");
    assert_eq!(write.get("visible"), "first");
    assert_eq!(write.get("retry"), "ok", "the session can retry");
    assert_eq!(write.get("visible_after_retry"), "second");
    let db = open(&write.dir);
    assert_eq!(
        Versions::of(&SPEC).classify(&db),
        Version::Second,
        "the retry is applied once, with nothing of the failed group"
    );

    let sync = at_point(&runs, "commit_point", "wal:sync");
    assert_eq!(sync.get("commit_kind"), "outcome_unknown");
    assert_eq!(sync.get("poisoned"), "true");
    assert!(sync.get("poison_reason").contains("wal:sync"));
    assert_eq!(sync.get("visible"), "first", "the unknown commit is unpublished");
    assert_eq!(sync.get("later_commit"), "err");
    assert_eq!(
        sync.get("later_commit_kind"),
        "incomplete_commit",
        "a later commit is refused until a reopen"
    );
    let db = open(&sync.dir);
    assert_eq!(
        Versions::of(&SPEC).classify(&db),
        Version::Second,
        "the group is complete in the file, so the next open commits it"
    );

    let past_end = runs.last().unwrap();
    assert_eq!(past_end.get("commit"), "ok");
    assert_eq!(past_end.get("visible"), "second");
}

/// After a failed commit, a clean close either rolls the write back or refuses to checkpoint. A
/// failed log write is rolled back, so the close folds in the old version. An unknown outcome makes
/// the close refuse, and the log carries the whole second version to the next open.
#[test]
fn a_failed_commit_then_a_clean_close_leaves_one_version() {
    run_as_child_if_asked();
    let test = "a_failed_commit_then_a_clean_close_leaves_one_version";
    for (step, point, expect_close_ok) in [(1_u64, "wal:write", true), (2, "wal:sync", false)] {
        let dir = dir_for("commit_fault_then_close", step);
        seed_dir(&dir, &SPEC);
        let outcome = crash(test, "commit_fault_then_close", &dir, step);
        assert_eq!(
            outcome.get("commit_point").map(String::as_str),
            Some(point),
            "step {step} did not reach `{point}`: {outcome:?}"
        );
        println!(
            "CLOSE after {point}: close={} {}",
            outcome["close"],
            outcome.get("close_error").map_or("", String::as_str)
        );
        assert_eq!(outcome["close"] == "ok", expect_close_ok, "{outcome:?}");
        let db = open(&dir);
        let version = Versions::of(&SPEC).classify(&db);
        println!("CLOSE after {point}: reopened {version:?}");
        match point {
            "wal:write" => assert_eq!(version, Version::First, "a rolled-back write stays rolled back"),
            _ => {
                assert!(
                    outcome["close_error"].contains("nothing can be checkpointed"),
                    "the close did not refuse to checkpoint: {outcome:?}"
                );
                assert_eq!(version, Version::Second, "the log carries the unknown commit");
            }
        }
    }
}

/// Dropping a database whose last commit ended with an unknown outcome neither panics nor
/// checkpoints the unpublished versions. The sidecar log stays, and the next open replays it.
#[test]
fn dropping_a_database_after_an_unknown_commit_leaves_the_log_to_recovery() {
    let dir = scratch_dir(THIS_FILE, "drop_after_unknown");
    seed_dir(&dir, &SPEC);
    {
        let db = open_with(&dir, sync_every_commit());
        let mut session = db.session();
        session.begin_transaction().unwrap();
        Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
        let error = with_failure_at(2, || session.commit()).expect_err("the fsync fails");
        assert_eq!(kind(&error), "outcome_unknown", "{error}");
        assert_eq!(injected_point(&error.to_string()).as_deref(), Some("wal:sync"));
        drop(session);
        drop(db);
    }
    assert!(
        sidecar_len(&dir) > 0,
        "the drop removed the log that holds the only copy"
    );
    let db = open(&dir);
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::Second);
}

/// A crash at every crash point of a commit leaves one whole version, and a commit that returned
/// is the second version.
#[test]
fn a_crash_at_every_point_of_a_commit_leaves_one_version() {
    run_as_child_if_asked();
    let test = "a_crash_at_every_point_of_a_commit_leaves_one_version";
    let runs = sweep_crashes(test, "commit_crash", &SPEC);
    require_points(
        &runs,
        &[
            "wal:after_frame",
            "commit:before_sync",
            "wal:before_sync",
            "wal:after_sync",
        ],
    );
    let versions = Versions::of(&SPEC);
    for run in &runs {
        let db = open(&run.dir);
        let version = versions.classify(&db);
        assert!(
            matches!(version, Version::First | Version::Second),
            "crash at {} left a mix: {version:?}",
            run.get("stopped_at")
        );
        if run.get("acked") == "true" {
            assert_eq!(version, Version::Second);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Rotation, checkpoint and close
// ---------------------------------------------------------------------------------------------

/// Each fallible step of a rotation is returned. A failed fsync poisons the log. A failed header
/// write leaves the old segment active and takes later commits. The table is printed for the
/// record.
#[test]
fn a_failed_rotation_is_returned_and_states_what_remains() {
    run_as_child_if_asked();
    let test = "a_failed_rotation_is_returned_and_states_what_remains";
    let runs = sweep_faults(test, "rotate_fault", &SPEC);
    // Two different fsyncs share the point name. The poison reason tells them apart.
    let syncs: Vec<&Run> = runs
        .iter()
        .filter(|run| run.get("rotate_point") == "wal:sync")
        .collect();
    let old_segment = syncs
        .iter()
        .find(|run| {
            run.get("poison_reason")
                .contains("syncing a WAL segment before rotating")
        })
        .expect("no step failed the fsync of the old segment");
    let new_header = syncs
        .iter()
        .find(|run| run.get("poison_reason").contains("creating the WAL segment"))
        .expect("no step failed the fsync of the new segment's header");
    for run in [old_segment, new_header] {
        assert_eq!(run.get("poisoned"), "true", "a failed fsync poisons the log");
        assert_eq!(run.get("later_commit"), "err");
    }
    let dir_sync = at_point(&runs, "rotate_point", "wal:dir_sync");
    assert_eq!(dir_sync.get("poisoned"), "true");
    assert_eq!(dir_sync.get("later_commit"), "err");
    // A failed write of the new header is not a failed fsync. The old segment stays active.
    let header_write = at_point(&runs, "rotate_point", "wal:write");
    assert_eq!(header_write.get("poisoned"), "false");
    assert_eq!(
        header_write.get("later_commit"),
        "ok",
        "a commit after a failed header write"
    );
    assert!(
        header_write.get("sync_after").starts_with("Ok"),
        "{}",
        header_write.get("sync_after")
    );
    for run in &runs {
        // Whatever failed, a commit that was acknowledged before the rotation is still there.
        let db = open(&run.dir);
        assert_eq!(state(&db, &SPEC), "second", "step {}", run.step);
    }
    assert!(runs.last().unwrap().get("rotate").starts_with("ok"));
}

/// Each fallible step of a checkpoint is returned, and an acknowledged commit survives every one.
#[test]
fn a_failed_checkpoint_returns_the_error_and_keeps_acknowledged_commits() {
    run_as_child_if_asked();
    let test = "a_failed_checkpoint_returns_the_error_and_keeps_acknowledged_commits";
    let runs = sweep_faults(test, "checkpoint_fault", &SPEC);
    for point in [
        "wal:sync",
        "checkpoint:after_chunks",
        "checkpoint:after_data_sync",
        "checkpoint:after_header",
    ] {
        let run = at_point(&runs, "operation_point", point);
        assert_eq!(run.get("operation"), "err", "{point} was not returned");
    }
    for run in &runs {
        let db = open(&run.dir);
        assert_eq!(
            state(&db, &SPEC),
            "second",
            "step {} lost an acknowledged commit",
            run.step
        );
        let kept = count(&db, "MATCH (n:Kept) RETURN count(n)");
        if run.get("later_commit") == "ok" {
            assert_eq!(kept, 1, "step {}: a commit that returned Ok is gone", run.step);
        }
    }
}

/// A clean close that fails at any step returns the error and keeps acknowledged commits.
#[test]
fn a_failed_close_returns_the_error_and_keeps_acknowledged_commits() {
    run_as_child_if_asked();
    let test = "a_failed_close_returns_the_error_and_keeps_acknowledged_commits";
    let runs = sweep_faults(test, "close_fault", &SPEC);
    for point in ["checkpoint:after_chunks", "checkpoint:after_header"] {
        let run = at_point(&runs, "operation_point", point);
        assert_eq!(run.get("operation"), "err", "{point} was not returned");
    }
    for run in &runs {
        let db = open(&run.dir);
        assert_eq!(
            state(&db, &SPEC),
            "second",
            "step {} lost an acknowledged commit",
            run.step
        );
    }
}

/// A crash at every crash point of a checkpoint opens at the old or the new image and replays the
/// log onto it. The acknowledged commit is the whole second version at every point, and never torn.
#[test]
fn a_crash_at_every_point_of_a_checkpoint_opens_with_the_acknowledged_commit() {
    run_as_child_if_asked();
    let test = "a_crash_at_every_point_of_a_checkpoint_opens_with_the_acknowledged_commit";
    let runs = sweep_crashes(test, "checkpoint_crash", &SPEC);
    require_points(
        &runs,
        &[
            "checkpoint:after_chunks",
            "checkpoint:after_data_sync",
            "checkpoint:after_header",
            "checkpoint:before_trim",
        ],
    );
    assert_eq!(
        points(&runs).len(),
        runs.len(),
        "each step of the sweep stops at a different crash point"
    );
    let versions = Versions::of(&SPEC);
    for run in &runs {
        let point = run.get("stopped_at");
        assert_eq!(run.get("acked"), "true");
        // A read-only open sees the commit through the image and the log, and writes nothing.
        let before = snapshot(&run.dir);
        {
            let db = open_read_only(&run.dir).unwrap_or_else(|e| panic!("read-only open after {point}: {e}"));
            assert_eq!(versions.classify(&db), Version::Second, "read-only after {point}");
        }
        assert_eq!(snapshot(&run.dir), before, "a read-only open wrote files after {point}");
        let db = try_open(&run.dir, None).unwrap_or_else(|e| panic!("open after {point}: {e}"));
        assert_eq!(versions.classify(&db), Version::Second, "after {point}");
        db.close().unwrap();
        let db = open(&run.dir);
        assert_eq!(
            versions.classify(&db),
            Version::Second,
            "after {point} and a clean close"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Opens: the sidecar log
// ---------------------------------------------------------------------------------------------

fn sidecar_len(dir: &Path) -> u64 {
    std::fs::read_dir(wal_dir(dir))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.metadata().ok())
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}

/// A read-only open replays a commit whose only copy is in the sidecar log, and writes nothing.
#[test]
fn a_read_only_open_replays_the_sidecar_log_and_writes_nothing() {
    run_as_child_if_asked();
    let dir = scratch_dir(THIS_FILE, "read_only_replay");
    seed_dir(&dir, &SPEC);
    crash(
        "a_read_only_open_replays_the_sidecar_log_and_writes_nothing",
        "write_committed",
        &dir,
        0,
    );
    assert!(sidecar_len(&dir) > 0, "the commit's only copy is in the sidecar log");
    let before = snapshot(&dir);
    {
        let db = open_read_only(&dir).expect("a read-only open of a database with a sidecar log");
        assert_eq!(Versions::of(&SPEC).classify(&db), Version::Second);
        assert!(db.wal().is_none(), "a read-only open opens no log");
    }
    assert_eq!(snapshot(&dir), before, "a read-only open changed a file");
    let db = open(&dir);
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::Second);
}

/// A crash between two frames of one commit leaves a torn group. A read-only open ignores it and
/// writes nothing. A read-write open truncates it. A truncation that fails fails the open, leaves
/// the files as they were, and the next open succeeds with the same state.
#[test]
fn a_torn_tail_is_cut_at_open_and_a_failed_cut_fails_the_open_harmlessly() {
    run_as_child_if_asked();
    let test = "a_torn_tail_is_cut_at_open_and_a_failed_cut_fails_the_open_harmlessly";
    let crashed = dir_for("torn", 0);
    seed_dir(&crashed, &BIG);
    let outcome = crash(test, "torn_commit", &crashed, 1);
    assert_eq!(
        outcome.get("stopped_at").map(String::as_str),
        Some("wal:after_frame"),
        "the child must stop between frames: {outcome:?}"
    );
    let torn_len = sidecar_len(&crashed);
    let versions = Versions::of(&BIG);

    // Read-only: the first version, nothing written.
    let before = snapshot(&crashed);
    {
        let db = open_read_only(&crashed).expect("a read-only open of a torn log");
        assert_eq!(versions.classify(&db), Version::First);
    }
    assert_eq!(snapshot(&crashed), before, "a read-only open of a torn log wrote");

    // Read-write with the cut failing at each fallible step, one copy per attempt.
    let mut failed_dir = None;
    for n in 1..=MAX_STEPS {
        let attempt = dir_for("torn_attempt", n);
        copy_tree(&crashed, &attempt);
        match with_failure_at(n, || try_open(&attempt, None)) {
            Err(error) => {
                let point = injected_point(&error.to_string());
                println!("OPEN step={n} err point={point:?}");
                if point.as_deref() == Some("wal:truncate") {
                    failed_dir = Some(attempt);
                    break;
                }
            }
            Ok(_) => panic!("the open succeeded at step {n} before `wal:truncate` was reached"),
        }
    }
    let failed = failed_dir.expect("no step of the open reached `wal:truncate`");
    assert_eq!(sidecar_len(&failed), torn_len, "the failed cut changed the log");
    assert_eq!(snapshot(&failed), snapshot(&crashed), "the failed open changed a file");

    // The next open cuts the tail and holds the first version.
    let db = try_open(&failed, None).expect("the next open succeeds");
    assert_eq!(versions.classify(&db), Version::First);
    assert!(sidecar_len(&failed) < torn_len, "the open did not cut the torn tail");
    drop(db);

    // An open that never fails cuts the same way.
    let db = open(&crashed);
    assert_eq!(versions.classify(&db), Version::First);
}

// ---------------------------------------------------------------------------------------------
// Durability mode and the per-call sync
// ---------------------------------------------------------------------------------------------

/// Batch syncs at a commit only when a record or time threshold is met. Nothing syncs on a timer,
/// so a commit under the thresholds stays unsynced while the process idles, until the next commit,
/// a checkpoint, a close, or an explicit sync. The explicit sync is one fsync, and a second one with
/// nothing new is free.
#[test]
fn batch_leaves_an_idle_tail_unsynced_until_the_next_commit_or_a_sync() {
    let delay = Duration::from_millis(300);
    for attempt in 0..5 {
        let dir = scratch_dir(THIS_FILE, &format!("batch_window_{attempt}"));
        let db = open_with(&dir, DurabilityMode::batch(delay, 1000));
        let wal = db.wal().unwrap();
        let started = Instant::now();
        let synced_at_open = wal.synced_lsn();
        db.session().execute("INSERT (:Kept {name: 'one'})").unwrap();
        if started.elapsed() > delay / 2 {
            continue; // a slow machine: the time threshold may already be met
        }
        assert!(
            wal.synced_lsn() < wal.end_lsn(),
            "a commit under both thresholds was synced"
        );
        assert_eq!(wal.synced_lsn(), synced_at_open);

        std::thread::sleep(delay * 3);
        assert!(
            wal.synced_lsn() < wal.end_lsn(),
            "something synced the idle tail on a timer"
        );

        // A sync is followed by a marker group in the log, so the end moves past the synced
        // position. The commit's own end is what must be covered.
        let commit_end = wal.end_lsn();
        let syncs = wal.sync_count();
        wal.sync().unwrap();
        assert!(wal.synced_lsn() >= commit_end, "the sync did not cover the commit");
        assert_eq!(wal.sync_count(), syncs + 1, "an explicit sync is one fsync");
        // The marker the first sync appended is itself unsynced, so the next sync is one more fsync.
        // A sync that covered only a marker writes none, so the one after that is free.
        wal.sync().unwrap();
        assert_eq!(wal.sync_count(), syncs + 2, "the marker was not synced");
        wal.sync().unwrap();
        assert_eq!(wal.sync_count(), syncs + 2, "a sync with nothing new is not an fsync");

        // The time threshold is met by the next commit.
        std::thread::sleep(delay * 2);
        db.session().execute("INSERT (:Kept {name: 'two'})").unwrap();
        assert_eq!(
            wal.sync_count(),
            syncs + 3,
            "the next commit past the delay syncs inline"
        );
        return;
    }
    panic!("the machine was too slow to run the check under a {delay:?} threshold");
}

/// A record threshold syncs inline at the commit that meets it.
#[test]
fn batch_syncs_inline_when_the_record_threshold_is_met() {
    let dir = scratch_dir(THIS_FILE, "batch_records");
    let db = open_with(&dir, DurabilityMode::batch(Duration::from_secs(3600), 3));
    let wal = db.wal().unwrap();
    let syncs = wal.sync_count();
    db.session().execute("INSERT (:Kept {name: 'one'})").unwrap();
    assert!(wal.synced_lsn() < wal.end_lsn());
    assert_eq!(wal.sync_count(), syncs, "one record is under the threshold");
    db.session()
        .execute("INSERT (:Kept {name: 'two'}), (:Kept {name: 'three'})")
        .unwrap();
    assert_eq!(wal.sync_count(), syncs + 1, "the commit that met the threshold synced");
}

/// The per-call sync returns a failed fsync, poisons the log, and keeps returning an error. It never
/// reports `Ok` for a log that cannot sync.
#[test]
fn a_failed_per_call_sync_is_returned_and_never_turns_into_success() {
    let dir = scratch_dir(THIS_FILE, "per_call_sync");
    let db = open_with(&dir, DurabilityMode::batch(Duration::from_secs(3600), 1_000_000));
    let wal = db.wal().unwrap();
    db.session().execute("INSERT (:Kept {name: 'one'})").unwrap();
    assert!(wal.synced_lsn() < wal.end_lsn());

    let error = with_failure_at(1, || wal.sync()).expect_err("an injected fsync failure is returned");
    assert_eq!(
        injected_point(&error.to_string()).as_deref(),
        Some("wal:sync"),
        "{error}"
    );
    assert!(wal.is_poisoned());
    assert!(wal.sync().is_err(), "a later sync reported success for a poisoned log");
    assert!(db.session().execute("INSERT (:Kept {name: 'two'})").is_err());
}

/// An armed hook that never fires changes neither the records the log took nor the graph.
///
/// The log's end is left out. A sync marker group may follow a sync, and whether it does varies
/// from run to run, armed or not.
#[test]
fn an_armed_hook_that_never_fires_changes_nothing() {
    fn run(armed: bool) -> (u64, Vec<String>) {
        let dir = scratch_dir(THIS_FILE, if armed { "armed" } else { "unarmed" });
        seed_dir(&dir, &SPEC);
        let db = open_with(&dir, sync_every_commit());
        let work = || {
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
        };
        if armed {
            with_failure_at(1_000_000, work);
        } else {
            work();
        }
        let wal = db.wal().unwrap();
        (wal.records_written(), digest(&db))
    }
    assert_eq!(run(false), run(true));
}
