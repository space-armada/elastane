//! Timing and memory harness for a page near the chunk bound, written as many commits and as one
//! transaction, under the batch and the sync durability modes.
//!
//! It is ignored, so `make test` skips it. Run it with `make bench-page-writes`, which builds in
//! release mode and prints one table. The numbers belong to the machine that ran them.
//!
//! The statements are the ones in `support`, so a run shows the engine's cost for the page write's
//! own statements. It leaves out embedding calls, the version token and the service's checks.
//!
//! Memory is the peak resident size of a child process per variant. The page is seeded in an
//! earlier process, so a variant's child starts from an opened database, and the table reports the
//! growth of the peak past that point.

#![cfg(unix)]

mod support;

use std::path::Path;
use std::time::{Duration, Instant};

use grafeo::DurabilityMode;
use support::*;

/// A page of one thousand sections, the bound on chunks per page. The second version rewrites a
/// tenth, drops and creates fifty, and touches the rest.
const PAGE_BOUND: Spec = Spec {
    unchanged: 850,
    changed: 100,
    dropped: 50,
    created: 50,
    dims: 1536,
};
const RUNS: usize = 5;
const SINGLE_COMMITS: usize = 100;
const THIS_FILE: &str = "page_write_bench";

#[derive(Clone, Copy)]
enum Shape {
    /// Every statement is its own commit, as the layer primitives run.
    ManyCommits,
    /// Every statement runs inside one transaction.
    OneTransaction,
}

#[derive(Clone, Copy)]
enum Mode {
    Batch,
    Sync,
}

fn open_mode(dir: &Path, mode: Mode) -> grafeo::GrafeoDB {
    match mode {
        Mode::Batch => open(dir),
        Mode::Sync => open_with(dir, DurabilityMode::Sync),
    }
}

/// Writes the second version and commits. Returns the elapsed time of the write and the commit.
fn write_page(db: &grafeo::GrafeoDB, shape: Shape) -> Duration {
    let started = Instant::now();
    match shape {
        Shape::ManyCommits => {
            Stmts::auto_commit(db).write_second_version(&PAGE_BOUND).unwrap();
        }
        Shape::OneTransaction => {
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(db, &session).write_second_version(&PAGE_BOUND).unwrap();
            session.commit().unwrap();
        }
    }
    started.elapsed()
}

fn fresh_copy(base: &Path, name: &str, run: usize) -> std::path::PathBuf {
    let dir = scratch_dir(THIS_FILE, &format!("{name}_{run}"));
    copy_tree(base, &dir);
    dir
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn child_main(child: &Child) -> ! {
    let dir = child.dir.as_path();
    let shape = match child.role.as_str() {
        "memory_many_commits" => Some(Shape::ManyCommits),
        "memory_one_transaction" => Some(Shape::OneTransaction),
        "memory_open_only" => None,
        other => panic!("unknown child role {other}"),
    };
    let db = open(dir);
    observe(dir, "peak_after_open", peak_rss_bytes());
    if let Some(shape) = shape {
        write_page(&db, shape);
    }
    observe(dir, "peak_after_write", peak_rss_bytes());
    std::process::exit(FINISHED);
}

#[test]
#[ignore = "timing harness: run with `make bench-page-writes`"]
fn page_write_timing_and_memory() {
    if let Some(child) = child_role() {
        child_main(&child);
    }

    let base = scratch_dir(THIS_FILE, "base");
    seed_dir(&base, &PAGE_BOUND);
    let sections = PAGE_BOUND.first_version_len();

    println!();
    println!("page of {sections} sections, {}-wide embeddings", PAGE_BOUND.dims);
    println!(
        "second version: {} unchanged, {} rewritten, {} dropped, {} created",
        PAGE_BOUND.unchanged, PAGE_BOUND.changed, PAGE_BOUND.dropped, PAGE_BOUND.created
    );
    println!();
    println!("| shape | durability | write ms (median of {RUNS}) |");
    println!("|---|---|---|");
    for (name, shape) in [
        ("many commits", Shape::ManyCommits),
        ("one transaction", Shape::OneTransaction),
    ] {
        for (mode_name, mode) in [("batch", Mode::Batch), ("sync", Mode::Sync)] {
            let times: Vec<Duration> = (0..RUNS)
                .map(|run| {
                    let dir = fresh_copy(&base, &format!("{name}_{mode_name}").replace(' ', "_"), run);
                    let db = open_mode(&dir, mode);
                    write_page(&db, shape)
                })
                .collect();
            println!("| {name} | {mode_name} | {:.1} |", ms(median(times)));
        }
    }

    println!();
    println!("| step after one transaction under batch | ms (median of {RUNS}) |");
    println!("|---|---|");
    let (mut sync_times, mut sync_after_sync_times) = (Vec::new(), Vec::new());
    let mut second_sync_fsyncs = 0;
    for run in 0..RUNS {
        let dir = fresh_copy(&base, "per_call_sync", run);
        let db = open(&dir);
        write_page(&db, Shape::OneTransaction);
        let wal = db.wal().unwrap();
        let started = Instant::now();
        wal.sync().unwrap();
        sync_times.push(started.elapsed());
        let syncs = wal.sync_count();
        let started = Instant::now();
        wal.sync().unwrap();
        sync_after_sync_times.push(started.elapsed());
        second_sync_fsyncs += wal.sync_count() - syncs;
    }
    println!("| wal sync of the page's log tail | {:.3} |", ms(median(sync_times)));
    println!(
        "| a second sync right after it ({second_sync_fsyncs} fsyncs in {RUNS} runs) | {:.3} |",
        ms(median(sync_after_sync_times))
    );

    println!();
    println!("| {SINGLE_COMMITS} single-section commits | ms per commit (median of {RUNS}) |");
    println!("|---|---|");
    for (mode_name, mode) in [("batch", Mode::Batch), ("sync", Mode::Sync)] {
        let times: Vec<Duration> = (0..RUNS)
            .map(|run| {
                let dir = fresh_copy(&base, &format!("single_{mode_name}"), run);
                let db = open_mode(&dir, mode);
                let started = Instant::now();
                for i in 0..SINGLE_COMMITS {
                    db.session()
                        .execute(&format!("INSERT (:Kept {{name: 'k{i}'}})"))
                        .unwrap();
                }
                started.elapsed() / u32::try_from(SINGLE_COMMITS).unwrap()
            })
            .collect();
        println!("| {mode_name} | {:.3} |", ms(median(times)));
    }

    println!();
    println!("| variant (own process) | peak after open MiB | peak after write MiB | growth MiB |");
    println!("|---|---|---|---|");
    let mib = |bytes: u64| bytes as f64 / (1024.0 * 1024.0);
    for role in ["memory_open_only", "memory_many_commits", "memory_one_transaction"] {
        let dir = fresh_copy(&base, role, 0);
        let outcome = {
            let out = run_child("page_write_timing_and_memory", role, &dir, 0);
            assert_eq!(out.status.code(), Some(FINISHED), "{}", describe(&out));
            read_outcome(&dir)
        };
        let open_peak: u64 = outcome["peak_after_open"].parse().unwrap();
        let write_peak: u64 = outcome["peak_after_write"].parse().unwrap();
        println!(
            "| {role} | {:.0} | {:.0} | {:.0} |",
            mib(open_peak),
            mib(write_peak),
            mib(write_peak.saturating_sub(open_peak))
        );
    }
}
