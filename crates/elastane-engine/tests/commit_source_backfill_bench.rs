//! Timing harness for the commit-source backfill that runs when a database opens.
//!
//! It is ignored, so `make test` skips it. Run it with `make bench-commit-source-backfill`, which builds in release
//! mode and prints one table. The numbers belong to the machine that ran them.
//!
//! A layer of commits with no source key is opened the way a server opens it after an upgrade. The open runs the pass,
//! so its wall time is what a probe waits behind and what a local client's startup waits for. A second open with the
//! marker cleared scans commits that already hold their key and stamps nothing. The harness asserts that the pass
//! grows no faster than the commit count.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use elastane_core::Database as GrafeoDB;
use elastane_core::{LayerId, TierHierarchy, TierName};
use elastane_engine::DatabaseManager;
use elastane_engine::commit_source_backfill::{preview_layer, write_backfill_marker};
use grafeo::Value;

const SIZES: [usize; 3] = [10_000, 25_000, 50_000];

/// How much slower the pass at the largest size may be than a linear extrapolation from the smallest. Allowing the
/// factor absorbs cache and allocator noise. A quadratic pass would miss it by a wide margin.
const GROWTH_SLACK: f64 = 2.5;

fn hierarchy() -> TierHierarchy {
    let names = ["shared", "user"].map(|t| TierName::new(t).unwrap());
    TierHierarchy::new(names.to_vec()).unwrap()
}

fn layer() -> LayerId {
    LayerId::new("alice").unwrap()
}

fn insert_commit(db: &GrafeoDB, n: usize) {
    let sha = format!("{n:040x}");
    let repository = "github.com/org/web";
    let mut params = HashMap::new();
    params.insert(
        "id".to_owned(),
        Value::String(format!("ingest:commit:{repository}:{sha}").into()),
    );
    params.insert("repo".to_owned(), Value::String(repository.into()));
    params.insert("sha".to_owned(), Value::String(sha.into()));
    params.insert(
        "body".to_owned(),
        Value::String(format!("Commit {n}\n\nA change to the web service that touches a few files.").into()),
    );
    db.session()
        .execute_with_params(
            "INSERT (:Memory {canonical_id: $id, repository: $repo, commit_sha: $sha, body: $body})",
            params,
        )
        .unwrap();
}

fn build(dir: &Path, size: usize) {
    let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
    manager
        .create_layer(
            &layer(),
            "Alice",
            &TierName::new("user").unwrap(),
            None,
            &BTreeMap::from([("handle".to_owned(), "alice".to_owned())]),
        )
        .unwrap();
    let db = manager.get_layer(&layer()).unwrap();
    for n in 0..size {
        insert_commit(&db, n);
    }
    assert!(write_backfill_marker(&db, None).unwrap());
}

struct Run {
    size: usize,
    stamping_open: Duration,
    scanning_open: Duration,
    marked_open: Duration,
}

fn run(size: usize) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let started = Instant::now();
    build(dir.path(), size);
    println!("built {size} commits in {:?}", started.elapsed());

    let started = Instant::now();
    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let stamping_open = started.elapsed();
    let db = manager.get_layer(&layer()).unwrap();
    let report = preview_layer(&db).unwrap();
    assert_eq!(report.changed(), 0, "the open stamped every commit");
    assert_eq!(report.unchanged, size as u64);
    assert!(write_backfill_marker(&db, None).unwrap());
    // The layer file stays locked until the last handle to it goes.
    drop(db);
    drop(manager);

    let started = Instant::now();
    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let scanning_open = started.elapsed();
    drop(manager);

    let started = Instant::now();
    let manager = DatabaseManager::open_existing(dir.path()).unwrap();
    let marked_open = started.elapsed();
    drop(manager);

    Run {
        size,
        stamping_open,
        scanning_open,
        marked_open,
    }
}

#[test]
#[ignore = "timing harness, run with make bench-commit-source-backfill"]
fn the_backfill_pass_grows_no_faster_than_the_commit_count() {
    let runs: Vec<Run> = SIZES.iter().map(|size| run(*size)).collect();

    println!(
        "{:>10} {:>16} {:>16} {:>16}",
        "commits", "open+stamp", "open+scan", "open marked"
    );
    for run in &runs {
        println!(
            "{:>10} {:>16?} {:>16?} {:>16?}",
            run.size, run.stamping_open, run.scanning_open, run.marked_open
        );
    }

    let small = &runs[0];
    let large = &runs[runs.len() - 1];
    let linear = small.stamping_open.as_secs_f64() * (large.size as f64 / small.size as f64);
    assert!(
        large.stamping_open.as_secs_f64() <= linear * GROWTH_SLACK,
        "{} commits took {:?}, over {GROWTH_SLACK}x the linear extrapolation of {linear:.1}s from {} commits",
        large.size,
        large.stamping_open,
        small.size
    );
}
