//! Gated CI invariants for wiki retrieval — the enforced half of the wiki
//! evaluation harness (the tuning-sensitive recall/precision grid stays a
//! non-gated dev report in `benches/wiki_eval.rs`).
//!
//! These run on every PR inside the e2e suite. They are deliberately
//! tuning-invariant: they assert correctness properties that ordinary
//! ranking/chunking tuning must never break, over the same hand-authored
//! fixtures the dev report scores against.
//!
//! Three invariants:
//!
//! * **No duplicates on unchanged re-ingest** — re-ingesting the identical
//!   corpus creates no second node (`db gc … scan` node count is stable) and
//!   search returns each `canonical_id` at most once.
//! * **Stale/deleted flagging** — removing a section from an ingested page
//!   leaves its node behind the file's high-water mark, so `db gc … scan` flags
//!   it as an orphan candidate.
//! * **Binary must-hit recall** — every `must_hit` query recalls its `primary`
//!   section within the top-k.
//!
//! All three use only the deterministic BM25 text path: no embedding provider
//! is configured, so the auto-launched server indexes `Memory.body` for text
//! and search runs text-only — no fake-vector fusion noise.
//!
//! Scope guard: asserts only on observable CLI output — `db gc` stdout and the
//! `memory search --json` `hits` membership (resolved through `canonical_id`).
//! Never on score, rank order, or fusion internals. Must-hit recall is a top-k
//! membership check (like journey #3's "presence of a hit"), not a rank
//! assertion.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use elastane_e2e::wiki_eval::{Section, load_wiki_query_set, resolve_section, wiki_corpus_dir};
use elastane_e2e::{Project, ServeChild, copy_dir_all, tempdir};

/// Top-k cutoff for the must-hit gate and the duplicate-result scan. Matches the
/// dev report's `MAX_K`; the recorded baseline has `recall_primary@10 = 1.0`, so
/// the gate has margin against legitimate ranking tuning.
const K: usize = 10;

/// Runs `ingest-docs --bulk … --json` over `dir` in local mode and returns the
/// parsed report. Local ingest runs in-process and exits, so no server is left
/// holding the advisory lock.
fn ingest(project: &Project, dir: &Path) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            dir.to_str().expect("utf8 corpus path"),
            "--instance",
            &instance,
            "--json",
        ])
        .assert()
        .success();
    serde_json::from_slice(&assert.get_output().stdout).expect("ingest-docs --json is valid JSON")
}

/// Returns the `db gc … scan --all-layers --dry-run` stdout as a string.
fn gc_scan(project: &Project) -> String {
    let assert = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--dry-run"])
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone()).expect("gc scan stdout is utf8")
}

/// Parses the `<N> ingested-doc nodes scanned` integer from `db gc` stdout.
/// Used to compare live node counts across re-ingests without hard-coding the
/// corpus size (which grows as cases are added).
fn scanned_node_count(scan_stdout: &str) -> u64 {
    let marker = " ingested-doc nodes scanned";
    let idx = scan_stdout
        .find(marker)
        .unwrap_or_else(|| panic!("gc scan stdout missing node count; got:\n{scan_stdout}"));
    scan_stdout[..idx]
        .rsplit(char::is_whitespace)
        .find(|tok| !tok.is_empty())
        .and_then(|tok| tok.parse().ok())
        .unwrap_or_else(|| panic!("could not parse node count from gc scan stdout:\n{scan_stdout}"))
}

/// Runs `memory search "<query>" --k <K> -o json` against the running server and
/// returns the `(page, section_anchor)` of every hit that resolves to an
/// ingested doc chunk, deduplicated for membership tests.
fn searched_sections(project: &Project, query: &str) -> HashSet<Section> {
    search_canonical_ids(project, query)
        .iter()
        .filter_map(|id| resolve_section(id))
        .collect()
}

/// Runs `memory search "<query>" --k <K> -o json` and returns the ordered list
/// of `canonical_id`s in the `hits` array (one entry per hit, duplicates kept so
/// callers can detect them).
fn search_canonical_ids(project: &Project, query: &str) -> Vec<String> {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "memory",
            "search",
            query,
            "--k",
            &K.to_string(),
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("memory search --json is valid JSON");
    json["hits"]
        .as_array()
        .expect("search response has a hits array")
        .iter()
        .filter_map(|hit| hit["canonical_id"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn reingesting_unchanged_corpus_creates_no_duplicates() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let corpus = wiki_corpus_dir();

    // First ingest: a clean writable layer, no orphans.
    let first = ingest(&project, &corpus);
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "first ingest must not error; got {first}",
    );
    let scan_first = gc_scan(&project);
    assert!(
        scan_first.contains("0 orphan candidates"),
        "no orphans after first ingest; got:\n{scan_first}",
    );
    let count_first = scanned_node_count(&scan_first);
    assert!(
        count_first > 0,
        "first ingest should scan some nodes; got:\n{scan_first}"
    );

    // Re-ingest the identical corpus: every chunk is an Unchanged upsert, so the
    // live node count is unchanged and nothing is orphaned — no duplicates.
    let second = ingest(&project, &corpus);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "re-ingest must not error; got {second}",
    );
    let scan_second = gc_scan(&project);
    assert!(
        scan_second.contains("0 orphan candidates"),
        "no orphans after unchanged re-ingest; got:\n{scan_second}",
    );
    assert_eq!(
        scanned_node_count(&scan_second),
        count_first,
        "unchanged re-ingest must not duplicate nodes; got:\n{scan_second}",
    );

    // Duplicate-result rate: each query returns every canonical_id at most once.
    // Searching auto-launches a server (it indexes Memory.body at startup), so it
    // runs after the lock-taking gc scans above.
    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");
    for query in &load_wiki_query_set().queries {
        let ids = search_canonical_ids(&project, &query.text);
        let distinct: HashSet<&String> = ids.iter().collect();
        assert_eq!(
            distinct.len(),
            ids.len(),
            "query `{}` ({}) returned a duplicate canonical_id: {:?}",
            query.id,
            query.text,
            ids,
        );
    }
    drop(serve);
}

#[test]
fn removed_section_is_flagged_as_stale() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // Work on a mutable copy of the read-only fixture corpus.
    let corpus = tmp.path().join("corpus");
    copy_dir_all(&wiki_corpus_dir(), &corpus);

    let first = ingest(&project, &corpus);
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "first ingest must not error; got {first}",
    );
    let scan_first = gc_scan(&project);
    assert!(
        scan_first.contains("0 orphan candidates"),
        "no orphans after first ingest; got:\n{scan_first}",
    );

    // Remove a section from a still-present page: its node is left behind the
    // file's high-water mark on re-ingest, so gc flags it as an orphan.
    remove_last_section(&corpus.join("services/billing-worker.md"));
    let second = ingest(&project, &corpus);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "re-ingest after section removal must not error; got {second}",
    );
    let scan_drift = gc_scan(&project);
    assert!(
        scan_drift.contains("orphan candidate(s)") && !scan_drift.contains("0 orphan candidates"),
        "the removed section should be flagged as stale; got:\n{scan_drift}",
    );
}

#[test]
fn must_hit_queries_recall_primary_section() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let ingested = ingest(&project, &wiki_corpus_dir());
    assert!(
        ingested["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingested}",
    );

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let set = load_wiki_query_set();
    let must_hit: Vec<_> = set.queries.iter().filter(|q| q.must_hit).collect();
    assert!(
        !must_hit.is_empty(),
        "expected at least one must_hit query in the fixtures",
    );

    for case in must_hit {
        let retrieved = searched_sections(&project, &case.text);
        for primary in case.primary_sections() {
            assert!(
                retrieved.contains(&primary),
                "must-hit query `{}` ({}) did not recall primary section {:?} within top-{K}; retrieved {:?}",
                case.id,
                case.text,
                primary,
                retrieved,
            );
        }
    }
    drop(serve);
}

/// Rewrites `page` with its last `##` section (and everything after it) removed,
/// simulating an operator deleting a section. Content-agnostic: it cuts at the
/// last second-level heading, so it survives corpus edits as long as the page
/// keeps at least one `##` section.
fn remove_last_section(page: &Path) {
    let content = fs::read_to_string(page).expect("read corpus page");
    let lines: Vec<&str> = content.lines().collect();
    let cut = lines
        .iter()
        .rposition(|line| line.starts_with("## "))
        .expect("page has a `##` section to remove");
    let kept = lines[..cut].join("\n");
    fs::write(page, format!("{kept}\n")).expect("rewrite corpus page without its last section");
}
