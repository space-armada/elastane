//! Journey #13 — re-ingesting unchanged docs creates no duplicates.
//!
//! Cross-crate wiring: `elastane-cli` `IngestDocs` → `ingest_docs::run_local`
//! → the shared `memory_ingest` service → `engine` `upsert_node` read-compare.
//! The second run over identical Markdown must recognize every chunk as an
//! `Unchanged` upsert, leaving the live ingested-doc node set unchanged and
//! creating no second writable layer.
//!
//! The authoritative no-duplicate signal is the live ingested-doc node count
//! reported by `db gc … scan` (the `ingest-docs --json` summary deliberately
//! omits per-chunk upsert outcomes on real writes, so its counts cannot
//! distinguish a fresh write from a no-op re-ingest).
//!
//! Scope guard: asserts on JSON exit/shape, the `db gc scan` node count, and
//! the registered layer set. It does NOT inspect chunk text or embeddings.

use elastane_e2e::{Project, doc_tree, layer_ids, tempdir};

/// Runs `ingest-docs --bulk … --json` and returns the parsed report.
fn ingest(project: &Project, docs: &std::path::Path) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            docs.to_str().expect("utf8 path"),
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

#[test]
fn reingesting_unchanged_docs_creates_no_duplicates() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("README.md", "# Hello\n\nThis is a doc."),
            ("notes/a.md", "# A\n\nPoint A."),
            ("notes/b.md", "# B\n\nPoint B."),
        ],
    );

    // First run: three single-section files become three ingested-doc nodes.
    let first = ingest(&project, &docs);
    assert_eq!(first["processed"], 3, "got {first}");
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "no errors; got {first}",
    );
    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "first write creates exactly the `e2e` writable layer",
    );

    let scan_after_first = gc_scan(&project);
    assert!(
        scan_after_first.contains("3 ingested-doc nodes scanned"),
        "expected 3 ingested-doc nodes after first run; got:\n{scan_after_first}",
    );
    assert!(
        scan_after_first.contains("0 orphan candidates"),
        "no orphans after first run; got:\n{scan_after_first}",
    );

    // Second run over identical input: every chunk is an Unchanged upsert, so
    // the live node count is unchanged — no duplicates.
    let second = ingest(&project, &docs);
    assert_eq!(second["processed"], 3, "got {second}");
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "no errors; got {second}",
    );

    let scan_after_second = gc_scan(&project);
    assert!(
        scan_after_second.contains("3 ingested-doc nodes scanned"),
        "re-ingest must not duplicate nodes; got:\n{scan_after_second}",
    );
    assert!(
        scan_after_second.contains("0 orphan candidates"),
        "no orphans after re-ingest; got:\n{scan_after_second}",
    );
    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "re-running the write must not create a second layer",
    );
}
