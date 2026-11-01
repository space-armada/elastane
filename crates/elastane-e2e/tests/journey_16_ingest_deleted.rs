//! Journey #16 — deleted sources: whole-file vs. section removal.
//!
//! Two complementary cases:
//!
//! * Whole-file delete of an unnamed source — removing a file and re-ingesting
//!   leaves the old node alone in its per-file namespace, so the orphan
//!   high-water mark does not flag it. A plain directory names no source, so
//!   its run records no listing and nothing can judge the file deleted. A
//!   named source (a git repo with a remote, or a corpus) does record one, and
//!   GC flags its deleted files; see journey #33.
//! * Section removal — deleting a section from a still-present file leaves the
//!   removed anchor's node behind the file's high-water mark, so `db gc … scan`
//!   flags it and an operator-run prune (`--force`) retires it, after which a
//!   re-scan is clean.
//!
//! Scope guard: asserts on JSON exit/shape and `db gc` stdout (candidate and
//! node counts), never on chunk text, scores, or embeddings.

use std::fs;
use std::path::Path;

use elastane_e2e::{Project, doc_tree, tempdir};

fn ingest(project: &Project, docs: &Path) -> serde_json::Value {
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

fn gc_scan_dry_run(project: &Project) -> String {
    let assert = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--dry-run"])
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone()).expect("gc scan stdout is utf8")
}

#[test]
fn whole_file_delete_of_an_unnamed_source_is_not_flagged() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("a.md", "# A\n\nDoomed content."),
            ("b.md", "# B\n\nSurviving content."),
        ],
    );

    let first = ingest(&project, &docs);
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "got {first}"
    );
    let scan_first = gc_scan_dry_run(&project);
    assert!(
        scan_first.contains("2 ingested-doc nodes scanned"),
        "expected 2 ingested-doc nodes after first run; got:\n{scan_first}",
    );

    // Delete a.md, then re-ingest the surviving corpus.
    fs::remove_file(docs.join("a.md")).expect("remove a.md");
    let second = ingest(&project, &docs);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "re-ingest after delete must not error; got {second}",
    );

    // The deleted file's node persists (alone in its namespace). The run named
    // no source, so no listing judged the file deleted.
    let scan_second = gc_scan_dry_run(&project);
    assert!(
        scan_second.contains("2 ingested-doc nodes scanned"),
        "the deleted file's node persists until pruned; got:\n{scan_second}",
    );
    assert!(
        scan_second.contains("0 orphan candidates"),
        "a whole-file delete of an unnamed source is not flagged; got:\n{scan_second}",
    );
}

#[test]
fn section_removal_is_flagged_and_pruned() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    let guide_v1 = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nSetup steps to remove.\n";
    doc_tree(&docs, &[("guide.md", guide_v1)]);

    let first = ingest(&project, &docs);
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "got {first}"
    );
    let scan_first = gc_scan_dry_run(&project);
    assert!(
        scan_first.contains("2 ingested-doc nodes scanned"),
        "expected 2 ingested-doc nodes after first run; got:\n{scan_first}",
    );

    // Remove the `## Setup` section entirely, then re-ingest. Its node is left
    // behind the file's high-water mark.
    let guide_v2 = "# Guide\n\nIntro paragraph.\n";
    doc_tree(&docs, &[("guide.md", guide_v2)]);
    let second = ingest(&project, &docs);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "got {second}"
    );

    let scan_drift = gc_scan_dry_run(&project);
    assert!(
        scan_drift.contains("1 orphan candidate(s)"),
        "the removed section should be flagged; got:\n{scan_drift}",
    );

    // Operator prune: --force clears the 10% mass-mark cap (1 of 2 live nodes).
    let prune = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--force"])
        .assert()
        .success();
    let prune_out = String::from_utf8(prune.get_output().stdout.clone()).expect("gc scan stdout is utf8");
    assert!(
        prune_out.contains("marked 1 node(s)"),
        "the removed section should be marked; got:\n{prune_out}",
    );

    // After the prune the layer is clean: the retired node is excluded.
    let scan_after_prune = gc_scan_dry_run(&project);
    assert!(
        scan_after_prune.contains("0 orphan candidates"),
        "no orphans remain after prune; got:\n{scan_after_prune}",
    );
    assert!(
        scan_after_prune.contains("1 ingested-doc nodes scanned"),
        "only the surviving section node remains; got:\n{scan_after_prune}",
    );
}
