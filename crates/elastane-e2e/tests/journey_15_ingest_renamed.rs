//! Journey #15 — renamed sources: whole-file identity vs. section drift.
//!
//! Two complementary cases:
//!
//! * Whole-file rename — a file moved to a new path mints a new path-derived
//!   identity; the old node stays live in its own per-file namespace and is
//!   *not* auto-flagged by the orphan high-water mark. Retiring it is an
//!   operator-controlled prune, by design.
//! * Section-heading rename — renaming a heading inside a still-present file
//!   leaves the old anchor's node behind the file's high-water mark, so
//!   `db gc … scan` flags it; soft-marking it then lets `db gc … lineage`
//!   bridge the drift with a `SUPERSEDES` successor.
//!
//! Scope guard: asserts on JSON exit/shape and `db gc` stdout (candidate and
//! successor counts), never on chunk text, scores, or embeddings.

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
fn whole_file_rename_creates_new_identity_and_is_not_auto_flagged() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("a.md", "# A\n\nStable content."),
            ("keep.md", "# Keep\n\nUnrelated content."),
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

    // Rename a.md -> c.md on disk (identical content), then re-ingest.
    fs::rename(docs.join("a.md"), docs.join("c.md")).expect("rename a.md to c.md");

    let second = ingest(&project, &docs);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "renaming and re-ingesting must not error; got {second}",
    );

    // The new path mints a fresh node; the old path's node persists. Each sits
    // alone in its per-file namespace, so the high-water mark flags none of
    // them — the deleted original is surfaced only by an operator prune.
    let scan_second = gc_scan_dry_run(&project);
    assert!(
        scan_second.contains("3 ingested-doc nodes scanned"),
        "whole-file rename adds the new node and keeps the old; got:\n{scan_second}",
    );
    assert!(
        scan_second.contains("0 orphan candidates"),
        "a whole-file rename is not auto-flagged (operator-controlled lifecycle); got:\n{scan_second}",
    );
}

#[test]
fn section_heading_rename_drifts_and_is_bridged_by_lineage() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    // Keep the renamed section's body identical across versions so the lineage
    // body-similarity match to the successor is unambiguous.
    let guide_v1 = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nThe shared setup steps.\n";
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

    // Rename the `## Setup` heading to `## Installation`, keeping its body. The
    // old anchor's node is left behind the file's high-water mark on re-ingest.
    let guide_v2 = "# Guide\n\nIntro paragraph.\n\n## Installation\n\nThe shared setup steps.\n";
    doc_tree(&docs, &[("guide.md", guide_v2)]);
    let second = ingest(&project, &docs);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "got {second}"
    );

    // The stale old-anchor node is flagged as an orphan candidate.
    let scan_drift = gc_scan_dry_run(&project);
    assert!(
        scan_drift.contains("1 orphan candidate(s)"),
        "the renamed section's old anchor should be flagged; got:\n{scan_drift}",
    );

    // Soft-mark the orphan (1 of 3 live nodes exceeds the 10% cap, so --force).
    let mark = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--force"])
        .assert()
        .success();
    let mark_out = String::from_utf8(mark.get_output().stdout.clone()).expect("gc scan stdout is utf8");
    assert!(
        mark_out.contains("marked 1 node(s)"),
        "the orphan should be soft-marked; got:\n{mark_out}",
    );

    // Lineage detects a live successor for the soft-marked orphan and would
    // emit a SUPERSEDES edge. --force bypasses the mass-edge cap; --dry-run
    // keeps it an inspection.
    let lineage = project
        .cmd()
        .args([
            "db",
            "gc",
            project.slug(),
            "lineage",
            "--all-layers",
            "--dry-run",
            "--force",
        ])
        .assert()
        .success();
    let lineage_out = String::from_utf8(lineage.get_output().stdout.clone()).expect("gc lineage stdout is utf8");
    assert!(
        lineage_out.contains("1 successor"),
        "lineage should find one successor for the renamed section; got:\n{lineage_out}",
    );
}
