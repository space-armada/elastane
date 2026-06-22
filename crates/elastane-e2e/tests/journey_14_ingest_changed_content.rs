//! Journey #14 — editing a source page updates in place, not as a duplicate.
//!
//! Cross-crate wiring: `elastane-cli` `IngestDocs` → `ingest_docs::run_local`
//! → the shared `memory_ingest` service → `engine` `upsert_node`. A section
//! whose body changed re-ingests as an in-place update (the predecessor is
//! soft-deleted and replaced under the same canonical ID), so the live
//! ingested-doc node count is unchanged and the run does not error with
//! "node already exists" — the divergence the shared service was built to fix.
//!
//! Scope guard: asserts on JSON exit/shape, the `db gc scan` node count, and
//! the layer set. It does NOT inspect chunk text or embeddings.

use std::path::Path;

use elastane_e2e::{Project, doc_tree, layer_ids, tempdir};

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

fn gc_scan(project: &Project) -> String {
    let assert = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--dry-run"])
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone()).expect("gc scan stdout is utf8")
}

#[test]
fn editing_a_section_updates_in_place() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    // A two-section guide plus a second single-section file: three nodes total.
    let guide_v1 = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nOriginal setup steps.\n";
    doc_tree(
        &docs,
        &[("guide.md", guide_v1), ("other.md", "# Other\n\nUnrelated content.")],
    );

    let first = ingest(&project, &docs);
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "no errors; got {first}",
    );
    let scan_after_first = gc_scan(&project);
    assert!(
        scan_after_first.contains("3 ingested-doc nodes scanned"),
        "expected 3 ingested-doc nodes after first run; got:\n{scan_after_first}",
    );

    // Edit one section's body; the heading (and thus the canonical ID) is
    // unchanged, so this is an in-place update of that section.
    let guide_v2 = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nRevised setup steps with more detail.\n";
    doc_tree(&docs, &[("guide.md", guide_v2)]);

    // Re-ingest must succeed (the legacy local path errored on "already
    // exists"); the changed section updates rather than duplicating.
    let second = ingest(&project, &docs);
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "editing and re-ingesting must not error; got {second}",
    );

    let scan_after_edit = gc_scan(&project);
    assert!(
        scan_after_edit.contains("3 ingested-doc nodes scanned"),
        "an in-place update must not grow the live node set; got:\n{scan_after_edit}",
    );
    assert!(
        scan_after_edit.contains("0 orphan candidates"),
        "the updated section's predecessor is retired, not left as an orphan; got:\n{scan_after_edit}",
    );

    // A third, unchanged run converges: still no duplicates, still no orphans.
    let third = ingest(&project, &docs);
    assert!(
        third["errors"].as_array().expect("errors array").is_empty(),
        "no errors; got {third}",
    );
    let scan_after_third = gc_scan(&project);
    assert!(
        scan_after_third.contains("3 ingested-doc nodes scanned"),
        "convergence: live node set stays at three; got:\n{scan_after_third}",
    );

    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "edits and re-ingests resolve the same writable layer",
    );
}
