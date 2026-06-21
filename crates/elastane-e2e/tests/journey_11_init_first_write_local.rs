//! Journey #11 — real `init` then first local write provisions the layer.
//!
//! Cross-crate wiring: `elastane-cli` `Init` → a tiers-only database, then
//! `IngestDocs` → `ingest_docs::run_local` → `engine::DatabaseManager::ensure_writable_layer`
//! creates the principal's own writable layer on the first write (locking the
//! tier hierarchy), and a second identical ingest resolves the same layer
//! without creating another.
//!
//! Unlike the bootstrap-based journeys, this one runs the real `init` wizard
//! and then writes, proving the documented `init` → first-write happy path
//! rather than a pre-seeded layer.
//!
//! Scope guard: this test asserts on JSON shape, exit code, and the set of
//! registered layers. It does NOT assert on chunk text, embeddings, or counts
//! beyond presence.

use std::fs;

use elastane_e2e::{Project, doc_tree, init_cmd, layer_ids, tempdir};

#[test]
fn init_then_local_ingest_creates_writable_layer_once() {
    let tmp = tempdir();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let project_dir = tmp.path().join("project-local");
    fs::create_dir_all(&project_dir).expect("create project dir");

    // Real init: a database with tiers but no layers.
    init_cmd(&home, &project_dir).assert().success();

    let project = Project::existing(&home, "project-local");
    assert!(
        layer_ids(project.db_dir()).is_empty(),
        "init must not create any layer; got {:?}",
        layer_ids(project.db_dir()),
    );

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("README.md", "# Hello\n\nThis is a doc."),
            ("notes/a.md", "# A\n\nPoint A."),
        ],
    );
    let instance = format!("local://{}", project.slug());

    // First write: creates the principal's own writable layer.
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
    let parsed: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("ingest docs --json output is valid JSON");
    assert_eq!(parsed["processed"], 2, "got {parsed}");

    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "first write should create exactly the `e2e` writable layer",
    );

    // Second identical write: resolves the same layer, creates no second one.
    project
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

    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "re-running the write must not create a second layer",
    );
}
