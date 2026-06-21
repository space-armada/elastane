//! Journey #12 — real `init` then first server write provisions the layer.
//!
//! Cross-crate wiring: `elastane-cli` `Init` → a tiers-only database, then a
//! running `elastane serve --insecure` handles a `memory add` whose
//! no-session write path resolves through
//! `engine::DatabaseManager::ensure_writable_layer`, creating the principal's
//! own writable layer on the first write. A subsequent `memory search` finds
//! the inserted node, and the registry then holds exactly that one layer.
//!
//! Scope guard: this test asserts on JSON shape, exit code, the presence of a
//! hit, and the set of registered layers. It does NOT assert on score, rank
//! order, or ranking field values.

use std::fs;

use elastane_e2e::{Project, ServeChild, init_cmd, layer_ids, tempdir};

#[test]
fn init_then_server_memory_add_creates_writable_layer() {
    let tmp = tempdir();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let project_dir = tmp.path().join("project-server");
    fs::create_dir_all(&project_dir).expect("create project dir");

    // Real init: a database with tiers but no layers.
    init_cmd(&home, &project_dir).assert().success();

    let project = Project::existing(&home, "project-server");
    assert!(
        layer_ids(project.db_dir()).is_empty(),
        "init must not create any layer; got {:?}",
        layer_ids(project.db_dir()),
    );

    project
        .cmd()
        .args([
            "db",
            "embedding",
            project.slug(),
            "--provider",
            "fake",
            "--model",
            "fake-embedding",
            "--dimensions",
            "16",
            "--api-key-env",
            "UNUSED_FOR_FAKE",
            "--json",
        ])
        .assert()
        .success();

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let instance = format!("local://{}", project.slug());

    // First server write: creates the principal's own writable layer.
    let add_assert = project
        .cmd()
        .args([
            "memory",
            "add",
            "the quick brown fox jumps over the lazy dog",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let add_json: serde_json::Value = serde_json::from_slice(&add_assert.get_output().stdout).expect("memory add JSON");
    let canonical_id = add_json["canonical_id"]
        .as_str()
        .expect("canonical_id present in memory add response")
        .to_owned();
    assert!(!canonical_id.is_empty(), "canonical_id is non-empty; got {add_json}");

    // The node is retrievable through the same server, proving the created
    // layer holds the write.
    let search_assert = project
        .cmd()
        .args(["memory", "search", "quick fox", "--instance", &instance, "-o", "json"])
        .assert()
        .success();
    let search_json: serde_json::Value =
        serde_json::from_slice(&search_assert.get_output().stdout).expect("memory search JSON");
    let hits = search_json["hits"].as_array().expect("hits array; got {search_json}");
    assert!(
        hits.iter()
            .any(|h| h["canonical_id"].as_str() == Some(canonical_id.as_str())),
        "added canonical_id {canonical_id} should appear in search hits; got {search_json}",
    );

    // Stop the server before inspecting the registry: `layer_ids` takes the
    // advisory lock the running server holds.
    drop(serve);

    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "the first server write should create exactly the `e2e` writable layer",
    );
}
