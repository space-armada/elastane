//! Journey #17 — local and remote ingestion converge on the same identities.
//!
//! Cross-crate wiring: a local `ingest-docs` run (`run_local` → shared
//! `memory_ingest` service) writes the corpus; a second run of the *same*
//! corpus over HTTP (`run_remote` → `serve` `/memory/add-batch` → the same
//! shared service) must recognize every chunk as already present. Because the
//! canonical IDs are deterministic and mode-independent, the remote pass is an
//! all-`Unchanged` upsert: the live ingested-doc node set does not grow and no
//! second writable layer appears. If the two modes minted different IDs, the
//! remote pass would duplicate every node.
//!
//! No embedding provider is configured, so neither mode embeds — keeping the
//! comparison to identity and upsert behavior, which is what mode parity means.
//!
//! Scope guard: asserts on JSON exit/shape, the `db gc scan` node count, and
//! the layer set. It does NOT inspect chunk text or embeddings.

use std::path::Path;

use elastane_e2e::{Project, ServeChild, doc_tree, free_tcp_port, layer_ids, tempdir};

fn ingest_json(project: &Project, docs: &Path, instance: &str) -> serde_json::Value {
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            docs.to_str().expect("utf8 path"),
            "--instance",
            instance,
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
fn local_then_remote_ingest_converges_without_duplicates() {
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

    // Local ingest: three single-section files become three nodes.
    let local_instance = format!("local://{}", project.slug());
    let local = ingest_json(&project, &docs, &local_instance);
    assert_eq!(local["processed"], 3, "got {local}");
    assert!(
        local["errors"].as_array().expect("errors array").is_empty(),
        "no errors; got {local}",
    );
    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "local write creates exactly the `e2e` layer",
    );
    let scan_after_local = gc_scan(&project);
    assert!(
        scan_after_local.contains("3 ingested-doc nodes scanned"),
        "expected 3 ingested-doc nodes after local run; got:\n{scan_after_local}",
    );

    // Remote ingest of the same corpus through a TCP server.
    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");

    let remote = ingest_json(&project, &docs, &serve.base_url());
    assert_eq!(remote["processed"], 3, "got {remote}");
    assert!(
        remote["errors"].as_array().expect("errors array").is_empty(),
        "remote ingest must not error; got {remote}",
    );

    // Stop the server before opening the database directly for inspection.
    drop(serve);

    // The remote pass recognized the local nodes by their canonical IDs, so the
    // live set is unchanged — proof the two modes produce equivalent identities
    // and update behavior.
    let scan_after_remote = gc_scan(&project);
    assert!(
        scan_after_remote.contains("3 ingested-doc nodes scanned"),
        "remote ingest of the same corpus must not duplicate nodes; got:\n{scan_after_remote}",
    );
    assert!(
        scan_after_remote.contains("0 orphan candidates"),
        "no drift between modes; got:\n{scan_after_remote}",
    );
    assert_eq!(
        layer_ids(project.db_dir()),
        vec!["e2e".to_owned()],
        "remote ingest resolves the same layer; no second layer appears",
    );
}
