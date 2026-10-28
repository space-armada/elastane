//! Journey #7 — `sync` from project A to project B (local-only).
//!
//! Cross-crate wiring: `elastane-cli` `Sync` command → `engine::sync_local_layers`
//! reading the source layer's timeline directly and writing into the
//! target layer. This exercises the CLI's `cmd_sync` composition; the
//! direct engine path is covered separately in `engine::sync_local_layers`
//! library tests.
//!
//! Both projects start as tiers-only databases (no seeded layer). Each
//! project's writable layer is created on its first write through the
//! create-on-first-write path: project A via a server-backed `memory add`,
//! project B via a local `ingest-docs`. Both writes resolve the actor
//! `ELASTANE_USER=e2e`, so both layers are named `e2e`. `sync` requires its
//! target layer to already exist, so provisioning B with a real write is what
//! gives `sync` somewhere to write into.
//!
//! Scope guard: this test asserts on JSON shape, exit code, and the
//! presence of the node after sync. It does NOT assert on score, fusion
//! weights, or rank order.

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

fn provision_sync_layer(project: &Project, directory: &std::path::Path) {
    doc_tree(directory, &[("seed.md", "# Seed\n\nA sync fixture.")]);
    project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            directory.to_str().unwrap(),
            "--instance",
            &format!("local://{}", project.slug()),
            "--json",
        ])
        .assert()
        .success();
}

#[test]
fn configured_sync_once_keeps_running_after_a_rule_fails() {
    let tmp = tempdir();
    let source = Project::bootstrap_with_slug(tmp.path(), "source");
    let target = Project::bootstrap_with_slug(tmp.path(), "target");
    provision_sync_layer(&source, &tmp.path().join("source-docs"));
    provision_sync_layer(&target, &tmp.path().join("target-docs"));
    let config = tmp.path().join("sync.toml");
    std::fs::write(
        &config,
        r#"
[[sync]]
id = "broken"
from = { instance = "local://source", layer = "missing" }
to = { instance = "local://target", layer = "e2e" }
schedule = "daily"
[[sync]]
id = "working"
from = { instance = "local://source", layer = "e2e" }
to = { instance = "local://target", layer = "e2e" }
schedule = "daily"
"#,
    )
    .unwrap();
    let result = source
        .cmd()
        .args([
            "sync",
            "--run-config",
            "--config",
            config.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .assert()
        .failure();
    let output: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(output["reports"][0]["rule_id"], "working");
    assert_eq!(output["errors"][0]["rule_id"], "broken");
    assert!(output["reports"][0]["report"]["scanned"].as_u64().unwrap() > 0);
}

#[test]
fn configured_sync_full_selects_rules_and_bypasses_the_schedule() {
    let tmp = tempdir();
    let source = Project::bootstrap_with_slug(tmp.path(), "source");
    let target = Project::bootstrap_with_slug(tmp.path(), "target");
    provision_sync_layer(&source, &tmp.path().join("source-docs"));
    provision_sync_layer(&target, &tmp.path().join("target-docs"));
    let config = tmp.path().join("sync.toml");
    std::fs::write(
        &config,
        r#"
[[sync]]
id = "broken"
from = { instance = "local://source", layer = "missing" }
to = { instance = "local://target", layer = "e2e" }
schedule = "daily"
[[sync]]
id = "working"
from = { instance = "local://source", layer = "e2e" }
to = { instance = "local://target", layer = "e2e" }
schedule = "daily"
"#,
    )
    .unwrap();
    for _ in 0..2 {
        let result = source
            .cmd()
            .args([
                "sync",
                "--run-config",
                "--config",
                config.to_str().unwrap(),
                "--full",
                "--rule",
                "working",
                "--json",
            ])
            .assert()
            .success();
        let output: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
        assert_eq!(output["reports"].as_array().unwrap().len(), 1);
        assert_eq!(output["reports"][0]["rule_id"], "working");
        assert!(output["reports"][0]["report"]["scanned"].as_u64().unwrap() > 0);
        assert!(output["errors"].as_array().unwrap().is_empty());
    }
    let result = source
        .cmd()
        .args([
            "sync",
            "--run-config",
            "--config",
            config.to_str().unwrap(),
            "--full",
            "--json",
        ])
        .assert()
        .failure();
    let output: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(output["errors"][0]["rule_id"], "broken");
    assert_eq!(output["reports"][0]["rule_id"], "working");
}

#[test]
fn sync_copies_node_from_project_a_to_project_b() {
    let tmp = tempdir();
    let project_a = Project::bootstrap_with_slug(tmp.path(), "a");
    let project_b = Project::bootstrap_with_slug(tmp.path(), "b");

    // Spawn a server for project A so we can write a memory through the
    // server transport (memory add via local:// without a running server
    // would hit the auto-launch path, which doesn't pass --insecure). This
    // first write creates A's `e2e` writable layer.
    let serve_a = ServeChild::spawn(&project_a);
    serve_a.wait_until_ready().expect("serve_a ready");

    let instance_a = format!("local://{}", project_a.slug());
    let add_assert = project_a
        .cmd()
        .args([
            "memory",
            "add",
            "syncable memory",
            "--instance",
            &instance_a,
            "-o",
            "json",
        ])
        .assert()
        .success();

    let add_json: serde_json::Value = serde_json::from_slice(&add_assert.get_output().stdout).expect("memory add JSON");
    let canonical_id = add_json["canonical_id"]
        .as_str()
        .expect("canonical_id present")
        .to_owned();

    drop(serve_a);

    // Provision project B's writable layer with a local first write. `sync`
    // only opens its target layer (it never creates one), so B needs an `e2e`
    // layer to exist before the sync runs. A local ingest creates it and leaves
    // the database quiescent for the direct-engine sync that follows.
    let seed = tmp.path().join("seed");
    doc_tree(&seed, &[("seed.md", "# Seed\n\nProvision the target layer.")]);
    let instance_b = format!("local://{}", project_b.slug());
    project_b
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            seed.to_str().expect("utf8 path"),
            "--instance",
            &instance_b,
            "--json",
        ])
        .assert()
        .success();

    // sync uses direct engine access; both DBs must be quiescent.
    let sync_assert = project_a
        .cmd()
        .args([
            "sync",
            "--source-db-dir",
            project_a.db_dir().to_str().expect("utf8"),
            "--source-layer",
            "e2e",
            "--target-db-dir",
            project_b.db_dir().to_str().expect("utf8"),
            "--target-layer",
            "e2e",
            "--json",
        ])
        .assert()
        .success();

    let sync_json: serde_json::Value =
        serde_json::from_slice(&sync_assert.get_output().stdout).expect("sync --json output is valid JSON");

    assert!(
        sync_json["imported"].as_u64().expect("imported number") >= 1,
        "expected at least one node imported; got {sync_json}",
    );
    assert!(
        sync_json["scanned"].as_u64().expect("scanned number") >= 1,
        "expected at least one node scanned; got {sync_json}",
    );

    // Verify the node now lives in project B by querying through a server.
    let serve_b = ServeChild::spawn(&project_b);
    serve_b.wait_until_ready().expect("serve_b ready");
    project_b
        .cmd()
        .args(["memory", "get", &canonical_id, "--instance", &instance_b, "-o", "json"])
        .assert()
        .success();
    drop(serve_b);
}

#[test]
fn configured_full_preview_leaves_rule_due_and_recovery_requires_selection() {
    let tmp = tempdir();
    let source = Project::bootstrap_with_slug(tmp.path(), "source");
    let target = Project::bootstrap_with_slug(tmp.path(), "target");
    provision_sync_layer(&source, &tmp.path().join("source-docs"));
    provision_sync_layer(&target, &tmp.path().join("target-docs"));
    let config = tmp.path().join("sync.toml");
    std::fs::write(
        &config,
        r#"
[[sync]]
id = "preview"
from = { instance = "local://source", layer = "e2e" }
to = { instance = "local://target", layer = "e2e" }
schedule = "daily"
"#,
    )
    .unwrap();
    for flag in ["--force", "--accept-fork"] {
        let result = source
            .cmd()
            .args([
                "sync",
                "--run-config",
                "--config",
                config.to_str().unwrap(),
                "--full",
                flag,
            ])
            .assert()
            .failure();
        assert!(String::from_utf8_lossy(&result.get_output().stderr).contains("require --rule"));
    }
    let result = source
        .cmd()
        .args([
            "sync",
            "--run-config",
            "--config",
            config.to_str().unwrap(),
            "--full",
            "--dry-run",
            "--json",
        ])
        .assert()
        .success();
    let preview: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let report = &preview["reports"][0]["report"];
    assert_eq!(report["dry_run"], true);
    assert!(!report["imported_ids"].as_array().unwrap().is_empty());
    let result = source
        .cmd()
        .args([
            "sync",
            "--run-config",
            "--config",
            config.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .assert()
        .success();
    let applied: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(applied["reports"][0]["rule_id"], "preview");
    assert_eq!(applied["reports"][0]["report"]["dry_run"], false);
    source.cmd().args(["db", "regenerate-id", "source"]).assert().success();
}
