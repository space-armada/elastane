//! Journey #26 — certification staleness after `memory update` over the CLI.
//!
//! Cross-crate wiring: a real `elastane serve --insecure` binds the project
//! Unix socket; `memory add`, `memory certify`, `memory update`, and
//! `memory search` resolve `--instance local://<slug>` to the socket,
//! exercising the axum router → engine → layer storage path end-to-end.
//!
//! Scope guard: this test asserts that editing a certified fact's content
//! retains the certification but flips its badge to `stale`, and that
//! `--certified-only` then drops it. Current-badge surfacing and the filter on
//! an unchanged fact are covered by journey #25.

use elastane_e2e::{Project, ServeChild, tempdir};

#[test]
fn updating_a_certified_fact_makes_it_stale() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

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

    // Author and certify a fact; it starts current.
    let (canonical_id, layer_id) = add_fact(&project, &instance, "database failover procedure alpha");
    project
        .cmd()
        .args([
            "memory",
            "certify",
            &canonical_id,
            "--layer",
            &layer_id,
            "--ref",
            "https://tracker.example/REVIEW-42",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();

    let before = search(&project, &instance, &["failover procedure"]);
    assert_eq!(
        certification_of(&before, &canonical_id),
        Some(Some("current")),
        "a freshly certified fact must show a current badge; got {before}"
    );

    // Edit the content. The query term survives so the fact stays a candidate.
    project
        .cmd()
        .args([
            "memory",
            "update",
            &canonical_id,
            "database failover procedure alpha revised",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();

    // The certification is retained but now stale: content no longer matches
    // the reviewed fingerprint.
    let after = search(&project, &instance, &["failover procedure"]);
    assert_eq!(
        certification_of(&after, &canonical_id),
        Some(Some("stale")),
        "editing content must retain the certification as stale; got {after}"
    );

    // `--certified-only` keeps only current certifications, so the stale fact
    // is dropped.
    let certified_only = search(&project, &instance, &["failover procedure", "--certified-only"]);
    assert_eq!(
        certification_of(&certified_only, &canonical_id),
        None,
        "a stale certification must not pass --certified-only; got {certified_only}"
    );

    drop(serve);
}

/// Adds a fact and returns its `(canonical_id, layer_id)`.
fn add_fact(project: &Project, instance: &str, body: &str) -> (String, String) {
    let assert = project
        .cmd()
        .args(["memory", "add", body, "--instance", instance, "-o", "json"])
        .assert()
        .success();
    let json: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).expect("memory add JSON");
    let canonical_id = json["canonical_id"].as_str().expect("canonical_id present").to_owned();
    let layer_id = json["layer_id"].as_str().expect("layer_id present").to_owned();
    (canonical_id, layer_id)
}

/// Runs `memory search <extra args> -o json` and returns the parsed response.
fn search(project: &Project, instance: &str, extra: &[&str]) -> serde_json::Value {
    let mut args = vec!["memory", "search"];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--instance", instance, "-o", "json"]);
    let assert = project.cmd().args(args).assert().success();
    serde_json::from_slice(&assert.get_output().stdout).expect("memory search JSON")
}

/// Resolves a hit by `canonical_id` and reports its certification badge:
/// `None` when the hit is absent, `Some(None)` when present but uncertified,
/// `Some(Some(status))` when it carries a badge.
fn certification_of<'a>(response: &'a serde_json::Value, canonical_id: &str) -> Option<Option<&'a str>> {
    let hits = response["hits"].as_array().expect("hits array");
    let hit = hits.iter().find(|h| h["canonical_id"].as_str() == Some(canonical_id))?;
    Some(hit.get("certification").and_then(|v| v.as_str()))
}
