//! Journey #25 — certification surfacing in `memory search` via the CLI.
//!
//! Cross-crate wiring: a real `elastane serve --insecure` binds the project
//! Unix socket; `memory add`, `memory certify`, and `memory search` resolve
//! `--instance local://<slug>` to the socket, exercising the axum router →
//! engine → layer storage path end-to-end.
//!
//! Scope guard: this test asserts that a certified fact carries a `current`
//! certification badge on a search hit, and that `--certified-only` keeps it
//! while dropping an uncertified fact. It does NOT assert on staleness or on
//! ranking (certification never boosts rank).

use elastane_e2e::{Project, ServeChild, tempdir};

#[test]
fn certified_only_filters_and_badges_search_hits() {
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

    // Two facts share a query term so both are search candidates.
    let (certified_id, layer_id) = add_fact(&project, &instance, "database failover procedure alpha");
    let (plain_id, _) = add_fact(&project, &instance, "database failover procedure beta");

    // Certify only the first fact.
    project
        .cmd()
        .args([
            "memory",
            "certify",
            &certified_id,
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

    // Unfiltered search surfaces both facts. The certified one carries a
    // `current` badge; the other carries none.
    let all_hits = search(&project, &instance, &["failover procedure"]);
    assert_eq!(
        certification_of(&all_hits, &certified_id),
        Some(Some("current")),
        "certified fact must show a current badge; got {all_hits}"
    );
    assert_eq!(
        certification_of(&all_hits, &plain_id),
        Some(None),
        "uncertified fact must omit the certification badge; got {all_hits}"
    );

    // `--certified-only` keeps the certified fact and drops the uncertified one.
    let certified_hits = search(&project, &instance, &["failover procedure", "--certified-only"]);
    assert_eq!(
        certification_of(&certified_hits, &certified_id),
        Some(Some("current")),
        "certified fact must survive --certified-only; got {certified_hits}"
    );
    assert_eq!(
        certification_of(&certified_hits, &plain_id),
        None,
        "uncertified fact must be dropped by --certified-only; got {certified_hits}"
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
