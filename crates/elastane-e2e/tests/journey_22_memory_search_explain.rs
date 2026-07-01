//! Journey #22 — `memory search --explain` via `local://`.
//!
//! Cross-crate wiring: a real `elastane serve --insecure` binds the project
//! Unix socket; `memory search --explain` resolves `--instance local://<slug>`
//! to the running socket, exercising the opt-in explain path through the
//! axum router → engine → layer storage.
//!
//! Scope guard: this test asserts on JSON shape — the presence of an
//! `explain` breakdown when requested and its absence when not. It does NOT
//! assert on score values or ranking order (see journey #3).

use elastane_e2e::{Project, ServeChild, tempdir};

#[test]
fn explain_flag_adds_a_per_hit_breakdown_only_when_requested() {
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

    // Without --explain: no breakdown field on the hit.
    let plain_assert = project
        .cmd()
        .args(["memory", "search", "quick fox", "--instance", &instance, "-o", "json"])
        .assert()
        .success();
    let plain_json: serde_json::Value =
        serde_json::from_slice(&plain_assert.get_output().stdout).expect("memory search JSON");
    let plain_hits = plain_json["hits"].as_array().expect("hits array; got {plain_json}");
    let plain_hit = plain_hits
        .iter()
        .find(|h| h["canonical_id"].as_str() == Some(canonical_id.as_str()))
        .unwrap_or_else(|| panic!("added canonical_id {canonical_id} should appear in search hits; got {plain_json}"));
    assert!(
        plain_hit.get("explain").is_none(),
        "explain field must be absent when --explain was not requested; got {plain_hit}"
    );

    // With --explain: the hit carries a breakdown.
    let explain_assert = project
        .cmd()
        .args([
            "memory",
            "search",
            "quick fox",
            "--instance",
            &instance,
            "--explain",
            "-o",
            "json",
        ])
        .assert()
        .success();
    let explain_json: serde_json::Value =
        serde_json::from_slice(&explain_assert.get_output().stdout).expect("memory search --explain JSON");
    let explain_hits = explain_json["hits"].as_array().expect("hits array; got {explain_json}");
    let explain_hit = explain_hits
        .iter()
        .find(|h| h["canonical_id"].as_str() == Some(canonical_id.as_str()))
        .unwrap_or_else(|| {
            panic!("added canonical_id {canonical_id} should appear in search hits; got {explain_json}")
        });

    let breakdown = explain_hit
        .get("explain")
        .unwrap_or_else(|| panic!("explain field must be present when --explain was requested; got {explain_hit}"));
    assert!(
        breakdown.get("classification").is_some(),
        "explain breakdown should carry a classification; got {breakdown}"
    );
    assert!(
        breakdown.get("text_score").is_some(),
        "a text query was searched, so text_score should be present; got {breakdown}"
    );

    drop(serve);
}
