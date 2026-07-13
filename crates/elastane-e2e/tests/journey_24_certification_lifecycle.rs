//! Journey #24 — certification lifecycle over the CLI: certify then revoke.
//!
//! Cross-crate wiring: a real `elastane serve --insecure` binds the project
//! Unix socket; `memory add`, `memory certify`, `memory revoke-certification`,
//! and `memory history` resolve `--instance local://<slug>` to the socket,
//! exercising the axum router → engine → layer storage path end-to-end.
//!
//! Scope guard: this test asserts on JSON shape, exit code, the reported
//! certifier, and the recorded timeline actions. It does NOT assert on search
//! surfacing or staleness (covered elsewhere). Under `--insecure` no certifier
//! grant is required; grant enforcement is covered by the server
//! access-control tests.

use elastane_e2e::{Project, ServeChild, tempdir};

#[test]
fn certify_and_revoke_over_cli() {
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

    // Author an ordinary fact.
    let add_assert = project
        .cmd()
        .args([
            "memory",
            "add",
            "Database failover runs in under five minutes",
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
        .expect("canonical_id present")
        .to_owned();
    let layer_id = add_json["layer_id"].as_str().expect("layer_id present").to_owned();

    // Certify the fact with an external review reference.
    let certify_assert = project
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
    let certify_json: serde_json::Value =
        serde_json::from_slice(&certify_assert.get_output().stdout).expect("certify JSON");
    assert_eq!(
        certify_json["reference"].as_str(),
        Some("https://tracker.example/REVIEW-42"),
        "certify must echo the review reference; got {certify_json}"
    );
    assert!(
        certify_json["certified_by"].as_str().is_some_and(|s| !s.is_empty()),
        "certify must report a server-derived certifier; got {certify_json}"
    );

    // The audit trail records a CertifyFact action.
    assert_eq!(
        last_history_action(&project, &instance, &canonical_id),
        Some("CertifyFact".to_owned()),
        "certifying must record a CertifyFact action"
    );

    // Revoke: the marker is removed and the fact survives.
    project
        .cmd()
        .args([
            "memory",
            "revoke-certification",
            &canonical_id,
            "--layer",
            &layer_id,
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();

    // The audit trail ends with a distinct RevokeCertification action.
    assert_eq!(
        last_history_action(&project, &instance, &canonical_id),
        Some("RevokeCertification".to_owned()),
        "revoking must record a RevokeCertification action"
    );

    drop(serve);
}

/// Returns the `action` of the most recent timeline entry for `canonical_id`.
fn last_history_action(project: &Project, instance: &str, canonical_id: &str) -> Option<String> {
    let history_assert = project
        .cmd()
        .args(["memory", "history", canonical_id, "--instance", instance, "-o", "json"])
        .assert()
        .success();
    let history_json: serde_json::Value =
        serde_json::from_slice(&history_assert.get_output().stdout).expect("history JSON");
    let entries = history_json["entries"].as_array().expect("entries array");
    entries
        .last()
        .and_then(|entry| entry["action"].as_str())
        .map(str::to_owned)
}
