//! Journey #23 — decree lifecycle over the CLI: create, revise, flip, clear.
//!
//! Cross-crate wiring: a real `elastane serve --insecure` binds the project
//! Unix socket; `memory add --decree`, `memory update`, `memory clear-decree`,
//! and `memory history` resolve `--instance local://<slug>` to the socket,
//! exercising the axum router → engine → layer storage path end-to-end.
//!
//! Scope guard: this test asserts on JSON shape, exit code, the reported
//! cleared strength, and the recorded timeline action. It does NOT assert on
//! resolution precedence or search behavior (covered by engine tests).

use elastane_e2e::{Project, ServeChild, tempdir};

#[test]
fn decree_create_revise_and_clear_over_cli() {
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

    // Create: author a binding decree.
    let add_assert = project
        .cmd()
        .args([
            "memory",
            "add",
            "S3 buckets must not be public",
            "--decree",
            "binding",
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

    // Revise: a plain update changes the text and must preserve the decree.
    project
        .cmd()
        .args([
            "memory",
            "update",
            &canonical_id,
            "S3 buckets must never be public",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();

    // Flip: change strength from binding to advisory.
    project
        .cmd()
        .args([
            "memory",
            "update",
            &canonical_id,
            "S3 buckets must never be public",
            "--decree",
            "advisory",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();

    // Clear: demote to an ordinary fact; the response reports the cleared strength.
    let clear_assert = project
        .cmd()
        .args([
            "memory",
            "clear-decree",
            &canonical_id,
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let clear_json: serde_json::Value =
        serde_json::from_slice(&clear_assert.get_output().stdout).expect("clear-decree JSON");
    assert_eq!(
        clear_json["previous_strength"].as_str(),
        Some("advisory"),
        "clear must report the flipped strength; got {clear_json}"
    );

    // The audit trail ends with a dedicated ClearDecree action.
    let history_assert = project
        .cmd()
        .args([
            "memory",
            "history",
            &canonical_id,
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let history_json: serde_json::Value =
        serde_json::from_slice(&history_assert.get_output().stdout).expect("history JSON");
    let entries = history_json["entries"].as_array().expect("entries array");
    let last_action = entries.last().expect("at least one entry")["action"].as_str();
    assert_eq!(
        last_action,
        Some("ClearDecree"),
        "clearing a decree must record a ClearDecree action; got {history_json}"
    );

    drop(serve);
}
