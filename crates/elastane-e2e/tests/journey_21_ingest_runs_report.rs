//! Journey #21 — `ingest-runs list` / `show` surfaces the run report.
//!
//! Cross-crate wiring: local `ingest-docs` persists chunks through the shared
//! `memory_ingest::persist_batch` service, which writes the compact outcome
//! report onto the layer-local `IngestionRun` node. A subsequent
//! `ingest-runs list --instance local://<slug>` auto-launches the server and
//! reads the report back through the data-plane `LayerStack` read path, so the
//! same report the service wrote is the report the operator sees.
//!
//! The corpus includes a secret-bearing doc rejected under the default policy,
//! so the journey also proves the rejection lands as a bounded exception and
//! that the matched bytes never appear in the CLI output.
//!
//! Scope guard: asserts on JSON shape, counts, the exception entry, and the
//! no-leak contract. It does NOT assert on chunk text or timestamps.

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

/// Synthetic AWS key the scanner rejects under the default `reject` policy.
const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

#[test]
fn ingest_runs_list_and_show_report_outcomes() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("README.md", "# Hello\n\nThis is a clean doc."),
            ("notes/a.md", "# A\n\nPoint A is clean."),
            (
                "secret.md",
                &format!("# Secret\n\naws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\""),
            ),
        ],
    );

    let instance = format!("local://{}", project.slug());

    // Ingest locally (direct DB, no server); the secret chunk is rejected but the
    // run still completes and records the report.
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

    // The data-plane query needs a reachable server; run one insecure so the
    // read does not require a token. It opens the same database the local ingest
    // wrote, after that ingest released the lock.
    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    // Read the run back through the data-plane CLI.
    let list_assert = project
        .cmd()
        .args(["ingest-runs", "list", "--instance", &instance, "-o", "json"])
        .assert()
        .success();

    let list_stdout = list_assert.get_output().stdout.clone();
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_stdout).expect("ingest-runs list --json output is valid JSON");

    let runs = list_json["runs"].as_array().expect("runs array; got {list_json}");
    assert_eq!(runs.len(), 1, "exactly one ingestion run recorded; got {list_json}");
    let run = &runs[0];

    let report = &run["report"];
    assert!(
        report["created"].as_u64().expect("created count") >= 2,
        "two clean docs create at least two chunks; got {report}"
    );
    assert_eq!(
        report["total_exceptions"], 1,
        "the secret doc is the single rejection exception; got {report}"
    );
    let exceptions = report["exceptions"].as_array().expect("exceptions array");
    assert_eq!(exceptions.len(), 1, "got {report}");
    assert_eq!(exceptions[0]["kind"], "secret_rejected", "got {report}");
    assert!(
        exceptions[0]["rule_id"].is_string(),
        "exception names the rule; got {report}"
    );

    // No-leak contract end-to-end: the matched bytes appear nowhere in output.
    let list_text = String::from_utf8(list_stdout).expect("utf8 stdout");
    assert!(
        !list_text.contains(SYNTHETIC_AKIA_KEY),
        "ingest-runs list leaked the matched secret bytes"
    );

    // `show` resolves the same run by its UUID and renders its detail.
    let run_uuid = run["run_uuid"].as_str().expect("run_uuid present").to_owned();
    let show_assert = project
        .cmd()
        .args(["ingest-runs", "show", &run_uuid, "--instance", &instance, "-o", "json"])
        .assert()
        .success();

    let show_text = String::from_utf8(show_assert.get_output().stdout.clone()).expect("utf8 stdout");
    let show_json: serde_json::Value =
        serde_json::from_slice(&show_assert.get_output().stdout).expect("ingest-runs show --json is valid JSON");
    let shown = show_json.as_array().expect("show returns an array of runs");
    assert_eq!(shown.len(), 1, "got {show_json}");
    assert_eq!(shown[0]["run_uuid"], run_uuid, "got {show_json}");
    assert!(
        !show_text.contains(SYNTHETIC_AKIA_KEY),
        "ingest-runs show leaked the matched secret bytes"
    );

    drop(serve);
}
