//! Journey #27 — `db embedding` warns when a config change leaves stored data behind.
//!
//! Cross-crate wiring: `elastane-cli` `Db::Embedding` → pre-write scan of every layer's Memory
//! nodes → registry config write → migration notice on stderr and in `--json`. The notice's own
//! commands (`db reembed --dry-run`, `db reembed`) are then run as printed.
//!
//! The Ollama cases run against a small in-process HTTP server that stands in for the local
//! model server. The fake provider cannot model a mutable artifact digest.
//!
//! Scope guard: these tests assert on stderr text fragments, JSON shape, node counts and exit
//! codes. They do NOT assert on vector contents, scores or ranking order.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use assert_cmd::Command;
use elastane_core::EmbeddingConfig;
use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};
use elastane_engine::DatabaseManager;
use serde_json::Value;

const FAKE_MODEL: &str = "fake-embedding";
const OLLAMA_MODEL: &str = "mock-embed";
const OLLAMA_DIMENSIONS: usize = 8;
const DIGEST_A: &str = "sha256:aaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "sha256:bbbbbbbbbbbbbbbb";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The result of one successful `db embedding --json` run.
struct Embedded {
    json: Value,
    stderr: String,
}

fn embedding_cmd(project: &Project, provider: &str, model: &str, dimensions: usize, force: bool) -> Command {
    let dimensions = dimensions.to_string();
    let mut cmd = project.cmd();
    cmd.args([
        "db",
        "embedding",
        project.slug(),
        "--provider",
        provider,
        "--model",
        model,
        "--dimensions",
        dimensions.as_str(),
        "--api-key-env",
        "UNUSED_FOR_FAKE",
        "--json",
    ]);
    if force {
        cmd.arg("--force");
    }
    cmd
}

fn finish(mut cmd: Command) -> Embedded {
    let assert = cmd.assert().success();
    let output = assert.get_output();
    Embedded {
        json: serde_json::from_slice(&output.stdout).expect("db embedding --json output is valid JSON"),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn configure_fake(project: &Project, model: &str, dimensions: usize, force: bool) -> Embedded {
    finish(embedding_cmd(project, "fake", model, dimensions, force))
}

/// Points a command at a loopback mock and keeps it off any proxy. The CLI's HTTP client honors
/// `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`, which would send loopback traffic elsewhere.
fn use_local_mock(cmd: &mut Command, host: &str) {
    cmd.env("OLLAMA_HOST", host)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
}

fn configure_ollama(project: &Project, mock: &MockOllama) -> Embedded {
    let mut cmd = embedding_cmd(project, "ollama", OLLAMA_MODEL, OLLAMA_DIMENSIONS, false);
    use_local_mock(&mut cmd, &mock.host());
    finish(cmd)
}

/// Ingests three small docs into the project's local database.
fn ingest(project: &Project, root: &Path) {
    let docs = root.join("docs");
    doc_tree(
        &docs,
        &[
            ("README.md", "# Hello\n\nThis is a doc."),
            ("notes/a.md", "# A\n\nPoint A."),
            ("notes/b.md", "# B\n\nPoint B."),
        ],
    );
    let instance = format!("local://{}", project.slug());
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
}

/// Runs `db reembed --all-layers --json`, optionally as a dry run, and returns the report.
fn reembed(project: &Project, dry_run: bool, ollama_host: Option<&str>) -> Value {
    let mut cmd = project.cmd();
    cmd.args(["db", "reembed", project.slug(), "--all-layers", "--json"]);
    if dry_run {
        cmd.arg("--dry-run");
    }
    if let Some(host) = ollama_host {
        use_local_mock(&mut cmd, host);
    }
    let assert = cmd.assert().success();
    serde_json::from_slice(&assert.get_output().stdout).expect("db reembed --json output is valid JSON")
}

fn pending_total(project: &Project) -> u64 {
    let report = reembed(project, true, None);
    report["total_pending"]
        .as_u64()
        .unwrap_or_else(|| panic!("total_pending is a number; got {report}"))
}

fn assert_silent(embedded: &Embedded, case: &str) {
    assert!(
        !embedded.stderr.contains("Migration"),
        "{case}: stderr must carry no notice; got {}",
        embedded.stderr,
    );
    assert!(
        embedded.json.get("migration_notice").is_none(),
        "{case}: JSON must omit migration_notice; got {}",
        embedded.json,
    );
}

fn classification<'a>(embedded: &'a Embedded, case: &str) -> &'a Value {
    let notice = embedded
        .json
        .get("migration_notice")
        .unwrap_or_else(|| panic!("{case}: JSON must carry migration_notice; got {}", embedded.json));
    &notice["classification"]
}

fn count(value: &Value, case: &str) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("{case}: expected a number; got {value}"))
}

/// The arguments of a notice step's command, without the program name.
fn step_args(embedded: &Embedded, step: usize) -> Vec<String> {
    let argv: Vec<String> = embedded.json["migration_notice"]["steps"][step]["command"]
        .as_array()
        .unwrap_or_else(|| panic!("step {step} carries a command; got {}", embedded.json))
        .iter()
        .map(|word| word.as_str().expect("argv word is a string").to_owned())
        .collect();
    assert_eq!(argv[0], "elastane", "argv starts with the program; got {argv:?}");
    argv[1..].to_vec()
}

// ---------------------------------------------------------------------------
// Mock Ollama server
// ---------------------------------------------------------------------------

/// A minimal HTTP server that answers the three Ollama endpoints the CLI uses. The served
/// digest can change between runs, to model `ollama pull` replacing the weights.
struct MockOllama {
    port: u16,
    digest: Arc<Mutex<String>>,
}

impl MockOllama {
    fn start(model: &str, dimensions: usize, digest: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ollama");
        let port = listener.local_addr().expect("mock ollama addr").port();
        let digest = Arc::new(Mutex::new(digest.to_owned()));

        let served_digest = Arc::clone(&digest);
        let model = model.to_owned();
        // The accept loop ends with the test process.
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let digest = Arc::clone(&served_digest);
                let model = model.clone();
                thread::spawn(move || serve_connection(stream, &model, dimensions, &digest));
            }
        });

        Self { port, digest }
    }

    fn set_digest(&self, digest: &str) {
        *self.digest.lock().expect("digest lock") = digest.to_owned();
    }

    /// The `OLLAMA_HOST` value that points the CLI at this server.
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

fn serve_connection(mut stream: TcpStream, model: &str, dimensions: usize, digest: &Mutex<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut request_line = head.lines().next().unwrap_or("").split_whitespace();
    let method = request_line.next().unwrap_or("").to_owned();
    let path = request_line.next().unwrap_or("").to_owned();
    let content_length = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = &buf[header_end..header_end + content_length];

    let (status, payload) = match (method.as_str(), path.as_str()) {
        ("GET", "/api/tags") => {
            let digest = digest.lock().expect("digest lock").clone();
            (
                "200 OK",
                serde_json::json!({ "models": [{ "name": format!("{model}:latest"), "digest": digest }] }),
            )
        }
        ("POST", "/api/show") => (
            "200 OK",
            serde_json::json!({ "capabilities": ["embedding"], "model_info": {} }),
        ),
        ("POST", "/api/embed") => {
            let request: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let inputs = match &request["input"] {
                Value::Array(items) => items.len(),
                _ => 1,
            };
            let embeddings: Vec<Vec<f32>> = (0..inputs)
                .map(|i| (0..dimensions).map(|d| 0.1 + (i + d) as f32 * 0.01).collect())
                .collect();
            ("200 OK", serde_json::json!({ "embeddings": embeddings }))
        }
        _ => ("404 Not Found", serde_json::json!({ "error": "not found" })),
    };

    let payload = payload.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len(),
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// Silent cases
// ---------------------------------------------------------------------------

#[test]
fn empty_fresh_database_is_silent() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let first = configure_fake(&project, FAKE_MODEL, 16, false);

    assert_silent(&first, "first config on an empty database");
    assert!(
        first.json.get("previous_config").is_none(),
        "no previous config exists; got {}",
        first.json,
    );
}

#[test]
fn unchanged_rerun_is_silent() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    configure_fake(&project, FAKE_MODEL, 16, false);
    ingest(&project, tmp.path());
    let rerun = configure_fake(&project, FAKE_MODEL, 16, false);

    assert_silent(&rerun, "unchanged re-run over stamped nodes");
    assert!(
        rerun.json.get("previous_config").is_none(),
        "an identical config is not a change; got {}",
        rerun.json,
    );
}

#[test]
fn revert_to_a_fully_stamped_config_is_silent() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    configure_fake(&project, "fake-embedding-a", 16, false);
    ingest(&project, tmp.path());

    // The change fires: every node is stamped with the old config.
    let changed = configure_fake(&project, "fake-embedding-b", 16, true);
    assert!(
        changed.json.get("migration_notice").is_some(),
        "the change over stamped nodes must fire; got {}",
        changed.json,
    );

    // Nothing was reembedded in between, so every node still carries the first config.
    let reverted = configure_fake(&project, "fake-embedding-a", 16, true);

    assert_silent(&reverted, "revert to the config that stamped every node");
    assert_eq!(
        reverted.json["previous_config"]["model"], "fake-embedding-b",
        "the tuple changed, so the previous config is still reported; got {}",
        reverted.json,
    );
}

// ---------------------------------------------------------------------------
// Firing cases
// ---------------------------------------------------------------------------

#[test]
fn first_config_over_unstamped_nodes_fires() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // No embedding config exists yet, so ingest leaves the nodes unstamped.
    ingest(&project, tmp.path());
    let first = configure_fake(&project, FAKE_MODEL, 16, false);

    assert!(first.stderr.contains("Migration required"), "stderr: {}", first.stderr);
    assert!(
        first.stderr.contains("have no embedding config stamp"),
        "stderr: {}",
        first.stderr,
    );
    assert!(!first.stderr.contains("Migration pending"), "stderr: {}", first.stderr);

    let c = classification(&first, "first config over unstamped nodes");
    let unstamped = count(&c["pending_unstamped"], "pending_unstamped");
    assert!(unstamped > 0, "ingested nodes must be unstamped; got {c}");
    assert_eq!(c["pending_other_stamp"], 0, "got {c}");
    assert_eq!(c["tuple_changed"], true, "a first config counts as a change; got {c}");
    assert_eq!(c["digest"], "unchanged", "got {c}");

    assert!(
        first.json.get("previous_config").is_none(),
        "no previous config existed; got {}",
        first.json,
    );
    assert!(
        first.json["migration_notice"]["config"]["previous"].is_null(),
        "the diff has no previous side; got {}",
        first.json,
    );

    // The scan agrees with what `db reembed` selects.
    assert_eq!(pending_total(&project), unstamped);
}

#[test]
fn tuple_change_over_existing_nodes_fires() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    configure_fake(&project, FAKE_MODEL, 16, false);
    ingest(&project, tmp.path());

    // Without --force the lock denies the change, and nothing is reported or written.
    let mut denied = embedding_cmd(&project, "fake", "fake-embedding-2", 16, false);
    let denied = denied.assert().failure();
    let denied_stderr = String::from_utf8_lossy(&denied.get_output().stderr).into_owned();
    assert!(
        !denied_stderr.contains("Migration required"),
        "a denied change must not emit the notice; stderr: {denied_stderr}",
    );

    let changed = configure_fake(&project, "fake-embedding-2", 16, true);

    assert!(
        changed.stderr.contains("Migration required"),
        "stderr: {}",
        changed.stderr
    );
    assert!(
        changed.stderr.contains("are stamped with a different embedding config"),
        "stderr: {}",
        changed.stderr,
    );
    assert!(
        changed.stderr.contains("the provider, model, or dimensions changed"),
        "stderr: {}",
        changed.stderr,
    );

    let c = classification(&changed, "tuple change over existing nodes");
    let other = count(&c["pending_other_stamp"], "pending_other_stamp");
    assert!(other > 0, "stamped nodes must count as pending; got {c}");
    assert_eq!(c["pending_unstamped"], 0, "got {c}");
    assert_eq!(c["tuple_changed"], true, "got {c}");
    assert_eq!(pending_total(&project), other);
}

#[test]
fn backlog_without_a_new_change_is_still_pending() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    configure_fake(&project, FAKE_MODEL, 16, false);
    ingest(&project, tmp.path());
    let changed = configure_fake(&project, "fake-embedding-2", 16, true);
    let pending = count(
        &classification(&changed, "change that creates the backlog")["pending_other_stamp"],
        "pending_other_stamp",
    );
    assert!(pending > 0);

    // The same config again: nothing changes this run, but the nodes were never migrated.
    let rerun = configure_fake(&project, "fake-embedding-2", 16, false);

    assert!(rerun.stderr.contains("Migration pending"), "stderr: {}", rerun.stderr);
    assert!(
        rerun.stderr.contains("still need re-embedding"),
        "stderr: {}",
        rerun.stderr
    );
    assert!(!rerun.stderr.contains("Migration required"), "stderr: {}", rerun.stderr);

    let c = classification(&rerun, "backlog re-run");
    assert_eq!(c["tuple_changed"], false, "got {c}");
    assert_eq!(c["digest"], "unchanged", "got {c}");
    assert_eq!(c["pending_other_stamp"], pending, "got {c}");
    assert!(
        rerun.json.get("previous_config").is_none(),
        "an identical config reports no previous config; got {}",
        rerun.json,
    );
}

#[test]
fn digest_change_fires_and_reembed_migrates_the_nodes() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let mock = MockOllama::start(OLLAMA_MODEL, OLLAMA_DIMENSIONS, DIGEST_A);

    let first = configure_ollama(&project, &mock);
    assert_silent(&first, "first ollama config on an empty database");
    assert_eq!(first.json["digest"], DIGEST_A, "got {}", first.json);

    ingest(&project, tmp.path());

    // `ollama pull` replaced the weights behind the same model name.
    mock.set_digest(DIGEST_B);
    let changed = configure_ollama(&project, &mock);

    assert!(
        changed.stderr.contains("Migration required"),
        "stderr: {}",
        changed.stderr
    );
    assert!(
        changed.stderr.contains("the model digest changed"),
        "stderr: {}",
        changed.stderr,
    );
    assert!(
        changed
            .stderr
            .contains("run the local Ollama server with the model mock-embed available"),
        "the precondition names the local server; stderr: {}",
        changed.stderr,
    );

    let c = classification(&changed, "digest change");
    let pending = count(&c["pending_other_stamp"], "pending_other_stamp");
    assert!(
        pending > 0,
        "nodes stamped under the old digest must be pending; got {c}"
    );
    assert_eq!(c["digest"], "changed", "got {c}");
    assert_eq!(c["tuple_changed"], false, "only the digest differs; got {c}");
    assert_eq!(
        changed.json["previous_config"]["digest"], DIGEST_A,
        "got {}",
        changed.json
    );
    assert_eq!(changed.json["digest"], DIGEST_B, "got {}", changed.json);
    assert_eq!(
        changed.json["migration_notice"]["steps"][1]["precondition"]["kind"],
        "local_ollama",
    );

    // Reembed migrates exactly the nodes the notice counted.
    let report = reembed(&project, false, Some(&mock.host()));
    assert_eq!(
        report["total_migrated"].as_u64(),
        Some(pending),
        "reembed must migrate every pending node; got {report}",
    );

    // After the migration the same config is silent.
    let settled = configure_ollama(&project, &mock);
    assert_silent(&settled, "re-run after reembed");
    assert_eq!(reembed(&project, true, Some(&mock.host()))["total_pending"], 0);
}

#[test]
fn first_recorded_digest_fires_as_unverified() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let mock = MockOllama::start(OLLAMA_MODEL, OLLAMA_DIMENSIONS, DIGEST_A);

    // `db embedding --provider ollama` always records a digest. A config with none is what an
    // older build left behind, so write that state through the registry.
    {
        let manager = DatabaseManager::open_existing(project.db_dir()).expect("open existing database");
        manager
            .registry()
            .expect("database has a registry")
            .store_embedding_config(&EmbeddingConfig {
                provider: "ollama".to_owned(),
                model: OLLAMA_MODEL.to_owned(),
                dimensions: OLLAMA_DIMENSIONS,
                api_key_env: "UNUSED_FOR_FAKE".to_owned(),
                digest: None,
            })
            .expect("store a digest-less config");
    }

    ingest(&project, tmp.path());
    let recorded = configure_ollama(&project, &mock);

    assert!(
        recorded.stderr.contains("Migration required"),
        "stderr: {}",
        recorded.stderr
    );
    assert!(
        recorded.stderr.contains("nothing proves"),
        "stderr: {}",
        recorded.stderr
    );
    assert!(
        !recorded.stderr.contains("the model digest changed"),
        "a first digest is not a changed digest; stderr: {}",
        recorded.stderr,
    );

    let c = classification(&recorded, "first recorded digest");
    assert_eq!(c["digest"], "unverified", "got {c}");
    assert_eq!(c["tuple_changed"], false, "got {c}");
    assert!(
        count(&c["pending_other_stamp"], "pending_other_stamp") > 0,
        "nodes stamped under the digest-less entry must be pending; got {c}",
    );
    assert!(
        recorded.json["previous_config"]["digest"].is_null(),
        "the previous config had no digest; got {}",
        recorded.json,
    );
    assert_eq!(recorded.json["digest"], DIGEST_A, "got {}", recorded.json);
}

// ---------------------------------------------------------------------------
// JSON shape
// ---------------------------------------------------------------------------

#[test]
fn notice_json_shape_on_a_firing_case() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    configure_fake(&project, FAKE_MODEL, 16, false);
    ingest(&project, tmp.path());
    let changed = configure_fake(&project, "fake-embedding-2", 32, true);
    let json = &changed.json;

    // Top level.
    assert_eq!(json["database"], project.slug(), "got {json}");
    assert_eq!(json["provider"], "fake", "got {json}");
    assert_eq!(json["model"], "fake-embedding-2", "got {json}");
    assert_eq!(json["dimensions"], 32, "got {json}");
    assert!(json["config_id"].is_i64(), "got {json}");
    assert!(
        json.get("digest").is_none(),
        "a digest-less config omits digest; got {json}"
    );
    assert_eq!(
        json["previous_config"],
        serde_json::json!({
            "provider": "fake",
            "model": FAKE_MODEL,
            "dimensions": 16,
        }),
        "got {json}",
    );
    assert!(
        json["previous_config"].get("digest").is_none(),
        "a digest-less config omits digest; got {json}"
    );

    // Notice.
    let notice = &json["migration_notice"];
    assert_eq!(notice["database"], project.slug(), "got {notice}");
    assert_eq!(notice["stale_cache"], "server_embedding_provider", "got {notice}");

    let c = &notice["classification"];
    assert_eq!(c["tuple_changed"], true, "got {c}");
    assert_eq!(c["digest"], "unchanged", "got {c}");
    assert_eq!(c["pending_unstamped"], 0, "got {c}");
    assert!(c["pending_other_stamp"].as_u64().is_some_and(|n| n > 0), "got {c}");

    assert_eq!(notice["config"]["previous"], json["previous_config"], "got {notice}");
    assert_eq!(
        notice["config"]["new"],
        serde_json::json!({
            "provider": "fake",
            "model": "fake-embedding-2",
            "dimensions": 32,
        }),
        "got {notice}",
    );
    assert!(
        notice["config"]["new"].get("digest").is_none(),
        "a digest-less config omits digest; got {notice}"
    );

    // Steps: preview, reembed, start. The last has neither a command nor a precondition.
    let steps = notice["steps"].as_array().expect("steps array");
    assert_eq!(steps.len(), 3, "got {notice}");
    assert_eq!(
        steps[0]["command"],
        serde_json::json!(["elastane", "db", "reembed", "--all-layers", "--dry-run", project.slug()]),
    );
    assert_eq!(steps[0].get("precondition"), None, "got {}", steps[0]);
    assert_eq!(
        steps[1]["command"],
        serde_json::json!(["elastane", "db", "reembed", "--all-layers", project.slug()]),
    );
    assert_eq!(
        steps[1]["precondition"],
        serde_json::json!({ "kind": "provider_credentials", "api_key_env": "UNUSED_FOR_FAKE" }),
    );
    assert!(steps[2].get("command").is_none(), "got {}", steps[2]);
    assert!(steps[2].get("precondition").is_none(), "got {}", steps[2]);

    // The stderr block and the JSON come from one value.
    for step in steps {
        let reason = step["reason"].as_str().expect("step reason");
        assert!(
            changed.stderr.contains(reason),
            "stderr must carry the step reason `{reason}`; stderr: {}",
            changed.stderr,
        );
    }
    assert!(
        changed.stderr.contains(&format!(
            "$ elastane db reembed --all-layers --dry-run {}",
            project.slug()
        )),
        "stderr: {}",
        changed.stderr,
    );
}

// ---------------------------------------------------------------------------
// Forced dimension change, end to end
// ---------------------------------------------------------------------------

/// Bulk-ingests a directory of docs into the project's local database.
fn ingest_dir(project: &Project, docs: &Path) {
    let instance = format!("local://{}", project.slug());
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
}

/// Runs `memory search --explain` against the running server and returns the top hit.
fn top_hit(project: &Project, query: &str, when: &str) -> Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "memory",
            "search",
            query,
            "--instance",
            &instance,
            "--explain",
            "-o",
            "json",
        ])
        .assert()
        .success();
    let json: Value = serde_json::from_slice(&assert.get_output().stdout).expect("memory search JSON");
    json["hits"]
        .as_array()
        .and_then(|hits| hits.first())
        .cloned()
        .unwrap_or_else(|| panic!("{when}: `{query}` must find a hit; got {json}"))
}

fn assert_vector_arm_ran(hit: &Value, when: &str) {
    assert!(
        hit["explain"]["vector_score"].is_number(),
        "{when}: the vector query must contribute to the hit; got {hit}",
    );
}

/// A forced dimension change followed by the notice's own commands must leave vector search
/// working. A failure here means the documented migration leaves the vector index at the old
/// width: reembed never rebuilds it, and the server does not replace it at start.
///
/// The trigger is a retired memory. The vector index is not persisted, so every `serve` start
/// rebuilds it at the configured width over EVERY Memory node, retired ones included. Reembed
/// skips retired nodes, so a retired memory keeps its old-width vector. The rebuild then fails
/// with a dimension mismatch. The server only logs that and runs on without a vector index, so
/// hybrid search silently degrades to text-only. A numeric `vector_score` proves the index exists.
#[test]
fn forced_dimension_change_then_noticed_commands_leave_search_working() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // Two sections at 16 dimensions, ingested locally before any server starts. Removing one
    // section and pruning retires its node, which keeps its 16-dimension vector for good. Nothing
    // writes through a live server, so the in-memory vector index never goes stale.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[(
            "guide.md",
            "# Guide\n\nIntro paragraph.\n\n## Setup\n\nSetup steps to remove.\n",
        )],
    );
    ingest_dir(&project, &docs);
    doc_tree(&docs, &[("guide.md", "# Guide\n\nIntro paragraph.\n")]);
    ingest_dir(&project, &docs);
    // Local ingest embeds nothing, and a re-ingest rewrites the node. So configure and reembed
    // only now, which gives both unstamped nodes their 16-wide vectors. Then retire the orphan.
    configure_fake(&project, FAKE_MODEL, 16, false);
    assert_eq!(reembed(&project, false, None)["total_migrated"], 2);
    let prune = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--force"])
        .assert()
        .success();
    let prune_out = String::from_utf8_lossy(&prune.get_output().stdout).into_owned();
    assert!(prune_out.contains("marked 1 node(s)"), "got:\n{prune_out}");

    // Before the change: a server at 16 dimensions builds the vector index over the stored
    // vectors, and the vector arm finds the surviving node.
    let survivor = {
        let serve = ServeChild::spawn(&project);
        serve.wait_until_ready().expect("serve becomes ready");
        let hit = top_hit(&project, "intro paragraph", "before the dimension change");
        assert_vector_arm_ran(&hit, "before the dimension change (test premise)");
        hit["canonical_id"].as_str().expect("canonical_id").to_owned()
    };

    // The forced change: 16 -> 32 dimensions.
    let changed = configure_fake(&project, FAKE_MODEL, 32, true);
    assert!(
        changed.stderr.contains("Migration required"),
        "stderr: {}",
        changed.stderr
    );
    assert_eq!(
        changed.json["previous_config"]["dimensions"], 16,
        "got {}",
        changed.json
    );
    let c = classification(&changed, "forced dimension change");
    let pending = count(&c["pending_other_stamp"], "pending_other_stamp");
    assert!(
        pending > 0,
        "the memory added at 16 dimensions must be pending; got {c}"
    );
    assert_eq!(c["tuple_changed"], true, "got {c}");

    // The notice's own commands, as printed: preview, then reembed.
    let mut preview = project.cmd();
    preview.args(step_args(&changed, 0)).arg("--json");
    let preview = preview.assert().success();
    let preview: Value = serde_json::from_slice(&preview.get_output().stdout).expect("preview JSON");
    assert_eq!(preview["dry_run"], true, "got {preview}");
    assert_eq!(preview["total_pending"].as_u64(), Some(pending), "got {preview}");
    assert_eq!(preview["total_migrated"], 0, "got {preview}");
    let retired = count(&preview["layers"][0]["retired_cleared"], "preview retired_cleared");
    assert!(retired > 0, "the preview counts the retired memory; got {preview}");

    // Before the reembed the stored vectors have mixed widths. The server refuses to start
    // instead of running without a vector index.
    {
        let mut refused = ServeChild::spawn(&project);
        let status = refused
            .wait_with_timeout(Duration::from_secs(20))
            .expect("serve exits instead of running on mixed widths");
        assert!(!status.success(), "serve must fail on mixed widths");
        let stderr = String::from_utf8_lossy(&refused.stderr_buffer()).into_owned();
        assert!(stderr.contains("db reembed"), "stderr: {stderr}");
    }

    let mut migrate = project.cmd();
    migrate.args(step_args(&changed, 1)).arg("--json");
    let migrate = migrate.assert().success();
    let migrate: Value = serde_json::from_slice(&migrate.get_output().stdout).expect("reembed JSON");
    assert_eq!(
        migrate["total_migrated"].as_u64(),
        Some(pending),
        "reembed must migrate every pending node; got {migrate}",
    );
    assert_eq!(
        migrate["layers"][0]["retired_cleared"].as_u64(),
        Some(retired),
        "reembed must clear the retired nodes the preview counted; got {migrate}"
    );
    assert_eq!(migrate["layers"][0]["dimension_change"], true, "got {migrate}");

    // The third step: start the server on the new configuration, then search.
    let serve = ServeChild::spawn(&project);
    serve
        .wait_until_ready()
        .expect("serve becomes ready after the migration");

    let hit = top_hit(&project, "intro paragraph", "after the dimension change");
    assert_eq!(hit["canonical_id"].as_str(), Some(survivor.as_str()), "got {hit}");
    assert_vector_arm_ran(
        &hit,
        &format!(
            "after the dimension change; serve stderr: {}",
            String::from_utf8_lossy(&serve.stderr_buffer())
        ),
    );

    // No check on a memory added after the change:
    // spec/bugs/20261018-gql-writes-do-not-update-vector-index.md

    // The server logs a failed index build and keeps running, so the log is the second witness.
    let stderr = String::from_utf8_lossy(&serve.stderr_buffer()).into_owned();
    for fragment in ["failed to create indexes", "dimension mismatch"] {
        assert!(
            !stderr.to_lowercase().contains(fragment),
            "serve logged `{fragment}` after the restart: this is the dimension-change rebuild bug \
             (spec/bugs/20261018-reembed-never-rebuilds-index-on-dimension-change.md); a retired \
             memory still holds an old-width vector; stderr: {stderr}",
        );
    }
}
