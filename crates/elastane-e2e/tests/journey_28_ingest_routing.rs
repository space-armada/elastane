//! Journey #28 — ingestion runs route to a shared tier by branch.
//!
//! Cross-crate wiring: `route add` and `shared-layer create` write the registry. `ingest-docs` and `ingest-commits`
//! detect the branch with git, find the repo's `.elastane.toml`, and call `/route/resolve` before they write. Each
//! batch then carries the routing input, which the server checks again before it writes to the shared layer.
//!
//! The journey covers a routed run, a refused detached run and its two remedies, a feature branch that stays in the
//! identity layer, a database with no rules, and a local run that routes the same way.
//!
//! Scope guard: asserts on the target each run reports, exit status, and where the doc nodes landed. It does NOT
//! inspect chunk text or embeddings.

use std::path::{Path, PathBuf};
use std::process::Command;

use elastane_e2e::{Project, ServeChild, commit_file, free_tcp_port, git_repo, layer_ids, tempdir};

/// The ID `shared-layer create project --selector project=web` derives.
const SHARED_LAYER: &str = "@shared/project/project=web";

const CONFIG: &str = "[project.selectors]\nproject = \"web\"\n\n[ingest]\ndefault_branch = \"main\"\n";

fn git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A repo on `main` with a root `.elastane.toml`, a doc under `docs/`, and one source commit.
fn routed_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    git_repo(&repo);
    commit_file(&repo, ".elastane.toml", CONFIG, "chore: add config");
    commit_file(
        &repo,
        "docs/guide.md",
        "# Guide\n\nHow the web app works.\n",
        "docs: add guide",
    );
    commit_file(&repo, "src/app.txt", "app\n", "feat: add app");
    repo
}

fn str_path(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

/// Creates the shared layer and the `main -> project` rule straight in the registry.
fn add_rule_and_shared_layer(project: &Project) {
    project
        .cmd()
        .args([
            "shared-layer",
            "create",
            "project",
            "--selector",
            "project=web",
            "--confirm",
            "--db-dir",
        ])
        .arg(project.db_dir())
        .assert()
        .success();
    project
        .cmd()
        .args(["route", "add", "project", "--default-branch", "--db-dir"])
        .arg(project.db_dir())
        .assert()
        .success();
}

fn json_run(project: &Project, args: &[&str]) -> serde_json::Value {
    let assert = project.cmd().args(args).arg("--json").assert().success();
    serde_json::from_slice(&assert.get_output().stdout).expect("--json output is valid JSON")
}

fn docs_run(project: &Project, repo: &Path, instance: &str, extra: &[&str]) -> serde_json::Value {
    let docs = repo.join("docs");
    let mut args = vec![
        "ingest-docs",
        "--bulk",
        "--directory",
        str_path(&docs),
        "--instance",
        instance,
    ];
    args.extend_from_slice(extra);
    json_run(project, &args)
}

fn commits_run(project: &Project, repo: &Path, instance: &str, extra: &[&str]) -> serde_json::Value {
    let mut args = vec![
        "ingest-commits",
        "--bulk",
        "--repo",
        str_path(repo),
        "--repo-name",
        "fixture/repo",
        "--instance",
        instance,
    ];
    args.extend_from_slice(extra);
    json_run(project, &args)
}

/// How many ingested-doc nodes `db gc scan` finds in one layer. The database must be quiescent.
fn doc_nodes_in(project: &Project, layer: &str) -> usize {
    let assert = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--layer", layer, "--dry-run"])
        .assert()
        .success();
    let out = String::from_utf8(assert.get_output().stdout.clone()).expect("utf8");
    let marker = " ingested-doc nodes scanned";
    let end = out.find(marker).unwrap_or_else(|| panic!("no scan count in:\n{out}"));
    let digits: String = out[..end]
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("no count before the marker in:\n{out}"))
}

fn target_of(report: &serde_json::Value) -> (&str, &str) {
    let target = &report["target"];
    (
        target["tier"]
            .as_str()
            .unwrap_or_else(|| panic!("no target tier in {report}")),
        target["layer_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no target layer in {report}")),
    )
}

#[test]
fn a_default_branch_run_lands_in_the_shared_layer_and_a_detached_run_is_refused() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    add_rule_and_shared_layer(&project);
    let repo = routed_repo(tmp.path());

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    // `docs/` has no config of its own, so it inherits the repo root's file, selectors and default branch included.
    let docs = docs_run(&project, &repo, &url, &[]);
    assert_eq!(docs["errors"].as_array().expect("errors array").len(), 0, "got {docs}");
    assert_eq!(target_of(&docs), ("project", SHARED_LAYER), "got {docs}");

    // A remote dry run resolves the route too, so it names the target before anything is written.
    let dry = commits_run(&project, &repo, &url, &["--dry-run"]);
    assert_eq!(target_of(&dry), ("project", SHARED_LAYER), "got {dry}");

    let commits = commits_run(&project, &repo, &url, &[]);
    assert_eq!(target_of(&commits), ("project", SHARED_LAYER), "got {commits}");
    assert!(commits["processed"].as_u64().expect("processed") >= 2, "got {commits}");

    // A feature branch matches no rule and stays in the identity layer.
    git(&repo, &["checkout", "--quiet", "-b", "feature/x"]);
    let feature = docs_run(&project, &repo, &url, &[]);
    assert_eq!(target_of(&feature), ("user", "e2e"), "got {feature}");

    // CI checks out a detached commit. With a shared rule the run is refused before it writes.
    git(&repo, &["checkout", "--quiet", "--detach", "main"]);
    let refused = project
        .cmd()
        .args([
            "ingest-commits",
            "--bulk",
            "--repo-name",
            "fixture/repo",
            "--instance",
            &url,
            "--repo",
        ])
        .arg(&repo)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).to_string();
    assert!(stderr.contains("detached"), "got: {stderr}");
    assert!(stderr.contains("--branch"), "got: {stderr}");

    // `--branch` declares the branch and routes the detached run to the shared layer.
    let declared = commits_run(&project, &repo, &url, &["--branch", "main"]);
    assert_eq!(target_of(&declared), ("project", SHARED_LAYER), "got {declared}");

    // `--target-tier` skips the rules and writes the identity layer.
    let own = commits_run(&project, &repo, &url, &["--target-tier", "user"]);
    assert_eq!(target_of(&own), ("user", "e2e"), "got {own}");

    // The flags conflict, and `HEAD` names no branch.
    project
        .cmd()
        .args(["ingest-commits", "--bulk", "--branch", "main", "--target-tier", "user"])
        .assert()
        .failure();
    project
        .cmd()
        .args(["ingest-commits", "--bulk", "--branch", "HEAD"])
        .assert()
        .failure();

    // Stop the server before opening the database directly.
    drop(serve);

    assert!(
        doc_nodes_in(&project, SHARED_LAYER) > 0,
        "the shared layer holds the docs"
    );
    assert!(
        doc_nodes_in(&project, "e2e") > 0,
        "the feature-branch run wrote the identity layer"
    );
}

#[test]
fn an_auth_off_session_never_writes_a_shared_layer_for_a_run_no_rule_matches() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    // The only layer is a shared one that the repo's selectors activate. A rule exists, but it names another branch.
    project
        .cmd()
        .args([
            "shared-layer",
            "create",
            "project",
            "--selector",
            "project=web",
            "--confirm",
            "--db-dir",
        ])
        .arg(project.db_dir())
        .assert()
        .success();
    project
        .cmd()
        .args(["route", "add", "project", "--branch", "release", "--db-dir"])
        .arg(project.db_dir())
        .assert()
        .success();
    let repo = routed_repo(tmp.path());

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    let docs = docs_run(&project, &repo, &url, &[]);
    assert_eq!(target_of(&docs), ("user", "e2e"), "got {docs}");

    // The session's writable layer is the identity layer, not the only layer that is active.
    drop(serve);
    assert!(doc_nodes_in(&project, "e2e") > 0, "the run wrote the identity layer");
    assert_eq!(
        doc_nodes_in(&project, SHARED_LAYER),
        0,
        "nothing reached the shared layer"
    );
}

/// The argv of every run in `layer`, read back through `ingest-runs list`.
fn run_argvs(project: &Project, url: &str, config: &Path, layer: &str) -> Vec<Vec<String>> {
    let assert = project
        .cmd()
        .args([
            "ingest-runs",
            "list",
            "--layer",
            layer,
            "-o",
            "json",
            "--instance",
            url,
            "--project",
        ])
        .arg(config)
        .assert()
        .success();
    let listed: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).expect("valid JSON");
    listed["runs"]
        .as_array()
        .unwrap_or_else(|| panic!("no runs array in {listed}"))
        .iter()
        .map(|run| {
            run["argv"]
                .as_array()
                .unwrap_or_else(|| panic!("no argv in {run}"))
                .iter()
                .map(|arg| arg.as_str().expect("argv strings").to_owned())
                .collect()
        })
        .collect()
}

fn has_pair(argvs: &[Vec<String>], flag: &str, value: &str) -> bool {
    argvs
        .iter()
        .any(|argv| argv.windows(2).any(|pair| pair[0] == flag && pair[1] == value))
}

#[test]
fn the_override_flags_are_recorded_in_the_run_argv() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    add_rule_and_shared_layer(&project);
    let repo = routed_repo(tmp.path());
    git(&repo, &["checkout", "--quiet", "--detach", "main"]);

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    // A docs run that declares its branch, and a commits run that names its tier.
    let docs = docs_run(&project, &repo, &url, &["--branch", "main"]);
    assert_eq!(target_of(&docs), ("project", SHARED_LAYER), "got {docs}");
    let commits = commits_run(&project, &repo, &url, &["--target-tier", "user"]);
    assert_eq!(target_of(&commits), ("user", "e2e"), "got {commits}");

    let config = repo.join(".elastane.toml");
    let shared = run_argvs(&project, &url, &config, SHARED_LAYER);
    assert!(
        has_pair(&shared, "--branch", "main"),
        "docs argv lost --branch: {shared:?}"
    );
    let own = run_argvs(&project, &url, &config, "e2e");
    assert!(
        has_pair(&own, "--target-tier", "user"),
        "commits argv lost --target-tier: {own:?}"
    );
}

#[test]
fn a_database_with_no_rules_behaves_as_before() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = routed_repo(tmp.path());
    // Even a detached checkout is not refused when no rule targets a shared tier.
    git(&repo, &["checkout", "--quiet", "--detach", "main"]);

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    let docs = docs_run(&project, &repo, &url, &[]);
    assert_eq!(target_of(&docs), ("user", "e2e"), "got {docs}");
    let commits = commits_run(&project, &repo, &url, &[]);
    assert_eq!(target_of(&commits), ("user", "e2e"), "got {commits}");

    drop(serve);
    assert!(doc_nodes_in(&project, "e2e") > 0);
}

#[test]
fn a_local_run_routes_the_same_way() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    add_rule_and_shared_layer(&project);
    let repo = routed_repo(tmp.path());
    let instance = format!("local://{}", project.slug());

    let docs = docs_run(&project, &repo, &instance, &[]);
    assert_eq!(target_of(&docs), ("project", SHARED_LAYER), "got {docs}");
    let commits = commits_run(&project, &repo, &instance, &[]);
    assert_eq!(target_of(&commits), ("project", SHARED_LAYER), "got {commits}");

    // A local dry run names the target without writing.
    let dry = commits_run(&project, &repo, &instance, &["--dry-run"]);
    assert_eq!(target_of(&dry), ("project", SHARED_LAYER), "got {dry}");

    // A detached checkout is refused before any write, and `--branch` fixes it.
    git(&repo, &["checkout", "--quiet", "--detach", "main"]);
    project
        .cmd()
        .args(["ingest-docs", "--bulk", "--instance", &instance, "--directory"])
        .arg(repo.join("docs"))
        .assert()
        .failure();
    let declared = docs_run(&project, &repo, &instance, &["--branch", "main"]);
    assert_eq!(target_of(&declared), ("project", SHARED_LAYER), "got {declared}");

    assert!(
        doc_nodes_in(&project, SHARED_LAYER) > 0,
        "the shared layer holds the docs"
    );
    assert!(
        !layer_ids(project.db_dir()).contains(&"e2e".to_owned()),
        "a routed local run never creates the identity layer",
    );
}
