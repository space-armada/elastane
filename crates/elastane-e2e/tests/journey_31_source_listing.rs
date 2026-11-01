//! Journey #31 — a run that lists its whole source records what it saw.
//!
//! Cross-crate wiring: `ingest-docs` over a named source (a repo with an identity, or a corpus whose config names it)
//! stamps a pending-run record before it walks the source, and after its last batch sends the listing: the source, the
//! scope it walked and each file's source-relative path. Each entry of a git listing says whether git tracked the file
//! at HEAD, and the listing says which commit it was taken at. A run that changed nothing still sends its listing, and
//! writes no run node. A dry run, a legacy-form source and an empty walk record none.
//!
//! The journey covers a local database and a server. The server takes the listing in pages through its own
//! run-completion request, and keeps it in the layer's registration, so the registry holds it and the layer's graph
//! does not.
//!
//! Scope guard: asserts on exit status, the run's JSON report, the registry's listing records and the count of run
//! nodes. It does NOT inspect chunk text or embeddings.

use std::path::{Path, PathBuf};

use elastane_e2e::{
    Project, ServeChild, commit_file, free_tcp_port, git_add_origin, git_repo, ingestion_run_count, listing_state,
    tempdir,
};

const REPO: &str = "@repo/github.com/acme/web";
const GUIDE: &str = "# Guide\n\nHow the web app works.\n";

fn str_path(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn local(project: &Project) -> String {
    format!("local://{}", project.slug())
}

/// A repo on `main` with an origin, `docs/guide.md` and `docs/setup.md`.
fn web_repo(root: &Path) -> PathBuf {
    let repo = root.join("web");
    git_repo(&repo);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    commit_file(&repo, "docs/guide.md", GUIDE, "docs: add guide");
    commit_file(&repo, "docs/setup.md", "# Setup\n\nInstall it.\n", "docs: add setup");
    repo
}

/// Runs `ingest-docs` over `dir` and returns the parsed JSON report.
fn docs_json(project: &Project, dir: &Path, instance: &str, extra: &[&str]) -> serde_json::Value {
    let mut args = vec![
        "ingest-docs",
        "--directory",
        str_path(dir),
        "--instance",
        instance,
        "--json",
    ];
    args.extend_from_slice(extra);
    let assert = project.cmd().args(args).assert().success();
    serde_json::from_slice(&assert.get_output().stdout).expect("--json output is valid JSON")
}

fn entries(project: &Project, run_uuid: &str) -> Vec<(String, Option<bool>)> {
    listing_state(project.db_dir(), "e2e").entries(project.db_dir(), "e2e", run_uuid)
}

#[test]
fn a_run_records_its_listing_and_a_run_that_changed_nothing_records_one_without_a_run_node() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");
    let instance = local(&project);

    let first = docs_json(&project, &docs, &instance, &["--bulk"]);
    assert_eq!(first["listing"]["recorded"], true, "{first}");
    assert_eq!(first["listing"]["source"], REPO, "{first}");
    assert_eq!(first["listing"]["scope"], "docs", "{first}");
    assert_eq!(first["listing"]["entries"], 2, "{first}");

    let state = listing_state(project.db_dir(), "e2e");
    assert_eq!(state.pending, [], "the run finished");
    assert_eq!(state.heads.len(), 1);
    let head = &state.heads[0];
    assert_eq!(
        (head.kind.as_str(), head.source.as_str(), head.scope.as_str()),
        ("doc", REPO, "docs")
    );
    assert_eq!(
        head.revision.as_deref().map(str::len),
        Some(40),
        "a git listing records its commit"
    );
    assert!(head.started_at_ms > 0 && head.completed_at_ms >= head.started_at_ms);
    assert_eq!(
        entries(&project, &head.run_uuid),
        [
            ("docs/guide.md".to_owned(), Some(true)),
            ("docs/setup.md".to_owned(), Some(true))
        ],
        "paths are source-relative, from the git toplevel"
    );
    assert_eq!(ingestion_run_count(project.db_dir(), "e2e"), 1);
    let first_run = head.run_uuid.clone();

    // Nothing changed. The listing is sent again and supersedes the first, which stays as history. No run node is made.
    let again = docs_json(&project, &docs, &instance, &["--catch-up"]);
    assert_eq!(again["processed"], 0, "{again}");
    assert_eq!(again["listing"]["recorded"], true, "{again}");
    let state = listing_state(project.db_dir(), "e2e");
    let protecting: Vec<&str> = state
        .heads
        .iter()
        .filter(|head| head.state().protecting)
        .map(|head| head.run_uuid.as_str())
        .collect();
    assert_eq!(protecting.len(), 1, "the later listing supersedes the earlier one");
    assert_ne!(protecting[0], first_run);
    assert_eq!(state.heads.len(), 2, "the superseded listing is kept as history");
    assert_eq!(state.pending, []);
    assert_eq!(
        ingestion_run_count(project.db_dir(), "e2e"),
        1,
        "a run that wrote no item makes no run node"
    );
}

#[test]
fn a_file_git_does_not_track_is_listed_as_present_and_untracked() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");
    std::fs::write(docs.join("draft.md"), "# Draft\n\nNot committed.\n").expect("draft");

    let report = docs_json(&project, &docs, &local(&project), &["--bulk"]);
    assert_eq!(report["listing"]["entries"], 3, "{report}");
    let state = listing_state(project.db_dir(), "e2e");
    assert_eq!(
        entries(&project, &state.heads[0].run_uuid),
        [
            ("docs/draft.md".to_owned(), Some(false)),
            ("docs/guide.md".to_owned(), Some(true)),
            ("docs/setup.md".to_owned(), Some(true))
        ]
    );
}

#[test]
fn a_file_the_run_cannot_read_is_listed_as_present_and_reported() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");
    // Not UTF-8, so the run cannot read it as text.
    std::fs::write(docs.join("binary.md"), [0xff, 0xfe, 0x00, 0x80]).expect("binary");

    let report = docs_json(&project, &docs, &local(&project), &["--bulk"]);
    assert_eq!(report["listing"]["recorded"], true, "{report}");
    assert_eq!(
        report["listing"]["unreadable"],
        serde_json::json!(["docs/binary.md"]),
        "{report}"
    );
    let state = listing_state(project.db_dir(), "e2e");
    let listed = entries(&project, &state.heads[0].run_uuid);
    assert!(listed.iter().any(|(path, _)| path == "docs/binary.md"), "{listed:?}");
}

#[test]
fn a_dry_run_a_legacy_form_source_and_an_empty_walk_record_no_listing() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let instance = local(&project);

    // A dry run stamps nothing and sends nothing, and says nothing about a listing.
    let repo = web_repo(tmp.path());
    let dry = docs_json(&project, &repo.join("docs"), &instance, &["--bulk", "--dry-run"]);
    assert!(dry.get("listing").is_none(), "{dry}");

    // A repo with no origin and no `--repo-name` keeps the legacy form, which names no source.
    let legacy = tmp.path().join("legacy");
    git_repo(&legacy);
    commit_file(&legacy, "docs/guide.md", GUIDE, "docs: add guide");
    let report = docs_json(&project, &legacy.join("docs"), &instance, &["--bulk"]);
    assert_eq!(report["listing"]["recorded"], false, "{report}");
    let reason = report["listing"]["reason"].as_str().expect("a reason");
    assert!(reason.contains("--repo-name"), "{reason}");

    // A corpus whose config names it, over a directory with no markdown. An empty walk is more often a wrong path.
    let notes = tmp.path().join("notes");
    std::fs::create_dir_all(&notes).expect("notes dir");
    std::fs::write(
        notes.join(".elastane.toml"),
        "[ingest]\nsource_system = \"team-notes\"\n",
    )
    .expect("config");
    let empty = docs_json(&project, &notes, &instance, &["--bulk"]);
    assert_eq!(empty["listing"]["recorded"], false, "{empty}");
    assert!(
        empty["listing"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("no markdown files"),
        "{empty}"
    );

    let state = listing_state(project.db_dir(), "e2e");
    assert_eq!(state.heads, [], "none of the three recorded one");
    // The empty walk stamped its start before it found nothing. That record waits to expire. The dry run and the
    // legacy-form run stamped none.
    assert_eq!(state.pending.len(), 1);
}

#[test]
fn a_corpus_records_a_listing_with_no_tracked_flag_and_an_empty_scope() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let notes = tmp.path().join("notes");
    std::fs::create_dir_all(notes.join("sub")).expect("notes dir");
    std::fs::write(
        notes.join(".elastane.toml"),
        "[ingest]\nsource_system = \"team-notes\"\n",
    )
    .expect("config");
    std::fs::write(notes.join("a.md"), "# A\n\nA page.\n").expect("page");
    std::fs::write(notes.join("sub/b.md"), "# B\n\nAnother page.\n").expect("page");

    let report = docs_json(&project, &notes, &local(&project), &["--bulk"]);
    assert_eq!(report["listing"]["source"], "@corpus/team-notes", "{report}");
    assert_eq!(report["listing"]["scope"], "", "{report}");
    let state = listing_state(project.db_dir(), "e2e");
    assert_eq!(state.heads[0].revision, None, "a corpus is not git");
    assert_eq!(
        entries(&project, &state.heads[0].run_uuid),
        [("a.md".to_owned(), None), ("sub/b.md".to_owned(), None)]
    );
}

#[test]
fn a_server_takes_the_listing_in_its_own_request_and_a_dry_run_sends_none() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    let first = docs_json(&project, &docs, &url, &["--bulk"]);
    assert_eq!(first["listing"]["recorded"], true, "{first}");
    // A run that changes nothing sends its listing too.
    let again = docs_json(&project, &docs, &url, &["--catch-up"]);
    assert_eq!(again["processed"], 0, "{again}");
    assert_eq!(again["listing"]["recorded"], true, "{again}");
    let dry = docs_json(&project, &docs, &url, &["--bulk", "--dry-run"]);
    assert!(dry.get("listing").is_none(), "{dry}");

    drop(serve);
    let state = listing_state(project.db_dir(), "e2e");
    assert_eq!(
        state.heads.len(),
        2,
        "the second run superseded the first, which stays as history, and the dry run added none"
    );
    assert_eq!(state.pending, [], "no run is left pending");
    let head = state
        .heads
        .iter()
        .find(|head| head.state().protecting)
        .expect("one protecting listing");
    assert_eq!((head.source.as_str(), head.scope.as_str()), (REPO, "docs"));
    assert_eq!(
        entries(&project, &head.run_uuid),
        [
            ("docs/guide.md".to_owned(), Some(true)),
            ("docs/setup.md".to_owned(), Some(true))
        ]
    );
    assert_eq!(ingestion_run_count(project.db_dir(), "e2e"), 1);
}
