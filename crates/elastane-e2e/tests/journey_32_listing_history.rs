//! Journey #32 — listings judge deletions only from a file's own history, and protect pages per lineage.
//!
//! Cross-crate wiring: `ingest-docs` over a git repo reports the lineage it ran on (the remote HEAD's branch tracks and
//! the branch) and tests the server's retained revisions against the checkout with `git merge-base --is-ancestor`. The
//! registry then judges a path absent only when an ancestor listing recorded it as tracked and the new listing lacks
//! it. A branch or a worktree that still lists the file keeps it protected, and a merge back through the default branch
//! releases the branch's entry. A shallow clone and a detached HEAD record no listing. A renamed directory is closed out.
//! `db gc listings` shows and drops the entries. A new identity whose history was ingested under another gets a notice.
//!
//! Scope guard: asserts on exit status, the run's JSON report and stderr, and the registry's listing and absence
//! records. It does NOT inspect chunk text or embeddings, and it flags nothing. The presence check in GC reads these
//! records separately.

use std::path::{Path, PathBuf};

use elastane_e2e::{
    Project, absence_paths, commit_file, git, git_add_origin, git_repo, listing_state, live_doc_ids, tempdir,
};

const REPO: &str = "@repo/github.com/acme/web";
const CONFIG: &str = "[ingest]\ndefault_branch = \"main\"\n";

fn str_path(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn local(project: &Project) -> String {
    format!("local://{}", project.slug())
}

/// A repo on `main` with an origin, a config naming `main` the default branch, and `docs/a.md` and `docs/b.md`.
fn web_repo(root: &Path) -> PathBuf {
    let repo = root.join("web");
    git_repo(&repo);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    commit_file(&repo, ".elastane.toml", CONFIG, "config: name the default branch");
    commit_file(&repo, "docs/a.md", "# A\n\nPage a.\n", "docs: add a");
    commit_file(&repo, "docs/b.md", "# B\n\nPage b.\n", "docs: add b");
    repo
}

/// Runs `ingest-docs` over `dir` and returns the parsed JSON report.
fn docs_json(project: &Project, dir: &Path, extra: &[&str]) -> serde_json::Value {
    let output = docs_output(project, dir, extra);
    serde_json::from_slice(&output.stdout).expect("--json output is valid JSON")
}

fn docs_output(project: &Project, dir: &Path, extra: &[&str]) -> std::process::Output {
    let instance = local(project);
    let mut args = vec![
        "ingest-docs",
        "--directory",
        str_path(dir),
        "--instance",
        instance.as_str(),
        "--json",
        "--bulk",
    ];
    args.extend_from_slice(extra);
    project.cmd().args(args).assert().success().get_output().clone()
}

/// The protecting listings as `(scope, branch, revision)`, sorted.
fn protecting(project: &Project) -> Vec<(String, String, String)> {
    let mut found: Vec<(String, String, String)> = listing_state(project.db_dir(), "e2e")
        .heads
        .iter()
        .filter(|head| head.state().protecting)
        .map(|head| {
            (
                head.scope.clone(),
                head.state().lineage.map(|l| l.branch).unwrap_or_default(),
                head.revision.clone().unwrap_or_default(),
            )
        })
        .collect();
    found.sort();
    found
}

/// The branches of the protecting listings that cover `path` and list it.
fn protected_by(project: &Project, path: &str) -> Vec<String> {
    let state = listing_state(project.db_dir(), "e2e");
    let mut branches: Vec<String> = state
        .heads
        .iter()
        .filter(|head| elastane_core::protects(head, path))
        .filter(|head| {
            state
                .entries(project.db_dir(), "e2e", &head.run_uuid)
                .iter()
                .any(|(listed, _)| listed == path)
        })
        .map(|head| head.state().lineage.map(|l| l.branch).unwrap_or_default())
        .collect();
    branches.sort();
    branches
}

fn rev_parse(repo: &Path) -> String {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .expect("git rev-parse");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn a_deleted_tracked_file_is_judged_absent_and_an_untracked_one_never_is() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");

    // A draft that git never tracked is listed as present, then removed.
    std::fs::write(docs.join("draft.md"), "# Draft\n\nNot committed.\n").expect("draft");
    let first = docs_json(&project, &docs, &[]);
    assert_eq!(first["listing"]["recorded"], true, "{first}");
    std::fs::remove_file(docs.join("draft.md")).expect("remove draft");

    // A tracked file is deleted and the deletion committed.
    git(&repo, &["rm", "-q", "docs/b.md"]);
    git(&repo, &["commit", "-q", "-m", "docs: drop b"]);
    let second = docs_json(&project, &docs, &[]);
    assert_eq!(second["listing"]["recorded"], true, "{second}");

    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [("docs".to_owned(), "docs/b.md".to_owned())],
        "only the tracked file was judged. The untracked draft never is"
    );
    assert_eq!(
        protecting(&project),
        [("docs".to_owned(), "main".to_owned(), rev_parse(&repo))],
        "the later listing supersedes the earlier ones"
    );

    // The file comes back. The listing that lists it clears the record.
    commit_file(&repo, "docs/b.md", "# B\n\nPage b.\n", "docs: restore b");
    docs_json(&project, &docs, &[]);
    assert_eq!(absence_paths(project.db_dir(), "e2e", REPO), []);
}

#[test]
fn a_branch_that_still_lists_a_file_keeps_it_protected_and_a_merge_through_the_default_branch_releases_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");
    let base = rev_parse(&repo);
    docs_json(&project, &docs, &[]);

    // A worktree on a feature branch, on the same database, lists the files it has.
    let wt = tmp.path().join("web-feature");
    git(&repo, &["worktree", "add", "-q", str_path(&wt), "-b", "feature"]);
    docs_json(&project, &wt.join("docs"), &[]);
    commit_file(
        &wt,
        "docs/only-feature.md",
        "# Feature\n\nOnly here.\n",
        "docs: feature page",
    );
    docs_json(&project, &wt.join("docs"), &[]);
    let feature_tip = rev_parse(&wt);
    assert_eq!(
        protecting(&project),
        [
            ("docs".to_owned(), "feature".to_owned(), feature_tip.clone()),
            ("docs".to_owned(), "main".to_owned(), base.clone()),
        ],
        "a branch-off never releases the default branch's entry, and a descendant replaces its own lineage's"
    );

    // Main deletes b.md. The deletion is judged from main's own history.
    git(&repo, &["rm", "-q", "docs/b.md"]);
    git(&repo, &["commit", "-q", "-m", "docs: drop b"]);
    docs_json(&project, &docs, &[]);
    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [("docs".to_owned(), "docs/b.md".to_owned())],
        "the file only the feature branch has was never in main's history, so it is not judged"
    );
    assert_eq!(
        protected_by(&project, "docs/b.md"),
        ["feature"],
        "the feature branch still lists b.md, so presence wins"
    );

    // Main merges the feature branch. The default branch's listing now speaks for what the feature listed.
    git(&repo, &["merge", "-q", "--no-edit", "feature"]);
    docs_json(&project, &docs, &[]);
    let merged = rev_parse(&repo);
    assert_eq!(
        protecting(&project),
        [("docs".to_owned(), "main".to_owned(), merged)],
        "the merge released the feature branch's entry"
    );
    assert_eq!(protected_by(&project, "docs/b.md"), Vec::<String>::new());
    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [("docs".to_owned(), "docs/b.md".to_owned())]
    );
}

#[test]
fn a_run_at_another_checkouts_commit_with_a_file_deleted_does_not_take_that_checkouts_protection() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    docs_json(&project, &repo.join("docs"), &[]);

    // A second checkout of the same commit has b.md deleted and not committed.
    let wt = tmp.path().join("web-two");
    git(&repo, &["worktree", "add", "-q", "--detach", str_path(&wt)]);
    std::fs::remove_file(wt.join("docs/b.md")).expect("delete b.md in the second checkout");
    docs_json(&project, &wt.join("docs"), &["--branch", "main"]);

    assert_eq!(
        protecting(&project).len(),
        2,
        "the dirty listing is no successor of the clean one"
    );
    assert_eq!(
        protected_by(&project, "docs/b.md"),
        ["main"],
        "the clean checkout still lists b.md, so the page is not left unprotected"
    );
    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [("docs".to_owned(), "docs/b.md".to_owned())],
        "the deletion is judged, and the other checkout's entry holds the flag back"
    );
}

#[test]
fn a_tracked_file_a_sparse_checkout_leaves_out_is_not_judged_absent() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");
    docs_json(&project, &docs, &[]);

    git(&repo, &["sparse-checkout", "set", "--no-cone", "/*", "!/docs/b.md"]);
    assert!(
        !docs.join("b.md").exists(),
        "the sparse checkout removed b.md from the working tree"
    );
    let report = docs_json(&project, &docs, &[]);
    assert_eq!(report["listing"]["recorded"], true, "{report}");
    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [],
        "git still tracks b.md at HEAD, so its absence from the working tree is no deletion"
    );
}

#[test]
fn a_shallow_clone_and_a_detached_head_record_no_listing_and_say_how_to_fix_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());

    let clone = tmp.path().join("clone");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            &format!("file://{}", repo.display()),
            str_path(&clone),
        ],
    );
    let shallow = docs_output(&project, &clone.join("docs"), &["--repo-name", "acme-web"]);
    let report: serde_json::Value = serde_json::from_slice(&shallow.stdout).expect("json");
    assert_eq!(report["listing"]["recorded"], false, "{report}");
    let reason = report["listing"]["reason"].as_str().expect("a reason");
    assert!(reason.contains("git fetch --unshallow"), "{reason}");
    assert!(String::from_utf8_lossy(&shallow.stderr).contains("git fetch --unshallow"));

    git(&repo, &["checkout", "-q", "--detach", "HEAD"]);
    let detached = docs_output(&project, &repo.join("docs"), &[]);
    let report: serde_json::Value = serde_json::from_slice(&detached.stdout).expect("json");
    assert_eq!(report["listing"]["recorded"], false, "{report}");
    assert!(
        report["listing"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("--branch")
    );

    // Naming the branch gives the detached checkout a lineage.
    let named = docs_json(&project, &repo.join("docs"), &["--branch", "main"]);
    assert_eq!(named["listing"]["recorded"], true, "{named}");
    assert_eq!(
        listing_state(project.db_dir(), "e2e").heads.len(),
        1,
        "only the last run recorded one"
    );
}

#[test]
fn a_renamed_scope_root_is_closed_out_and_its_tracked_files_are_judged_absent() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    docs_json(&project, &repo.join("docs"), &[]);

    git(&repo, &["mv", "docs", "documentation"]);
    git(&repo, &["commit", "-q", "-m", "docs: rename the directory"]);
    let report = docs_json(&project, &repo.join("documentation"), &[]);
    assert_eq!(report["listing"]["recorded"], true, "{report}");

    assert_eq!(
        absence_paths(project.db_dir(), "e2e", REPO),
        [
            ("docs".to_owned(), "docs/a.md".to_owned()),
            ("docs".to_owned(), "docs/b.md".to_owned())
        ],
        "the old scope was closed out as an empty listing at HEAD"
    );
    assert_eq!(
        protecting(&project),
        [("documentation".to_owned(), "main".to_owned(), rev_parse(&repo))],
        "the closed-out scope's entry is released"
    );
}

#[test]
fn an_operator_lists_and_drops_a_listing() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    docs_json(&project, &repo.join("docs"), &[]);
    let run_uuid = listing_state(project.db_dir(), "e2e").heads[0].run_uuid.clone();

    let listed = project
        .cmd()
        .args(["db", "gc", project.slug(), "listings", "list", "--layer", "e2e"])
        .assert()
        .success();
    let text = String::from_utf8_lossy(&listed.get_output().stdout).to_string();
    assert!(text.contains(&run_uuid) && text.contains("pinned"), "{text}");

    let dropped = project
        .cmd()
        .args([
            "db",
            "gc",
            project.slug(),
            "listings",
            "drop",
            "--layer",
            "e2e",
            &run_uuid,
        ])
        .assert()
        .success();
    assert!(String::from_utf8_lossy(&dropped.get_output().stdout).contains("dropped the listing"));
    assert_eq!(listing_state(project.db_dir(), "e2e").heads, []);

    let again = project
        .cmd()
        .args([
            "db",
            "gc",
            project.slug(),
            "listings",
            "drop",
            "--layer",
            "e2e",
            &run_uuid,
        ])
        .assert()
        .success();
    assert!(String::from_utf8_lossy(&again.get_output().stdout).contains("no listing"));
}

#[test]
fn the_first_run_of_an_identity_whose_history_was_ingested_before_gets_a_notice_that_retires_nothing() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path());
    let docs = repo.join("docs");

    let first = docs_output(&project, &docs, &["--repo-name", "acme-old"]);
    assert!(
        !String::from_utf8_lossy(&first.stderr).contains("ingested before"),
        "the first identity has nothing earlier"
    );
    let live_before = live_doc_ids(project.db_dir(), "e2e");

    let renamed = docs_output(&project, &docs, &["--repo-name", "acme-new"]);
    let stderr = String::from_utf8_lossy(&renamed.stderr).to_string();
    assert!(stderr.contains("ingested before as `@repo/acme-old`"), "{stderr}");
    assert!(stderr.contains("If that source was renamed"), "{stderr}");
    assert!(stderr.contains("Nothing was retired"), "{stderr}");

    // The notice shows once. The second run of the new identity has listings of its own.
    let again = docs_output(&project, &docs, &["--repo-name", "acme-new"]);
    assert!(!String::from_utf8_lossy(&again.stderr).contains("ingested before"));
    let live_after = live_doc_ids(project.db_dir(), "e2e");
    assert!(
        live_before.iter().all(|id| live_after.contains(id)),
        "the old identity's pages stay live"
    );
}
