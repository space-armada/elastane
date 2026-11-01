//! Journey #33 — GC flags the pages that their source's listings judged deleted.
//!
//! Cross-crate wiring: `ingest-docs` over a git repo records a listing, and a later run that no longer lists a file
//! git tracked leaves an absence record. `db gc scan` reads those records and flags the page, through the dry-run, the
//! per-source cap and revive that GC already has. A worktree that still lists the file protects it. A source past its
//! cap is refused until `--force-source` names it. A full protecting set refuses flagging and names the command that
//! drops an entry.
//!
//! Scope guard: asserts on exit status, `db gc` stdout and stderr, and which document IDs stay live. It does NOT inspect
//! chunk text or embeddings.

use std::path::{Path, PathBuf};

use elastane_e2e::{Project, commit_file, git, git_add_origin, git_repo, listing_state, live_doc_ids, tempdir};

const SOURCE: &str = "@repo/github.com/acme/web";
const CONFIG: &str = "[ingest]\ndefault_branch = \"main\"\n";

fn str_path(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

/// A repo on `main` with an origin and one markdown file per name under `docs/`.
fn web_repo(root: &Path, pages: &[&str]) -> PathBuf {
    let repo = root.join("web");
    git_repo(&repo);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    commit_file(&repo, ".elastane.toml", CONFIG, "config: name the default branch");
    for page in pages {
        commit_file(
            &repo,
            &format!("docs/{page}.md"),
            &format!("# {page}\n\nThe {page} page.\n"),
            &format!("docs: add {page}"),
        );
    }
    repo
}

/// Runs `ingest-docs` over `dir`. A bulk run lists every file. A catch-up run sends the listing even when no file
/// changed.
fn ingest(project: &Project, dir: &Path, bulk: bool) {
    let instance = format!("local://{}", project.slug());
    let mut args = vec![
        "ingest-docs",
        "--directory",
        str_path(dir),
        "--instance",
        &instance,
        "--json",
    ];
    args.push(if bulk { "--bulk" } else { "--catch-up" });
    project.cmd().args(args).assert().success();
}

fn gc(project: &Project, extra: &[&str]) -> assert_cmd::assert::Assert {
    let mut args = vec!["db", "gc", project.slug(), "scan", "--layer", "e2e"];
    args.extend_from_slice(extra);
    project.cmd().args(args).assert()
}

fn out(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).to_string()
}

fn err(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).to_string()
}

/// The live document IDs that belong to the page at `docs/{page}.md`.
fn page_ids(project: &Project, page: &str) -> Vec<String> {
    let needle = format!(":docs/{page}.md:");
    live_doc_ids(project.db_dir(), "e2e")
        .into_iter()
        .filter(|id| id.contains(&needle))
        .collect()
}

fn delete_and_commit(repo: &Path, page: &str) {
    git(repo, &["rm", "-q", &format!("docs/{page}.md")]);
    git(repo, &["commit", "-q", "-m", &format!("docs: drop {page}")]);
}

#[test]
fn a_deleted_file_is_flagged_alone_and_revive_restores_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path(), &["a", "b"]);
    let docs = repo.join("docs");
    ingest(&project, &docs, true);
    let doomed = page_ids(&project, "b");
    assert!(!doomed.is_empty());

    // A commit that deletes the file, then a catch-up run that has nothing to write but still sends the listing.
    delete_and_commit(&repo, "b");
    ingest(&project, &docs, false);

    let dry = gc(&project, &["--dry-run"]).success();
    let text = out(&dry);
    assert!(text.contains("1 deleted page(s) judged absent"), "{text}");
    assert!(err(&dry).contains("docs/b.md"), "{}", err(&dry));
    assert!(!err(&dry).contains("docs/a.md"), "{}", err(&dry));
    assert_eq!(page_ids(&project, "b"), doomed, "a dry run marks nothing");

    let applied = gc(&project, &[]).success();
    assert!(out(&applied).contains("marked"), "{}", out(&applied));
    assert_eq!(
        page_ids(&project, "b"),
        Vec::<String>::new(),
        "every chunk of the page went"
    );
    assert!(
        !page_ids(&project, "a").is_empty(),
        "the page that is still there stays"
    );

    let mut revive = vec!["db", "gc", project.slug(), "revive", "--layer", "e2e"];
    revive.extend(doomed.iter().map(String::as_str));
    project.cmd().args(revive).assert().success();
    assert_eq!(page_ids(&project, "b"), doomed, "revive brings the page back");
}

#[test]
fn a_file_restored_by_a_run_that_records_no_listing_is_not_flagged() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path(), &["a", "b"]);
    let docs = repo.join("docs");
    ingest(&project, &docs, true);
    let restored = page_ids(&project, "b");

    // The deletion is judged by a run that records a listing.
    delete_and_commit(&repo, "b");
    ingest(&project, &docs, false);

    // The file comes back byte-identical. The run that sees it is detached with no `--branch`, so it records no
    // listing and cannot clear the judgment. The page's content is unchanged.
    git(&repo, &["revert", "--no-edit", "HEAD"]);
    git(&repo, &["checkout", "-q", "--detach"]);
    ingest(&project, &docs, false);

    let dry = gc(&project, &["--dry-run"]).success();
    assert!(!out(&dry).contains("deleted page(s)"), "{}", out(&dry));
    gc(&project, &[]).success();
    assert_eq!(page_ids(&project, "b"), restored, "the restored page stays live");
}

#[test]
fn a_worktree_that_still_lists_the_file_protects_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path(), &["a", "b"]);
    ingest(&project, &repo.join("docs"), true);

    let wt = tmp.path().join("web-feature");
    git(&repo, &["worktree", "add", "-q", str_path(&wt), "-b", "feature"]);
    // The branch has a commit main lacks, so main never descends from it and its listing releases nothing.
    commit_file(
        &wt,
        "docs/only-feature.md",
        "# Feature\n\nOnly here.\n",
        "docs: feature page",
    );
    ingest(&project, &wt.join("docs"), true);

    delete_and_commit(&repo, "b");
    ingest(&project, &repo.join("docs"), false);

    let dry = gc(&project, &["--dry-run"]).success();
    assert!(!out(&dry).contains("deleted page(s)"), "{}", out(&dry));
    assert!(out(&dry).contains("0 orphan candidates"), "{}", out(&dry));
    gc(&project, &[]).success();
    assert!(!page_ids(&project, "b").is_empty(), "the feature worktree still has b");
}

#[test]
fn a_source_past_its_cap_is_refused_until_it_is_forced_by_name() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path(), &["a", "b", "c", "d", "keep"]);
    let docs = repo.join("docs");
    ingest(&project, &docs, true);
    for page in ["a", "b", "c", "d"] {
        delete_and_commit(&repo, page);
    }
    ingest(&project, &docs, false);

    let refused = gc(&project, &[]).failure();
    let message = err(&refused);
    assert!(message.contains(&format!("--force-source '{SOURCE}'")), "{message}");
    assert!(message.contains("1 refusal(s)"), "{message}");
    assert!(!page_ids(&project, "a").is_empty(), "nothing was marked");

    // Bare --force covers the layer cap only.
    gc(&project, &["--force"]).failure();
    assert!(!page_ids(&project, "a").is_empty());

    // A dry run shows the refusal and still exits clean.
    let dry = gc(&project, &["--dry-run"]).success();
    assert!(out(&dry).contains("would refuse"), "{}", out(&dry));

    gc(&project, &["--force-source", SOURCE]).success();
    for page in ["a", "b", "c", "d"] {
        assert!(page_ids(&project, page).is_empty(), "{page} was flagged");
    }
    assert!(!page_ids(&project, "keep").is_empty());
}

#[test]
fn a_full_protecting_set_refuses_flagging_and_dropping_an_entry_lifts_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = web_repo(tmp.path(), &["a", "b"]);
    let docs = repo.join("docs");
    ingest(&project, &docs, true);

    // Sixteen worktrees on their own branches each delete b and add a page of their own. None of them lists b, and
    // main never descends from any of them, so main's listing releases none of their entries.
    for n in 0..16 {
        let wt = tmp.path().join(format!("web-{n}"));
        git(
            &repo,
            &["worktree", "add", "-q", str_path(&wt), "-b", &format!("branch-{n}")],
        );
        git(&wt, &["rm", "-q", "docs/b.md"]);
        commit_file(
            &wt,
            &format!("docs/only-{n}.md"),
            &format!("# Only {n}\n\nBranch page.\n"),
            "docs: branch page",
        );
        ingest(&project, &wt.join("docs"), true);
    }
    delete_and_commit(&repo, "b");
    ingest(&project, &docs, false);

    let refused = gc(&project, &[]).failure();
    let message = err(&refused);
    assert!(message.contains("db gc listings drop"), "{message}");
    assert!(!page_ids(&project, "b").is_empty(), "a full set flags nothing");

    // A force does not lift it.
    gc(&project, &["--force-source", SOURCE]).failure();
    assert!(!page_ids(&project, "b").is_empty());

    // Dropping one branch's entry brings the set back under its limit.
    let state = listing_state(project.db_dir(), "e2e");
    let dropped = state
        .heads
        .iter()
        .find(|head| head.state().lineage.is_some_and(|l| l.branch == "branch-0"))
        .expect("branch-0 has an entry")
        .run_uuid
        .clone();
    project
        .cmd()
        .args([
            "db",
            "gc",
            project.slug(),
            "listings",
            "drop",
            "--layer",
            "e2e",
            &dropped,
        ])
        .assert()
        .success();
    gc(&project, &[]).success();
    assert!(page_ids(&project, "b").is_empty());
    assert!(!page_ids(&project, "a").is_empty());
}
