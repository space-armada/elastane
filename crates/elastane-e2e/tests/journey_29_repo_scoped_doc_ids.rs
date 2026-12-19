//! Journey #29 — doc IDs carry the repo, and a file's legacy page is retired.
//!
//! Cross-crate wiring: `ingest-docs` reads the repo identity from `--repo-name` or the `origin` remote and mints
//! `ingest:doc:@repo/{identity}:{toplevel-relative path}:{anchor}`. A directory outside git that names a corpus mints
//! `@corpus/{name}`. After a run's content has landed, the run asks the layer to retire the file's legacy-form page, the
//! one keyed by the directory basename, and to link each new section to the section it replaces. The step covers files
//! the run skipped as unchanged, and it never retires a page while the file's own page is not live.
//!
//! The journey covers two repos that hold the same doc path in one shared layer, the migration of a legacy node over a
//! local database and a server, the liveness check, the repo-name and corpus-name requirements for shared tiers, the
//! reserved markers, and a repo that requests several projects and names the one it writes. A file that gains or loses
//! a frontmatter page ID has its other page retired the same way, locally and over a server.
//!
//! Every chunk of a repo or rooted corpus also carries its source and its path from the source's root as server-written
//! keys. A page-ID file joins its source through them, and a moved file takes its new path. A corpus named only on the
//! command line, or by two config files, carries none.
//!
//! Scope guard: asserts on exit status, the run's JSON report, and the canonical IDs and `SUPERSEDES` edges in the
//! database after the run. It does NOT inspect chunk text or embeddings.

use std::path::{Path, PathBuf};

use elastane_e2e::{
    Project, ServeChild, commit_file, free_tcp_port, git_add_origin, git_remove_origin, git_repo, live_doc_ids,
    live_property, supersedes_edges, tempdir,
};

/// The ID `shared-layer create project --selector project=web` derives.
const SHARED_LAYER: &str = "@shared/project/project=web";

const CONFIG: &str = "[project.selectors]\nproject = \"web\"\n\n[ingest]\ndefault_branch = \"main\"\n";

const GUIDE: &str = "# Guide\n\nHow the web app works.\n";

/// The legacy and the repo-scoped ID of `docs/guide.md`'s only section, for the repo `github.com/acme/web`.
const LEGACY_GUIDE: &str = "ingest:doc:docs:guide.md:guide";
const REPO_GUIDE: &str = "ingest:doc:@repo/github.com/acme/web:docs/guide.md:guide";

fn str_path(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

/// A repo on `main` with a config and `docs/guide.md`, and no `origin` remote.
fn originless_repo(root: &Path, name: &str) -> PathBuf {
    let repo = root.join(name);
    git_repo(&repo);
    commit_file(&repo, ".elastane.toml", CONFIG, "chore: add config");
    commit_file(&repo, "docs/guide.md", GUIDE, "docs: add guide");
    repo
}

fn rule_and_layers(project: &Project, projects: &[&str]) {
    for name in projects {
        project
            .cmd()
            .args([
                "shared-layer",
                "create",
                "project",
                "--selector",
                &format!("project={name}"),
                "--confirm",
                "--db-dir",
            ])
            .arg(project.db_dir())
            .assert()
            .success();
    }
    project
        .cmd()
        .args(["route", "add", "project", "--default-branch", "--db-dir"])
        .arg(project.db_dir())
        .assert()
        .success();
}

/// Runs `ingest-docs` over `<repo>/docs` and returns the parsed JSON report.
fn docs_json(project: &Project, repo: &Path, instance: &str, extra: &[&str]) -> serde_json::Value {
    let docs = repo.join("docs");
    let mut args = vec![
        "ingest-docs",
        "--directory",
        str_path(&docs),
        "--instance",
        instance,
        "--json",
    ];
    args.extend_from_slice(extra);
    let assert = project.cmd().args(args).assert().success();
    serde_json::from_slice(&assert.get_output().stdout).expect("--json output is valid JSON")
}

/// Runs `ingest-docs` over `<repo>/docs`, expects it to fail, and returns stderr.
fn docs_failure(project: &Project, dir: &Path, instance: &str, extra: &[&str]) -> String {
    let mut args = vec![
        "ingest-docs",
        "--bulk",
        "--directory",
        str_path(dir),
        "--instance",
        instance,
    ];
    args.extend_from_slice(extra);
    let assert = project.cmd().args(args).assert().failure();
    String::from_utf8_lossy(&assert.get_output().stderr).to_string()
}

fn count(report: &serde_json::Value, pointer: &str) -> u64 {
    report
        .pointer(pointer)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("no `{pointer}` in {report}"))
}

fn local(project: &Project) -> String {
    format!("local://{}", project.slug())
}

#[test]
fn two_repos_with_the_same_doc_path_stay_apart_in_one_shared_layer() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web"]);
    let web = originless_repo(tmp.path(), "web");
    let api = originless_repo(tmp.path(), "api");
    git_add_origin(&web, "https://github.com/acme/web.git");
    git_add_origin(&api, "git@github.com:acme/api.git");
    // The second repo's doc has other content under the same path.
    commit_file(
        &api,
        "docs/guide.md",
        "# Guide\n\nHow the api works.\n",
        "docs: api guide",
    );

    let instance = local(&project);
    docs_json(&project, &web, &instance, &["--bulk"]);
    docs_json(&project, &api, &instance, &["--bulk"]);

    let ids = live_doc_ids(project.db_dir(), SHARED_LAYER);
    assert_eq!(
        ids,
        vec![
            "ingest:doc:@repo/github.com/acme/api:docs/guide.md:guide".to_owned(),
            "ingest:doc:@repo/github.com/acme/web:docs/guide.md:guide".to_owned(),
        ],
        "both repos keep a page of their own"
    );

    // Re-ingesting one repo with an edit leaves the other repo's page alone.
    commit_file(
        &web,
        "docs/guide.md",
        "# Guide\n\nEdited for the web app.\n",
        "docs: edit",
    );
    docs_json(&project, &web, &instance, &["--bulk"]);
    assert_eq!(live_doc_ids(project.db_dir(), SHARED_LAYER).len(), 2);
}

#[test]
fn a_legacy_node_is_retired_with_a_supersedes_edge_and_again_for_an_unchanged_file() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    let instance = local(&project);

    // With no origin and no `--repo-name`, a run into the principal's own layer keeps the legacy form.
    // The step still runs for it, and finds no other page.
    let legacy = docs_json(&project, &repo, &instance, &["--bulk"]);
    assert_eq!(count(&legacy, "/form_migration/files"), 1, "{legacy}");
    assert_eq!(count(&legacy, "/form_migration/targets"), 0, "{legacy}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![LEGACY_GUIDE.to_owned()]);

    // The repo gains an origin. The file is unchanged, but its key changed, so it is written under its new ID and
    // the legacy page is retired and linked.
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let migrated = docs_json(&project, &repo, &instance, &["--catch-up"]);
    assert_eq!(count(&migrated, "/form_migration/targets"), 1, "{migrated}");
    assert_eq!(count(&migrated, "/form_migration/retired_nodes"), 1, "{migrated}");
    assert_eq!(count(&migrated, "/form_migration/edges"), 1, "{migrated}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);
    assert_eq!(
        supersedes_edges(project.db_dir(), "e2e"),
        vec![(REPO_GUIDE.to_owned(), LEGACY_GUIDE.to_owned())]
    );

    // An older client revives the legacy page. The next run skips the unchanged file and still retires the page.
    git_remove_origin(&repo);
    docs_json(&project, &repo, &instance, &["--bulk"]);
    assert_eq!(
        live_doc_ids(project.db_dir(), "e2e"),
        vec![REPO_GUIDE.to_owned(), LEGACY_GUIDE.to_owned()],
        "the legacy page is live again beside the repo-scoped one"
    );
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let skipped = docs_json(&project, &repo, &instance, &["--catch-up"]);
    assert_eq!(count(&skipped, "/processed"), 0, "the file is unchanged: {skipped}");
    assert_eq!(count(&skipped, "/skipped"), 1, "{skipped}");
    assert_eq!(count(&skipped, "/form_migration/retired_nodes"), 1, "{skipped}");
    assert_eq!(
        count(&skipped, "/form_migration/edges"),
        0,
        "the first edge still stands: {skipped}"
    );
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);
}

#[test]
fn a_server_run_retires_the_legacy_node_too() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    docs_json(&project, &repo, &url, &["--bulk"]);
    git_add_origin(&repo, "https://github.com/acme/web.git");

    // A dry run names the target and retires nothing.
    let dry = docs_json(&project, &repo, &url, &["--bulk", "--dry-run"]);
    assert_eq!(count(&dry, "/form_migration/retired_nodes"), 0, "{dry}");

    let migrated = docs_json(&project, &repo, &url, &["--bulk"]);
    assert_eq!(count(&migrated, "/form_migration/retired_nodes"), 1, "{migrated}");
    assert_eq!(count(&migrated, "/form_migration/edges"), 1, "{migrated}");

    // The unchanged file is skipped on a catch-up run, and nothing is left to retire.
    let again = docs_json(&project, &repo, &url, &["--catch-up"]);
    assert_eq!(count(&again, "/processed"), 0, "{again}");
    assert_eq!(count(&again, "/form_migration/targets"), 0, "{again}");

    drop(serve);
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);
    assert_eq!(
        supersedes_edges(project.db_dir(), "e2e"),
        vec![(REPO_GUIDE.to_owned(), LEGACY_GUIDE.to_owned())]
    );
}

#[test]
fn a_dry_run_reports_the_targets_and_retires_nothing() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    let instance = local(&project);
    docs_json(&project, &repo, &instance, &["--bulk"]);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    // The new page is not written yet, so a dry run counts the file as one with no live page of its own.
    let dry = docs_json(&project, &repo, &instance, &["--bulk", "--dry-run"]);
    assert_eq!(count(&dry, "/form_migration/own_not_live"), 1, "{dry}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![LEGACY_GUIDE.to_owned()]);
}

#[test]
fn a_file_whose_own_page_is_not_live_keeps_its_legacy_page() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    let instance = local(&project);
    docs_json(&project, &repo, &instance, &["--bulk"]);

    // Every chunk of the edited file holds a secret, so the scan rejects them all and no page of its own lands.
    commit_file(
        &repo,
        "docs/guide.md",
        "# Guide\n\naws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"\n",
        "docs: leak",
    );
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let run = docs_json(&project, &repo, &instance, &["--bulk"]);

    assert_eq!(count(&run, "/form_migration/own_not_live"), 1, "{run}");
    assert_eq!(count(&run, "/form_migration/retired_nodes"), 0, "{run}");
    assert_eq!(
        live_doc_ids(project.db_dir(), "e2e"),
        vec![LEGACY_GUIDE.to_owned()],
        "one form always survives"
    );
}

/// `docs/guide.md` with a frontmatter page ID, and the ID-form ID of its section.
const GUIDE_WITH_ID: &str = "---\npage_id: P-1\n---\n# Guide\n\nHow the web app works.\n";
const ID_GUIDE: &str = "ingest:doc:wiki:P-1:guide";

#[test]
fn a_file_that_gains_and_then_loses_an_id_keeps_one_live_page() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let instance = local(&project);
    let flags = ["--catch-up", "--source-system", "wiki"];

    docs_json(&project, &repo, &instance, &flags);
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);

    // The file gains an ID. Its path-form page is retired and linked to the page-ID page.
    commit_file(&repo, "docs/guide.md", GUIDE_WITH_ID, "docs: add an id");
    let gained = docs_json(&project, &repo, &instance, &flags);
    assert_eq!(count(&gained, "/form_migration/targets"), 1, "{gained}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![ID_GUIDE.to_owned()]);
    assert_eq!(
        supersedes_edges(project.db_dir(), "e2e"),
        vec![(ID_GUIDE.to_owned(), REPO_GUIDE.to_owned())]
    );
    assert_eq!(
        live_property(project.db_dir(), "e2e", ID_GUIDE, "path_alias"),
        Some(serde_json::json!("ingest:doc:@repo/github.com/acme/web:docs/guide.md"))
    );

    // The next run finds nothing to do, and skips the file.
    let again = docs_json(&project, &repo, &instance, &flags);
    assert_eq!(count(&again, "/processed"), 0, "{again}");
    assert_eq!(count(&again, "/form_migration/targets"), 0, "{again}");

    // The file loses the ID again, byte for byte as it was. Its old skip entry was cleared, so it is written again,
    // and the page-ID page that carries its alias is retired.
    commit_file(&repo, "docs/guide.md", GUIDE, "docs: drop the id");
    let lost = docs_json(&project, &repo, &instance, &flags);
    assert_eq!(count(&lost, "/processed"), 1, "the revert is not skipped: {lost}");
    assert_eq!(count(&lost, "/form_migration/targets"), 1, "{lost}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);
}

#[test]
fn a_server_run_retires_the_path_page_of_a_file_that_gained_an_id() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    git_add_origin(&repo, "https://github.com/acme/web.git");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();
    let flags = ["--catch-up", "--source-system", "wiki"];

    docs_json(&project, &repo, &url, &flags);
    commit_file(&repo, "docs/guide.md", GUIDE_WITH_ID, "docs: add an id");
    let gained = docs_json(&project, &repo, &url, &flags);
    assert_eq!(count(&gained, "/form_migration/targets"), 1, "{gained}");
    assert_eq!(count(&gained, "/form_migration/edges"), 1, "{gained}");

    // The server holds the form with the entry, so the unchanged page-ID file is skipped.
    let again = docs_json(&project, &repo, &url, &flags);
    assert_eq!(count(&again, "/processed"), 0, "{again}");
    assert_eq!(count(&again, "/skipped"), 1, "{again}");

    drop(serve);
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![ID_GUIDE.to_owned()]);
}

#[test]
fn a_repo_with_no_identity_cannot_write_a_shared_tier_and_names_the_flag() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web"]);
    let repo = originless_repo(tmp.path(), "web");
    let instance = local(&project);
    let docs = repo.join("docs");

    let stderr = docs_failure(&project, &docs, &instance, &[]);
    assert!(stderr.contains("--repo-name"), "{stderr}");
    assert!(stderr.contains("`project`"), "{stderr}");

    // The flag supplies the identity, and the IDs carry it.
    docs_json(&project, &repo, &instance, &["--bulk", "--repo-name", "acme-web"]);
    assert_eq!(
        live_doc_ids(project.db_dir(), SHARED_LAYER),
        vec!["ingest:doc:@repo/acme-web:docs/guide.md:guide".to_owned()]
    );

    // A run into the principal's own layer keeps the legacy form without the flag.
    docs_json(&project, &repo, &instance, &["--bulk", "--target-tier", "user"]);
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![LEGACY_GUIDE.to_owned()]);
}

#[test]
fn a_server_run_without_an_identity_names_the_flag_too() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web"]);
    let repo = originless_repo(tmp.path(), "web");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();

    let stderr = docs_failure(&project, &repo.join("docs"), &url, &[]);
    assert!(stderr.contains("--repo-name"), "{stderr}");
    let ok = docs_json(&project, &repo, &url, &["--bulk", "--repo-name", "acme-web"]);
    assert_eq!(ok["target"]["layer_id"], SHARED_LAYER, "{ok}");
}

#[test]
fn a_directory_outside_git_needs_a_corpus_name_for_a_shared_tier() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web"]);
    let notes = tmp.path().join("notes");
    std::fs::create_dir_all(&notes).expect("notes dir");
    std::fs::write(notes.join(".elastane.toml"), "[project.selectors]\nproject = \"web\"\n").expect("config");
    std::fs::write(notes.join("a.md"), "# Notes\n\nA page.\n").expect("page");
    let instance = local(&project);

    let stderr = docs_failure(&project, &notes, &instance, &["--target-tier", "project"]);
    assert!(stderr.contains("corpus name"), "{stderr}");
    assert!(stderr.contains("source_system"), "{stderr}");

    project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            str_path(&notes),
            "--instance",
            &instance,
            "--target-tier",
            "project",
            "--source-system",
            "team-notes",
        ])
        .assert()
        .success();
    assert_eq!(
        live_doc_ids(project.db_dir(), SHARED_LAYER),
        vec!["ingest:doc:@corpus/team-notes:a.md:notes".to_owned()]
    );
}

/// A repo whose guide links to a sibling page, to a heading of it and by wiki name, and a page with a frontmatter ID.
fn linked_repo(root: &Path) -> PathBuf {
    let repo = originless_repo(root, "web");
    git_add_origin(&repo, "https://github.com/acme/web.git");
    commit_file(
        &repo,
        "docs/guide.md",
        "# Guide\n\nSee [the api](sub/api.md#setup) and [[Release Notes]].\n\n```\n[not a link](hidden.md)\n```\n",
        "docs: link the guide",
    );
    commit_file(
        &repo,
        "docs/keyed.md",
        "---\nid: 7\n---\n\n# Keyed\n\nBack to the [guide](guide.md).\n",
        "docs: add a keyed page",
    );
    repo
}

/// The `cites` the guide's section must carry, and the keyed page's `path_alias`.
fn assert_links_stored(project: &Project) {
    let cites = live_property(project.db_dir(), "e2e", REPO_GUIDE, "cites").expect("the guide carries cites");
    assert_eq!(
        cites,
        serde_json::json!([
            {
                "kind": "link",
                "syntax": "md",
                "target": "ingest:doc:@repo/github.com/acme/web:docs/sub/api.md",
                "raw": "[the api](sub/api.md#setup)",
                "fragment": "setup",
            },
            {
                "kind": "link",
                "syntax": "wiki",
                "target": "Release Notes",
                "raw": "[[Release Notes]]",
                "fragment": null,
            },
        ]),
        "the link in the code fence is not a link"
    );

    // The page-ID page is keyed by its ID, and its alias is the key of its file.
    let keyed = "ingest:doc:wiki:7:keyed";
    assert_eq!(
        live_property(project.db_dir(), "e2e", keyed, "path_alias"),
        Some(serde_json::json!("ingest:doc:@repo/github.com/acme/web:docs/keyed.md"))
    );
    let cites = live_property(project.db_dir(), "e2e", keyed, "cites").expect("the keyed page carries cites");
    assert_eq!(cites[0]["target"], "ingest:doc:@repo/github.com/acme/web:docs/guide.md");
    // A path-form page has no alias.
    assert_eq!(live_property(project.db_dir(), "e2e", REPO_GUIDE, "path_alias"), None);
}

#[test]
fn a_local_run_stores_the_links_and_the_path_alias() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = linked_repo(tmp.path());

    docs_json(
        &project,
        &repo,
        &local(&project),
        &["--bulk", "--source-system", "wiki"],
    );

    assert_links_stored(&project);
}

#[test]
fn a_server_run_stores_the_links_and_the_path_alias() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = linked_repo(tmp.path());

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");

    docs_json(
        &project,
        &repo,
        &serve.base_url(),
        &["--bulk", "--source-system", "wiki"],
    );

    drop(serve);
    assert_links_stored(&project);
}

/// The source and path coordinates a chunk carries, or `None` for a chunk that carries none.
fn coordinates(project: &Project, canonical_id: &str) -> (Option<serde_json::Value>, Option<serde_json::Value>) {
    (
        live_property(project.db_dir(), "e2e", canonical_id, "_coord_source"),
        live_property(project.db_dir(), "e2e", canonical_id, "_coord_path"),
    )
}

fn repo_coordinates(path: &str) -> (Option<serde_json::Value>, Option<serde_json::Value>) {
    (
        Some(serde_json::json!("@repo/github.com/acme/web")),
        Some(serde_json::json!(path)),
    )
}

#[test]
fn a_local_run_writes_coordinates_whatever_directory_was_passed() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let instance = local(&project);

    docs_json(&project, &repo, &instance, &["--bulk"]);
    assert_eq!(coordinates(&project, REPO_GUIDE), repo_coordinates("docs/guide.md"));

    // The same file from the toplevel has the same ID and the same path.
    let from_root = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            str_path(&repo),
            "--instance",
            &instance,
            "--json",
        ])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&from_root.get_output().stdout).expect("json");
    assert_eq!(count(&report, "/processed"), 1, "{report}");
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![REPO_GUIDE.to_owned()]);
    assert_eq!(coordinates(&project, REPO_GUIDE), repo_coordinates("docs/guide.md"));

    // Its skip entry records the coordinate version, so a catch-up run does not send the file again.
    let again = docs_json(&project, &repo, &instance, &["--catch-up"]);
    assert_eq!(count(&again, "/processed"), 0, "{again}");
    assert_eq!(count(&again, "/skipped"), 1, "{again}");
}

#[test]
fn a_server_run_writes_coordinates_and_a_moved_page_id_file_takes_its_new_path() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    git_add_origin(&repo, "https://github.com/acme/web.git");
    commit_file(&repo, "docs/guide.md", GUIDE_WITH_ID, "docs: add an id");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();
    let flags = ["--catch-up", "--source-system", "wiki"];

    docs_json(&project, &repo, &url, &flags);

    // The server holds the coordinate version with the entry, so the unchanged file is skipped.
    let again = docs_json(&project, &repo, &url, &flags);
    assert_eq!(count(&again, "/processed"), 0, "{again}");
    assert_eq!(count(&again, "/skipped"), 1, "{again}");

    // The page's ID has no repo in it. Its coordinates are what join it to its source. The database is read with the
    // server stopped, since it holds the lock.
    drop(serve);
    assert_eq!(coordinates(&project, ID_GUIDE), repo_coordinates("docs/guide.md"));

    // The file moves. Its page ID is the same, so it stays one page, and the page takes the new path.
    let serve = ServeChild::spawn_http(&project, &format!("127.0.0.1:{}", free_tcp_port()));
    serve.wait_until_ready().expect("serve becomes ready again");
    let url = serve.base_url();
    std::fs::remove_file(repo.join("docs/guide.md")).expect("remove the old path");
    commit_file(&repo, "docs/moved/guide.md", GUIDE_WITH_ID, "docs: move the guide");
    let moved = docs_json(&project, &repo, &url, &flags);
    assert_eq!(count(&moved, "/processed"), 1, "{moved}");

    drop(serve);
    assert_eq!(live_doc_ids(project.db_dir(), "e2e"), vec![ID_GUIDE.to_owned()]);
    assert_eq!(coordinates(&project, ID_GUIDE), repo_coordinates("docs/moved/guide.md"));
}

#[test]
fn a_corpus_records_coordinates_only_when_one_config_file_roots_it() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let instance = local(&project);
    let corpus_id = "ingest:doc:@corpus/team-notes:a.md:notes";
    let run = |dir: &Path, extra: &[&str]| {
        let mut args = vec![
            "ingest-docs",
            "--bulk",
            "--directory",
            str_path(dir),
            "--instance",
            &instance,
        ];
        args.extend_from_slice(extra);
        let assert = project.cmd().args(args).assert().success();
        String::from_utf8_lossy(&assert.get_output().stdout).to_string()
    };
    let write_corpus = |dir: &Path, config: &str| {
        std::fs::create_dir_all(dir).expect("corpus dir");
        std::fs::write(dir.join(".elastane.toml"), config).expect("config");
        std::fs::write(dir.join("a.md"), "# Notes\n\nA page.\n").expect("page");
    };

    // The directory's own file names the corpus and no file above does, so the directory is the root.
    let rooted = tmp.path().join("rooted");
    write_corpus(&rooted, "[ingest]\nsource_system = \"team-notes\"\n");
    let stdout = run(&rooted, &[]);
    assert!(!stdout.contains("records no source coordinates"), "{stdout}");
    assert_eq!(
        coordinates(&project, corpus_id),
        (
            Some(serde_json::json!("@corpus/team-notes")),
            Some(serde_json::json!("a.md"))
        )
    );

    // A name given only on the command line has no file to root it, so the chunks carry no coordinates.
    let flag_only = tmp.path().join("flag-only");
    write_corpus(&flag_only, "");
    let stdout = run(&flag_only, &["--source-system", "other-notes"]);
    assert!(stdout.contains("records no source coordinates"), "{stdout}");
    assert!(stdout.contains(".elastane.toml"), "{stdout}");
    let other_id = "ingest:doc:@corpus/other-notes:a.md:notes";
    assert!(live_doc_ids(project.db_dir(), "e2e").contains(&other_id.to_owned()));
    assert_eq!(coordinates(&project, other_id), (None, None));

    // A file above that names a corpus too makes the root ambiguous.
    let outer = tmp.path().join("outer");
    std::fs::create_dir_all(&outer).expect("outer dir");
    std::fs::write(
        outer.join(".elastane.toml"),
        "[ingest]\nsource_system = \"outer-notes\"\n",
    )
    .expect("config");
    let nested = outer.join("nested");
    write_corpus(&nested, "[ingest]\nsource_system = \"inner-notes\"\n");
    let stdout = run(&nested, &[]);
    assert!(stdout.contains("also sets a corpus name"), "{stdout}");
    let inner_id = "ingest:doc:@corpus/inner-notes:a.md:notes";
    assert!(live_doc_ids(project.db_dir(), "e2e").contains(&inner_id.to_owned()));
    assert_eq!(coordinates(&project, inner_id), (None, None));
}

#[test]
fn the_reserved_markers_and_colons_are_refused() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let repo = originless_repo(tmp.path(), "web");
    let docs = repo.join("docs");
    let instance = local(&project);

    for bad in ["@repo/github.com/acme/web", "@corpus/wiki"] {
        let stderr = docs_failure(&project, &docs, &instance, &["--repo-name", bad]);
        assert!(stderr.contains("--repo-name") && stderr.contains(bad), "{stderr}");
        let assert = project
            .cmd()
            .args(["ingest-commits", "--bulk", "--repo-name", bad, "--repo"])
            .arg(&repo)
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
        assert!(stderr.contains("--repo-name"), "{stderr}");
        let stderr = docs_failure(&project, &docs, &instance, &["--source-system", bad]);
        assert!(stderr.contains("source_system") && stderr.contains(bad), "{stderr}");
    }

    // A colon lands in a doc ID, so the docs run refuses it. The commit run's IDs are never parsed.
    let stderr = docs_failure(&project, &docs, &instance, &["--repo-name", "team:web"]);
    assert!(stderr.contains("colon-free"), "{stderr}");
    project
        .cmd()
        .args([
            "ingest-commits",
            "--bulk",
            "--dry-run",
            "--repo-name",
            "team:web",
            "--instance",
            &instance,
            "--repo",
        ])
        .arg(&repo)
        .assert()
        .success();
}

#[test]
fn a_write_target_lets_a_repo_that_requests_several_projects_route() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web", "lib"]);
    let repo = tmp.path().join("web");
    git_repo(&repo);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let several = "[project.selectors]\nproject = [\"web\", \"lib\"]\n\n[ingest]\ndefault_branch = \"main\"\n";
    commit_file(&repo, ".elastane.toml", several, "chore: add config");
    commit_file(&repo, "docs/guide.md", GUIDE, "docs: add guide");
    let instance = local(&project);
    let docs = repo.join("docs");

    // Two projects and no target: no one layer can be chosen, and the error names the table.
    let stderr = docs_failure(&project, &docs, &instance, &[]);
    assert!(stderr.contains("[ingest.target]"), "{stderr}");
    assert!(stderr.contains("`project`"), "{stderr}");

    let with_target = format!("{several}\n[ingest.target]\nproject = \"web\"\n");
    commit_file(&repo, ".elastane.toml", &with_target, "chore: name the write target");
    let routed = docs_json(&project, &repo, &instance, &["--bulk"]);
    assert_eq!(routed["target"]["layer_id"], SHARED_LAYER, "{routed}");
    assert_eq!(
        live_doc_ids(project.db_dir(), SHARED_LAYER),
        vec![REPO_GUIDE.to_owned()]
    );

    // A target the repo does not request is refused.
    let wrong = format!("{several}\n[ingest.target]\nproject = \"other\"\n");
    commit_file(&repo, ".elastane.toml", &wrong, "chore: wrong target");
    let stderr = docs_failure(&project, &docs, &instance, &[]);
    assert!(stderr.contains("not among the values"), "{stderr}");

    // A key that never counts is refused before any run starts.
    let excluded = format!("{several}\n[ingest.target]\nuser = \"alice\"\n");
    commit_file(&repo, ".elastane.toml", &excluded, "chore: excluded key");
    let stderr = docs_failure(&project, &docs, &instance, &[]);
    assert!(stderr.contains("never counts"), "{stderr}");
}

#[test]
fn a_write_target_routes_a_server_run_too() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    rule_and_layers(&project, &["web", "lib"]);
    let repo = tmp.path().join("web");
    git_repo(&repo);
    git_add_origin(&repo, "https://github.com/acme/web.git");
    let config = "[project.selectors]\nproject = [\"web\", \"lib\"]\n\n[ingest]\ndefault_branch = \"main\"\n";
    commit_file(&repo, ".elastane.toml", config, "chore: add config");
    commit_file(&repo, "docs/guide.md", GUIDE, "docs: add guide");

    let bind = format!("127.0.0.1:{}", free_tcp_port());
    let serve = ServeChild::spawn_http(&project, &bind);
    serve.wait_until_ready().expect("serve becomes ready");
    let url = serve.base_url();
    let docs = repo.join("docs");

    let stderr = docs_failure(&project, &docs, &url, &[]);
    assert!(stderr.contains("[ingest.target]"), "{stderr}");

    commit_file(
        &repo,
        ".elastane.toml",
        &format!("{config}\n[ingest.target]\nproject = \"lib\"\n"),
        "chore: name the write target",
    );
    let routed = docs_json(&project, &repo, &url, &["--bulk"]);
    assert_eq!(routed["target"]["layer_id"], "@shared/project/project=lib", "{routed}");
}
