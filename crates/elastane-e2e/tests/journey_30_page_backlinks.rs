//! Journey #30 — `page backlinks` lists the pages that link to a page.
//!
//! Ingest records each link on its section when the file is chunked, and `page backlinks` resolves those entries at
//! read time through the page rule. Nothing is seeded by a later pass.
//!
//! One case: `guide.md` links `other.md` by markdown link and `notes/c-page.md` by wiki-link, and `lonely.md` is linked
//! by nobody. Over a running server:
//!
//! * `other.md` has one backlink, from `guide.md`, found by its exact key,
//! * `notes/c-page.md` has one backlink, found by its file name,
//! * `lonely.md` has none, and
//! * every ingested section carries a `cites` list, so none is counted as unknown.
//!
//! Scope guard: asserts on the exit status and on the JSON response's row keys, entry statuses and match kinds. It does
//! NOT inspect chunk text, embeddings or rank order.

use std::path::Path;

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

/// Runs `ingest-docs --bulk` against `docs` and returns the parsed `--json` output, asserting process success.
fn ingest(project: &Project, docs: &Path) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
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
    serde_json::from_slice(&assert.get_output().stdout).expect("ingest-docs --json is valid JSON")
}

/// Runs `page backlinks <target> -o json` against the running server and returns the parsed response.
fn backlinks(project: &Project, target: &str) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args(["page", "backlinks", target, "--instance", &instance, "-o", "json"])
        .assert()
        .success();
    serde_json::from_slice(&assert.get_output().stdout).expect("page backlinks -o json is valid JSON")
}

/// The citing page keys of a response, in row order.
fn citing_pages(response: &serde_json::Value) -> Vec<&str> {
    response["rows"]
        .as_array()
        .expect("response has a rows array")
        .iter()
        .map(|row| row["page_key"].as_str().expect("row has a page key"))
        .collect()
}

#[test]
fn linked_pages_report_their_backlinks_with_status_and_match_kind() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            ("guide.md", "# Guide\n\nSee [Other](other.md) and the [[c-page]] note."),
            ("other.md", "# Other\n\nThe armadillo page."),
            ("notes/c-page.md", "# C Page\n\nThe pangolin page."),
            ("lonely.md", "# Lonely\n\nThe aardvark page."),
        ],
    );
    let ingested = ingest(&project, &docs);
    assert!(
        ingested["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingested}",
    );

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let other = backlinks(&project, "ingest:doc:docs:other.md");
    assert_eq!(citing_pages(&other), vec!["ingest:doc:docs:guide.md"], "{other}");
    let entry = &other["rows"][0]["entries"][0];
    assert_eq!(entry["kind"], "link", "{other}");
    assert_eq!(entry["status"], "resolved", "{other}");
    assert_eq!(entry["match"], "exact", "{other}");
    assert_eq!(other["sections_without_cites"], 0, "{other}");

    let c_page = backlinks(&project, "ingest:doc:docs:notes/c-page.md");
    assert_eq!(citing_pages(&c_page), vec!["ingest:doc:docs:guide.md"], "{c_page}");
    let entry = &c_page["rows"][0]["entries"][0];
    assert_eq!(entry["status"], "resolved", "{c_page}");
    assert_eq!(entry["match"], "filename", "{c_page}");

    let lonely = backlinks(&project, "ingest:doc:docs:lonely.md");
    assert!(citing_pages(&lonely).is_empty(), "{lonely}");

    drop(serve);
}
