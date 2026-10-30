//! Journey #20 — `db crossref` seeds stable tokens, and page links come from ingest.
//!
//! `db crossref` reads ingested doc chunks and seeds `REFERENCES` edges from stable reference tokens such as `FOO-12`.
//! It no longer seeds inter-page links. Ingest records those on each section, and `page backlinks` reads them back.
//!
//! One case: `guide.md` links a sibling page by markdown link, a second page by wiki-link, and a missing page by a
//! dangling link. It also names the token `FOO-12`. After crossref:
//!
//! * crossref reports that links come from ingest, and `--no-links` is accepted with a warning,
//! * the token has an incoming `REFERENCES` edge on a `ref:` placeholder,
//! * no link target has an incoming `REFERENCES` edge, and no placeholder exists for the missing page, and
//! * `page backlinks` still lists `guide.md` as the citer of both present pages.
//!
//! Scope guard: asserts on crossref stdout and stderr phrases, `graph aggregate` JSON `entries[].node.canonical_id`
//! membership, and the backlinks rows' page keys. It does NOT inspect chunk text or rank order.

use std::path::Path;

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

/// Runs `ingest-docs --bulk` against `docs` and returns the parsed `--json`
/// output, asserting process success.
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

/// Runs `db crossref <slug> --all-layers` with `extra` flags and returns its stdout and stderr.
fn crossref(project: &Project, extra: &[&str]) -> (String, String) {
    let assert = project
        .cmd()
        .args(["db", "crossref", project.slug(), "--all-layers"])
        .args(extra)
        .assert()
        .success();
    let output = assert.get_output();
    (
        String::from_utf8(output.stdout.clone()).expect("crossref stdout is utf8"),
        String::from_utf8(output.stderr.clone()).expect("crossref stderr is utf8"),
    )
}

/// Runs `graph aggregate REFERENCES --direction in -o json` against the running
/// server and returns the canonical IDs of the ranked nodes.
fn references_in(project: &Project) -> Vec<String> {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "graph",
            "aggregate",
            "REFERENCES",
            "--direction",
            "in",
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("graph aggregate --json is valid JSON");
    json["entries"]
        .as_array()
        .expect("aggregate response has an entries array")
        .iter()
        .filter_map(|e| e["node"]["canonical_id"].as_str().map(str::to_owned))
        .collect()
}

/// The citing page keys of a `page backlinks -o json` response for `target`, in row order.
fn backlink_citers(project: &Project, target: &str) -> Vec<String> {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args(["page", "backlinks", target, "--instance", &instance, "-o", "json"])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("page backlinks -o json is valid JSON");
    json["rows"]
        .as_array()
        .expect("response has a rows array")
        .iter()
        .map(|row| row["page_key"].as_str().expect("row has a page key").to_owned())
        .collect()
}

#[test]
fn crossref_seeds_tokens_only_and_links_are_read_as_backlinks() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            (
                "guide.md",
                "# Guide\n\nTracks FOO-12. See [Other](other.md) and the [[c-page]] note. Dangling [gone](nope.md).",
            ),
            ("other.md", "# Other\n\nThe armadillo page."),
            ("c-page.md", "# C Page\n\nThe pangolin page."),
        ],
    );

    let ingested = ingest(&project, &docs);
    assert!(
        ingested["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingested}",
    );

    // crossref is local-only and takes the write lock; it must run before the
    // server is launched for the read-side graph query.
    let (stdout, stderr) = crossref(&project, &[]);
    assert!(
        stdout.contains("page_backlinks"),
        "every run says where links come from; got:\n{stdout}",
    );
    assert!(
        !stdout.contains("resolved to a page"),
        "crossref no longer reports link edges; got:\n{stdout}",
    );
    assert!(
        !stderr.contains("--no-links"),
        "no warning without the flag; got:\n{stderr}"
    );

    // The deprecated flag is a no-op that says so.
    let (_, stderr) = crossref(&project, &["--no-links"]);
    assert!(
        stderr.contains("--no-links has no effect"),
        "the flag warns; got:\n{stderr}"
    );

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let referenced = references_in(&project);
    assert!(
        referenced
            .iter()
            .any(|id| id.starts_with("ref:") && id.contains("foo-12")),
        "the token keeps its placeholder edge; got {referenced:?}",
    );
    for link_target in ["other.md", "c-page.md", "nope"] {
        assert!(
            !referenced.iter().any(|id| id.contains(link_target)),
            "no link edge to `{link_target}`; got {referenced:?}",
        );
    }

    assert_eq!(
        backlink_citers(&project, "ingest:doc:docs:other.md"),
        vec!["ingest:doc:docs:guide.md"],
    );
    assert_eq!(
        backlink_citers(&project, "ingest:doc:docs:c-page.md"),
        vec!["ingest:doc:docs:guide.md"],
    );

    drop(serve);
}
