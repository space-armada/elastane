//! Journey #20 — deterministic inter-page cross-reference seeding.
//!
//! `db crossref` reads ingested doc chunks and seeds `REFERENCES` edges from two
//! deterministic signals. Beyond the stable-reference tokens journey covers, a
//! wiki's dominant cross-reference is the inter-page link: a markdown relative
//! link `[text](other.md)` and a wiki-link `[[page]]` resolve to the *actual*
//! ingested target page, while a link whose target is absent falls back to a
//! placeholder so every recognized reference still yields an edge.
//!
//! One case: a corpus where `guide.md` links a sibling page by markdown link, a
//! second page by wiki-link, and a non-existent page by a dangling link. After
//! crossref:
//!
//! * the two present targets gain an incoming `REFERENCES` edge on a real
//!   `ingest:doc:` page node (not a placeholder), and
//! * the dangling target gains an incoming edge on a `ref:` placeholder node.
//!
//! Scope guard: asserts on crossref stdout counts and `graph aggregate` JSON
//! `entries[].node.canonical_id` membership — never on chunk text or rank order.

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

/// Runs `db crossref <slug> --all-layers` and returns its stdout.
fn crossref(project: &Project) -> String {
    let assert = project
        .cmd()
        .args(["db", "crossref", project.slug(), "--all-layers"])
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone()).expect("crossref stdout is utf8")
}

/// Runs `graph aggregate REFERENCES --direction in -o json` against the running
/// server and returns the parsed `entries` array.
fn references_in(project: &Project) -> Vec<serde_json::Value> {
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
        .clone()
}

/// Returns the incoming `REFERENCES` count for the first node whose canonical ID
/// contains `needle`, or `None` when no such node was ranked.
fn count_for(entries: &[serde_json::Value], needle: &str) -> Option<(String, u64)> {
    entries.iter().find_map(|e| {
        let cid = e["node"]["canonical_id"].as_str()?;
        cid.contains(needle)
            .then(|| (cid.to_string(), e["count"].as_u64().unwrap_or(0)))
    })
}

#[test]
fn inter_page_links_seed_real_page_edges_and_placeholders() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // `guide.md` links `other.md` by markdown link, `c-page.md` by wiki-link, and
    // a non-existent `nope.md` by a dangling link.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            (
                "guide.md",
                "# Guide\n\nSee [Other](other.md) and the [[c-page]] note. Dangling [gone](nope.md).",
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
    let stdout = crossref(&project);
    assert!(
        stdout.contains("2 resolved to a page, 1 placeholder"),
        "crossref must report two real-page edges and one placeholder; got:\n{stdout}",
    );

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let entries = references_in(&project);

    // The two present targets are real ingested pages, each with one incoming
    // REFERENCES edge.
    let (other_id, other_count) =
        count_for(&entries, "other.md").unwrap_or_else(|| panic!("other.md not referenced; got {entries:?}"));
    assert!(
        other_id.starts_with("ingest:doc:"),
        "markdown link must hit a real page; got `{other_id}`"
    );
    assert!(
        other_count >= 1,
        "other.md should have an incoming reference; got {other_count}"
    );

    let (c_id, c_count) =
        count_for(&entries, "c-page.md").unwrap_or_else(|| panic!("c-page.md not referenced; got {entries:?}"));
    assert!(
        c_id.starts_with("ingest:doc:"),
        "wiki-link must hit a real page; got `{c_id}`"
    );
    assert!(
        c_count >= 1,
        "c-page.md should have an incoming reference; got {c_count}"
    );

    // The dangling target resolves to a placeholder reference node, not a page.
    let (nope_id, nope_count) =
        count_for(&entries, "nope").unwrap_or_else(|| panic!("dangling nope.md not placeholdered; got {entries:?}"));
    assert!(
        nope_id.starts_with("ref:"),
        "a missing target must fall back to a placeholder; got `{nope_id}`",
    );
    assert!(
        nope_count >= 1,
        "placeholder should have an incoming reference; got {nope_count}"
    );

    drop(serve);
}
