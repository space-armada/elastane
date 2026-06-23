//! Journey #18 — frontmatter `url`/`title` surface in search result metadata.
//!
//! Closes the ingest→search loop for the frontmatter metadata contract: a
//! Markdown page carrying `url` and `title` in its frontmatter ingests with
//! those values as queryable node properties, and they come back on the
//! matching hit's `properties` map. A page with no frontmatter carries neither.
//!
//! Local `ingest-docs --bulk` persists the chunks (and their metadata); the
//! auto-launched server indexes `Memory.body` for BM25 text search, so no
//! embedding provider is needed. The page-id/source-system identity machinery is
//! untouched here — `url`/`title` ride as metadata under the path-form identity.
//!
//! Scope guard: asserts only on `memory search --json` `hits[].properties`
//! membership and values. Never on score, rank order, or chunk text.

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

/// Top-k cutoff for the searches; generous so the target chunk is always within
/// reach of the distinctive query term.
const K: usize = 10;

const PAGE_URL: &str = "https://wiki.example.com/spaces/ENG/pages/4242/Provisioning";
const PAGE_TITLE: &str = "Widget Provisioning Runbook";

/// Runs `memory search "<query>" --k <K> --instance local://<slug> -o json` and
/// returns the parsed `hits` array.
fn search_hits(project: &Project, query: &str) -> Vec<serde_json::Value> {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "memory",
            "search",
            query,
            "--k",
            &K.to_string(),
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("memory search --json is valid JSON");
    json["hits"]
        .as_array()
        .expect("search response has a hits array")
        .clone()
}

/// Picks the first hit whose `canonical_id` names the given source file. The
/// path-form canonical ID embeds the relative path, so the basename uniquely
/// identifies the originating page within this fixture.
fn hit_for_file<'a>(hits: &'a [serde_json::Value], file: &str) -> &'a serde_json::Value {
    hits.iter()
        .find(|hit| hit["canonical_id"].as_str().is_some_and(|id| id.contains(file)))
        .unwrap_or_else(|| panic!("no hit resolved to `{file}`; got {hits:?}"))
}

/// Reads a String-typed node property out of a hit's `properties` map. Property
/// values serialize as the tagged `grafeo::Value` enum (`{"String": "…"}`), so
/// the inner string is one level down from the key.
fn string_property<'a>(hit: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    hit["properties"][key]["String"].as_str()
}

#[test]
fn frontmatter_url_and_title_surface_in_search_metadata() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // `guide.md` carries frontmatter url/title; `plain.md` carries none. Each
    // body has a distinctive term so a search isolates exactly one page.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            (
                "guide.md",
                &format!(
                    "---\nurl: {PAGE_URL}\ntitle: {PAGE_TITLE}\n---\n\n# Provisioning\n\n\
                     The widget provisioning runbook covers onboarding a new tenant."
                ),
            ),
            (
                "plain.md",
                "# Decommissioning\n\nThe teardown checklist covers retiring a tenant.",
            ),
        ],
    );

    let instance = format!("local://{}", project.slug());
    let ingest = project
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
    let ingest_json: serde_json::Value =
        serde_json::from_slice(&ingest.get_output().stdout).expect("ingest-docs --json is valid JSON");
    assert!(
        ingest_json["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingest_json}",
    );

    // Searching auto-launches a server that indexes Memory.body at startup; it
    // runs after the lock-taking local ingest above has exited.
    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    // The frontmatter page: url/title present and exact.
    let guide_hits = search_hits(&project, "widget provisioning runbook");
    let guide = hit_for_file(&guide_hits, "guide.md");
    assert_eq!(
        string_property(guide, "source_url"),
        Some(PAGE_URL),
        "frontmatter url must surface as source_url; got {guide}",
    );
    assert_eq!(
        string_property(guide, "title"),
        Some(PAGE_TITLE),
        "frontmatter title must surface as title; got {guide}",
    );

    // The no-frontmatter page: neither optional property is written.
    let plain_hits = search_hits(&project, "teardown checklist tenant");
    let plain = hit_for_file(&plain_hits, "plain.md");
    let plain_props = plain["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("hit has a properties object; got {plain}"));
    assert!(
        !plain_props.contains_key("source_url") && !plain_props.contains_key("title"),
        "a page without frontmatter must carry neither source_url nor title; got {plain_props:?}",
    );

    drop(serve);
}

#[test]
fn frontmatter_typed_metadata_surfaces_with_natural_types() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // `typed.md` carries a list (`tags`), a number (`priority`), and a
    // frontmatter key that shadows a reserved property name (`canonical_id`).
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[(
            "typed.md",
            "---\n\
             tags:\n  - alpha\n  - beta\n\
             priority: 7\n\
             canonical_id: should-not-clobber\n\
             ---\n\n\
             # Migration\n\n\
             The pangolin migration playbook covers cutover sequencing.",
        )],
    );

    let instance = format!("local://{}", project.slug());
    let ingest = project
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
    let ingest_json: serde_json::Value =
        serde_json::from_slice(&ingest.get_output().stdout).expect("ingest-docs --json is valid JSON");
    assert!(
        ingest_json["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingest_json}",
    );

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let hits = search_hits(&project, "pangolin migration playbook");
    let hit = hit_for_file(&hits, "typed.md");

    // A list value persists as a typed `List`, not a stringified blob.
    assert_eq!(
        hit["properties"]["frontmatter.tags"],
        serde_json::json!({"List": [{"String": "alpha"}, {"String": "beta"}]}),
        "frontmatter list must surface as a typed List; got {hit}",
    );
    // A numeric value persists as `Int64`, so it compares relationally.
    assert_eq!(
        hit["properties"]["frontmatter.priority"]["Int64"], 7,
        "frontmatter number must surface as Int64; got {hit}",
    );
    // A frontmatter `canonical_id` is namespaced under the prefix and does not
    // clobber the computed identity.
    assert_eq!(
        hit["properties"]["frontmatter.canonical_id"]["String"],
        serde_json::json!("should-not-clobber"),
        "shadowing frontmatter key must land under the prefix; got {hit}",
    );
    assert!(
        hit["canonical_id"].as_str().is_some_and(|id| id.contains("typed.md")),
        "computed canonical_id must win over the frontmatter key; got {hit}",
    );

    drop(serve);
}
