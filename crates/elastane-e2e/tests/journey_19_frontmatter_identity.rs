//! Journey #19 — frontmatter-derived identity for Markdown ingestion.
//!
//! A frontmatter page id (`id`/`page_id`/`page-id`) plus a corpus
//! `--source-system` selects the id-form canonical ID
//! (`ingest:doc:{source_system}:{page_id}:{anchor}`); its absence keeps the
//! path-form fallback, which for a directory outside git that names a corpus is
//! `ingest:doc:@corpus/{source_system}:{relative_path}:{anchor}`. The
//! id form is what lets a page survive a source-side rename or move without
//! churning a new node.
//!
//! Three cases:
//!
//! * Page-id-keyed export survives a move — moving the file to a new path and
//!   re-ingesting upserts the *same* id-form node in place, so the node count is
//!   unchanged. Contrast journey #15, where the same move on a path-identity file
//!   mints a fresh node and the old one lingers (2 → 3 nodes scanned).
//! * id form vs path-form fallback — the keyed page's hit carries the id-form
//!   canonical ID; the un-keyed page's hit keeps the path form.
//! * A colon-bearing page id fails the run loudly rather than minting a
//!   mis-namespaced canonical ID.
//!
//! Scope guard: asserts on JSON exit/shape, `db gc` stdout counts, and search
//! `hits[].canonical_id` membership — never on chunk text, scores, or rank order.

use std::fs;
use std::path::Path;

use elastane_e2e::{Project, ServeChild, doc_tree, tempdir};

/// Top-k cutoff for the searches; generous so the target chunk is always within
/// reach of its distinctive query term.
const K: usize = 10;

/// Runs `ingest-docs --bulk` against `docs` with the given `--source-system` and
/// returns the parsed `--json` output, asserting process success.
fn ingest(project: &Project, docs: &Path, source_system: &str) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            docs.to_str().expect("utf8 path"),
            "--source-system",
            source_system,
            "--instance",
            &instance,
            "--json",
        ])
        .assert()
        .success();
    serde_json::from_slice(&assert.get_output().stdout).expect("ingest-docs --json is valid JSON")
}

/// Runs `db gc <slug> scan --all-layers --dry-run` and returns its stdout.
fn gc_scan_dry_run(project: &Project) -> String {
    let assert = project
        .cmd()
        .args(["db", "gc", project.slug(), "scan", "--all-layers", "--dry-run"])
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone()).expect("gc scan stdout is utf8")
}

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

#[test]
fn page_id_keyed_export_survives_move_without_orphaning() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // `keyed.md` carries a stable frontmatter page id; `keep.md` is an unrelated
    // page that holds the scanned-node count steady across the move.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            (
                "keyed.md",
                "---\nid: 12345\n---\n\n# Onboarding\n\nStable onboarding content.",
            ),
            ("keep.md", "# Keep\n\nUnrelated content."),
        ],
    );

    let first = ingest(&project, &docs, "confluence");
    assert!(
        first["errors"].as_array().expect("errors array").is_empty(),
        "got {first}"
    );
    let scan_first = gc_scan_dry_run(&project);
    assert!(
        scan_first.contains("2 ingested-doc nodes scanned"),
        "expected 2 ingested-doc nodes after first run; got:\n{scan_first}",
    );

    // Move keyed.md to a new path (identical content + frontmatter), then
    // re-ingest. The id-form identity keys on the frontmatter page id, not the
    // path, so the moved file upserts the same node in place.
    fs::create_dir_all(docs.join("moved")).expect("create moved subdir");
    fs::rename(docs.join("keyed.md"), docs.join("moved/keyed.md")).expect("move keyed.md");

    let second = ingest(&project, &docs, "confluence");
    assert!(
        second["errors"].as_array().expect("errors array").is_empty(),
        "moving and re-ingesting must not error; got {second}",
    );

    // The node count is unchanged and nothing is orphaned: the page-id identity
    // absorbed the move in place. (A path-identity file would instead grow the
    // count to 3 and leave the old path's node behind — see journey #15.)
    let scan_second = gc_scan_dry_run(&project);
    assert!(
        scan_second.contains("2 ingested-doc nodes scanned"),
        "page-id move must not add a node; got:\n{scan_second}",
    );
    assert!(
        scan_second.contains("0 orphan candidates"),
        "page-id move must not orphan the original node; got:\n{scan_second}",
    );
}

#[test]
fn frontmatter_page_id_selects_id_form_and_absence_falls_back_to_path() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // `keyed.md` carries a frontmatter page id; `plain.md` carries none. Each
    // body has a distinctive term so a search isolates exactly one page.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[
            (
                "keyed.md",
                "---\nid: 12345\n---\n\n# Onboarding\n\nThe armadillo onboarding runbook covers new tenants.",
            ),
            (
                "plain.md",
                "# Decommissioning\n\nThe pangolin teardown checklist covers retiring a tenant.",
            ),
        ],
    );

    let ingested = ingest(&project, &docs, "confluence");
    assert!(
        ingested["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingested}",
    );

    // Searching auto-launches a server that indexes Memory.body at startup; it
    // runs after the lock-taking local ingest above has exited.
    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    // The keyed page takes the id form: source_system + page id replace the
    // path coordinates entirely.
    let keyed_hits = search_hits(&project, "armadillo onboarding runbook");
    let keyed = keyed_hits
        .iter()
        .find(|hit| hit["canonical_id"].as_str().is_some_and(|id| id.contains("12345")))
        .unwrap_or_else(|| panic!("no hit resolved to the keyed page; got {keyed_hits:?}"));
    let keyed_id = keyed["canonical_id"].as_str().expect("canonical_id is a string");
    assert!(
        keyed_id.starts_with("ingest:doc:confluence:12345:"),
        "keyed page must take the id form; got `{keyed_id}`",
    );
    assert!(
        !keyed_id.contains("keyed.md"),
        "id-form identity must not embed the file path; got `{keyed_id}`",
    );

    // The un-keyed page keeps a path form. The directory is outside git and the run names a corpus, so the corpus
    // name takes the place of the directory basename, behind its marker.
    let plain_hits = search_hits(&project, "pangolin teardown checklist");
    let plain = plain_hits
        .iter()
        .find(|hit| hit["canonical_id"].as_str().is_some_and(|id| id.contains("plain.md")))
        .unwrap_or_else(|| panic!("no hit resolved to the plain page; got {plain_hits:?}"));
    let plain_id = plain["canonical_id"].as_str().expect("canonical_id is a string");
    assert!(
        plain_id.starts_with("ingest:doc:@corpus/confluence:plain.md:"),
        "un-keyed page must take the corpus path form; got `{plain_id}`",
    );
    assert!(
        !plain_id.contains("12345"),
        "path-form fallback must not borrow a page id; got `{plain_id}`",
    );

    drop(serve);
}

#[test]
fn colon_bearing_page_id_fails_loudly() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // A colon-bearing page id would fork the canonical-ID namespace parse, so it
    // must be rejected at construction. Quote it so the YAML parser keeps the
    // embedded colon rather than reading it as a mapping.
    let docs = tmp.path().join("docs");
    doc_tree(
        &docs,
        &[("bad.md", "---\nid: \"ns:123\"\n---\n\n# Bad\n\nUnsafe page id.")],
    );

    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            docs.to_str().expect("utf8 path"),
            "--source-system",
            "confluence",
            "--instance",
            &instance,
            "--json",
        ])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).expect("stderr is utf8");
    assert!(
        stderr.contains("source_page_id"),
        "failure must name the offending keying field; got stderr:\n{stderr}",
    );
    assert!(
        stderr.contains("segment separator"),
        "failure must explain the colon rejection; got stderr:\n{stderr}",
    );
}
