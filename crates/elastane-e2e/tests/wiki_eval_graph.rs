//! Gated graph-citation invariant for wiki retrieval — the deterministic
//! demonstration that graph queries answer a class of question direct search
//! cannot answer reliably.
//!
//! The wiki corpus carries stable reference tokens (`DR-001`, `DR-005`,
//! `OPS-1421`, `OPS-1588`). `db crossref` seeds a `REFERENCES` edge from every
//! chunk that cites a token to a shared `ref:` placeholder node — no LLM, no
//! embeddings, a fixed token regex. A reverse-citation question ("which
//! documents cite this artifact?") is then answered by traversing those edges:
//! `graph aggregate REFERENCES --direction in` counts the citers per artifact,
//! and `graph neighbors <ref-node>` enumerates them. Direct lexical search has
//! no equivalent — it returns text similar to a phrasing, not the complete,
//! deduplicated, counted citing set.
//!
//! This is the gated half: crossref token recognition and graph traversal are
//! deterministic and tuning-invariant, so the citing set the graph returns does
//! not move with ranking/chunking tuning (unlike the recall grid in the dev
//! report). For each `[[graph_query]]` fixture it asserts the graph query
//! recalls every expected citer and reports a citation count at least as large
//! as that set.
//!
//! Scope guard: asserts only on observable CLI JSON — `graph aggregate`
//! `entries[].{node.canonical_id,count}` and `graph neighbors`
//! `neighbors[].node.canonical_id` (resolved to pages through the shared
//! `resolve_section`). Never on score, rank order, or traversal internals.

use std::collections::HashSet;
use std::path::Path;

use elastane_e2e::wiki_eval::{
    GraphQueryCase, copy_wiki_corpus, load_wiki_query_set, reference_node_slug, resolve_section,
};
use elastane_e2e::{Project, ServeChild, tempdir};

/// Limit passed to the graph queries — comfortably above this corpus's fan-in so
/// no citer is truncated.
const LIMIT: usize = 50;

/// Runs `ingest-docs --bulk … --json` over `dir` in local mode and returns the
/// parsed report. Local ingest runs in-process and exits, releasing the lock.
fn ingest(project: &Project, dir: &Path) -> serde_json::Value {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "ingest-docs",
            "--bulk",
            "--directory",
            dir.to_str().expect("utf8 corpus path"),
            "--instance",
            &instance,
            "--json",
        ])
        .assert()
        .success();
    serde_json::from_slice(&assert.get_output().stdout).expect("ingest-docs --json is valid JSON")
}

/// Runs `db crossref <slug> --all-layers`, asserting success. Local-only and
/// lock-taking, so it must run before the read-side server is launched.
fn crossref(project: &Project) {
    project
        .cmd()
        .args(["db", "crossref", project.slug(), "--all-layers"])
        .assert()
        .success();
}

/// Runs `graph aggregate REFERENCES --direction in -o json` and returns the
/// `entries` array.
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
            "--limit",
            &LIMIT.to_string(),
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

/// Runs `graph neighbors <anchor> -o json` and returns the citing pages: every
/// neighbor whose `canonical_id` resolves to an ingested doc chunk, deduplicated
/// to the page component.
fn citing_pages(project: &Project, anchor: &str) -> HashSet<String> {
    let instance = format!("local://{}", project.slug());
    let assert = project
        .cmd()
        .args([
            "graph",
            "neighbors",
            anchor,
            "--limit",
            &LIMIT.to_string(),
            "--instance",
            &instance,
            "-o",
            "json",
        ])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("graph neighbors --json is valid JSON");
    json["neighbors"]
        .as_array()
        .expect("neighbors response has a neighbors array")
        .iter()
        .filter_map(|n| n["node"]["canonical_id"].as_str())
        .filter_map(resolve_section)
        .map(|(page, _section)| page)
        .collect()
}

/// Finds the reference placeholder node for `case.token` among the aggregate
/// entries: the entry whose `canonical_id` starts with `ref:{slug}:`. Returns
/// `(canonical_id, inbound_count)`. This avoids hard-coding the per-run layer id
/// baked into the `ref:{slug}:{layer_id}` placeholder.
fn reference_node(entries: &[serde_json::Value], case: &GraphQueryCase) -> (String, u64) {
    let prefix = format!("ref:{}:", reference_node_slug(&case.token));
    entries
        .iter()
        .find_map(|e| {
            let cid = e["node"]["canonical_id"].as_str()?;
            cid.starts_with(&prefix)
                .then(|| (cid.to_owned(), e["count"].as_u64().unwrap_or(0)))
        })
        .unwrap_or_else(|| {
            panic!(
                "graph_query {} token `{}` seeded no `{prefix}*` reference node; entries: {entries:?}",
                case.id, case.token,
            )
        })
}

#[test]
fn graph_citation_queries_recall_complete_citer_set() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());
    let corpus = copy_wiki_corpus(tmp.path());

    let ingested = ingest(&project, &corpus);
    assert!(
        ingested["errors"].as_array().expect("errors array").is_empty(),
        "ingest must not error; got {ingested}",
    );

    // Seed the REFERENCES edges. Local-only and lock-taking, so it precedes the
    // read-side server.
    crossref(&project);

    let serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    let set = load_wiki_query_set();
    assert!(
        !set.graph_queries.is_empty(),
        "expected at least one graph_query citation case in the fixtures",
    );

    let entries = references_in(&project);
    for case in &set.graph_queries {
        let (ref_id, count) = reference_node(&entries, case);
        let expected: HashSet<String> = case.expect_citers.iter().cloned().collect();

        // The aggregate count is the number of citing chunks; it must cover at
        // least the distinct expected citer pages (a page may cite in >1 chunk,
        // and the artifact's own page may self-cite, so this is a lower bound).
        assert!(
            count >= expected.len() as u64,
            "graph_query {} ({}): REFERENCES count {count} is below the {} expected citer(s)",
            case.id,
            case.token,
            expected.len(),
        );

        // Enumerating the citers must recall every expected citing document —
        // the complete-citing-set property direct search cannot guarantee.
        let citers = citing_pages(&project, &ref_id);
        for want in &expected {
            assert!(
                citers.contains(want),
                "graph_query {} ({}): citing documents did not include {}; got {:?}",
                case.id,
                case.token,
                want,
                citers,
            );
        }
    }

    drop(serve);
}
