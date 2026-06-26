//! Structural validation for the wiki evaluation query/relevance fixtures.
//!
//! This test pins `fixtures/wiki/queries.toml` to the committed corpus: every
//! label must name a page that exists and a section anchor that the page's
//! headings actually produce. It runs no database and no CLI binary, so it is
//! fast and deterministic; the eval runner re-confirms anchors against real
//! ingestion.
//!
//! The anchor derivation below mirrors `slug_heading` / `slug_section_anchor`
//! in `crates/elastane-cli/src/slug.rs` (the source of truth). `elastane-cli`
//! is a binary-only crate whose slug functions are crate-private, so the rule
//! is reproduced here for an independent check rather than imported.

use std::collections::{BTreeSet, HashSet};
use std::fs;

use elastane_e2e::wiki_eval::{Relevance, load_wiki_query_set, wiki_corpus_dir};

/// Does `token` have the crossref stable-reference shape `KEY-123` — an
/// uppercase-initial run of `[A-Z0-9]`, a hyphen, then digits? Mirrors the
/// crossref regex `\b[A-Z][A-Z0-9]*-\d+\b` in `crates/elastane-cli/src/crossref_cmd.rs`
/// closely enough to reject a token that would seed no `REFERENCES` edge (e.g. a
/// bare codename like `PEGASUS`).
fn is_stable_reference_token(token: &str) -> bool {
    let Some((key, num)) = token.split_once('-') else {
        return false;
    };
    let key_ok = key.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    let num_ok = !num.is_empty() && num.chars().all(|c| c.is_ascii_digit());
    key_ok && num_ok
}

/// Anchor used for content that precedes the first heading.
const ROOT_SECTION_ANCHOR: &str = "_root";

/// Slug a single heading: lowercase, collapse each run of non-`[a-z0-9]` to a
/// single `-`, trim leading/trailing `-`.
fn slug_heading(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_dash = false;
    for ch in text.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

/// Join a heading path (outermost-first) into a section anchor.
fn slug_section_anchor(hierarchy: &[String]) -> String {
    hierarchy.iter().map(|h| slug_heading(h)).collect::<Vec<_>>().join("/")
}

/// Compute every valid section anchor for a Markdown page, including `_root`.
///
/// Skips YAML frontmatter and fenced code blocks so `#` lines inside them are
/// not read as headings, matching the corpus authoring conventions.
fn page_anchors(markdown: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    anchors.insert(ROOT_SECTION_ANCHOR.to_string());

    let mut lines = markdown.lines().peekable();

    // Strip leading `---` frontmatter.
    if lines.peek().is_some_and(|l| l.trim_end() == "---") {
        lines.next();
        for line in lines.by_ref() {
            if line.trim_end() == "---" {
                break;
            }
        }
    }

    // (level, heading text) stack, outermost-first.
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut in_fence = false;
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if hashes == 0 || hashes > 6 {
            continue;
        }
        let rest = &trimmed[hashes..];
        if !rest.starts_with(' ') {
            continue; // `#text` is not a heading.
        }
        let heading = rest.trim().to_string();
        while stack.last().is_some_and(|(lvl, _)| *lvl >= hashes) {
            stack.pop();
        }
        stack.push((hashes, heading));
        let path: Vec<String> = stack.iter().map(|(_, t)| t.clone()).collect();
        anchors.insert(slug_section_anchor(&path));
    }

    anchors
}

#[test]
fn query_fixtures_resolve_against_corpus() {
    let set = load_wiki_query_set();
    let corpus = wiki_corpus_dir();

    assert!(
        set.queries.len() >= 10,
        "expected a representative query set; got {}",
        set.queries.len(),
    );

    let mut seen_ids = HashSet::new();
    let mut anchors_by_page: std::collections::HashMap<String, BTreeSet<String>> = Default::default();

    for query in &set.queries {
        assert!(seen_ids.insert(query.id.as_str()), "duplicate query id: {}", query.id,);
        assert!(!query.text.trim().is_empty(), "query {} has empty text", query.id);
        assert!(!query.labels.is_empty(), "query {} has no labels", query.id);
        assert!(
            query.labels.iter().any(|l| l.relevance == Relevance::Primary),
            "query {} has no primary label",
            query.id,
        );

        for label in &query.labels {
            let path = corpus.join(&label.page);
            assert!(path.is_file(), "query {} labels missing page: {}", query.id, label.page,);

            let anchors = anchors_by_page.entry(label.page.clone()).or_insert_with(|| {
                let md = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read corpus page {}: {e}", label.page));
                page_anchors(&md)
            });

            assert!(
                anchors.contains(&label.section),
                "query {} labels unknown section `{}` on page {} (known: {:?})",
                query.id,
                label.section,
                label.page,
                anchors,
            );
        }
    }
}

#[test]
fn graph_query_fixtures_resolve_against_corpus() {
    let set = load_wiki_query_set();
    let corpus = wiki_corpus_dir();

    assert!(
        !set.graph_queries.is_empty(),
        "expected at least one graph_query citation case",
    );

    let mut seen_ids = HashSet::new();
    for case in &set.graph_queries {
        assert!(
            seen_ids.insert(case.id.as_str()),
            "duplicate graph_query id: {}",
            case.id,
        );
        assert!(!case.text.trim().is_empty(), "graph_query {} has empty text", case.id);
        assert!(
            !case.expect_citers.is_empty(),
            "graph_query {} lists no expected citers",
            case.id,
        );
        assert!(
            is_stable_reference_token(&case.token),
            "graph_query {} token `{}` is not a `KEY-123` stable reference token; \
             crossref would seed no REFERENCES edge for it",
            case.id,
            case.token,
        );

        // Each expected citer must exist and literally contain the token, so the
        // REFERENCES edge the assertion relies on actually exists after crossref.
        for citer in &case.expect_citers {
            let path = corpus.join(citer);
            assert!(
                path.is_file(),
                "graph_query {} expects missing citer page: {}",
                case.id,
                citer,
            );
            let body = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read corpus page {citer}: {e}"));
            assert!(
                body.contains(&case.token),
                "graph_query {} expects {} to cite `{}`, but the page does not contain that token",
                case.id,
                citer,
                case.token,
            );
        }
    }
}

#[test]
fn slug_heading_matches_known_cases() {
    // Guards the local slugger against the production rule it mirrors.
    assert_eq!(slug_heading("Ownership"), "ownership");
    assert_eq!(slug_heading("On-Call"), "on-call");
    assert_eq!(
        slug_heading("Who owns the billing worker?"),
        "who-owns-the-billing-worker"
    );
    assert_eq!(
        slug_heading("DR-001 Split the Monolith Into Services"),
        "dr-001-split-the-monolith-into-services"
    );
    assert_eq!(
        slug_section_anchor(&["Billing Worker".into(), "Ownership".into()]),
        "billing-worker/ownership",
    );
}
