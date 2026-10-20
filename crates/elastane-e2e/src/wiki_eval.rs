//! Query and relevance fixtures for the wiki retrieval evaluation harness.
//!
//! These types deserialize the hand-authored ground truth at
//! `fixtures/wiki/queries.toml` and locate the co-located Markdown corpus.
//! They are the shared input for the harness: the same on-disk fixtures back
//! both the developer-facing quality report and the gated end-to-end
//! invariants.
//!
//! Labels are **section-level** — each is keyed on a page's relative path and
//! its `section_anchor` (the heading-path slug; see
//! `crates/elastane-cli/src/slug.rs`). That pair fully determines both the
//! section match and the page-level rollup prefix of a chunk's canonical ID,
//! `ingest:doc:{source_dir}:{relative_path}:{section_anchor}`. Labels are also
//! **graded** (`primary` / `acceptable` / `irrelevant`); the binary `primary`
//! subset is what the gated invariants rely on.

use std::path::PathBuf;

use serde::Deserialize;

/// Top-level deserialized form of `queries.toml`.
#[derive(Debug, Deserialize)]
pub struct QuerySet {
    /// One entry per `[[query]]` table.
    #[serde(rename = "query")]
    pub queries: Vec<QueryCase>,
    /// One entry per `[[graph_query]]` table — the graph-shaped citation cases.
    /// Defaulted so older or partial fixtures without the section still parse.
    #[serde(rename = "graph_query", default)]
    pub graph_queries: Vec<GraphQueryCase>,
}

/// A single evaluation query and its graded relevance labels.
#[derive(Debug, Deserialize)]
pub struct QueryCase {
    /// Stable, unique identifier used to name the case in reports.
    pub id: String,
    /// The natural-language query issued against the corpus.
    pub text: String,
    /// Marks an unambiguous query eligible for the binary must-hit CI gate.
    #[serde(default)]
    pub must_hit: bool,
    /// Graded relevance labels for this query.
    pub labels: Vec<Label>,
}

impl QueryCase {
    /// The `(page, section_anchor)` locations this query labels `primary` — the
    /// authoritative answers the binary must-hit gate requires in the results.
    pub fn primary_sections(&self) -> Vec<Section> {
        self.labels
            .iter()
            .filter(|l| l.relevance == Relevance::Primary)
            .map(|l| (l.page.clone(), l.section.clone()))
            .collect()
    }
}

/// A single graph-shaped citation question and the documents that should answer
/// it. Unlike [`QueryCase`] (text retrieval scored by section recall), this is a
/// reverse-citation question — "which documents cite this artifact?" — answered
/// by the `REFERENCES` edges `db crossref` seeds and the `graph` traversal
/// commands, not by lexical search.
#[derive(Debug, Deserialize)]
pub struct GraphQueryCase {
    /// Stable, unique identifier used to name the case in reports and assertions.
    pub id: String,
    /// Natural-language phrasing of the question. Used by the dev report to run
    /// the same question through direct search for the graph-vs-direct contrast.
    pub text: String,
    /// The stable reference token whose citing documents the question asks for
    /// (e.g. `DR-005`). Must match the crossref token shape so it seeds a `ref:`
    /// node; see [`reference_node_slug`].
    pub token: String,
    /// Pages (relative to the corpus root) whose chunks cite `token`. The cited
    /// artifact's own page may additionally self-cite; assertions check that
    /// each of these is recalled, not exact set equality.
    pub expect_citers: Vec<String>,
}

/// Slug a stable reference token to the `{slug}` component of its crossref
/// placeholder canonical ID `ref:{slug}:{layer_id}` — lowercase, with each run
/// of non-`[a-z0-9]` collapsed to a single `-` and leading/trailing `-` trimmed.
///
/// Mirrors `slug_heading` in `crates/elastane-cli/src/slug.rs` (the source of
/// truth, crate-private to the binary), so e.g. `DR-005` -> `dr-005`. Used to
/// locate a token's reference node without hard-coding the per-run layer id.
pub fn reference_node_slug(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut prev_dash = false;
    for ch in token.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_owned()
}

/// One graded relevance judgment: a section of a page and how relevant it is.
#[derive(Debug, Deserialize)]
pub struct Label {
    /// Page path relative to the corpus root (e.g. `services/billing-worker.md`).
    pub page: String,
    /// Section anchor (heading-path slug) within the page, or `_root` for
    /// content before the first heading.
    pub section: String,
    /// Graded relevance of this section to the query.
    pub relevance: Relevance,
}

/// Graded relevance value. The binary `primary` subset gates CI; the full
/// grading feeds the rank-aware metrics of the developer report.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Relevance {
    /// The authoritative best answer for the query.
    Primary,
    /// A correct but secondary source (e.g. an overview or FAQ rollup).
    Acceptable,
    /// A plausible distractor that should not be treated as an answer.
    Irrelevant,
}

/// Absolute path to the wiki fixtures directory (`fixtures/wiki`).
pub fn wiki_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/wiki")
}

/// Absolute path to the wiki corpus directory (`fixtures/wiki/corpus`).
pub fn wiki_corpus_dir() -> PathBuf {
    wiki_fixtures_dir().join("corpus")
}

/// Copies the wiki corpus to `<into>/corpus` and returns that path.
///
/// Ingest the copy, not [`wiki_corpus_dir`]. The fixtures live inside the repo's checkout, which is a git source, so
/// ingesting them in place keys each page by the checkout's origin and its repo-relative path. The labels in
/// `queries.toml` name pages by their path under the corpus, so the copy sits outside git, as the labels expect.
pub fn copy_wiki_corpus(into: &std::path::Path) -> PathBuf {
    let corpus = into.join("corpus");
    crate::copy_dir_all(&wiki_corpus_dir(), &corpus);
    corpus
}

/// Loads and parses the query/relevance fixtures from `queries.toml`.
///
/// Panics if the file is missing or malformed; the fixtures are committed
/// in-tree, so either is a test-authoring bug rather than a runtime condition.
pub fn load_wiki_query_set() -> QuerySet {
    let path = wiki_fixtures_dir().join("queries.toml");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read wiki query fixtures at {}: {e}", path.display()));
    toml::from_str(&raw).unwrap_or_else(|e| panic!("parse wiki query fixtures at {}: {e}", path.display()))
}

/// A single `(page, section_anchor)` location — the section-level match unit
/// that both labels and search hits resolve to.
pub type Section = (String, String);

/// Resolves a chunk canonical ID to its `(page, section_anchor)`, section-level:
/// `ingest:doc:{source_dir}:{relative_path}:{section_anchor}[#{sub_chunk_hash}]`.
/// The trailing `#{sub_chunk_hash}` (present only when a section splits) is
/// dropped so labels survive re-chunking. Returns `None` for any ID that is not
/// an ingested doc chunk.
///
/// Shared by the dev-report bench (`benches/wiki_eval.rs`) and the gated
/// invariants (`tests/wiki_eval_invariants.rs`) so both score against one rule.
pub fn resolve_section(canonical_id: &str) -> Option<Section> {
    let rest = canonical_id.strip_prefix("ingest:doc:")?;
    // relative_path and section_anchor never contain ':' (rejected at ingestion),
    // so the first two ':' separators bound source_dir and relative_path.
    let mut parts = rest.splitn(3, ':');
    let _source_dir = parts.next()?;
    let page = parts.next()?;
    let anchor = parts.next()?;
    let anchor = anchor.split('#').next().unwrap_or(anchor);
    Some((page.to_owned(), anchor.to_owned()))
}
