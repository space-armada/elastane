//! Normalized document-ingest shape and metadata contract.
//!
//! This is the single intermediate representation that document ingestion
//! produces before persistence: a [`SourceDocument`] holds [`SourceSection`]s,
//! each holding [`SourceChunk`]s. The Markdown parser populates this shape, and
//! external wiki connectors will populate the same shape from their APIs, so
//! both target one identity and metadata contract.
//!
//! Two derivations live here:
//!
//! - [`derive_canonical_id`] implements layered source identity: a stable
//!   external page ID wins when present, and the filesystem path is the fallback
//!   when it is absent. The section component layers the same way — a
//!   source-provided section ID wins, the heading-slug anchor is the fallback.
//!   External IDs survive page moves and renames, so keying on them avoids the
//!   orphan-and-recreate churn a path-based ID suffers when an editor
//!   reorganizes a wiki.
//! - [`chunk_metadata`] emits the source coordinates a `Memory` chunk carries
//!   so a search result can identify its originating page and section. `title`
//!   and `source_url` travel as metadata only — they are the most volatile
//!   coordinates a wiki exposes, so they are never part of identity.
//!
//! The structs are crate-internal; promoting them to a shared crate for
//! external connectors is deferred until those connectors exist.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::CliResult;
use crate::ingest_docs::{ROOT_SECTION_ANCHOR, assemble_doc_canonical_id};
use crate::slug::slug_section_anchor;

/// A normalized source document: one logical page from a corpus, split into
/// ordered sections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceDocument {
    /// Origin system, e.g. a connector name or `markdown` for the file path.
    pub source_system: String,
    /// Logical grouping within the system (a space, notebook, or corpus name).
    pub source_collection: String,
    /// Stable external page ID when the source provides one. Its presence
    /// selects the page-ID identity form; its absence selects the path form.
    pub source_page_id: Option<String>,
    /// Human-facing URL for display and provenance. Metadata only — never part
    /// of identity.
    pub source_url: Option<String>,
    /// Page title. Metadata only — never part of identity.
    pub title: Option<String>,
    /// Basename of the `--directory` root; the first keying field of the path
    /// identity form.
    pub source_dir: String,
    /// Path of the document relative to `source_dir`; the second keying field of
    /// the path identity form.
    pub relative_path: String,
    /// Source-reported last-modified marker, when available. Used for staleness,
    /// not identity.
    pub updated_at: Option<String>,
    /// Content hash of the whole document, used to short-circuit re-ingest.
    pub content_hash: String,
    pub sections: Vec<SourceSection>,
}

/// One section of a [`SourceDocument`] — the content under a heading hierarchy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceSection {
    /// Heading hierarchy that contains this section, outermost first. Empty for
    /// content above the first heading.
    pub heading_path: Vec<String>,
    /// Stable per-section ID when the source provides one (e.g. a Notion block
    /// ID). Its presence selects the section-ID anchor form; its absence selects
    /// the heading-slug anchor.
    pub source_section_id: Option<String>,
    /// Position of this section within the document, for ordering.
    pub ordinal: usize,
    /// Raw section content before chunking/enrichment.
    pub content: String,
    pub chunks: Vec<SourceChunk>,
}

/// One persisted unit: a section, or one sub-chunk of an oversized section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceChunk {
    /// Deterministic canonical ID; see [`derive_canonical_id`].
    pub canonical_id: String,
    /// Chunk body to persist.
    pub body: String,
    /// Approximate token count of the body.
    pub token_estimate: usize,
    /// Content hash of the body.
    pub content_hash: String,
    /// Number of sub-chunks the parent section was split into. When >= 2 the
    /// canonical ID gets a content-hash disambiguator so each sub-chunk is
    /// independently addressable.
    pub sub_chunk_total: usize,
}

/// Derive the section anchor for a section, layering a source-provided section
/// ID over the heading-slug fallback.
pub(crate) fn section_anchor(section: &SourceSection) -> String {
    if let Some(id) = &section.source_section_id {
        return id.clone();
    }
    if section.heading_path.is_empty() {
        ROOT_SECTION_ANCHOR.to_string()
    } else {
        slug_section_anchor(&section.heading_path)
    }
}

/// Derive a chunk's layered canonical ID:
///
/// ```text
/// page_id present -> ingest:doc:{source_system}:{source_page_id}:{section_anchor}
/// page_id absent  -> ingest:doc:{source_dir}:{relative_path}:{section_anchor}
/// ```
///
/// The branch keys only on the explicit presence of `source_page_id`, never on
/// inference. Both forms route through the shared assemble/validate choke point,
/// so byte-cap and empty-segment checks apply uniformly.
pub(crate) fn derive_canonical_id(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
) -> CliResult<String> {
    let anchor = section_anchor(section);
    let (seg_a, seg_a_label, seg_b, seg_b_label) = match &doc.source_page_id {
        Some(page_id) => (
            doc.source_system.as_str(),
            "source_system",
            page_id.as_str(),
            "source_page_id",
        ),
        None => (
            doc.source_dir.as_str(),
            "source_dir",
            doc.relative_path.as_str(),
            "relative_path",
        ),
    };
    assemble_doc_canonical_id(
        seg_a,
        seg_a_label,
        seg_b,
        seg_b_label,
        &anchor,
        chunk.sub_chunk_total,
        &chunk.body,
    )
}

/// Build the source-coordinate metadata a `Memory` chunk carries so a search
/// result can identify its originating page and section.
///
/// `title` and `source_url` are included only as metadata — never identity.
/// Optional coordinates (`source_page_id`, `source_url`, `title`,
/// `heading_path`) are omitted entirely when absent rather than written as empty
/// values. The representation is a neutral string/JSON map so each persistence
/// path can adapt it without re-deriving.
pub(crate) fn chunk_metadata(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
) -> BTreeMap<String, Value> {
    let mut meta: BTreeMap<String, Value> = BTreeMap::new();
    meta.insert("canonical_id".into(), Value::String(chunk.canonical_id.clone()));
    meta.insert("source_system".into(), Value::String(doc.source_system.clone()));
    meta.insert("source_collection".into(), Value::String(doc.source_collection.clone()));
    meta.insert("source_directory".into(), Value::String(doc.source_dir.clone()));
    meta.insert("source_file".into(), Value::String(doc.relative_path.clone()));
    meta.insert("section_anchor".into(), Value::String(section_anchor(section)));
    meta.insert("ordinal".into(), Value::Number(section.ordinal.into()));

    if let Some(page_id) = &doc.source_page_id {
        meta.insert("source_page_id".into(), Value::String(page_id.clone()));
    }
    if let Some(url) = &doc.source_url {
        meta.insert("source_url".into(), Value::String(url.clone()));
    }
    if let Some(title) = &doc.title {
        meta.insert("title".into(), Value::String(title.clone()));
    }
    if !section.heading_path.is_empty() {
        meta.insert("heading_path".into(), Value::String(section.heading_path.join(" > ")));
    }

    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc_with(page_id: Option<&str>) -> SourceDocument {
        SourceDocument {
            source_system: "confluence".into(),
            source_collection: "ENG".into(),
            source_page_id: page_id.map(|s| s.into()),
            source_url: Some("https://wiki.example.com/x".into()),
            title: Some("Setup Guide".into()),
            source_dir: "docs".into(),
            relative_path: "guide.md".into(),
            updated_at: None,
            content_hash: "deadbeef".into(),
            sections: vec![],
        }
    }

    fn section_with(heading: &[&str], section_id: Option<&str>) -> SourceSection {
        SourceSection {
            heading_path: heading.iter().map(|s| s.to_string()).collect(),
            source_section_id: section_id.map(|s| s.into()),
            ordinal: 0,
            content: "body".into(),
            chunks: vec![],
        }
    }

    fn chunk_with(body: &str, sub_chunk_total: usize) -> SourceChunk {
        SourceChunk {
            canonical_id: String::new(),
            body: body.into(),
            token_estimate: 1,
            content_hash: "h".into(),
            sub_chunk_total,
        }
    }

    // ── canonical-ID layering ───────────────────────────────────────

    #[test]
    fn canonical_id_uses_path_form_when_no_page_id() {
        let doc = doc_with(None);
        let section = section_with(&["Setup", "Configure DB"], None);
        let chunk = chunk_with("body", 1);
        let id = derive_canonical_id(&doc, &section, &chunk).unwrap();
        assert_eq!(id, "ingest:doc:docs:guide.md:setup/configure-db");
    }

    #[test]
    fn canonical_id_uses_page_id_form_when_present() {
        let doc = doc_with(Some("12345"));
        let section = section_with(&["Setup", "Configure DB"], None);
        let chunk = chunk_with("body", 1);
        let id = derive_canonical_id(&doc, &section, &chunk).unwrap();
        // source_system + page_id replace source_dir + relative_path; the
        // section anchor is unchanged.
        assert_eq!(id, "ingest:doc:confluence:12345:setup/configure-db");
    }

    #[test]
    fn page_id_and_path_forms_diverge_for_same_logical_chunk() {
        let section = section_with(&["Intro"], None);
        let chunk = chunk_with("body", 1);
        let path_id = derive_canonical_id(&doc_with(None), &section, &chunk).unwrap();
        let page_id = derive_canonical_id(&doc_with(Some("p1")), &section, &chunk).unwrap();
        assert_ne!(path_id, page_id);
    }

    // ── section-anchor layering ─────────────────────────────────────

    #[test]
    fn section_id_wins_over_heading_slug() {
        let section = section_with(&["Setup", "Configure DB"], Some("block-abc"));
        assert_eq!(section_anchor(&section), "block-abc");
        let id = derive_canonical_id(&doc_with(None), &section, &chunk_with("body", 1)).unwrap();
        assert_eq!(id, "ingest:doc:docs:guide.md:block-abc");
    }

    #[test]
    fn heading_slug_anchor_when_no_section_id() {
        let section = section_with(&["Setup", "Configure DB"], None);
        assert_eq!(section_anchor(&section), "setup/configure-db");
    }

    #[test]
    fn root_anchor_when_no_heading_and_no_section_id() {
        let section = section_with(&[], None);
        assert_eq!(section_anchor(&section), "_root");
        let id = derive_canonical_id(&doc_with(None), &section, &chunk_with("preamble", 1)).unwrap();
        assert_eq!(id, "ingest:doc:docs:guide.md:_root");
    }

    // ── sub-chunk hash suffix ───────────────────────────────────────

    #[test]
    fn sub_chunk_hash_appended_only_when_split() {
        let doc = doc_with(None);
        let section = section_with(&["Big"], None);
        let single = derive_canonical_id(&doc, &section, &chunk_with("first half", 1)).unwrap();
        assert!(!single.contains('#'), "single chunk has no hash: {single}");

        let split = derive_canonical_id(&doc, &section, &chunk_with("first half", 2)).unwrap();
        assert!(split.starts_with("ingest:doc:docs:guide.md:big#"));
    }

    // ── validation parity with the path form ────────────────────────

    #[test]
    fn rejects_empty_anchor_segment() {
        // A non-ASCII heading slugs to "" — combined with a real heading it
        // produces an anchor with an empty segment.
        let section = section_with(&["日本語", "Setup"], None);
        let err = derive_canonical_id(&doc_with(None), &section, &chunk_with("body", 1)).unwrap_err();
        assert!(err.to_string().contains("empty segment"), "got: {err}");
    }

    #[test]
    fn rejects_colon_in_path_relative_path() {
        let mut doc = doc_with(None);
        doc.relative_path = "weird:path.md".into();
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("relative_path"), "got: {msg}");
    }

    #[test]
    fn rejects_colon_in_path_source_dir() {
        let mut doc = doc_with(None);
        doc.source_dir = "weird:dir".into();
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_dir"), "got: {msg}");
    }

    #[test]
    fn rejects_colon_in_page_id_form_page_id() {
        let mut doc = doc_with(Some("ns:12345"));
        doc.source_system = "confluence".into();
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
    }

    #[test]
    fn accepts_colon_in_source_provided_section_id() {
        // A source-provided section ID lands in the trailing anchor segment, which
        // may carry colons without breaking the orphan-GC namespace grouping.
        let section = section_with(&["Setup"], Some("block:abc"));
        let id = derive_canonical_id(&doc_with(None), &section, &chunk_with("body", 1)).unwrap();
        assert_eq!(id, "ingest:doc:docs:guide.md:block:abc");
    }

    #[test]
    fn rejects_over_cap_with_page_id_label() {
        let mut doc = doc_with(Some(&"x".repeat(2100)));
        doc.source_system = "s".into();
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
        assert!(msg.contains("2048"), "got: {msg}");
    }

    // ── metadata contract ───────────────────────────────────────────

    #[test]
    fn metadata_includes_page_and_section_coordinates() {
        let doc = doc_with(Some("12345"));
        let mut section = section_with(&["Setup", "Configure DB"], None);
        section.ordinal = 3;
        let chunk = chunk_with("body", 1);
        let meta = chunk_metadata(&doc, &section, &chunk);

        assert_eq!(meta["source_system"], Value::String("confluence".into()));
        assert_eq!(meta["source_collection"], Value::String("ENG".into()));
        assert_eq!(meta["source_page_id"], Value::String("12345".into()));
        assert_eq!(meta["source_url"], Value::String("https://wiki.example.com/x".into()));
        assert_eq!(meta["title"], Value::String("Setup Guide".into()));
        assert_eq!(meta["section_anchor"], Value::String("setup/configure-db".into()));
        assert_eq!(meta["heading_path"], Value::String("Setup > Configure DB".into()));
        assert_eq!(meta["ordinal"], Value::Number(3.into()));
        assert_eq!(meta["source_directory"], Value::String("docs".into()));
        assert_eq!(meta["source_file"], Value::String("guide.md".into()));
    }

    #[test]
    fn metadata_omits_absent_optional_fields() {
        let doc = SourceDocument {
            source_url: None,
            title: None,
            ..doc_with(None)
        };
        let section = section_with(&[], None);
        let meta = chunk_metadata(&doc, &section, &chunk_with("body", 1));

        assert!(!meta.contains_key("source_page_id"));
        assert!(!meta.contains_key("source_url"));
        assert!(!meta.contains_key("title"));
        assert!(!meta.contains_key("heading_path"));
        // Required coordinates are still present.
        assert!(meta.contains_key("source_system"));
        assert_eq!(meta["section_anchor"], Value::String("_root".into()));
    }
}
