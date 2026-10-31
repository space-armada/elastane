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

use elastane_core::{ROOT_SECTION_ANCHOR, assemble_doc_canonical_id, mint_doc_page_key};
use elastane_protocol::SourceCoordinates;

use crate::ingest_docs::{Frontmatter, SOURCE_DIR_BYTE_CAP, SOURCE_PAGE_ID_BYTE_CAP};
use crate::slug::slug_section_anchor;
use crate::{CliError, CliResult};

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
    /// Source-reported revision/version marker, when available. Like
    /// `updated_at`, it tracks how current a page is for sync; it is never part
    /// of identity and is not persisted as chunk metadata.
    pub revision_id: Option<String>,
    /// Content hash of the whole document, used to short-circuit re-ingest.
    pub content_hash: String,
    /// Non-identity frontmatter carried as typed queryable passthrough, already
    /// keyed `frontmatter.<key>`. Document-level; replicated onto every chunk's
    /// metadata at persistence time.
    pub frontmatter: BTreeMap<String, Value>,
    pub sections: Vec<SourceSection>,
    /// Where the document sits in its source, which every chunk carries as server-written keys. `None` for a document
    /// whose source is unnamed, such as a legacy-form run, so its chunks carry none.
    #[serde(default, skip)]
    pub coordinates: Option<SourceCoordinates>,
}

/// The coordinates of a document file in a named repo or corpus: the source's first doc ID segment, and the file's
/// path from that source's root.
pub(crate) fn doc_coordinates(first_segment: &str, source_relative_path: &str) -> SourceCoordinates {
    SourceCoordinates {
        source: first_segment.to_string(),
        path: source_relative_path.to_string(),
        base_url: None,
    }
}

/// The coordinates of a connector page: its source system and collection, its page ID, and the connector's base URL.
#[cfg(any(test, feature = "connector-mediawiki", feature = "connector-confluence"))]
pub(crate) fn connector_coordinates(
    source_system: &str,
    source_collection: &str,
    page_id: &str,
    base_url: &str,
) -> SourceCoordinates {
    SourceCoordinates {
        source: format!("{source_system}:{source_collection}"),
        path: page_id.to_string(),
        base_url: Some(normalize_base_url(base_url)),
    }
}

/// Normalizes a connector's base URL so one wiki is one coordinate however its URL was typed.
///
/// The scheme and host are lowercased and a default port is dropped, both by URL parsing. Trailing slashes go. A string
/// that is not a URL keeps its text and loses only the trailing slashes, since a coordinate must exist for it too.
#[cfg(any(test, feature = "connector-mediawiki", feature = "connector-confluence"))]
pub(crate) fn normalize_base_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let normalized = reqwest::Url::parse(trimmed).map_or_else(|_| trimmed.to_string(), |url| url.to_string());
    normalized.trim_end_matches('/').to_string()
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
    /// 0-based position of this chunk within its section. `0` for an unsplit section.
    pub sub_chunk_index: usize,
    /// UTF-8 byte offset into `body` where the raw section content starts. Everything before it is a metadata prefix
    /// or a heading prefix.
    pub body_offset: usize,
}

// ---------------------------------------------------------------------------
// Frontmatter identity/metadata mapping
// ---------------------------------------------------------------------------

/// Fixed, case-insensitive frontmatter key aliases that map to `source_page_id`.
/// The set is closed; a configurable override is deferred until a concrete
/// export format the fixed set cannot express appears.
const PAGE_ID_ALIASES: &[&str] = &["page_id", "page-id", "id"];

/// Fixed, case-insensitive frontmatter key aliases that map to `source_url`.
const SOURCE_URL_ALIASES: &[&str] = &["url", "source_url"];

/// Fixed, case-insensitive frontmatter key aliases that map to `title`.
const TITLE_ALIASES: &[&str] = &["title"];

/// Frontmatter keys consumed for existing ingest behavior (file sort order and
/// the enriched-body status line), excluded from metadata passthrough so they
/// are not duplicated as `frontmatter.<key>` properties.
const CONSUMED_BEHAVIOR_KEYS: &[&str] = &["created", "date", "status"];

/// Namespace prefix for non-identity frontmatter persisted as queryable node
/// properties. The flat prefix is structural, not cosmetic: it keeps a
/// frontmatter key from colliding with a reserved property — including
/// `canonical_id`, which the ingest service re-reads back out of the merged
/// property map to recover the computed identity.
const FRONTMATTER_PROPERTY_PREFIX: &str = "frontmatter.";

/// Build the typed, namespaced metadata passthrough from a document's
/// frontmatter.
///
/// Every key not already consumed as identity (the alias sets) or for existing
/// behavior ([`CONSUMED_BEHAVIOR_KEYS`]) is emitted as
/// `frontmatter.<lowercased-key>` carrying its parsed value verbatim, so list
/// and numeric metadata persist with their natural types. Exclusion matching is
/// case-insensitive.
pub(crate) fn frontmatter_passthrough(fm: &Frontmatter) -> BTreeMap<String, Value> {
    let excluded: Vec<String> = PAGE_ID_ALIASES
        .iter()
        .chain(SOURCE_URL_ALIASES)
        .chain(TITLE_ALIASES)
        .chain(CONSUMED_BEHAVIOR_KEYS)
        .map(|k| k.to_lowercase())
        .collect();

    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for (key, value) in fm.entries() {
        let lower = key.to_lowercase();
        if excluded.contains(&lower) {
            continue;
        }
        out.insert(format!("{FRONTMATTER_PROPERTY_PREFIX}{lower}"), value.clone());
    }
    out
}

/// Identity and metadata fields resolved from a document's frontmatter.
///
/// `source_page_id` selects the layered identity form; `source_url` and `title`
/// are metadata only, never identity.
#[derive(Debug)]
pub(crate) struct FrontmatterIdentity {
    pub source_page_id: Option<String>,
    /// Metadata only — never identity. Mapped onto `SourceDocument.source_url`.
    pub source_url: Option<String>,
    /// Metadata only — never identity. Mapped onto `SourceDocument.title`.
    pub title: Option<String>,
}

/// Resolve identity/metadata fields from frontmatter via the fixed alias sets.
///
/// Each field draws from a closed, case-insensitive set of frontmatter keys.
/// When two aliases for the same field co-occur with different values,
/// resolution fails loudly rather than silently choosing one — the keying
/// fields must be unambiguous.
pub(crate) fn resolve_frontmatter_identity(fm: &Frontmatter) -> CliResult<FrontmatterIdentity> {
    Ok(FrontmatterIdentity {
        source_page_id: resolve_aliased_field(fm, "source_page_id", PAGE_ID_ALIASES)?,
        source_url: resolve_aliased_field(fm, "source_url", SOURCE_URL_ALIASES)?,
        title: resolve_aliased_field(fm, "title", TITLE_ALIASES)?,
    })
}

/// Resolve one field from its alias set. Empty/whitespace-only values are
/// treated as absent (`extract_frontmatter` already trims, so a bare `id:` is
/// "absent", not a malformed id). Two aliases present with different non-empty
/// values fail loudly; identical values collapse to one.
fn resolve_aliased_field(fm: &Frontmatter, field: &str, aliases: &[&str]) -> CliResult<Option<String>> {
    let mut chosen: Option<(&str, String)> = None;
    for alias in aliases {
        let Some(raw) = fm.get_ci(alias) else {
            continue;
        };
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        match &chosen {
            None => chosen = Some((alias, value.to_string())),
            Some((prev_alias, prev_value)) if prev_value != value => {
                return Err(CliError::IngestDocs {
                    reason: format!(
                        "frontmatter keys `{prev_alias}` and `{alias}` both map to `{field}` \
                        but disagree (`{prev_value}` vs `{value}`); remove or reconcile one"
                    ),
                });
            }
            Some(_) => {}
        }
    }
    Ok(chosen.map(|(_, value)| value))
}

/// Validate a page-ID-form keying field (`source_system` or `source_page_id`)
/// before it is positionally embedded in a canonical ID.
///
/// These fields are rejected loudly at construction rather than escaped, so the
/// stored ID stays byte-identical to the source page ID. Each rejected character
/// maps to a concrete parse mechanism:
///
/// - `:` is the canonical-ID segment separator that orphan-GC namespace grouping
///   splits on positionally, so a colon would fork the namespace.
/// - `#` is the reserved sub-chunk separator [`assemble_doc_canonical_id`]
///   appends, so a `#` in a keying field is ambiguous with that suffix.
/// - ASCII control characters corrupt both the line-based frontmatter parse and
///   the ID string.
/// - An empty/whitespace-only field yields a malformed namespace.
/// - A field over its byte cap risks pushing the assembled ID past its cap.
///
/// Interior spaces remain allowed — they do not break the positional parse.
fn validate_page_id_keying_field(value: &str, label: &str, byte_cap: usize) -> CliResult<()> {
    if value.trim().is_empty() {
        return Err(CliError::IngestDocs {
            reason: format!("page-ID-form keying field `{label}` is empty or whitespace-only"),
        });
    }
    if value.contains(':') {
        return Err(CliError::IngestDocs {
            reason: format!(
                "page-ID-form keying field `{label}` contains a `:`, which is the canonical-ID \
                segment separator; it must be colon-free so orphan-GC namespace grouping stays sound"
            ),
        });
    }
    if value.contains('#') {
        return Err(CliError::IngestDocs {
            reason: format!(
                "page-ID-form keying field `{label}` contains a `#`, which is the reserved \
                sub-chunk separator and is ambiguous with that suffix"
            ),
        });
    }
    if value.chars().any(|c| c.is_ascii_control()) {
        return Err(CliError::IngestDocs {
            reason: format!(
                "page-ID-form keying field `{label}` contains an ASCII control character \
                (newline/tab/CR included), which corrupts the canonical-ID string"
            ),
        });
    }
    if value.len() > byte_cap {
        return Err(CliError::IngestDocs {
            reason: format!(
                "page-ID-form keying field `{label}` is {} bytes, exceeds {byte_cap}-byte cap",
                value.len()
            ),
        });
    }
    Ok(())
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
        Some(page_id) => {
            // The page-ID form's keying fields come from frontmatter / config, so
            // they are validated here at construction; the path form's fields keep
            // their existing colon/byte checks in the shared assemble step.
            validate_page_id_keying_field(&doc.source_system, "source_system", SOURCE_DIR_BYTE_CAP)?;
            validate_page_id_keying_field(page_id, "source_page_id", SOURCE_PAGE_ID_BYTE_CAP)?;
            (
                doc.source_system.as_str(),
                "source_system",
                page_id.as_str(),
                "source_page_id",
            )
        }
        None => (
            doc.source_dir.as_str(),
            "source_dir",
            doc.relative_path.as_str(),
            "relative_path",
        ),
    };
    Ok(assemble_doc_canonical_id(
        seg_a,
        seg_a_label,
        seg_b,
        seg_b_label,
        &anchor,
        chunk.sub_chunk_total,
        &chunk.body,
    )?)
}

/// Fill every chunk's `canonical_id` in place from its document/section context.
///
/// [`derive_canonical_id`] borrows the whole document, so IDs are computed up
/// front in a first pass and assigned in a second. Any connector (or the
/// Markdown path) that builds a [`SourceDocument`] with empty chunk IDs calls
/// this once after the document's identity fields are set; a derivation error
/// (over-cap or unsafe keying field) surfaces loudly.
pub(crate) fn assign_canonical_ids(doc: &mut SourceDocument) -> CliResult<()> {
    let ids: Vec<Vec<String>> = doc
        .sections
        .iter()
        .map(|section| {
            section
                .chunks
                .iter()
                .map(|chunk| derive_canonical_id(doc, section, chunk))
                .collect::<CliResult<Vec<_>>>()
        })
        .collect::<CliResult<Vec<_>>>()?;
    for (section, section_ids) in doc.sections.iter_mut().zip(ids) {
        for (chunk, id) in section.chunks.iter_mut().zip(section_ids) {
            chunk.canonical_id = id;
        }
    }
    Ok(())
}

/// Chunk metadata key holding the heading path as a JSON array of strings.
///
/// It is the one chunk key persisted as a list. Persistence passes it through unstringified.
pub(crate) const HEADING_PATH_LIST_KEY: &str = "heading_path_list";

/// Chunk metadata key holding a page-ID chunk's own path-form page key.
pub(crate) const PATH_ALIAS_KEY: &str = "path_alias";

/// The path-form page key of a page-ID document's file, as the run mints it.
///
/// A link to the file names it by this key, while the chunk's own ID uses the page ID. The alias only maps one to the
/// other at read time. It plays no part in which sections form a page. A document with no path, such as a connector
/// page, has none.
///
/// A path that cannot be a page key, such as one with a `:` in it or one over the length cap, also has none. The file
/// keeps its page-ID identity, and links to it by path do not map to it. The run warns.
pub(crate) fn path_alias(doc: &SourceDocument) -> Option<String> {
    if doc.source_dir.is_empty() || doc.relative_path.is_empty() {
        return None;
    }
    match mint_doc_page_key(&doc.source_dir, &doc.relative_path) {
        Ok(alias) => Some(alias),
        Err(e) => {
            tracing::warn!(path = %doc.relative_path, error = %e, "no path alias for a page-ID file whose path is not a page key");
            None
        }
    }
}

/// Build the source-coordinate metadata a `Memory` chunk carries so a search
/// result can identify its originating page and section.
///
/// `title` and `source_url` are included only as metadata — never identity.
/// Optional coordinates (`source_page_id`, `source_url`, `title`,
/// `heading_path`) are omitted entirely when absent rather than written as empty
/// values. The representation is a neutral string/JSON map so each persistence
/// path can adapt it without re-deriving.
///
/// This mints the alias itself, so it suits a caller that builds one chunk's metadata.
#[cfg(test)]
pub(crate) fn chunk_metadata(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
) -> BTreeMap<String, Value> {
    chunk_metadata_with_alias(doc, section, chunk, path_alias(doc).as_deref())
}

/// [`chunk_metadata`] with the document's [`path_alias`] already minted by the caller.
///
/// A caller that persists many chunks of one document mints the alias once. The warning then appears once per file and
/// not once per chunk. The alias is ignored for a document with no page ID.
pub(crate) fn chunk_metadata_with_alias(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
    alias: Option<&str>,
) -> BTreeMap<String, Value> {
    let mut meta: BTreeMap<String, Value> = BTreeMap::new();
    meta.insert("canonical_id".into(), Value::String(chunk.canonical_id.clone()));
    meta.insert("source_system".into(), Value::String(doc.source_system.clone()));
    meta.insert("source_collection".into(), Value::String(doc.source_collection.clone()));
    meta.insert("source_directory".into(), Value::String(doc.source_dir.clone()));
    meta.insert("source_file".into(), Value::String(doc.relative_path.clone()));
    meta.insert("section_anchor".into(), Value::String(section_anchor(section)));
    meta.insert("ordinal".into(), Value::Number(section.ordinal.into()));
    meta.insert("sub_chunk_index".into(), Value::Number(chunk.sub_chunk_index.into()));
    meta.insert("body_offset".into(), Value::Number(chunk.body_offset.into()));

    if let Some(page_id) = &doc.source_page_id {
        meta.insert("source_page_id".into(), Value::String(page_id.clone()));
        if let Some(alias) = alias {
            meta.insert(PATH_ALIAS_KEY.into(), Value::String(alias.to_string()));
        }
    }
    if let Some(url) = &doc.source_url {
        meta.insert("source_url".into(), Value::String(url.clone()));
    }
    if let Some(title) = &doc.title {
        meta.insert("title".into(), Value::String(title.clone()));
    }
    if !section.heading_path.is_empty() {
        meta.insert("heading_path".into(), Value::String(section.heading_path.join(" > ")));
        // A title may contain " > ", so the joined string cannot be split back. The list can.
        meta.insert(
            HEADING_PATH_LIST_KEY.into(),
            Value::Array(section.heading_path.iter().cloned().map(Value::String).collect()),
        );
    }

    meta
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest_docs::extract_frontmatter;

    /// Parse a frontmatter block from its body-less YAML lines.
    fn fm(lines: &str) -> Frontmatter {
        let (fm, _) = extract_frontmatter(&format!("---\n{lines}\n---\n")).unwrap();
        fm
    }

    // ── frontmatter identity alias resolution ───────────────────────

    #[test]
    fn resolves_each_identity_field_from_canonical_alias() {
        let id = resolve_frontmatter_identity(&fm("page_id: 12345\nurl: https://wiki/x\ntitle: Setup Guide")).unwrap();
        assert_eq!(id.source_page_id.as_deref(), Some("12345"));
        assert_eq!(id.source_url.as_deref(), Some("https://wiki/x"));
        assert_eq!(id.title.as_deref(), Some("Setup Guide"));
    }

    #[test]
    fn page_id_accepts_each_alias() {
        for line in ["page_id: p1", "page-id: p1", "id: p1"] {
            let id = resolve_frontmatter_identity(&fm(line)).unwrap();
            assert_eq!(id.source_page_id.as_deref(), Some("p1"), "alias `{line}`");
        }
    }

    #[test]
    fn source_url_accepts_each_alias() {
        for line in ["url: https://w/x", "source_url: https://w/x"] {
            let id = resolve_frontmatter_identity(&fm(line)).unwrap();
            assert_eq!(id.source_url.as_deref(), Some("https://w/x"), "alias `{line}`");
        }
    }

    #[test]
    fn alias_lookup_is_case_insensitive() {
        let id = resolve_frontmatter_identity(&fm("PAGE_ID: 99")).unwrap();
        assert_eq!(id.source_page_id.as_deref(), Some("99"));
    }

    #[test]
    fn agreeing_aliases_collapse_to_one_value() {
        let id = resolve_frontmatter_identity(&fm("page_id: same\nid: same")).unwrap();
        assert_eq!(id.source_page_id.as_deref(), Some("same"));
    }

    #[test]
    fn conflicting_aliases_fail_loudly() {
        let err = resolve_frontmatter_identity(&fm("page_id: 111\nid: 222")).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
        assert!(msg.contains("111") && msg.contains("222"), "got: {msg}");
    }

    #[test]
    fn empty_alias_value_is_absent() {
        let id = resolve_frontmatter_identity(&fm("id:   \ntitle: Real")).unwrap();
        assert_eq!(id.source_page_id, None);
        assert_eq!(id.title.as_deref(), Some("Real"));
    }

    #[test]
    fn empty_alias_does_not_conflict_with_real_value() {
        // A present-but-empty alias must not trip the conflict check.
        let id = resolve_frontmatter_identity(&fm("id:\npage_id: p1")).unwrap();
        assert_eq!(id.source_page_id.as_deref(), Some("p1"));
    }

    #[test]
    fn no_frontmatter_identity_is_all_none() {
        let id = resolve_frontmatter_identity(&Frontmatter::default()).unwrap();
        assert_eq!(id.source_page_id, None);
        assert_eq!(id.source_url, None);
        assert_eq!(id.title, None);
    }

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
            revision_id: None,
            content_hash: "deadbeef".into(),
            frontmatter: BTreeMap::new(),
            sections: vec![],
            coordinates: None,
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
            sub_chunk_index: 0,
            body_offset: 0,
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

    // ── canonical-ID assignment pass ────────────────────────────────

    #[test]
    fn assign_canonical_ids_fills_every_chunk() {
        let mut doc = doc_with(None);
        doc.sections = vec![
            SourceSection {
                chunks: vec![chunk_with("a", 1)],
                ..section_with(&["Intro"], None)
            },
            SourceSection {
                ordinal: 1,
                chunks: vec![chunk_with("first", 2), chunk_with("second", 2)],
                ..section_with(&["Body"], None)
            },
        ];
        assign_canonical_ids(&mut doc).unwrap();

        assert_eq!(doc.sections[0].chunks[0].canonical_id, "ingest:doc:docs:guide.md:intro");
        // Split section gets the per-sub-chunk `#hash` disambiguator.
        for chunk in &doc.sections[1].chunks {
            assert!(
                chunk.canonical_id.starts_with("ingest:doc:docs:guide.md:body#"),
                "{chunk:?}"
            );
        }
        assert_ne!(
            doc.sections[1].chunks[0].canonical_id,
            doc.sections[1].chunks[1].canonical_id
        );
    }

    #[test]
    fn assign_canonical_ids_surfaces_derivation_error() {
        let mut doc = doc_with(None);
        doc.relative_path = "weird:path.md".into();
        doc.sections = vec![SourceSection {
            chunks: vec![chunk_with("body", 1)],
            ..section_with(&["Intro"], None)
        }];
        let err = assign_canonical_ids(&mut doc).unwrap_err();
        assert!(err.to_string().contains("relative_path"), "got: {err}");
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
    fn rejects_over_cap_page_id_with_per_field_cap() {
        // A page id over the per-component cap is rejected by keying-field
        // validation before the assembled-ID total cap is reached.
        let mut doc = doc_with(Some(&"x".repeat(SOURCE_PAGE_ID_BYTE_CAP + 1)));
        doc.source_system = "s".into();
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
        assert!(msg.contains(&SOURCE_PAGE_ID_BYTE_CAP.to_string()), "got: {msg}");
    }

    #[test]
    fn rejects_hash_in_page_id() {
        let doc = doc_with(Some("page#1"));
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
        assert!(msg.contains('#'), "got: {msg}");
    }

    #[test]
    fn rejects_control_char_in_page_id() {
        let doc = doc_with(Some("page\nid"));
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_page_id"), "got: {msg}");
        assert!(msg.contains("control"), "got: {msg}");
    }

    #[test]
    fn rejects_whitespace_only_page_id() {
        let doc = doc_with(Some("   "));
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        assert!(err.to_string().contains("source_page_id"), "got: {err}");
    }

    #[test]
    fn rejects_unsafe_source_system_in_page_id_form() {
        // `source_system` is the other page-ID-form keying field, validated too.
        for bad in ["ns:1", "ns#1", "ns\tx"] {
            let mut doc = doc_with(Some("p1"));
            doc.source_system = bad.into();
            let section = section_with(&["Intro"], None);
            let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
            assert!(err.to_string().contains("source_system"), "input `{bad}`, got: {err}");
        }
    }

    #[test]
    fn over_cap_source_system_in_page_id_form() {
        let mut doc = doc_with(Some("p1"));
        doc.source_system = "s".repeat(SOURCE_DIR_BYTE_CAP + 1);
        let section = section_with(&["Intro"], None);
        let err = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_system"), "got: {msg}");
        assert!(msg.contains(&SOURCE_DIR_BYTE_CAP.to_string()), "got: {msg}");
    }

    #[test]
    fn path_form_unaffected_by_page_id_keying_validation() {
        // A `#` in a path-form keying field is not newly rejected: the page-ID
        // validation runs only on the page-ID branch, leaving the path form's
        // existing rules (colon, empty-segment, byte cap) the sole authority.
        let mut doc = doc_with(None);
        doc.relative_path = "weird#path.md".into();
        let section = section_with(&["Intro"], None);
        let id = derive_canonical_id(&doc, &section, &chunk_with("body", 1)).unwrap();
        assert_eq!(id, "ingest:doc:docs:weird#path.md:intro");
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
    fn a_base_url_is_lowercased_in_scheme_and_host_and_loses_its_trailing_slash() {
        for raw in [
            "https://wiki.example.com",
            "https://wiki.example.com/",
            "HTTPS://Wiki.Example.COM/",
            "https://wiki.example.com:443/",
            "  https://wiki.example.com//  ",
        ] {
            assert_eq!(normalize_base_url(raw), "https://wiki.example.com", "{raw}");
        }
        // The path keeps its case, and only its trailing slash goes.
        assert_eq!(
            normalize_base_url("https://Wiki.Example.com/Confluence/"),
            "https://wiki.example.com/Confluence"
        );
        // Something that is not a URL keeps its text.
        assert_eq!(normalize_base_url("not a url/"), "not a url");
    }

    #[test]
    fn connector_coordinates_name_the_source_the_page_and_the_normalized_base_url() {
        let coordinates = connector_coordinates("confluence", "ENG", "12345", "https://Wiki.example.com/");
        assert_eq!(coordinates.source, "confluence:ENG");
        assert_eq!(coordinates.path, "12345");
        assert_eq!(coordinates.base_url.as_deref(), Some("https://wiki.example.com"));
        let doc = doc_coordinates("@repo/github.com/o/r", "docs/a.md");
        assert_eq!(
            (doc.source.as_str(), doc.path.as_str()),
            ("@repo/github.com/o/r", "docs/a.md")
        );
        assert_eq!(doc.base_url, None);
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

    // ── frontmatter passthrough ─────────────────────────────────────

    #[test]
    fn passthrough_namespaces_and_lowercases_keys() {
        let pass = frontmatter_passthrough(&fm("Author: Ada\nTeam: Platform"));
        assert_eq!(pass["frontmatter.author"], serde_json::json!("Ada"));
        assert_eq!(pass["frontmatter.team"], serde_json::json!("Platform"));
    }

    #[test]
    fn passthrough_preserves_list_and_numeric_types() {
        let pass = frontmatter_passthrough(&fm("tags:\n  - a\n  - b\ncount: 7"));
        assert_eq!(pass["frontmatter.tags"], serde_json::json!(["a", "b"]));
        assert_eq!(pass["frontmatter.count"], serde_json::json!(7));
    }

    #[test]
    fn passthrough_excludes_identity_aliases() {
        let pass = frontmatter_passthrough(&fm("page_id: 1\nid: 1\nurl: https://w/x\ntitle: T\nauthor: Ada"));
        // Identity-consumed keys keep their dedicated homes, never duplicated.
        assert!(!pass.keys().any(|k| k.contains("page_id")));
        assert!(!pass.keys().any(|k| k.contains("url")));
        assert!(!pass.keys().any(|k| k.contains("title")));
        assert_eq!(pass["frontmatter.author"], serde_json::json!("Ada"));
    }

    #[test]
    fn passthrough_excludes_existing_behavior_keys() {
        let pass = frontmatter_passthrough(&fm("Status: draft\nCreated: 2026-04-12\nDate: 2026-04-12\nteam: P"));
        assert!(!pass.keys().any(|k| k.contains("status")));
        assert!(!pass.keys().any(|k| k.contains("created")));
        assert!(!pass.keys().any(|k| k.contains("date")));
        assert_eq!(pass["frontmatter.team"], serde_json::json!("P"));
    }

    #[test]
    fn passthrough_namespaces_reserved_property_name() {
        // A frontmatter `canonical_id` lands under the prefix, so it can never
        // overwrite the computed identity the ingest service re-reads.
        let pass = frontmatter_passthrough(&fm("canonical_id: attacker-supplied"));
        assert_eq!(pass["frontmatter.canonical_id"], serde_json::json!("attacker-supplied"));
        assert!(!pass.contains_key("canonical_id"));
    }
}
