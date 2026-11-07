//! Writing whole pages: the `wiki:page:` write service.
//!
//! An agent writes a page as one markdown text. The text goes through the same section and chunk path as an ingested
//! document, under the `wiki:page:` namespace. Section IDs come from the shared mint, so the page key and the lineage
//! readers parse what this service writes.
//!
//! The service takes plain facts: a slug, the markdown, a scan policy, an embedding provider, and the stack and layer
//! to write. It holds no session and no HTTP type. The server maps its results and refusals onto responses.
//!
//! A write has two steps, because a database lock must not span an embedding call.
//!
//! - [`prepare_page_put`] needs no lock. It validates the text, splits the frontmatter, chunks the body, scans for
//!   secrets, checks the size bounds, extracts the citations and embeds the sections. Every refusal that depends on the
//!   text alone happens here, before any embedding is paid for.
//! - [`commit_page_put`] runs under the write lock. It compares the version token, finds the sections the new version
//!   drops, stamps every insert and retire with one write time, and links a dropped section to the section that
//!   replaces it.
//!
//! A page version is a set of copies live at one write time. Its token is a hash over the live section IDs, their
//! bodies and their caller keys. The token ignores `last_ingested_at` and every other key the server writes, so a put
//! that changes nothing leaves it alone, and a put that only retires a section moves it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use elastane_core::{
    DOC_CANONICAL_ID_BYTE_CAP, INGESTION_STAMP_KEYS, Layer, NodeInstance, PageNamespace, Priority, ServerKeyClass,
    WIKI_PAGE_ID_PREFIX, assemble_wiki_section_id, is_server_written_key, json_to_grafeo, mint_wiki_page_key,
    now_epoch_millis, parse_section_id, server_key_class, wiki_section_anchor,
};
use elastane_engine::lineage::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, LineageHeuristicConfig, METHOD_PAGE_RENAME, PageSectionText,
    SUPERSEDES_EDGE_TYPE, build_heuristic_edge_properties, classify_page_successors,
};
use elastane_engine::{LayerStack, UpsertOutcome};
use elastane_inference::{EmbedKind, EmbeddingProvider};
use elastane_layer::{PROVENANCE_PUBLISHED_AT, PROVENANCE_PUBLISHED_BY, PROVENANCE_PUBLISHED_FROM_LAYER};
use elastane_secret_scanner::{Allowlist, SecretScanPolicy};
use grafeo::Value;
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use sha2::{Digest, Sha256};

use crate::CliError;
use crate::copy_policy::quoted_layers;
use crate::ingest_docs::{
    DEFAULT_CHUNK_MAX_TOKENS, Frontmatter, chunk_markdown_body, parse_frontmatter_block, split_frontmatter_block,
    string_props,
};
use crate::memory_ingest::IngestError;
use crate::memory_write::{MemoryDraft, compose_properties, gate_metadata_keys, scan_write};
use crate::page_links::{self, CITES_KEY, Citer, Mode, RefDefs};
use crate::page_service::{PAGE_GET_MAX_BYTES, PAGE_MAX_CHUNKS};
use crate::secret_scan::{self, PersistedScanHit};
use crate::source_document::{SourceChunk, SourceDocument, SourceSection, chunk_metadata_with_alias};

/// The reserved `expected_version` of a page that does not exist in the layer.
pub(crate) const ABSENT_VERSION: &str = "absent";

/// The form of every version token that is not [`ABSENT_VERSION`]. It names the token algorithm.
pub(crate) const VERSION_TOKEN_PREFIX: &str = "v1:";

/// The caller key holding a page's frontmatter block, verbatim, on every chunk.
///
/// It sits outside the `frontmatter.` and `meta.` prefixes, so it cannot collide with a typed frontmatter key.
pub(crate) const PAGE_FRONTMATTER_KEY: &str = "page_frontmatter";

/// The `source_system` of every agent-written page.
pub(crate) const WIKI_SOURCE_SYSTEM: &str = "agent-wiki";

/// The most bytes a page may hold, measured over the stored section bodies after redaction.
///
/// It is the byte limit of a whole-page read. The server's request body limit is above it, so this is the refusal a
/// caller sees.
pub(crate) const PAGE_PUT_MAX_BYTES: usize = PAGE_GET_MAX_BYTES;

/// The `memory_type` of a page section, as for an ingested chunk.
const SECTION_MEMORY_TYPE: &str = "semantic";

/// The prefix of a typed frontmatter property.
const FRONTMATTER_PROPERTY_PREFIX: &str = "frontmatter.";

/// What a page write could not do, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PageWriteError {
    /// The request is wrong: a bad slug, an unusable text, a duplicate heading, a secret the policy rejects.
    Invalid(String),
    /// The page is over a size bound. The message names the bound and the measured value.
    TooLarge(String),
    /// The layer holds another version of the page than the caller expected.
    VersionMismatch {
        page_key: String,
        layer_id: String,
        expected: String,
        current: String,
    },
    /// A delete, a rename or a publish found no live section in the layer it acts on, which is the source layer for a
    /// publish. `holders` are the other visible layers that hold the page.
    NotHeld {
        /// `delete`, `rename` or `publish`.
        action: &'static str,
        page_key: String,
        layer_id: String,
        holders: Vec<String>,
    },
    /// A rename found the new slug already live in the layer it acts on.
    Occupied { page_key: String, layer_id: String },
    /// The page changed between the check of its text and the write. Nothing was written.
    Changed { page_key: String },
    /// A live section has no `inserted_at` stamp, so the write cannot retire it as one version of the page. A server
    /// that predates the stamp wrote it. Nothing was written.
    Unstamped {
        page_key: String,
        canonical_id: String,
        /// What the call needed the stamp for.
        needed_for: &'static str,
    },
    /// A binding decree in a higher-authority layer blocks a section. Nothing was written.
    DecreeBlocked(String),
    /// The embedding provider failed. Nothing was written.
    Embedding(String),
    /// A layer could not be read or written before the commit. Nothing was written.
    Storage(String),
    /// The commit failed and was rolled back. Nothing was written.
    RolledBack(String),
    /// The new version is written, but the commit or the log sync after it did not confirm durability.
    WrittenNotDurable(String),
    /// The new version is written and durable. Its audit entries are still pending copy to the timeline.
    WrittenAuditPending(String),
    /// The database is fenced after a failed log write or sync. Writes resume only after a server restart.
    Fenced(String),
}

impl PageWriteError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Invalid(message)
            | Self::TooLarge(message)
            | Self::DecreeBlocked(message)
            | Self::Embedding(message)
            | Self::RolledBack(message)
            | Self::WrittenNotDurable(message)
            | Self::WrittenAuditPending(message)
            | Self::Fenced(message) => message.clone(),
            Self::Storage(message) => format!("nothing was written. Retry with the same token: {message}"),
            Self::VersionMismatch {
                page_key,
                layer_id,
                expected,
                current,
            } => format!(
                "page {page_key} in layer `{layer_id}` is at version `{current}`, not `{expected}`. \
                Read the page again and make the edit on that version"
            ),
            Self::NotHeld {
                action,
                page_key,
                layer_id,
                holders,
            } => {
                let held = if holders.is_empty() {
                    "No visible layer holds the page, so check the slug".to_owned()
                } else {
                    let (gerund, effect, remedy) = match *action {
                        "rename" => ("Renaming", "move", "name that layer in `layer`"),
                        "publish" => ("Publishing", "copy", "name that layer in `from_layer`"),
                        _ => ("Deleting", "remove", "name that layer in `layer`"),
                    };
                    format!(
                        "The page is held by {}. {gerund} acts on layer `{layer_id}` only, and cannot {effect} another \
                        layer's copy. To act on a holder, {remedy}",
                        quoted_layers(holders)
                    )
                };
                format!(
                    "page {page_key} has no live section in layer `{layer_id}`, so there is nothing to {action}. {held}"
                )
            }
            Self::Changed { page_key } => format!(
                "page {page_key} changed while the request was checked. Nothing was written. Read the page again and \
                retry"
            ),
            Self::Unstamped {
                page_key,
                canonical_id,
                needed_for,
            } => format!(
                "section `{canonical_id}` of page {page_key} is live and has no `inserted_at` stamp, so it cannot be \
                {needed_for}. A server that predates page writes saved it, for example a replica that has not been \
                upgraded yet. Finish the rollout so that no older replica takes writes. Then change that section's \
                text and put the page, so the section is rewritten with a stamp, and repeat this call"
            ),
            Self::Occupied { page_key, layer_id } => format!(
                "page {page_key} already has live sections in layer `{layer_id}`, so the rename would overwrite it. \
                Pick a slug that layer does not hold, or delete that page first"
            ),
        }
    }
}

fn invalid(message: impl Into<String>) -> PageWriteError {
    PageWriteError::Invalid(message.into())
}

fn storage(error: impl std::fmt::Display) -> PageWriteError {
    PageWriteError::Storage(error.to_string())
}

impl From<IngestError> for PageWriteError {
    fn from(error: IngestError) -> Self {
        match error {
            IngestError::Invalid(message) => Self::Invalid(message),
            other => Self::Storage(other.to_string()),
        }
    }
}

/// The reason inside a frontmatter parse error, without the ingest command's wrapper.
fn frontmatter_reason(error: CliError) -> String {
    match error {
        CliError::IngestDocs { reason } => reason,
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Prepare: no lock
// ---------------------------------------------------------------------------

/// How to scan a page for secrets.
#[derive(Clone, Copy)]
pub(crate) struct ScanSettings<'a> {
    pub allowlist: &'a Allowlist,
    pub policy: SecretScanPolicy,
    pub context_chars: usize,
}

/// A page to write.
pub(crate) struct PagePutInput<'a> {
    pub slug: &'a str,
    pub markdown: &'a str,
    pub scan: ScanSettings<'a>,
    /// `None` writes sections with no vector, as a server with no embedding provider does.
    pub embedder: Option<&'a dyn EmbeddingProvider>,
    pub embedding_config_id: Option<i64>,
}

/// One section of a prepared page, ready to write.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct PreparedSection {
    pub canonical_id: String,
    /// The stored body: redacted, and with no prefix.
    pub body: String,
    /// The caller keys: source coordinates, title, frontmatter, citations. No key the server writes.
    pub caller_keys: HashMap<String, Value>,
    pub embedding: Option<Vec<f32>>,
    /// The embedding config the vector came from. `None` without a vector.
    pub embedding_config_id: Option<i64>,
    /// The scanner's `(action, hits_json)` pair, over the body and the metadata.
    scan: Option<(&'static str, String)>,
    /// The server-written keys a copy under another ID carries, as if it were the same node. `None` for a section that
    /// a put writes.
    carry: Option<HashMap<String, Value>>,
    /// The origin provenance a publish writes on top of whatever the copy carries. `None` for any other write.
    origin: Option<HashMap<String, Value>>,
}

/// A page that passed every check that needs only its text, with its sections embedded.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct PreparedPage {
    pub slug: String,
    pub page_key: String,
    pub title: String,
    pub sections: Vec<PreparedSection>,
    /// The version token the layer holds once this page is written. It lets a retry be told from a conflict.
    pub token: String,
}

/// Validates, chunks, scans and embeds a page. Takes no lock and writes nothing.
///
/// Every refusal that depends on the text alone is made here, before an embedding is paid for. They are, in order: the
/// slug, an empty text, the frontmatter, the chunk count, the headings, the secret scan, the byte bound, and the
/// citations.
pub(crate) async fn prepare_page_put(input: &PagePutInput<'_>) -> Result<PreparedPage, PageWriteError> {
    let page_key = mint_wiki_page_key(input.slug).map_err(|e| invalid(e.reason()))?;
    if input.markdown.trim().is_empty() {
        return Err(invalid(format!(
            "page {page_key} has an empty text. A page with no text is not a page: use the delete tool to remove one"
        )));
    }

    let (raw_block, body) = match split_frontmatter_block(input.markdown) {
        Some((block, body)) => (Some(block), body),
        None => (None, input.markdown),
    };
    // The block is parsed before anything else is spent on it, so malformed YAML is refused up front.
    if let Some(block) = &raw_block {
        parse_frontmatter_block(block).map_err(|e| {
            invalid(format!(
                "page {page_key} has frontmatter that is not valid: {}",
                frontmatter_reason(e)
            ))
        })?;
    }
    if body.trim().is_empty() {
        return Err(invalid(format!(
            "page {page_key} has frontmatter and no body. A page with no body is not a page: \
            use the delete tool to remove one"
        )));
    }

    let (frontmatter, raw_block, frontmatter_hits) = redacted_frontmatter(&page_key, raw_block, &input.scan).await?;
    let typed_frontmatter = typed_frontmatter(&page_key, &frontmatter)?;
    let title = page_title(&frontmatter, body, input.slug);

    // Sections end at the next heading line, so a page reads back as it was written.
    let sections = chunk_markdown_body(body, DEFAULT_CHUNK_MAX_TOKENS, |_, sub| sub.to_owned());
    if sections.is_empty() {
        return Err(invalid(format!(
            "page {page_key} has headings and no text under them. Write some text under a heading"
        )));
    }
    let chunk_count: usize = sections.iter().map(|s| s.chunks.len()).sum();
    if chunk_count > PAGE_MAX_CHUNKS {
        return Err(PageWriteError::TooLarge(format!(
            "page {page_key} has {chunk_count} chunks, over the {PAGE_MAX_CHUNKS} chunk limit. \
            Split it into several pages"
        )));
    }

    let anchors = section_anchors(&page_key, &sections)?;
    let mut doc = SourceDocument {
        source_system: WIKI_SOURCE_SYSTEM.to_owned(),
        source_collection: String::new(),
        source_page_id: Some(input.slug.to_owned()),
        source_url: None,
        title: Some(title.clone()),
        source_dir: String::new(),
        relative_path: String::new(),
        updated_at: None,
        revision_id: None,
        content_hash: String::new(),
        frontmatter: BTreeMap::new(),
        sections,
        coordinates: None,
    };
    for (section, anchor) in doc.sections.iter_mut().zip(&anchors) {
        // The section anchor of the stored keys is this recipe's, not the ingest recipe's.
        section.source_section_id = Some(anchor.clone());
        mint_chunk_ids(input.slug, anchor, section)?;
    }

    // Scan every chunk. The metadata rides the scan with the body, as for any write, so the stored keys and the
    // stored body agree.
    let mut scanned: Vec<ScannedChunk> = Vec::with_capacity(chunk_count);
    for section in &doc.sections {
        for chunk in &section.chunks {
            let mut metadata = chunk_caller_keys(&doc, section, chunk);
            if let Some(block) = &raw_block {
                metadata.insert(PAGE_FRONTMATTER_KEY.to_owned(), Value::String(block.clone().into()));
            }
            for (key, value) in &typed_frontmatter {
                metadata.insert(key.clone(), json_to_grafeo(value.clone()));
            }
            gate_metadata_keys(metadata.keys()).map_err(PageWriteError::from)?;
            let result = scan_write(
                chunk.body.clone(),
                metadata,
                input.scan.allowlist,
                input.scan.policy,
                input.scan.context_chars,
                &page_key,
            )
            .await?;
            let mut hits = frontmatter_hits.clone();
            hits.extend(result.hits);
            scanned.push(ScannedChunk {
                canonical_id: chunk.canonical_id.clone(),
                body: result.content,
                metadata: result.metadata,
                hits,
            });
        }
    }

    let stored_bytes: usize = scanned.iter().map(|c| c.body.len()).sum();
    if stored_bytes > PAGE_PUT_MAX_BYTES {
        return Err(PageWriteError::TooLarge(format!(
            "page {page_key} is {stored_bytes} bytes after redaction, over the {PAGE_PUT_MAX_BYTES} byte limit. \
            Split it into several pages"
        )));
    }

    add_citations(&page_key, &doc, &anchors, &mut scanned)?;

    let embeddings = embed_sections(input.embedder, &page_key, &scanned).await?;

    let mut prepared = Vec::with_capacity(scanned.len());
    for (chunk, embedding) in scanned.into_iter().zip(embeddings) {
        prepared.push(PreparedSection {
            scan: secret_scan::persisted_scan_properties(&chunk.hits, input.scan.policy),
            canonical_id: chunk.canonical_id,
            body: chunk.body,
            caller_keys: chunk.metadata,
            embedding_config_id: embedding.as_ref().and(input.embedding_config_id),
            embedding,
            carry: None,
            origin: None,
        });
    }

    let token = token_of(prepared.iter().map(|s| {
        (
            s.canonical_id.as_str(),
            s.body.as_str(),
            caller_keys_json(&s.caller_keys),
        )
    }));
    Ok(PreparedPage {
        slug: input.slug.to_owned(),
        page_key,
        title,
        sections: prepared,
        token,
    })
}

/// A chunk after the secret scan.
struct ScannedChunk {
    canonical_id: String,
    body: String,
    metadata: HashMap<String, Value>,
    hits: Vec<PersistedScanHit>,
}

/// Scans the frontmatter block, and parses the redacted block.
///
/// The typed `frontmatter.<key>` properties are read from the returned frontmatter, so they never disagree with the
/// stored raw block. Returns the frontmatter, the block as it will be stored, and the scan hits.
async fn redacted_frontmatter(
    page_key: &str,
    raw_block: Option<String>,
    scan: &ScanSettings<'_>,
) -> Result<(Frontmatter, Option<String>, Vec<PersistedScanHit>), PageWriteError> {
    let Some(block) = raw_block else {
        return Ok((Frontmatter::default(), None, Vec::new()));
    };
    let scanned = scan_write(
        block,
        HashMap::new(),
        scan.allowlist,
        scan.policy,
        scan.context_chars,
        page_key,
    )
    .await?;
    let frontmatter = parse_frontmatter_block(&scanned.content).map_err(|e| {
        invalid(format!(
            "page {page_key} has frontmatter that is not valid once secrets are redacted: {}",
            frontmatter_reason(e)
        ))
    })?;
    Ok((frontmatter, Some(scanned.content), scanned.hits))
}

/// Every frontmatter key as a typed `frontmatter.<key>` property. Nothing is consumed as identity.
///
/// A key that differs from another only in case is refused, since both would take one property name. A `_decree_` key
/// is refused, since no page tool sets a decree.
fn typed_frontmatter(
    page_key: &str,
    frontmatter: &Frontmatter,
) -> Result<BTreeMap<String, serde_json::Value>, PageWriteError> {
    let mut typed: BTreeMap<String, (String, serde_json::Value)> = BTreeMap::new();
    for (key, value) in frontmatter.entries() {
        let lowered = key.to_lowercase();
        if lowered.starts_with("_decree_") {
            return Err(invalid(format!(
                "page {page_key} has the frontmatter key `{key}`. A page takes no decree, so a `_decree_` key is refused"
            )));
        }
        if let Some((first, _)) = typed.get(&lowered) {
            return Err(invalid(format!(
                "page {page_key} has the frontmatter keys `{first}` and `{key}`, which differ only in case. \
                Keep one"
            )));
        }
        typed.insert(lowered, (key.to_owned(), value.clone()));
    }
    Ok(typed
        .into_iter()
        .map(|(lowered, (_, value))| (format!("{FRONTMATTER_PROPERTY_PREFIX}{lowered}"), value))
        .collect())
}

/// The title of a page: frontmatter `title`, else the first level-1 heading, else the slug.
fn page_title(frontmatter: &Frontmatter, body: &str, slug: &str) -> String {
    if let Some(title) = frontmatter.get_ci("title") {
        let title = title.trim();
        if !title.is_empty() {
            return title.to_owned();
        }
    }
    first_h1(body).unwrap_or_else(|| slug.to_owned())
}

fn first_h1(body: &str) -> Option<String> {
    let mut title = String::new();
    let mut in_h1 = false;
    for event in Parser::new_ext(body, Options::ENABLE_TABLES) {
        match event {
            Event::Start(Tag::Heading {
                level: HeadingLevel::H1,
                ..
            }) => {
                in_h1 = true;
                title.clear();
            }
            Event::End(TagEnd::Heading(_)) if in_h1 => {
                in_h1 = false;
                let trimmed = title.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
            Event::Text(text) | Event::Code(text) if in_h1 => title.push_str(&text),
            _ => {}
        }
    }
    None
}

/// The anchor of each section, in order. A heading that makes no anchor, or two sections that make one, are refused.
fn section_anchors(page_key: &str, sections: &[SourceSection]) -> Result<Vec<String>, PageWriteError> {
    let mut anchors = Vec::with_capacity(sections.len());
    for section in sections {
        let anchor = wiki_section_anchor(&section.heading_path)
            .map_err(|e| invalid(format!("page {page_key}: {}", e.reason())))?;
        anchors.push(anchor);
    }
    let mut by_anchor: BTreeMap<&str, Vec<&SourceSection>> = BTreeMap::new();
    for (section, anchor) in sections.iter().zip(&anchors) {
        by_anchor.entry(anchor.as_str()).or_default().push(section);
    }
    let collisions: Vec<String> = by_anchor
        .iter()
        .filter(|(_, group)| group.len() > 1)
        .map(|(anchor, group)| {
            let headings = group
                .iter()
                .map(|s| format!("`{}`", s.heading_path.join(" > ")))
                .collect::<Vec<_>>()
                .join(", ");
            format!("the headings {headings} make the anchor `{anchor}`")
        })
        .collect();
    if !collisions.is_empty() {
        return Err(invalid(format!(
            "page {page_key} has sections with one anchor: {}. Rename the headings so each is unique among its siblings",
            collisions.join("; ")
        )));
    }
    Ok(anchors)
}

/// Fills the canonical ID of every chunk of `section`.
///
/// The first copy of an identical sub-chunk keeps the plain content hash. Each later copy in the section adds its
/// ordinal to the hash input. Two chunks that still share an ID are refused, since the second would replace the first.
fn mint_chunk_ids(slug: &str, anchor: &str, section: &mut SourceSection) -> Result<(), PageWriteError> {
    let mut seen_bodies: HashMap<String, usize> = HashMap::new();
    for chunk in &mut section.chunks {
        let occurrence = seen_bodies.entry(chunk.body.clone()).or_insert(0);
        chunk.canonical_id = assemble_wiki_section_id(slug, anchor, chunk.sub_chunk_total, &chunk.body, *occurrence)
            .map_err(|e| invalid(e.reason()))?;
        *occurrence += 1;
    }
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for chunk in &section.chunks {
        if !ids.insert(chunk.canonical_id.as_str()) {
            return Err(PageWriteError::Storage(format!(
                "two chunks of section `{anchor}` of page wiki:page:{slug} mint the ID `{}`",
                chunk.canonical_id
            )));
        }
    }
    Ok(())
}

/// The source coordinates a chunk carries, as typed values. Ingest stores the same keys the same way.
fn chunk_caller_keys(doc: &SourceDocument, section: &SourceSection, chunk: &SourceChunk) -> HashMap<String, Value> {
    let mut keys: BTreeMap<String, serde_json::Value> = chunk_metadata_with_alias(doc, section, chunk, None);
    // The ID is minted from the page, and a caller key may not carry it.
    keys.remove("canonical_id");
    string_props(keys)
        .into_iter()
        .map(|(key, value)| (key, json_to_grafeo(value)))
        .collect()
}

/// Reads the redacted tail of a chunk: the body from its stored `body_offset`.
///
/// A negative offset says redaction made the cut point unknown. The whole body stands for the tail then, so citations
/// are still found.
fn redacted_tail(chunk: &ScannedChunk) -> &str {
    let offset = match chunk.metadata.get("body_offset") {
        Some(Value::String(s)) => s.parse::<i64>().ok(),
        Some(Value::Int64(n)) => Some(*n),
        _ => None,
    };
    offset
        .and_then(|o| usize::try_from(o).ok())
        .and_then(|o| chunk.body.get(o..))
        .unwrap_or(&chunk.body)
}

/// Extracts the links of every section from its redacted text, and stores them in the `cites` key of its chunks.
///
/// A section's text is its chunks' raw tails joined by a blank line, as the section reads back. A link belongs to the
/// chunk it starts in. The key is written on every chunk, empty when the chunk holds no link. A malformed `elastane:`
/// address is refused, so an agent learns of its own typo.
fn add_citations(
    page_key: &str,
    doc: &SourceDocument,
    anchors: &[String],
    scanned: &mut [ScannedChunk],
) -> Result<(), PageWriteError> {
    // Each section's text and the byte range of each of its chunks within it.
    let mut texts: Vec<(String, Vec<Range<usize>>)> = Vec::with_capacity(doc.sections.len());
    let mut next = 0;
    for section in &doc.sections {
        let chunks = &scanned[next..next + section.chunks.len()];
        let mut text = String::new();
        let mut slices = Vec::with_capacity(chunks.len());
        for (n, chunk) in chunks.iter().enumerate() {
            if n > 0 {
                text.push_str("\n\n");
            }
            let tail = redacted_tail(chunk);
            slices.push(text.len()..text.len() + tail.len());
            text.push_str(tail);
        }
        texts.push((text, slices));
        next += section.chunks.len();
    }

    // The definitions of reference-style links usually sit in a later section than the links that use them.
    let defs = RefDefs::from_sections(texts.iter().map(|(text, _)| text.as_str()));
    let mut next = 0;
    for ((text, slices), anchor) in texts.iter().zip(anchors) {
        let per_chunk = page_links::extract_links_in_slices(text, slices, Citer::default(), &defs, Mode::Strict)
            .map_err(|e| invalid(format!("page {page_key}, section `{anchor}`: {e}")))?;
        for entries in per_chunk {
            let list = serde_json::Value::Array(entries.iter().map(page_links::LinkEntry::to_json).collect());
            scanned[next]
                .metadata
                .insert(CITES_KEY.to_owned(), json_to_grafeo(list));
            next += 1;
        }
    }
    Ok(())
}

/// Embeds the stored bodies with the `Document` input kind. Returns one slot per chunk, all `None` without a provider.
async fn embed_sections(
    embedder: Option<&dyn EmbeddingProvider>,
    page_key: &str,
    scanned: &[ScannedChunk],
) -> Result<Vec<Option<Vec<f32>>>, PageWriteError> {
    let Some(provider) = embedder else {
        return Ok(vec![None; scanned.len()]);
    };
    let texts: Vec<&str> = scanned.iter().map(|c| c.body.as_str()).collect();
    let vectors = provider
        .embed(&texts, EmbedKind::Document, None)
        .await
        .map_err(|e| PageWriteError::Embedding(format!("page {page_key} could not be embedded: {e}")))?;
    if vectors.len() != texts.len() {
        return Err(PageWriteError::Embedding(format!(
            "page {page_key} was sent for {} embeddings and got {}",
            texts.len(),
            vectors.len()
        )));
    }
    Ok(vectors.into_iter().map(Some).collect())
}

// ---------------------------------------------------------------------------
// Copies and versions
// ---------------------------------------------------------------------------

/// One stored copy of a page section, live or retired.
#[derive(Debug, Clone)]
pub(crate) struct PageCopy {
    pub canonical_id: String,
    /// The write time that inserted the copy. A copy stored without the stamp has none.
    pub inserted_at: Option<i64>,
    pub retired_at: Option<i64>,
    pub body: String,
    /// The caller keys as canonical JSON, the form the token hashes.
    caller_keys_json: String,
    /// What a rewrite of the copy under another ID, or in another version, needs. Read only on request, since the
    /// vectors of a long history are large.
    payload: Option<CopyPayload>,
}

/// The stored values of a copy that a rename or a restore writes again unchanged.
#[derive(Debug, Clone)]
struct CopyPayload {
    caller_keys: HashMap<String, Value>,
    embedding: Option<Vec<f32>>,
    embedding_config_id: Option<i64>,
    scan: Option<(&'static str, String)>,
    /// The server-written keys a write carries to the next copy: `created_at`, origin `_provenance_*` keys and unknown
    /// `_` keys. A decree or a certification is not carried across IDs, and no write carries `retired_at` or
    /// `inserted_at`.
    carry: HashMap<String, Value>,
}

impl PageCopy {
    pub(crate) fn is_live(&self) -> bool {
        self.retired_at.is_none()
    }

    fn live_at(&self, time: i64) -> bool {
        self.inserted_at.unwrap_or(i64::MIN) <= time && self.retired_at.is_none_or(|retired| retired > time)
    }
}

/// Every copy of one page in one layer.
#[derive(Debug, Clone)]
pub(crate) struct PageCopies {
    pub copies: Vec<PageCopy>,
}

impl PageCopies {
    fn live(&self) -> impl Iterator<Item = &PageCopy> {
        self.copies.iter().filter(|c| c.is_live())
    }

    /// The token of the live version. [`ABSENT_VERSION`] when the page has no live section.
    pub(crate) fn current_token(&self) -> String {
        version_token(self.live())
    }
}

/// The write time of the next page write in the layer: the clock, or one past the layer's last write when the clock is
/// not past it. Write times are strictly increasing per layer, so a page version is the set live at one of them.
///
/// The last write is the latest stamp on any node of the layer, not only on a page copy. A summarize stamps plain
/// memories with its write time and keys its audit events by it. A page write at the same time would key its events the
/// same way, and the timeline copy would skip them.
fn next_write_time(layer: &dyn Layer) -> Result<i64, PageWriteError> {
    layer.next_layer_write_time().map_err(storage)
}

/// Reads the copies of `page_key` in `layer`, retired ones included.
pub(crate) fn load_page_copies(layer: &dyn Layer, page_key: &str) -> Result<PageCopies, PageWriteError> {
    load_copies(layer, page_key, false)
}

/// Reads the copies of `page_key` as [`load_page_copies`] does, and keeps the stored values a rename or a restore
/// writes again.
fn load_page_copies_with_payload(layer: &dyn Layer, page_key: &str) -> Result<PageCopies, PageWriteError> {
    load_copies(layer, page_key, true)
}

fn load_copies(layer: &dyn Layer, page_key: &str, with_payload: bool) -> Result<PageCopies, PageWriteError> {
    // Only `wiki:page:` copies are read. The range is every string from the prefix up to the one after it, since `;`
    // follows `:`. The parse below keeps the filter exact.
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(WIKI_PAGE_ID_PREFIX.into()));
    params.insert(
        "hi".to_owned(),
        Value::String(format!("{}{}", &WIKI_PAGE_ID_PREFIX[..WIKI_PAGE_ID_PREFIX.len() - 1], ";").into()),
    );
    let listed = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi RETURN n.canonical_id",
            params,
        )
        .map_err(storage)?;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for row in listed.rows() {
        let Some(Value::String(id)) = row.first() else {
            continue;
        };
        let Some(parsed) = parse_section_id(id) else {
            continue;
        };
        if parsed.namespace != PageNamespace::WikiPage {
            continue;
        }
        if parsed.page_key == page_key {
            ids.insert(id.to_string());
        }
    }

    let mut copies = Vec::new();
    for id in ids {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(id.clone().into()));
        let result = layer
            .execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN properties(n)", params)
            .map_err(storage)?;
        for row in result.rows() {
            if let Some(Value::Map(properties)) = row.first() {
                let mut copy = page_copy_from_properties(&id, properties);
                if with_payload {
                    copy.payload = Some(copy_payload(properties));
                }
                copies.push(copy);
            }
        }
    }
    Ok(PageCopies { copies })
}

/// Reads one stored copy of a section from its properties.
fn page_copy_from_properties(
    canonical_id: &str,
    properties: &std::collections::BTreeMap<grafeo_common::types::PropertyKey, Value>,
) -> PageCopy {
    let int = |key: &str| match properties.get(&grafeo_common::types::PropertyKey::from(key)) {
        Some(Value::Int64(at)) => Some(*at),
        _ => None,
    };
    let body = match properties.get(&grafeo_common::types::PropertyKey::from("body")) {
        Some(Value::String(s)) => s.to_string(),
        _ => String::new(),
    };
    let caller_keys: HashMap<String, Value> = properties
        .iter()
        .filter(|(key, _)| !is_server_written_key(key.as_ref()))
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect();
    PageCopy {
        canonical_id: canonical_id.to_owned(),
        inserted_at: int("inserted_at"),
        retired_at: int("retired_at"),
        body,
        caller_keys_json: caller_keys_json(&caller_keys),
        payload: None,
    }
}

/// Reads the values of a stored copy that a rewrite carries: the caller keys, the vector and the scanner's pair.
fn copy_payload(properties: &std::collections::BTreeMap<grafeo_common::types::PropertyKey, Value>) -> CopyPayload {
    let get = |key: &str| properties.get(&grafeo_common::types::PropertyKey::from(key));
    let caller_keys: HashMap<String, Value> = properties
        .iter()
        .filter(|(key, _)| !is_server_written_key(key.as_ref()))
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect();
    let embedding = match get("embedding") {
        Some(Value::Vector(v)) => Some(v.to_vec()),
        _ => None,
    };
    let embedding_config_id = match get("embedding_config_id") {
        Some(Value::Int64(id)) => Some(*id),
        _ => None,
    };
    let scan = match (
        get(secret_scan::SECRET_SCAN_ACTION_PROPERTY),
        get(secret_scan::SECRET_SCAN_HITS_PROPERTY),
    ) {
        (Some(Value::String(action)), Some(Value::String(hits))) => match action.as_str() {
            "redacted" => Some(("redacted", hits.to_string())),
            "flagged" => Some(("flagged", hits.to_string())),
            _ => None,
        },
        _ => None,
    };
    // A write to the same node carries `created_at`, origin provenance and unknown `_` keys. A copy under another ID is
    // the same node moved, so it carries them too. A decree or a certification belongs to the ID it was set on.
    let carry: HashMap<String, Value> = properties
        .iter()
        .filter(|(key, _)| {
            matches!(
                server_key_class(key.as_ref()),
                Some(ServerKeyClass::Other | ServerKeyClass::IngestionStamp)
            ) && !key.as_ref().starts_with("_decree_")
                && !key.as_ref().starts_with("_certification_")
        })
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect();
    CopyPayload {
        caller_keys,
        embedding,
        embedding_config_id,
        scan,
        carry,
    }
}

/// The version token of a layer's live version of `page_key`. [`ABSENT_VERSION`] when the layer holds none.
///
/// The read side calls this to report a token with a page. It reads only the live sections of the one page, through
/// the ID range of the page key. Grafeo indexes equality on a property and not a range, so the range query still visits
/// every node of the layer. Each call costs one scan of the layer. A caller that needs many pages of one layer uses
/// [`LayerPageTokens`] to pay for one scan.
pub(crate) fn layer_page_token(layer: &dyn Layer, page_key: &str) -> Result<String, PageWriteError> {
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(format!("{page_key}:").into()));
    params.insert("hi".to_owned(), Value::String(format!("{page_key};").into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NULL \
             RETURN n.canonical_id, properties(n)",
            params,
        )
        .map_err(storage)?;
    let mut live = Vec::new();
    for row in result.rows() {
        let (Some(Value::String(id)), Some(Value::Map(properties))) = (row.first(), row.get(1)) else {
            continue;
        };
        // The range holds every ID that starts with the page key and a colon. The parse keeps the page exact.
        if parse_section_id(id).is_some_and(|parsed| parsed.page_key == page_key) {
            live.push(page_copy_from_properties(id, properties));
        }
    }
    Ok(version_token(live.iter()))
}

/// The live sections of every `wiki:page:` page in one layer, read in one scan.
///
/// [`layer_page_token`] visits every node of the layer for each page. This reads the layer once and answers for any
/// page. A token it returns is byte-identical to the one `layer_page_token` returns for the same page.
pub(crate) struct LayerPageTokens {
    live: HashMap<String, Vec<PageCopy>>,
}

impl LayerPageTokens {
    /// Scans the layer's live `wiki:page:` sections once.
    pub(crate) fn scan(layer: &dyn Layer) -> Result<Self, PageWriteError> {
        let mut params = HashMap::new();
        params.insert("lo".to_owned(), Value::String(WIKI_PAGE_ID_PREFIX.into()));
        params.insert(
            "hi".to_owned(),
            Value::String(format!("{}{}", &WIKI_PAGE_ID_PREFIX[..WIKI_PAGE_ID_PREFIX.len() - 1], ";").into()),
        );
        let result = layer
            .execute_query_with_params(
                "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NULL \
                 RETURN n.canonical_id, properties(n)",
                params,
            )
            .map_err(storage)?;
        let mut live: HashMap<String, Vec<PageCopy>> = HashMap::new();
        for row in result.rows() {
            let (Some(Value::String(id)), Some(Value::Map(properties))) = (row.first(), row.get(1)) else {
                continue;
            };
            if let Some(parsed) = parse_section_id(id) {
                live.entry(parsed.page_key.to_owned())
                    .or_default()
                    .push(page_copy_from_properties(id, properties));
            }
        }
        Ok(Self { live })
    }

    /// The token of the layer's live version of `page_key`. [`ABSENT_VERSION`] when the layer holds none.
    pub(crate) fn token(&self, page_key: &str) -> String {
        version_token(self.live.get(page_key).into_iter().flatten())
    }
}

/// One past write of a page: the copies live at its write time, and their token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageVersion {
    pub write_time: i64,
    pub token: String,
    /// Indexes into [`PageCopies::copies`] of the copies live at this version.
    pub members: Vec<usize>,
}

/// Every version of a page, oldest first, rebuilt from the `inserted_at` and `retired_at` spans of its copies.
///
/// A page write stamps all its inserts and retires with one write time, so each distinct stamp is one version: the
/// copies live at it. A version with no live copy is the page after a delete, and has the token [`ABSENT_VERSION`].
pub(crate) fn page_versions(copies: &[PageCopy]) -> Vec<PageVersion> {
    let times: BTreeSet<i64> = copies
        .iter()
        .flat_map(|c| [c.inserted_at, c.retired_at])
        .flatten()
        .collect();
    times
        .into_iter()
        .map(|time| {
            let members: Vec<usize> = copies
                .iter()
                .enumerate()
                .filter(|(_, copy)| copy.live_at(time))
                .map(|(n, _)| n)
                .collect();
            let token = version_token(members.iter().map(|n| &copies[*n]));
            PageVersion {
                write_time: time,
                token,
                members,
            }
        })
        .collect()
}

/// The token of the version just before the latest one. [`ABSENT_VERSION`] when there is no earlier version, since the
/// page did not exist before its first write.
pub(crate) fn previous_token(versions: &[PageVersion]) -> String {
    match versions.len().checked_sub(2) {
        Some(n) => versions[n].token.clone(),
        None => ABSENT_VERSION.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// The token over a set of copies. [`ABSENT_VERSION`] for none.
fn version_token<'a>(copies: impl IntoIterator<Item = &'a PageCopy>) -> String {
    token_of(
        copies
            .into_iter()
            .map(|c| (c.canonical_id.as_str(), c.body.as_str(), c.caller_keys_json.clone())),
    )
}

/// The token over `(canonical_id, body, caller keys as canonical JSON)` entries.
///
/// The form is `v1:` and the hex SHA-256 of the entries sorted by ID, each field length-prefixed. The key set is the
/// caller's. Keys the server writes, such as `last_ingested_at` and the embedding, are not in it.
fn token_of<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str, String)>) -> String {
    let mut entries: Vec<(&str, &str, String)> = entries.into_iter().collect();
    if entries.is_empty() {
        return ABSENT_VERSION.to_owned();
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut hasher = Sha256::new();
    for (id, body, keys) in &entries {
        for field in [id.as_bytes(), body.as_bytes(), keys.as_bytes()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
    }
    format!("{VERSION_TOKEN_PREFIX}{:x}", hasher.finalize())
}

/// The caller keys as canonical JSON: keys sorted, no whitespace.
fn caller_keys_json(keys: &HashMap<String, Value>) -> String {
    let sorted: BTreeMap<&String, &Value> = keys.iter().collect();
    let mut out = String::from("{");
    for (n, (key, value)) in sorted.into_iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::Value::String(key.clone()).to_string());
        out.push(':');
        canonical_json(value, &mut out);
    }
    out.push('}');
    out
}

fn canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int64(n) => out.push_str(&n.to_string()),
        Value::Float64(f) => out.push_str(&format!("{f:?}")),
        Value::String(s) => out.push_str(&serde_json::Value::String(s.to_string()).to_string()),
        Value::List(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Map(map) => {
            out.push('{');
            for (n, (key, item)) in map.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(key.to_string()).to_string());
                out.push(':');
                canonical_json(item, out);
            }
            out.push('}');
        }
        other => out.push_str(&serde_json::Value::String(format!("{other:?}")).to_string()),
    }
}

// ---------------------------------------------------------------------------
// Commit: under the write lock
// ---------------------------------------------------------------------------

/// Where a page is written, and by whom.
pub(crate) struct PageWriteTarget<'a> {
    pub stack: &'a LayerStack,
    /// The layer the page is written to. The caller has authorized it and provisioned it.
    pub layer_id: &'a str,
    /// The audit actor of every timeline entry.
    pub actor: &'a str,
}

/// The exclusive stack borrow required by a page commit.
pub(crate) struct PageWriteCommitTarget<'a> {
    pub stack: &'a mut LayerStack,
    pub layer_id: &'a str,
    pub actor: &'a str,
}

impl PageWriteCommitTarget<'_> {
    fn view(&self) -> PageWriteTarget<'_> {
        PageWriteTarget {
            stack: self.stack,
            layer_id: self.layer_id,
            actor: self.actor,
        }
    }
}

fn check_fence(target: &PageWriteTarget<'_>) -> Result<(), PageWriteError> {
    if let Some(cause) = target.stack.get_layer(target.layer_id).and_then(Layer::fence_cause) {
        tracing::error!(layer = target.layer_id, cause = %cause, "refused page write to fenced database");
        return Err(PageWriteError::Fenced(format!(
            "database is fenced: {cause}. Stop the server and start it again to resume writes"
        )));
    }
    Ok(())
}

fn finish_page_write(
    stack: &LayerStack,
    layer_id: &str,
    version: &str,
    result: elastane_engine::Result<()>,
) -> Result<(), PageWriteError> {
    if let Err(error) = result {
        if matches!(&error, elastane_engine::Error::Core(elastane_core::Error::Grafeo(error))
            if error.error_code() == grafeo_common::utils::error::ErrorCode::CommitOutcomeUnknown)
        {
            return Err(PageWriteError::WrittenNotDurable(format!(
                "page version `{version}` is not visible yet. It becomes live at the next server start unless power loss dropped it. Retry with the same token once writes resume: {error}"
            )));
        }
        return Err(PageWriteError::RolledBack(format!(
            "nothing was written. Retry with the same token: {error}"
        )));
    }
    if let Err(error) = stack.sync_layer(layer_id) {
        return Err(PageWriteError::WrittenNotDurable(format!(
            "page version `{version}` is live now but may not survive power loss. Retry with the same token once writes resume: {error}"
        )));
    }
    if let Err(error) = stack.drain_page_outbox(layer_id) {
        tracing::error!(layer = layer_id, error = %error, "page write is durable; audit outbox remains pending");
        // A fence stops every copy, so only a restart moves the entries. Otherwise the next page write to the layer or
        // the next server start copies them.
        let when = if stack.get_layer(layer_id).and_then(Layer::fence_cause).is_some() {
            "Stop the server and start it again to copy them"
        } else {
            "They are copied at the next server start or page write to this layer"
        };
        return Err(PageWriteError::WrittenAuditPending(format!(
            "page version `{version}` was written and is durable, but its audit entries remain pending. {when}: {error}"
        )));
    }
    Ok(())
}

/// What a commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutStatus {
    /// At least one section was inserted, replaced or retired.
    Written,
    /// The layer already held exactly this page at the expected version. Nothing changed but `last_ingested_at`.
    Unchanged,
    /// The request had already landed: the layer holds this page, and the version before it was the expected one.
    /// Nothing was written.
    AlreadyApplied,
}

/// A retired section and the section that supersedes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Supersession {
    pub successor: String,
    pub retired: String,
    pub method: &'static str,
}

/// The result of a page write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PagePutOutcome {
    pub page_key: String,
    /// The layer written.
    pub layer_id: String,
    /// The version token of the layer after the call.
    pub version: String,
    pub status: PutStatus,
    /// The one write time of the call. `None` when nothing was written.
    pub write_time: Option<i64>,
    pub title: String,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub unchanged: Vec<String>,
    /// The sections the new version dropped, now retired.
    pub retired: Vec<String>,
    pub superseded: Vec<Supersession>,
}

/// Writes a prepared page to the target layer. The caller holds the write lock.
///
/// `expected_version` is the token the caller last read, or [`ABSENT_VERSION`] for a first put. It is compared here,
/// under the lock. A mismatch is refused, naming the current token, unless the request had already landed.
///
/// Every refusal that can be known is made before the first write: the version, the binding decrees, and the copies
/// the lineage edges would pin. Past that point a failure is a storage fault.
///
/// One write time stamps every insert and retire of the call. It is the later of the clock and one past the layer's
/// latest page stamp, so write times are strictly increasing per layer.
pub(crate) fn commit_page_put(
    write_target: &mut PageWriteCommitTarget<'_>,
    expected_version: &str,
    page: &PreparedPage,
) -> Result<PagePutOutcome, PageWriteError> {
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    check_expected_version("writing", &page.page_key, expected_version, true)?;
    let layer = target_layer(target)?;
    let before = load_page_copies(layer, &page.page_key)?;
    commit_prepared_page(write_target, expected_version, page, before)
}

/// The refusals of [`commit_page_put`] for a layer that does not exist yet. The caller holds the write lock and has
/// created nothing.
///
/// A layer that does not exist holds no page, so its token is [`ABSENT_VERSION`]. A put that names any other token is
/// refused, as it would be against the layer once created. A binding decree in a layer above `priority`, the priority the
/// new layer will have, refuses the put too. `target.stack` holds the layers that exist, and `target.layer_id` names the
/// new one. Past this check the caller creates the layer and commits.
pub(crate) fn check_put_into_absent_layer(
    target: &PageWriteTarget<'_>,
    priority: Priority,
    page: &PreparedPage,
    expected_version: &str,
) -> Result<(), PageWriteError> {
    check_expected_version("writing", &page.page_key, expected_version, true)?;
    check_absent_token(target.layer_id, &page.page_key, expected_version)?;
    check_decrees_for_new_layer(
        target,
        priority,
        &page.page_key,
        page.sections.iter().map(|s| s.canonical_id.as_str()),
    )
}

/// [`check_section_decrees`] for a layer that is not in the stack yet. A layer with no page has no copies to be
/// ambiguous, so nothing else of the commit's pre-write checks applies.
fn check_decrees_for_new_layer<'a>(
    target: &PageWriteTarget<'_>,
    priority: Priority,
    page_key: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), PageWriteError> {
    for id in ids {
        target
            .stack
            .check_binding_decree_at(target.layer_id, priority, id)
            .map_err(|e| decree_refusal(page_key, e))?;
    }
    Ok(())
}

fn decree_refusal(page_key: &str, error: elastane_engine::Error) -> PageWriteError {
    match error {
        elastane_engine::Error::DecreeBlocksWrite { .. } => PageWriteError::DecreeBlocked(format!(
            "page {page_key} cannot be written: {error}. Nothing was written"
        )),
        other => storage(other),
    }
}

/// Refuses a token other than [`ABSENT_VERSION`] for a layer that holds no page.
fn check_absent_token(layer_id: &str, page_key: &str, expected_version: &str) -> Result<(), PageWriteError> {
    if expected_version == ABSENT_VERSION {
        return Ok(());
    }
    Err(PageWriteError::VersionMismatch {
        page_key: page_key.to_owned(),
        layer_id: layer_id.to_owned(),
        expected: expected_version.to_owned(),
        current: ABSENT_VERSION.to_owned(),
    })
}

/// Refuses a request that names no `expected_version`. `action` is the gerund that opens the message.
///
/// `absent_ok` adds the hint for a page the layer does not hold. A delete and a rename act on a live page, so for them
/// `absent` is no answer.
fn check_expected_version(
    action: &str,
    page_key: &str,
    expected_version: &str,
    absent_ok: bool,
) -> Result<(), PageWriteError> {
    if expected_version.is_empty() {
        let hint = if absent_ok {
            format!(", or `{ABSENT_VERSION}` for a page that does not exist yet")
        } else {
            " with the page".to_owned()
        };
        return Err(invalid(format!(
            "{action} page {page_key} needs `expected_version`. Pass the version you read{hint}"
        )));
    }
    Ok(())
}

fn target_layer<'a>(target: &'a PageWriteTarget<'_>) -> Result<&'a dyn Layer, PageWriteError> {
    target
        .stack
        .get_layer(target.layer_id)
        .ok_or_else(|| PageWriteError::Storage(format!("layer not found: {}", target.layer_id)))
}

/// Writes a prepared page over the copies read under the lock.
///
/// A restore builds its page from those same copies, so the version it picks and the version it compares against come
/// from one read.
fn commit_prepared_page(
    write_target: &mut PageWriteCommitTarget<'_>,
    expected_version: &str,
    page: &PreparedPage,
    before: PageCopies,
) -> Result<PagePutOutcome, PageWriteError> {
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    let current = before.current_token();

    let outcome_base = |status: PutStatus, version: String| PagePutOutcome {
        page_key: page.page_key.clone(),
        layer_id: target.layer_id.to_owned(),
        version,
        status,
        write_time: None,
        title: page.title.clone(),
        created: Vec::new(),
        updated: Vec::new(),
        unchanged: Vec::new(),
        retired: Vec::new(),
        superseded: Vec::new(),
    };

    if expected_version != current {
        let versions = page_versions(&before.copies);
        if page.token == current && previous_token(&versions) == expected_version {
            finish_page_write(write_target.stack, write_target.layer_id, &current, Ok(()))?;
            return Ok(outcome_base(PutStatus::AlreadyApplied, current));
        }
        return Err(PageWriteError::VersionMismatch {
            page_key: page.page_key.clone(),
            layer_id: target.layer_id.to_owned(),
            expected: expected_version.to_owned(),
            current,
        });
    }

    // Everything that can refuse runs before the first write, so a refusal leaves no partial page.
    check_section_decrees(
        target,
        &page.page_key,
        page.sections.iter().map(|s| s.canonical_id.as_str()),
    )?;
    check_instances_unambiguous(&page.page_key, &before.copies)?;

    let new_ids: BTreeSet<&str> = page.sections.iter().map(|s| s.canonical_id.as_str()).collect();
    let live: BTreeMap<&str, &PageCopy> = before.live().map(|c| (c.canonical_id.as_str(), c)).collect();
    // Every live section the new version lacks, old `#hash` sub-chunks of an edited split section included. It is
    // read here, under the lock, and not before the embedding call.
    let absent: Vec<&PageCopy> = live
        .iter()
        .filter(|(id, _)| !new_ids.contains(*id))
        .map(|(_, copy)| *copy)
        .collect();
    for copy in &absent {
        if copy.inserted_at.is_none() {
            return Err(PageWriteError::Unstamped {
                page_key: page.page_key.clone(),
                canonical_id: copy.canonical_id.clone(),
                needed_for: "retired as one version",
            });
        }
    }

    let write_time = next_write_time(target_layer(target)?)?;
    let now_ms = now_epoch_millis();
    let non_diffable = non_diffable_keys();

    let mut outcome = outcome_base(PutStatus::Unchanged, current);
    let layer_id = write_target.layer_id;
    let actor = write_target.actor;
    let transaction = write_target.stack.begin_write(layer_id, write_time).map_err(storage)?;
    let target = &PageWriteTarget {
        stack: &transaction,
        layer_id,
        actor,
    };
    let layer = target_layer(target)?;
    for section in &page.sections {
        let (id, upserted) = upsert_section(target, layer, section, write_time, now_ms, &non_diffable)?;
        match upserted {
            UpsertOutcome::Created => outcome.created.push(id),
            UpsertOutcome::Updated => outcome.updated.push(id),
            UpsertOutcome::Unchanged => outcome.unchanged.push(id),
        }
    }

    let mut retired_texts = Vec::with_capacity(absent.len());
    for copy in &absent {
        let removed = target
            .stack
            .remove_node_at(target.layer_id, &copy.canonical_id, target.actor, Some(write_time))
            .map_err(storage)?;
        if !removed {
            return Err(PageWriteError::Storage(format!(
                "section `{}` of page {} was live under the lock and could not be retired",
                copy.canonical_id, page.page_key
            )));
        }
        outcome.retired.push(copy.canonical_id.clone());
        retired_texts.push(PageSectionText {
            canonical_id: copy.canonical_id.clone(),
            body: copy.body.clone(),
        });
    }

    // Only sections this call created can supersede a retired one. A section live before the call, changed or not,
    // would match an unchanged sibling by anchor stem.
    let created_texts: Vec<PageSectionText> = page
        .sections
        .iter()
        .filter(|s| outcome.created.contains(&s.canonical_id))
        .map(|s| PageSectionText {
            canonical_id: s.canonical_id.clone(),
            body: s.body.clone(),
        })
        .collect();
    let candidates = classify_page_successors(
        &page.slug,
        &retired_texts,
        &created_texts,
        &LineageHeuristicConfig::default(),
    );
    for candidate in candidates {
        let Some(successor) = &candidate.successor_canonical_id else {
            continue;
        };
        let retired_at_insert = absent
            .iter()
            .find(|c| c.canonical_id == candidate.orphan_canonical_id)
            .and_then(|c| c.inserted_at)
            .ok_or_else(|| {
                PageWriteError::Storage(format!(
                    "retired section `{}` has no stamp to pin a lineage edge to",
                    candidate.orphan_canonical_id
                ))
            })?;
        let linked = target
            .stack
            .insert_edge_between_instances(
                target.layer_id,
                &NodeInstance {
                    canonical_id: successor,
                    inserted_at: write_time,
                },
                &NodeInstance {
                    canonical_id: &candidate.orphan_canonical_id,
                    inserted_at: retired_at_insert,
                },
                SUPERSEDES_EDGE_TYPE,
                build_heuristic_edge_properties(&candidate, now_ms),
                target.actor,
            )
            .map_err(storage)?;
        if !linked {
            return Err(PageWriteError::Storage(format!(
                "no lineage edge could be written from `{successor}` to `{}`",
                candidate.orphan_canonical_id
            )));
        }
        outcome.superseded.push(Supersession {
            successor: successor.clone(),
            retired: candidate.orphan_canonical_id.clone(),
            method: candidate.method,
        });
    }

    if !outcome.created.is_empty() || !outcome.updated.is_empty() || !outcome.retired.is_empty() {
        outcome.status = PutStatus::Written;
        outcome.write_time = Some(write_time);
    }
    // The state after the write follows from what the call wrote, so it is derived and not read again.
    let mut after = before.clone();
    for copy in &mut after.copies {
        let replaced = copy.is_live() && outcome.updated.contains(&copy.canonical_id);
        let dropped = copy.is_live() && outcome.retired.contains(&copy.canonical_id);
        if replaced || dropped {
            copy.retired_at = Some(write_time);
        }
    }
    for section in &page.sections {
        if outcome.created.contains(&section.canonical_id) || outcome.updated.contains(&section.canonical_id) {
            after.copies.push(PageCopy {
                canonical_id: section.canonical_id.clone(),
                inserted_at: Some(write_time),
                retired_at: None,
                body: section.body.clone(),
                caller_keys_json: caller_keys_json(&section.caller_keys),
                payload: None,
            });
        }
    }
    outcome.version = after.current_token();
    let version = outcome.version.clone();
    let result = transaction.commit();
    finish_page_write(write_target.stack, layer_id, &version, result)?;
    Ok(outcome)
}

/// The keys an upsert leaves out when it decides whether a section changed: the ingestion stamps, the vector and the
/// origin provenance of a publish. A publish of text the layer already holds writes nothing.
fn non_diffable_keys() -> Vec<&'static str> {
    INGESTION_STAMP_KEYS
        .iter()
        .copied()
        .chain([
            "embedding",
            PROVENANCE_PUBLISHED_FROM_LAYER,
            PROVENANCE_PUBLISHED_BY,
            PROVENANCE_PUBLISHED_AT,
        ])
        .collect()
}

/// Upserts one section at the call's write time. An unchanged section only has its `last_ingested_at` touched.
fn upsert_section(
    target: &PageWriteTarget<'_>,
    layer: &dyn Layer,
    section: &PreparedSection,
    write_time: i64,
    now_ms: i64,
    non_diffable: &[&str],
) -> Result<(String, UpsertOutcome), PageWriteError> {
    let live = if layer
        .node_by_canonical_id(&section.canonical_id)
        .map_err(storage)?
        .is_some()
    {
        Some(
            layer
                .export_subgraph(&section.canonical_id)
                .map_err(storage)?
                .properties,
        )
    } else {
        None
    };
    // A section moved from another copy carries that copy's keys. Any other section carries those of the live node it
    // replaces. A published section replaces the live node of its own ID when there is one, and otherwise starts from
    // the keys of its source copy. Its origin provenance goes on top.
    let mut existing = if section.origin.is_some() {
        live.or_else(|| section.carry.clone())
    } else {
        section.carry.clone().or(live)
    };
    if let Some(origin) = &section.origin {
        existing
            .get_or_insert_with(HashMap::new)
            .extend(origin.iter().map(|(key, value)| (key.clone(), value.clone())));
    }
    let properties = compose_properties(
        MemoryDraft {
            canonical_id: section.canonical_id.clone(),
            body: section.body.clone(),
            memory_type: Some(SECTION_MEMORY_TYPE.to_owned()),
            caller_keys: section.caller_keys.clone(),
            embedding: section.embedding.clone(),
            embedding_config_id: section.embedding.as_ref().and(section.embedding_config_id),
            scan: section.scan.clone(),
            decree_strength: None,
            extraction_group: None,
            created_at: Some(now_ms),
            last_ingested_at: Some(now_ms),
        },
        existing.as_ref(),
    );
    let (id, upserted) = target
        .stack
        .upsert_node_at(
            target.layer_id,
            "Memory",
            properties,
            non_diffable,
            target.actor,
            Some(write_time),
        )
        .map_err(storage)?;
    if matches!(upserted, UpsertOutcome::Unchanged) {
        // The primitive writes nothing for an unchanged node, so the stamp is touched directly.
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(id.clone().into()));
        params.insert("now".to_owned(), Value::Int64(now_ms));
        layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL SET n.last_ingested_at = $now",
                params,
            )
            .map_err(storage)?;
    }
    Ok((id, upserted))
}

/// What a delete did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeleteStatus {
    /// Every live section of the page in the layer was retired.
    Deleted,
    /// The layer already held no live section, because this delete had landed. Nothing was changed.
    AlreadyApplied,
}

/// The result of a page delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageDeleteOutcome {
    pub page_key: String,
    pub layer_id: String,
    /// The version token of the layer after the call. A layer with no live section holds [`ABSENT_VERSION`].
    pub version: String,
    pub status: DeleteStatus,
    /// The one write time of the call. `None` when nothing was written.
    pub write_time: Option<i64>,
    /// The sections the call retired.
    pub retired: Vec<String>,
}

/// Retires every live section of a page in the target layer. The caller holds the write lock.
///
/// `visible` is every layer the request can see. It decides the retry rule: an empty layer reports the delete as
/// already applied only when no other visible layer holds the page, because a token does not depend on the layer and a
/// published copy carries its source's token. Without that check, a delete aimed at an empty own layer with a token read
/// from a shared copy would report success while the shared page stays live.
///
/// A delete never falls back to another holder. A layer with no live section is refused, naming the visible holders,
/// unless the retry rule holds.
pub(crate) fn commit_page_delete(
    write_target: &mut PageWriteCommitTarget<'_>,
    visible: &[String],
    slug: &str,
    expected_version: &str,
) -> Result<PageDeleteOutcome, PageWriteError> {
    let target_layer_id = write_target.layer_id;
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    let page_key = mint_wiki_page_key(slug).map_err(|e| invalid(e.reason()))?;
    check_expected_version("deleting", &page_key, expected_version, false)?;
    let before = match target.stack.get_layer(target.layer_id) {
        Some(layer) => load_page_copies(layer, &page_key)?,
        None => PageCopies { copies: Vec::new() },
    };
    let live: Vec<&PageCopy> = before.live().collect();

    let outcome = |status: DeleteStatus, write_time: Option<i64>, retired: Vec<String>| PageDeleteOutcome {
        page_key: page_key.clone(),
        layer_id: target_layer_id.to_owned(),
        version: ABSENT_VERSION.to_owned(),
        status,
        write_time,
        retired,
    };

    if live.is_empty() {
        let other_holders = other_holders(target, visible, &page_key)?;
        let versions = page_versions(&before.copies);
        let deleted_before = !before.copies.is_empty() && previous_token(&versions) == expected_version;
        if deleted_before && other_holders.is_empty() {
            finish_page_write(write_target.stack, write_target.layer_id, ABSENT_VERSION, Ok(()))?;
            return Ok(outcome(DeleteStatus::AlreadyApplied, None, Vec::new()));
        }
        return Err(PageWriteError::NotHeld {
            action: "delete",
            page_key,
            layer_id: target.layer_id.to_owned(),
            holders: other_holders,
        });
    }

    let current = before.current_token();
    if expected_version != current {
        return Err(PageWriteError::VersionMismatch {
            page_key,
            layer_id: target.layer_id.to_owned(),
            expected: expected_version.to_owned(),
            current,
        });
    }
    check_instances_unambiguous(&page_key, &before.copies)?;

    let write_time = next_write_time(target_layer(target)?)?;
    let mut retired = Vec::with_capacity(live.len());
    let layer_id = write_target.layer_id;
    let actor = write_target.actor;
    let transaction = write_target.stack.begin_write(layer_id, write_time).map_err(storage)?;
    let target = &PageWriteTarget {
        stack: &transaction,
        layer_id,
        actor,
    };
    for copy in &live {
        let removed = target
            .stack
            .remove_node_at(target.layer_id, &copy.canonical_id, target.actor, Some(write_time))
            .map_err(storage)?;
        if !removed {
            return Err(PageWriteError::Storage(format!(
                "section `{}` of page {page_key} was live under the lock and could not be retired",
                copy.canonical_id
            )));
        }
        retired.push(copy.canonical_id.clone());
    }
    let result = outcome(DeleteStatus::Deleted, Some(write_time), retired);
    let committed = transaction.commit();
    finish_page_write(write_target.stack, layer_id, ABSENT_VERSION, committed)?;
    Ok(result)
}

/// The visible layers other than the target that hold a live section of the page.
fn other_holders(
    target: &PageWriteTarget<'_>,
    visible: &[String],
    page_key: &str,
) -> Result<Vec<String>, PageWriteError> {
    let mut holders = Vec::new();
    for id in visible {
        if id == target.layer_id {
            continue;
        }
        let Some(layer) = target.stack.get_layer(id) else {
            continue;
        };
        if layer_page_token(layer, page_key)? != ABSENT_VERSION {
            holders.push(id.clone());
        }
    }
    Ok(holders)
}

/// Refuses the call when a binding decree in a higher layer blocks any of the sections. Nothing has been written yet.
fn check_section_decrees<'a>(
    target: &PageWriteTarget<'_>,
    page_key: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), PageWriteError> {
    for id in ids {
        target
            .stack
            .check_binding_decree(target.layer_id, id)
            .map_err(|e| decree_refusal(page_key, e))?;
    }
    Ok(())
}

/// A section that holds exactly what a stored copy holds: its body, caller keys, vector and scanner pair.
///
/// A rename and a restore write these values again and re-embed nothing, so a body stays byte for byte what it was.
fn stored_section(copy: &PageCopy) -> Result<PreparedSection, PageWriteError> {
    let payload = copy.payload.as_ref().ok_or_else(|| {
        PageWriteError::Storage(format!(
            "section `{}` was read without its stored values",
            copy.canonical_id
        ))
    })?;
    Ok(PreparedSection {
        canonical_id: copy.canonical_id.clone(),
        body: copy.body.clone(),
        caller_keys: payload.caller_keys.clone(),
        embedding: payload.embedding.clone(),
        embedding_config_id: payload.embedding_config_id,
        scan: payload.scan.clone(),
        carry: Some(payload.carry.clone()),
        origin: None,
    })
}

/// The `title` key of the first section that has one, else the slug.
fn title_of_sections(sections: &[PreparedSection], slug: &str) -> String {
    sections
        .iter()
        .find_map(|s| match s.caller_keys.get("title") {
            Some(Value::String(title)) => Some(title.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| slug.to_owned())
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

/// How many past versions the refusal of an unknown version lists.
const LISTED_VERSIONS: usize = 10;

/// The sections of the version a restore writes again, and the copies they were read from.
struct RestorePlan {
    page_key: String,
    before: PageCopies,
    sections: Vec<PreparedSection>,
    token: String,
}

/// Reads the version to restore: the latest one in the target layer whose token is `to_version`.
///
/// The versions of the page are rebuilt from the `inserted_at` and `retired_at` spans of its copies. The sections hold
/// the bodies, caller keys, vectors and carried keys of that version, with the scanner's pair as it was stored.
fn restore_plan(target: &PageWriteTarget<'_>, slug: &str, to_version: &str) -> Result<RestorePlan, PageWriteError> {
    let page_key = mint_wiki_page_key(slug).map_err(|e| invalid(e.reason()))?;
    if to_version.is_empty() {
        return Err(invalid(format!(
            "restoring page {page_key} needs `to_version`. Pass a version of the page that you held, such as one a \
            write returned"
        )));
    }
    if to_version == ABSENT_VERSION {
        return Err(invalid(format!(
            "`{ABSENT_VERSION}` is the page with no text, not a version to restore. Use the delete tool to remove \
            page {page_key}"
        )));
    }
    let layer = target_layer(target)?;
    let before = load_page_copies_with_payload(layer, &page_key)?;
    let versions = page_versions(&before.copies);
    let chosen = versions
        .iter()
        .rev()
        .find(|version| version.token == to_version)
        .ok_or_else(|| unknown_version(&page_key, target.layer_id, to_version, &versions))?;
    let sections = chosen
        .members
        .iter()
        .map(|n| stored_section(&before.copies[*n]))
        .collect::<Result<Vec<_>, _>>()?;
    let token = chosen.token.clone();
    Ok(RestorePlan {
        page_key,
        before,
        sections,
        token,
    })
}

/// The sections a restore of `to_version` would write, before they are rescanned. Takes no lock and writes nothing.
pub(crate) fn plan_page_restore(
    target: &PageWriteTarget<'_>,
    slug: &str,
    to_version: &str,
) -> Result<Vec<PreparedSection>, PageWriteError> {
    Ok(restore_plan(target, slug, to_version)?.sections)
}

/// Writes a past version of a page again, as one write. The caller holds the write lock.
///
/// The latest version whose token is `to_version` is written through the page write path, as a `page_put` of that text
/// would be: new copies, one write time, the sections it lacks retired, and lineage written in the same call. No node is
/// unretired. The sections keep the bodies, caller keys and vectors of the chosen version, so nothing is embedded again
/// and a body stays what it was. They carry the server-written keys of the copies they come from.
///
/// `scanned` is the plan of [`plan_page_restore`] after [`rescan_moved_sections`]. A page that changed since the plan
/// was made is refused. `expected_version` follows the same rule as a put. After a delete the layer's token is
/// [`ABSENT_VERSION`], which a restore accepts.
pub(crate) fn commit_page_restore(
    write_target: &mut PageWriteCommitTarget<'_>,
    slug: &str,
    to_version: &str,
    expected_version: &str,
    scanned: &[PreparedSection],
) -> Result<PagePutOutcome, PageWriteError> {
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    let page_key = mint_wiki_page_key(slug).map_err(|e| invalid(e.reason()))?;
    check_expected_version("restoring", &page_key, expected_version, true)?;
    let mut plan = restore_plan(target, slug, to_version)?;
    apply_scans(&plan.page_key, &mut plan.sections, scanned)?;
    let page = PreparedPage {
        slug: slug.to_owned(),
        page_key: plan.page_key,
        title: title_of_sections(&plan.sections, slug),
        sections: plan.sections,
        token: plan.token,
    };
    commit_prepared_page(write_target, expected_version, &page, plan.before)
}

/// Rescans the sections a rename or a restore writes again, under the policy in force now.
///
/// A moved section keeps its stored body. Stored hits stand only when the stored action is the action of the current
/// policy, and then only a redaction's hits are kept, since a flagged body is scanned again and finds its own hits. In
/// every other case the body is scanned again. The caller metadata is scanned again on every write, and the action is
/// recomputed from the hits.
///
/// A secret the policy rejects is refused. A secret the policy would redact is refused too, because a redaction
/// rewrites the body, and a rename or restore writes stored text unchanged. Redacting would also move `body_offset`,
/// change the citations and need a new vector, which only a put derives. The error says to write the text again with
/// `page_put`.
pub(crate) async fn rescan_moved_sections(
    label: &str,
    sections: &mut [PreparedSection],
    scan: &ScanSettings<'_>,
) -> Result<(), PageWriteError> {
    let current_action = secret_scan::policy_action_name(scan.policy);
    for section in sections.iter_mut() {
        let result = scan_write(
            section.body.clone(),
            section.caller_keys.clone(),
            scan.allowlist,
            scan.policy,
            scan.context_chars,
            label,
        )
        .await
        .map_err(|e| match e {
            IngestError::Invalid(message) => invalid(format!(
                "{label}, section `{}` cannot be written again under the current secret scan policy: {message}. \
                Take the secret out of the page with page_put",
                section.canonical_id
            )),
            other => PageWriteError::from(other),
        })?;
        if result.content != section.body || result.metadata != section.caller_keys {
            return Err(invalid(format!(
                "{label}, section `{}` holds a secret that the current secret scan policy redacts. A rename or a \
                restore writes the stored text unchanged, so it cannot redact it. Read the page and write it again \
                with page_put",
                section.canonical_id
            )));
        }
        let mut hits = Vec::new();
        if let Some((action, json)) = &section.scan
            && *action == "redacted"
            && Some(*action) == current_action
        {
            hits = secret_scan::parse_persisted_hits(json).ok_or_else(|| {
                PageWriteError::Storage(format!(
                    "section `{}` of {label} holds scan hits that cannot be read",
                    section.canonical_id
                ))
            })?;
        }
        hits.extend(result.hits);
        section.scan = secret_scan::persisted_scan_properties(&hits, scan.policy);
    }
    Ok(())
}

/// Takes the rescanned scanner pair of each planned section onto the section read under the lock.
///
/// The text and keys must be the ones that were scanned. A page that changed in between is refused, and nothing is
/// written.
fn apply_scans(
    page_key: &str,
    fresh: &mut [PreparedSection],
    scanned: &[PreparedSection],
) -> Result<(), PageWriteError> {
    let changed = || PageWriteError::Changed {
        page_key: page_key.to_owned(),
    };
    if fresh.len() != scanned.len() {
        return Err(changed());
    }
    let by_id: HashMap<&str, &PreparedSection> = scanned.iter().map(|s| (s.canonical_id.as_str(), s)).collect();
    for section in fresh.iter_mut() {
        let Some(done) = by_id.get(section.canonical_id.as_str()) else {
            return Err(changed());
        };
        if done.body != section.body || caller_keys_json(&done.caller_keys) != caller_keys_json(&section.caller_keys) {
            return Err(changed());
        }
        section.scan = done.scan.clone();
    }
    Ok(())
}

/// The refusal of a `to_version` that no past version of the page has. It lists the latest versions, newest first.
fn unknown_version(page_key: &str, layer_id: &str, to_version: &str, versions: &[PageVersion]) -> PageWriteError {
    let mut listed: Vec<&str> = Vec::new();
    for version in versions.iter().rev() {
        if version.token != ABSENT_VERSION && !listed.contains(&version.token.as_str()) {
            listed.push(&version.token);
        }
        if listed.len() == LISTED_VERSIONS {
            break;
        }
    }
    let held = if listed.is_empty() {
        format!("Layer `{layer_id}` has held no version of the page")
    } else {
        format!(
            "Versions layer `{layer_id}` has held, newest first: {}",
            listed
                .iter()
                .map(|token| format!("`{token}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    invalid(format!(
        "page {page_key} has no past version `{to_version}` in layer `{layer_id}`. Pass a version that a read or a \
        write of that layer's copy returned. {held}"
    ))
}

// ---------------------------------------------------------------------------
// Publish
// ---------------------------------------------------------------------------

/// What a publish copies, and from which layer.
#[derive(Clone, Copy)]
pub(crate) struct PublishSource<'a> {
    /// The layer the page is copied from.
    pub layer_id: &'a str,
    /// Every layer the request can see. It names the holders when the source holds nothing.
    pub visible: &'a [String],
}

/// Reads the live sections of the page in the source layer. Refuses when the source holds none.
fn source_copies(
    target: &PageWriteTarget<'_>,
    source: &PublishSource<'_>,
    page_key: &str,
) -> Result<PageCopies, PageWriteError> {
    let source_target = PageWriteTarget {
        stack: target.stack,
        layer_id: source.layer_id,
        actor: target.actor,
    };
    let copies = load_page_copies_with_payload(target_layer(&source_target)?, page_key)?;
    if copies.live().next().is_none() {
        return Err(PageWriteError::NotHeld {
            action: "publish",
            page_key: page_key.to_owned(),
            layer_id: source.layer_id.to_owned(),
            holders: other_holders(&source_target, source.visible, page_key)?,
        });
    }
    Ok(copies)
}

/// The sections a publish would write, before they are rescanned: the live sections of the source layer, as stored.
/// `target` is only the stack the layers are read from. Takes no lock and writes nothing.
pub(crate) fn plan_page_publish(
    target: &PageWriteTarget<'_>,
    source: &PublishSource<'_>,
    slug: &str,
) -> Result<Vec<PreparedSection>, PageWriteError> {
    let page_key = mint_wiki_page_key(slug).map_err(|e| invalid(e.reason()))?;
    source_copies(target, source, &page_key)?
        .live()
        .map(stored_section)
        .collect()
}

/// What a publish is asked to do.
pub(crate) struct PublishRequest<'a> {
    pub slug: &'a str,
    pub source: PublishSource<'a>,
    /// The token of the target layer's copy, or [`ABSENT_VERSION`] for a first publish.
    pub expected_version: &'a str,
    /// The token of the source layer's copy.
    pub expected_source_version: &'a str,
}

/// Copies the live version of a page from the source layer into the target layer, as one write. The caller holds the
/// write lock.
///
/// Both tokens are compared here. A source that changed since it was read is refused, so only reviewed text ships. The
/// target is written as a `page_put` of the source text would write it: every section is upserted, the target sections
/// the source lacks are soft-retired, lineage is written in the same call, and one write time stamps all of it. Each
/// copy carries origin provenance: who published it, from which layer, and when. The source is not touched.
///
/// The sections keep the stored bodies, caller keys and vectors of the source, so nothing is prepared or embedded again.
/// `scanned` is the plan of [`plan_page_publish`] after [`rescan_moved_sections`]. A source that changed since the plan
/// was made is refused.
///
/// A retry after a lost reply is already applied when the target holds exactly what this publish writes, its previous
/// version had `expected_version` as its token, and the source still has `expected_source_version`.
pub(crate) fn commit_page_publish(
    write_target: &mut PageWriteCommitTarget<'_>,
    request: &PublishRequest<'_>,
    scanned: &[PreparedSection],
) -> Result<PagePutOutcome, PageWriteError> {
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    let page = prepare_publish(target, request, scanned)?;
    let before = load_page_copies(target_layer(target)?, &page.page_key)?;
    commit_prepared_page(write_target, request.expected_version, &page, before)
}

/// The refusals of [`commit_page_publish`] for a target layer that does not exist yet. The caller holds the write lock
/// and has created nothing. `target.stack` only needs the source layer.
///
/// Every refusal the publish would make against the layer once created is made here: the tokens, the source and the
/// rescan. A layer that does not exist holds no page, so its token is [`ABSENT_VERSION`].
pub(crate) fn check_publish_into_absent_layer(
    target: &PageWriteTarget<'_>,
    priority: Priority,
    request: &PublishRequest<'_>,
    scanned: &[PreparedSection],
) -> Result<(), PageWriteError> {
    let page = prepare_publish(target, request, scanned)?;
    check_absent_token(target.layer_id, &page.page_key, request.expected_version)?;
    check_decrees_for_new_layer(
        target,
        priority,
        &page.page_key,
        page.sections.iter().map(|s| s.canonical_id.as_str()),
    )
}

/// Checks a publish and builds the page it writes. Reads the source layer only.
fn prepare_publish(
    target: &PageWriteTarget<'_>,
    request: &PublishRequest<'_>,
    scanned: &[PreparedSection],
) -> Result<PreparedPage, PageWriteError> {
    let page_key = mint_wiki_page_key(request.slug).map_err(|e| invalid(e.reason()))?;
    check_expected_version("publishing", &page_key, request.expected_version, true)?;
    if request.expected_source_version.is_empty() {
        return Err(invalid(format!(
            "publishing page {page_key} needs `expected_source_version`. Pass the version you read in layer `{}`",
            request.source.layer_id
        )));
    }
    if request.source.layer_id == target.layer_id {
        return Err(invalid(format!(
            "page {page_key} cannot be published from layer `{}` into itself. Name a different `to_layer`",
            target.layer_id
        )));
    }

    let copies = source_copies(target, &request.source, &page_key)?;
    let source_token = copies.current_token();
    if source_token != request.expected_source_version {
        return Err(PageWriteError::VersionMismatch {
            page_key,
            layer_id: request.source.layer_id.to_owned(),
            expected: request.expected_source_version.to_owned(),
            current: source_token,
        });
    }

    let origin = HashMap::from([
        (
            PROVENANCE_PUBLISHED_FROM_LAYER.to_owned(),
            Value::String(request.source.layer_id.to_owned().into()),
        ),
        (
            PROVENANCE_PUBLISHED_BY.to_owned(),
            Value::String(target.actor.to_owned().into()),
        ),
        (PROVENANCE_PUBLISHED_AT.to_owned(), Value::Int64(now_epoch_millis())),
    ]);
    let mut sections = copies.live().map(stored_section).collect::<Result<Vec<_>, _>>()?;
    for section in &mut sections {
        section.origin = Some(origin.clone());
    }
    apply_scans(&page_key, &mut sections, scanned)?;
    Ok(PreparedPage {
        slug: request.slug.to_owned(),
        page_key,
        title: title_of_sections(&sections, request.slug),
        sections,
        token: source_token,
    })
}

// ---------------------------------------------------------------------------
// Rename
// ---------------------------------------------------------------------------

/// What a rename did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameStatus {
    /// Every live section of the old slug moved to the new slug.
    Renamed,
    /// The rename had landed already. Nothing was written.
    AlreadyApplied,
}

/// The result of a page rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageRenameOutcome {
    pub old_page_key: String,
    /// The page key under the new slug.
    pub page_key: String,
    pub layer_id: String,
    /// The version token of the new slug's page in the layer after the call.
    pub version: String,
    pub status: RenameStatus,
    /// The one write time of the call. `None` when nothing was written.
    pub write_time: Option<i64>,
    pub title: String,
    /// `(old ID, new ID)` of each section the rename moved. A retry that was already applied lists the same pairs.
    pub moved: Vec<(String, String)>,
}

/// The sections a rename of `old_slug` would write, before they are rescanned. Empty when the old slug has no live
/// section. Takes no lock and writes nothing.
pub(crate) fn plan_page_rename(
    target: &PageWriteTarget<'_>,
    old_slug: &str,
    new_slug: &str,
) -> Result<Vec<PreparedSection>, PageWriteError> {
    let old_key = mint_wiki_page_key(old_slug).map_err(|e| invalid(e.reason()))?;
    let new_key = mint_wiki_page_key(new_slug).map_err(|e| invalid(e.reason()))?;
    if old_key == new_key {
        return Err(invalid(format!(
            "renaming page {old_key} to itself changes nothing. Pass a different new slug"
        )));
    }
    let old = load_page_copies_with_payload(target_layer(target)?, &old_key)?;
    let names = RenameNames {
        old_slug,
        new_slug,
        old_key: &old_key,
        new_key: &new_key,
    };
    old.live().map(|copy| renamed_section(copy, &names)).collect()
}

/// Moves every live section of a page to a new slug in the target layer. The caller holds the write lock.
///
/// Each section keeps its anchor under the new slug, so no classifier runs. The new copies carry the old bodies, caller
/// keys, vectors and carried server-written keys, with `source_page_id` set to the new slug. The old sections are
/// retired, and `SUPERSEDES` runs from each new section to the exact node it retired. One write time stamps every
/// insert, retire and edge of the call.
///
/// The `title` key follows the slug only when it came from the slug: it equals the old slug and the page has no
/// non-blank frontmatter `title`. A page whose first heading reads the same as its slug cannot be told apart, and keeps
/// the new slug as its title until the next put.
///
/// `scanned` is the plan of [`plan_page_rename`] after [`rescan_moved_sections`]. A page that changed since the plan was
/// made is refused.
///
/// `visible` decides the retry rule. A rename whose old slug has no live section is already applied only when the old
/// slug's sections were retired with `SUPERSEDES` edges to the new slug, the new slug holds exactly what the request
/// would have produced, the old slug's previous version had `expected_version` as its token, and no other visible layer
/// holds the old slug. Otherwise it is refused, and nothing is written.
pub(crate) fn commit_page_rename(
    write_target: &mut PageWriteCommitTarget<'_>,
    visible: &[String],
    old_slug: &str,
    new_slug: &str,
    expected_version: &str,
    scanned: &[PreparedSection],
) -> Result<PageRenameOutcome, PageWriteError> {
    let view = write_target.view();
    check_fence(&view)?;
    let target = &view;
    let old_key = mint_wiki_page_key(old_slug).map_err(|e| invalid(e.reason()))?;
    let new_key = mint_wiki_page_key(new_slug).map_err(|e| invalid(e.reason()))?;
    if old_key == new_key {
        return Err(invalid(format!(
            "renaming page {old_key} to itself changes nothing. Pass a different new slug"
        )));
    }
    check_expected_version("renaming", &old_key, expected_version, false)?;
    let layer = target_layer(target)?;
    let old = load_page_copies_with_payload(layer, &old_key)?;
    let new = load_page_copies(layer, &new_key)?;
    let names = RenameNames {
        old_slug,
        new_slug,
        old_key: &old_key,
        new_key: &new_key,
    };

    let live_old: Vec<&PageCopy> = old.live().collect();
    if live_old.is_empty() {
        let holders = other_holders(target, visible, &old_key)?;
        if holders.is_empty()
            && let Some(applied) = applied_rename(layer, target, &names, &old, &new, expected_version)?
        {
            finish_page_write(write_target.stack, write_target.layer_id, &applied.version, Ok(()))?;
            return Ok(applied);
        }
        return Err(PageWriteError::NotHeld {
            action: "rename",
            page_key: old_key,
            layer_id: target.layer_id.to_owned(),
            holders,
        });
    }

    let current = old.current_token();
    if expected_version != current {
        return Err(PageWriteError::VersionMismatch {
            page_key: old_key,
            layer_id: target.layer_id.to_owned(),
            expected: expected_version.to_owned(),
            current,
        });
    }
    if new.live().next().is_some() {
        return Err(PageWriteError::Occupied {
            page_key: new_key,
            layer_id: target.layer_id.to_owned(),
        });
    }

    // Everything that can refuse runs before the first write, so a refusal leaves the old page as it was.
    check_instances_unambiguous(&old_key, &old.copies)?;
    let mut sections = live_old
        .iter()
        .map(|copy| renamed_section(copy, &names))
        .collect::<Result<Vec<_>, _>>()?;
    apply_scans(&new_key, &mut sections, scanned)?;
    check_section_decrees(target, &new_key, sections.iter().map(|s| s.canonical_id.as_str()))?;
    let mut retired_at_insert = Vec::with_capacity(live_old.len());
    for copy in &live_old {
        retired_at_insert.push(copy.inserted_at.ok_or_else(|| PageWriteError::Unstamped {
            page_key: old_key.clone(),
            canonical_id: copy.canonical_id.clone(),
            needed_for: "pinned by a lineage edge",
        })?);
    }

    let write_time = next_write_time(target_layer(target)?)?;
    let now_ms = now_epoch_millis();
    let non_diffable = non_diffable_keys();
    let layer_id = write_target.layer_id;
    let actor = write_target.actor;
    let transaction = write_target.stack.begin_write(layer_id, write_time).map_err(storage)?;
    let target = &PageWriteTarget {
        stack: &transaction,
        layer_id,
        actor,
    };
    let layer = target_layer(target)?;

    for section in &sections {
        let (id, upserted) = upsert_section(target, layer, section, write_time, now_ms, &non_diffable)?;
        if !matches!(upserted, UpsertOutcome::Created) {
            return Err(PageWriteError::Storage(format!(
                "section `{id}` of page {new_key} was not new, though the page held no live section"
            )));
        }
    }
    for copy in &live_old {
        let removed = target
            .stack
            .remove_node_at(target.layer_id, &copy.canonical_id, target.actor, Some(write_time))
            .map_err(storage)?;
        if !removed {
            return Err(PageWriteError::Storage(format!(
                "section `{}` of page {old_key} was live under the lock and could not be retired",
                copy.canonical_id
            )));
        }
    }
    for ((copy, section), inserted_at) in live_old.iter().zip(&sections).zip(retired_at_insert) {
        let linked = target
            .stack
            .insert_edge_between_instances(
                target.layer_id,
                &NodeInstance {
                    canonical_id: &section.canonical_id,
                    inserted_at: write_time,
                },
                &NodeInstance {
                    canonical_id: &copy.canonical_id,
                    inserted_at,
                },
                SUPERSEDES_EDGE_TYPE,
                rename_edge_properties(now_ms),
                target.actor,
            )
            .map_err(storage)?;
        if !linked {
            return Err(PageWriteError::Storage(format!(
                "no lineage edge could be written from `{}` to `{}`",
                section.canonical_id, copy.canonical_id
            )));
        }
    }

    let outcome = PageRenameOutcome {
        old_page_key: old_key,
        page_key: new_key,
        layer_id: target.layer_id.to_owned(),
        version: section_token(&sections),
        status: RenameStatus::Renamed,
        write_time: Some(write_time),
        title: title_of_sections(&sections, new_slug),
        moved: live_old
            .iter()
            .zip(&sections)
            .map(|(copy, section)| (copy.canonical_id.clone(), section.canonical_id.clone()))
            .collect(),
    };
    let committed = transaction.commit();
    finish_page_write(write_target.stack, layer_id, &outcome.version, committed)?;
    Ok(outcome)
}

/// The two slugs of a rename and their page keys.
struct RenameNames<'a> {
    old_slug: &'a str,
    new_slug: &'a str,
    old_key: &'a str,
    new_key: &'a str,
}

/// The section a rename writes for one live section of the old slug: the same anchor under the new slug, with the
/// stored body, vector and caller keys. `source_page_id` follows the slug, and so does a `title` that came from it.
fn renamed_section(copy: &PageCopy, names: &RenameNames<'_>) -> Result<PreparedSection, PageWriteError> {
    let parsed = parse_section_id(&copy.canonical_id)
        .filter(|parsed| parsed.page_key == names.old_key)
        .ok_or_else(|| {
            PageWriteError::Storage(format!(
                "section `{}` is not a section of page {}",
                copy.canonical_id, names.old_key
            ))
        })?;
    // The sub-chunk hash comes from the text alone, so the suffix moves with the anchor unchanged.
    let new_id = format!("{}:{}", names.new_key, parsed.anchor_with_suffix);
    if new_id.len() > DOC_CANONICAL_ID_BYTE_CAP {
        return Err(invalid(format!(
            "renaming page {} to {} makes the section ID `{new_id}` {} bytes, over the {DOC_CANONICAL_ID_BYTE_CAP}-byte \
            cap. Pick a shorter slug",
            names.old_key,
            names.new_key,
            new_id.len()
        )));
    }
    let mut section = stored_section(copy)?;
    section.canonical_id = new_id;
    if section.caller_keys.contains_key("source_page_id") {
        section.caller_keys.insert(
            "source_page_id".to_owned(),
            Value::String(names.new_slug.to_owned().into()),
        );
    }
    // A blank frontmatter title is no title, as `page_title` reads it, though the typed key is stored.
    let has_frontmatter_title = match section.caller_keys.get("frontmatter.title") {
        Some(Value::String(title)) => !title.trim().is_empty(),
        Some(_) => true,
        None => false,
    };
    let title_is_the_slug = matches!(
        section.caller_keys.get("title"),
        Some(Value::String(title)) if title.as_str() == names.old_slug
    ) && !has_frontmatter_title;
    if title_is_the_slug {
        section
            .caller_keys
            .insert("title".to_owned(), Value::String(names.new_slug.to_owned().into()));
    }
    Ok(section)
}

fn section_token(sections: &[PreparedSection]) -> String {
    token_of(sections.iter().map(|s| {
        (
            s.canonical_id.as_str(),
            s.body.as_str(),
            caller_keys_json(&s.caller_keys),
        )
    }))
}

fn rename_edge_properties(now_ms: i64) -> HashMap<String, Value> {
    HashMap::from([
        (
            EDGE_PROP_DETECTION_METHOD.to_owned(),
            Value::String(METHOD_PAGE_RENAME.into()),
        ),
        (EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_ms)),
    ])
}

/// Reports a rename as already applied when the layer holds the result of exactly this request, and nothing else
/// could have produced it.
///
/// The old slug's previous version must have `expected_version` as its token. The new slug must hold what that version
/// becomes under the rename. Each section of that version must have a `SUPERSEDES` edge from its renamed section to the
/// very node that was retired.
fn applied_rename(
    layer: &dyn Layer,
    target: &PageWriteTarget<'_>,
    names: &RenameNames<'_>,
    old: &PageCopies,
    new: &PageCopies,
    expected_version: &str,
) -> Result<Option<PageRenameOutcome>, PageWriteError> {
    let versions = page_versions(&old.copies);
    let Some(previous) = versions.len().checked_sub(2).map(|n| &versions[n]) else {
        return Ok(None);
    };
    if previous.token != expected_version || previous.members.is_empty() {
        return Ok(None);
    }
    let retired: Vec<&PageCopy> = previous.members.iter().map(|n| &old.copies[*n]).collect();
    let sections = retired
        .iter()
        .map(|copy| renamed_section(copy, names))
        .collect::<Result<Vec<_>, _>>()?;
    let version = section_token(&sections);
    if version != new.current_token() {
        return Ok(None);
    }
    for (copy, section) in retired.iter().zip(&sections) {
        if !has_supersedes_edge(layer, &section.canonical_id, &copy.canonical_id, copy.inserted_at)? {
            return Ok(None);
        }
    }
    Ok(Some(PageRenameOutcome {
        old_page_key: names.old_key.to_owned(),
        page_key: names.new_key.to_owned(),
        layer_id: target.layer_id.to_owned(),
        version,
        status: RenameStatus::AlreadyApplied,
        write_time: None,
        title: title_of_sections(&sections, names.new_slug),
        moved: retired
            .iter()
            .zip(&sections)
            .map(|(copy, section)| (copy.canonical_id.clone(), section.canonical_id.clone()))
            .collect(),
    }))
}

/// Whether a `SUPERSEDES` edge runs from a node with ID `from` to the node with ID `to` stamped `to_inserted_at`.
fn has_supersedes_edge(
    layer: &dyn Layer,
    from: &str,
    to: &str,
    to_inserted_at: Option<i64>,
) -> Result<bool, PageWriteError> {
    let Some(to_inserted_at) = to_inserted_at else {
        return Ok(false);
    };
    let mut params = HashMap::new();
    params.insert("from".to_owned(), Value::String(from.into()));
    params.insert("to".to_owned(), Value::String(to.into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (a {canonical_id: $from})-[:SUPERSEDES]->(b {canonical_id: $to}) RETURN b.inserted_at",
            params,
        )
        .map_err(storage)?;
    Ok(result
        .rows()
        .iter()
        .any(|row| matches!(row.first(), Some(Value::Int64(at)) if *at == to_inserted_at)))
}

/// Refuses a page that holds two copies of one section with one `inserted_at`. A lineage edge could not pin either.
fn check_instances_unambiguous(page_key: &str, copies: &[PageCopy]) -> Result<(), PageWriteError> {
    let mut seen: BTreeSet<(&str, i64)> = BTreeSet::new();
    for copy in copies {
        if let Some(at) = copy.inserted_at
            && !seen.insert((copy.canonical_id.as_str(), at))
        {
            return Err(PageWriteError::Storage(format!(
                "page {page_key} holds two copies of `{}` stamped {at}",
                copy.canonical_id
            )));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "page_write_fault_tests.rs"]
mod fault_tests;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use elastane_core::{DecreeStrength, LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    use super::*;

    // ── Fixtures ────────────────────────────────────────────────────

    const LAYER: &str = "alice";
    const SECRET: &str = "AKIAIOSFODNN7EXAMPLE";

    fn stack() -> LayerStack {
        let mut stack = LayerStack::new();
        for (name, priority) in [("shared", 0), (LAYER, 10)] {
            stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
                LayerId::new(name).unwrap(),
                Priority::new(priority),
            )));
        }
        stack
    }

    fn target(stack: &LayerStack) -> PageWriteTarget<'_> {
        PageWriteTarget {
            stack,
            layer_id: LAYER,
            actor: "tester",
        }
    }

    fn commit_target(stack: &mut LayerStack) -> PageWriteCommitTarget<'_> {
        PageWriteCommitTarget {
            stack,
            layer_id: LAYER,
            actor: "tester",
        }
    }

    fn shared_commit_target(stack: &mut LayerStack) -> PageWriteCommitTarget<'_> {
        PageWriteCommitTarget {
            stack,
            layer_id: "shared",
            actor: PUBLISHER,
        }
    }

    #[derive(Clone, Default)]
    struct TestEmbedder {
        kinds: Arc<Mutex<Vec<EmbedKind>>>,
        calls: Arc<Mutex<usize>>,
    }

    #[async_trait]
    impl EmbeddingProvider for TestEmbedder {
        async fn embed(
            &self,
            texts: &[&str],
            kind: EmbedKind,
            _progress: Option<&elastane_inference::ProgressCallback>,
        ) -> elastane_inference::Result<Vec<Vec<f32>>> {
            self.kinds.lock().unwrap().push(kind);
            *self.calls.lock().unwrap() += 1;
            Ok(texts.iter().map(|t| vec![t.len() as f32, 1.0, 0.0, 0.5]).collect())
        }

        fn model_id(&self) -> &str {
            "test-embedder"
        }

        fn dimensions(&self) -> usize {
            4
        }
    }

    async fn prepare_with(
        slug: &str,
        markdown: &str,
        policy: SecretScanPolicy,
        embedder: Option<&dyn EmbeddingProvider>,
    ) -> Result<PreparedPage, PageWriteError> {
        let allowlist = Allowlist::empty();
        prepare_page_put(&PagePutInput {
            slug,
            markdown,
            scan: ScanSettings {
                allowlist: &allowlist,
                policy,
                context_chars: 32,
            },
            embedder,
            embedding_config_id: embedder.map(|_| 7),
        })
        .await
    }

    async fn prepare(slug: &str, markdown: &str) -> Result<PreparedPage, PageWriteError> {
        prepare_with(slug, markdown, SecretScanPolicy::Reject, None).await
    }

    /// Prepares and commits a page, returning the commit result.
    async fn put(
        stack: &mut LayerStack,
        slug: &str,
        markdown: &str,
        expected: &str,
    ) -> Result<PagePutOutcome, PageWriteError> {
        let page = prepare(slug, markdown).await?;
        commit_page_put(&mut commit_target(stack), expected, &page)
    }

    fn token_of_page(stack: &LayerStack, slug: &str) -> String {
        layer_page_token(stack.get_layer(LAYER).unwrap(), &format!("wiki:page:{slug}")).unwrap()
    }

    fn copies_of(stack: &LayerStack, slug: &str) -> PageCopies {
        load_page_copies(stack.get_layer(LAYER).unwrap(), &format!("wiki:page:{slug}")).unwrap()
    }

    fn live_ids(stack: &LayerStack, slug: &str) -> Vec<String> {
        let mut ids: Vec<String> = copies_of(stack, slug).live().map(|c| c.canonical_id.clone()).collect();
        ids.sort();
        ids
    }

    fn node_properties(stack: &LayerStack, id: &str) -> HashMap<String, Value> {
        stack.get_layer(LAYER).unwrap().export_subgraph(id).unwrap().properties
    }

    fn text_prop(stack: &LayerStack, id: &str, key: &str) -> String {
        match node_properties(stack, id).get(key) {
            Some(Value::String(s)) => s.to_string(),
            other => panic!("{id}.{key} is {other:?}"),
        }
    }

    /// The `SUPERSEDES` edges in the layer as `(from, from_inserted_at, to, to_inserted_at, to_retired_at)`.
    fn supersedes_edges(stack: &LayerStack) -> Vec<(String, i64, String, i64, Option<i64>)> {
        let result = stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query(
                "MATCH (a)-[r:SUPERSEDES]->(b) \
                 RETURN a.canonical_id, a.inserted_at, b.canonical_id, b.inserted_at, b.retired_at",
            )
            .unwrap();
        let mut edges: Vec<_> = result
            .rows()
            .iter()
            .map(|row| {
                let text = |n: usize| match &row[n] {
                    Value::String(s) => s.to_string(),
                    other => panic!("expected text, got {other:?}"),
                };
                let int = |n: usize| match &row[n] {
                    Value::Int64(i) => *i,
                    other => panic!("expected int, got {other:?}"),
                };
                let retired = match &row[4] {
                    Value::Int64(i) => Some(*i),
                    _ => None,
                };
                (text(0), int(1), text(2), int(3), retired)
            })
            .collect();
        edges.sort();
        edges
    }

    fn expect_invalid(error: PageWriteError) -> String {
        match error {
            PageWriteError::Invalid(message) => message,
            other => panic!("expected an invalid request, got {other:?}"),
        }
    }

    const SIMPLE: &str = "# Guide\n\nIntro text.\n\n## Setup\n\nSetup text.\n";

    /// A paragraph of 500 words with no trailing space, so identical paragraphs stay identical after trimming.
    fn words(word: &str) -> String {
        vec![word; 500].join(" ")
    }

    // ── The slug ────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_slug_that_is_missing_over_long_or_not_normalized_is_refused_with_the_page_key() {
        for (slug, fragment) in [
            ("", "wiki:page:"),
            ("C++", "wiki:page:C++"),
            ("My Page", "wiki:page:My Page"),
            ("a:b", "wiki:page:a:b"),
        ] {
            let message = expect_invalid(prepare(slug, SIMPLE).await.unwrap_err());
            assert!(message.contains(fragment), "{slug}: {message}");
        }
        let long = "a".repeat(elastane_core::WIKI_SLUG_BYTE_CAP + 1);
        let message = expect_invalid(prepare(&long, SIMPLE).await.unwrap_err());
        assert!(message.contains("cap"), "{message}");
    }

    #[tokio::test]
    async fn a_slug_in_any_script_makes_a_page() {
        let mut stack = stack();
        let outcome = put(&mut stack, "日本語-ガイド", "# 概要\n\n本文です。\n", ABSENT_VERSION)
            .await
            .unwrap();
        assert_eq!(outcome.page_key, "wiki:page:日本語-ガイド");
        assert_eq!(live_ids(&stack, "日本語-ガイド"), ["wiki:page:日本語-ガイド:概要"]);
    }

    // ── The text ────────────────────────────────────────────────────

    #[tokio::test]
    async fn an_empty_whitespace_only_or_frontmatter_only_text_is_refused() {
        for markdown in [
            "",
            "   \n\n\t",
            "---\ntitle: Only\n---\n",
            "---\ntitle: Only\n---\n\n   \n",
        ] {
            let message = expect_invalid(prepare("p", markdown).await.unwrap_err());
            assert!(message.contains("wiki:page:p"), "{markdown:?}: {message}");
            assert!(message.contains("delete"), "{markdown:?}: {message}");
        }
        // Headings with nothing under them hold no section either.
        let message = expect_invalid(prepare("p", "# Title\n").await.unwrap_err());
        assert!(message.contains("no text"), "{message}");
    }

    #[tokio::test]
    async fn malformed_frontmatter_is_refused() {
        let message = expect_invalid(prepare("p", "---\n: : [\n---\n\nbody\n").await.unwrap_err());
        assert!(message.contains("frontmatter"), "{message}");
        let message = expect_invalid(prepare("p", "---\n- a\n- b\n---\n\nbody\n").await.unwrap_err());
        assert!(message.contains("mapping"), "{message}");
    }

    // ── The headings ────────────────────────────────────────────────

    #[tokio::test]
    async fn duplicate_sibling_headings_are_refused_naming_each_one() {
        let markdown = "# Guide\n\n## Example\n\nOne.\n\n## Example\n\nTwo.\n\n## C++\n\nThree.\n\n## C\n\nFour.\n";
        let message = expect_invalid(prepare("p", markdown).await.unwrap_err());
        assert!(message.contains("`Guide > Example`, `Guide > Example`"), "{message}");
        assert!(message.contains("`Guide > C++`, `Guide > C`"), "{message}");
        assert!(
            message.contains("guide/example") && message.contains("guide/c"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_heading_with_no_letters_or_digits_is_refused() {
        let message = expect_invalid(prepare("p", "# Guide\n\n## !!!\n\nText.\n").await.unwrap_err());
        assert!(message.contains("\"!!!\""), "{message}");
        assert!(message.contains("letters or digits"), "{message}");
    }

    #[tokio::test]
    async fn a_section_ends_at_the_next_heading_line_whatever_the_heading_holds() {
        // The ingest chunker keeps a `#` of the next deeper heading in the body. A page the agent writes must not.
        let page = prepare("p", "# C#\n\nText.\n\n## Next\n\nMore.\n\n### F# Notes\n\nLast.\n")
            .await
            .unwrap();
        let bodies: Vec<&str> = page.sections.iter().map(|s| s.body.as_str()).collect();
        assert_eq!(bodies, ["Text.", "More.", "Last."]);
        let anchors: Vec<&str> = page
            .sections
            .iter()
            .map(|s| parse_section_id(&s.canonical_id).unwrap().anchor)
            .collect();
        assert_eq!(anchors, ["c", "c/next", "c/next/f-notes"]);
    }

    #[tokio::test]
    async fn the_same_heading_under_two_parents_makes_two_anchors() {
        let mut stack = stack();
        let markdown = "# A\n\n### Notes\n\nOne.\n\n# B\n\n### Notes\n\nTwo.\n";
        put(&mut stack, "p", markdown, ABSENT_VERSION).await.unwrap();
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:a/notes", "wiki:page:p:b/notes"]);
    }

    #[tokio::test]
    async fn headings_in_any_script_make_anchors() {
        let mut stack = stack();
        put(
            &mut stack,
            "p",
            "# Привет Мир\n\n## Ελληνικά\n\nText.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:привет-мир/ελληνικά"]);
    }

    #[tokio::test]
    async fn text_before_the_first_heading_takes_the_root_anchor() {
        let mut stack = stack();
        put(&mut stack, "p", "Preamble.\n\n# Guide\n\nBody.\n", ABSENT_VERSION)
            .await
            .unwrap();
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:_root", "wiki:page:p:guide"]);
    }

    // ── The stored keys ─────────────────────────────────────────────

    #[tokio::test]
    async fn sections_carry_the_agent_wiki_coordinates_and_no_document_prefix() {
        let mut stack = stack();
        put(&mut stack, "guide", SIMPLE, ABSENT_VERSION).await.unwrap();
        let id = "wiki:page:guide:guide/setup";
        let props = node_properties(&stack, id);
        assert_eq!(text_prop(&stack, id, "source_system"), "agent-wiki");
        assert_eq!(text_prop(&stack, id, "source_page_id"), "guide");
        assert_eq!(text_prop(&stack, id, "source_file"), "");
        assert_eq!(text_prop(&stack, id, "section_anchor"), "guide/setup");
        assert_eq!(text_prop(&stack, id, "body"), "Setup text.");
        assert_eq!(text_prop(&stack, "wiki:page:guide:guide", "body"), "Intro text.");
        assert_eq!(text_prop(&stack, id, "title"), "Guide");
        assert_eq!(text_prop(&stack, id, "sub_chunk_index"), "0");
        assert_eq!(text_prop(&stack, id, "body_offset"), "0");
        assert_eq!(text_prop(&stack, id, "memory_type"), "semantic");
        assert_eq!(
            props.get("heading_path_list"),
            Some(&Value::List(
                vec![Value::String("Guide".into()), Value::String("Setup".into())].into()
            ))
        );
        assert!(!text_prop(&stack, id, "body").contains("[Document:"));
        assert!(!props.contains_key("page_frontmatter"));
        assert!(!props.contains_key("path_alias"));
    }

    #[tokio::test]
    async fn an_unsplit_chunk_and_a_first_sub_chunk_have_offset_zero() {
        // Three paragraphs of 500 words: the first chunk holds one, and each later chunk starts with the heading lines.
        let paragraph = words("word");
        let markdown = format!("# Big\n\n{paragraph}\n\n{paragraph}\n\n{paragraph}\n");
        let page = prepare("p", &markdown).await.unwrap();
        assert_eq!(page.sections.len(), 3);
        let offsets: Vec<String> = page
            .sections
            .iter()
            .map(|s| match s.caller_keys.get("body_offset") {
                Some(Value::String(s)) => s.to_string(),
                other => panic!("{other:?}"),
            })
            .collect();
        let indexes: Vec<String> = page
            .sections
            .iter()
            .map(|s| match s.caller_keys.get("sub_chunk_index") {
                Some(Value::String(s)) => s.to_string(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(indexes, ["0", "1", "2"]);
        assert_eq!(offsets[0], "0");
        assert_eq!(offsets[1], "# Big\n\n".len().to_string());
        assert_eq!(offsets[2], "# Big\n\n".len().to_string());
        // The first sub-chunk has no prefix at all.
        assert!(page.sections[0].body.starts_with("word"));
        assert!(page.sections[1].body.starts_with("# Big\n\nword"));
    }

    #[tokio::test]
    async fn identical_sub_chunks_in_a_section_get_distinct_ids_and_the_first_keeps_the_plain_hash() {
        let paragraph = words("word");
        let markdown = format!("# Big\n\n{paragraph}\n\n{paragraph}\n\n{paragraph}\n");
        let page = prepare("p", &markdown).await.unwrap();
        let ids: Vec<&str> = page.sections.iter().map(|s| s.canonical_id.as_str()).collect();
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 3, "{ids:?}");
        // Chunks 1 and 2 have identical text. The first of the two has the plain hash.
        assert_eq!(page.sections[1].body, page.sections[2].body);
        let plain = elastane_core::sub_chunk_hash(&page.sections[1].body);
        assert_eq!(ids[1], format!("wiki:page:p:big#{plain}"));
        assert_ne!(ids[2], ids[1]);
        for id in &ids {
            let parsed = parse_section_id(id).unwrap();
            assert_eq!(parsed.anchor, "big");
            assert!(parsed.sub_chunk_hash.is_some());
        }
        // The page writes, and reads back as three live sections.
        let mut stack = stack();
        commit_page_put(&mut commit_target(&mut stack), ABSENT_VERSION, &page).unwrap();
        assert_eq!(live_ids(&stack, "p").len(), 3);
    }

    #[tokio::test]
    async fn a_twin_appearing_does_not_move_the_first_copys_id() {
        let paragraph = words("word");
        let other = words("other");
        let two = format!("# Big\n\n{paragraph}\n\n{other}\n");
        let three = format!("# Big\n\n{paragraph}\n\n{other}\n\n{other}\n");
        let a = prepare("p", &two).await.unwrap();
        let b = prepare("p", &three).await.unwrap();
        // The split changed the section's chunk total, but the plain hash is a function of the text.
        assert_eq!(a.sections[1].body, b.sections[1].body);
        assert_eq!(a.sections[1].canonical_id, b.sections[1].canonical_id);
        assert_ne!(b.sections[2].canonical_id, b.sections[1].canonical_id);
    }

    // ── Frontmatter ─────────────────────────────────────────────────

    #[tokio::test]
    async fn frontmatter_is_stored_verbatim_and_typed_with_nothing_consumed() {
        let mut stack = stack();
        let block = "id: 12345\npage_id: 12345\npage-id: 12345\nurl: https://example.test/x\nstatus: draft\ncreated: 2026-10-01\ndate: 2026-10-02\nTags: [a, b]\nversion: 1.10\ntitle: Real Title";
        let markdown = format!("---\n{block}\n---\n\n# Heading\n\nBody text.\n");
        let outcome = put(&mut stack, "p", &markdown, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.version, prepare("p", &markdown).await.unwrap().token);
        let id = "wiki:page:p:heading";
        let props = node_properties(&stack, id);
        // The raw block is stored whole.
        assert_eq!(text_prop(&stack, id, PAGE_FRONTMATTER_KEY), block);
        // Identity keys pass through and change nothing about the page's own identity.
        assert_eq!(text_prop(&stack, id, "source_page_id"), "p");
        assert_eq!(props.get("frontmatter.id"), Some(&Value::Int64(12345)));
        assert_eq!(props.get("frontmatter.page_id"), Some(&Value::Int64(12345)));
        assert_eq!(props.get("frontmatter.page-id"), Some(&Value::Int64(12345)));
        assert_eq!(text_prop(&stack, id, "frontmatter.url"), "https://example.test/x");
        assert_eq!(text_prop(&stack, id, "frontmatter.status"), "draft");
        assert_eq!(text_prop(&stack, id, "frontmatter.created"), "2026-10-01");
        assert_eq!(text_prop(&stack, id, "frontmatter.date"), "2026-10-02");
        assert_eq!(text_prop(&stack, id, "frontmatter.title"), "Real Title");
        // Keys are lowercased and values typed.
        assert_eq!(
            props.get("frontmatter.tags"),
            Some(&Value::List(
                vec![Value::String("a".into()), Value::String("b".into())].into()
            ))
        );
        assert_eq!(props.get("frontmatter.version"), Some(&Value::Float64(1.1)));
        // The title key takes the frontmatter title.
        assert_eq!(text_prop(&stack, id, "title"), "Real Title");
        // `source_url` is not read from `url`.
        assert!(!props.contains_key("source_url"));
        // The raw block is on every chunk.
        let other = "---\ntitle: T\n---\n\n# A\n\nOne.\n\n# B\n\nTwo.\n";
        put(&mut stack, "q", other, ABSENT_VERSION).await.unwrap();
        for id in live_ids(&stack, "q") {
            assert_eq!(text_prop(&stack, &id, PAGE_FRONTMATTER_KEY), "title: T");
        }
    }

    #[tokio::test]
    async fn the_title_is_frontmatter_then_the_first_h1_then_the_slug() {
        let with_fm = prepare("slug", "---\ntitle: From Frontmatter\n---\n\n# From H1\n\nBody.\n")
            .await
            .unwrap();
        assert_eq!(with_fm.title, "From Frontmatter");
        let with_h1 = prepare("slug", "Preamble.\n\n## Not Level One\n\nText.\n\n# From H1\n\nBody.\n")
            .await
            .unwrap();
        assert_eq!(with_h1.title, "From H1");
        let neither = prepare("slug", "## Only Level Two\n\nBody.\n").await.unwrap();
        assert_eq!(neither.title, "slug");
        for section in &with_h1.sections {
            assert_eq!(section.caller_keys.get("title"), Some(&Value::String("From H1".into())));
        }
    }

    #[tokio::test]
    async fn a_decree_key_or_a_case_collision_in_frontmatter_is_refused() {
        let message = expect_invalid(
            prepare("p", "---\n_decree_strength: binding\n---\n\nBody.\n")
                .await
                .unwrap_err(),
        );
        assert!(message.contains("decree"), "{message}");
        let message = expect_invalid(
            prepare("p", "---\nTags: [a]\ntags: [b]\n---\n\nBody.\n")
                .await
                .unwrap_err(),
        );
        assert!(message.contains("`Tags`") && message.contains("`tags`"), "{message}");
    }

    #[tokio::test]
    async fn typed_frontmatter_is_derived_from_the_redacted_block() {
        let markdown = format!("---\nnote: key {SECRET}\n---\n\nBody.\n");
        let page = prepare_with("p", &markdown, SecretScanPolicy::Redact, None)
            .await
            .unwrap();
        let section = &page.sections[0];
        let raw = match section.caller_keys.get(PAGE_FRONTMATTER_KEY) {
            Some(Value::String(s)) => s.to_string(),
            other => panic!("{other:?}"),
        };
        let typed = match section.caller_keys.get("frontmatter.note") {
            Some(Value::String(s)) => s.to_string(),
            other => panic!("{other:?}"),
        };
        assert!(!raw.contains(SECRET) && !typed.contains(SECRET), "{raw} / {typed}");
        assert!(raw.contains("[REDACTED:"), "{raw}");
        // The two agree.
        assert_eq!(raw, format!("note: {typed}"));
        assert!(section.scan.is_some());
    }

    // ── Secrets ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_secret_is_rejected_redacted_or_flagged_by_policy() {
        let markdown = format!("# Guide\n\nThe key is {SECRET}.\n");
        let err = prepare_with("p", &markdown, SecretScanPolicy::Reject, None)
            .await
            .unwrap_err();
        let message = expect_invalid(err);
        assert!(!message.contains(SECRET), "{message}");

        let redacted = prepare_with("p", &markdown, SecretScanPolicy::Redact, None)
            .await
            .unwrap();
        assert!(!redacted.sections[0].body.contains(SECRET));
        assert!(redacted.sections[0].body.contains("[REDACTED:"));

        let flagged = prepare_with("p", &markdown, SecretScanPolicy::Flag, None)
            .await
            .unwrap();
        assert!(flagged.sections[0].body.contains(SECRET));
        assert!(flagged.sections[0].scan.is_some());
    }

    #[tokio::test]
    async fn redaction_moves_the_body_offset_of_a_later_chunk() {
        // The heading lines that a later chunk repeats hold the secret, so redaction moves the cut.
        let paragraph = words("word");
        let markdown = format!("# Key {SECRET}\n\n{paragraph}\n\n{paragraph}\n");
        let page = prepare_with("p", &markdown, SecretScanPolicy::Redact, None)
            .await
            .unwrap();
        assert_eq!(page.sections.len(), 2);
        let offset = |section: &PreparedSection| -> usize {
            match section.caller_keys.get("body_offset") {
                Some(Value::String(s)) => s.parse().unwrap(),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(offset(&page.sections[0]), 0);
        let second = &page.sections[1];
        let cut = offset(second);
        assert!(!second.body.contains(SECRET));
        let prefix = &second.body[..cut];
        assert!(
            prefix.starts_with("# Key [REDACTED:") && prefix.ends_with("\n\n"),
            "{prefix:?}"
        );
        assert!(second.body[cut..].starts_with("word"));
        // The raw cut would have fallen inside the marker.
        assert_ne!(cut, "# Key AKIAIOSFODNN7EXAMPLE\n\n".len());
    }

    // ── Bounds ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_page_over_the_chunk_limit_is_refused_naming_the_bound_and_the_count() {
        let mut markdown = String::new();
        for n in 0..=PAGE_MAX_CHUNKS {
            markdown.push_str(&format!("## Section {n}\n\nText.\n\n"));
        }
        match prepare("p", &markdown).await.unwrap_err() {
            PageWriteError::TooLarge(message) => {
                assert!(
                    message.contains(&format!("{} chunks", PAGE_MAX_CHUNKS + 1)),
                    "{message}"
                );
                assert!(message.contains(&format!("{PAGE_MAX_CHUNKS} chunk limit")), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // At the limit, the page is accepted.
        let mut at_limit = String::new();
        for n in 0..PAGE_MAX_CHUNKS {
            at_limit.push_str(&format!("## Section {n}\n\nText.\n\n"));
        }
        assert_eq!(prepare("p", &at_limit).await.unwrap().sections.len(), PAGE_MAX_CHUNKS);
    }

    #[tokio::test]
    async fn a_page_over_the_byte_limit_is_refused_naming_the_bound_and_the_size() {
        let markdown = format!("# Big\n\n{}\n", "x".repeat(PAGE_PUT_MAX_BYTES + 10));
        match prepare("p", &markdown).await.unwrap_err() {
            PageWriteError::TooLarge(message) => {
                assert!(
                    message.contains(&format!("{PAGE_PUT_MAX_BYTES} byte limit")),
                    "{message}"
                );
                assert!(
                    message.contains(&format!("{} bytes", PAGE_PUT_MAX_BYTES + 10)),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn the_byte_bound_is_measured_after_redaction() {
        // A private key block is much longer than its marker. The text is over the bound raw and under it redacted.
        let key_body = "A".repeat(400);
        let key = format!("-----BEGIN RSA PRIVATE KEY-----\n{key_body}\n-----END RSA PRIVATE KEY-----");
        let filler = "x".repeat(PAGE_PUT_MAX_BYTES - 100);
        let markdown = format!("# Big\n\n{filler}\n\n{key}\n");
        assert!(markdown.len() > PAGE_PUT_MAX_BYTES);
        let page = prepare_with("p", &markdown, SecretScanPolicy::Redact, None)
            .await
            .unwrap();
        let bytes: usize = page.sections.iter().map(|s| s.body.len()).sum();
        assert!(bytes <= PAGE_PUT_MAX_BYTES, "{bytes}");
        assert!(page.sections.iter().all(|s| !s.body.contains("PRIVATE KEY-----\nAAAA")));
    }

    #[test]
    fn the_chunk_limit_is_the_one_a_whole_page_read_uses() {
        // One constant serves the write and the read, so every accepted page can be read whole by chunk count.
        assert_eq!(PAGE_MAX_CHUNKS, crate::page_service::PAGE_MAX_CHUNKS);
        assert_eq!(PAGE_PUT_MAX_BYTES, PAGE_GET_MAX_BYTES);
    }

    // ── Citations ───────────────────────────────────────────────────

    #[tokio::test]
    async fn cites_are_stored_on_every_chunk_empty_when_there_are_none() {
        let mut stack = stack();
        let markdown = "# Notes\n\nSee [the setup](elastane:ingest:doc:docs:guide.md:setup/db) and [other](b.md#x).\n\n\
                        ## Plain\n\nNo links here.\n";
        let outcome = put(&mut stack, "p", markdown, ABSENT_VERSION).await.unwrap();
        // Maps with null entries round-trip, so the stored token is the prepared one.
        assert_eq!(outcome.version, prepare("p", markdown).await.unwrap().token);
        let cites = |id: &str| match node_properties(&stack, id).get("cites") {
            Some(Value::List(items)) => items.to_vec(),
            other => panic!("{id}: {other:?}"),
        };
        let notes = cites("wiki:page:p:notes");
        assert_eq!(notes.len(), 2);
        let first = match &notes[0] {
            Value::Map(map) => map.clone(),
            other => panic!("{other:?}"),
        };
        let get = |key: &str| first.get(&grafeo_common::types::PropertyKey::from(key)).cloned();
        assert_eq!(get("kind"), Some(Value::String("cite".into())));
        assert_eq!(get("syntax"), Some(Value::String("md".into())));
        assert_eq!(get("target"), Some(Value::String("ingest:doc:docs:guide.md".into())));
        assert_eq!(get("fragment"), Some(Value::String("setup/db".into())));
        assert!(matches!(get("raw"), Some(Value::String(_))));
        // The other link is a `kind: link` entry.
        match &notes[1] {
            Value::Map(map) => assert_eq!(
                map.get(&grafeo_common::types::PropertyKey::from("kind")),
                Some(&Value::String("link".into()))
            ),
            other => panic!("{other:?}"),
        }
        assert!(cites("wiki:page:p:notes/plain").is_empty());
    }

    #[tokio::test]
    async fn a_citation_of_a_wiki_page_names_its_page_key_and_anchor() {
        let page = prepare("p", "# Notes\n\nSee [x](elastane:wiki:page:other:intro/a#deadbeef).\n")
            .await
            .unwrap();
        let cites = match page.sections[0].caller_keys.get("cites") {
            Some(Value::List(items)) => items.to_vec(),
            other => panic!("{other:?}"),
        };
        let Value::Map(entry) = &cites[0] else { panic!() };
        let get = |key: &str| entry.get(&grafeo_common::types::PropertyKey::from(key)).cloned();
        assert_eq!(get("target"), Some(Value::String("wiki:page:other".into())));
        // The sub-chunk suffix is never part of an address.
        assert_eq!(get("fragment"), Some(Value::String("intro/a".into())));
    }

    #[tokio::test]
    async fn a_malformed_citation_is_refused() {
        let message = expect_invalid(
            prepare("p", "# Notes\n\nBroken [cite](elastane:nowhere).\n")
                .await
                .unwrap_err(),
        );
        assert!(message.contains("malformed citation"), "{message}");
        assert!(message.contains("wiki:page:p"), "{message}");
        assert!(message.contains("notes"), "{message}");
    }

    #[tokio::test]
    async fn citations_are_extracted_from_redacted_text() {
        let markdown = format!("# Notes\n\n[a {SECRET}](elastane:ingest:doc:d:f.md:x)\n");
        let page = prepare_with("p", &markdown, SecretScanPolicy::Redact, None)
            .await
            .unwrap();
        let rendered = format!("{:?}", page.sections[0].caller_keys.get("cites"));
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
    }

    #[tokio::test]
    async fn a_link_in_a_code_fence_is_no_citation() {
        let page = prepare("p", "# Notes\n\n```\n[x](elastane:bad)\n```\n").await.unwrap();
        assert_eq!(
            page.sections[0].caller_keys.get("cites"),
            Some(&Value::List(Vec::new().into()))
        );
    }

    // ── Embedding ───────────────────────────────────────────────────

    #[tokio::test]
    async fn sections_are_embedded_as_documents_before_any_write() {
        let embedder = TestEmbedder::default();
        let page = prepare_with("p", SIMPLE, SecretScanPolicy::Reject, Some(&embedder))
            .await
            .unwrap();
        assert_eq!(*embedder.kinds.lock().unwrap(), [EmbedKind::Document]);
        assert_eq!(*embedder.calls.lock().unwrap(), 1);
        assert!(page.sections.iter().all(|s| s.embedding.is_some()));

        let mut stack = stack();
        commit_page_put(&mut commit_target(&mut stack), ABSENT_VERSION, &page).unwrap();
        let props = node_properties(&stack, "wiki:page:p:guide");
        assert!(matches!(props.get("embedding"), Some(Value::Vector(_))));
        assert_eq!(props.get("embedding_config_id"), Some(&Value::Int64(7)));
    }

    #[tokio::test]
    async fn a_refused_page_is_never_embedded() {
        let embedder = TestEmbedder::default();
        let _ = prepare_with("C++", SIMPLE, SecretScanPolicy::Reject, Some(&embedder)).await;
        let _ = prepare_with("p", "", SecretScanPolicy::Reject, Some(&embedder)).await;
        let _ = prepare_with("p", "# A\n\n## !!!\n\nx\n", SecretScanPolicy::Reject, Some(&embedder)).await;
        let _ = prepare_with(
            "p",
            "# A\n\n[x](elastane:bad)\n",
            SecretScanPolicy::Reject,
            Some(&embedder),
        )
        .await;
        let huge = format!("# Big\n\n{}\n", "x".repeat(PAGE_PUT_MAX_BYTES + 10));
        let _ = prepare_with("p", &huge, SecretScanPolicy::Reject, Some(&embedder)).await;
        assert_eq!(*embedder.calls.lock().unwrap(), 0);
    }

    // ── Writing ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_first_put_creates_every_section_and_returns_the_token() {
        let mut stack = stack();
        let outcome = put(&mut stack, "guide", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.status, PutStatus::Written);
        assert_eq!(outcome.layer_id, LAYER);
        assert_eq!(outcome.page_key, "wiki:page:guide");
        assert_eq!(outcome.title, "Guide");
        assert_eq!(outcome.created.len(), 2);
        assert!(outcome.retired.is_empty() && outcome.superseded.is_empty());
        assert_eq!(outcome.version, token_of_page(&stack, "guide"));
        assert!(outcome.version.starts_with(VERSION_TOKEN_PREFIX));
        // The token the request would produce is the token the layer holds.
        assert_eq!(outcome.version, prepare("guide", SIMPLE).await.unwrap().token);
        // Nothing landed in the other layer.
        let other = copies_of_layer(&stack, "shared", "guide");
        assert!(other.copies.is_empty());
    }

    fn copies_of_layer(stack: &LayerStack, layer: &str, slug: &str) -> PageCopies {
        load_page_copies(stack.get_layer(layer).unwrap(), &format!("wiki:page:{slug}")).unwrap()
    }

    #[tokio::test]
    async fn a_put_names_the_version_it_expects() {
        let mut stack = stack();
        let empty = expect_invalid(put(&mut stack, "p", SIMPLE, "").await.unwrap_err());
        assert!(empty.contains("expected_version"), "{empty}");

        // A first put that expects some other version, as if the page existed, is refused.
        match put(&mut stack, "p", SIMPLE, "v1:abc").await.unwrap_err() {
            PageWriteError::VersionMismatch {
                page_key,
                expected,
                current,
                ..
            } => {
                assert_eq!(page_key, "wiki:page:p");
                assert_eq!(expected, "v1:abc");
                assert_eq!(current, ABSENT_VERSION);
            }
            other => panic!("{other:?}"),
        }
        assert!(live_ids(&stack, "p").is_empty());

        // A put that expects the page to be absent, when it exists, is refused naming the current token.
        let first = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let err = put(&mut stack, "p", "# New\n\nOther.\n", ABSENT_VERSION)
            .await
            .unwrap_err();
        match &err {
            PageWriteError::VersionMismatch { current, .. } => assert_eq!(current, &first.version),
            other => panic!("{other:?}"),
        }
        let message = err.message();
        assert!(
            message.contains(&first.version) && message.contains("wiki:page:p"),
            "{message}"
        );
        // Nothing changed.
        assert_eq!(token_of_page(&stack, "p"), first.version);
    }

    #[tokio::test]
    async fn a_put_that_changes_nothing_keeps_the_token_and_writes_no_copy() {
        let mut stack = stack();
        let first = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let copies_before = copies_of(&stack, "p").copies.len();
        let stamp_before = text_stamp(&stack, "wiki:page:p:guide/setup");

        let second = put(&mut stack, "p", SIMPLE, &first.version).await.unwrap();
        assert_eq!(second.status, PutStatus::Unchanged);
        assert_eq!(second.version, first.version);
        assert_eq!(second.write_time, None);
        assert_eq!(second.unchanged.len(), 2);
        assert!(second.created.is_empty() && second.updated.is_empty() && second.retired.is_empty());
        assert_eq!(copies_of(&stack, "p").copies.len(), copies_before);
        assert_eq!(token_of_page(&stack, "p"), first.version);
        // `last_ingested_at` is touched, and the token ignores it.
        assert!(text_stamp(&stack, "wiki:page:p:guide/setup") >= stamp_before);
    }

    fn text_stamp(stack: &LayerStack, id: &str) -> i64 {
        match node_properties(stack, id).get("last_ingested_at") {
            Some(Value::Int64(at)) => *at,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unchanged_put_touches_last_ingested_at_without_moving_the_token() {
        let mut stack = stack();
        let first = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        // Age the stamp, then put the same text again.
        stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query("MATCH (n:Memory) SET n.last_ingested_at = 1")
            .unwrap();
        assert_eq!(token_of_page(&stack, "p"), first.version);
        let again = put(&mut stack, "p", SIMPLE, &first.version).await.unwrap();
        assert_eq!(again.version, first.version);
        assert!(text_stamp(&stack, "wiki:page:p:guide/setup") > 1);
    }

    #[tokio::test]
    async fn the_token_moves_with_a_body_a_caller_key_and_a_retire_only_change() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap().version;

        // A body change moves it.
        let edited = SIMPLE.replace("Setup text.", "Setup text, edited.");
        let v2 = put(&mut stack, "p", &edited, &v1).await.unwrap().version;
        assert_ne!(v2, v1);

        // A caller key change moves it: the title key.
        let titled = format!("---\ntitle: New Title\n---\n\n{edited}");
        let v3 = put(&mut stack, "p", &titled, &v2).await.unwrap().version;
        assert_ne!(v3, v2);

        // A change that only retires a section moves it.
        let shrunk = "---\ntitle: New Title\n---\n\n# Guide\n\nIntro text.\n";
        let outcome = put(&mut stack, "p", shrunk, &v3).await.unwrap();
        assert_eq!(outcome.status, PutStatus::Written);
        assert_eq!(outcome.retired, ["wiki:page:p:guide/setup"]);
        assert!(outcome.created.is_empty() && outcome.updated.is_empty());
        assert_ne!(outcome.version, v3);
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:guide"]);
    }

    #[tokio::test]
    async fn the_token_does_not_depend_on_the_embedding() {
        let mut stack = stack();
        let embedder = TestEmbedder::default();
        let page = prepare_with("p", SIMPLE, SecretScanPolicy::Reject, Some(&embedder))
            .await
            .unwrap();
        let outcome = commit_page_put(&mut commit_target(&mut stack), ABSENT_VERSION, &page).unwrap();
        // The same text, written with no provider, has the same token.
        let bare = prepare("p", SIMPLE).await.unwrap();
        assert_eq!(bare.token, outcome.version);
        assert_eq!(page.token, outcome.version);
    }

    /// The token of `SIMPLE` as a literal. A change to how a token is read or hashed breaks stored tokens, so it must
    /// break this test too.
    const SIMPLE_TOKEN: &str = "v1:cb2a61bda2878462ed4538fd0d05fad2ed29da782973acc3d24342ef3ae7bd96";

    #[tokio::test]
    async fn a_known_page_has_a_pinned_token_by_either_read() {
        let mut stack = stack();
        let written = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap().version;
        assert_eq!(written, SIMPLE_TOKEN);
        assert_eq!(token_of_page(&stack, "p"), SIMPLE_TOKEN);

        // Another page and a retired copy sit in the same layer. The batch read gives each page its own token.
        let other = put(&mut stack, "q", SIMPLE, ABSENT_VERSION).await.unwrap().version;
        let edited = SIMPLE.replace("Setup text.", "Setup text, edited.");
        let moved = put(&mut stack, "p", &edited, SIMPLE_TOKEN).await.unwrap().version;
        let tokens = LayerPageTokens::scan(stack.get_layer(LAYER).unwrap()).unwrap();
        assert_eq!(tokens.token("wiki:page:p"), moved);
        assert_eq!(tokens.token("wiki:page:p"), token_of_page(&stack, "p"));
        assert_eq!(tokens.token("wiki:page:q"), other);
        assert_eq!(tokens.token("wiki:page:q"), token_of_page(&stack, "q"));
        assert_eq!(tokens.token("wiki:page:absent"), ABSENT_VERSION);
    }

    #[tokio::test]
    async fn dropped_sections_are_retired_in_the_same_call_old_sub_chunks_included() {
        let mut stack = stack();
        let paragraph = words("word");
        let big = format!("# Big\n\n{paragraph}\n\n{paragraph}\n");
        let v1 = put(&mut stack, "p", &format!("{big}\n# Small\n\nKeep.\n"), ABSENT_VERSION)
            .await
            .unwrap();
        let before = live_ids(&stack, "p");
        assert_eq!(before.len(), 3);

        // The big section shrinks to one paragraph, so its two `#hash` chunks are replaced by one plain section.
        let outcome = put(
            &mut stack,
            "p",
            "# Big\n\nNow short.\n\n# Small\n\nKeep.\n",
            &v1.version,
        )
        .await
        .unwrap();
        assert_eq!(outcome.retired.len(), 2, "{:?}", outcome.retired);
        assert!(outcome.retired.iter().all(|id| id.contains("big#")));
        assert_eq!(outcome.created, ["wiki:page:p:big"]);
        assert_eq!(outcome.unchanged, ["wiki:page:p:small"]);
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:big", "wiki:page:p:small"]);
        // Retired, not deleted: the copies are still stored with a retire time.
        let retired = copies_of(&stack, "p").copies.iter().filter(|c| !c.is_live()).count();
        assert_eq!(retired, 2);
    }

    #[tokio::test]
    async fn one_write_time_stamps_every_insert_and_retire_of_a_call() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n\n# B\n\nTwo.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let outcome = put(&mut stack, "p", "# A\n\nOne, edited.\n\n# C\n\nThree.\n", &v1.version)
            .await
            .unwrap();
        let time = outcome.write_time.unwrap();
        // The version derived from the write is the one a fresh read of the layer holds.
        assert_eq!(outcome.version, token_of_page(&stack, "p"));
        let copies = copies_of(&stack, "p");
        let stamped_now: Vec<_> = copies
            .copies
            .iter()
            .filter(|c| c.inserted_at == Some(time) || c.retired_at == Some(time))
            .map(|c| c.canonical_id.as_str())
            .collect();
        // A updated (retire + insert), B retired, C created.
        assert_eq!(stamped_now.iter().filter(|id| id.ends_with(":a")).count(), 2);
        assert_eq!(stamped_now.iter().filter(|id| id.ends_with(":b")).count(), 1);
        assert_eq!(stamped_now.iter().filter(|id| id.ends_with(":c")).count(), 1);
    }

    #[tokio::test]
    async fn the_copy_scan_reads_wiki_page_ids_only_and_the_write_time_follows_every_stamp() {
        let mut stack = stack();
        let far = now_epoch_millis() + 9_000_000;
        {
            let layer = stack.get_layer(LAYER).unwrap();
            for (id, at) in [
                ("wiki:page:q:a", 100),
                ("wiki:page:q:b#abcd1234", 200),
                ("wiki:other:z", far),
                ("wiki:pagf:z", far),
                ("wiki:page;z", far),
                ("ingest:doc:d:f.md:a", far),
            ] {
                let mut props = HashMap::new();
                props.insert("canonical_id".to_owned(), Value::String(id.into()));
                props.insert("body".to_owned(), Value::String("x".into()));
                layer.insert_node_at("Memory", props, Some(at)).unwrap();
            }
            let copies = load_page_copies(layer, "wiki:page:q").unwrap();
            assert_eq!(copies.copies.len(), 2);
        }
        let outcome = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.write_time, Some(far + 1));
    }

    #[tokio::test]
    async fn write_times_strictly_increase_per_layer() {
        let mut stack = stack();
        let mut version = ABSENT_VERSION.to_owned();
        let mut last = 0;
        for n in 0..6 {
            let outcome = put(&mut stack, "p", &format!("# A\n\nEdit {n}.\n"), &version)
                .await
                .unwrap();
            let time = outcome.write_time.unwrap();
            assert!(time > last, "{time} after {last}");
            last = time;
            version = outcome.version;
        }
        // Another page in the same layer continues the sequence.
        let other = put(&mut stack, "q", "# A\n\nOther page.\n", ABSENT_VERSION)
            .await
            .unwrap();
        assert!(other.write_time.unwrap() > last);
    }

    #[tokio::test]
    async fn a_layer_stamped_by_a_faster_clock_still_gets_a_later_write_time() {
        let mut stack = stack();
        let future = now_epoch_millis() + 3_600_000;
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String("wiki:page:other:a".into()));
        props.insert("body".to_owned(), Value::String("x".into()));
        stack
            .get_layer(LAYER)
            .unwrap()
            .insert_node_at("Memory", props, Some(future))
            .unwrap();
        let outcome = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.write_time, Some(future + 1));
    }

    /// A summarize stamps plain memories with its write time and keys its audit events by it. A page write at or
    /// below that time would key its events the same way, and the timeline copy would skip them.
    #[tokio::test]
    async fn a_layer_stamped_by_a_non_page_write_still_gets_a_later_page_write_time() {
        let mut stack = stack();
        let future = now_epoch_millis() + 3_600_000;
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String("plain-note".into()));
        props.insert("body".to_owned(), Value::String("x".into()));
        stack
            .get_layer(LAYER)
            .unwrap()
            .insert_node_at("Memory", props, Some(future))
            .unwrap();
        let outcome = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.write_time, Some(future + 1));
    }

    // ── Lineage ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_renamed_heading_is_linked_from_the_section_the_call_created() {
        let mut stack = stack();
        let v1 = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## B\n\nThe old second section.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        let outcome = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## C\n\nThe renamed second section.\n",
            &v1.version,
        )
        .await
        .unwrap();
        assert_eq!(outcome.retired, ["wiki:page:p:intro/b"]);
        assert_eq!(outcome.created, ["wiki:page:p:intro/c"]);
        assert_eq!(
            outcome.superseded,
            [Supersession {
                successor: "wiki:page:p:intro/c".into(),
                retired: "wiki:page:p:intro/b".into(),
                method: "anchor-stem",
            }]
        );
        let edges = supersedes_edges(&stack);
        assert_eq!(edges.len(), 1, "{edges:?}");
        assert_eq!(edges[0].0, "wiki:page:p:intro/c");
        assert_eq!(edges[0].1, outcome.write_time.unwrap());
        assert_eq!(edges[0].2, "wiki:page:p:intro/b");
        assert_eq!(edges[0].4, outcome.write_time);
    }

    #[tokio::test]
    async fn a_dropped_section_is_not_superseded_by_an_unchanged_sibling() {
        let mut stack = stack();
        let v1 = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## B\n\nThe dropped section.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        // `intro/a` is live before the call and unchanged. It must not supersede the dropped `intro/b`.
        let outcome = put(&mut stack, "p", "# Intro\n\n## A\n\nKept section.\n", &v1.version)
            .await
            .unwrap();
        assert_eq!(outcome.retired, ["wiki:page:p:intro/b"]);
        assert!(outcome.created.is_empty());
        assert!(outcome.superseded.is_empty());
        assert!(supersedes_edges(&stack).is_empty());
    }

    #[tokio::test]
    async fn a_changed_sibling_is_not_a_successor_either() {
        let mut stack = stack();
        let v1 = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## B\n\nThe dropped section.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        // `intro/a` changes in the same call. It was live before, so it is no successor.
        let outcome = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section, reworded.\n",
            &v1.version,
        )
        .await
        .unwrap();
        assert_eq!(outcome.updated, ["wiki:page:p:intro/a"]);
        assert_eq!(outcome.retired, ["wiki:page:p:intro/b"]);
        assert!(outcome.superseded.is_empty());
        assert!(supersedes_edges(&stack).is_empty());
    }

    #[tokio::test]
    async fn an_edge_targets_the_node_the_call_retired_and_no_older_copy() {
        let mut stack = stack();
        let mut version = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept.\n\n## B\n\nFirst text of b.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap()
        .version;
        // Edit B twice, so it has two retired copies and a live third.
        for text in ["Second text of b.", "Third text of b."] {
            version = put(
                &mut stack,
                "p",
                &format!("# Intro\n\n## A\n\nKept.\n\n## B\n\n{text}\n"),
                &version,
            )
            .await
            .unwrap()
            .version;
        }
        let drop_time = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept.\n\n## C\n\nThird text of c.\n",
            &version,
        )
        .await
        .unwrap()
        .write_time
        .unwrap();
        let edges = supersedes_edges(&stack);
        assert_eq!(edges.len(), 1, "{edges:?}");
        let (from, from_at, to, _, to_retired) = &edges[0];
        assert_eq!(from, "wiki:page:p:intro/c");
        assert_eq!(*from_at, drop_time);
        assert_eq!(to, "wiki:page:p:intro/b");
        // The target is the copy retired by this call, not an older one.
        assert_eq!(*to_retired, Some(drop_time));
        let b_copies: Vec<_> = copies_of(&stack, "p")
            .copies
            .into_iter()
            .filter(|c| c.canonical_id == "wiki:page:p:intro/b")
            .collect();
        assert_eq!(b_copies.len(), 3);
    }

    #[tokio::test]
    async fn a_re_put_anchor_is_a_fresh_live_node_and_not_a_revived_one() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n\n# B\n\nTwo.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nOne.\n", &v1.version).await.unwrap();
        let v3 = put(&mut stack, "p", "# A\n\nOne.\n\n# B\n\nTwo again.\n", &v2.version)
            .await
            .unwrap();
        assert_eq!(v3.created, ["wiki:page:p:b"]);
        let b: Vec<_> = copies_of(&stack, "p")
            .copies
            .into_iter()
            .filter(|c| c.canonical_id == "wiki:page:p:b")
            .collect();
        assert_eq!(b.len(), 2);
        assert_eq!(b.iter().filter(|c| c.is_live()).count(), 1);
        assert_eq!(b.iter().find(|c| c.is_live()).unwrap().body, "Two again.");
    }

    // ── Already applied ─────────────────────────────────────────────

    #[tokio::test]
    async fn a_retry_of_a_landed_put_is_reported_as_applied_and_writes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let edited = SIMPLE.replace("Setup text.", "Setup text, edited.");
        let landed = put(&mut stack, "p", &edited, &v1.version).await.unwrap();
        assert_eq!(landed.status, PutStatus::Written);
        let copies_before = copies_of(&stack, "p").copies.len();

        // The response was lost. The agent sends the same request again with the token it still holds.
        let retry = put(&mut stack, "p", &edited, &v1.version).await.unwrap();
        assert_eq!(retry.status, PutStatus::AlreadyApplied);
        assert_eq!(retry.version, landed.version);
        assert_eq!(retry.write_time, None);
        assert_eq!(copies_of(&stack, "p").copies.len(), copies_before);
        assert_eq!(token_of_page(&stack, "p"), landed.version);
    }

    #[tokio::test]
    async fn a_retry_of_a_first_put_is_reported_as_applied() {
        let mut stack = stack();
        let landed = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let retry = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(retry.status, PutStatus::AlreadyApplied);
        assert_eq!(retry.version, landed.version);
    }

    #[tokio::test]
    async fn a_stale_token_with_different_text_is_a_conflict_not_a_retry() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let theirs = put(&mut stack, "p", "# Guide\n\nTheir text.\n", &v1.version)
            .await
            .unwrap();
        // Our edit was made on v1 and differs from what landed.
        let err = put(&mut stack, "p", "# Guide\n\nOur text.\n", &v1.version)
            .await
            .unwrap_err();
        match err {
            PageWriteError::VersionMismatch { current, expected, .. } => {
                assert_eq!(current, theirs.version);
                assert_eq!(expected, v1.version);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(token_of_page(&stack, "p"), theirs.version);
    }

    #[tokio::test]
    async fn a_token_older_than_the_previous_version_is_a_conflict_even_for_the_current_text() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# G\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# G\n\nTwo.\n", &v1.version).await.unwrap();
        let v3 = put(&mut stack, "p", "# G\n\nThree.\n", &v2.version).await.unwrap();
        // The text of v3 sent again with v1's token: the version before v3 was v2, not v1.
        let err = put(&mut stack, "p", "# G\n\nThree.\n", &v1.version).await.unwrap_err();
        assert!(matches!(err, PageWriteError::VersionMismatch { .. }), "{err:?}");
        // With v2's token it is a retry.
        let retry = put(&mut stack, "p", "# G\n\nThree.\n", &v2.version).await.unwrap();
        assert_eq!(retry.status, PutStatus::AlreadyApplied);
        assert_eq!(retry.version, v3.version);
    }

    // ── Delete ──────────────────────────────────────────────────────

    fn visible() -> Vec<String> {
        vec!["shared".to_owned(), LAYER.to_owned()]
    }

    fn delete(stack: &mut LayerStack, slug: &str, expected: &str) -> Result<PageDeleteOutcome, PageWriteError> {
        commit_page_delete(&mut commit_target(stack), &visible(), slug, expected)
    }

    /// Writes `markdown` as `slug` into the shared layer, which outranks the writer's.
    async fn put_shared(stack: &mut LayerStack, slug: &str, markdown: &str) -> PagePutOutcome {
        let page = prepare(slug, markdown).await.unwrap();
        commit_page_put(
            &mut PageWriteCommitTarget {
                stack,
                layer_id: "shared",
                actor: "curator",
            },
            ABSENT_VERSION,
            &page,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_delete_retires_every_live_section_at_one_write_time() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(live_ids(&stack, "p").len(), 2);

        let outcome = delete(&mut stack, "p", &v1.version).unwrap();

        assert_eq!(outcome.status, DeleteStatus::Deleted);
        assert_eq!(outcome.version, ABSENT_VERSION);
        assert_eq!(outcome.retired.len(), 2);
        assert!(live_ids(&stack, "p").is_empty());
        assert_eq!(token_of_page(&stack, "p"), ABSENT_VERSION);
        let copies = copies_of(&stack, "p");
        let stamps: BTreeSet<Option<i64>> = copies.copies.iter().map(|c| c.retired_at).collect();
        assert_eq!(
            stamps,
            BTreeSet::from([outcome.write_time]),
            "one write time stamps the call"
        );
        assert!(outcome.write_time.unwrap() > v1.write_time.unwrap());
        // The page after a delete is a version with the absent token, and the one before it is the page as it was.
        let versions = page_versions(&copies.copies);
        assert_eq!(versions.last().unwrap().token, ABSENT_VERSION);
        assert_eq!(previous_token(&versions), v1.version);
    }

    #[tokio::test]
    async fn a_delete_with_a_stale_token_is_a_conflict_that_names_the_current_one() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# Guide\n\nOther text.\n", &v1.version)
            .await
            .unwrap();

        let err = delete(&mut stack, "p", &v1.version).unwrap_err();

        match err {
            PageWriteError::VersionMismatch { current, expected, .. } => {
                assert_eq!(current, v2.version);
                assert_eq!(expected, v1.version);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(token_of_page(&stack, "p"), v2.version, "nothing was retired");
    }

    #[tokio::test]
    async fn a_retry_of_a_landed_delete_is_reported_as_applied_and_changes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        delete(&mut stack, "p", &v1.version).unwrap();
        let copies_before = copies_of(&stack, "p").copies.len();

        let retry = delete(&mut stack, "p", &v1.version).unwrap();

        assert_eq!(retry.status, DeleteStatus::AlreadyApplied);
        assert_eq!(retry.version, ABSENT_VERSION);
        assert_eq!(retry.write_time, None);
        assert!(retry.retired.is_empty());
        assert_eq!(copies_of(&stack, "p").copies.len(), copies_before);
    }

    #[tokio::test]
    async fn a_delete_of_an_empty_layer_is_refused_unless_it_had_landed() {
        let mut stack = stack();
        // A page that never existed in the layer, and that no visible layer holds.
        let err = delete(&mut stack, "p", ABSENT_VERSION).unwrap_err();
        match &err {
            PageWriteError::NotHeld { holders, .. } => assert!(holders.is_empty()),
            other => panic!("{other:?}"),
        }
        assert!(err.message().contains("check the slug"), "{}", err.message());

        // A token that is not the one before the delete is not a retry.
        let v1 = put(&mut stack, "p", "# G\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# G\n\nTwo.\n", &v1.version).await.unwrap();
        delete(&mut stack, "p", &v2.version).unwrap();
        let err = delete(&mut stack, "p", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");
        let err = delete(&mut stack, "p", ABSENT_VERSION).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_delete_never_reaches_a_copy_in_another_layer() {
        let mut stack = stack();
        let shared = put_shared(&mut stack, "p", SIMPLE).await;

        // The writer's layer holds nothing. The token was read from the shared copy.
        let err = delete(&mut stack, "p", &shared.version).unwrap_err();
        match &err {
            PageWriteError::NotHeld { holders, layer_id, .. } => {
                assert_eq!(holders, &["shared".to_owned()]);
                assert_eq!(layer_id, LAYER);
            }
            other => panic!("{other:?}"),
        }
        let message = err.message();
        assert!(
            message.contains("`shared`") && message.contains("acts on layer `alice`"),
            "{message}"
        );
        assert_eq!(copies_of_layer(&stack, "shared", "p").copies.len(), 2);
        assert!(
            copies_of_layer(&stack, "shared", "p")
                .copies
                .iter()
                .all(PageCopy::is_live)
        );
    }

    #[tokio::test]
    async fn a_retried_delete_is_refused_while_another_layer_holds_the_page() {
        let mut stack = stack();
        // The writer's draft has the same text as the shared copy, so the two tokens are equal.
        let shared = put_shared(&mut stack, "p", SIMPLE).await;
        let own = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(own.version, shared.version, "a token does not depend on the layer");
        delete(&mut stack, "p", &own.version).unwrap();

        // The retry finds the layer empty and the version before it matches, but the shared copy is still live.
        let err = delete(&mut stack, "p", &own.version).unwrap_err();
        match err {
            PageWriteError::NotHeld { holders, .. } => assert_eq!(holders, ["shared"]),
            other => panic!("{other:?}"),
        }
        assert_eq!(copies_of_layer(&stack, "shared", "p").copies.len(), 2);
    }

    #[tokio::test]
    async fn a_deleted_page_can_be_written_again_and_a_delete_needs_a_token() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        delete(&mut stack, "p", &v1.version).unwrap();

        let again = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(again.status, PutStatus::Written);
        assert_eq!(again.version, v1.version, "the same text makes the same token");
        assert_eq!(live_ids(&stack, "p").len(), 2);

        let err = delete(&mut stack, "p", "").unwrap_err();
        assert!(expect_invalid(err).contains("expected_version"));
        let err = delete(&mut stack, "C++", ABSENT_VERSION).unwrap_err();
        assert!(expect_invalid(err).contains("wiki:page:C++"));
    }

    #[tokio::test]
    async fn a_delete_leaves_the_pages_around_it_alone() {
        let mut stack = stack();
        let one = put(&mut stack, "one", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let two = put(&mut stack, "two", "# A\n\nTwo.\n", ABSENT_VERSION).await.unwrap();

        delete(&mut stack, "one", &one.version).unwrap();

        assert_eq!(token_of_page(&stack, "two"), two.version);
        assert_eq!(live_ids(&stack, "two"), ["wiki:page:two:a"]);
    }

    // ── Rename ──────────────────────────────────────────────────────

    fn scan_settings(allowlist: &Allowlist, policy: SecretScanPolicy) -> ScanSettings<'_> {
        ScanSettings {
            allowlist,
            policy,
            context_chars: 32,
        }
    }

    /// Plans, rescans under `policy` and commits a rename, as the handler does.
    async fn rename_with_policy(
        stack: &mut LayerStack,
        old: &str,
        new: &str,
        expected: &str,
        policy: SecretScanPolicy,
    ) -> Result<PageRenameOutcome, PageWriteError> {
        let allowlist = Allowlist::empty();
        let mut sections = plan_page_rename(&target(stack), old, new)?;
        rescan_moved_sections("page", &mut sections, &scan_settings(&allowlist, policy)).await?;
        commit_page_rename(&mut commit_target(stack), &visible(), old, new, expected, &sections)
    }

    /// Plans, rescans under `policy` and commits a restore, as the handler does.
    async fn restore_with_policy(
        stack: &mut LayerStack,
        slug: &str,
        to_version: &str,
        expected: &str,
        policy: SecretScanPolicy,
    ) -> Result<PagePutOutcome, PageWriteError> {
        let allowlist = Allowlist::empty();
        let mut sections = plan_page_restore(&target(stack), slug, to_version)?;
        rescan_moved_sections("page", &mut sections, &scan_settings(&allowlist, policy)).await?;
        commit_page_restore(&mut commit_target(stack), slug, to_version, expected, &sections)
    }

    /// A rename under the reject policy. It runs on its own thread, since the tests that call it are async already.
    fn rename(
        stack: &mut LayerStack,
        old: &str,
        new: &str,
        expected: &str,
    ) -> Result<PageRenameOutcome, PageWriteError> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| futures_block(rename_with_policy(stack, old, new, expected, SecretScanPolicy::Reject)))
                .join()
                .unwrap()
        })
    }

    /// Prepares with the test embedder and commits.
    async fn put_embedded(
        stack: &mut LayerStack,
        slug: &str,
        markdown: &str,
        expected: &str,
        embedder: &TestEmbedder,
    ) -> PagePutOutcome {
        let page = prepare_with(slug, markdown, SecretScanPolicy::Reject, Some(embedder))
            .await
            .unwrap();
        commit_page_put(&mut commit_target(stack), expected, &page).unwrap()
    }

    /// `(ID, inserted_at, retired_at)` of every copy of the page, retired ones included.
    fn stamps(stack: &LayerStack, slug: &str) -> Vec<(String, Option<i64>, Option<i64>)> {
        let mut stamps: Vec<_> = copies_of(stack, slug)
            .copies
            .iter()
            .map(|c| (c.canonical_id.clone(), c.inserted_at, c.retired_at))
            .collect();
        stamps.sort();
        stamps
    }

    #[tokio::test]
    async fn a_rename_moves_every_section_unchanged_and_pins_each_edge_to_the_copy_it_retired() {
        let mut stack = stack();
        let embedder = TestEmbedder::default();
        let paragraph = words("word");
        let other = words("other");
        let markdown = format!("# Big\n\n{paragraph}\n\n{other}\n\n## Tail\n\nTail text.\n");
        let v1 = put_embedded(&mut stack, "old", &markdown, ABSENT_VERSION, &embedder).await;
        assert_eq!(live_ids(&stack, "old").len(), 3, "a split section and a tail");
        // An edit leaves an older retired copy of the tail's ID, which the edge must not pin.
        let edited = markdown.replace("Tail text.", "Tail text, edited.");
        let v2 = put_embedded(&mut stack, "old", &edited, &v1.version, &embedder).await;
        assert_eq!(copies_of(&stack, "old").copies.len(), 4);

        let before: BTreeMap<String, (String, Option<Value>)> = live_ids(&stack, "old")
            .into_iter()
            .map(|id| {
                let props = node_properties(&stack, &id);
                (
                    id.replacen("wiki:page:old:", "wiki:page:new:", 1),
                    (text_prop(&stack, &id, "body"), props.get("embedding").cloned()),
                )
            })
            .collect();
        let live_before: Vec<(String, i64)> = copies_of(&stack, "old")
            .live()
            .map(|c| (c.canonical_id.clone(), c.inserted_at.unwrap()))
            .collect();

        let outcome = rename(&mut stack, "old", "new", &v2.version).unwrap();

        assert_eq!(outcome.status, RenameStatus::Renamed);
        assert_eq!(outcome.old_page_key, "wiki:page:old");
        assert_eq!(outcome.page_key, "wiki:page:new");
        assert_eq!(outcome.layer_id, LAYER);
        assert_eq!(outcome.moved.len(), 3);
        let write_time = outcome.write_time.unwrap();
        assert!(write_time > v2.write_time.unwrap());
        // The same anchors and hash suffixes under the new slug, with the old bodies and vectors.
        assert_eq!(live_ids(&stack, "new"), before.keys().cloned().collect::<Vec<_>>());
        assert!(live_ids(&stack, "old").is_empty());
        for (id, (body, embedding)) in &before {
            assert_eq!(&text_prop(&stack, id, "body"), body, "{id}");
            let props = node_properties(&stack, id);
            assert!(embedding.is_some(), "{id} was embedded");
            assert_eq!(props.get("embedding"), embedding.as_ref(), "{id} is not embedded again");
            assert_eq!(props.get("embedding_config_id"), Some(&Value::Int64(7)));
            assert_eq!(text_prop(&stack, id, "source_page_id"), "new");
            assert_eq!(text_prop(&stack, id, "title"), "Big");
        }
        assert_eq!(*embedder.calls.lock().unwrap(), 2, "the rename embedded nothing");
        // The token is the token of the new page as it is stored.
        assert_eq!(outcome.version, token_of_page(&stack, "new"));
        assert_eq!(token_of_page(&stack, "old"), ABSENT_VERSION);

        // One write time stamps every insert, retire and edge of the call.
        assert!(
            copies_of(&stack, "new")
                .copies
                .iter()
                .all(|c| c.inserted_at == Some(write_time) && c.is_live())
        );
        for (id, inserted_at) in &live_before {
            let copy = copies_of(&stack, "old")
                .copies
                .into_iter()
                .find(|c| &c.canonical_id == id && c.inserted_at == Some(*inserted_at))
                .unwrap();
            assert_eq!(copy.retired_at, Some(write_time), "{id}");
        }
        // Each edge runs from the new section to the exact node the rename retired, never an older copy.
        let mut expected: Vec<_> = live_before
            .iter()
            .map(|(id, inserted_at)| {
                (
                    id.replacen("wiki:page:old:", "wiki:page:new:", 1),
                    write_time,
                    id.clone(),
                    *inserted_at,
                    Some(write_time),
                )
            })
            .collect();
        expected.sort();
        assert_eq!(supersedes_edges(&stack), expected);
        let tail = "wiki:page:old:big/tail";
        let tail_copies: Vec<_> = copies_of(&stack, "old")
            .copies
            .into_iter()
            .filter(|c| c.canonical_id == tail)
            .collect();
        assert_eq!(tail_copies.len(), 2, "the older retired copy exists and is not pinned");
        // The edge carries the method that wrote it.
        let methods = stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query("MATCH (a)-[r:SUPERSEDES]->(b) RETURN r.detection_method")
            .unwrap();
        assert!(
            methods
                .rows()
                .iter()
                .all(|row| row[0] == Value::String("page-rename".into()))
        );
    }

    #[tokio::test]
    async fn a_rename_follows_a_title_that_came_from_the_slug_and_keeps_any_other() {
        let mut stack = stack();
        // No frontmatter title and no H1: the title is the slug.
        let v = put(&mut stack, "old", "Plain text.\n", ABSENT_VERSION).await.unwrap();
        assert_eq!(v.title, "old");
        let renamed = rename(&mut stack, "old", "new", &v.version).unwrap();
        assert_eq!(renamed.title, "new");
        assert_eq!(text_prop(&stack, "wiki:page:new:_root", "title"), "new");

        // A frontmatter title that happens to equal the slug is the author's, and stays.
        let v = put(
            &mut stack,
            "same",
            "---\ntitle: same\n---\n\nPlain text.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        let renamed = rename(&mut stack, "same", "other", &v.version).unwrap();
        assert_eq!(renamed.title, "same");

        // A heading title is kept.
        let v = put(&mut stack, "headed", SIMPLE, ABSENT_VERSION).await.unwrap();
        let renamed = rename(&mut stack, "headed", "renamed", &v.version).unwrap();
        assert_eq!(renamed.title, "Guide");
    }

    #[tokio::test]
    async fn a_renamed_page_is_the_page_a_put_of_the_same_text_would_write() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let renamed = rename(&mut stack, "old", "new", &v1.version).unwrap();
        // The text under the new slug has the token the rename returned, so the next put is not a conflict.
        assert_eq!(renamed.version, prepare("new", SIMPLE).await.unwrap().token);
        let again = put(&mut stack, "new", SIMPLE, &renamed.version).await.unwrap();
        assert_eq!(again.status, PutStatus::Unchanged);
        let edited = put(&mut stack, "new", "# Guide\n\nIntro text, edited.\n", &renamed.version)
            .await
            .unwrap();
        assert_eq!(edited.status, PutStatus::Written);
    }

    #[tokio::test]
    async fn a_rename_is_refused_loudly_and_changes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let taken = put(&mut stack, "taken", "# Other\n\nOther text.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let snapshot = (stamps(&stack, "old"), stamps(&stack, "taken"));

        // The old slug has no live section: nothing to rename, and a typo is not silently accepted.
        let err = rename(&mut stack, "typo", "new", ABSENT_VERSION).unwrap_err();
        match &err {
            PageWriteError::NotHeld {
                action,
                page_key,
                holders,
                ..
            } => {
                assert_eq!(*action, "rename");
                assert_eq!(page_key, "wiki:page:typo");
                assert!(holders.is_empty());
            }
            other => panic!("{other:?}"),
        }
        assert!(err.message().contains("nothing to rename"), "{}", err.message());

        // The new slug already has a live section.
        let err = rename(&mut stack, "old", "taken", &v1.version).unwrap_err();
        match &err {
            PageWriteError::Occupied { page_key, layer_id } => {
                assert_eq!(page_key, "wiki:page:taken");
                assert_eq!(layer_id, LAYER);
            }
            other => panic!("{other:?}"),
        }
        assert!(err.message().contains("wiki:page:taken"), "{}", err.message());

        // A stale token is a conflict that names the current one. The token of another page is stale too.
        for stale in ["v1:stale", ABSENT_VERSION, &taken.version] {
            match rename(&mut stack, "old", "new", stale).unwrap_err() {
                PageWriteError::VersionMismatch {
                    page_key,
                    current,
                    expected,
                    ..
                } => {
                    assert_eq!(page_key, "wiki:page:old");
                    assert_eq!(current, v1.version);
                    assert_eq!(expected, stale);
                }
                other => panic!("{stale}: {other:?}"),
            }
        }

        // Both slugs must be normalized. The error names the page key as given.
        for (old, new, fragment) in [
            ("Old", "new", "wiki:page:Old"),
            ("old", "New Page", "wiki:page:New Page"),
            ("old", "n:ew", "wiki:page:n:ew"),
            ("old", "", "no slug"),
        ] {
            let message = expect_invalid(rename(&mut stack, old, new, &v1.version).unwrap_err());
            assert!(message.contains(fragment), "{old} -> {new}: {message}");
        }
        let message = expect_invalid(rename(&mut stack, "old", "old", &v1.version).unwrap_err());
        assert!(message.contains("itself"), "{message}");
        let message = expect_invalid(rename(&mut stack, "old", "new", "").unwrap_err());
        assert!(message.contains("expected_version"), "{message}");

        assert_eq!((stamps(&stack, "old"), stamps(&stack, "taken")), snapshot);
        assert!(copies_of(&stack, "new").copies.is_empty());
        assert!(supersedes_edges(&stack).is_empty());
    }

    #[tokio::test]
    async fn a_rename_never_reaches_a_copy_in_another_layer() {
        let mut stack = stack();
        // Only the shared layer holds the page. The writer's layer has nothing to rename.
        let shared = put_shared(&mut stack, "old", SIMPLE).await;
        let err = rename(&mut stack, "old", "new", &shared.version).unwrap_err();
        match &err {
            PageWriteError::NotHeld { holders, action, .. } => {
                assert_eq!(holders, &["shared".to_owned()]);
                assert_eq!(*action, "rename");
            }
            other => panic!("{other:?}"),
        }
        let message = err.message();
        assert!(
            message.contains("`shared`") && message.contains("acts on layer `alice`"),
            "{message}"
        );

        // When the writer's layer holds a copy too, the rename moves that copy only.
        let own = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        rename(&mut stack, "old", "new", &own.version).unwrap();
        assert!(
            copies_of_layer(&stack, "shared", "old")
                .copies
                .iter()
                .all(PageCopy::is_live)
        );
        assert!(copies_of_layer(&stack, "shared", "new").copies.is_empty());
    }

    #[tokio::test]
    async fn a_page_can_be_renamed_back() {
        let mut stack = stack();
        let v1 = put(&mut stack, "a", SIMPLE, ABSENT_VERSION).await.unwrap();
        let there = rename(&mut stack, "a", "b", &v1.version).unwrap();
        let back = rename(&mut stack, "b", "a", &there.version).unwrap();
        assert_eq!(back.status, RenameStatus::Renamed);
        assert_eq!(live_ids(&stack, "a").len(), 2);
        assert_eq!(back.version, v1.version, "the text and keys are what they were");
        // Four edges, each pinned to the copy its own rename retired.
        let edges = supersedes_edges(&stack);
        assert_eq!(edges.len(), 4);
        for (_, _, to, to_inserted_at, to_retired_at) in &edges {
            let copy = copies_of(&stack, if to.starts_with("wiki:page:a:") { "a" } else { "b" })
                .copies
                .into_iter()
                .find(|c| &c.canonical_id == to && Some(c.inserted_at.unwrap()) == Some(*to_inserted_at))
                .unwrap();
            assert_eq!(copy.retired_at, *to_retired_at);
        }
    }

    #[tokio::test]
    async fn a_retry_of_a_landed_rename_is_reported_as_applied_and_writes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let landed = rename(&mut stack, "old", "new", &v1.version).unwrap();
        let before = (stamps(&stack, "old"), stamps(&stack, "new"), supersedes_edges(&stack));

        let retry = rename(&mut stack, "old", "new", &v1.version).unwrap();

        assert_eq!(retry.status, RenameStatus::AlreadyApplied);
        assert_eq!(retry.page_key, "wiki:page:new");
        assert_eq!(retry.version, landed.version);
        assert_eq!(retry.write_time, None);
        assert_eq!(retry.moved, landed.moved);
        assert_eq!(
            (stamps(&stack, "old"), stamps(&stack, "new"), supersedes_edges(&stack)),
            before
        );
    }

    #[tokio::test]
    async fn a_retry_of_a_rename_is_refused_unless_every_condition_holds() {
        // The new page was edited after the rename: it is no longer what the request would produce.
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let landed = rename(&mut stack, "old", "new", &v1.version).unwrap();
        put(&mut stack, "new", "# Guide\n\nIntro, edited.\n", &landed.version)
            .await
            .unwrap();
        let err = rename(&mut stack, "old", "new", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");

        // The token is not the one the old page had before the rename.
        let mut stack = self::stack();
        let v1 = put(&mut stack, "old", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "old", "# A\n\nTwo.\n", &v1.version).await.unwrap();
        rename(&mut stack, "old", "new", &v2.version).unwrap();
        let err = rename(&mut stack, "old", "new", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");
        let err = rename(&mut stack, "old", "new", ABSENT_VERSION).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");
        assert_eq!(
            rename(&mut stack, "old", "new", &v2.version).unwrap().status,
            RenameStatus::AlreadyApplied
        );

        // The new page holds the text by a put, and the old page was deleted: no lineage edge links them.
        let mut stack = self::stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        delete(&mut stack, "old", &v1.version).unwrap();
        put(&mut stack, "new", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert!(supersedes_edges(&stack).is_empty());
        let err = rename(&mut stack, "old", "new", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::NotHeld { .. }), "{err:?}");

        // Another visible layer holds a live version of the old slug.
        let mut stack = self::stack();
        let shared = put_shared(&mut stack, "old", SIMPLE).await;
        let own = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(own.version, shared.version, "a token does not depend on the layer");
        rename(&mut stack, "old", "new", &own.version).unwrap();
        let err = rename(&mut stack, "old", "new", &own.version).unwrap_err();
        match err {
            PageWriteError::NotHeld { holders, .. } => assert_eq!(holders, ["shared"]),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_rename_whose_section_ids_would_pass_the_length_cap_is_refused() {
        let mut stack = stack();
        let heading = "x".repeat(DOC_CANONICAL_ID_BYTE_CAP - 40);
        let v1 = put(&mut stack, "a", &format!("# {heading}\n\nText.\n"), ABSENT_VERSION)
            .await
            .unwrap();
        let long = "b".repeat(100);
        let message = expect_invalid(rename(&mut stack, "a", &long, &v1.version).unwrap_err());
        assert!(
            message.contains("byte") && message.contains("shorter slug"),
            "{message}"
        );
        assert_eq!(live_ids(&stack, "a").len(), 1);
    }

    #[tokio::test]
    async fn a_binding_decree_on_a_new_section_refuses_the_whole_rename() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let mut props = HashMap::new();
        props.insert(
            "canonical_id".to_owned(),
            Value::String("wiki:page:new:guide/setup".into()),
        );
        props.insert("body".to_owned(), Value::String("decreed".into()));
        props.insert(
            "_decree_strength".to_owned(),
            Value::String(DecreeStrength::Binding.as_str().into()),
        );
        stack.get_layer("shared").unwrap().insert_node("Memory", props).unwrap();

        let err = rename(&mut stack, "old", "new", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::DecreeBlocked(_)), "{err:?}");
        assert_eq!(token_of_page(&stack, "old"), v1.version, "the old page is as it was");
        assert!(copies_of(&stack, "new").copies.is_empty());
    }

    // ── Restore ─────────────────────────────────────────────────────

    fn restore(
        stack: &mut LayerStack,
        slug: &str,
        to_version: &str,
        expected: &str,
    ) -> Result<PagePutOutcome, PageWriteError> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    futures_block(restore_with_policy(
                        stack,
                        slug,
                        to_version,
                        expected,
                        SecretScanPolicy::Reject,
                    ))
                })
                .join()
                .unwrap()
        })
    }

    #[tokio::test]
    async fn a_restore_writes_a_past_version_as_one_new_write_and_never_unretires_a_node() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let intro_body = text_prop(&stack, "wiki:page:p:guide", "body");
        // The second version edits one section and drops the other.
        let v2 = put(&mut stack, "p", "# Guide\n\nIntro, edited.\n", &v1.version)
            .await
            .unwrap();
        let before = stamps(&stack, "p");

        let outcome = restore(&mut stack, "p", &v1.version, &v2.version).unwrap();

        assert_eq!(outcome.status, PutStatus::Written);
        assert_eq!(
            outcome.version, v1.version,
            "the restored text makes the version it was"
        );
        assert_eq!(token_of_page(&stack, "p"), v1.version);
        assert_eq!(outcome.updated, ["wiki:page:p:guide"]);
        assert_eq!(outcome.created, ["wiki:page:p:guide/setup"]);
        assert!(outcome.retired.is_empty());
        let write_time = outcome.write_time.unwrap();
        assert!(write_time > v2.write_time.unwrap());
        assert_eq!(text_prop(&stack, "wiki:page:p:guide", "body"), intro_body);

        // Every copy that was retired before keeps its own retire time. New copies were added beside them.
        let after = stamps(&stack, "p");
        for (id, inserted_at, retired_at) in &before {
            if retired_at.is_some() {
                assert!(
                    after.contains(&(id.clone(), *inserted_at, *retired_at)),
                    "{id} was changed: {after:?}"
                );
            }
        }
        // The copy the restore replaced is retired at the restore's write time. Every new copy starts there.
        assert_eq!(after.len(), before.len() + 2);
        let fresh: Vec<_> = after.iter().filter(|(_, ins, _)| *ins == Some(write_time)).collect();
        assert_eq!(fresh.len(), 2);
        assert!(fresh.iter().all(|(_, _, retired)| retired.is_none()));
        let replaced = after
            .iter()
            .find(|(id, ins, _)| id == "wiki:page:p:guide" && *ins == v2.write_time)
            .unwrap();
        assert_eq!(replaced.2, Some(write_time));
    }

    #[tokio::test]
    async fn a_restore_reaches_a_version_from_before_a_section_was_dropped_and_put_again() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n\n# B\n\nTwo.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nOne.\n", &v1.version).await.unwrap();
        let v3 = put(
            &mut stack,
            "p",
            "# A\n\nOne.\n\n# B\n\nTwo, again, differently.\n",
            &v2.version,
        )
        .await
        .unwrap();
        assert_eq!(copies_of(&stack, "p").copies.len(), 3, "b has two copies, a one");

        let outcome = restore(&mut stack, "p", &v1.version, &v3.version).unwrap();

        assert_eq!(outcome.version, v1.version);
        assert_eq!(outcome.updated, ["wiki:page:p:b"]);
        assert_eq!(outcome.unchanged, ["wiki:page:p:a"]);
        assert!(text_prop(&stack, "wiki:page:p:b", "body").contains("Two."));
        // `b` now has three copies. The first and the second keep the retire times they had.
        let b: Vec<_> = stamps(&stack, "p")
            .into_iter()
            .filter(|(id, _, _)| id == "wiki:page:p:b")
            .collect();
        assert_eq!(b.len(), 3);
        assert_eq!(b.iter().filter(|(_, _, retired)| retired.is_none()).count(), 1);
        // The version between them is reachable too: it holds `a` alone.
        let back = restore(&mut stack, "p", &v2.version, &v1.version).unwrap();
        assert_eq!(back.version, v2.version);
        assert_eq!(live_ids(&stack, "p"), ["wiki:page:p:a"]);
        assert_eq!(back.retired, ["wiki:page:p:b"]);
    }

    #[tokio::test]
    async fn a_restore_after_a_delete_expects_the_absent_version() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        delete(&mut stack, "p", &v1.version).unwrap();
        assert_eq!(token_of_page(&stack, "p"), ABSENT_VERSION);

        // The token of the deleted page is `absent`, not the version before the delete.
        match restore(&mut stack, "p", &v1.version, &v1.version).unwrap_err() {
            PageWriteError::VersionMismatch { current, expected, .. } => {
                assert_eq!(current, ABSENT_VERSION);
                assert_eq!(expected, v1.version);
            }
            other => panic!("{other:?}"),
        }
        assert!(live_ids(&stack, "p").is_empty());

        let outcome = restore(&mut stack, "p", &v1.version, ABSENT_VERSION).unwrap();
        assert_eq!(outcome.status, PutStatus::Written);
        assert_eq!(outcome.created.len(), 2);
        assert_eq!(outcome.version, v1.version);
        assert_eq!(live_ids(&stack, "p").len(), 2);
        // The nodes the delete retired are still retired. The restore inserted new ones.
        assert_eq!(copies_of(&stack, "p").copies.len(), 4);
    }

    #[tokio::test]
    async fn a_restore_keeps_the_stored_bodies_keys_and_vectors() {
        let mut stack = stack();
        let embedder = TestEmbedder::default();
        let secret_text =
            format!("---\ntitle: Kept\ntags: [a, b]\n---\n\n# Guide\n\nIntro text.\n\n## Setup\n\nKey {SECRET}.\n");
        let page = prepare_with("p", &secret_text, SecretScanPolicy::Redact, Some(&embedder))
            .await
            .unwrap();
        let v1 = commit_page_put(&mut commit_target(&mut stack), ABSENT_VERSION, &page).unwrap();
        let original: BTreeMap<String, HashMap<String, Value>> = live_ids(&stack, "p")
            .into_iter()
            .map(|id| {
                let props = node_properties(&stack, &id);
                (id, props)
            })
            .collect();
        assert!(original["wiki:page:p:guide/setup"].contains_key("secret_scan_action"));
        let v2 = put_embedded(&mut stack, "p", "# Guide\n\nOther.\n", &v1.version, &embedder).await;
        assert_eq!(*embedder.calls.lock().unwrap(), 2);

        // The page was written under the redact policy, and the policy has not changed, so its hits stand.
        let outcome = restore_with_policy(&mut stack, "p", &v1.version, &v2.version, SecretScanPolicy::Redact)
            .await
            .unwrap();

        assert_eq!(*embedder.calls.lock().unwrap(), 2, "a restore embeds nothing");
        assert_eq!(outcome.version, v1.version);
        for (id, was) in &original {
            let now = node_properties(&stack, id);
            for key in [
                "body",
                "embedding",
                "embedding_config_id",
                PAGE_FRONTMATTER_KEY,
                "frontmatter.title",
                "frontmatter.tags",
                "title",
                "cites",
                "heading_path",
                "section_anchor",
                "secret_scan_action",
                "secret_scan_hits_json",
            ] {
                assert_eq!(now.get(key), was.get(key), "{id}.{key}");
            }
        }
        assert!(!text_prop(&stack, "wiki:page:p:guide/setup", "body").contains(SECRET));
    }

    #[tokio::test]
    async fn an_unknown_version_is_refused_loudly_and_lists_the_versions_the_layer_held() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nTwo.\n", &v1.version).await.unwrap();
        let before = stamps(&stack, "p");

        let message = expect_invalid(restore(&mut stack, "p", "v1:never-held", &v2.version).unwrap_err());
        assert!(
            message.contains("wiki:page:p") && message.contains("v1:never-held"),
            "{message}"
        );
        assert!(
            message.contains(&v1.version) && message.contains(&v2.version),
            "{message}"
        );
        assert!(
            message.find(&v2.version).unwrap() < message.find(&v1.version).unwrap(),
            "newest first: {message}"
        );

        // The version of another page is not a version of this one.
        let other = put(&mut stack, "q", "# A\n\nOther.\n", ABSENT_VERSION).await.unwrap();
        let message = expect_invalid(restore(&mut stack, "p", &other.version, &v2.version).unwrap_err());
        assert!(message.contains("no past version"), "{message}");

        // `absent` is a delete, an empty version is a missing argument, and a page the layer never held has no history.
        let message = expect_invalid(restore(&mut stack, "p", ABSENT_VERSION, &v2.version).unwrap_err());
        assert!(message.contains("delete"), "{message}");
        let message = expect_invalid(restore(&mut stack, "p", "", &v2.version).unwrap_err());
        assert!(message.contains("to_version"), "{message}");
        let message = expect_invalid(restore(&mut stack, "p", &v1.version, "").unwrap_err());
        assert!(message.contains("expected_version"), "{message}");
        let message = expect_invalid(restore(&mut stack, "never", &v1.version, ABSENT_VERSION).unwrap_err());
        assert!(message.contains("held no version"), "{message}");
        let message = expect_invalid(restore(&mut stack, "C++", &v1.version, &v2.version).unwrap_err());
        assert!(message.contains("wiki:page:C++"), "{message}");

        assert_eq!(stamps(&stack, "p"), before, "no refusal wrote anything");
    }

    #[tokio::test]
    async fn a_restore_with_a_stale_token_is_a_conflict_that_names_the_current_one() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nTwo.\n", &v1.version).await.unwrap();
        let v3 = put(&mut stack, "p", "# A\n\nThree.\n", &v2.version).await.unwrap();
        match restore(&mut stack, "p", &v1.version, &v1.version).unwrap_err() {
            PageWriteError::VersionMismatch { current, expected, .. } => {
                assert_eq!(current, v3.version);
                assert_eq!(expected, v1.version);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(token_of_page(&stack, "p"), v3.version);
    }

    #[tokio::test]
    async fn a_retry_of_a_landed_restore_is_reported_as_applied_and_writes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nTwo.\n", &v1.version).await.unwrap();
        let landed = restore(&mut stack, "p", &v1.version, &v2.version).unwrap();
        assert_eq!(landed.status, PutStatus::Written);
        let before = stamps(&stack, "p");

        let retry = restore(&mut stack, "p", &v1.version, &v2.version).unwrap();

        assert_eq!(retry.status, PutStatus::AlreadyApplied);
        assert_eq!(retry.version, landed.version);
        assert_eq!(retry.write_time, None);
        assert_eq!(stamps(&stack, "p"), before);
        // A restore to another version from a token that is not the one before the current is a conflict.
        let err = restore(&mut stack, "p", &v2.version, "v1:stale").unwrap_err();
        assert!(matches!(err, PageWriteError::VersionMismatch { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_restore_to_the_version_the_layer_holds_changes_nothing() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let before = stamps(&stack, "p");
        let outcome = restore(&mut stack, "p", &v1.version, &v1.version).unwrap();
        assert_eq!(outcome.status, PutStatus::Unchanged);
        assert_eq!(outcome.write_time, None);
        assert_eq!(outcome.version, v1.version);
        assert_eq!(stamps(&stack, "p"), before);
    }

    #[tokio::test]
    async fn a_restore_stamps_one_write_time_and_writes_lineage_for_what_it_replaced() {
        let mut stack = stack();
        let v1 = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## B\n\nThe old second section.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();
        // The second version re-anchors the second section, so the restore drops the new anchor again.
        let v2 = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## C\n\nThe renamed second section.\n",
            &v1.version,
        )
        .await
        .unwrap();

        let outcome = restore(&mut stack, "p", &v1.version, &v2.version).unwrap();

        let write_time = outcome.write_time.unwrap();
        assert_eq!(outcome.created, ["wiki:page:p:intro/b"]);
        assert_eq!(outcome.retired, ["wiki:page:p:intro/c"]);
        let stamped: BTreeSet<Option<i64>> = copies_of(&stack, "p")
            .copies
            .iter()
            .filter(|c| c.inserted_at == Some(write_time) || c.retired_at == Some(write_time))
            .flat_map(|c| {
                [
                    c.inserted_at.filter(|t| *t == write_time),
                    c.retired_at.filter(|t| *t == write_time),
                ]
            })
            .collect();
        assert_eq!(stamped, BTreeSet::from([None, Some(write_time)]));
        // The edge runs from the section the restore created to the node it retired.
        let edges = supersedes_edges(&stack);
        assert!(
            edges.iter().any(|(from, from_inserted, to, _, to_retired)| {
                from == "wiki:page:p:intro/b"
                    && *from_inserted == write_time
                    && to == "wiki:page:p:intro/c"
                    && *to_retired == Some(write_time)
            }),
            "{edges:?}"
        );
    }

    // ── Rescan and carried keys ─────────────────────────────────────

    /// Writes a page whose one section holds a secret, under `policy`.
    async fn put_with_secret(stack: &mut LayerStack, slug: &str, policy: SecretScanPolicy) -> PagePutOutcome {
        let markdown = format!("# Guide\n\nKey {SECRET} here.\n");
        let page = prepare_with(slug, &markdown, policy, None).await.unwrap();
        commit_page_put(&mut commit_target(stack), ABSENT_VERSION, &page).unwrap()
    }

    fn scan_pair(stack: &LayerStack, id: &str) -> (Option<Value>, Option<Value>) {
        let props = node_properties(stack, id);
        (
            props.get("secret_scan_action").cloned(),
            props.get("secret_scan_hits_json").cloned(),
        )
    }

    #[tokio::test]
    async fn a_rename_rescans_stored_text_under_the_policy_in_force_now() {
        // A body flagged under the flag policy keeps its secret and its hits while the policy is still flag.
        let mut stack = stack();
        let v1 = put_with_secret(&mut stack, "old", SecretScanPolicy::Flag).await;
        let flagged = scan_pair(&stack, "wiki:page:old:guide");
        assert_eq!(flagged.0, Some(Value::String("flagged".into())));
        let renamed = rename_with_policy(&mut stack, "old", "new", &v1.version, SecretScanPolicy::Flag)
            .await
            .unwrap();
        assert_eq!(renamed.status, RenameStatus::Renamed);
        assert_eq!(scan_pair(&stack, "wiki:page:new:guide"), flagged);
        assert!(text_prop(&stack, "wiki:page:new:guide", "body").contains(SECRET));

        // The policy turned to reject. A put of this text is refused, and so is moving it.
        let mut stack = self::stack();
        let v1 = put_with_secret(&mut stack, "old", SecretScanPolicy::Flag).await;
        let err = rename_with_policy(&mut stack, "old", "new", &v1.version, SecretScanPolicy::Reject)
            .await
            .unwrap_err();
        let message = expect_invalid(err);
        assert!(
            message.contains("current secret scan policy") && !message.contains(SECRET),
            "{message}"
        );
        assert_eq!(token_of_page(&stack, "old"), v1.version, "nothing moved");
        assert!(copies_of(&stack, "new").copies.is_empty());

        // The policy turned to redact. Redacting rewrites the body, so the rename refuses and names the remedy.
        let err = rename_with_policy(&mut stack, "old", "new", &v1.version, SecretScanPolicy::Redact)
            .await
            .unwrap_err();
        let message = expect_invalid(err);
        assert!(message.contains("page_put") && message.contains("redacts"), "{message}");
        assert!(!message.contains(SECRET));
        assert!(copies_of(&stack, "new").copies.is_empty());
    }

    #[tokio::test]
    async fn a_rename_keeps_the_hits_of_a_redaction_while_the_policy_is_still_redact() {
        let mut stack = stack();
        let v1 = put_with_secret(&mut stack, "old", SecretScanPolicy::Redact).await;
        let redacted = scan_pair(&stack, "wiki:page:old:guide");
        assert_eq!(redacted.0, Some(Value::String("redacted".into())));
        rename_with_policy(&mut stack, "old", "new", &v1.version, SecretScanPolicy::Redact)
            .await
            .unwrap();
        assert_eq!(scan_pair(&stack, "wiki:page:new:guide"), redacted);
        assert!(!text_prop(&stack, "wiki:page:new:guide", "body").contains(SECRET));

        // Under another policy the stored action no longer matches, so the hits do not stand. The body is clean.
        let mut stack = self::stack();
        let v1 = put_with_secret(&mut stack, "old", SecretScanPolicy::Redact).await;
        rename_with_policy(&mut stack, "old", "new", &v1.version, SecretScanPolicy::Reject)
            .await
            .unwrap();
        assert_eq!(scan_pair(&stack, "wiki:page:new:guide"), (None, None));
    }

    #[tokio::test]
    async fn a_restore_rescans_stored_text_under_the_policy_in_force_now() {
        // Version one holds a flagged secret. Version two is clean.
        let mut stack = stack();
        let v1 = put_with_secret(&mut stack, "p", SecretScanPolicy::Flag).await;
        let flagged = scan_pair(&stack, "wiki:page:p:guide");
        let v2 = put(&mut stack, "p", "# Guide\n\nClean text.\n", &v1.version)
            .await
            .unwrap();

        // Under reject, a put of the stored text is refused, and so is the restore.
        let err = restore_with_policy(&mut stack, "p", &v1.version, &v2.version, SecretScanPolicy::Reject)
            .await
            .unwrap_err();
        let message = expect_invalid(err);
        assert!(
            message.contains("current secret scan policy") && !message.contains(SECRET),
            "{message}"
        );
        assert_eq!(token_of_page(&stack, "p"), v2.version, "nothing was written");

        // Under redact, the rewrite is the put's job.
        let err = restore_with_policy(&mut stack, "p", &v1.version, &v2.version, SecretScanPolicy::Redact)
            .await
            .unwrap_err();
        assert!(expect_invalid(err).contains("page_put"));
        assert_eq!(token_of_page(&stack, "p"), v2.version);

        // Under flag, the stored action matches and the hits stand.
        restore_with_policy(&mut stack, "p", &v1.version, &v2.version, SecretScanPolicy::Flag)
            .await
            .unwrap();
        assert_eq!(scan_pair(&stack, "wiki:page:p:guide"), flagged);
        assert!(text_prop(&stack, "wiki:page:p:guide", "body").contains(SECRET));
    }

    #[tokio::test]
    async fn a_restore_keeps_a_redactions_hits_under_redact_and_rescans_the_metadata_always() {
        let mut stack = stack();
        let v1 = put_with_secret(&mut stack, "p", SecretScanPolicy::Redact).await;
        let redacted = scan_pair(&stack, "wiki:page:p:guide");
        let v2 = put(&mut stack, "p", "# Guide\n\nClean text.\n", &v1.version)
            .await
            .unwrap();
        restore_with_policy(&mut stack, "p", &v1.version, &v2.version, SecretScanPolicy::Redact)
            .await
            .unwrap();
        assert_eq!(scan_pair(&stack, "wiki:page:p:guide"), redacted);

        // A stored caller key that now holds a secret is found though the body is clean. The test plants it directly.
        let mut stack = self::stack();
        let v1 = put(&mut stack, "p", "# Guide\n\nClean text.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let v2 = put(&mut stack, "p", "# Guide\n\nOther text.\n", &v1.version)
            .await
            .unwrap();
        let mut params = HashMap::new();
        params.insert("v".to_owned(), Value::String(format!("key {SECRET}").into()));
        stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query_with_params(
                "MATCH (n {canonical_id: 'wiki:page:p:guide'}) WHERE n.retired_at IS NOT NULL SET n.note = $v",
                params,
            )
            .unwrap();
        // The planted key is part of the stored version, so the version token moved with it.
        let planted = previous_token(&page_versions(&copies_of(&stack, "p").copies));
        assert_ne!(planted, v1.version);
        let err = restore_with_policy(&mut stack, "p", &planted, &v2.version, SecretScanPolicy::Reject)
            .await
            .unwrap_err();
        assert!(expect_invalid(err).contains("secret"), "the metadata is scanned too");
    }

    /// Sets a property on the live copy of a section.
    fn set_live(stack: &LayerStack, id: &str, key: &str, value: Value) {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(id.into()));
        params.insert("v".to_owned(), value);
        stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query_with_params(
                &format!("MATCH (n {{canonical_id: $cid}}) WHERE n.retired_at IS NULL SET n.{key} = $v"),
                params,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn a_live_section_an_older_server_saved_without_a_stamp_is_refused_with_a_remedy() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        // An older replica rewrote the section, and its copy has no `inserted_at`. The stamp is not part of the token.
        set_live(
            &stack,
            "wiki:page:old:guide/setup",
            "inserted_at",
            Value::String("legacy".into()),
        );
        let snapshot = stamps(&stack, "old");

        // A put that drops the section would retire it, and a rename would pin it with an edge.
        let err = put(&mut stack, "old", "# Guide\n\nIntro text.\n", &v1.version)
            .await
            .unwrap_err();
        assert!(matches!(err, PageWriteError::Unstamped { .. }), "{err:?}");
        let message = err.message();
        assert!(message.contains("wiki:page:old:guide/setup"), "{message}");
        assert!(message.contains("rollout"), "{message}");
        let err = rename(&mut stack, "old", "new", &v1.version).unwrap_err();
        assert!(matches!(err, PageWriteError::Unstamped { .. }), "{err:?}");
        assert!(err.message().contains("pinned by a lineage edge"), "{}", err.message());

        assert_eq!(stamps(&stack, "old"), snapshot);
        assert!(copies_of(&stack, "new").copies.is_empty());
    }

    #[tokio::test]
    async fn a_rename_carries_the_server_written_keys_of_the_node_it_moves() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        set_live(&stack, "wiki:page:old:guide", "created_at", Value::Int64(1000));
        set_live(
            &stack,
            "wiki:page:old:guide",
            "_provenance_origin_layer",
            Value::String("source".into()),
        );
        set_live(
            &stack,
            "wiki:page:old:guide",
            "_future_key",
            Value::String("kept".into()),
        );

        let renamed = rename(&mut stack, "old", "new", &v1.version).unwrap();

        let moved = node_properties(&stack, "wiki:page:new:guide");
        assert_eq!(moved.get("created_at"), Some(&Value::Int64(1000)));
        assert_eq!(
            moved.get("_provenance_origin_layer"),
            Some(&Value::String("source".into()))
        );
        assert_eq!(moved.get("_future_key"), Some(&Value::String("kept".into())));
        // The other section had none of them, and gets only the stamps of a new node.
        let other = node_properties(&stack, "wiki:page:new:guide/setup");
        assert!(!other.contains_key("_provenance_origin_layer"));
        // The stamps of the old copy are not carried.
        let new_copy = &copies_of(&stack, "new").copies[0];
        assert_eq!(new_copy.inserted_at, renamed.write_time);
        assert_eq!(new_copy.retired_at, None);
    }

    #[tokio::test]
    async fn a_restore_carries_the_server_written_keys_of_the_chosen_versions_copy() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        set_live(&stack, "wiki:page:p:guide", "created_at", Value::Int64(1000));
        set_live(
            &stack,
            "wiki:page:p:guide",
            "_provenance_origin_layer",
            Value::String("v1".into()),
        );
        let v2 = put(&mut stack, "p", "# Guide\n\nIntro, edited.\n", &v1.version)
            .await
            .unwrap();
        // The edit carried the keys onto the live copy. The live copy now says something else.
        set_live(
            &stack,
            "wiki:page:p:guide",
            "_provenance_origin_layer",
            Value::String("live".into()),
        );

        restore(&mut stack, "p", &v1.version, &v2.version).unwrap();

        let restored = node_properties(&stack, "wiki:page:p:guide");
        assert_eq!(restored.get("created_at"), Some(&Value::Int64(1000)));
        assert_eq!(
            restored.get("_provenance_origin_layer"),
            Some(&Value::String("v1".into())),
            "from the chosen version's copy, not the live one"
        );
    }

    #[tokio::test]
    async fn a_blank_frontmatter_title_is_no_title_when_a_page_is_renamed() {
        let mut stack = stack();
        for (slug, front) in [("blank", "title: \"\""), ("spaces", "title: \"   \"")] {
            let v = put(
                &mut stack,
                slug,
                &format!("---\n{front}\n---\n\nPlain text.\n"),
                ABSENT_VERSION,
            )
            .await
            .unwrap();
            assert_eq!(v.title, slug, "a blank title falls back to the slug");
            // The typed key is stored, and blank.
            assert!(matches!(
                node_properties(&stack, &format!("wiki:page:{slug}:_root")).get("frontmatter.title"),
                Some(Value::String(s)) if s.trim().is_empty()
            ));
            let new = format!("{slug}-moved");
            let renamed = rename(&mut stack, slug, &new, &v.version).unwrap();
            assert_eq!(renamed.title, new, "{slug}");
            assert_eq!(text_prop(&stack, &format!("wiki:page:{new}:_root"), "title"), new);
        }
    }

    // ── Publish ─────────────────────────────────────────────────────

    const PUBLISHER: &str = "publisher";

    fn shared_target(stack: &LayerStack) -> PageWriteTarget<'_> {
        PageWriteTarget {
            stack,
            layer_id: "shared",
            actor: PUBLISHER,
        }
    }

    /// Plans, rescans under `policy` and commits a publish from the writer's layer into `to`, as the handler does.
    async fn publish_with_policy(
        stack: &mut LayerStack,
        slug: &str,
        to: &str,
        expected: &str,
        expected_source: &str,
        policy: SecretScanPolicy,
    ) -> Result<PagePutOutcome, PageWriteError> {
        publish_from(stack, LAYER, slug, to, expected, expected_source, policy).await
    }

    async fn publish_from(
        stack: &mut LayerStack,
        from: &str,
        slug: &str,
        to: &str,
        expected: &str,
        expected_source: &str,
        policy: SecretScanPolicy,
    ) -> Result<PagePutOutcome, PageWriteError> {
        let allowlist = Allowlist::empty();
        let visible = visible();
        let to_target = PageWriteTarget {
            stack,
            layer_id: to,
            actor: PUBLISHER,
        };
        let source = PublishSource {
            layer_id: from,
            visible: &visible,
        };
        let mut sections = plan_page_publish(&to_target, &source, slug)?;
        rescan_moved_sections("page", &mut sections, &scan_settings(&allowlist, policy)).await?;
        commit_page_publish(
            &mut PageWriteCommitTarget {
                stack,
                layer_id: to,
                actor: PUBLISHER,
            },
            &PublishRequest {
                slug,
                source,
                expected_version: expected,
                expected_source_version: expected_source,
            },
            &sections,
        )
    }

    async fn publish(
        stack: &mut LayerStack,
        slug: &str,
        expected: &str,
        expected_source: &str,
    ) -> Result<PagePutOutcome, PageWriteError> {
        publish_with_policy(
            stack,
            slug,
            "shared",
            expected,
            expected_source,
            SecretScanPolicy::Reject,
        )
        .await
    }

    fn shared_props(stack: &LayerStack, id: &str) -> HashMap<String, Value> {
        stack
            .get_layer("shared")
            .unwrap()
            .export_subgraph(id)
            .unwrap()
            .properties
    }

    fn shared_token(stack: &LayerStack, slug: &str) -> String {
        layer_page_token(stack.get_layer("shared").unwrap(), &format!("wiki:page:{slug}")).unwrap()
    }

    #[tokio::test]
    async fn a_first_publish_copies_every_section_and_leaves_the_source_alone() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let source_stamps = stamps(&stack, "p");

        let outcome = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap();

        assert_eq!(outcome.status, PutStatus::Written);
        assert_eq!(outcome.layer_id, "shared");
        assert_eq!(outcome.created.len(), 2);
        assert!(outcome.retired.is_empty());
        // The copy has the source's text and keys, so it has the source's token.
        assert_eq!(outcome.version, v1.version);
        assert_eq!(shared_token(&stack, "p"), v1.version);
        // The source is untouched.
        assert_eq!(token_of_page(&stack, "p"), v1.version);
        assert_eq!(stamps(&stack, "p"), source_stamps);
        assert!(!node_properties(&stack, "wiki:page:p:guide").contains_key("_provenance_published_by"));
        // One write time stamps the copies.
        let copies = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p").unwrap();
        let stamped: BTreeSet<Option<i64>> = copies.copies.iter().map(|c| c.inserted_at).collect();
        assert_eq!(stamped, BTreeSet::from([outcome.write_time]));
    }

    #[tokio::test]
    async fn a_published_copy_records_who_published_it_from_which_layer_and_when() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let before = now_epoch_millis();
        publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap();

        for id in ["wiki:page:p:guide", "wiki:page:p:guide/setup"] {
            let props = shared_props(&stack, id);
            assert_eq!(
                props.get(PROVENANCE_PUBLISHED_BY),
                Some(&Value::String(PUBLISHER.into())),
                "{id}"
            );
            assert_eq!(
                props.get(PROVENANCE_PUBLISHED_FROM_LAYER),
                Some(&Value::String(LAYER.into())),
                "{id}"
            );
            assert!(
                matches!(props.get(PROVENANCE_PUBLISHED_AT), Some(Value::Int64(at)) if *at >= before),
                "{id}"
            );
            // The body, the keys and the vector are the source's.
            assert_eq!(
                props.get("body"),
                node_properties(&stack, id).get("body"),
                "{id}: the text is copied unchanged"
            );
        }
    }

    #[tokio::test]
    async fn a_published_copy_keeps_its_origin_through_a_later_rename_and_put_on_the_target() {
        let mut stack = stack();
        let v1 = put(&mut stack, "old", SIMPLE, ABSENT_VERSION).await.unwrap();
        let published = publish(&mut stack, "old", ABSENT_VERSION, &v1.version).await.unwrap();
        let origin = shared_props(&stack, "wiki:page:old:guide");

        // A put on the target carries the origin keys of the node it replaces.
        let page = prepare("old", "# Guide\n\nIntro, edited.\n\n## Setup\n\nSetup text.\n")
            .await
            .unwrap();
        let edited = commit_page_put(&mut shared_commit_target(&mut stack), &published.version, &page).unwrap();
        let after_put = shared_props(&stack, "wiki:page:old:guide");
        for key in [
            PROVENANCE_PUBLISHED_BY,
            PROVENANCE_PUBLISHED_FROM_LAYER,
            PROVENANCE_PUBLISHED_AT,
        ] {
            assert_eq!(after_put.get(key), origin.get(key), "{key} survives a put");
        }

        // A rename on the target carries them to the new ID.
        let allowlist = Allowlist::empty();
        let to_target = shared_target(&stack);
        let mut sections = plan_page_rename(&to_target, "old", "new").unwrap();
        rescan_moved_sections(
            "page",
            &mut sections,
            &scan_settings(&allowlist, SecretScanPolicy::Reject),
        )
        .await
        .unwrap();
        commit_page_rename(
            &mut shared_commit_target(&mut stack),
            &visible(),
            "old",
            "new",
            &edited.version,
            &sections,
        )
        .unwrap();
        let moved = shared_props(&stack, "wiki:page:new:guide");
        for key in [
            PROVENANCE_PUBLISHED_BY,
            PROVENANCE_PUBLISHED_FROM_LAYER,
            PROVENANCE_PUBLISHED_AT,
        ] {
            assert_eq!(moved.get(key), origin.get(key), "{key} survives a rename");
        }
    }

    #[tokio::test]
    async fn a_stale_target_token_is_refused_naming_the_current_one() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        // A newer shared version exists. A draft that expects no page there must not overwrite it.
        let newer = put_shared(&mut stack, "p", "# Guide\n\nCurated text.\n").await;

        let err = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap_err();

        match &err {
            PageWriteError::VersionMismatch {
                layer_id,
                expected,
                current,
                ..
            } => {
                assert_eq!(layer_id, "shared");
                assert_eq!(expected, ABSENT_VERSION);
                assert_eq!(current, &newer.version);
            }
            other => panic!("{other:?}"),
        }
        assert!(err.message().contains(&newer.version));
        assert_eq!(shared_token(&stack, "p"), newer.version, "nothing was written");
    }

    #[tokio::test]
    async fn a_stale_source_token_is_refused_so_only_reviewed_text_ships() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        // Another session of the same principal edits the draft after it was read.
        let v2 = put(&mut stack, "p", "# Guide\n\nUnreviewed edit.\n", &v1.version)
            .await
            .unwrap();

        let err = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap_err();

        match &err {
            PageWriteError::VersionMismatch {
                layer_id,
                expected,
                current,
                ..
            } => {
                assert_eq!(layer_id, LAYER);
                assert_eq!(expected, &v1.version);
                assert_eq!(current, &v2.version);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(shared_token(&stack, "p"), ABSENT_VERSION, "nothing shipped");
    }

    #[tokio::test]
    async fn a_publish_with_no_token_is_refused() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let message = expect_invalid(publish(&mut stack, "p", "", &v1.version).await.unwrap_err());
        assert!(message.contains("expected_version"), "{message}");
        let message = expect_invalid(publish(&mut stack, "p", ABSENT_VERSION, "").await.unwrap_err());
        assert!(message.contains("expected_source_version"), "{message}");
        assert_eq!(shared_token(&stack, "p"), ABSENT_VERSION);
    }

    #[tokio::test]
    async fn a_retry_after_a_lost_reply_is_reported_as_already_applied() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let first = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap();
        let stamps_after = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p")
            .unwrap()
            .copies
            .len();

        let retry = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap();

        assert_eq!(retry.status, PutStatus::AlreadyApplied);
        assert_eq!(retry.version, first.version);
        assert_eq!(retry.write_time, None);
        let copies = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p").unwrap();
        assert_eq!(copies.copies.len(), stamps_after, "the retry wrote nothing");

        // A publish that expects some other version of the target is a conflict, not a retry.
        let err = publish(&mut stack, "p", "v1:other", &v1.version).await.unwrap_err();
        assert!(matches!(err, PageWriteError::VersionMismatch { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_retry_is_not_applied_once_the_source_changed() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap();
        put(&mut stack, "p", "# Guide\n\nEdited after.\n", &v1.version)
            .await
            .unwrap();

        let err = publish(&mut stack, "p", ABSENT_VERSION, &v1.version).await.unwrap_err();
        assert!(matches!(err, PageWriteError::VersionMismatch { ref layer_id, .. } if layer_id == LAYER));
    }

    #[tokio::test]
    async fn publishing_the_text_the_target_already_holds_writes_no_copy() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        // The curator wrote the very same text.
        let curated = put_shared(&mut stack, "p", SIMPLE).await;
        assert_eq!(curated.version, v1.version);
        let copies = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p")
            .unwrap()
            .copies
            .len();

        let outcome = publish(&mut stack, "p", &curated.version, &v1.version).await.unwrap();

        assert_eq!(outcome.status, PutStatus::Unchanged);
        let after = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p").unwrap();
        assert_eq!(
            after.copies.len(),
            copies,
            "the provenance alone does not rewrite a copy"
        );
        assert!(!shared_props(&stack, "wiki:page:p:guide").contains_key(PROVENANCE_PUBLISHED_BY));
    }

    #[tokio::test]
    async fn a_publish_retires_target_sections_the_source_lacks_and_links_the_lineage() {
        let mut stack = stack();
        let shared = {
            let page = prepare(
                "p",
                "# Intro\n\n## A\n\nKept section.\n\n## B\n\nThe old second section.\n\n## Gone\n\nRemoved entirely.\n",
            )
            .await
            .unwrap();
            commit_page_put(&mut shared_commit_target(&mut stack), ABSENT_VERSION, &page).unwrap()
        };
        let draft = put(
            &mut stack,
            "p",
            "# Intro\n\n## A\n\nKept section.\n\n## C\n\nThe renamed second section.\n",
            ABSENT_VERSION,
        )
        .await
        .unwrap();

        let outcome = publish(&mut stack, "p", &shared.version, &draft.version).await.unwrap();

        assert_eq!(outcome.created, ["wiki:page:p:intro/c"]);
        assert_eq!(
            outcome.retired.iter().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from(["wiki:page:p:intro/b".to_owned(), "wiki:page:p:intro/gone".to_owned()])
        );
        // The classifier links a section this call created to a section it retired. The kept section is no successor.
        assert!(
            outcome.superseded.contains(&Supersession {
                successor: "wiki:page:p:intro/c".into(),
                retired: "wiki:page:p:intro/b".into(),
                method: "anchor-stem",
            }),
            "{:?}",
            outcome.superseded
        );
        assert!(
            outcome.superseded.iter().all(|s| s.successor == "wiki:page:p:intro/c"),
            "{:?}",
            outcome.superseded
        );
        let shared_copies = load_page_copies(stack.get_layer("shared").unwrap(), "wiki:page:p").unwrap();
        let live: BTreeSet<&str> = shared_copies.live().map(|c| c.canonical_id.as_str()).collect();
        assert_eq!(live, BTreeSet::from(["wiki:page:p:intro/a", "wiki:page:p:intro/c"]));
        assert_eq!(shared_token(&stack, "p"), draft.version);
        // One write time, and the retire time of the dropped sections is that time.
        assert!(
            shared_copies
                .copies
                .iter()
                .filter(|c| c.retired_at.is_some() && c.canonical_id != "wiki:page:p:intro/a")
                .all(|c| c.retired_at == outcome.write_time)
        );
    }

    #[tokio::test]
    async fn a_publish_never_falls_back_to_a_different_source_or_an_empty_one() {
        let mut stack = stack();
        // Only the shared layer holds the page. The writer's layer, the default source, holds nothing.
        let curated = put_shared(&mut stack, "p", SIMPLE).await;
        let err = publish(&mut stack, "p", ABSENT_VERSION, &curated.version)
            .await
            .unwrap_err();
        match &err {
            PageWriteError::NotHeld {
                action,
                layer_id,
                holders,
                ..
            } => {
                assert_eq!(*action, "publish");
                assert_eq!(layer_id, LAYER);
                assert_eq!(holders, &["shared".to_owned()]);
            }
            other => panic!("{other:?}"),
        }
        assert!(err.message().contains("from_layer"), "{}", err.message());

        // The same layer on both sides is refused.
        let message = expect_invalid(
            publish_from(
                &mut stack,
                "shared",
                "p",
                "shared",
                &curated.version,
                &curated.version,
                SecretScanPolicy::Reject,
            )
            .await
            .unwrap_err(),
        );
        assert!(message.contains("into itself"), "{message}");
    }

    #[tokio::test]
    async fn a_shared_page_can_be_copied_into_the_writers_own_layer() {
        let mut stack = stack();
        let curated = put_shared(&mut stack, "p", SIMPLE).await;

        let outcome = publish_from(
            &mut stack,
            "shared",
            "p",
            LAYER,
            ABSENT_VERSION,
            &curated.version,
            SecretScanPolicy::Reject,
        )
        .await
        .unwrap();

        assert_eq!(outcome.layer_id, LAYER);
        assert_eq!(outcome.created.len(), 2);
        assert_eq!(token_of_page(&stack, "p"), curated.version);
        assert_eq!(
            node_properties(&stack, "wiki:page:p:guide").get(PROVENANCE_PUBLISHED_FROM_LAYER),
            Some(&Value::String("shared".into()))
        );
        assert_eq!(
            shared_token(&stack, "p"),
            curated.version,
            "the shared page is untouched"
        );
    }

    #[tokio::test]
    async fn a_publish_runs_the_current_secret_policy_over_the_copied_text() {
        // A flagged body is copied only while the policy still flags.
        let mut stack = stack();
        let v1 = put_with_secret(&mut stack, "p", SecretScanPolicy::Flag).await;
        publish_with_policy(
            &mut stack,
            "p",
            "shared",
            ABSENT_VERSION,
            &v1.version,
            SecretScanPolicy::Flag,
        )
        .await
        .unwrap();
        assert!(
            shared_props(&stack, "wiki:page:p:guide")
                .get("body")
                .is_some_and(|body| matches!(body, Value::String(s) if s.contains(SECRET)))
        );

        let mut stack = self::stack();
        let v1 = put_with_secret(&mut stack, "p", SecretScanPolicy::Flag).await;
        let err = publish_with_policy(
            &mut stack,
            "p",
            "shared",
            ABSENT_VERSION,
            &v1.version,
            SecretScanPolicy::Reject,
        )
        .await
        .unwrap_err();
        let message = expect_invalid(err);
        assert!(
            message.contains("current secret scan policy") && !message.contains(SECRET),
            "{message}"
        );
        assert_eq!(shared_token(&stack, "p"), ABSENT_VERSION, "nothing was written");

        let err = publish_with_policy(
            &mut stack,
            "p",
            "shared",
            ABSENT_VERSION,
            &v1.version,
            SecretScanPolicy::Redact,
        )
        .await
        .unwrap_err();
        let message = expect_invalid(err);
        assert!(message.contains("page_put") && message.contains("redacts"), "{message}");
        assert_eq!(shared_token(&stack, "p"), ABSENT_VERSION);
    }

    #[tokio::test]
    async fn a_binding_decree_above_the_target_refuses_the_whole_publish() {
        let mut stack = stack();
        let curated = put_shared(&mut stack, "p", SIMPLE).await;
        // A binding decree on one section of the shared copy, which outranks the writer's layer.
        stack
            .get_layer("shared")
            .unwrap()
            .execute_query(&format!(
                "MATCH (n {{canonical_id: 'wiki:page:p:guide/setup'}}) SET n._decree_strength = '{}'",
                DecreeStrength::Binding.as_str()
            ))
            .unwrap();

        let err = publish_from(
            &mut stack,
            "shared",
            "p",
            LAYER,
            ABSENT_VERSION,
            &curated.version,
            SecretScanPolicy::Reject,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, PageWriteError::DecreeBlocked(_)), "{err:?}");
        assert_eq!(
            token_of_page(&stack, "p"),
            ABSENT_VERSION,
            "a refusal leaves no partial page"
        );
    }

    // ── Versions ────────────────────────────────────────────────────

    #[tokio::test]
    async fn versions_are_rebuilt_from_the_stamps_of_the_copies() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n\n# B\n\nTwo.\n", ABSENT_VERSION)
            .await
            .unwrap();
        let v2 = put(&mut stack, "p", "# A\n\nOne.\n", &v1.version).await.unwrap();
        let v3 = put(&mut stack, "p", "# A\n\nOne, edited.\n\n# B\n\nTwo.\n", &v2.version)
            .await
            .unwrap();
        let copies = copies_of(&stack, "p");
        let versions = page_versions(&copies.copies);
        let tokens: Vec<&str> = versions.iter().map(|v| v.token.as_str()).collect();
        assert_eq!(tokens, [v1.version.as_str(), v2.version.as_str(), v3.version.as_str()]);
        let times: Vec<i64> = versions.iter().map(|v| v.write_time).collect();
        assert_eq!(
            times,
            [v1.write_time.unwrap(), v2.write_time.unwrap(), v3.write_time.unwrap()]
        );
        assert_eq!(versions[0].members.len(), 2);
        assert_eq!(versions[1].members.len(), 1);
        assert_eq!(versions[2].members.len(), 2);
        assert_eq!(previous_token(&versions), v2.version);
        assert_eq!(copies.current_token(), v3.version);
    }

    #[test]
    fn a_page_with_no_copies_has_no_versions_and_an_absent_previous() {
        assert!(page_versions(&[]).is_empty());
        assert_eq!(previous_token(&[]), ABSENT_VERSION);
        assert_eq!(version_token(std::iter::empty()), ABSENT_VERSION);
    }

    #[tokio::test]
    async fn a_page_with_every_section_retired_is_absent_and_its_version_says_so() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        // Retire the page through the stack, as a delete would.
        let write_time = v1.write_time.unwrap() + 1;
        stack
            .remove_node_at(LAYER, "wiki:page:p:a", "tester", Some(write_time))
            .unwrap();
        let copies = copies_of(&stack, "p");
        assert_eq!(copies.current_token(), ABSENT_VERSION);
        let versions = page_versions(&copies.copies);
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[1].token, ABSENT_VERSION);
        assert!(versions[1].members.is_empty());
        // A put that expects the page absent writes it again.
        let again = put(&mut stack, "p", "# A\n\nOne.\n", ABSENT_VERSION).await.unwrap();
        assert_eq!(again.created, ["wiki:page:p:a"]);
    }

    // ── Decrees ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_binding_decree_fails_the_whole_call_before_anything_is_written() {
        let mut stack = stack();
        // A binding decree on one section ID, in a layer above the writer's.
        let mut props = HashMap::new();
        props.insert(
            "canonical_id".to_owned(),
            Value::String("wiki:page:p:guide/setup".into()),
        );
        props.insert("body".to_owned(), Value::String("decreed".into()));
        props.insert(
            "_decree_strength".to_owned(),
            Value::String(DecreeStrength::Binding.as_str().into()),
        );
        stack.get_layer("shared").unwrap().insert_node("Memory", props).unwrap();

        let err = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap_err();
        match &err {
            PageWriteError::DecreeBlocked(message) => {
                assert!(message.contains("wiki:page:p"), "{message}");
                assert!(message.contains("Nothing was written"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // The first section was not written either.
        assert!(copies_of(&stack, "p").copies.is_empty());
        assert_eq!(token_of_page(&stack, "p"), ABSENT_VERSION);
    }

    // ── Layers ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_write_reads_and_writes_the_target_layer_only() {
        let mut stack = stack();
        // The same slug in another layer is another page version.
        let mut theirs = PageWriteCommitTarget {
            stack: &mut stack,
            layer_id: "shared",
            actor: "tester",
        };
        let page = prepare("p", "# Shared\n\nShared text.\n").await.unwrap();
        commit_page_put(&mut theirs, ABSENT_VERSION, &page).unwrap();

        // The writer's layer does not hold the page, so a first put there expects it absent.
        let outcome = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        assert_eq!(outcome.layer_id, LAYER);
        // Nothing in the shared layer was retired.
        let shared = copies_of_layer(&stack, "shared", "p");
        assert!(shared.copies.iter().all(PageCopy::is_live));
        assert_eq!(shared.copies.len(), 1);
    }

    #[test]
    fn a_missing_layer_is_a_storage_error() {
        let mut stack = stack();
        let page = futures_block(prepare("p", SIMPLE)).unwrap();
        let mut missing = PageWriteCommitTarget {
            stack: &mut stack,
            layer_id: "nowhere",
            actor: "tester",
        };
        assert!(matches!(
            commit_page_put(&mut missing, ABSENT_VERSION, &page),
            Err(PageWriteError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn a_put_into_a_layer_that_does_not_exist_yet_expects_the_page_absent() {
        let page = prepare("p", SIMPLE).await.unwrap();
        let stack = stack();
        let nowhere = nowhere_target(&stack);
        let check = |expected: &str| check_put_into_absent_layer(&nowhere, NEW_LAYER_PRIORITY, &page, expected);

        assert!(check(ABSENT_VERSION).is_ok());
        match check("v1:stale") {
            Err(PageWriteError::VersionMismatch {
                layer_id,
                expected,
                current,
                ..
            }) => {
                assert_eq!(layer_id, "nowhere");
                assert_eq!(expected, "v1:stale");
                assert_eq!(current, ABSENT_VERSION);
            }
            other => panic!("expected a version mismatch, got {other:?}"),
        }
        assert!(matches!(check(""), Err(PageWriteError::Invalid(_))));
    }

    const NEW_LAYER_PRIORITY: Priority = Priority::new(20);

    /// The target for a layer that is not in the stack and would rank below every layer in it.
    fn nowhere_target(stack: &LayerStack) -> PageWriteTarget<'_> {
        PageWriteTarget {
            stack,
            layer_id: "nowhere",
            actor: PUBLISHER,
        }
    }

    fn decree_shared_section(stack: &LayerStack, id: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(id.into()));
        props.insert("body".to_owned(), Value::String("decreed".into()));
        props.insert(
            "_decree_strength".to_owned(),
            Value::String(DecreeStrength::Binding.as_str().into()),
        );
        stack.get_layer("shared").unwrap().insert_node("Memory", props).unwrap();
    }

    #[tokio::test]
    async fn a_binding_decree_refuses_a_put_into_a_layer_that_does_not_exist_yet() {
        let mut stack = stack();
        decree_shared_section(&stack, "wiki:page:p:guide/setup");
        let page = prepare("p", SIMPLE).await.unwrap();

        let err = check_put_into_absent_layer(&nowhere_target(&stack), NEW_LAYER_PRIORITY, &page, ABSENT_VERSION)
            .unwrap_err();

        match &err {
            PageWriteError::DecreeBlocked(message) => assert!(message.contains("Nothing was written"), "{message}"),
            other => panic!("{other:?}"),
        }
        // The check is the commit's: a layer below the decree's is refused the same way once created.
        assert!(matches!(
            put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await,
            Err(PageWriteError::DecreeBlocked(_))
        ));
    }

    #[tokio::test]
    async fn a_publish_into_a_layer_that_does_not_exist_yet_makes_every_refusal_first() {
        let mut stack = stack();
        let v1 = put(&mut stack, "p", SIMPLE, ABSENT_VERSION).await.unwrap();
        let allowlist = Allowlist::empty();
        let visible = visible();
        let to_target = PageWriteTarget {
            stack: &stack,
            layer_id: "nowhere",
            actor: PUBLISHER,
        };
        let source = PublishSource {
            layer_id: LAYER,
            visible: &visible,
        };
        let mut sections = plan_page_publish(&to_target, &source, "p").unwrap();
        rescan_moved_sections(
            "page",
            &mut sections,
            &scan_settings(&allowlist, SecretScanPolicy::Reject),
        )
        .await
        .unwrap();
        let check = |expected: &str, expected_source: &str| {
            check_publish_into_absent_layer(
                &to_target,
                NEW_LAYER_PRIORITY,
                &PublishRequest {
                    slug: "p",
                    source,
                    expected_version: expected,
                    expected_source_version: expected_source,
                },
                &sections,
            )
        };

        assert!(check(ABSENT_VERSION, &v1.version).is_ok());
        // A bad source token is refused, naming the source layer.
        assert!(matches!(
            check(ABSENT_VERSION, "v1:stale"),
            Err(PageWriteError::VersionMismatch { layer_id, .. }) if layer_id == LAYER
        ));
        // A target token other than `absent` is refused, since a layer that does not exist holds no page.
        assert!(matches!(
            check("v1:stale", &v1.version),
            Err(PageWriteError::VersionMismatch { layer_id, current, .. })
                if layer_id == "nowhere" && current == ABSENT_VERSION
        ));
        assert!(matches!(check("", &v1.version), Err(PageWriteError::Invalid(_))));

        // A binding decree on a section the publish writes refuses it before the layer exists.
        decree_shared_section(&stack, "wiki:page:p:guide/setup");
        assert!(matches!(
            check(ABSENT_VERSION, &v1.version),
            Err(PageWriteError::DecreeBlocked(_))
        ));
    }

    fn futures_block<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }
}
