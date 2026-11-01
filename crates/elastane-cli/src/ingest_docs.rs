use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;
use yaml_rust2::{Yaml, YamlLoader};

use elastane_core::auth::{resolve_local_layer_actor, resolve_operator_identity};
use elastane_core::{LayerId, mint_doc_page_key};
use elastane_engine::{DatabaseManager, EnsuredLayer, LayerStack};
use elastane_protocol::{
    CatchUpQuery, DocFileDone, DocPageKey, FormMigrationReport, FormMigrationRequest, GitLineageDto, IngestionRunMeta,
    ListingEntry, ListingHistoryDto, ListingHistoryQuery, ListingSourceKind, MemoryAddBatchRequest,
    MemoryAddBatchResponse, MemoryAddRequest, MemoryAddResponse, MigratedFile, SourceCoordinates, UpsertOutcome,
};
use elastane_secret_scanner::SecretScanPolicy;
use elastane_timeline::Timeline;

use crate::git_lineage;
use crate::git_tree::{self, UncommittedFile};
use crate::ingest_listing::{self, ListingPayload, ListingReport, PlannedListing};
use crate::ingest_route::{self, RemoteRoute, RouteFlags, RunKind, RunSetup, TargetReport};
use crate::instance;
use crate::page_links;
use crate::project_config::{self, CorpusRoot};
use crate::repo_identity::{self, CORPUS_MARKER, REPO_MARKER};
use crate::source_document::{
    HEADING_PATH_LIST_KEY, SourceChunk, SourceDocument, SourceSection, assign_canonical_ids, chunk_metadata_with_alias,
    doc_coordinates, frontmatter_passthrough, path_alias, resolve_frontmatter_identity,
};
use crate::transport::{self, ResolvedInstance, Transport, destroy_session, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Canonical ID construction
// ---------------------------------------------------------------------------

/// Maximum byte length accepted for the `--directory` basename used as
/// `source_dir` in canonical IDs. Also caps `source_system` in the page-ID
/// identity form, which occupies the same positional namespace slot.
pub(crate) const SOURCE_DIR_BYTE_CAP: usize = 256;

/// Maximum byte length accepted for a frontmatter-supplied `source_page_id` in the page-ID identity form. Sized to match
/// the per-field threshold `assemble_doc_canonical_id` already uses, keeping a single keying field comfortably under
/// the canonical-ID byte cap.
pub(crate) const SOURCE_PAGE_ID_BYTE_CAP: usize = 1024;

/// Token budget a section may hold before the chunker splits it at paragraph
/// boundaries. Shared so every document source — the Markdown path and the
/// `--from-json` hatch — chunks against the same policy.
pub(crate) const DEFAULT_CHUNK_MAX_TOKENS: usize = 800;

/// Items per HTTP sub-batch when posting to `/memory/add-batch` in remote
/// mode. Bounds wire payload size and gives the server a chance to release
/// embedding-pass memory between batches without forcing the client to walk
/// items one-by-one.
pub(crate) const REMOTE_BATCH_SIZE: usize = 100;

/// Bytes per HTTP sub-batch, as a soft cap.
///
/// Half of the 2 MB request body that the server's JSON extractor accepts by default. A single item over the cap goes
/// alone.
pub(crate) const REMOTE_BATCH_MAX_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Mode of ingestion.
#[derive(Debug, Clone, Copy)]
pub(crate) enum IngestMode {
    Bulk,
    CatchUp,
}

// ---------------------------------------------------------------------------
// Frontmatter
// ---------------------------------------------------------------------------

/// Parsed YAML frontmatter, with each top-level key mapped to its value
/// normalized as `serde_json::Value` — the same shape `MemoryAddRequest`
/// metadata carries on the wire, so typed values reach persistence without a
/// second mapping.
#[derive(Debug, Clone, Default)]
pub(crate) struct Frontmatter {
    values: BTreeMap<String, serde_json::Value>,
}

impl Frontmatter {
    /// Case-insensitive lookup returning the value coerced to a scalar string.
    ///
    /// A YAML scalar that parses as a number or bool renders in canonical form
    /// (`12345`, `true`), so a numeric page id like `id: 12345` still resolves to
    /// the keying string `"12345"`. Non-scalar values (lists, maps, null) and
    /// missing keys return `None`.
    pub(crate) fn get_ci(&self, key: &str) -> Option<String> {
        let lower = key.to_lowercase();
        self.values
            .iter()
            .find(|(k, _)| k.to_lowercase() == lower)
            .and_then(|(_, v)| scalar_to_string(v))
    }

    /// Iterate top-level entries with their parsed values, for metadata
    /// passthrough.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &serde_json::Value)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Render a JSON scalar as its canonical keying string. Lists, maps, and null
/// are not scalars and yield `None`.
fn scalar_to_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => None,
    }
}

/// Map a parsed YAML value into `serde_json::Value`, the normalized wire shape.
///
/// YAML implicit typing is preserved: integers and floats stay numeric, bools
/// stay bool, `null`/empty stays null, sequences become arrays, and mappings
/// become objects (scalar keys coerced to strings). A real that does not parse
/// as a finite float degrades to its source string; an anchor alias or
/// unparseable node degrades to null.
fn yaml_to_json(value: Yaml) -> serde_json::Value {
    match value {
        Yaml::String(s) => serde_json::Value::String(s),
        Yaml::Integer(i) => serde_json::Value::Number(i.into()),
        Yaml::Boolean(b) => serde_json::Value::Bool(b),
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::String(s)),
        Yaml::Array(items) => serde_json::Value::Array(items.into_iter().map(yaml_to_json).collect()),
        Yaml::Hash(hash) => {
            let mut map = serde_json::Map::new();
            for (k, v) in hash {
                if let Some(key) = yaml_scalar_key(&k) {
                    map.insert(key, yaml_to_json(v));
                }
            }
            serde_json::Value::Object(map)
        }
        Yaml::Null | Yaml::BadValue | Yaml::Alias(_) => serde_json::Value::Null,
    }
}

/// Coerce a YAML mapping key to a string. Only scalar keys are accepted; a
/// non-scalar key (a sequence or mapping used as a key) yields `None`.
fn yaml_scalar_key(key: &Yaml) -> Option<String> {
    match key {
        Yaml::String(s) | Yaml::Real(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Parse the YAML block between the `---` fences into normalized values.
///
/// A malformed block, or one whose top level is not a mapping, fails loudly
/// rather than silently falling back to path identity and dropping all metadata
/// — the orphan-and-recreate churn the page-id identity form exists to avoid.
pub(crate) fn parse_frontmatter_block(block: &str) -> CliResult<Frontmatter> {
    if block.trim().is_empty() {
        return Ok(Frontmatter::default());
    }
    let docs = YamlLoader::load_from_str(block).map_err(|e| CliError::IngestDocs {
        reason: format!("frontmatter is not valid YAML: {e}"),
    })?;
    let Some(doc) = docs.into_iter().next() else {
        return Ok(Frontmatter::default());
    };
    let mut values: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    match doc {
        Yaml::Hash(hash) => {
            for (k, v) in hash {
                let Some(key) = yaml_scalar_key(&k) else {
                    return Err(CliError::IngestDocs {
                        reason: format!("frontmatter has a non-scalar key {k:?}; keys must be scalars"),
                    });
                };
                values.insert(key, yaml_to_json(v));
            }
        }
        // An empty block parses to Null; treat it as no frontmatter.
        Yaml::Null | Yaml::BadValue => {}
        other => {
            return Err(CliError::IngestDocs {
                reason: format!("frontmatter top level must be a mapping, found {other:?}"),
            });
        }
    }
    Ok(Frontmatter { values })
}

/// Extract YAML frontmatter delimited by `---`, returning the parsed
/// frontmatter and the document body that follows it.
///
/// Input with no leading `---` fence, or no closing fence, carries no
/// frontmatter and returns the original text untouched. A present-but-invalid
/// frontmatter block is a loud error.
pub(crate) fn extract_frontmatter(text: &str) -> CliResult<(Frontmatter, &str)> {
    match split_frontmatter_block(text) {
        Some((block, remainder)) => Ok((parse_frontmatter_block(&block)?, remainder)),
        // No fences, or no closing fence: the whole text is content.
        None => Ok((Frontmatter::default(), text)),
    }
}

/// Splits the `---` fenced block off the front of `text`, without parsing it.
///
/// Returns the text between the fences, verbatim, and the document body after the closing fence and one blank line.
/// Returns `None` when `text` has no leading fence or no closing fence.
pub(crate) fn split_frontmatter_block(text: &str) -> Option<(String, &str)> {
    let lines: Vec<&str> = text.split('\n').collect();

    if lines.is_empty() || lines[0].trim() != "---" {
        return None;
    }

    for (i, line) in lines.iter().enumerate().skip(1) {
        if line.trim() == "---" {
            let block = lines[1..i].join("\n");
            let remainder_start = lines[..=i]
                .iter()
                .map(|l| l.len() + 1) // +1 for the '\n'
                .sum::<usize>();
            let remainder = if remainder_start <= text.len() {
                &text[remainder_start..]
            } else {
                ""
            };
            // Strip single leading blank line after frontmatter.
            let remainder = remainder.strip_prefix('\n').unwrap_or(remainder);
            return Some((block, remainder));
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Markdown chunking
// ---------------------------------------------------------------------------

/// One heading-bounded section of a Markdown document, with its raw content and
/// the sub-chunk bodies it splits into when oversized.
#[derive(Debug, Clone)]
struct ParsedSection {
    /// Heading hierarchy that contains this section, outermost first. Empty for
    /// content above the first heading.
    heading_hierarchy: Vec<String>,
    /// Trimmed section content before chunking/enrichment.
    raw_content: String,
    /// Section content split at paragraph boundaries so each piece fits the
    /// token budget. Length 1 when the section fits in a single chunk; the
    /// canonical ID gets a content-hash suffix only when this is 2 or more.
    sub_contents: Vec<String>,
    /// Byte length of the heading prefix on every sub-chunk after the first. Zero when the section is not split.
    later_sub_prefix_len: usize,
}

/// Byte length of the heading prefix `split_oversized` put on the sub-chunks after the first.
fn later_prefix_len(sub_contents: &[String], heading_stack: &[(String, u8)]) -> usize {
    if sub_contents.len() < 2 {
        return 0;
    }
    build_heading_prefix(heading_stack).len()
}

fn heading_level_to_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Estimate token count using word-count approximation (matches Python).
///
/// `pub(crate)` so the enrichment command projects token cost over already-stored
/// chunk bodies with the exact estimate ingestion used, keeping `--dry-run`
/// projections consistent with the chunk `token_estimate` written at ingest time.
pub(crate) fn estimate_tokens(text: &str) -> usize {
    text.split_whitespace().count()
}

/// Build heading prefix for prepending to sub-chunks.
fn build_heading_prefix(hierarchy: &[(String, u8)]) -> String {
    if hierarchy.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = hierarchy
        .iter()
        .map(|(text, level)| format!("{} {text}", "#".repeat(*level as usize)))
        .collect();
    parts.join("\n\n") + "\n\n"
}

/// Split oversized content at paragraph boundaries, prepending heading context.
fn split_oversized(content: &str, heading_stack: &[(String, u8)], max_tokens: usize) -> Vec<String> {
    if estimate_tokens(content) <= max_tokens {
        return vec![content.to_string()];
    }

    let paragraphs: Vec<&str> = content.split("\n\n").collect();
    if paragraphs.len() <= 1 {
        return vec![content.to_string()];
    }

    let heading_prefix = build_heading_prefix(heading_stack);
    let prefix_tokens = estimate_tokens(&heading_prefix);

    let mut chunks: Vec<String> = Vec::new();
    let mut current_paras: Vec<&str> = Vec::new();
    let mut current_tokens = 0;

    for para in &paragraphs {
        let para_tokens = estimate_tokens(para);
        let effective_limit = if chunks.is_empty() {
            max_tokens
        } else {
            max_tokens.saturating_sub(prefix_tokens)
        };

        if !current_paras.is_empty() && current_tokens + para_tokens > effective_limit {
            chunks.push(current_paras.join("\n\n"));
            current_paras = vec![para];
            current_tokens = para_tokens;
        } else {
            current_paras.push(para);
            current_tokens += para_tokens;
        }
    }

    if !current_paras.is_empty() {
        chunks.push(current_paras.join("\n\n"));
    }

    // Prepend heading context to sub-chunks after the first.
    for chunk in chunks.iter_mut().skip(1) {
        *chunk = format!("{heading_prefix}{chunk}");
    }

    chunks
}

/// Split markdown text into heading-bounded sections using pulldown-cmark.
///
/// `pulldown-cmark` handles code fences natively, so `#` inside fenced blocks
/// is not mistaken for a heading. Each section ends at the start of the next
/// heading's line. Each returned section carries its raw content plus the
/// paragraph-split sub-chunks that keep it within the token budget.
fn parse_sections(text: &str, max_tokens: usize) -> Vec<ParsedSection> {
    // We parse with pulldown-cmark to identify heading boundaries, but store
    // the original text per section so the enriched body preserves formatting.
    // Strategy: scan events to find the byte offsets of headings, then slice
    // the source text.

    let opts = Options::ENABLE_TABLES;
    let parser = Parser::new_ext(text, opts);

    // Collect heading boundary offsets and their text/level.
    struct HeadingInfo {
        /// Byte offset in `text` where the heading line starts.
        line_start: usize,
        /// Byte offset in `text` where this heading's *content* section begins
        /// (i.e. after the heading line itself).
        content_start: usize,
        level: u8,
        title: String,
    }

    let mut headings: Vec<HeadingInfo> = Vec::new();
    let mut in_heading = false;
    let mut current_heading_title = String::new();
    let mut current_heading_level: u8 = 0;
    let mut current_heading_start: usize = 0;
    for (event, range) in parser.into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                in_heading = true;
                current_heading_level = heading_level_to_u8(level);
                // A heading in a block quote or a list item starts after its `> ` or `- ` marker. The cut is at the
                // start of the line, so the marker does not stay on the section before.
                current_heading_start = text[..range.start].rfind('\n').map_or(0, |newline| newline + 1);
                current_heading_title.clear();
            }
            Event::End(TagEnd::Heading(_)) => {
                in_heading = false;
                // Content starts after the heading line.
                let mut heading_line_end = range.end;
                // Skip past trailing newline.
                if heading_line_end < text.len() && text.as_bytes()[heading_line_end] == b'\n' {
                    heading_line_end += 1;
                }
                headings.push(HeadingInfo {
                    line_start: current_heading_start,
                    content_start: heading_line_end,
                    level: current_heading_level,
                    title: current_heading_title.clone(),
                });
            }
            Event::Text(ref t) | Event::Code(ref t) if in_heading => {
                current_heading_title.push_str(t);
            }
            _ => {}
        }
    }

    // Now slice the source text at heading boundaries.
    let mut sections: Vec<ParsedSection> = Vec::new();
    let mut heading_stack: Vec<(String, u8)> = Vec::new();

    // Content before the first heading (if any).
    let first_content_end = if headings.is_empty() {
        text.len()
    } else {
        headings[0].line_start
    };

    let pre_content = text[..first_content_end].trim();
    if !pre_content.is_empty() {
        let sub_contents = split_oversized(pre_content, &heading_stack, max_tokens);
        sections.push(ParsedSection {
            heading_hierarchy: Vec::new(),
            raw_content: pre_content.to_string(),
            later_sub_prefix_len: later_prefix_len(&sub_contents, &heading_stack),
            sub_contents,
        });
    }

    // Process each heading section.
    for (i, heading) in headings.iter().enumerate() {
        let section_end = if i + 1 < headings.len() {
            headings[i + 1].line_start
        } else {
            text.len()
        };

        // Update heading stack: pop headings at same or lower level (higher number = lower level).
        while heading_stack.last().is_some_and(|(_, lv)| *lv >= heading.level) {
            heading_stack.pop();
        }
        heading_stack.push((heading.title.clone(), heading.level));

        let content = text[heading.content_start..section_end].trim();
        if content.is_empty() {
            continue;
        }

        let hierarchy: Vec<String> = heading_stack.iter().map(|(t, _)| t.clone()).collect();

        let sub_contents = split_oversized(content, &heading_stack, max_tokens);
        sections.push(ParsedSection {
            heading_hierarchy: hierarchy,
            raw_content: content.to_string(),
            later_sub_prefix_len: later_prefix_len(&sub_contents, &heading_stack),
            sub_contents,
        });
    }

    sections
}

// ---------------------------------------------------------------------------
// Metadata enrichment
// ---------------------------------------------------------------------------

/// Build the structured metadata prefix prepended to a chunk body.
fn build_metadata_prefix(path: &Path, frontmatter: &Frontmatter, heading_path: &[String]) -> String {
    let mut lines = vec![format!("[Document: {}]", path.display())];

    if let Some(status) = frontmatter.get_ci("status") {
        lines.push(format!("[Status: {status}]"));
    }

    if !heading_path.is_empty() {
        let section = heading_path.join(" > ");
        lines.push(format!("[Section: {section}]"));
    }

    lines.join("\n")
}

/// Build the enriched body string for a sub-chunk: the metadata prefix followed
/// by the sub-chunk content.
fn enrich_chunk(path: &Path, frontmatter: &Frontmatter, heading_path: &[String], content: &str) -> String {
    let prefix = build_metadata_prefix(path, frontmatter, heading_path);
    format!("{prefix}\n\n{content}")
}

// ---------------------------------------------------------------------------
// Deterministic canonical ID construction
// ---------------------------------------------------------------------------

/// Derive `source_dir` from the `--directory` flag's basename.
///
/// Operators must keep `--directory` stable across CI runs and developer
/// machines for cross-client dedup to hold; the basename is what gets
/// embedded in every canonical ID. The 256-byte cap turns a pathological
/// path component into a clear error rather than a downstream length-cap
/// failure.
fn derive_source_dir(directory: &Path) -> CliResult<String> {
    let basename = directory.file_name().unwrap_or_default().to_string_lossy().to_string();
    if basename.is_empty() {
        return Err(CliError::IngestDocs {
            reason: format!(
                "could not derive source directory name from `{}` (path has no basename); \
                pass an explicit subdirectory via --directory",
                directory.display()
            ),
        });
    }
    if basename.len() > SOURCE_DIR_BYTE_CAP {
        return Err(CliError::IngestDocs {
            reason: format!(
                "source directory basename `{}` is {} bytes, exceeds {}-byte cap",
                basename,
                basename.len(),
                SOURCE_DIR_BYTE_CAP
            ),
        });
    }
    Ok(basename)
}

/// Resolve the corpus `source_system`: the `--source-system` flag wins, then
/// `[ingest].source_system` in `.elastane.toml`, else `None`.
///
/// `source_system` is a keying field of the page-ID identity form, so it is
/// drawn from the flag or per-directory config — both stable across runs — and
/// never from per-file frontmatter, which would let the namespace vary
/// file-to-file. A whitespace-only value is treated as unset.
fn resolve_source_system(flag: Option<&str>, config_path: &Path) -> CliResult<Option<String>> {
    let checked = |system: &str| -> CliResult<String> {
        repo_identity::reject_marker("source_system", system).map_err(|reason| CliError::IngestDocs { reason })?;
        Ok(system.to_string())
    };
    if let Some(system) = flag {
        let trimmed = system.trim();
        if !trimmed.is_empty() {
            return checked(trimmed).map(Some);
        }
    }
    if config_path.exists()
        && let Some(system) = project_config::load_ingest_source_system(config_path)?
    {
        let trimmed = system.trim();
        if !trimmed.is_empty() {
            return checked(trimmed).map(Some);
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Doc ID forms
// ---------------------------------------------------------------------------

/// How a run keys the path-form doc IDs of the files that carry no frontmatter page ID.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DocIdForm {
    /// `ingest:doc:{directory basename}:{path relative to --directory}:{anchor}`. A run keeps it against a server that
    /// predates the other forms, and for a repo that has no identity and writes its own layer.
    Legacy,
    /// `ingest:doc:@repo/{repo identity}:{path relative to the git toplevel}:{anchor}`.
    Repo,
    /// `ingest:doc:@corpus/{corpus name}:{path relative to --directory}:{anchor}`, for a source outside git.
    Corpus,
}

/// The doc ID keying of one run, fixed once the route is known.
///
/// `first_segment` is what the path-form doc IDs start with after `ingest:doc:`, marker included. It is also the skip
/// key and the `source_directory` the chunks carry, so everything keyed per document follows the IDs.
#[derive(Debug, Clone)]
struct DocKeying {
    form: DocIdForm,
    first_segment: String,
    /// The `--directory` basename. It names the legacy page of every file, and is the legacy first segment.
    legacy_dir: String,
    /// The directory that `relative_path` is measured from: the git toplevel for the repo form, else `--directory`.
    path_root: PathBuf,
    /// The `--directory`. The legacy page's path is measured from it, whatever the form.
    directory: PathBuf,
    /// Where the corpus's root lies. Only a corpus-form run reads it.
    corpus_root: CorpusRoot,
}

/// Whether a run's source has a root that its files' paths can be measured from.
///
/// A source with a fixed root gives each file one source-relative path whatever `--directory` was. Chunks of such a
/// source carry coordinates, and a run over it can record a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SourceRoot {
    Fixed,
    /// The source has no fixed root. The reason says what to change.
    Unrooted(String),
}

impl DocKeying {
    fn legacy(legacy_dir: &str, directory: &Path) -> Self {
        Self {
            form: DocIdForm::Legacy,
            first_segment: legacy_dir.to_string(),
            legacy_dir: legacy_dir.to_string(),
            path_root: directory.to_path_buf(),
            directory: directory.to_path_buf(),
            corpus_root: CorpusRoot::Directory,
        }
    }

    fn repo(identity: &str, legacy_dir: &str, toplevel: &Path, directory: &Path) -> Self {
        Self {
            form: DocIdForm::Repo,
            first_segment: format!("{REPO_MARKER}{identity}"),
            legacy_dir: legacy_dir.to_string(),
            path_root: toplevel.to_path_buf(),
            directory: directory.to_path_buf(),
            corpus_root: CorpusRoot::Directory,
        }
    }

    fn corpus(name: &str, legacy_dir: &str, directory: &Path) -> Self {
        Self {
            form: DocIdForm::Corpus,
            first_segment: format!("{CORPUS_MARKER}{name}"),
            legacy_dir: legacy_dir.to_string(),
            path_root: directory.to_path_buf(),
            directory: directory.to_path_buf(),
            corpus_root: CorpusRoot::Directory,
        }
    }

    /// The same keying with the corpus root the config files give. Only a corpus-form run reads it.
    fn rooted_at(mut self, corpus_root: CorpusRoot) -> Self {
        self.corpus_root = corpus_root;
        self
    }

    /// Whether the source has a fixed root.
    ///
    /// A repo's root is its git toplevel. A corpus's is the directory whose `.elastane.toml` names it, and a corpus named
    /// only on the command line, or by two files, has none. A legacy-form source names no source at all.
    fn source_root(&self) -> SourceRoot {
        match self.form {
            DocIdForm::Repo => SourceRoot::Fixed,
            DocIdForm::Corpus => match self.corpus_root.unrooted_reason() {
                None => SourceRoot::Fixed,
                Some(reason) => SourceRoot::Unrooted(reason),
            },
            DocIdForm::Legacy => SourceRoot::Unrooted(
                "it has no repo identity or corpus name. Pass `--repo-name`, or name the corpus in `.elastane.toml`"
                    .to_string(),
            ),
        }
    }

    /// Whether this run's chunks carry source coordinates, and its skip entries the coordinate version.
    fn records_coordinates(&self) -> bool {
        self.source_root() == SourceRoot::Fixed
    }

    /// The coordinates of a file, given its source-relative path, or `None` when the source has no fixed root.
    fn coordinates(&self, source_relative_path: &str) -> Option<SourceCoordinates> {
        self.records_coordinates()
            .then(|| doc_coordinates(&self.first_segment, source_relative_path))
    }

    /// A note for the user when a named corpus has no fixed root, so its chunks carry no coordinates and a run over it
    /// can record no listing. A legacy-form run needs no note, since it names no source.
    fn unrooted_corpus_note(&self) -> Option<String> {
        match (&self.form, self.source_root()) {
            (DocIdForm::Corpus, SourceRoot::Unrooted(reason)) => Some(format!(
                "note: corpus `{}` records no source coordinates and no deletion listing, because {reason}",
                self.first_segment.trim_start_matches(CORPUS_MARKER)
            )),
            _ => None,
        }
    }

    /// Whether the run mints a form that has a legacy page to retire.
    fn mints_new_form(&self) -> bool {
        self.form != DocIdForm::Legacy
    }

    /// A file's path as its doc IDs and chunk metadata carry it.
    fn relative_path<'a>(&self, path: &'a Path) -> &'a Path {
        path.strip_prefix(&self.path_root).unwrap_or(path)
    }

    /// The page key of a file's legacy form: this run's `--directory` basename and the path relative to it.
    fn legacy_page(&self, path: &Path) -> DocPageKey {
        DocPageKey {
            namespace: self.legacy_dir.clone(),
            name: path.strip_prefix(&self.directory).unwrap_or(path).display().to_string(),
        }
    }
}

/// What a git checkout says about its repo identity.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RepoIdentity {
    /// The `--repo-name` value, or the normalized `origin` URL.
    Known(String),
    /// There is no `--repo-name` and no usable `origin`. The reason says which, for the error or the note.
    Unknown(String),
}

/// Reads the repo identity of a checkout, with `--repo-name` first.
///
/// Only a repo with no `origin` leaves the identity unknown. A run that writes the principal's own layer then keeps
/// the legacy form, as it did before the repo form existed. An `origin` that cannot be normalized, such as a local
/// path, or that is over the cap, is an error whatever the tier, and the error names `--repo-name`. A failure to run
/// git is an error too.
fn lookup_repo_identity(toplevel: &Path, repo_name: Option<&str>) -> CliResult<RepoIdentity> {
    match repo_identity::find_repo_identity(RunKind::Docs, toplevel, repo_name) {
        Ok(Some(identity)) => Ok(RepoIdentity::Known(identity)),
        Ok(None) => Ok(RepoIdentity::Unknown("it has no `origin` remote".to_string())),
        Err(error) => Err(error),
    }
}

/// Picks the doc ID form of a run, once its route is known.
///
/// `new_forms` says the target can take the repo-scoped forms: always for a local run, and for a remote run when the
/// server says it understands them. Without it the run keeps the legacy form, unless it writes a shared tier. That
/// run fails, because basename IDs collide across repos. A run that writes a layer others read
/// needs an identity in its doc IDs, so a shared-tier run with no repo identity (git) or no corpus name (no git) fails
/// here, before anything is written.
fn choose_keying(
    setup: &RunSetup,
    directory: &Path,
    legacy_dir: &str,
    identity: &RepoIdentity,
    corpus: Option<&str>,
    new_forms: bool,
    shared_target: Option<&str>,
) -> CliResult<DocKeying> {
    let fail = |reason: String| CliError::IngestDocs { reason };
    if !new_forms {
        // A server that predates routing reports its own layer, so a shared target here means a routing server that
        // lacks the repo-scoped forms. Basename IDs in a shared layer collide across repos.
        return match shared_target {
            Some(tier) => Err(fail(format!(
                "this run writes to the shared tier `{tier}`, and the server does not support repo-scoped doc IDs. \
                 Basename doc IDs would collide there across repos. Upgrade the server"
            ))),
            None => Ok(DocKeying::legacy(legacy_dir, directory)),
        };
    }
    match (setup.toplevel.as_deref(), identity, corpus) {
        (Some(toplevel), RepoIdentity::Known(identity), _) => {
            repo_identity::reject_doc_id_colon("repo identity", identity).map_err(fail)?;
            repo_identity::reject_marker("repo identity", identity).map_err(fail)?;
            Ok(DocKeying::repo(identity, legacy_dir, toplevel, directory))
        }
        (Some(_), RepoIdentity::Unknown(reason), _) => match shared_target {
            Some(tier) => Err(fail(format!(
                "this run writes to the shared tier `{tier}`, so its doc IDs must name the repo, and this checkout has \
                 no usable identity: {reason}. Pass `--repo-name <name>`, or write your own tier with \
                 `--target-tier <your own tier>`"
            ))),
            None => Ok(DocKeying::legacy(legacy_dir, directory)),
        },
        (None, _, Some(corpus)) => {
            repo_identity::reject_doc_id_colon("source_system", corpus).map_err(fail)?;
            Ok(DocKeying::corpus(corpus, legacy_dir, directory))
        }
        (None, _, None) => match shared_target {
            Some(tier) => Err(fail(format!(
                "this run reads a directory outside git and writes to the shared tier `{tier}`. Two directories with \
                 the same name would collide there, so the run needs a corpus name. Set `source_system` under \
                 `[ingest]` in `.elastane.toml`, or pass `--source-system <name>`"
            ))),
            None => Ok(DocKeying::legacy(legacy_dir, directory)),
        },
    }
}

/// The doc skip keys a run may write under, for the pre-flight catch-up query.
///
/// The query goes out before the route resolves, so the form is not known yet. It names the legacy key, the repo or
/// corpus key the run would mint, and the page-ID source system. A key the run does not end up writing under is a
/// small read that finds nothing.
fn doc_skip_keys(
    legacy_dir: &str,
    setup: &RunSetup,
    identity: &RepoIdentity,
    source_system: Option<&str>,
) -> Vec<String> {
    let mut keys = vec![legacy_dir.to_string()];
    match (&setup.toplevel, identity, source_system) {
        (Some(_), RepoIdentity::Known(identity), _) => keys.push(format!("{REPO_MARKER}{identity}")),
        (None, _, Some(corpus)) => keys.push(format!("{CORPUS_MARKER}{corpus}")),
        _ => {}
    }
    if let Some(system) = source_system {
        keys.push(system.to_string());
    }
    keys.sort();
    keys.dedup();
    keys
}

// ---------------------------------------------------------------------------
// Normalized document construction
// ---------------------------------------------------------------------------

/// Origin-system tag for file-backed Markdown. External connectors supply their
/// own system name when they populate the same shape.
const MARKDOWN_SOURCE_SYSTEM: &str = "markdown";

/// Chunk a Markdown body into the normalized section/chunk shape.
///
/// This is the shared chunking policy — heading-based sectioning
/// ([`parse_sections`]), oversize paragraph splitting, token estimation, content
/// hashing, and the `sub_chunk_total` that drives the canonical-ID
/// disambiguator — factored out so no connector re-implements it. `enrich` maps
/// a `(heading_path, raw sub-content)` pair to the final chunk body that gets
/// persisted, embedded, and hashed; each caller supplies its own metadata-prefix
/// policy (the Markdown path prepends a `[Document:]`/`[Section:]` header,
/// connectors their own). Source-provided section IDs are a per-connector
/// concern, so `source_section_id` is left `None` here. Chunk `canonical_id`s are
/// also left empty: the caller assigns them with
/// [`assign_canonical_ids`](crate::source_document::assign_canonical_ids) once
/// the full document's identity fields are set.
pub(crate) fn chunk_markdown_body(
    body: &str,
    max_tokens: usize,
    enrich: impl Fn(&[String], &str) -> String,
) -> Vec<SourceSection> {
    let parsed = parse_sections(body, max_tokens);
    let mut sections: Vec<SourceSection> = Vec::with_capacity(parsed.len());
    for (ordinal, section) in parsed.into_iter().enumerate() {
        let sub_total = section.sub_contents.len();
        let mut chunks: Vec<SourceChunk> = Vec::with_capacity(sub_total);
        for (sub_chunk_index, sub) in section.sub_contents.iter().enumerate() {
            let enriched = enrich(&section.heading_hierarchy, sub);
            // `enrich` must keep `sub` as the tail of the body. What it puts before `sub` is prefix A. A sub-chunk after
            // the first already starts with prefix B, which the splitter added to `sub`.
            debug_assert!(
                enriched.ends_with(sub.as_str()),
                "enrich must keep the sub-chunk as the body's tail"
            );
            let prefix_a_len = enriched.len().saturating_sub(sub.len());
            let prefix_b_len = if sub_chunk_index > 0 {
                section.later_sub_prefix_len
            } else {
                0
            };
            let chunk_hash = hash_content(&enriched);
            chunks.push(SourceChunk {
                canonical_id: String::new(),
                token_estimate: estimate_tokens(&enriched),
                content_hash: chunk_hash,
                sub_chunk_total: sub_total,
                sub_chunk_index,
                body_offset: prefix_a_len + prefix_b_len,
                body: enriched,
            });
        }
        sections.push(SourceSection {
            heading_path: section.heading_hierarchy,
            source_section_id: None,
            ordinal,
            content: section.raw_content,
            chunks,
        });
    }
    sections
}

/// Parse a Markdown document into the normalized [`SourceDocument`] shape.
///
/// The origin tag comes from the resolved corpus `source_system` (flag or
/// config), falling back to [`MARKDOWN_SOURCE_SYSTEM`]. Frontmatter identity is
/// resolved here and mapped onto the document: a valid `source_page_id` selects
/// the page-ID identity form, while `source_url` and `title` ride as metadata
/// only. A page id present without a resolved `source_system` fails loudly — the
/// two are the keying fields of the page-ID identity form and must not be
/// half-namespaced. When no page id is present the document takes the path
/// fallback (`source_page_id` stays `None`) exactly as before. Per-section
/// anchors still use the heading-slug fallback (source-provided section IDs are a
/// later connector concern). Each sub-chunk body is the enriched text (metadata
/// prefix + content), which is both what gets persisted/embedded and what the
/// canonical ID hashes for sub-chunk disambiguation.
fn build_source_document(
    relative_path: &Path,
    keying: &DocKeying,
    source_system: Option<&str>,
    frontmatter: &Frontmatter,
    body: &str,
    content_hash: &str,
    max_tokens: usize,
) -> CliResult<SourceDocument> {
    let relative_path_str = relative_path.display().to_string();

    // A frontmatter page id is a keying field; minting an id without its
    // companion `source_system` would half-namespace the canonical ID, so
    // refuse loudly rather than silently degrade to the path form.
    let identity = resolve_frontmatter_identity(frontmatter)?;
    if identity.source_page_id.is_some() && source_system.is_none() {
        return Err(CliError::IngestDocs {
            reason: format!(
                "document `{relative_path_str}` supplies a frontmatter page id but no \
                source_system is resolved; set `[ingest].source_system` in .elastane.toml \
                or pass --source-system"
            ),
        });
    }
    let resolved_system = source_system.unwrap_or(MARKDOWN_SOURCE_SYSTEM).to_string();

    // The Markdown path's enrichment prepends the `[Document:]`/`[Status:]`/
    // `[Section:]` prefix; the shared chunker owns sectioning, splitting,
    // hashing, and token estimation.
    let sections = chunk_markdown_body(body, max_tokens, |heading_path, sub| {
        enrich_chunk(relative_path, frontmatter, heading_path, sub)
    });

    // `source_dir` holds the first segment of the path form, which is what the doc IDs and the skip key start with.
    // The collection stays the plain directory name.
    // The coordinates name the source and the file's path from its root, which a page-ID file has too, since its ID
    // carries neither.
    let coordinates = keying.coordinates(&relative_path_str);
    let mut doc = SourceDocument {
        source_system: resolved_system,
        source_collection: keying.legacy_dir.clone(),
        source_page_id: identity.source_page_id,
        source_url: identity.source_url,
        title: identity.title,
        source_dir: keying.first_segment.clone(),
        relative_path: relative_path_str,
        coordinates,
        updated_at: None,
        revision_id: None,
        content_hash: content_hash.to_string(),
        frontmatter: frontmatter_passthrough(frontmatter),
        sections,
    };

    assign_canonical_ids(&mut doc)?;

    Ok(doc)
}

/// Convert the source-coordinate metadata map into stringified key/value pairs
/// for persistence. Numeric coordinates (e.g. `ordinal`) are stringified so
/// both the local and remote paths store the same string values. Stored
/// documents and filters already rely on that, so the strings stay.
///
/// The one exception is the list-valued heading path. It keeps its JSON array, since a title may contain the
/// joined form's separator.
#[cfg(test)]
fn chunk_metadata_string_props(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
) -> Vec<(String, serde_json::Value)> {
    string_props(crate::source_document::chunk_metadata(doc, section, chunk))
}

/// [`chunk_metadata_string_props`] with the document's path alias already minted, so a document warns once.
fn chunk_metadata_string_props_with_alias(
    doc: &SourceDocument,
    section: &SourceSection,
    chunk: &SourceChunk,
    alias: Option<&str>,
) -> Vec<(String, serde_json::Value)> {
    string_props(chunk_metadata_with_alias(doc, section, chunk, alias))
}

pub(crate) fn string_props(meta: BTreeMap<String, serde_json::Value>) -> Vec<(String, serde_json::Value)> {
    meta.into_iter()
        .map(|(k, v)| {
            let v = match v {
                serde_json::Value::String(s) => serde_json::Value::String(s),
                list @ serde_json::Value::Array(_) if k == HEADING_PATH_LIST_KEY => list,
                other => serde_json::Value::String(other.to_string()),
            };
            (k, v)
        })
        .collect()
}

/// The links of each chunk of `section`, in chunk order.
///
/// A split section's chunks are consecutive pieces of its raw content, cut at blank lines and joined by one. The cut
/// can fall inside a fenced code block, so the raw content is parsed once and each link goes to the chunk it starts in.
///
/// Panics when the chunks' raw tails do not rebuild the section's content. The chunker guarantees they do, and an empty
/// list must never stand for a section that was not read.
fn section_chunk_links(
    doc: &SourceDocument,
    section: &SourceSection,
    citer: page_links::Citer<'_>,
    ref_defs: &page_links::RefDefs,
) -> Vec<Vec<page_links::LinkEntry>> {
    let mut slices: Vec<std::ops::Range<usize>> = Vec::with_capacity(section.chunks.len());
    let mut start = 0usize;
    for chunk in &section.chunks {
        let tail = chunk
            .body
            .get(chunk.body_offset..)
            .expect("a chunk's body offset lies inside its body");
        slices.push(start..start + tail.len());
        // The pieces of a split section are joined by a blank line.
        start += tail.len() + 2;
    }
    assert!(
        section.chunks.is_empty() || start - 2 == section.content.len(),
        "the raw tails of a section's chunks do not rebuild the section's content (document `{}`, section {}). \
        This is a bug in the chunker or connector that built the document. Report it.",
        if doc.relative_path.is_empty() {
            doc.source_page_id.as_deref().unwrap_or("unknown")
        } else {
            doc.relative_path.as_str()
        },
        section.ordinal
    );
    page_links::extract_links_in_slices(&section.content, &slices, citer, ref_defs, page_links::Mode::Ingest)
        .expect("ingest mode refuses no link")
}

/// Flatten the prepared documents into per-chunk `MemoryAddRequest` items, the
/// shared shape both the local and remote ingestion paths persist through.
///
/// The actor is the fixed `ingest-docs` label (node-attribution on the timeline)
/// in both modes; the operator identity recorded as ingest-run provenance is
/// resolved separately per mode (authenticated user remotely, OS user locally).
///
/// With `scans_cites`, every chunk also carries `cites`, the list of links in its raw text, empty when it has none.
/// The key rides the typed metadata path, so it is a list of maps and not a string. A run passes `true` only when the
/// target server secret-scans the key, since an older server would store link text its body policy would have redacted.
/// Extraction lives here, where every source of documents converges, so markdown files, connector pages and
/// `--from-json` pages all get it.
pub(crate) fn source_documents_to_items(prepared: &[SourceDocument], scans_cites: bool) -> Vec<MemoryAddRequest> {
    let total_chunks: usize = prepared
        .iter()
        .map(|d| d.sections.iter().map(|s| s.chunks.len()).sum::<usize>())
        .sum();
    let mut items: Vec<MemoryAddRequest> = Vec::with_capacity(total_chunks);
    for doc in prepared {
        // The definitions of reference-style links usually sit in a later section than the links that use them.
        let ref_defs = if scans_cites {
            page_links::RefDefs::from_sections(doc.sections.iter().map(|s| s.content.as_str()))
        } else {
            page_links::RefDefs::none()
        };
        let citer = page_links::Citer::at_path(&doc.source_dir, &doc.relative_path);
        // Minted once per document, so a path that cannot be a page key warns once and not once per chunk.
        let alias = doc.source_page_id.as_ref().and_then(|_| path_alias(doc));
        for section in &doc.sections {
            let section_cites = scans_cites.then(|| section_chunk_links(doc, section, citer, &ref_defs));
            for (n, chunk) in section.chunks.iter().enumerate() {
                let mut metadata: HashMap<String, serde_json::Value> =
                    chunk_metadata_string_props_with_alias(doc, section, chunk, alias.as_deref())
                        .into_iter()
                        .collect();
                if let Some(section_cites) = &section_cites {
                    metadata.insert(
                        page_links::CITES_KEY.to_string(),
                        serde_json::Value::Array(section_cites[n].iter().map(page_links::LinkEntry::to_json).collect()),
                    );
                }

                // Typed frontmatter passthrough rides untouched: the
                // `frontmatter.` prefix cannot collide with a source coordinate,
                // and persistence maps each JSON type to its natural value.
                for (k, v) in &doc.frontmatter {
                    metadata.insert(k.clone(), v.clone());
                }

                items.push(MemoryAddRequest {
                    content: chunk.body.clone(),
                    canonical_id: None,
                    layer_id: None,
                    actor: "ingest-docs".to_string(),
                    memory_type: Some("semantic".to_string()),
                    metadata: Some(metadata),
                    infer: Some(false),
                    decree_strength: None,
                    write_revision: None,
                    coordinates: doc.coordinates.clone(),
                });
            }
        }
    }
    items
}

// ---------------------------------------------------------------------------
// Document discovery and sorting
// ---------------------------------------------------------------------------

/// What a directory walk found: the files, and the errors the walk hit on the way.
#[derive(Debug, Default)]
struct Discovery {
    files: Vec<PathBuf>,
    /// One text per directory or entry the walk could not read. A walk that hit one may have missed files.
    errors: Vec<String>,
}

/// Recursively find markdown files matching a glob pattern.
///
/// An entry the walk cannot read is not a file that is gone, so it is reported. The caller records no deletion listing
/// from a walk that hit one.
fn discover_documents(directory: &Path, pattern: &str) -> CliResult<Discovery> {
    let full_pattern = directory.join(pattern).display().to_string();
    let mut found = Discovery::default();
    for entry in glob::glob(&full_pattern).map_err(|e| CliError::IngestDocs {
        reason: format!("invalid glob pattern `{full_pattern}`: {e}"),
    })? {
        match entry {
            Ok(path) => {
                // A symlink that points nowhere, or at a target the run cannot reach, is not a file to `is_file`. It
                // is still a path the source holds, so it joins the walk and is reported as unreadable when the run
                // reads it. Leaving it out would make a page ingested earlier look deleted.
                if path.is_file() || fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                    found.files.push(path);
                }
            }
            Err(error) => found
                .errors
                .push(format!("{}: {}", error.path().display(), error.error())),
        }
    }
    Ok(found)
}

/// Parse a date string from frontmatter (YYYY-MM-DD) to a sortable timestamp.
fn parse_frontmatter_date(date_str: &str) -> Option<i64> {
    let trimmed = date_str.trim();
    // Match YYYY-MM-DD at the start.
    if trimmed.len() >= 10 {
        let parts: Vec<&str> = trimmed[..10].split('-').collect();
        if parts.len() == 3 {
            let y: i64 = parts[0].parse().ok()?;
            let m: i64 = parts[1].parse().ok()?;
            let d: i64 = parts[2].parse().ok()?;
            if (1..=12).contains(&m) && (1..=31).contains(&d) {
                return Some(y * 10000 + m * 100 + d);
            }
        }
    }
    None
}

/// Sort files by frontmatter Created/Date field, falling back to mtime.
///
/// A committed file has no mtime. With `head` set, an undated file sorts after every dated one, and undated files keep
/// the order they came in. The caller lists committed files by path.
fn sort_by_date(files: &mut [PathBuf], head: Option<&BTreeMap<PathBuf, String>>) {
    files.sort_by_key(|path| {
        let content = match head {
            Some(contents) => contents.get(path).cloned(),
            None => fs::read_to_string(path).ok(),
        };
        if let Some(content) = content {
            // Sorting is best-effort: a malformed frontmatter block is surfaced
            // loudly later during ingestion, so here it just falls back to mtime.
            if let Ok((fm, _)) = extract_frontmatter(&content) {
                for key in &["Created", "created", "Date", "date"] {
                    if let Some(date_str) = fm.get_ci(key)
                        && let Some(ts) = parse_frontmatter_date(&date_str)
                    {
                        return ts;
                    }
                }
            }
        }
        if head.is_some() {
            return i64::MAX;
        }
        // Fall back to mtime (seconds since epoch).
        path.metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
}

// ---------------------------------------------------------------------------
// Document state (incremental ingestion)
// ---------------------------------------------------------------------------

/// Persisted state tracking which files have been ingested.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DocState {
    files: BTreeMap<String, String>, // relative path -> SHA-256 hex
}

/// Path to the doc state file within a database dir (local-mode layout —
/// preserved for backwards compatibility with existing installations).
fn doc_state_path(db_dir: &Path, dir_name: &str) -> PathBuf {
    db_dir.join(format!(".doc-state-{dir_name}.json"))
}

/// Filename for the per-source doc state file in remote mode.
///
/// Sits inside the per-instance cache directory, so the basename is sufficient
/// for isolation. Naming differs from local mode (`.doc-state-{dir}.json`)
/// because the cache layout uses unhidden, prefix-tagged filenames sharing a
/// directory with their `instance.json` sidecar.
fn remote_doc_state_filename(dir_name: &str) -> String {
    format!("doc-{dir_name}.json")
}

/// Load doc state from disk.
fn load_doc_state(path: &Path) -> DocState {
    fs::read_to_string(path)
        .ok()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default()
}

/// Atomically save doc state to disk.
fn save_doc_state(path: &Path, state: &DocState) -> CliResult<()> {
    let json = serde_json::to_string_pretty(state).map_err(|e| CliError::IngestDocs {
        reason: format!("failed to serialize doc state: {e}"),
    })?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &json).map_err(|e| CliError::IngestDocs {
        reason: format!("failed to write doc state: {e}"),
    })?;
    fs::rename(&tmp, path).map_err(|e| CliError::IngestDocs {
        reason: format!("failed to rename doc state: {e}"),
    })?;
    Ok(())
}

/// Compute SHA-256 hex digest of file content.
///
/// `pub(crate)` so alternate document sources (e.g. the `--from-json` hatch)
/// stamp their whole-document content hash with the same policy ingestion uses.
pub(crate) fn hash_content(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// What a catch-up run already holds, as the files it may skip.
#[derive(Debug)]
enum SkipSet {
    /// The run's client state file, which is already scoped to one source directory.
    Client(DocState),
    /// The target layer's skip entries.
    Held {
        /// Doc key, then relative path, then content hash.
        hashes: BTreeMap<String, BTreeMap<String, String>>,
        /// Doc key, then relative path, then the alias form the file was chunked with. `None` when the target does not
        /// record forms, so the form of an entry is not compared.
        forms: Option<BTreeMap<String, BTreeMap<String, String>>>,
        /// Doc key, then relative path, then the coordinate version the file was sent with. `None` when the target
        /// does not record versions, so a missing version is not a change.
        coordinate_versions: Option<BTreeMap<String, BTreeMap<String, u32>>>,
    },
}

impl SkipSet {
    /// The target's entries, for a run that skips nothing.
    fn held_empty() -> Self {
        Self::Held {
            hashes: BTreeMap::new(),
            forms: None,
            coordinate_versions: None,
        }
    }

    /// The target's entries as the server or the local registry served them.
    ///
    /// With `forms_recorded`, the target records the alias form of each page-ID file, and an entry without one is read
    /// as a different form. With `versions_recorded`, it records the coordinate version of each file, and an entry
    /// without one or with an older one is read as changed.
    fn held(state: &elastane_protocol::CatchUpState, forms_recorded: bool, versions_recorded: bool) -> Self {
        Self::Held {
            hashes: state.doc_skip.clone(),
            forms: forms_recorded.then(|| state.doc_skip_forms.clone()),
            coordinate_versions: versions_recorded.then(|| state.doc_skip_coordinate_versions.clone()),
        }
    }

    /// Whether a file's entry was sent with the current coordinate version, or the target does not say.
    ///
    /// A file written before coordinates existed has no version, and one written under an older format has a lower
    /// one. Either is sent again once, so it gains the current coordinates. The server skips unchanged files before
    /// they reach it, so without this the backlog would never gain them.
    fn has_current_coordinates(&self, key: &str, relative_path: &str) -> bool {
        match self {
            Self::Client(_)
            | Self::Held {
                coordinate_versions: None,
                ..
            } => true,
            Self::Held {
                coordinate_versions: Some(versions),
                ..
            } => versions
                .get(key)
                .and_then(|held| held.get(relative_path))
                .is_some_and(|version| *version >= elastane_core::COORDINATE_SCHEMA_VERSION),
        }
    }

    /// The hash recorded for a file, when the run may skip it if the content still matches.
    fn hash_of(&self, key: &str, relative_path: &str) -> Option<&str> {
        match self {
            Self::Client(state) => state.files.get(relative_path).map(String::as_str),
            Self::Held { hashes, .. } => hashes.get(key)?.get(relative_path).map(String::as_str),
        }
    }

    /// Whether a file's entry says it was chunked with `alias_form`, or the target does not say.
    ///
    /// A page-ID file is chunked with the path-form key of the run as its `path_alias`. When the run's form of that key
    /// differs, for example after a server upgrade or a new `--repo-name`, the file has to be chunked again to carry
    /// the new key. A file with no entry form was chunked before forms were recorded.
    fn has_form(&self, key: &str, relative_path: &str, alias_form: &str) -> bool {
        match self {
            Self::Client(_) | Self::Held { forms: None, .. } => true,
            Self::Held { forms: Some(forms), .. } => {
                forms
                    .get(key)
                    .and_then(|held| held.get(relative_path))
                    .map(String::as_str)
                    == Some(alias_form)
            }
        }
    }
}

/// The key of a file's skip entries: the first segment of its doc IDs.
///
/// A file with a frontmatter page ID takes the corpus `source_system`. Any other file takes the first segment of the
/// run's path form (`source_dir` here): the repo or corpus key with its marker, or the directory basename in the legacy
/// form. The key is resolved per file, so one directory that mixes the two writes under both. A change to the doc ID
/// form changes only the first segment passed in, and the entries follow the IDs without a migration.
fn doc_skip_key(source_dir: &str, source_system: &str, has_page_id: bool) -> String {
    if has_page_id {
        source_system.to_string()
    } else {
        source_dir.to_string()
    }
}

/// Whether a file's frontmatter carries a page ID. A file whose frontmatter does not parse has none. Building its
/// document reports the error.
fn content_has_page_id(content: &str) -> bool {
    extract_frontmatter(content)
        .and_then(|(frontmatter, _)| resolve_frontmatter_identity(&frontmatter))
        .map(|identity| identity.source_page_id.is_some())
        .unwrap_or(false)
}

/// The page ID of a file that has one and a corpus to key it under, as `(source system, page ID)`.
fn content_page_id(content: &str, source_system: Option<&str>) -> Option<(String, String)> {
    let system = source_system?;
    let identity = extract_frontmatter(content)
        .and_then(|(frontmatter, _)| resolve_frontmatter_identity(&frontmatter))
        .ok()?;
    Some((system.to_string(), identity.source_page_id?))
}

/// The skip key for a file that has not been parsed into a document yet.
fn doc_skip_key_for_content(keying: &DocKeying, source_system: Option<&str>, content: &str) -> String {
    match source_system {
        Some(system) => doc_skip_key(&keying.first_segment, system, content_has_page_id(content)),
        None => keying.first_segment.clone(),
    }
}

/// The pages that name a file: the one its own chunks are written under, the path-form page the run mints for it, and
/// its legacy page when the run mints a new form.
///
/// A page-ID file's own page is `(source system, page ID)`. Any other file's is `(first segment, path)`, which is also
/// the path-form page. A key that cannot be a page key, such as one with a `:` in the path, is left out. The file keeps
/// its own page and the server finds nothing else for it.
fn migrated_file(keying: &DocKeying, path: &Path, source_system: Option<&str>, content: &str) -> MigratedFile {
    let path_page = DocPageKey {
        namespace: keying.first_segment.clone(),
        name: keying.relative_path(path).display().to_string(),
    };
    let own = match content_page_id(content, source_system) {
        Some((namespace, name)) => DocPageKey { namespace, name },
        None => path_page.clone(),
    };
    let mintable = |page: &DocPageKey| mint_doc_page_key(&page.namespace, &page.name).is_ok();
    let legacy = keying
        .mints_new_form()
        .then(|| keying.legacy_page(path))
        .filter(mintable);
    MigratedFile {
        own,
        legacy,
        path: Some(path_page).filter(mintable),
    }
}

/// The page IDs a run's files claim, each once. A server never retires one of them as another file's old page.
fn claimed_page_ids(listing: &[MigratedFile]) -> Vec<DocPageKey> {
    let mut claimed: Vec<DocPageKey> = listing
        .iter()
        .filter(|file| file.path.as_ref().is_some_and(|path| path != &file.own))
        .map(|file| file.own.clone())
        .collect();
    claimed.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    claimed.dedup();
    claimed
}

/// The form-migration request for a run's whole listing, in the widened shape.
fn migration_request(listing: &[MigratedFile], source_system: Option<&str>) -> FormMigrationRequest {
    FormMigrationRequest {
        files: listing.to_vec(),
        claimed: claimed_page_ids(listing),
        source_system: source_system.map(str::to_string),
    }
}

/// The files a run reads, split into the ones it writes and the whole listing.
struct Scan {
    /// `(path, content, hash)` for each file whose hash differs from what the run already holds.
    changed: Vec<(PathBuf, String, String)>,
    /// Every file the run read, changed or not, with the pages that name it.
    listing: Vec<MigratedFile>,
    /// The files the run could not read. They are not in `listing`, since it needs their content, and the deletion
    /// listing counts them as present.
    unreadable: Vec<PathBuf>,
}

/// Filter files to only those whose content hash differs from what the run already holds, and list them all.
///
/// A page-ID file also counts as changed when its entry holds a different alias form than this run mints, since its
/// chunks carry the old one. A file of a source with a fixed root counts as changed too when its entry was sent with an
/// older coordinate version, or with none, so its chunks gain the coordinates.
///
/// With `head` set, a file's content is its committed content, and a file that is not in it is skipped.
fn filter_changed(
    files: &[PathBuf],
    keying: &DocKeying,
    skip: &SkipSet,
    source_system: Option<&str>,
    head: Option<&BTreeMap<PathBuf, String>>,
) -> Scan {
    let mut scan = Scan {
        changed: Vec::new(),
        listing: Vec::new(),
        unreadable: Vec::new(),
    };
    for path in files {
        let content = match head {
            Some(contents) => contents.get(path).cloned(),
            None => fs::read_to_string(path).ok(),
        };
        let Some(content) = content else {
            scan.unreadable.push(path.clone());
            continue;
        };
        let hash = hash_content(&content);
        let rel = keying.relative_path(path).display().to_string();
        let key = doc_skip_key_for_content(keying, source_system, &content);
        scan.listing.push(migrated_file(keying, path, source_system, &content));
        let is_page_id = source_system.is_some() && content_has_page_id(&content);
        let current = skip.hash_of(&key, &rel) == Some(hash.as_str())
            && (!is_page_id || skip.has_form(&key, &rel, &keying.first_segment))
            && (!keying.records_coordinates() || skip.has_current_coordinates(&key, &rel));
        if !current {
            scan.changed.push((path.clone(), content, hash));
        }
    }
    scan
}

// ---------------------------------------------------------------------------
// Source-repo HEAD detection (best-effort)
// ---------------------------------------------------------------------------

/// Best-effort `git rev-parse HEAD` for the source directory. Returns `None`
/// when the directory is not in a git repo, when git is unavailable, or when
/// the command produces no output. Document ingestion must not require a git
/// repo, so any failure mode is silent.
fn try_resolve_head_sha(dir: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if sha.is_empty() { None } else { Some(sha) }
}

/// The committed documents a run reads in place of the working tree.
///
/// A git-source run whose target is not the identity tier writes to a layer others read. It reads one commit, so
/// uncommitted edits never reach that layer under a revision they are not at.
struct HeadDocs {
    sha: String,
    /// The committed markdown files, keyed by `directory.join(relative path)`. That is the path form the working-tree
    /// read produces, so both forms derive the same document IDs and skip keys.
    contents: BTreeMap<PathBuf, String>,
    /// The committed markdown files that are not UTF-8, keyed as `contents` is. They are not ingested, and the
    /// deletion listing counts them as present.
    unreadable: Vec<PathBuf>,
    /// The markdown files under the directory that the commit does not hold as they are on disk.
    uncommitted: Vec<UncommittedFile>,
}

/// Reads the committed tree for a run that needs it, or `None` for a run that reads the working tree.
///
/// Only a git-source run whose target is not the identity tier reads the committed tree. A run outside git has no
/// commit, and an identity-tier run keeps capturing work in progress. HEAD is resolved to one SHA here, and every blob
/// comes from it.
fn open_head_docs(setup: &RunSetup, directory: &Path, identity_target: bool) -> CliResult<Option<HeadDocs>> {
    let Some(toplevel) = setup.toplevel.as_deref() else {
        return Ok(None);
    };
    if identity_target {
        return Ok(None);
    }
    let dir_rel = directory
        .strip_prefix(toplevel)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| CliError::IngestDocs {
            reason: format!(
                "`{}` is not a UTF-8 path inside the git work tree `{}`",
                directory.display(),
                toplevel.display()
            ),
        })?;
    let sha = git_tree::resolve_head_commit(toplevel)?.ok_or_else(|| CliError::IngestDocs {
        reason: format!(
            "this checkout has no commits yet. A run that writes to a shared tier reads the committed tree, so there \
             is nothing to ingest from `{}`. Commit the documents first, or write to your own tier",
            directory.display()
        ),
    })?;
    let entries = git_tree::list_markdown(toplevel, &sha, dir_rel)?;
    let oids: Vec<String> = entries.iter().map(|entry| entry.oid.clone()).collect();
    let blobs = git_tree::read_blobs(toplevel, &oids)?;
    let mut contents = BTreeMap::new();
    let mut unreadable = Vec::new();
    for (entry, blob) in entries.iter().zip(blobs) {
        // A file that is not UTF-8 is skipped, as the working-tree read skips one it cannot read.
        match String::from_utf8(blob) {
            Ok(text) => {
                contents.insert(directory.join(&entry.path), text);
            }
            Err(_) => unreadable.push(directory.join(&entry.path)),
        }
    }
    let uncommitted = git_tree::uncommitted_markdown(toplevel, dir_rel)?;
    Ok(Some(HeadDocs {
        sha,
        contents,
        unreadable,
        uncommitted,
    }))
}

/// Tells the user which tree the run reads, and which files it left out, in text mode.
fn announce_head_read(head: Option<&HeadDocs>, json: bool) {
    let Some(head) = head else {
        return;
    };
    if json {
        return;
    }
    println!("Reading the committed tree at {}.", &head.sha[..head.sha.len().min(12)]);
    if !head.uncommitted.is_empty() {
        println!(
            "Not ingested, because they differ from that commit ({} file(s)):",
            head.uncommitted.len()
        );
        for file in &head.uncommitted {
            println!("  {} ({})", file.path, file.reason);
        }
    }
}

/// Resolve (and, when `create_if_missing`, create) the writable layer for a
/// local write through the shared get-or-create seam.
///
/// The local/no-session write keys its layer on the actor convention: an
/// identity-tier layer (the least-authoritative tier) selected by
/// `<identity_tier> = "<actor>"`, where the actor is `ELASTANE_USER` → `$USER`,
/// falling back to `"local"`. The first write creates this layer (and locks the
/// tier hierarchy); a later write resolves the same layer. `create_if_missing`
/// is `false` for dry-run, which resolves and reports without side effects.
pub(crate) fn ensure_target_layer(manager: &mut DatabaseManager, create_if_missing: bool) -> CliResult<EnsuredLayer> {
    let identity_tier = manager
        .hierarchy()
        .ok_or_else(|| CliError::IngestDocs {
            reason: "no hierarchy loaded".to_string(),
        })?
        .tiers()
        .last()
        .ok_or_else(|| CliError::IngestDocs {
            reason: "hierarchy has no tiers".to_string(),
        })?
        .clone();

    let actor = resolve_local_layer_actor().map_err(|e| CliError::IngestDocs {
        reason: format!("invalid actor identity for layer: {e}"),
    })?;
    let layer_id = LayerId::new(&actor).map_err(|e| CliError::IngestDocs {
        reason: format!("invalid actor identity for layer: {e}"),
    })?;
    let mut selectors = BTreeMap::new();
    selectors.insert(identity_tier.as_str().to_string(), actor.clone());

    manager
        .ensure_writable_layer(&layer_id, &actor, &identity_tier, None, &selectors, create_if_missing)
        .map_err(|e| CliError::IngestDocs {
            reason: format!("failed to resolve writable layer: {e}"),
        })
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

/// Entry point: run the ingest-docs pipeline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    directory: &Path,
    mode: IngestMode,
    dry_run: bool,
    instance_override: Option<&str>,
    source_system_override: Option<&str>,
    repo_name: Option<&str>,
    route_flags: &RouteFlags,
    argv_subset: Vec<String>,
    infer: bool,
    json: bool,
) -> CliResult<()> {
    let directory = directory.canonicalize().map_err(|e| CliError::IngestDocs {
        reason: format!("invalid directory `{}`: {e}", directory.display()),
    })?;
    // The directory basename. It keys the legacy doc IDs and the client state file, and it names every file's legacy
    // page when a run mints a repo-scoped form.
    let source_dir = derive_source_dir(&directory)?;

    // Detect the branch and find the one `.elastane.toml` that supplies the selectors, instance, `source_system`,
    // and default branch. A git source takes the nearest file inside the repo. Outside git, the instance and
    // `source_system` come from the ingested directory's own file only.
    let setup = ingest_route::plan_run(RunKind::Docs, &directory, route_flags)?;

    // Resolve the target instance (--instance flag > ELASTANE_INSTANCE >
    // .elastane.toml > local://default).
    let instance_str = match instance_override {
        Some(inst) => inst.to_string(),
        None => transport::resolve_instance(Some(&setup.instance_config))?,
    };
    let target = transport::resolve_instance_target(&instance_str)?;

    // Inline enrichment runs directly against the local database (the same
    // local-only path `db enrich-docs` uses), so it cannot run against a remote
    // server. Reject the combination loudly and up-front rather than ingesting
    // and silently skipping extraction.
    if infer && matches!(target, ResolvedInstance::Remote { .. }) {
        return Err(CliError::Validation {
            reason: "--infer requires a local instance; run `db enrich-docs` after a remote ingest".to_string(),
        });
    }

    // Resolve the corpus origin tag once (--source-system flag >
    // .elastane.toml > none); it is uniform per corpus, never per file.
    let resolved_source_system = resolve_source_system(source_system_override, &setup.instance_config)?;

    // Mint a single run UUID per invocation; the same UUID rides on every
    // sub-batch so the server's idempotent IngestionRun creation kicks in.
    let run_uuid = uuid::Uuid::new_v4().to_string();
    // A run that reads the committed tree records that commit instead, once its target is known.
    let source_repo_revision = try_resolve_head_sha(&directory);
    let mut ingestion_run = IngestionRunMeta {
        run_uuid: run_uuid.clone(),
        source_repo_revision,
        argv: argv_subset,
    };

    // Resolve the catch-up state file path once, target-agnostic. A run that resolved a route keeps its state in the
    // registry that holds the target layer, and never reads this file. The file serves a dry run against a database
    // with no registry, and a server that predates routing. Local mode keeps it in the per-database directory. Remote
    // mode keeps it in `$XDG_CACHE_HOME/elastane/state/{instance-key}/` so two instances stay isolated.
    let state_path: PathBuf = match &target {
        ResolvedInstance::Local { db_dir } => doc_state_path(db_dir, &source_dir),
        ResolvedInstance::Remote { base_url } => instance::ensure_remote_state_dir(base_url)
            .map_err(|e| CliError::IngestDocs {
                reason: format!("failed to prepare remote state cache: {e}"),
            })?
            .join(remote_doc_state_filename(&source_dir)),
    };

    // The repo identity names a git repo in its doc IDs, from `--repo-name` or the `origin` remote. A directory outside
    // git has none, and `--repo-name` has nothing to name there.
    let repo_identity = match setup.toplevel.as_deref() {
        Some(toplevel) => lookup_repo_identity(toplevel, repo_name)?,
        None if repo_name.is_some() => {
            return Err(CliError::IngestDocs {
                reason: format!(
                    "--repo-name names a git repo, and `{}` is outside git. Use `--source-system <name>` to name a \
                     directory outside git",
                    directory.display()
                ),
            });
        }
        None => RepoIdentity::Unknown("the directory is outside git".to_string()),
    };

    // The corpus root decides whether a corpus's chunks can carry source-relative paths. It is the nearest
    // `.elastane.toml` that sets the corpus name, and it only serves coordinates and listings. Every other setting still
    // comes from the file `plan_run` picked.
    let corpus_root = project_config::find_corpus_root(&directory);

    // The target layer's registration holds the skip entries of the keys this run may write under. The query goes out
    // before the route resolves, so it names the keys of every form the run might mint.
    let catch_up_query = CatchUpQuery {
        repo: None,
        doc_keys: doc_skip_keys(&source_dir, &setup, &repo_identity, resolved_source_system.as_deref()),
    };

    match target {
        ResolvedInstance::Local { db_dir } => {
            // Resolve the route before the skip set and the dry-run output, so every part of the run knows its target.
            let route = ingest_route::resolve_local(RunKind::Docs, &db_dir, &setup, Some(&catch_up_query))?;
            let target = route.as_ref().map(|route| &route.target);
            ingest_route::announce_target(target, json);
            let routed_layer = route.as_ref().and_then(|route| route.routed_layer.as_ref());
            let identity_target = routed_layer.is_none();

            // No route means no rules, so the run writes to the principal's own layer.
            let head = open_head_docs(&setup, &directory, identity_target)?;
            if let Some(head) = &head {
                ingestion_run.source_repo_revision = Some(head.sha.clone());
            }
            announce_head_read(head.as_ref(), json);
            let uncommitted: &[UncommittedFile] = head.as_ref().map_or(&[], |head| &head.uncommitted);

            // A local run reads the repo-scoped forms and retires their legacy pages itself, so it always mints them.
            let keying = choose_keying(
                &setup,
                &directory,
                &source_dir,
                &repo_identity,
                resolved_source_system.as_deref(),
                true,
                shared_tier(identity_target, target),
            )?
            .rooted_at(corpus_root);
            announce_unrooted_corpus(&keying, json);

            // A run over a named source with a fixed root records a listing of what it walks. The pending-run record is
            // stamped before the walk, so a file written after this moment is newer than the listing. A dry run
            // records nothing.
            let mut unlisted = if dry_run { None } else { unlisted_reason(&keying) };
            let mut wants_listing = !dry_run && unlisted.is_none();
            let mut git_run: Option<GitRun> = None;
            if wants_listing {
                match prepare_git(&keying, &setup, &directory)? {
                    GitPrep::Skip(reason) => {
                        warn_no_git_listing(&reason);
                        unlisted = Some(ListingReport::skipped(reason).announced());
                        wants_listing = false;
                    }
                    GitPrep::NotGit => {
                        ingest_listing::start_local(RunKind::Docs, &db_dir, routed_layer, &run_uuid, json, None)?;
                    }
                    GitPrep::Lineage { query, lineage } => {
                        let history = ingest_listing::start_local(
                            RunKind::Docs,
                            &db_dir,
                            routed_layer,
                            &run_uuid,
                            json,
                            Some(query),
                        )?;
                        git_run = Some(GitRun::begin(lineage, history, &keying, &setup)?);
                    }
                }
            }

            // A resolved local route keeps its skip entries in the local registry.
            let held = route.as_ref().map(|route| &route.catch_up);
            // A local registry always records the alias form of a page-ID file.
            // It records the coordinate version too.
            let skip = skip_set(mode, held, true, true, &state_path);
            let inputs = DocInputs {
                keying: &keying,
                source_system: resolved_source_system.as_deref(),
                skip: &skip,
                head: head.as_ref(),
                dry_run,
                json,
            };
            let ready = match select_documents(&inputs)? {
                DocSelection::Ready(ready) => ready,
                empty => {
                    // Files the run skips as unchanged still have other pages to retire.
                    let listing = empty.listing();
                    let migration = migrate_local_standalone(
                        &db_dir,
                        routed_layer,
                        listing,
                        resolved_source_system.as_deref(),
                        dry_run,
                    )?;
                    // A run that changed nothing still says what it saw. That is the usual deletion case.
                    let listing_report = match (wants_listing, doc_walk_of(&empty)) {
                        (true, Some(walk)) => {
                            let planned =
                                doc_listing(&keying, &setup, &directory, head.as_ref(), walk, git_run.as_ref())?;
                            if let PlannedListing::Send(payload, _) = &planned {
                                ingest_listing::complete_local(
                                    RunKind::Docs,
                                    &db_dir,
                                    routed_layer,
                                    &run_uuid,
                                    payload,
                                )?;
                            }
                            Some(ListingReport::of(&planned))
                        }
                        (true, None) => Some(ListingReport::skipped(no_files_reason(no_files_errors(&empty)))),
                        (false, _) => unlisted.clone(),
                    };
                    let extras = Extras {
                        target,
                        uncommitted,
                        migration: migration.as_ref(),
                        listing: listing_report.as_ref(),
                    };
                    return report_empty_selection(&empty, &directory, mode, extras, dry_run, json);
                }
            };
            if dry_run {
                let migration = migrate_local_standalone(
                    &db_dir,
                    routed_layer,
                    &ready.listing,
                    resolved_source_system.as_deref(),
                    true,
                )?;
                let extras = Extras {
                    target,
                    uncommitted,
                    migration: migration.as_ref(),
                    listing: None,
                };
                report_dry_run(&ready, extras, json)?;
                // Preview the layer the real run would write to or create. A routed layer already exists.
                if !json && routed_layer.is_none() {
                    let mut manager = transport::open_existing(&db_dir)?;
                    match ensure_target_layer(&mut manager, false)? {
                        EnsuredLayer::WouldCreate { layer_id, tier } => {
                            println!(
                                "Would create writable layer `{}` in tier `{}`.",
                                layer_id.as_str(),
                                tier.as_str()
                            );
                        }
                        ensured => {
                            println!("Would write to layer `{}`.", ensured.layer_id().as_str());
                        }
                    }
                }
                return Ok(());
            }
            let planned = if wants_listing {
                Some(doc_listing(
                    &keying,
                    &setup,
                    &directory,
                    head.as_ref(),
                    &ready.walk,
                    git_run.as_ref(),
                )?)
            } else {
                None
            };
            run_local(
                &db_dir,
                &ready.prepared,
                &ready.listing,
                resolved_source_system.as_deref(),
                &ingestion_run,
                ready.files_skipped,
                uncommitted,
                routed_layer,
                target,
                planned.as_ref(),
                unlisted.as_ref(),
                infer,
                json,
            )
        }
        ResolvedInstance::Remote { base_url } => {
            let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestDocs {
                reason: format!("failed to create tokio runtime: {e}"),
            })?;
            let (transport, session_id) = runtime.block_on(ingest_route::connect(&setup, &instance_str))?;

            let outcome = (|| {
                // Resolve the route before the skip set and the dry-run output, so every part of the run knows its
                // target.
                let route = runtime.block_on(ingest_route::resolve_remote(
                    RunKind::Docs,
                    &transport,
                    session_id.as_deref(),
                    &setup,
                    Some(&catch_up_query),
                ))?;
                ingest_route::announce_target(route.target.as_ref(), json);

                // The server says whether the target is the principal's own layer. A server that predates routing
                // writes there, and a response that does not say reads as a shared target.
                let head = open_head_docs(&setup, &directory, route.identity_target)?;
                if let Some(head) = &head {
                    ingestion_run.source_repo_revision = Some(head.sha.clone());
                }
                announce_head_read(head.as_ref(), json);
                let uncommitted: &[UncommittedFile] = head.as_ref().map_or(&[], |head| &head.uncommitted);

                // The repo-scoped forms are minted only against a server that says it understands them and retires
                // the legacy pages. A server that predates routing keeps the legacy form it already knows.
                let keying = choose_keying(
                    &setup,
                    &directory,
                    &source_dir,
                    &repo_identity,
                    resolved_source_system.as_deref(),
                    route.repo_scoped_doc_ids && route.server_holds_state(),
                    shared_tier(route.identity_target, route.target.as_ref()),
                )?
                .rooted_at(corpus_root);
                announce_unrooted_corpus(&keying, json);

                // A run over a named source with a fixed root records a listing, if the server takes one. The run is
                // stamped before the walk, so a file written after this moment is newer than the listing. A dry run
                // records nothing. Against a server that cannot, the run ingests as before and says so once.
                let mut unlisted = if dry_run { None } else { unlisted_reason(&keying) };
                let mut wants_listing = !dry_run && unlisted.is_none();
                let takes = if keying.form == DocIdForm::Repo {
                    route.takes_git_listings()
                } else {
                    route.takes_listings()
                };
                if wants_listing && !takes {
                    ingest_listing::warn_server_without_listings();
                    unlisted = Some(ListingReport::skipped("the server does not take source listings").announced());
                    wants_listing = false;
                }
                let mut git_run: Option<GitRun> = None;
                if wants_listing {
                    match prepare_git(&keying, &setup, &directory)? {
                        GitPrep::Skip(reason) => {
                            warn_no_git_listing(&reason);
                            unlisted = Some(ListingReport::skipped(reason).announced());
                            wants_listing = false;
                        }
                        GitPrep::NotGit => {
                            runtime.block_on(ingest_listing::start_remote(
                                RunKind::Docs,
                                &transport,
                                session_id.as_deref(),
                                &route,
                                &ingestion_run.run_uuid,
                                None,
                            ))?;
                        }
                        GitPrep::Lineage { query, lineage } => {
                            let history = runtime.block_on(ingest_listing::start_remote(
                                RunKind::Docs,
                                &transport,
                                session_id.as_deref(),
                                &route,
                                &ingestion_run.run_uuid,
                                Some(query),
                            ))?;
                            git_run = Some(GitRun::begin(lineage, history, &keying, &setup)?);
                        }
                    }
                }

                // A server that resolved the route holds the skip entries. One that predates routing holds none, so
                // the run keeps its client file and never touches the server's records.
                let held = route
                    .server_holds_state()
                    .then(|| route.catch_up.clone().unwrap_or_default());
                let skip = skip_set(
                    mode,
                    held.as_ref(),
                    route.retires_identity_forms,
                    route.source_coordinates,
                    &state_path,
                );
                let inputs = DocInputs {
                    keying: &keying,
                    source_system: resolved_source_system.as_deref(),
                    skip: &skip,
                    head: head.as_ref(),
                    dry_run,
                    json,
                };
                let mut ready = match select_documents(&inputs)? {
                    DocSelection::Ready(ready) => ready,
                    empty => {
                        // Files the run skips as unchanged still have other pages to retire.
                        let migration = runtime.block_on(send_form_migration(
                            &transport,
                            session_id.as_deref(),
                            &ingestion_run,
                            &route,
                            empty.listing(),
                            resolved_source_system.as_deref(),
                            dry_run,
                        ))?;
                        // A run that changed nothing still says what it saw. That is the usual deletion case.
                        let listing_report = match (wants_listing, doc_walk_of(&empty)) {
                            (true, Some(walk)) => {
                                let planned =
                                    doc_listing(&keying, &setup, &directory, head.as_ref(), walk, git_run.as_ref())?;
                                if let PlannedListing::Send(payload, _) = &planned {
                                    runtime.block_on(ingest_listing::complete_remote(
                                        RunKind::Docs,
                                        &transport,
                                        session_id.as_deref(),
                                        &route,
                                        &ingestion_run.run_uuid,
                                        payload,
                                    ))?;
                                }
                                Some(ListingReport::of(&planned))
                            }
                            (true, None) => Some(ListingReport::skipped(no_files_reason(no_files_errors(&empty)))),
                            (false, _) => unlisted.clone(),
                        };
                        let extras = Extras {
                            target: route.target.as_ref(),
                            uncommitted,
                            migration: migration.as_ref(),
                            listing: listing_report.as_ref(),
                        };
                        return report_empty_selection(&empty, &directory, mode, extras, dry_run, json);
                    }
                };
                if dry_run {
                    let migration = runtime.block_on(send_form_migration(
                        &transport,
                        session_id.as_deref(),
                        &ingestion_run,
                        &route,
                        &ready.listing,
                        resolved_source_system.as_deref(),
                        true,
                    ))?;
                    let extras = Extras {
                        target: route.target.as_ref(),
                        uncommitted,
                        migration: migration.as_ref(),
                        listing: None,
                    };
                    return report_dry_run(&ready, extras, json);
                }
                let planned = if wants_listing {
                    Some(doc_listing(
                        &keying,
                        &setup,
                        &directory,
                        head.as_ref(),
                        &ready.walk,
                        git_run.as_ref(),
                    )?)
                } else {
                    None
                };
                runtime.block_on(run_remote(
                    &transport,
                    session_id.as_deref(),
                    &base_url,
                    &ready.prepared,
                    &ready.listing,
                    resolved_source_system.as_deref(),
                    &ingestion_run,
                    &route,
                    &mut ready.client_state,
                    &state_path,
                    ready.files_skipped,
                    uncommitted,
                    planned.as_ref(),
                    unlisted.as_ref(),
                    json,
                ))
            })();

            if let Some(sid) = session_id.as_deref() {
                runtime.block_on(destroy_session(&transport, sid));
            }
            outcome
        }
    }
}

/// The files a run may skip.
///
/// A bulk run skips nothing. A catch-up run skips what the target holds, which is the server's or the local registry's
/// skip entries once the route resolved. Against a server that predates routing it is the client file.
///
/// `forms_recorded` says the target records the alias form of a page-ID file's entry. `versions_recorded` says it
/// records the coordinate version of an entry.
fn skip_set(
    mode: IngestMode,
    held: Option<&elastane_protocol::CatchUpState>,
    forms_recorded: bool,
    versions_recorded: bool,
    state_path: &Path,
) -> SkipSet {
    match (mode, held) {
        (IngestMode::Bulk, Some(_)) => SkipSet::held_empty(),
        (IngestMode::Bulk, None) => SkipSet::Client(DocState::default()),
        (IngestMode::CatchUp, Some(state)) => SkipSet::held(state, forms_recorded, versions_recorded),
        (IngestMode::CatchUp, None) => SkipSet::Client(load_doc_state(state_path)),
    }
}

/// What a run needs to choose its documents.
#[derive(Clone, Copy)]
struct DocInputs<'a> {
    keying: &'a DocKeying,
    source_system: Option<&'a str>,
    skip: &'a SkipSet,
    /// The committed documents to read in place of the working tree.
    head: Option<&'a HeadDocs>,
    dry_run: bool,
    json: bool,
}

/// The documents a run ingests, or why it ingests none.
enum DocSelection {
    /// The directory holds no markdown files. A run that finds none records no deletion listing, since an empty or
    /// missing directory is more often a wrong path than a deletion.
    NoFiles {
        /// The errors the walk hit. They are reported with the reason no listing was recorded.
        walk_errors: Vec<String>,
    },
    /// Every file is up to date.
    NothingChanged {
        files_skipped: usize,
        /// Every file the run read, for the form migration.
        listing: Vec<MigratedFile>,
        /// Every file the walk found, for the deletion listing.
        walk: DeletionWalk,
    },
    Ready(ReadyDocs),
}

impl DocSelection {
    /// The files the form migration covers, whatever the selection.
    fn listing(&self) -> &[MigratedFile] {
        match self {
            Self::NoFiles { .. } => &[],
            Self::NothingChanged { listing, .. } => listing,
            Self::Ready(ready) => &ready.listing,
        }
    }
}

/// What a selection walked, or `None` when the walk found no files.
fn doc_walk_of(selection: &DocSelection) -> Option<&DeletionWalk> {
    match selection {
        DocSelection::NothingChanged { walk, .. } => Some(walk),
        DocSelection::Ready(ready) => Some(&ready.walk),
        DocSelection::NoFiles { .. } => None,
    }
}

/// The errors the walk hit when it found no files.
fn no_files_errors(selection: &DocSelection) -> &[String] {
    match selection {
        DocSelection::NoFiles { walk_errors } => walk_errors,
        _ => &[],
    }
}

/// What a directory walk saw of the source, for the deletion listing.
#[derive(Debug, Clone, Default)]
struct DeletionWalk {
    /// Every file the walk found, readable or not, as the walk produced the path.
    files: Vec<PathBuf>,
    /// The files among them that could not be read. They are still present.
    unreadable: Vec<PathBuf>,
    /// The errors the walk hit. A walk that hit one may have missed files, so it makes the listing incomplete.
    errors: Vec<String>,
}

struct ReadyDocs {
    prepared: Vec<SourceDocument>,
    /// The client state file's content, when the run keeps its state there. A run against a target that holds its own
    /// skip entries has none.
    client_state: Option<DocState>,
    files_skipped: usize,
    total_chunks: usize,
    /// Every file the run read, changed or skipped, for the form migration.
    listing: Vec<MigratedFile>,
    /// Every file the walk found, for the deletion listing.
    walk: DeletionWalk,
}

/// Discovers the documents, applies the catch-up skip set, and builds the source documents.
fn select_documents(inputs: &DocInputs<'_>) -> CliResult<DocSelection> {
    let DocInputs {
        keying,
        source_system,
        skip,
        head,
        dry_run,
        json,
    } = *inputs;

    let head_contents = head.map(|head| &head.contents);
    let (mut all_files, mut walk) = match head {
        Some(head) => (
            head.contents.keys().cloned().collect::<Vec<_>>(),
            DeletionWalk {
                files: head.unreadable.clone(),
                unreadable: head.unreadable.clone(),
                errors: Vec::new(),
            },
        ),
        None => {
            let found = discover_documents(&keying.directory, "**/*.md")?;
            (
                found.files,
                DeletionWalk {
                    errors: found.errors,
                    ..DeletionWalk::default()
                },
            )
        }
    };
    if all_files.is_empty() && walk.files.is_empty() {
        return Ok(DocSelection::NoFiles {
            walk_errors: walk.errors,
        });
    }
    walk.files.extend(all_files.iter().cloned());

    sort_by_date(&mut all_files, head_contents);

    let client_state = match skip {
        SkipSet::Client(state) => Some(state.clone()),
        SkipSet::Held { .. } => None,
    };

    let Scan {
        changed: to_process,
        listing,
        unreadable,
    } = filter_changed(&all_files, keying, skip, source_system, head_contents);
    walk.unreadable.extend(unreadable);

    let files_skipped = all_files.len() - to_process.len();
    let total = to_process.len();

    if to_process.is_empty() {
        return Ok(DocSelection::NothingChanged {
            files_skipped,
            listing,
            walk,
        });
    }

    let mut prepared: Vec<SourceDocument> = Vec::new();
    let mut total_chunks = 0usize;

    for (path, content, hash) in &to_process {
        let (frontmatter, body) = extract_frontmatter(content)?;
        let doc = build_source_document(
            keying.relative_path(path),
            keying,
            source_system,
            &frontmatter,
            body,
            hash,
            DEFAULT_CHUNK_MAX_TOKENS,
        )?;
        let doc_chunks: usize = doc.sections.iter().map(|s| s.chunks.len()).sum();

        if dry_run && !json {
            println!(
                "[{}/{}] {} ({} chunks)",
                prepared.len() + 1,
                total,
                doc.relative_path,
                doc_chunks
            );
        }

        total_chunks += doc_chunks;
        prepared.push(doc);
    }

    Ok(DocSelection::Ready(ReadyDocs {
        prepared,
        client_state,
        files_skipped,
        total_chunks,
        listing,
        walk,
    }))
}

/// What a run prints besides its counts: the target, the files it left out, the form migration, and the listing.
#[derive(Clone, Copy, Default)]
struct Extras<'a> {
    target: Option<&'a TargetReport>,
    uncommitted: &'a [UncommittedFile],
    migration: Option<&'a FormMigrationReport>,
    /// What the run did about its deletion listing. `None` for a dry run, which records none.
    listing: Option<&'a ListingReport>,
}

/// The source-relative directory a run walked, with `/` separators and no trailing slash. It is empty for the source's
/// root.
fn listing_scope(keying: &DocKeying, directory: &Path) -> Option<String> {
    let relative = directory.strip_prefix(&keying.path_root).ok()?.to_str()?;
    Some(relative.replace('\\', "/").trim_matches('/').to_string())
}

/// Turns what a run walked into the listing it sends, or the reason it sends none.
///
/// Every file the walk found is listed, whether the run read it or not. For a git source each entry records whether
/// git tracked the file at HEAD, and the listing records HEAD. A walk that hit errors may have missed files, so it
/// makes no listing.
fn doc_listing(
    keying: &DocKeying,
    setup: &RunSetup,
    directory: &Path,
    head: Option<&HeadDocs>,
    walk: &DeletionWalk,
    git: Option<&GitRun>,
) -> CliResult<PlannedListing> {
    if let Some(first) = walk.errors.first() {
        return Ok(PlannedListing::Skip(format!(
            "the directory walk hit {} error(s), the first being {first}",
            walk.errors.len()
        )));
    }
    let Some(scope) = listing_scope(keying, directory) else {
        return Ok(PlannedListing::Skip(format!(
            "`{}` is not inside the source root `{}`",
            directory.display(),
            keying.path_root.display()
        )));
    };
    let (revision, tracked) = match setup.toplevel.as_deref() {
        Some(toplevel) => {
            let sha = match head {
                Some(head) => Some(head.sha.clone()),
                None => git_tree::resolve_head_commit(toplevel)?,
            };
            // A checkout with no commit tracks nothing at HEAD.
            let tracked: std::collections::BTreeSet<String> = match &sha {
                Some(sha) => git_tree::list_markdown(toplevel, sha, &scope)?
                    .into_iter()
                    .map(|entry| {
                        if scope.is_empty() {
                            entry.path
                        } else {
                            format!("{scope}/{}", entry.path)
                        }
                    })
                    .collect(),
                None => std::collections::BTreeSet::new(),
            };
            (sha, Some(tracked))
        }
        None => (None, None),
    };
    // A git repo's listing reports its lineage and the history it tested against this checkout.
    let git_facts = match (git, setup.toplevel.as_deref(), revision.as_deref()) {
        (Some(git), Some(toplevel), Some(revision)) => Some(git_lineage::facts_for(
            toplevel,
            revision,
            &scope,
            &git.lineage,
            &git.history,
        )?),
        _ => None,
    };
    let relative = |path: &Path| keying.relative_path(path).display().to_string().replace('\\', "/");
    let mut entries: Vec<ListingEntry> = walk
        .files
        .iter()
        .map(|path| {
            let path = relative(path);
            ListingEntry {
                tracked: tracked.as_ref().map(|set| set.contains(&path)),
                path,
            }
        })
        .collect();
    // A working-tree walk cannot see a tracked file that a sparse checkout, or a skip-worktree bit, keeps out of the
    // tree. That file is present in the checkout's commit, so it is listed as present and tracked. Only a file git
    // removed from the index or the tree counts as deleted.
    if head.is_none()
        && keying.form == DocIdForm::Repo
        && let Some(toplevel) = setup.toplevel.as_deref()
    {
        let walked: HashSet<String> = entries.iter().map(|entry| entry.path.clone()).collect();
        for path in git_tree::skip_worktree_markdown(toplevel, &scope)? {
            if elastane_core::path_under(&scope, &path) && !walked.contains(&path) {
                entries.push(ListingEntry {
                    tracked: tracked.as_ref().map(|set| set.contains(&path)),
                    path,
                });
            }
        }
    }
    Ok(PlannedListing::Send(
        Box::new(ListingPayload {
            kind: ListingSourceKind::Doc,
            source: keying.first_segment.clone(),
            scope,
            revision,
            base_url: None,
            entries,
            git: git_facts,
            default_branch: setup.default_branch.clone(),
        }),
        walk.unreadable.iter().map(|path| relative(path)).collect(),
    ))
}

/// Why a run records no listing when the walk found no files.
fn no_files_reason(walk_errors: &[String]) -> String {
    match walk_errors.first() {
        Some(first) => format!(
            "the directory walk found no markdown files and hit {} error(s), the first being {first}",
            walk_errors.len()
        ),
        None => "the walk found no markdown files, which is more often a wrong path than a deletion".to_string(),
    }
}

/// Why a run over this keying cannot record a listing, or `None` when it can.
fn unlisted_reason(keying: &DocKeying) -> Option<ListingReport> {
    match keying.source_root() {
        SourceRoot::Fixed => None,
        SourceRoot::Unrooted(reason) => {
            let report = ListingReport::skipped(format!("the source has no fixed root, because {reason}"));
            // A named corpus already got a note that says so.
            Some(if keying.form == DocIdForm::Corpus {
                report.announced()
            } else {
                report
            })
        }
    }
}

/// What a run knows about git before it starts its listing.
enum GitPrep {
    /// The source is not a git repo, so its listing follows one timeline.
    NotGit,
    /// A git repo run that records no listing, for this reason.
    Skip(String),
    /// A git repo run: what to ask the server for, and the lineage it belongs to.
    Lineage {
        query: ListingHistoryQuery,
        lineage: GitLineageDto,
    },
}

/// The lineage of a git repo run and the history the server returned for it.
struct GitRun {
    lineage: GitLineageDto,
    history: ListingHistoryDto,
}

/// Decides, before the run starts its listing, whether it is a git repo run and which lineage it belongs to.
///
/// A shallow clone and a detached HEAD with no `--branch` record no listing. A checkout with no commit has no revision
/// to list.
fn prepare_git(keying: &DocKeying, setup: &RunSetup, directory: &Path) -> CliResult<GitPrep> {
    let Some(toplevel) = setup.toplevel.as_deref().filter(|_| keying.form == DocIdForm::Repo) else {
        return Ok(GitPrep::NotGit);
    };
    let Some(scope) = listing_scope(keying, directory) else {
        return Ok(GitPrep::Skip(format!(
            "`{}` is not inside the source root `{}`",
            directory.display(),
            keying.path_root.display()
        )));
    };
    if git_tree::resolve_head_commit(toplevel)?.is_none() {
        return Ok(GitPrep::Skip("the repository has no commit yet".to_string()));
    }
    // A `--no-checkout` clone has an empty index, so every tracked file is missing from the working tree. Nothing in the
    // tree can tell a deletion from a file that was never checked out.
    if git_tree::index_is_empty(toplevel)? {
        return Ok(GitPrep::Skip(
            "nothing is checked out here (the index is empty, as after `git clone --no-checkout`), so the working tree \
             cannot show which tracked files were deleted"
                .to_string(),
        ));
    }
    Ok(match git_lineage::plan_lineage(toplevel, &setup.source)? {
        Ok(lineage) => GitPrep::Lineage {
            query: ListingHistoryQuery {
                source: keying.first_segment.clone(),
                scope,
                lineage: lineage.clone(),
            },
            lineage,
        },
        Err(reason) => GitPrep::Skip(reason),
    })
}

/// Tells the user, on stderr, that a git run records no listing, and why.
fn warn_no_git_listing(reason: &str) {
    eprintln!("warning: deletion detection is off for this run, because {reason}");
}

impl GitRun {
    /// Joins the lineage to the history the server answered with, and tells the user when this is the first run of the
    /// source in the layer and its history was ingested before under another identity.
    fn begin(
        lineage: GitLineageDto,
        history: Option<ListingHistoryDto>,
        keying: &DocKeying,
        setup: &RunSetup,
    ) -> CliResult<Self> {
        let history = history.unwrap_or_default();
        if let Some(toplevel) = setup.toplevel.as_deref()
            && !history.rename_candidates.is_empty()
            && let Some(revision) = git_tree::resolve_head_commit(toplevel)?
        {
            let earlier = git_lineage::earlier_identities(toplevel, &revision, &history);
            git_lineage::announce_earlier_identities(&keying.first_segment, &earlier);
        }
        Ok(Self { lineage, history })
    }
}

/// Tells the user, in text mode, what the run did about its deletion listing.
fn announce_listing(listing: Option<&ListingReport>, json: bool) {
    if json {
        return;
    }
    if let Some(listing) = listing {
        listing.announce();
    }
}

/// The shared tier a run writes, when its target is not the principal's own layer.
fn shared_tier(identity_target: bool, target: Option<&TargetReport>) -> Option<&str> {
    (!identity_target).then(|| target.map_or("shared", |target| target.tier.as_str()))
}

/// Tells the user, in text mode, that a named corpus has no fixed root.
fn announce_unrooted_corpus(keying: &DocKeying, json: bool) {
    if json {
        return;
    }
    if let Some(note) = keying.unrooted_corpus_note() {
        println!("{note}");
    }
}

/// Tells the user what the form migration found or did, in text mode.
fn announce_migration(migration: Option<&FormMigrationReport>, dry_run: bool, json: bool) {
    let Some(report) = migration else {
        return;
    };
    if json || (report.targets == 0 && report.own_not_live == 0) {
        return;
    }
    if dry_run {
        println!(
            "Form migration: {} page(s) of another identity form would be retired. {} file(s) have no live page of \
             their own yet.",
            report.targets, report.own_not_live
        );
    } else {
        println!(
            "Form migration: retired {} page(s) of another identity form ({} section(s), {} link(s) to their \
             successors). {} file(s) kept their other pages because their own page is not live.",
            report.targets, report.retired_nodes, report.edges, report.own_not_live
        );
    }
}

/// Reports a selection that holds nothing to ingest.
fn report_empty_selection(
    selection: &DocSelection,
    directory: &Path,
    mode: IngestMode,
    extras: Extras<'_>,
    dry_run: bool,
    json: bool,
) -> CliResult<()> {
    match selection {
        DocSelection::NoFiles { .. } => {
            if json {
                emit_run_json_local(0, 0, 0, 0, &[], extras)?;
            } else {
                println!("No markdown files found in {}.", directory.display());
                announce_listing(extras.listing, json);
            }
        }
        DocSelection::NothingChanged { files_skipped, .. } => {
            if json {
                emit_run_json_local(0, 0, 0, *files_skipped, &[], extras)?;
            } else {
                println!(
                    "No {}files to ingest ({} already up-to-date).",
                    if matches!(mode, IngestMode::CatchUp) {
                        "changed "
                    } else {
                        ""
                    },
                    files_skipped
                );
                announce_migration(extras.migration, dry_run, json);
                announce_listing(extras.listing, json);
            }
        }
        DocSelection::Ready(_) => {}
    }
    Ok(())
}

fn report_dry_run(ready: &ReadyDocs, extras: Extras<'_>, json: bool) -> CliResult<()> {
    let total = ready.prepared.len();
    if json {
        emit_run_json_local(total, ready.total_chunks, 0, ready.files_skipped, &[], extras)?;
    } else {
        println!(
            "\nDry run: {} files, {} chunks would be ingested, {} skipped",
            total, ready.total_chunks, ready.files_skipped
        );
        announce_migration(extras.migration, true, json);
    }
    Ok(())
}

#[derive(Serialize)]
struct IngestDocsOutput<'a> {
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a TargetReport>,
    #[serde(skip_serializing_if = "<[UncommittedFile]>::is_empty")]
    uncommitted_not_ingested: &'a [UncommittedFile],
    #[serde(skip_serializing_if = "Option::is_none")]
    form_migration: Option<&'a FormMigrationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listing: Option<&'a ListingReport>,
    errors: &'a [String],
}

#[derive(Serialize)]
struct IngestDocsRemoteOutput<'a> {
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    sub_batches_sent: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a TargetReport>,
    #[serde(skip_serializing_if = "<[UncommittedFile]>::is_empty")]
    uncommitted_not_ingested: &'a [UncommittedFile],
    #[serde(skip_serializing_if = "Option::is_none")]
    form_migration: Option<&'a FormMigrationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listing: Option<&'a ListingReport>,
    errors: &'a [String],
}

/// Inline-enrichment counters folded into the local run's JSON output, present
/// only when `--infer` ran.
#[derive(Serialize)]
struct IngestDocsEnrichment {
    chunks_enriched: u64,
    facts_extracted: u64,
    facts_new: u64,
    derived_from_created: u64,
}

#[derive(Serialize)]
struct IngestDocsEnrichedOutput<'a> {
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrichment: Option<IngestDocsEnrichment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a TargetReport>,
    #[serde(skip_serializing_if = "<[UncommittedFile]>::is_empty")]
    uncommitted_not_ingested: &'a [UncommittedFile],
    #[serde(skip_serializing_if = "Option::is_none")]
    form_migration: Option<&'a FormMigrationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listing: Option<&'a ListingReport>,
    errors: &'a [String],
}

fn emit_run_json_local_enriched(
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    enrich: Option<&crate::enrich_docs_cmd::LayerCounts>,
    errors: &[String],
    extras: Extras<'_>,
) -> CliResult<()> {
    let output = IngestDocsEnrichedOutput {
        processed,
        chunks,
        already_ingested,
        skipped,
        enrichment: enrich.map(|c| IngestDocsEnrichment {
            chunks_enriched: c.chunks_scanned,
            facts_extracted: c.facts_extracted,
            facts_new: c.facts_new,
            derived_from_created: c.derived_from_created,
        }),
        target: extras.target,
        uncommitted_not_ingested: extras.uncommitted,
        form_migration: extras.migration,
        listing: extras.listing,
        errors,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| CliError::IngestDocs {
            reason: format!("failed to serialize ingest report as JSON: {e}"),
        })?,
    );
    Ok(())
}

fn emit_run_json_local(
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    errors: &[String],
    extras: Extras<'_>,
) -> CliResult<()> {
    let output = IngestDocsOutput {
        processed,
        chunks,
        already_ingested,
        skipped,
        target: extras.target,
        uncommitted_not_ingested: extras.uncommitted,
        form_migration: extras.migration,
        listing: extras.listing,
        errors,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| CliError::IngestDocs {
            reason: format!("failed to serialize ingest report as JSON: {e}"),
        })?,
    );
    Ok(())
}

fn emit_run_json_remote(
    processed: usize,
    chunks: usize,
    already_ingested: usize,
    skipped: usize,
    sub_batches_sent: usize,
    errors: &[String],
    extras: Extras<'_>,
) -> CliResult<()> {
    let output = IngestDocsRemoteOutput {
        processed,
        chunks,
        already_ingested,
        skipped,
        sub_batches_sent,
        target: extras.target,
        uncommitted_not_ingested: extras.uncommitted,
        form_migration: extras.migration,
        listing: extras.listing,
        errors,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| CliError::IngestDocs {
            reason: format!("failed to serialize ingest report as JSON: {e}"),
        })?,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Local (direct-DB) ingestion path
// ---------------------------------------------------------------------------

/// Open handles and tallies returned by [`persist_documents_local`].
///
/// The live `manager`, `stack`, and `runtime` are handed back so a caller can
/// keep working against the same open database — the Markdown path reuses them
/// for inline `--infer` enrichment without reopening — and `results` carries the
/// per-chunk responses (their canonical IDs scope that enrichment pass).
pub(crate) struct LocalPersistResult {
    pub manager: DatabaseManager,
    pub stack: LayerStack,
    pub runtime: tokio::runtime::Runtime,
    pub layer_id: LayerId,
    pub results: Vec<MemoryAddResponse>,
    pub processed: usize,
    pub chunk_count: usize,
    pub already_ingested: usize,
}

/// Persist prepared documents through the in-process add-batch service: resolve
/// (creating on first write) the writable layer, load the same secret-scan
/// policy/context/allowlist a server would, scan, and persist.
///
/// This is the shared persistence core the Markdown ingest path and the wiki
/// connector runner both build on, so neither re-implements layer resolution,
/// secret scanning, or persistence. Sync-state bookkeeping (which files/pages
/// have been seen) is the caller's concern — this core only writes memories.
///
/// A `routed_layer` is a shared layer the run's route chose. It already exists, is never created here, and gets its
/// `Memory` text index declared. With none, the principal's own layer is get-or-create.
pub(crate) fn persist_documents_local(
    db_dir: &Path,
    prepared: &[SourceDocument],
    ingestion_run: &IngestionRunMeta,
    routed_layer: Option<&LayerId>,
    json: bool,
) -> CliResult<LocalPersistResult> {
    if !json {
        println!(
            "Note: local-mode ingestion does not generate embeddings. \
             Use --instance http(s)://... or run a separate embedding pass for these memories to be searchable."
        );
    }

    let mut manager = transport::open_existing(db_dir)?;
    let layer_id = match routed_layer {
        Some(layer_id) => layer_id.clone(),
        None => {
            let ensured = ensure_target_layer(&mut manager, true)?;
            if let EnsuredLayer::Created { layer_id, tier, .. } = &ensured
                && !json
            {
                println!(
                    "Created writable layer `{}` in tier `{}`.",
                    layer_id.as_str(),
                    tier.as_str()
                );
            }
            ensured.layer_id().clone()
        }
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64;

    // Read the same secret-scan policy, context window, and allowlist the server
    // loads from the registry, so a local run scans, redacts, and rejects
    // identically to a remote one.
    let (policy, context_chars, allowlist_records, embedding_config_id) = match manager.registry() {
        Some(registry) => (
            registry.load_secret_scan_policy().unwrap_or_default(),
            registry
                .load_secret_scan_context_chars()
                .unwrap_or(elastane_secret_scanner::DEFAULT_CONTEXT_CHARS),
            registry.load_active_allowlist(now_ms).unwrap_or_default(),
            registry.current_embedding_config_id().ok().flatten(),
        ),
        None => (
            SecretScanPolicy::default(),
            elastane_secret_scanner::DEFAULT_CONTEXT_CHARS,
            Vec::new(),
            None,
        ),
    };

    let timeline_db = manager.open_timeline().map_err(|e| CliError::IngestDocs {
        reason: format!("failed to open timeline: {e}"),
    })?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| CliError::IngestDocs {
        reason: format!("failed to load timeline: {e}"),
    })?;
    let mut stack = manager.build_layer_stack().map_err(|e| CliError::IngestDocs {
        reason: format!("failed to build layer stack: {e}"),
    })?;
    stack.set_timeline(Arc::new(timeline));
    if routed_layer.is_some() {
        ingest_route::declare_routed_layer_indexes(&stack, &layer_id);
    }

    // Local ingestion has no authenticated principal, so the operator recorded as
    // ingest-run provenance is the OS user/hostname — what the server records for
    // an unauthenticated call.
    let operator = resolve_operator_identity(None);

    // A local run scans `cites` in the same binary, so it always writes them.
    let items = source_documents_to_items(prepared, true);

    // The document scanner is async, so the scan step runs on a short-lived
    // runtime; local mode supplies no embedding provider, so nothing is embedded.
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestDocs {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    let prepared_batch = runtime
        .block_on(crate::memory_ingest::prepare_batch(
            items,
            &allowlist_records,
            policy,
            context_chars,
            &layer_id,
            None,
            embedding_config_id,
            None,
            false,
        ))
        .map_err(|e| CliError::IngestDocs { reason: e.to_string() })?;

    let results = crate::memory_ingest::persist_batch(
        &mut stack,
        prepared_batch,
        &layer_id,
        Some(ingestion_run),
        Some(&operator),
        &operator.identity,
        embedding_config_id,
        policy,
        false,
        now_ms,
        &mut |_, _, _| {},
    )
    .map_err(|e| CliError::IngestDocs { reason: e.to_string() })?;

    let processed = prepared.len();
    // Mirror the remote counters: a no-op upsert is an "already ingested" chunk,
    // anything else (insert, update, rejection) counts as a processed chunk.
    let mut chunk_count = 0usize;
    let mut already_ingested = 0usize;
    for result in &results {
        match result.upsert_outcome {
            Some(UpsertOutcome::Unchanged) => already_ingested += 1,
            _ => chunk_count += 1,
        }
    }

    Ok(LocalPersistResult {
        manager,
        stack,
        runtime,
        layer_id,
        results,
        processed,
        chunk_count,
        already_ingested,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_local(
    db_dir: &Path,
    prepared: &[SourceDocument],
    listing: &[MigratedFile],
    source_system: Option<&str>,
    ingestion_run: &IngestionRunMeta,
    files_skipped: usize,
    uncommitted: &[UncommittedFile],
    routed_layer: Option<&LayerId>,
    target: Option<&TargetReport>,
    planned_listing: Option<&PlannedListing>,
    unlisted: Option<&ListingReport>,
    infer: bool,
    json: bool,
) -> CliResult<()> {
    let LocalPersistResult {
        manager,
        stack,
        runtime,
        layer_id,
        results,
        processed,
        chunk_count,
        already_ingested,
    } = persist_documents_local(db_dir, prepared, ingestion_run, routed_layer, json)?;

    // The batch is all-or-nothing — any persist error early-returns above — so on reaching here every document was
    // written, except the chunks a secret scan rejected. Record each file's hash so a later catch-up run skips it, and
    // leave out a file with a rejected chunk, which did not land whole. Opening the database above needs a registry,
    // so a local write always has one to record into.
    let files = doc_file_entries(&prepared.iter().collect::<Vec<_>>(), true);
    let registry = manager.registry().ok_or_else(|| CliError::IngestDocs {
        reason: "registry unavailable after opening database".to_string(),
    })?;
    crate::ingest_state::record(registry, &layer_id, None, &files, &results)
        .map_err(|e| CliError::IngestDocs { reason: e.to_string() })?;

    // Retire the other pages that name every file in the run's listing, changed or skipped, once its own page is live.
    let migration = if listing.is_empty() {
        None
    } else {
        Some(
            crate::ingest_state::migrate_forms(
                &stack,
                registry,
                &layer_id,
                &migration_request(listing, source_system),
                false,
            )
            .map_err(|e| CliError::IngestDocs { reason: e.to_string() })?,
        )
    };
    // Record what the run saw of its source. The run's content has landed, so the listing is last.
    let listing_report = match planned_listing {
        Some(planned) => {
            if let PlannedListing::Send(payload, _) = planned {
                ingest_listing::complete_in_registry(
                    RunKind::Docs,
                    registry,
                    &layer_id,
                    &ingestion_run.run_uuid,
                    payload,
                )?;
            }
            Some(ListingReport::of(planned))
        }
        None => unlisted.cloned(),
    };
    let extras = Extras {
        target,
        uncommitted,
        migration: migration.as_ref(),
        listing: listing_report.as_ref(),
    };

    // Inline enrichment runs the same local-only extraction pass `db enrich-docs`
    // runs, scoped to just the chunks this invocation wrote. The open stack,
    // manager lock, and runtime are reused. The remote guard in `run` already
    // rejected `--infer` against a server, so reaching here means a local target.
    let enrich = if infer {
        let chunk_cids: std::collections::HashSet<String> = results
            .iter()
            .map(|r| r.canonical_id.clone())
            .filter(|cid| !cid.is_empty())
            .collect();
        let registry = manager.registry().ok_or_else(|| CliError::IngestDocs {
            reason: "registry unavailable after opening database".to_string(),
        })?;
        let provider = runtime
            .block_on(crate::serve::build_extraction_provider(registry))
            .map_err(|reason| CliError::Validation { reason })?
            .ok_or_else(|| CliError::Validation {
                reason: "no extraction provider configured; --infer requires one".to_string(),
            })?;
        Some(crate::enrich_docs_cmd::enrich_layer(
            &runtime,
            &stack,
            layer_id.as_str(),
            Some(provider.as_ref()),
            Some(&chunk_cids),
            false,
            crate::enrich_docs_cmd::ENRICH_ACTOR,
        )?)
    } else {
        None
    };

    if json {
        emit_run_json_local_enriched(
            processed,
            chunk_count,
            already_ingested,
            files_skipped,
            enrich.as_ref(),
            &[],
            extras,
        )?;
    } else {
        println!(
            "\nDone: {} files, {} chunks ingested, {} already ingested, {} skipped",
            processed, chunk_count, already_ingested, files_skipped
        );
        announce_migration(extras.migration, false, json);
        announce_listing(extras.listing, json);
        if let Some(counts) = &enrich {
            println!(
                "Enriched {} chunk(s): minted {} new fact(s), anchored {} DERIVED_FROM edge(s).",
                counts.chunks_scanned, counts.facts_new, counts.derived_from_created,
            );
            if counts.facts_new > 0 {
                println!("Facts were minted without embeddings; run `db reembed` to index them for semantic search.");
            }
        }
    }

    Ok(())
}

/// Runs the form migration of a local run that wrote nothing: every file was up to date, or it is a dry run.
///
/// It opens the database and builds the layer stack the way a write does. Nothing in the layer's registration changes,
/// so a database with no registry, or a target layer that does not exist yet, has nothing to retire and gives `None`.
fn migrate_local_standalone(
    db_dir: &Path,
    routed_layer: Option<&LayerId>,
    listing: &[MigratedFile],
    source_system: Option<&str>,
    dry_run: bool,
) -> CliResult<Option<FormMigrationReport>> {
    let fail = |reason: String| CliError::IngestDocs { reason };
    if listing.is_empty() || !elastane_engine::registry_present(db_dir) {
        return Ok(None);
    }
    let mut manager = transport::open_existing(db_dir)?;
    let layer_id = match routed_layer {
        Some(layer_id) => layer_id.clone(),
        None => match ensure_target_layer(&mut manager, false)? {
            EnsuredLayer::WouldCreate { .. } => return Ok(None),
            ensured => ensured.layer_id().clone(),
        },
    };
    let mut stack = manager
        .build_layer_stack()
        .map_err(|e| fail(format!("failed to build layer stack: {e}")))?;
    if !dry_run {
        let timeline_db = manager
            .open_timeline()
            .map_err(|e| fail(format!("failed to open timeline: {e}")))?;
        let timeline = Timeline::from_db(timeline_db).map_err(|e| fail(format!("failed to load timeline: {e}")))?;
        stack.set_timeline(Arc::new(timeline));
    }
    let registry = manager
        .registry()
        .ok_or_else(|| fail("registry unavailable after opening database".to_string()))?;
    let request = migration_request(listing, source_system);
    crate::ingest_state::migrate_forms(&stack, registry, &layer_id, &request, dry_run)
        .map(Some)
        .map_err(|e| fail(e.to_string()))
}

// ---------------------------------------------------------------------------
// Remote (HTTP) ingestion path
// ---------------------------------------------------------------------------

/// Tallies returned by [`persist_documents_remote`].
pub(crate) struct RemotePersistResult {
    pub processed: usize,
    pub chunk_count: usize,
    pub already_ingested: usize,
    pub sub_batches: usize,
    /// The relative paths of files that had a chunk rejected by the secret scan. Such a file did not land whole.
    pub rejected_files: Vec<String>,
}

/// The number of chunks a document holds, which is the number of items it becomes.
fn chunk_total(doc: &SourceDocument) -> usize {
    doc.sections.iter().map(|section| section.chunks.len()).sum()
}

/// Describes each document as a file of consecutive items, starting at item 0.
///
/// The items are the documents' chunks in order, as [`source_documents_to_items`] flattens them. The key is the first
/// segment of the file's doc IDs, which is what the server files its skip entry under.
///
/// With `with_forms`, a page-ID file also names the first segment of the path-form key its chunks were minted with,
/// which the target records beside the hash. A target that does not record it must not be sent the field.
///
/// A file whose chunks carry coordinates also names the coordinate version. A target that does not record it must not be
/// sent the field either.
fn doc_file_entries(docs: &[&SourceDocument], with_forms: bool) -> Vec<DocFileDone> {
    let mut first_item = 0usize;
    let mut entries = Vec::new();
    for doc in docs {
        let item_count = chunk_total(doc);
        // A file with no chunks gets no entry. The server refuses one, and sending the file again costs nothing.
        if item_count > 0 {
            entries.push(DocFileDone {
                key: doc_skip_key(&doc.source_dir, &doc.source_system, doc.source_page_id.is_some()),
                relative_path: doc.relative_path.clone(),
                content_hash: doc.content_hash.clone(),
                first_item,
                item_count,
                alias_form: (with_forms && doc.source_page_id.is_some()).then(|| doc.source_dir.clone()),
                // The chunks carry coordinates, so the target may record that this file gained them.
                coordinate_version: doc
                    .coordinates
                    .is_some()
                    .then_some(elastane_core::COORDINATE_SCHEMA_VERSION),
            });
        }
        first_item += item_count;
    }
    entries
}

/// The paths of the files that have a rejected chunk among their items in `results`.
fn rejected_paths<'a>(files: &'a [DocFileDone], results: &[MemoryAddResponse]) -> HashSet<&'a str> {
    files
        .iter()
        .filter(|file| {
            results
                .get(file.first_item..file.first_item + file.item_count)
                .is_some_and(|chunks| chunks.iter().any(|result| result.rejection.is_some()))
        })
        .map(|file| file.relative_path.as_str())
        .collect()
}

/// One request's items, and the whole files among them that earn a skip entry.
struct DocBatch {
    items: Vec<MemoryAddRequest>,
    files: Vec<DocFileDone>,
}

/// The size of one item on the wire, close enough for a cap.
fn item_wire_bytes(item: &MemoryAddRequest) -> usize {
    serde_json::to_vec(item).map_or(item.content.len(), |bytes| bytes.len())
}

/// Packs items into requests of up to `batch_size` items and about `max_bytes` bytes.
///
/// A single item over the byte cap goes alone. No request names any files.
fn pack_items(items: Vec<MemoryAddRequest>, batch_size: usize, max_bytes: usize) -> Vec<DocBatch> {
    let mut batches = Vec::new();
    let mut current: Vec<MemoryAddRequest> = Vec::new();
    let mut current_bytes = 0usize;
    for item in items {
        let bytes = item_wire_bytes(&item);
        if !current.is_empty() && (current.len() >= batch_size || current_bytes + bytes > max_bytes) {
            batches.push(DocBatch {
                items: std::mem::take(&mut current),
                files: Vec::new(),
            });
            current_bytes = 0;
        }
        current_bytes += bytes;
        current.push(item);
    }
    if !current.is_empty() {
        batches.push(DocBatch {
            items: current,
            files: Vec::new(),
        });
    }
    batches
}

/// Groups documents into requests.
///
/// With `keep_files_whole`, requests split only between files. The server writes a file's skip entry only when it sees
/// the file's last chunk land in the same request. A file over the item or byte cap cannot be kept whole. It is split
/// across requests and gets no skip entry. The next run sends it again, and the unchanged probe keeps that cheap.
///
/// Without `keep_files_whole`, nothing records skip entries. Items are packed without regard to file boundaries.
///
/// `scans_cites` is whether the server secret-scans link entries. Without it the items carry no `cites`.
///
/// `with_forms` is whether the server records the alias form of a page-ID file's skip entry.
fn plan_doc_batches(
    prepared: &[SourceDocument],
    batch_size: usize,
    max_bytes: usize,
    keep_files_whole: bool,
    scans_cites: bool,
    with_forms: bool,
) -> Vec<DocBatch> {
    if !keep_files_whole {
        return pack_items(source_documents_to_items(prepared, scans_cites), batch_size, max_bytes);
    }
    let mut batches = Vec::new();
    let mut docs: Vec<&SourceDocument> = Vec::new();
    let mut items: Vec<MemoryAddRequest> = Vec::new();
    let mut bytes = 0usize;
    for doc in prepared {
        let doc_items = source_documents_to_items(std::slice::from_ref(doc), scans_cites);
        let doc_bytes: usize = doc_items.iter().map(item_wire_bytes).sum();
        let oversized = doc_items.len() > batch_size || doc_bytes > max_bytes;
        let overflows = items.len() + doc_items.len() > batch_size || bytes + doc_bytes > max_bytes;
        if !items.is_empty() && (oversized || overflows) {
            batches.push(DocBatch {
                files: doc_file_entries(&docs, with_forms),
                items: std::mem::take(&mut items),
            });
            docs.clear();
            bytes = 0;
        }
        if oversized {
            batches.extend(pack_items(doc_items, batch_size, max_bytes));
            continue;
        }
        docs.push(doc);
        bytes += doc_bytes;
        items.extend(doc_items);
    }
    if !items.is_empty() {
        batches.push(DocBatch {
            files: doc_file_entries(&docs, with_forms),
            items,
        });
    }
    batches
}

/// Persist prepared documents through the server's `/memory/add-batch` endpoint,
/// posting them in bounded sub-batches under one ingestion run.
///
/// The remote sibling of [`persist_documents_local`]: the shared persistence core
/// the Markdown ingest path and the wiki connector runner both build on. Sync
/// state is the caller's concern; this core only posts chunks.
///
/// With `record_files`, and a server that resolved the route, sub-batches split between files. Each request names its
/// files, and the server records a skip entry for each file whose chunks all landed. A file too large for one request
/// is split and gets no entry. A connector keeps its own sync state and passes `false`. Then sub-batches split by item
/// count and size alone.
///
/// The caller owns the connection and the pre-flight route. Every batch carries the route's routing input, or none
/// against a server that predates routing.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_documents_remote(
    transport: &Transport,
    session_id: Option<&str>,
    base_url: &str,
    prepared: &[SourceDocument],
    ingestion_run: &IngestionRunMeta,
    route: &RemoteRoute,
    record_files: bool,
    json: bool,
) -> CliResult<RemotePersistResult> {
    let total_files = prepared.len();
    let total_chunks: usize = prepared.iter().map(chunk_total).sum();

    let mut chunk_count = 0usize;
    let mut already_ingested = 0usize;
    let mut sub_batches_sent = 0usize;
    let mut rejected_files: Vec<String> = Vec::new();

    if !json {
        info!(
            chunks = total_chunks,
            files = total_files,
            base_url = %base_url,
            run_uuid = %ingestion_run.run_uuid,
            "posting chunks to /memory/add-batch",
        );
    }

    let keep_files_whole = record_files && route.server_holds_state();
    for mut batch in plan_doc_batches(
        prepared,
        REMOTE_BATCH_SIZE,
        REMOTE_BATCH_MAX_BYTES,
        keep_files_whole,
        route.scans_cites,
        route.retires_identity_forms,
    ) {
        // A server that does not write coordinates would refuse the field, so it never sees one.
        if !route.source_coordinates {
            for item in &mut batch.items {
                item.coordinates = None;
            }
            for file in &mut batch.files {
                file.coordinate_version = None;
            }
        }
        let request = MemoryAddBatchRequest {
            items: batch.items,
            ingestion_run: Some(ingestion_run.clone()),
            dry_run: false,
            write_revision: None,
            routing: route.routing.clone(),
            tip: None,
            doc_files: batch.files.clone(),
            form_migration: None,
        };
        let bytes = post_json(transport, "/memory/add-batch", &request, session_id)
            .await
            .map_err(|m| CliError::Server { reason: m })?;
        let response: MemoryAddBatchResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse /memory/add-batch response: {e}"),
        })?;

        for result in &response.results {
            match result.upsert_outcome {
                Some(UpsertOutcome::Unchanged) => already_ingested += 1,
                _ => chunk_count += 1,
            }
        }
        rejected_files.extend(
            rejected_paths(&batch.files, &response.results)
                .into_iter()
                .map(str::to_string),
        );

        sub_batches_sent += 1;
    }

    Ok(RemotePersistResult {
        processed: total_files,
        chunk_count,
        already_ingested,
        sub_batches: sub_batches_sent,
        rejected_files,
    })
}

/// Splits a listing into runs of files that each stay within the per-request count and serialized size.
///
/// A file is never split, so a run always holds at least one.
fn chunk_listing(listing: &[MigratedFile]) -> Vec<&[MigratedFile]> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut bytes = 0usize;
    for (index, file) in listing.iter().enumerate() {
        let size = crate::ingest_state::json_len(file);
        let full = index > start
            && (index - start >= crate::ingest_state::MAX_MIGRATION_FILES
                || bytes + size > crate::ingest_state::MAX_MIGRATION_FILE_BYTES);
        if full {
            chunks.push(&listing[start..index]);
            start = index;
            bytes = 0;
        }
        bytes += size;
    }
    if start < listing.len() {
        chunks.push(&listing[start..]);
    }
    chunks
}

/// The requests that carry a run's listing to the server, in the shape the server reads.
///
/// A server that retires identity forms gets the whole listing, with the run's claimed page IDs on every request. An
/// older server that retires legacy pages gets only the files whose legacy page differs from their own, in the shape it
/// has always read. A server that predates routing, and one that does not retire legacy pages, get none.
fn form_migration_requests(
    route: &RemoteRoute,
    listing: &[MigratedFile],
    source_system: Option<&str>,
) -> Vec<FormMigrationRequest> {
    if listing.is_empty() || !route.repo_scoped_doc_ids || !route.server_holds_state() {
        return Vec::new();
    }
    if route.retires_identity_forms {
        let whole = migration_request(listing, source_system);
        return chunk_listing(listing)
            .into_iter()
            .map(|files| FormMigrationRequest {
                files: files.to_vec(),
                ..whole.clone()
            })
            .collect();
    }
    let narrow: Vec<MigratedFile> = listing
        .iter()
        .filter(|file| file.legacy.as_ref().is_some_and(|legacy| legacy != &file.own))
        .map(|file| MigratedFile {
            own: file.own.clone(),
            legacy: file.legacy.clone(),
            path: None,
        })
        .collect();
    chunk_listing(&narrow)
        .into_iter()
        .map(|files| FormMigrationRequest {
            files: files.to_vec(),
            claimed: Vec::new(),
            source_system: None,
        })
        .collect()
}

/// Asks the server to retire the other pages that name every file in the run's listing, or to report what it would
/// retire.
///
/// The request rides on the run's last batch, which carries no items. The server retires another page only when the
/// file's own page is live in the layer, so this runs after the run's content has landed, and it covers the files the
/// run skipped as unchanged. A long listing goes in several requests. A server that predates routing has nothing to
/// migrate and gets `None`.
async fn send_form_migration(
    transport: &Transport,
    session_id: Option<&str>,
    ingestion_run: &IngestionRunMeta,
    route: &RemoteRoute,
    listing: &[MigratedFile],
    source_system: Option<&str>,
    dry_run: bool,
) -> CliResult<Option<FormMigrationReport>> {
    let requests = form_migration_requests(route, listing, source_system);
    if requests.is_empty() {
        return Ok(None);
    }
    let mut total = FormMigrationReport::default();
    for migration in requests {
        let request = MemoryAddBatchRequest {
            items: Vec::new(),
            ingestion_run: Some(ingestion_run.clone()),
            dry_run,
            write_revision: None,
            routing: route.routing.clone(),
            tip: None,
            doc_files: Vec::new(),
            form_migration: Some(migration),
        };
        let bytes = post_json(transport, "/memory/add-batch", &request, session_id)
            .await
            .map_err(|m| CliError::Server { reason: m })?;
        let response: MemoryAddBatchResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse /memory/add-batch response: {e}"),
        })?;
        let report = response.form_migration.ok_or_else(|| CliError::Server {
            reason: "the server answered a form-migration request without a form-migration report".to_string(),
        })?;
        total.files += report.files;
        total.targets += report.targets;
        total.own_not_live += report.own_not_live;
        total.retired_nodes += report.retired_nodes;
        total.edges += report.edges;
    }
    Ok(Some(total))
}

#[allow(clippy::too_many_arguments)]
async fn run_remote(
    transport: &Transport,
    session_id: Option<&str>,
    base_url: &str,
    prepared: &[SourceDocument],
    listing: &[MigratedFile],
    source_system: Option<&str>,
    ingestion_run: &IngestionRunMeta,
    route: &RemoteRoute,
    client_state: &mut Option<DocState>,
    state_path: &Path,
    files_skipped: usize,
    uncommitted: &[UncommittedFile],
    planned_listing: Option<&PlannedListing>,
    unlisted: Option<&ListingReport>,
    json: bool,
) -> CliResult<()> {
    let RemotePersistResult {
        processed: total_files,
        chunk_count,
        already_ingested,
        sub_batches: sub_batches_sent,
        rejected_files,
    } = persist_documents_remote(
        transport,
        session_id,
        base_url,
        prepared,
        ingestion_run,
        route,
        true,
        json,
    )
    .await?;

    // All sub-batches succeeded (any HTTP error would have early-returned via `?`). A server that resolved the route
    // wrote the skip entries itself, file by file. Against one that predates routing, the client file records the
    // hash of every file whose chunks were all accepted.
    if let Some(state) = client_state.as_mut() {
        for doc in prepared
            .iter()
            .filter(|doc| !rejected_files.contains(&doc.relative_path))
        {
            state.files.insert(doc.relative_path.clone(), doc.content_hash.clone());
        }
        save_doc_state(state_path, state)?;
    }

    // Every file's content has landed, so the server can retire the other pages whose replacements are live.
    let migration = send_form_migration(
        transport,
        session_id,
        ingestion_run,
        route,
        listing,
        source_system,
        false,
    )
    .await?;
    // Record what the run saw of its source. The run's content has landed, so the listing is last.
    let listing_report = match planned_listing {
        Some(planned) => {
            if let PlannedListing::Send(payload, _) = planned {
                ingest_listing::complete_remote(
                    RunKind::Docs,
                    transport,
                    session_id,
                    route,
                    &ingestion_run.run_uuid,
                    payload,
                )
                .await?;
            }
            Some(ListingReport::of(planned))
        }
        None => unlisted.cloned(),
    };
    let extras = Extras {
        target: route.target.as_ref(),
        uncommitted,
        migration: migration.as_ref(),
        listing: listing_report.as_ref(),
    };

    if json {
        emit_run_json_remote(
            total_files,
            chunk_count,
            already_ingested,
            files_skipped,
            sub_batches_sent,
            &[],
            extras,
        )?;
    } else {
        println!(
            "\nDone: {} files, {} chunks ingested, {} already ingested, {} skipped ({} sub-batches)",
            total_files, chunk_count, already_ingested, files_skipped, sub_batches_sent
        );
        announce_migration(extras.migration, false, json);
        announce_listing(extras.listing, json);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use elastane_core::{DOC_CANONICAL_ID_PREFIX, assemble_doc_canonical_id, sub_chunk_hash};

    /// The legacy keying of a run over `dir`, whose basename is taken as `docs`.
    fn legacy_keying(dir: &Path) -> DocKeying {
        DocKeying::legacy("docs", dir)
    }

    /// Builds a document keyed under `source_dir` as a first segment, in the legacy form.
    ///
    /// Shadows [`super::build_source_document`] so the tests that predate the repo-scoped forms read as they did.
    fn build_source_document(
        relative_path: &Path,
        source_dir: &str,
        source_system: Option<&str>,
        frontmatter: &Frontmatter,
        body: &str,
        content_hash: &str,
        max_tokens: usize,
    ) -> CliResult<SourceDocument> {
        super::build_source_document(
            relative_path,
            &DocKeying::legacy(source_dir, Path::new("/")),
            source_system,
            frontmatter,
            body,
            content_hash,
            max_tokens,
        )
    }

    /// Build a [`Frontmatter`] from inline YAML key/value lines.
    fn fm_from(lines: &str) -> Frontmatter {
        let (fm, _) = extract_frontmatter(&format!("---\n{lines}\n---\n")).unwrap();
        fm
    }

    // ── extract_frontmatter ─────────────────────────────────────────

    #[test]
    fn frontmatter_basic() {
        let text = "---\nStatus: draft\nCreated: 2026-04-12\n---\n\n# Hello\n\nWorld.\n";
        let (fm, body) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.get_ci("Status").as_deref(), Some("draft"));
        assert_eq!(fm.get_ci("Created").as_deref(), Some("2026-04-12"));
        assert!(body.starts_with("# Hello"));
    }

    #[test]
    fn frontmatter_none() {
        let text = "# No frontmatter\n\nJust content.\n";
        let (fm, body) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.entries().count(), 0);
        assert_eq!(body, text);
    }

    #[test]
    fn frontmatter_no_closing() {
        let text = "---\nKey: value\nMore text without closing.\n";
        let (fm, body) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.entries().count(), 0);
        assert_eq!(body, text);
    }

    #[test]
    fn frontmatter_case_insensitive_lookup() {
        let text = "---\nSTATUS: active\n---\n\ncontent";
        let (fm, _) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.get_ci("status").as_deref(), Some("active"));
        assert_eq!(fm.get_ci("Status").as_deref(), Some("active"));
    }

    #[test]
    fn frontmatter_numeric_scalar_coerces_to_string() {
        // A YAML number parses as numeric but a keying lookup needs the string.
        let text = "---\nid: 12345\n---\n\nbody";
        let (fm, _) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.get_ci("id").as_deref(), Some("12345"));
    }

    #[test]
    fn frontmatter_quoted_value_keeps_embedded_colon() {
        // The old line parser truncated at the first `:`; a real YAML parser
        // keeps the full quoted value.
        let text = "---\ntitle: \"Foo: Bar\"\n---\n\nbody";
        let (fm, _) = extract_frontmatter(text).unwrap();
        assert_eq!(fm.get_ci("title").as_deref(), Some("Foo: Bar"));
    }

    #[test]
    fn frontmatter_parses_list_and_typed_values() {
        let text = "---\ntags:\n  - alpha\n  - beta\ncount: 7\nactive: true\n---\n\nbody";
        let (fm, _) = extract_frontmatter(text).unwrap();
        let map: std::collections::BTreeMap<&str, &serde_json::Value> = fm.entries().collect();
        assert_eq!(map["tags"], &serde_json::json!(["alpha", "beta"]));
        assert_eq!(map["count"], &serde_json::json!(7));
        assert_eq!(map["active"], &serde_json::json!(true));
        // A list value is not a scalar, so get_ci yields nothing.
        assert_eq!(fm.get_ci("tags"), None);
    }

    #[test]
    fn frontmatter_parses_nested_map() {
        let text = "---\nowner:\n  team: platform\n  oncall: 3\n---\n\nbody";
        let (fm, _) = extract_frontmatter(text).unwrap();
        let map: std::collections::BTreeMap<&str, &serde_json::Value> = fm.entries().collect();
        assert_eq!(map["owner"], &serde_json::json!({"team": "platform", "oncall": 3}));
    }

    #[test]
    fn frontmatter_malformed_yaml_is_loud() {
        // Unbalanced flow brackets are a parse error, not a silent empty map.
        let text = "---\ntags: [unterminated\n---\n\nbody";
        let err = extract_frontmatter(text).unwrap_err();
        assert!(err.to_string().contains("not valid YAML"), "got: {err}");
    }

    #[test]
    fn frontmatter_non_mapping_top_level_is_loud() {
        let text = "---\n- just\n- a\n- list\n---\n\nbody";
        let err = extract_frontmatter(text).unwrap_err();
        assert!(err.to_string().contains("must be a mapping"), "got: {err}");
    }

    // ── parse_sections ──────────────────────────────────────────────

    #[test]
    fn parse_basic_headings() {
        let text = "# Introduction\n\nHello world.\n\n## Subsection\n\nDetails here.\n\n# Another\n\nMore.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections.len(), 3);
        assert_eq!(sections[0].heading_hierarchy, vec!["Introduction"]);
        assert!(sections[0].raw_content.contains("Hello world."));
        assert_eq!(sections[1].heading_hierarchy, vec!["Introduction", "Subsection"]);
        assert!(sections[1].raw_content.contains("Details here."));
        assert_eq!(sections[2].heading_hierarchy, vec!["Another"]);
        assert!(sections[2].raw_content.contains("More."));
        // Sections within the token budget produce a single sub-chunk each.
        assert!(sections.iter().all(|s| s.sub_contents.len() == 1));
    }

    #[test]
    fn parse_content_before_first_heading() {
        let text = "Preamble text.\n\n# First Heading\n\nContent.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections.len(), 2);
        assert!(sections[0].heading_hierarchy.is_empty());
        assert!(sections[0].raw_content.contains("Preamble text."));
        assert_eq!(sections[1].heading_hierarchy, vec!["First Heading"]);
    }

    #[test]
    fn parse_code_fence_hash_not_heading() {
        let text = "# Heading\n\n```\n# This is not a heading\nsome code\n```\n\nAfter fence.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections.len(), 1);
        assert!(sections[0].raw_content.contains("# This is not a heading"));
        assert!(sections[0].raw_content.contains("After fence."));
    }

    #[test]
    fn parse_nested_headings_maintain_hierarchy() {
        let text = "# A\n\n## B\n\n### C\n\nDeep.\n\n## D\n\nBack to h2.\n";
        let sections = parse_sections(text, 800);
        // Empty-content heading sections (A, B) are skipped.
        let c = sections.iter().find(|s| s.raw_content.contains("Deep.")).unwrap();
        assert_eq!(c.heading_hierarchy, vec!["A", "B", "C"]);
        let d = sections.iter().find(|s| s.raw_content.contains("Back to h2.")).unwrap();
        assert_eq!(d.heading_hierarchy, vec!["A", "D"]);
    }

    #[test]
    fn parse_oversized_splits_at_paragraphs() {
        let text =
            "# Big Section\n\nParagraph one has several words here.\n\nParagraph two also has several words here.\n";
        let sections = parse_sections(text, 5); // Very low token limit.
        assert_eq!(sections.len(), 1);
        assert!(sections[0].sub_contents.len() > 1);
    }

    #[test]
    fn section_ends_keep_no_mark_of_the_next_deeper_heading() {
        let text = "# A\n\nOne.\n\n## B\n\nTwo.\n\n### C#\n\nThree.\n";
        let sections = parse_sections(text, 800);
        let bodies: Vec<&str> = sections.iter().map(|s| s.raw_content.as_str()).collect();
        assert_eq!(bodies, ["One.", "Two.", "Three."]);
    }

    #[test]
    fn section_ends_leave_no_blockquote_marker_on_the_section_before() {
        let text = "# A\n\nOne.\n\n> # H\n\n> Two.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections[0].raw_content, "One.");
    }

    #[test]
    fn section_ends_leave_no_list_marker_on_the_section_before() {
        let text = "# A\n\nOne.\n\n- # H\n\n  Two.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections[0].raw_content, "One.");
    }

    #[test]
    fn section_ends_leave_no_container_marker_on_the_section_before() {
        for marker in ["> ", "- ", "  - ", "> > "] {
            let text = format!("Before.\n\n{marker}# Inner\n\n{marker}Inside.\n\n# After\n\nEnd.\n");
            let sections = parse_sections(&text, 800);
            assert_eq!(sections[0].raw_content, "Before.", "marker {marker:?}");
        }
        // The section before a heading in a block quote or list item.
        let text = "# A\n\nOne.\n\n> ## B\n\n> Two.\n";
        let sections = parse_sections(text, 800);
        assert_eq!(sections[0].raw_content, "One.");
    }

    #[test]
    fn section_ends_stop_at_the_next_heading_line() {
        let text = "Preamble.\n\n## A\n\nOne.\n\n## B\n\nTwo.\n\n### C#\n\nThree.\n\nSetext\n======\n\nFour.\n";
        let sections = parse_sections(text, 800);
        let bodies: Vec<&str> = sections.iter().map(|s| s.raw_content.as_str()).collect();
        assert_eq!(bodies, ["Preamble.", "One.", "Two.", "Three.", "Four."]);
        assert_eq!(sections[3].heading_hierarchy, vec!["B", "C#"]);
        assert_eq!(sections[4].heading_hierarchy, vec!["Setext"]);
    }

    // ── build_metadata_prefix ───────────────────────────────────────

    #[test]
    fn metadata_prefix_all_fields() {
        let fm = fm_from("Status: implemented");
        let heading = vec!["Design".to_string(), "Details".to_string()];
        let prefix = build_metadata_prefix(Path::new("spec/proposal.md"), &fm, &heading);
        assert!(prefix.contains("[Document: spec/proposal.md]"));
        assert!(prefix.contains("[Status: implemented]"));
        assert!(prefix.contains("[Section: Design > Details]"));
    }

    #[test]
    fn metadata_prefix_no_status() {
        let fm = Frontmatter::default();
        let heading = vec!["Intro".to_string()];
        let prefix = build_metadata_prefix(Path::new("doc.md"), &fm, &heading);
        assert!(prefix.contains("[Document: doc.md]"));
        assert!(!prefix.contains("[Status:"));
        assert!(prefix.contains("[Section: Intro]"));
    }

    #[test]
    fn metadata_prefix_no_section() {
        let fm = Frontmatter::default();
        let prefix = build_metadata_prefix(Path::new("doc.md"), &fm, &[]);
        assert!(!prefix.contains("[Section:"));
    }

    // ── enrich_chunk ────────────────────────────────────────────────

    #[test]
    fn enrich_combines_prefix_and_content() {
        let fm = Frontmatter::default();
        let heading = vec!["Intro".to_string()];
        let enriched = enrich_chunk(Path::new("doc.md"), &fm, &heading, "Hello world.");
        assert!(enriched.starts_with("[Document: doc.md]"));
        assert!(enriched.contains("\n\nHello world."));
    }

    // ── doc state ───────────────────────────────────────────────────

    #[test]
    fn doc_state_path_format() {
        let path = doc_state_path(Path::new("/data/db"), "my-docs");
        assert_eq!(path, PathBuf::from("/data/db/.doc-state-my-docs.json"));
    }

    #[test]
    fn remote_doc_state_filename_format() {
        // Remote-mode filename has no leading dot and no `-state-` infix —
        // the per-instance directory provides the namespace, and the bare
        // prefix groups it next to the `instance.json` sidecar.
        assert_eq!(remote_doc_state_filename("my-docs"), "doc-my-docs.json");
    }

    #[test]
    fn doc_state_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".doc-state-test.json");

        let mut state = DocState::default();
        state.files.insert("file.md".to_string(), "abc123".to_string());
        save_doc_state(&path, &state).unwrap();

        let loaded = load_doc_state(&path);
        assert_eq!(loaded.files.get("file.md").map(|s| s.as_str()), Some("abc123"));
    }

    #[test]
    fn load_doc_state_missing_file() {
        let state = load_doc_state(Path::new("/nonexistent/path.json"));
        assert!(state.files.is_empty());
    }

    // ── hash_content ────────────────────────────────────────────────

    #[test]
    fn hash_content_deterministic() {
        let h1 = hash_content("hello world");
        let h2 = hash_content("hello world");
        assert_eq!(h1, h2);
        assert_ne!(h1, hash_content("different"));
    }

    // ── filter_changed ──────────────────────────────────────────────

    #[test]
    fn filter_changed_detects_new_and_modified() {
        let dir = tempfile::tempdir().unwrap();

        let file_a = dir.path().join("a.md");
        let file_b = dir.path().join("b.md");
        fs::write(&file_a, "content a").unwrap();
        fs::write(&file_b, "content b").unwrap();

        let mut state = DocState::default();
        state.files.insert("a.md".to_string(), hash_content("content a"));
        // b.md is not in state (new file).

        let files = vec![file_a.clone(), file_b.clone()];
        let scan = filter_changed(&files, &legacy_keying(dir.path()), &SkipSet::Client(state), None, None);
        assert_eq!(scan.changed.len(), 1);
        assert_eq!(scan.changed[0].0, file_b);
        assert_eq!(scan.listing.len(), 2, "every file is listed, whatever the form");
        assert!(
            scan.listing.iter().all(|file| file.legacy.is_none()),
            "the legacy form has no legacy page"
        );
    }

    #[test]
    fn filter_changed_detects_modified() {
        let dir = tempfile::tempdir().unwrap();

        let file = dir.path().join("a.md");
        fs::write(&file, "new content").unwrap();

        let mut state = DocState::default();
        state.files.insert("a.md".to_string(), hash_content("old content"));

        let scan = filter_changed(
            std::slice::from_ref(&file),
            &legacy_keying(dir.path()),
            &SkipSet::Client(state),
            None,
            None,
        );
        assert_eq!(scan.changed.len(), 1);
    }

    fn held(entries: &[(&str, &str, &str)]) -> SkipSet {
        let mut map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (key, path, hash) in entries {
            map.entry(key.to_string())
                .or_default()
                .insert(path.to_string(), hash.to_string());
        }
        SkipSet::Held {
            hashes: map,
            forms: None,
            coordinate_versions: None,
        }
    }

    /// Entries from a target that records coordinate versions: `(key, path, hash, version)`.
    fn held_with_versions(entries: &[(&str, &str, &str, Option<u32>)]) -> SkipSet {
        let mut hashes: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut versions: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
        for (key, path, hash, version) in entries {
            hashes
                .entry(key.to_string())
                .or_default()
                .insert(path.to_string(), hash.to_string());
            if let Some(version) = version {
                versions
                    .entry(key.to_string())
                    .or_default()
                    .insert(path.to_string(), *version);
            }
        }
        SkipSet::Held {
            hashes,
            forms: None,
            coordinate_versions: Some(versions),
        }
    }

    /// Entries from a target that records forms: `(key, path, hash, form)`.
    fn held_with_forms(entries: &[(&str, &str, &str, Option<&str>)]) -> SkipSet {
        let mut hashes: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut forms: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (key, path, hash, form) in entries {
            hashes
                .entry(key.to_string())
                .or_default()
                .insert(path.to_string(), hash.to_string());
            if let Some(form) = form {
                forms
                    .entry(key.to_string())
                    .or_default()
                    .insert(path.to_string(), form.to_string());
            }
        }
        SkipSet::Held {
            hashes,
            forms: Some(forms),
            coordinate_versions: None,
        }
    }

    #[test]
    fn held_skip_entries_are_looked_up_by_key_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let unchanged = dir.path().join("a.md");
        let edited = dir.path().join("b.md");
        let other_key = dir.path().join("c.md");
        fs::write(&unchanged, "content a").unwrap();
        fs::write(&edited, "content b, edited").unwrap();
        fs::write(&other_key, "content c").unwrap();
        // `c.md` has an entry, but under a key this run does not write.
        let skip = held(&[
            ("docs", "a.md", &hash_content("content a")),
            ("docs", "b.md", &hash_content("content b")),
            ("elsewhere", "c.md", &hash_content("content c")),
        ]);

        let scan = filter_changed(
            &[unchanged, edited.clone(), other_key.clone()],
            &legacy_keying(dir.path()),
            &skip,
            None,
            None,
        );

        let paths: Vec<_> = scan.changed.iter().map(|(path, _, _)| path.clone()).collect();
        assert_eq!(paths, vec![edited, other_key]);
    }

    #[test]
    fn a_page_id_file_is_looked_up_under_the_corpus_key() {
        let dir = tempfile::tempdir().unwrap();
        let page = dir.path().join("page.md");
        let content = "---\npage_id: P-1\n---\n# Page\n";
        fs::write(&page, content).unwrap();
        let hash = hash_content(content);

        // The corpus key holds the entry, so the file is skipped. The directory key holds none.
        let under_corpus = held(&[("wiki", "page.md", &hash)]);
        let keying = legacy_keying(dir.path());
        assert!(
            filter_changed(std::slice::from_ref(&page), &keying, &under_corpus, Some("wiki"), None)
                .changed
                .is_empty()
        );
        let under_dir = held(&[("docs", "page.md", &hash)]);
        assert_eq!(
            filter_changed(std::slice::from_ref(&page), &keying, &under_dir, Some("wiki"), None)
                .changed
                .len(),
            1
        );
    }

    #[test]
    fn the_skip_key_is_the_first_segment_of_the_files_doc_ids() {
        let content = "# Guide\n\nbody\n";
        let path_form = build_source_document(
            Path::new("guide.md"),
            "docs",
            Some("wiki"),
            &Frontmatter::default(),
            content,
            &hash_content(content),
            DEFAULT_CHUNK_MAX_TOKENS,
        )
        .unwrap();
        let fm = fm_from("page_id: P-1");
        let page_form = build_source_document(
            Path::new("guide.md"),
            "docs",
            Some("wiki"),
            &fm,
            content,
            &hash_content(content),
            DEFAULT_CHUNK_MAX_TOKENS,
        )
        .unwrap();

        for doc in [&path_form, &page_form] {
            let key = doc_skip_key(&doc.source_dir, &doc.source_system, doc.source_page_id.is_some());
            let id = &doc.sections[0].chunks[0].canonical_id;
            let first_segment = id
                .strip_prefix(DOC_CANONICAL_ID_PREFIX)
                .unwrap()
                .split(':')
                .next()
                .unwrap();
            assert_eq!(key, first_segment, "{id}");
        }
        let keying = DocKeying::legacy("docs", Path::new("/"));
        assert_eq!(doc_skip_key_for_content(&keying, Some("wiki"), content), "docs");
        assert_eq!(
            doc_skip_key_for_content(&keying, Some("wiki"), "---\npage_id: P-1\n---\nbody"),
            "wiki"
        );
    }

    // ── file-boundary batching ──────────────────────────────────────

    /// A document of `chunks` single-chunk sections.
    fn doc_of(name: &str, chunks: usize) -> SourceDocument {
        let body: String = (0..chunks).map(|n| format!("# Section {n}\n\ntext {n}\n\n")).collect();
        build_source_document(
            Path::new(name),
            "docs",
            None,
            &Frontmatter::default(),
            &body,
            &hash_content(&body),
            DEFAULT_CHUNK_MAX_TOKENS,
        )
        .unwrap()
    }

    #[test]
    fn batches_split_between_files_and_never_inside_one() {
        let docs = vec![doc_of("a.md", 4), doc_of("b.md", 4), doc_of("c.md", 4)];

        let batches = plan_doc_batches(&docs, 10, usize::MAX, true, false, false);

        // 4 + 4 fits in 10. The third file would make 12, so it starts a new request.
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].items.len(), 8);
        assert_eq!(batches[1].items.len(), 4);
        let paths = |batch: &DocBatch| batch.files.iter().map(|f| f.relative_path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&batches[0]), vec!["a.md", "b.md"]);
        assert_eq!(paths(&batches[1]), vec!["c.md"]);
    }

    #[test]
    fn a_file_larger_than_the_batch_is_split_and_gets_no_entry() {
        let docs = vec![doc_of("small.md", 2), doc_of("big.md", 7), doc_of("tail.md", 2)];

        let batches = plan_doc_batches(&docs, 5, usize::MAX, true, false, false);

        let sizes: Vec<usize> = batches.iter().map(|b| b.items.len()).collect();
        assert_eq!(sizes, vec![2, 5, 2, 2]);
        let paths = |batch: &DocBatch| batch.files.iter().map(|f| f.relative_path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&batches[0]), vec!["small.md"]);
        assert!(batches[1].files.is_empty());
        assert!(batches[2].files.is_empty());
        assert_eq!(paths(&batches[3]), vec!["tail.md"]);
    }

    #[test]
    fn a_file_over_the_byte_cap_is_split_and_gets_no_entry() {
        let docs = vec![doc_of("big.md", 6), doc_of("tail.md", 1)];
        let one = item_wire_bytes(&source_documents_to_items(&docs[1..], false)[0]);

        let batches = plan_doc_batches(&docs, 100, one * 3, true, false, false);

        assert!(batches.len() >= 3, "{} requests", batches.len());
        let last = batches.last().unwrap();
        assert_eq!(last.files.len(), 1);
        assert_eq!(last.files[0].relative_path, "tail.md");
        assert!(batches[..batches.len() - 1].iter().all(|b| b.files.is_empty()));
        assert_eq!(batches.iter().map(|b| b.items.len()).sum::<usize>(), 7);
    }

    #[test]
    fn without_skip_entries_batches_split_by_item_count() {
        let docs = vec![doc_of("a.md", 4), doc_of("b.md", 4), doc_of("c.md", 4)];

        let batches = plan_doc_batches(&docs, 5, usize::MAX, false, false, false);

        let sizes: Vec<usize> = batches.iter().map(|b| b.items.len()).collect();
        assert_eq!(sizes, vec![5, 5, 2]);
        assert!(batches.iter().all(|b| b.files.is_empty()));
    }

    #[test]
    fn file_entries_name_consecutive_item_ranges_within_their_batch() {
        let docs = vec![doc_of("a.md", 3), doc_of("b.md", 2)];

        let batches = plan_doc_batches(&docs, 100, usize::MAX, true, false, false);

        assert_eq!(batches.len(), 1);
        let files = &batches[0].files;
        assert_eq!((files[0].first_item, files[0].item_count), (0, 3));
        assert_eq!((files[1].first_item, files[1].item_count), (3, 2));
        assert_eq!(files[0].key, "docs");
        assert_eq!(files[1].content_hash, docs[1].content_hash);
        let item_cids: Vec<String> = batches[0]
            .items
            .iter()
            .map(|item| {
                item.metadata.as_ref().unwrap()["source_file"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(&item_cids[..3], &["a.md", "a.md", "a.md"]);
        assert_eq!(&item_cids[3..], &["b.md", "b.md"]);
    }

    #[test]
    fn a_file_with_no_chunks_is_not_sent_and_gets_no_entry() {
        let empty = build_source_document(
            Path::new("empty.md"),
            "docs",
            None,
            &Frontmatter::default(),
            "",
            &hash_content(""),
            DEFAULT_CHUNK_MAX_TOKENS,
        )
        .unwrap();

        assert!(doc_file_entries(&[&empty], false).is_empty());
        let batches = plan_doc_batches(&[empty], 100, usize::MAX, true, false, false);

        assert!(batches.is_empty(), "an empty request would only cost a round trip");
    }

    // ── discover_documents ──────────────────────────────────────────

    #[test]
    fn discover_finds_md_files() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join("readme.md"), "# Hello").unwrap();
        fs::write(dir.path().join("notes.txt"), "not markdown").unwrap();
        fs::create_dir_all(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub/nested.md"), "# Nested").unwrap();

        let found = discover_documents(dir.path(), "**/*.md").unwrap();
        assert_eq!(found.files.len(), 2);
        assert!(found.errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn discover_reports_a_directory_it_cannot_walk() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("readme.md"), "# Hello").unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("hidden.md"), "# Hidden").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = fs::read_dir(&locked).is_ok();

        let found = discover_documents(dir.path(), "**/*.md").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

        if readable_anyway {
            return; // The test runs as a user the permission does not bind.
        }
        assert_eq!(found.files.len(), 1, "the readable file is still found");
        assert_eq!(found.errors.len(), 1, "the walk says it could not read a directory");
        assert!(found.errors[0].contains("locked"), "{:?}", found.errors);
    }

    #[cfg(unix)]
    #[test]
    fn a_markdown_symlink_that_points_nowhere_is_found_and_scanned_as_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("good.md"), "# Good\n\nbody").unwrap();
        std::os::unix::fs::symlink(dir.path().join("missing-target.md"), dir.path().join("dangling.md")).unwrap();

        let found = discover_documents(dir.path(), "**/*.md").unwrap();
        assert_eq!(found.files.len(), 2, "the dangling link is a path the source holds");
        assert!(found.errors.is_empty());

        let keying = DocKeying::corpus("wiki", "wiki", dir.path());
        let scan = filter_changed(&found.files, &keying, &SkipSet::held_empty(), None, None);
        assert_eq!(scan.unreadable, [dir.path().join("dangling.md")]);
    }

    fn corpus_setup(dir: &Path) -> RunSetup {
        RunSetup {
            source: elastane_protocol::RouteSourceDto::NotAGitSource,
            toplevel: None,
            config_path: dir.join(".elastane.toml"),
            instance_config: dir.join(".elastane.toml"),
            default_branch: None,
            write_target: BTreeMap::new(),
            directory: dir.to_path_buf(),
        }
    }

    #[test]
    fn an_unreadable_file_is_scanned_as_unreadable_and_listed_as_present() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("good.md"), "# Good\n\nbody").unwrap();
        // Not UTF-8, so the run cannot read it as text.
        fs::write(dir.path().join("bad.md"), [0xff, 0xfe, 0x00, 0x80]).unwrap();
        let keying = DocKeying::corpus("wiki", "wiki", dir.path());
        let files = vec![dir.path().join("bad.md"), dir.path().join("good.md")];
        let scan = filter_changed(&files, &keying, &SkipSet::held_empty(), None, None);
        assert_eq!(scan.changed.len(), 1);
        assert_eq!(scan.unreadable, [dir.path().join("bad.md")]);

        let walk = DeletionWalk {
            files: files.clone(),
            unreadable: scan.unreadable,
            errors: Vec::new(),
        };
        let planned = doc_listing(&keying, &corpus_setup(dir.path()), dir.path(), None, &walk, None).unwrap();
        let PlannedListing::Send(payload, unreadable) = planned else {
            panic!("a clean walk sends a listing");
        };
        assert_eq!(payload.source, "@corpus/wiki");
        assert_eq!(payload.scope, "");
        assert_eq!(payload.revision, None);
        let paths: Vec<&str> = payload.entries.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["bad.md", "good.md"], "the unreadable file is present");
        assert!(
            payload.entries.iter().all(|entry| entry.tracked.is_none()),
            "a corpus is not git"
        );
        assert_eq!(unreadable, ["bad.md"]);
    }

    #[test]
    fn a_walk_that_hit_an_error_sends_no_listing() {
        let dir = tempfile::tempdir().unwrap();
        let keying = DocKeying::corpus("wiki", "wiki", dir.path());
        let walk = DeletionWalk {
            files: vec![dir.path().join("a.md")],
            unreadable: Vec::new(),
            errors: vec!["sub: permission denied".to_string()],
        };
        let planned = doc_listing(&keying, &corpus_setup(dir.path()), dir.path(), None, &walk, None).unwrap();
        let PlannedListing::Skip(reason) = planned else {
            panic!("a walk with an error is incomplete");
        };
        assert!(reason.contains("permission denied"), "{reason}");
        assert!(no_files_reason(&[]).contains("wrong path"));
    }

    #[test]
    fn a_legacy_form_run_and_an_unrooted_corpus_record_no_listing() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = DocKeying::legacy("docs", dir.path());
        let report = unlisted_reason(&legacy).expect("a legacy run records no listing");
        assert!(report.reason.as_deref().unwrap().contains("--repo-name"), "{report:?}");
        assert!(!report.announced_elsewhere);

        let corpus = DocKeying::corpus("wiki", "wiki", dir.path());
        assert!(unlisted_reason(&corpus).is_none(), "a rooted corpus records one");
    }

    // ── sort_by_date ────────────────────────────────────────────────

    #[test]
    fn sort_by_date_uses_frontmatter() {
        let dir = tempfile::tempdir().unwrap();

        let file_a = dir.path().join("a.md");
        let file_b = dir.path().join("b.md");
        fs::write(&file_a, "---\nCreated: 2026-04-20\n---\n\nLater.").unwrap();
        fs::write(&file_b, "---\nCreated: 2026-04-10\n---\n\nEarlier.").unwrap();

        let mut files = vec![file_a.clone(), file_b.clone()];
        sort_by_date(&mut files, None);
        assert_eq!(files[0], file_b); // Earlier date first.
        assert_eq!(files[1], file_a);
    }

    #[test]
    fn committed_files_sort_by_date_then_by_path() {
        let dir = Path::new("/docs");
        let contents: BTreeMap<PathBuf, String> = [
            ("a.md", "undated a"),
            ("b.md", "---\nCreated: 2026-04-20\n---\n\nLater."),
            ("c.md", "---\nCreated: 2026-04-10\n---\n\nEarlier."),
            ("d.md", "undated d"),
        ]
        .into_iter()
        .map(|(name, text)| (dir.join(name), text.to_string()))
        .collect();
        let mut files: Vec<PathBuf> = contents.keys().cloned().collect();
        sort_by_date(&mut files, Some(&contents));
        let names: Vec<_> = files.iter().map(|p| p.file_name().unwrap().to_str().unwrap()).collect();
        assert_eq!(names, ["c.md", "b.md", "a.md", "d.md"]);
    }

    #[test]
    fn filter_changed_reads_committed_content_and_skips_what_the_commit_lacks() {
        let dir = tempfile::tempdir().unwrap();
        let committed = dir.path().join("a.md");
        let absent = dir.path().join("b.md");
        // The working tree differs from the commit. Only the commit's content counts.
        fs::write(&committed, "dirty").unwrap();
        fs::write(&absent, "untracked").unwrap();
        let contents: BTreeMap<PathBuf, String> = [(committed.clone(), "committed".to_string())].into();
        let mut state = DocState::default();
        state.files.insert("a.md".to_string(), hash_content("committed"));

        let keying = legacy_keying(dir.path());
        let none = filter_changed(
            &[committed.clone(), absent.clone()],
            &keying,
            &SkipSet::Client(state),
            None,
            Some(&contents),
        );
        assert!(
            none.changed.is_empty(),
            "the committed hash matches, and the other file is not committed"
        );

        let all = filter_changed(
            std::slice::from_ref(&committed),
            &keying,
            &SkipSet::Client(DocState::default()),
            None,
            Some(&contents),
        )
        .changed;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].1, "committed");
        assert_eq!(all[0].2, hash_content("committed"));
    }

    // ── parse_frontmatter_date ──────────────────────────────────────

    #[test]
    fn parse_date_valid() {
        assert_eq!(parse_frontmatter_date("2026-04-12"), Some(20260412));
    }

    #[test]
    fn parse_date_invalid() {
        assert_eq!(parse_frontmatter_date("not-a-date"), None);
    }

    #[test]
    fn parse_date_with_trailing_text() {
        assert_eq!(parse_frontmatter_date("2026-04-12 some extra"), Some(20260412));
    }

    // ── integration: full chunking + enrichment ─────────────────────

    #[test]
    fn full_parse_enrich_pipeline() {
        let text = "---\nStatus: draft\n---\n\n# Design\n\nSome design notes.\n\n## Details\n\nMore details here.\n";
        let (fm, body) = extract_frontmatter(text).unwrap();
        let doc = build_source_document(
            Path::new("spec/proposals/test.md"),
            "proposals",
            None,
            &fm,
            body,
            "h",
            800,
        )
        .unwrap();
        assert!(!doc.sections.is_empty());

        for section in &doc.sections {
            for chunk in &section.chunks {
                assert!(chunk.body.contains("[Document: spec/proposals/test.md]"));
                assert!(chunk.body.contains("[Status: draft]"));
            }
        }
    }

    // ── derive_source_dir ───────────────────────────────────────────

    #[test]
    fn derive_source_dir_uses_basename() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("my-docs");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(derive_source_dir(&sub).unwrap(), "my-docs");
    }

    #[test]
    fn derive_source_dir_rejects_root_path() {
        let err = derive_source_dir(Path::new("/")).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no basename"), "got: {msg}");
    }

    #[test]
    fn derive_source_dir_rejects_over_cap() {
        // Build a basename longer than the cap. We don't need an actual filesystem
        // entry — derive_source_dir only inspects the path's terminal component.
        let long: String = "a".repeat(SOURCE_DIR_BYTE_CAP + 1);
        let path = PathBuf::from(format!("/tmp/{long}"));
        let err = derive_source_dir(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("256"), "got: {msg}");
    }

    #[test]
    fn derive_source_dir_byte_cap_uses_bytes_not_chars() {
        // 100 chars of 3-byte UTF-8 = 300 bytes — over the 256-byte cap.
        let multibyte = "日".repeat(100);
        assert!(multibyte.len() > SOURCE_DIR_BYTE_CAP);
        let path = PathBuf::from(format!("/tmp/{multibyte}"));
        assert!(derive_source_dir(&path).is_err());
    }

    // ── assemble_doc_canonical_id: colon-free keying ────────────────

    #[test]
    fn assemble_rejects_colon_in_first_keying_field() {
        let err = assemble_doc_canonical_id("a:b", "source_dir", "guide.md", "relative_path", "_root", 1, "body")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_dir"), "got: {msg}");
        assert!(msg.contains(':'), "got: {msg}");
    }

    #[test]
    fn assemble_rejects_colon_in_second_keying_field() {
        let err = assemble_doc_canonical_id(
            "docs",
            "source_dir",
            "weird:path.md",
            "relative_path",
            "setup",
            1,
            "body",
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("relative_path"), "got: {msg}");
    }

    #[test]
    fn assemble_names_both_keying_fields_when_both_have_colon() {
        let err =
            assemble_doc_canonical_id("a:b", "source_system", "c:d", "source_page_id", "_root", 1, "body").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_system"), "got: {msg}");
        assert!(msg.contains("source_page_id"), "got: {msg}");
    }

    #[test]
    fn assemble_accepts_colon_in_section_anchor() {
        // The anchor is the trailing segment; the positional namespace parse
        // absorbs any colons there, so they do not break grouping and are allowed
        // (e.g. a source-provided section ID).
        let id = assemble_doc_canonical_id(
            "docs",
            "source_dir",
            "guide.md",
            "relative_path",
            "block:abc",
            1,
            "body",
        )
        .unwrap();
        assert_eq!(id, "ingest:doc:docs:guide.md:block:abc");
    }

    // ── build_source_document ───────────────────────────────────────

    #[test]
    fn build_doc_uses_markdown_path_form_identity() {
        let fm = Frontmatter::default();
        let text = "# Setup\n\n## Configure DB\n\nbody.\n";
        let doc = build_source_document(Path::new("guide.md"), "docs", None, &fm, text, "h", 800).unwrap();

        // Markdown never has an external page or section ID, so identity uses
        // the path fallback and the heading-slug anchor.
        assert_eq!(doc.source_system, "markdown");
        assert_eq!(doc.source_collection, "docs");
        assert!(doc.source_page_id.is_none());
        assert!(doc.source_url.is_none());
        assert!(doc.title.is_none());

        let chunk = &doc.sections.last().unwrap().chunks[0];
        assert_eq!(chunk.canonical_id, "ingest:doc:docs:guide.md:setup/configure-db");
        assert!(doc.sections.iter().all(|s| s.source_section_id.is_none()));
    }

    #[test]
    fn build_doc_assigns_sequential_ordinals_and_enriched_bodies() {
        let fm = fm_from("Status: draft");
        let text = "Preamble.\n\n# A\n\nAlpha.\n\n# B\n\nBeta.\n";
        let doc = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap();

        assert_eq!(doc.sections.len(), 3);
        for (i, section) in doc.sections.iter().enumerate() {
            assert_eq!(section.ordinal, i);
        }
        // Pre-heading section uses the root anchor; bodies carry the enrichment
        // prefix and the frontmatter status.
        assert_eq!(doc.sections[0].chunks[0].canonical_id, "ingest:doc:docs:f.md:_root");
        assert!(doc.sections[0].chunks[0].body.contains("[Document: f.md]"));
        assert!(doc.sections[0].chunks[0].body.contains("[Status: draft]"));
    }

    #[test]
    fn build_doc_splits_oversized_section_with_hash_ids() {
        let fm = Frontmatter::default();
        let text = "# Big\n\nFirst para has several words here.\n\nSecond para also has several words here.\n\nThird para has even more words inside.\n";
        let doc = build_source_document(Path::new("long.md"), "docs", None, &fm, text, "h", 5).unwrap();

        let section = doc.sections.iter().find(|s| s.heading_path == ["Big"]).unwrap();
        assert!(section.chunks.len() >= 2);
        assert!(section.chunks.iter().all(|c| c.sub_chunk_total == section.chunks.len()));
        // Split sub-chunks get a `#hash` disambiguator; the hash is over the
        // persisted (enriched) body.
        for chunk in &section.chunks {
            assert!(chunk.canonical_id.starts_with("ingest:doc:docs:long.md:big#"));
            assert_eq!(
                chunk.canonical_id,
                format!("ingest:doc:docs:long.md:big#{}", sub_chunk_hash(&chunk.body))
            );
        }
        // Distinct sub-chunk bodies yield distinct IDs.
        let ids: std::collections::HashSet<_> = section.chunks.iter().map(|c| &c.canonical_id).collect();
        assert_eq!(ids.len(), section.chunks.len());
    }

    #[test]
    fn build_doc_propagates_anchor_validation_error() {
        // A non-ASCII heading slugs to an empty anchor segment, which the shared
        // ID assembler rejects loudly.
        let fm = Frontmatter::default();
        let text = "# 日本語\n\n## Setup\n\nbody.\n";
        let err = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap_err();
        assert!(err.to_string().contains("empty segment"), "got: {err}");
    }

    // ── resolve_source_system ───────────────────────────────────────

    #[test]
    fn source_system_flag_wins_over_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(&path, "[ingest]\nsource_system = \"from_config\"\n").unwrap();
        let resolved = resolve_source_system(Some("from_flag"), &path).unwrap();
        assert_eq!(resolved.as_deref(), Some("from_flag"));
    }

    #[test]
    fn source_system_falls_back_to_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(&path, "[ingest]\nsource_system = \"confluence\"\n").unwrap();
        let resolved = resolve_source_system(None, &path).unwrap();
        assert_eq!(resolved.as_deref(), Some("confluence"));
    }

    #[test]
    fn source_system_is_none_when_unset_and_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        // No file written: a corpus without config and without the flag resolves
        // to no source_system rather than erroring.
        let resolved = resolve_source_system(None, &path).unwrap();
        assert_eq!(resolved, None);
    }

    #[test]
    fn source_system_blank_flag_is_treated_as_unset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(&path, "[ingest]\nsource_system = \"confluence\"\n").unwrap();
        let resolved = resolve_source_system(Some("   "), &path).unwrap();
        assert_eq!(resolved.as_deref(), Some("confluence"));
    }

    // ── build_source_document: source_system + page-id guard ────────

    #[test]
    fn build_doc_uses_resolved_source_system() {
        let fm = Frontmatter::default();
        let text = "# Setup\n\nbody.\n";
        let doc =
            build_source_document(Path::new("guide.md"), "docs", Some("confluence"), &fm, text, "h", 800).unwrap();
        assert_eq!(doc.source_system, "confluence");
    }

    #[test]
    fn build_doc_page_id_without_source_system_fails_loudly() {
        let fm = fm_from("page_id: 12345");
        let text = "# Setup\n\nbody.\n";
        let err = build_source_document(Path::new("guide.md"), "docs", None, &fm, text, "h", 800).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("source_system"), "got: {msg}");
        assert!(msg.contains("guide.md"), "got: {msg}");
    }

    #[test]
    fn build_doc_maps_frontmatter_identity_into_document() {
        let fm = fm_from("page_id: 12345\nurl: https://wiki/x\ntitle: Setup Guide");
        let text = "# Setup\n\nbody.\n";
        let doc =
            build_source_document(Path::new("guide.md"), "docs", Some("confluence"), &fm, text, "h", 800).unwrap();

        // The resolved page id selects the id-form canonical ID, and url/title
        // ride along as metadata on the document.
        assert_eq!(doc.source_system, "confluence");
        assert_eq!(doc.source_page_id.as_deref(), Some("12345"));
        assert_eq!(doc.source_url.as_deref(), Some("https://wiki/x"));
        assert_eq!(doc.title.as_deref(), Some("Setup Guide"));
        let chunk = &doc.sections.last().unwrap().chunks[0];
        assert_eq!(chunk.canonical_id, "ingest:doc:confluence:12345:setup");
    }

    #[test]
    fn build_doc_unsafe_frontmatter_page_id_fails_loudly() {
        let fm = fm_from("page_id: ns:12345");
        let text = "# Setup\n\nbody.\n";
        let err =
            build_source_document(Path::new("guide.md"), "docs", Some("confluence"), &fm, text, "h", 800).unwrap_err();
        assert!(err.to_string().contains("source_page_id"), "got: {err}");
    }

    // ── chunk_metadata_string_props ─────────────────────────────────

    #[test]
    fn metadata_props_are_all_strings_including_ordinal() {
        let fm = Frontmatter::default();
        let text = "# A\n\nAlpha.\n\n# B\n\nBeta.\n";
        let doc = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap();
        let section = &doc.sections[1]; // ordinal 1
        let props = chunk_metadata_string_props(&doc, section, &section.chunks[0]);

        // Every value is a string except the list-valued heading path.
        for (key, value) in &props {
            if key == HEADING_PATH_LIST_KEY {
                assert!(value.is_array(), "{key} stays a list");
            } else {
                assert!(value.is_string(), "{key} must be a string, got {value}");
            }
        }
        let get = |name: &str| props.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        assert_eq!(get("ordinal"), Some(serde_json::json!("1")));
        assert_eq!(get("sub_chunk_index"), Some(serde_json::json!("0")));
        assert_eq!(get(HEADING_PATH_LIST_KEY), Some(serde_json::json!(["B"])));
        // Required coordinates are present and the source system is markdown.
        assert_eq!(get("source_system"), Some(serde_json::json!("markdown")));
        assert!(props.iter().any(|(k, _)| k == "section_anchor"));
        assert!(props.iter().any(|(k, _)| k == "source_file"));
    }

    #[test]
    fn items_carry_the_heading_list_as_an_array_and_the_rest_as_strings() {
        let fm = Frontmatter::default();
        let text = "# A > B\n\nIntro.\n\n## C\n\nBody.\n";
        let doc = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&doc), false);
        let metadata = items.last().unwrap().metadata.as_ref().unwrap();
        assert_eq!(metadata["heading_path_list"], serde_json::json!(["A > B", "C"]));
        assert_eq!(metadata["heading_path"], serde_json::json!("A > B > C"));
        assert_eq!(metadata["sub_chunk_index"], serde_json::json!("0"));
        assert!(metadata["body_offset"].is_string());
    }

    // ── link entries ────────────────────────────────────────────────

    #[test]
    fn items_carry_cites_as_a_list_of_maps_only_when_the_server_scans_them() {
        let fm = Frontmatter::default();
        let text = "# A\n\nSee [b](b.md#top) and [[wiki page]].\n\n## C\n\nNo links.\n";
        let doc = build_source_document(Path::new("sub/f.md"), "docs", None, &fm, text, "h", 800).unwrap();

        let without = source_documents_to_items(std::slice::from_ref(&doc), false);
        assert!(
            without
                .iter()
                .all(|i| !i.metadata.as_ref().unwrap().contains_key("cites")),
            "a server that does not scan the key gets none"
        );

        let items = source_documents_to_items(std::slice::from_ref(&doc), true);
        let cites = |n: usize| items[n].metadata.as_ref().unwrap()["cites"].clone();
        // The key is a list of maps, not the string form the other coordinates take.
        assert_eq!(
            cites(0),
            serde_json::json!([
                {
                    "kind": "link",
                    "syntax": "md",
                    "target": "ingest:doc:docs:sub/b.md",
                    "raw": "[b](b.md#top)",
                    "fragment": "top",
                },
                {
                    "kind": "link",
                    "syntax": "wiki",
                    "target": "wiki page",
                    "raw": "[[wiki page]]",
                    "fragment": null,
                },
            ])
        );
        // A chunk with no links carries the empty list, which tells it from a chunk not yet extracted.
        assert_eq!(cites(1), serde_json::json!([]));
    }

    #[test]
    fn a_page_id_document_carries_its_path_alias_and_a_path_document_does_not() {
        let text = "# A\n\nAlpha.\n";
        let by_id = build_source_document(
            Path::new("sub/f.md"),
            "docs",
            Some("wiki"),
            &fm_from("page_id: 42"),
            text,
            "h",
            800,
        )
        .unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&by_id), false);
        let metadata = items[0].metadata.as_ref().unwrap();
        assert_eq!(metadata["path_alias"], serde_json::json!("ingest:doc:docs:sub/f.md"));
        assert_eq!(metadata["source_page_id"], serde_json::json!("42"));

        let by_path = build_source_document(
            Path::new("sub/f.md"),
            "docs",
            None,
            &Frontmatter::default(),
            text,
            "h",
            800,
        )
        .unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&by_path), false);
        assert!(!items[0].metadata.as_ref().unwrap().contains_key("path_alias"));
    }

    #[test]
    fn a_page_id_file_whose_path_is_not_a_page_key_keeps_its_identity_and_has_no_alias() {
        let doc = build_source_document(
            Path::new("a:b.md"),
            "docs",
            Some("wiki"),
            &fm_from("page_id: 42"),
            "# A\n\nAlpha.\n",
            "h",
            800,
        )
        .unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&doc), false);
        let metadata = items[0].metadata.as_ref().unwrap();
        assert_eq!(metadata["source_page_id"], serde_json::json!("42"));
        assert!(!metadata.contains_key("path_alias"));
    }

    #[test]
    fn a_link_definition_in_a_later_section_resolves_a_link_in_an_earlier_one() {
        let fm = Frontmatter::default();
        let text = "# A\n\nSee [the guide][g].\n\n# B\n\nEnd.\n\n[g]: guide.md\n";
        let doc = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&doc), true);
        let cites = &items[0].metadata.as_ref().unwrap()["cites"];
        assert_eq!(cites[0]["target"], serde_json::json!("ingest:doc:docs:guide.md"));
        assert_eq!(cites[0]["raw"], serde_json::json!("[the guide][g]"));
    }

    #[test]
    fn a_split_section_gives_each_chunk_only_its_own_links() {
        let fm = Frontmatter::default();
        let text = "# Top\n\nFirst para has [one](one.md) and several words here.\n\nSecond para has [two](two.md) and several words here.\n\nThird para has [three](three.md) and even more words inside.\n";
        let doc = build_source_document(Path::new("long.md"), "docs", None, &fm, text, "h", 5).unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&doc), true);
        assert!(items.len() >= 3, "{} items", items.len());
        let mut seen: Vec<String> = Vec::new();
        for item in &items {
            for entry in item.metadata.as_ref().unwrap()["cites"].as_array().unwrap() {
                seen.push(entry["raw"].as_str().unwrap().to_string());
            }
        }
        assert_eq!(seen, ["[one](one.md)", "[two](two.md)", "[three](three.md)"]);
    }

    #[test]
    fn a_fence_split_across_chunks_is_still_code_and_a_link_goes_to_the_chunk_it_starts_in() {
        let fm = Frontmatter::default();
        // A fence with blank lines inside, which the chunker cuts at.
        let text = "# Top\n\nFirst para has [one](one.md) and several words here.\n\n```\n[hidden](h.md)\n\nmore words in the fence here [also hidden](h2.md)\n\nand even more words in the fence\n```\n\nLast para has [two](two.md) and more words.\n";
        let doc = build_source_document(Path::new("long.md"), "docs", None, &fm, text, "h", 12).unwrap();
        let section = doc.sections.iter().find(|s| s.heading_path == ["Top"]).unwrap();
        assert!(section.chunks.len() >= 3, "{} chunks", section.chunks.len());
        let items = source_documents_to_items(std::slice::from_ref(&doc), true);
        let mut seen: Vec<String> = Vec::new();
        for item in &items {
            for entry in item.metadata.as_ref().unwrap()["cites"].as_array().unwrap() {
                seen.push(entry["raw"].as_str().unwrap().to_string());
            }
        }
        assert_eq!(seen, ["[one](one.md)", "[two](two.md)"]);
    }

    #[test]
    fn a_link_in_the_metadata_prefix_is_not_a_section_link() {
        // The `[Document:]` prefix is built from the file path, which is not the author's text.
        let fm = Frontmatter::default();
        let doc = build_source_document(
            Path::new("[x](y.md).md"),
            "docs",
            None,
            &fm,
            "# A\n\nPlain.\n",
            "h",
            800,
        )
        .unwrap();
        let items = source_documents_to_items(std::slice::from_ref(&doc), true);
        assert_eq!(items[0].metadata.as_ref().unwrap()["cites"], serde_json::json!([]));
    }

    // ── write-side chunk keys ───────────────────────────────────────

    /// The raw content the offset points at, for every chunk of every section.
    fn raw_tails(doc: &SourceDocument) -> Vec<(usize, String)> {
        doc.sections
            .iter()
            .flat_map(|s| s.chunks.iter())
            .map(|c| (c.sub_chunk_index, c.body[c.body_offset..].to_string()))
            .collect()
    }

    #[test]
    fn unsplit_chunks_get_index_zero_and_an_offset_past_prefix_a() {
        let fm = fm_from("Status: draft");
        let text = "# A\n\nAlpha.\n";
        let doc = build_source_document(Path::new("f.md"), "docs", None, &fm, text, "h", 800).unwrap();
        let chunk = &doc.sections[0].chunks[0];
        assert_eq!(chunk.sub_chunk_index, 0);
        assert_eq!(&chunk.body[chunk.body_offset..], "Alpha.");
        assert!(chunk.body[..chunk.body_offset].ends_with("\n\n"));
    }

    #[test]
    fn split_chunks_are_indexed_and_offsets_skip_both_prefixes() {
        let fm = Frontmatter::default();
        let text = "# Top\n\n## Big\n\nFirst para has several words here.\n\nSecond para also has several words here.\n\nThird para has even more words inside.\n";
        let doc = build_source_document(Path::new("long.md"), "docs", None, &fm, text, "h", 5).unwrap();
        let section = doc.sections.iter().find(|s| s.heading_path == ["Top", "Big"]).unwrap();
        assert!(section.chunks.len() >= 2);
        let indexes: Vec<usize> = section.chunks.iter().map(|c| c.sub_chunk_index).collect();
        assert_eq!(indexes, (0..section.chunks.len()).collect::<Vec<_>>());
        for chunk in &section.chunks {
            let tail = &chunk.body[chunk.body_offset..];
            assert!(!tail.starts_with('#') && !tail.starts_with('['), "tail: {tail:?}");
            assert!(tail.contains("para"), "tail: {tail:?}");
        }
        // Joining the raw tails with a blank line rebuilds the section's raw text.
        let joined: Vec<&str> = section.chunks.iter().map(|c| &c.body[c.body_offset..]).collect();
        assert_eq!(joined.join("\n\n"), section.content);
    }

    #[test]
    fn offsets_are_utf8_byte_offsets() {
        let fm = Frontmatter::default();
        // A non-ASCII path puts multi-byte characters in prefix A.
        let text = "# Cafe\n\nカフェ.\n";
        let doc = build_source_document(Path::new("日本.md"), "docs", None, &fm, text, "h", 800).unwrap();
        for (_, tail) in raw_tails(&doc) {
            assert_eq!(tail, "カフェ.");
        }
    }

    // ── try_resolve_head_sha ────────────────────────────────────────

    #[test]
    fn try_resolve_head_sha_returns_none_outside_repo() {
        let dir = tempfile::tempdir().unwrap();
        // Tempdir is not a git repo; rev-parse must fail.
        assert!(try_resolve_head_sha(dir.path()).is_none());
    }

    #[test]
    fn try_resolve_head_sha_returns_some_in_repo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        // Initialize a git repo and create a commit so HEAD resolves.
        let init = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(path)
            .status();
        if init.map(|s| !s.success()).unwrap_or(true) {
            // git not available — skip.
            return;
        }
        // Identity is required for `git commit`.
        let _ = std::process::Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(path)
            .status();
        let _ = std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(path)
            .status();
        std::fs::write(path.join("a.md"), "x").unwrap();
        let _ = std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .status();
        let commit = std::process::Command::new("git")
            .args(["commit", "-m", "init", "--quiet"])
            .current_dir(path)
            .status();
        if commit.map(|s| !s.success()).unwrap_or(true) {
            return;
        }

        let sha = try_resolve_head_sha(path).expect("HEAD must resolve in a repo with one commit");
        assert_eq!(sha.len(), 40, "git rev-parse HEAD returns a 40-char SHA");
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ── REMOTE_BATCH_SIZE chunking ──────────────────────────────────

    #[test]
    fn remote_batch_chunking_respects_size_limit() {
        // The HTTP client uses items.chunks(REMOTE_BATCH_SIZE); verify the
        // ceiling-divide arithmetic for an off-by-one-prone count.
        let n = REMOTE_BATCH_SIZE * 2 + 3;
        let items: Vec<u32> = (0..n as u32).collect();
        let batches: Vec<&[u32]> = items.chunks(REMOTE_BATCH_SIZE).collect();
        assert_eq!(batches.len(), 3, "expected ceil(N / batch_size) sub-batches");
        assert_eq!(batches[0].len(), REMOTE_BATCH_SIZE);
        assert_eq!(batches[1].len(), REMOTE_BATCH_SIZE);
        assert_eq!(batches[2].len(), 3);
    }

    #[test]
    fn remote_batch_chunking_single_batch_for_small_input() {
        let items: Vec<u32> = (0..5).collect();
        let batches: Vec<&[u32]> = items.chunks(REMOTE_BATCH_SIZE).collect();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 5);
    }

    // ── IngestionRunMeta validation round-trip ──────────────────────

    #[test]
    fn minted_run_uuid_is_valid_per_protocol_validation() {
        // Sanity: a freshly minted UUID + an argv subset round-trips through
        // the protocol's validator that the server applies on every batch.
        let meta = IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: Some("deadbeef".to_string()),
            argv: vec![
                "--directory".to_string(),
                "./docs".to_string(),
                "--catch-up".to_string(),
            ],
        };
        meta.validate().expect("freshly minted IngestionRunMeta must validate");
    }

    // ── routed local write ──────────────────────────────────────────

    #[test]
    fn a_local_write_to_a_shared_layer_is_searchable() {
        let tmp = tempfile::tempdir().unwrap();
        transport::ensure_database_exists(tmp.path()).unwrap();
        // Create the layer the way `shared-layer create` does. It has no `Memory` indexes until something declares
        // them, and nothing starts a server here.
        let layer_id = {
            let mut manager = transport::open_existing(tmp.path()).unwrap();
            let selectors = BTreeMap::from([("project".to_string(), "web".to_string())]);
            let (plan, _) = manager
                .create_shared_layer(&TierName::new("project").unwrap(), &selectors, None, true)
                .unwrap();
            plan.layer_id
        };

        let fm = Frontmatter::default();
        let doc = build_source_document(
            Path::new("guide.md"),
            "docs",
            None,
            &fm,
            "# Guide\n\nThe quokka configuration lives here.\n",
            "h",
            800,
        )
        .unwrap();
        let run = IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: None,
            argv: vec!["--branch".to_string(), "main".to_string()],
        };
        let result = persist_documents_local(tmp.path(), &[doc], &run, Some(&layer_id), true).unwrap();
        assert_eq!(result.layer_id, layer_id, "the routed layer is the one written");

        let hits = result.stack.text_search("Memory", "body", "quokka", 5).unwrap();
        assert!(
            !hits.is_empty(),
            "a routed local write must be reachable by text search"
        );
    }

    // ── ensure_target_layer (writable-layer seam) ───────────────────

    use elastane_core::{TierHierarchy, TierName};

    fn test_hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("shared").unwrap(), TierName::new("user").unwrap()]).unwrap()
    }

    #[test]
    fn ensure_target_layer_creates_on_first_write() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = DatabaseManager::open_with_registry(tmp.path(), test_hierarchy()).unwrap();

        let ensured = ensure_target_layer(&mut manager, true).unwrap();
        assert!(ensured.was_created(), "first write should create the writable layer");

        // The created layer sits on the least-authoritative ("user") tier and is
        // selected by `<identity_tier> = <actor>`, so a later resolve finds it.
        let actor = ensured.layer_id().as_str().to_string();
        let registry = manager.registry().unwrap();
        let layers = registry.list_layers().unwrap();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].tier.as_str(), "user");
        assert_eq!(
            layers[0].selectors.get("user").map(String::as_str),
            Some(actor.as_str())
        );
    }

    #[test]
    fn ensure_target_layer_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = DatabaseManager::open_with_registry(tmp.path(), test_hierarchy()).unwrap();

        let first = ensure_target_layer(&mut manager, true).unwrap();
        let second = ensure_target_layer(&mut manager, true).unwrap();

        assert!(first.was_created());
        assert!(
            !second.was_created(),
            "re-running the write must not create a second layer"
        );
        assert_eq!(first.layer_id(), second.layer_id());
        assert_eq!(manager.registry().unwrap().list_layers().unwrap().len(), 1);
    }

    #[test]
    fn ensure_target_layer_dry_run_creates_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = DatabaseManager::open_with_registry(tmp.path(), test_hierarchy()).unwrap();

        let ensured = ensure_target_layer(&mut manager, false).unwrap();
        assert!(
            matches!(ensured, EnsuredLayer::WouldCreate { .. }),
            "dry-run on a fresh database should report the would-be target"
        );
        assert!(
            manager.registry().unwrap().list_layers().unwrap().is_empty(),
            "dry-run must create no layer"
        );
    }

    // ── repo-scoped doc ID forms ────────────────────────────────────

    const GUIDE: &str = "# Guide\n\nbody\n";

    fn repo_keying(identity: &str, toplevel: &str, directory: &str) -> DocKeying {
        DocKeying::repo(identity, "docs", Path::new(toplevel), Path::new(directory))
    }

    fn first_id(doc: &SourceDocument) -> &str {
        &doc.sections[0].chunks[0].canonical_id
    }

    fn doc_in(keying: &DocKeying, path: &str, content: &str) -> SourceDocument {
        let (frontmatter, body) = extract_frontmatter(content).unwrap();
        super::build_source_document(
            keying.relative_path(Path::new(path)),
            keying,
            Some("wiki"),
            &frontmatter,
            body,
            &hash_content(content),
            DEFAULT_CHUNK_MAX_TOKENS,
        )
        .unwrap()
    }

    #[test]
    fn a_repo_form_id_carries_the_repo_and_the_toplevel_relative_path() {
        let keying = repo_keying("github.com/o/web", "/work/web", "/work/web/docs");
        let doc = doc_in(&keying, "/work/web/docs/guide.md", GUIDE);

        assert_eq!(first_id(&doc), "ingest:doc:@repo/github.com/o/web:docs/guide.md:guide");
        assert_eq!(doc.relative_path, "docs/guide.md");
        assert_eq!(doc.source_dir, "@repo/github.com/o/web");
        assert_eq!(doc.source_collection, "docs", "the collection stays the directory name");
        assert!(
            doc.sections[0].chunks[0].body.contains("[Document: docs/guide.md]"),
            "the chunk body names the toplevel-relative path"
        );
    }

    #[test]
    fn the_id_does_not_depend_on_which_directory_was_passed() {
        let from_docs = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web/docs"),
            "/work/web/docs/guide.md",
            GUIDE,
        );
        let from_root = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web"),
            "/work/web/docs/guide.md",
            GUIDE,
        );
        assert_eq!(first_id(&from_docs), first_id(&from_root));
    }

    #[test]
    fn two_repos_with_the_same_path_stay_apart_in_a_shared_layer() {
        let web = doc_in(
            &repo_keying("github.com/o/web", "/a/web", "/a/web/docs"),
            "/a/web/docs/README.md",
            GUIDE,
        );
        let api = doc_in(
            &repo_keying("github.com/o/api", "/b/api", "/b/api/docs"),
            "/b/api/docs/README.md",
            GUIDE,
        );
        assert_ne!(first_id(&web), first_id(&api));

        // The legacy form has no repo in it, so the same two files collide.
        let legacy = |top: &str| {
            let keying = DocKeying::legacy("docs", Path::new(top));
            doc_in(&keying, &format!("{top}/README.md"), GUIDE)
        };
        assert_eq!(first_id(&legacy("/a/web/docs")), first_id(&legacy("/b/api/docs")));
    }

    #[test]
    fn two_directories_of_one_repo_stay_apart() {
        let keying = repo_keying("github.com/o/web", "/work/web", "/work/web");
        let a = doc_in(&keying, "/work/web/docs/README.md", GUIDE);
        let b = doc_in(&keying, "/work/web/guides/README.md", GUIDE);
        assert_ne!(first_id(&a), first_id(&b));
    }

    #[test]
    fn a_corpus_form_id_carries_the_corpus_name_and_the_directory_relative_path() {
        let keying = DocKeying::corpus("wiki", "notes", Path::new("/notes"));
        let doc = doc_in(&keying, "/notes/sub/a.md", GUIDE);
        assert_eq!(first_id(&doc), "ingest:doc:@corpus/wiki:sub/a.md:guide");
        assert_eq!(doc.source_dir, "@corpus/wiki");
    }

    #[test]
    fn a_page_id_file_keeps_its_page_id_form_in_every_keying() {
        let content = "---\npage_id: P-1\n---\n# Guide\n\nbody\n";
        for keying in [
            DocKeying::legacy("docs", Path::new("/work/web/docs")),
            repo_keying("github.com/o/web", "/work/web", "/work/web/docs"),
            DocKeying::corpus("wiki", "docs", Path::new("/work/web/docs")),
        ] {
            let doc = doc_in(&keying, "/work/web/docs/guide.md", content);
            assert_eq!(first_id(&doc), "ingest:doc:wiki:P-1:guide");
            // The path coordinates still carry the run's path form, so a relative link reaches the page.
            assert_eq!(doc.source_dir, keying.first_segment);
        }
    }

    #[test]
    fn the_skip_key_matches_the_id_in_the_new_forms() {
        for keying in [
            repo_keying("github.com/o/web", "/work/web", "/work/web/docs"),
            DocKeying::corpus("wiki", "docs", Path::new("/work/web/docs")),
        ] {
            let doc = doc_in(&keying, "/work/web/docs/guide.md", GUIDE);
            let key = doc_skip_key(&doc.source_dir, &doc.source_system, doc.source_page_id.is_some());
            let first_segment = first_id(&doc)
                .strip_prefix(DOC_CANONICAL_ID_PREFIX)
                .unwrap()
                .split(':')
                .next()
                .unwrap();
            assert_eq!(key, first_segment);
            assert_eq!(doc_skip_key_for_content(&keying, Some("wiki"), GUIDE), first_segment);
        }
    }

    // ── source coordinates ──────────────────────────────────────────

    fn coords(doc: &SourceDocument) -> Option<(&str, &str)> {
        doc.coordinates.as_ref().map(|c| (c.source.as_str(), c.path.as_str()))
    }

    #[test]
    fn a_repo_chunk_carries_the_repo_and_the_toplevel_relative_path_whatever_directory_was_passed() {
        let from_docs = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web/docs"),
            "/work/web/docs/guide.md",
            GUIDE,
        );
        let from_root = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web"),
            "/work/web/docs/guide.md",
            GUIDE,
        );
        assert_eq!(coords(&from_docs), Some(("@repo/github.com/o/web", "docs/guide.md")));
        assert_eq!(coords(&from_docs), coords(&from_root));
        assert_eq!(from_docs.coordinates.as_ref().unwrap().base_url, None);
    }

    #[test]
    fn a_page_id_chunk_joins_its_source_through_the_coordinates() {
        let content = "---\npage_id: P-1\n---\n# Guide\n\nbody\n";
        let from_docs = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web/docs"),
            "/work/web/docs/guide.md",
            content,
        );
        let from_root = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web"),
            "/work/web/docs/guide.md",
            content,
        );
        // Its ID names the source system and the page ID, and neither names the repo.
        assert_eq!(first_id(&from_docs), "ingest:doc:wiki:P-1:guide");
        assert_eq!(coords(&from_docs), Some(("@repo/github.com/o/web", "docs/guide.md")));
        assert_eq!(coords(&from_docs), coords(&from_root));

        // A moved file keeps its ID and takes the new path.
        let moved = doc_in(
            &repo_keying("github.com/o/web", "/work/web", "/work/web"),
            "/work/web/guides/guide.md",
            content,
        );
        assert_eq!(first_id(&moved), first_id(&from_docs));
        assert_eq!(coords(&moved), Some(("@repo/github.com/o/web", "guides/guide.md")));
    }

    #[test]
    fn a_rooted_corpus_chunk_carries_the_corpus_and_the_root_relative_path() {
        let keying = DocKeying::corpus("wiki", "notes", Path::new("/notes")).rooted_at(CorpusRoot::Directory);
        let doc = doc_in(&keying, "/notes/sub/a.md", GUIDE);
        assert_eq!(coords(&doc), Some(("@corpus/wiki", "sub/a.md")));
        assert_eq!(keying.unrooted_corpus_note(), None);
    }

    #[test]
    fn a_corpus_without_a_fixed_root_and_a_legacy_source_carry_no_coordinates() {
        let named_on_the_command_line =
            DocKeying::corpus("wiki", "notes", Path::new("/notes")).rooted_at(CorpusRoot::Unnamed);
        let doc = doc_in(&named_on_the_command_line, "/notes/a.md", GUIDE);
        assert_eq!(coords(&doc), None);
        assert!(!named_on_the_command_line.records_coordinates());
        let note = named_on_the_command_line.unrooted_corpus_note().unwrap();
        assert!(
            note.contains("corpus `wiki`") && note.contains(".elastane.toml"),
            "{note}"
        );

        let nested = DocKeying::corpus("wiki", "notes", Path::new("/notes")).rooted_at(CorpusRoot::Nested {
            ancestor: PathBuf::from("/.elastane.toml"),
        });
        assert_eq!(coords(&doc_in(&nested, "/notes/a.md", GUIDE)), None);
        assert!(nested.unrooted_corpus_note().unwrap().contains("/.elastane.toml"));

        // A legacy-form source names no source, and its summary stays as it was.
        let legacy = DocKeying::legacy("docs", Path::new("/work/docs"));
        assert_eq!(coords(&doc_in(&legacy, "/work/docs/a.md", GUIDE)), None);
        assert!(matches!(legacy.source_root(), SourceRoot::Unrooted(_)));
        assert_eq!(legacy.unrooted_corpus_note(), None);
    }

    #[test]
    fn every_chunk_of_a_document_carries_its_coordinates_and_its_file_entry_names_the_version() {
        let keying = repo_keying("github.com/o/web", "/work/web", "/work/web/docs");
        let doc = doc_in(&keying, "/work/web/docs/guide.md", "# One\n\na\n\n# Two\n\nb\n");
        let items = source_documents_to_items(std::slice::from_ref(&doc), false);
        assert_eq!(items.len(), 2);
        for item in &items {
            let carried = item.coordinates.as_ref().unwrap();
            assert_eq!(carried.source, "@repo/github.com/o/web");
            assert_eq!(carried.path, "docs/guide.md");
            // They ride outside the metadata a caller may set.
            assert!(
                item.metadata
                    .as_ref()
                    .unwrap()
                    .keys()
                    .all(|key| !elastane_core::COORDINATE_KEYS.contains(&key.as_str())),
                "the coordinates must not be metadata"
            );
        }
        let files = doc_file_entries(&[&doc], true);
        assert_eq!(
            files[0].coordinate_version,
            Some(elastane_core::COORDINATE_SCHEMA_VERSION)
        );

        let legacy = doc_in(
            &DocKeying::legacy("docs", Path::new("/work/docs")),
            "/work/docs/a.md",
            GUIDE,
        );
        assert!(
            source_documents_to_items(std::slice::from_ref(&legacy), false)[0]
                .coordinates
                .is_none()
        );
        assert_eq!(doc_file_entries(&[&legacy], true)[0].coordinate_version, None);
    }

    #[test]
    fn a_file_is_changed_until_its_entry_holds_the_current_coordinate_version() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let plain = docs.join("plain.md");
        fs::write(&plain, GUIDE).unwrap();
        let hash = hash_content(GUIDE);
        let repo = DocKeying::repo("github.com/o/web", "docs", dir.path(), &docs);
        let key = "@repo/github.com/o/web";
        let changed = |keying: &DocKeying, skip: &SkipSet| {
            !filter_changed(std::slice::from_ref(&plain), keying, skip, None, None)
                .changed
                .is_empty()
        };
        let current = elastane_core::COORDINATE_SCHEMA_VERSION;

        // The entry was sent with this version.
        assert!(!changed(
            &repo,
            &held_with_versions(&[(key, "docs/plain.md", &hash, Some(current))])
        ));
        // The entry predates coordinates, so the unchanged file is sent again once.
        assert!(changed(
            &repo,
            &held_with_versions(&[(key, "docs/plain.md", &hash, None)])
        ));
        // The entry was sent under an older format.
        assert!(changed(
            &repo,
            &held_with_versions(&[(key, "docs/plain.md", &hash, Some(current - 1))])
        ));
        // A target that records no versions would otherwise be sent every file on every run.
        assert!(!changed(&repo, &held(&[(key, "docs/plain.md", &hash)])));
        // A source whose chunks carry no coordinates has nothing to gain from a second send.
        let legacy = DocKeying::legacy("docs", &docs);
        assert!(!changed(
            &legacy,
            &held_with_versions(&[("docs", "plain.md", &hash, None)])
        ));
        let unrooted = DocKeying::corpus("wiki", "docs", &docs).rooted_at(CorpusRoot::Unnamed);
        assert!(!changed(
            &unrooted,
            &held_with_versions(&[("@corpus/wiki", "plain.md", &hash, None)])
        ));
    }

    fn setup_for(toplevel: Option<&str>) -> RunSetup {
        RunSetup {
            source: elastane_protocol::RouteSourceDto::NotAGitSource,
            toplevel: toplevel.map(PathBuf::from),
            config_path: PathBuf::from("/nowhere/.elastane.toml"),
            instance_config: PathBuf::from("/nowhere/.elastane.toml"),
            default_branch: None,
            write_target: BTreeMap::new(),
            directory: PathBuf::from("/work/web/docs"),
        }
    }

    fn known(identity: &str) -> RepoIdentity {
        RepoIdentity::Known(identity.to_string())
    }

    fn unknown() -> RepoIdentity {
        RepoIdentity::Unknown("it has no `origin` remote".to_string())
    }

    fn keying_for(
        toplevel: Option<&str>,
        identity: &RepoIdentity,
        corpus: Option<&str>,
        new_forms: bool,
        shared: Option<&str>,
    ) -> CliResult<DocKeying> {
        choose_keying(
            &setup_for(toplevel),
            Path::new("/work/web/docs"),
            "docs",
            identity,
            corpus,
            new_forms,
            shared,
        )
    }

    #[test]
    fn a_run_against_a_server_without_the_new_forms_keeps_the_legacy_form() {
        for (toplevel, corpus) in [(Some("/work/web"), None), (None, Some("wiki"))] {
            let keying = keying_for(toplevel, &known("github.com/o/web"), corpus, false, None).unwrap();
            assert_eq!(keying.form, DocIdForm::Legacy);
            assert_eq!(keying.first_segment, "docs");
        }
    }

    #[test]
    fn a_shared_tier_run_against_a_server_without_the_new_forms_fails_closed() {
        for (toplevel, corpus) in [(Some("/work/web"), None), (None, Some("wiki"))] {
            let err = keying_for(toplevel, &known("github.com/o/web"), corpus, false, Some("project")).unwrap_err();
            let message = err.to_string();
            assert!(message.contains("repo-scoped doc IDs"), "{message}");
            assert!(message.contains("`project`"), "{message}");
            assert!(message.contains("Upgrade the server"), "{message}");
        }
    }

    #[test]
    fn a_git_source_with_an_identity_mints_the_repo_form_in_every_tier() {
        for shared in [None, Some("project")] {
            let keying = keying_for(
                Some("/work/web"),
                &known("github.com/o/web"),
                Some("wiki"),
                true,
                shared,
            )
            .unwrap();
            assert_eq!(keying.form, DocIdForm::Repo);
            assert_eq!(keying.first_segment, "@repo/github.com/o/web");
            assert_eq!(keying.path_root, PathBuf::from("/work/web"));
        }
    }

    #[test]
    fn a_repo_with_no_identity_keeps_the_legacy_form_for_its_own_layer_only() {
        let own = keying_for(Some("/work/web"), &unknown(), None, true, None).unwrap();
        assert_eq!(own.form, DocIdForm::Legacy);

        let err = keying_for(Some("/work/web"), &unknown(), None, true, Some("project")).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("--repo-name"), "{message}");
        assert!(message.contains("`project`"), "{message}");
        assert!(message.contains("--target-tier"), "{message}");
    }

    #[test]
    fn a_non_git_source_with_a_corpus_name_mints_the_corpus_form() {
        let keying = keying_for(None, &unknown(), Some("wiki"), true, None).unwrap();
        assert_eq!(keying.form, DocIdForm::Corpus);
        assert_eq!(keying.first_segment, "@corpus/wiki");
        assert_eq!(keying.path_root, PathBuf::from("/work/web/docs"));
    }

    #[test]
    fn a_non_git_shared_tier_run_needs_a_corpus_name() {
        let own = keying_for(None, &unknown(), None, true, None).unwrap();
        assert_eq!(
            own.form,
            DocIdForm::Legacy,
            "an identity-tier run keeps the basename form"
        );

        let err = keying_for(None, &unknown(), None, true, Some("project")).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("corpus name"), "{message}");
        assert!(message.contains("source_system"), "{message}");
        assert!(message.contains("`project`"), "{message}");
    }

    #[test]
    fn a_colon_in_a_repo_identity_or_corpus_name_is_refused_where_it_lands_in_an_id() {
        let err = keying_for(Some("/work/web"), &known("team:web"), None, true, None).unwrap_err();
        assert!(err.to_string().contains("colon-free"), "{err}");
        let err = keying_for(None, &unknown(), Some("wi:ki"), true, None).unwrap_err();
        assert!(err.to_string().contains("colon-free"), "{err}");
        // The same name is fine for a run that keeps the legacy form, which has no `--repo-name` in its IDs.
        assert!(keying_for(Some("/work/web"), &known("team:web"), None, false, None).is_ok());
    }

    #[test]
    fn a_marker_in_a_source_system_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join(".elastane.toml");
        for bad in ["@corpus/wiki", "@repo/x"] {
            let err = resolve_source_system(Some(bad), &missing).unwrap_err();
            assert!(err.to_string().contains("source_system"), "{err}");
        }
        assert_eq!(
            resolve_source_system(Some("@acme/wiki"), &missing).unwrap().as_deref(),
            Some("@acme/wiki")
        );

        std::fs::write(&missing, "[ingest]\nsource_system = \"@corpus/wiki\"\n").unwrap();
        assert!(
            resolve_source_system(None, &missing).is_err(),
            "the config value is checked too"
        );
    }

    #[test]
    fn the_pre_flight_query_names_the_legacy_key_the_new_key_and_the_page_id_system() {
        let git = setup_for(Some("/work/web"));
        let keys = doc_skip_keys("docs", &git, &known("github.com/o/web"), Some("wiki"));
        assert_eq!(keys, vec!["@repo/github.com/o/web", "docs", "wiki"]);

        let no_identity = doc_skip_keys("docs", &git, &unknown(), None);
        assert_eq!(no_identity, vec!["docs"]);

        let corpus = doc_skip_keys("docs", &setup_for(None), &unknown(), Some("wiki"));
        assert_eq!(corpus, vec!["@corpus/wiki", "docs", "wiki"]);
        assert!(corpus.len() <= 64);
    }

    #[test]
    fn the_listing_covers_changed_and_skipped_files_with_their_own_and_legacy_pages() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let changed = docs.join("changed.md");
        let skipped = docs.join("skipped.md");
        let paged = docs.join("paged.md");
        let paged_content = "---\npage_id: P-1\n---\n# Page\n";
        fs::write(&changed, "# Changed\n\nnew\n").unwrap();
        fs::write(&skipped, GUIDE).unwrap();
        fs::write(&paged, paged_content).unwrap();

        let keying = DocKeying::repo("github.com/o/web", "docs", dir.path(), &docs);
        let skip = held(&[
            ("@repo/github.com/o/web", "docs/skipped.md", &hash_content(GUIDE)),
            ("wiki", "docs/paged.md", &hash_content(paged_content)),
        ]);
        let scan = filter_changed(
            &[changed.clone(), skipped.clone(), paged.clone()],
            &keying,
            &skip,
            Some("wiki"),
            None,
        );

        assert_eq!(scan.changed.len(), 1, "only the edited file is written");
        assert_eq!(scan.changed[0].0, changed);
        let page = |namespace: &str, name: &str| DocPageKey {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        assert_eq!(
            scan.listing,
            vec![
                MigratedFile {
                    own: page("@repo/github.com/o/web", "docs/changed.md"),
                    legacy: Some(page("docs", "changed.md")),
                    path: Some(page("@repo/github.com/o/web", "docs/changed.md")),
                },
                MigratedFile {
                    own: page("@repo/github.com/o/web", "docs/skipped.md"),
                    legacy: Some(page("docs", "skipped.md")),
                    path: Some(page("@repo/github.com/o/web", "docs/skipped.md")),
                },
                MigratedFile {
                    own: page("wiki", "P-1"),
                    legacy: Some(page("docs", "paged.md")),
                    path: Some(page("@repo/github.com/o/web", "docs/paged.md")),
                },
            ],
            "a skipped file is listed too, and a page-ID file's own page is its page ID"
        );
        assert_eq!(claimed_page_ids(&scan.listing), vec![page("wiki", "P-1")]);
    }

    #[test]
    fn a_page_id_file_is_changed_until_its_entry_holds_this_runs_alias_form() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let paged = docs.join("paged.md");
        let plain = docs.join("plain.md");
        let paged_content = "---\npage_id: P-1\n---\n# Page\n";
        fs::write(&paged, paged_content).unwrap();
        fs::write(&plain, GUIDE).unwrap();
        let keying = DocKeying::repo("github.com/o/web", "docs", dir.path(), &docs);
        let paged_hash = hash_content(paged_content);
        let plain_hash = hash_content(GUIDE);
        let changed = |skip: &SkipSet| {
            filter_changed(&[paged.clone(), plain.clone()], &keying, skip, Some("wiki"), None)
                .changed
                .into_iter()
                .map(|(path, _, _)| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let plain_entry = ("@repo/github.com/o/web", "docs/plain.md", plain_hash.as_str(), None);

        // The entry holds this run's form.
        let current = held_with_forms(&[
            ("wiki", "docs/paged.md", &paged_hash, Some("@repo/github.com/o/web")),
            plain_entry,
        ]);
        assert!(changed(&current).is_empty());

        // The run's path form moved, for example after a new `--repo-name`.
        let moved = held_with_forms(&[("wiki", "docs/paged.md", &paged_hash, Some("docs")), plain_entry]);
        assert_eq!(changed(&moved), ["paged.md"], "a path-form file keeps its entry");

        // The entry was written before forms were recorded.
        let unformed = held_with_forms(&[("wiki", "docs/paged.md", &paged_hash, None), plain_entry]);
        assert_eq!(changed(&unformed), ["paged.md"]);

        // A target that does not record forms would otherwise re-chunk the file on every run.
        let unrecorded = held(&[
            ("wiki", "docs/paged.md", &paged_hash),
            ("@repo/github.com/o/web", "docs/plain.md", &plain_hash),
        ]);
        assert!(changed(&unrecorded).is_empty());
    }

    #[test]
    fn the_listing_names_the_path_page_of_a_legacy_run_but_no_legacy_page() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let paged = docs.join("paged.md");
        let colon = docs.join("a:b.md");
        fs::write(&paged, "---\npage_id: P-1\n---\n# Page\n").unwrap();
        fs::write(&colon, "---\npage_id: P-2\n---\n# Page\n").unwrap();

        let scan = filter_changed(
            &[paged, colon],
            &DocKeying::legacy("docs", &docs),
            &held_with_forms(&[]),
            Some("wiki"),
            None,
        );

        let page = |namespace: &str, name: &str| DocPageKey {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        assert_eq!(
            scan.listing,
            vec![
                MigratedFile {
                    own: page("wiki", "P-1"),
                    legacy: None,
                    path: Some(page("docs", "paged.md")),
                },
                MigratedFile {
                    own: page("wiki", "P-2"),
                    legacy: None,
                    path: None,
                },
            ],
            "a path that cannot be a page key is left out, and the file keeps only its own page"
        );
    }

    #[test]
    fn the_requests_follow_what_the_server_reads() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.md"), GUIDE).unwrap();
        fs::write(docs.join("b.md"), "---\npage_id: P-1\n---\n# Page\n").unwrap();
        let keying = DocKeying::repo("github.com/o/web", "docs", dir.path(), &docs);
        let listing = filter_changed(
            &[docs.join("a.md"), docs.join("b.md")],
            &keying,
            &SkipSet::held_empty(),
            Some("wiki"),
            None,
        )
        .listing;
        let route = |retires_identity_forms: bool| RemoteRoute {
            routing: Some(elastane_protocol::RoutingInput {
                source: elastane_protocol::RouteSourceDto::Detached,
                default_branch: None,
                write_target: BTreeMap::new(),
                target_layer_id: LayerId::new("shared").unwrap(),
            }),
            repo_scoped_doc_ids: true,
            retires_identity_forms,
            ..RemoteRoute::unrouted()
        };

        let wide = form_migration_requests(&route(true), &listing, Some("wiki"));
        assert_eq!(wide.len(), 1);
        assert_eq!(wide[0].files, listing);
        assert_eq!(wide[0].claimed.len(), 1);
        assert_eq!(wide[0].source_system.as_deref(), Some("wiki"));

        // An older server reads only the shape it always did.
        let narrow = form_migration_requests(&route(false), &listing, Some("wiki"));
        assert_eq!(narrow.len(), 1);
        assert!(
            narrow[0]
                .files
                .iter()
                .all(|file| file.path.is_none() && file.legacy.is_some())
        );
        assert!(narrow[0].claimed.is_empty() && narrow[0].source_system.is_none());

        // A legacy-form run has no legacy page, so an older server has nothing to retire.
        let legacy = filter_changed(
            &[docs.join("a.md")],
            &DocKeying::legacy("docs", &docs),
            &SkipSet::held_empty(),
            None,
            None,
        )
        .listing;
        assert!(form_migration_requests(&route(false), &legacy, None).is_empty());
        assert_eq!(form_migration_requests(&route(true), &legacy, None).len(), 1);

        // A server that predates routing, or the legacy ID forms, gets none.
        assert!(form_migration_requests(&RemoteRoute::unrouted(), &listing, Some("wiki")).is_empty());
    }

    #[test]
    fn every_request_of_a_long_listing_carries_the_runs_whole_claimed_set() {
        let page = |name: String| DocPageKey {
            namespace: "wiki".to_string(),
            name,
        };
        let total = crate::ingest_state::MAX_MIGRATION_FILES + 5;
        let listing: Vec<MigratedFile> = (0..total)
            .map(|n| MigratedFile {
                own: page(format!("P-{n}")),
                legacy: None,
                path: Some(DocPageKey {
                    namespace: "@repo/r".to_string(),
                    name: format!("{n}.md"),
                }),
            })
            .collect();
        let route = RemoteRoute {
            routing: Some(elastane_protocol::RoutingInput {
                source: elastane_protocol::RouteSourceDto::Detached,
                default_branch: None,
                write_target: BTreeMap::new(),
                target_layer_id: LayerId::new("shared").unwrap(),
            }),
            repo_scoped_doc_ids: true,
            retires_identity_forms: true,
            ..RemoteRoute::unrouted()
        };

        let requests = form_migration_requests(&route, &listing, Some("wiki"));

        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request.claimed.len() == total));
        assert_eq!(requests[1].files.len(), 5);
    }

    #[test]
    fn a_worst_case_migration_request_fits_the_servers_json_body_limit() {
        // The server's JSON extractor refuses a body over 2 MiB. Long paths split the listing by size, and the claimed
        // set at its cap rides on every request.
        let long = "d/".repeat(1000);
        let listing: Vec<MigratedFile> = (0..400)
            .map(|n| MigratedFile {
                own: DocPageKey {
                    namespace: "wiki".to_string(),
                    name: format!("P-{n}"),
                },
                legacy: Some(DocPageKey {
                    namespace: "docs".to_string(),
                    name: format!("{n}{long}"),
                }),
                path: Some(DocPageKey {
                    namespace: "@repo/github.com/o/r".to_string(),
                    name: format!("{n}{long}"),
                }),
            })
            .collect();
        let chunks = chunk_listing(&listing);
        assert!(chunks.len() > 1, "the files alone are over one request's size");
        assert_eq!(chunks.iter().map(|chunk| chunk.len()).sum::<usize>(), listing.len());

        let filler = |n: usize| DocPageKey {
            namespace: "wiki".to_string(),
            name: format!("{n:0>w$}", w = 900),
        };
        let mut claimed: Vec<DocPageKey> = Vec::new();
        while crate::ingest_state::json_len(&claimed) + 1024 < 1024 * 1024 {
            claimed.push(filler(claimed.len()));
        }
        for files in chunks {
            let request = MemoryAddBatchRequest {
                items: Vec::new(),
                ingestion_run: None,
                dry_run: false,
                write_revision: None,
                routing: None,
                tip: None,
                doc_files: Vec::new(),
                form_migration: Some(FormMigrationRequest {
                    files: files.to_vec(),
                    claimed: claimed.clone(),
                    source_system: Some("wiki".to_string()),
                }),
            };
            assert!(
                crate::ingest_state::json_len(&request) < 2 * 1024 * 1024,
                "{} bytes",
                crate::ingest_state::json_len(&request)
            );
        }
    }

    #[test]
    fn the_listing_follows_the_corpus_form_and_has_no_legacy_page_in_the_legacy_form() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.md");
        fs::write(&file, GUIDE).unwrap();

        let corpus = DocKeying::corpus("wiki", "notes", dir.path());
        let scan = filter_changed(
            std::slice::from_ref(&file),
            &corpus,
            &SkipSet::Client(DocState::default()),
            Some("wiki"),
            None,
        );
        assert_eq!(scan.listing[0].own.namespace, "@corpus/wiki");
        assert_eq!(scan.listing[0].legacy.as_ref().unwrap().namespace, "notes");

        let legacy = DocKeying::legacy("notes", dir.path());
        let scan = filter_changed(
            std::slice::from_ref(&file),
            &legacy,
            &SkipSet::Client(DocState::default()),
            Some("wiki"),
            None,
        );
        assert_eq!(scan.listing[0].legacy, None);
        assert_eq!(scan.listing[0].own.namespace, "notes");
    }

    #[test]
    fn a_committed_file_in_a_subdirectory_gets_a_toplevel_relative_page() {
        // The committed read keys files by `directory.join(path)`, so the toplevel-relative path is a strip away.
        let keying = DocKeying::repo(
            "github.com/o/web",
            "docs",
            Path::new("/work/web"),
            Path::new("/work/web/docs"),
        );
        let contents: BTreeMap<PathBuf, String> =
            [(PathBuf::from("/work/web/docs/deep/a.md"), GUIDE.to_string())].into();
        let scan = filter_changed(
            &[PathBuf::from("/work/web/docs/deep/a.md")],
            &keying,
            &SkipSet::Client(DocState::default()),
            None,
            Some(&contents),
        );
        assert_eq!(scan.listing[0].own.name, "docs/deep/a.md");
        assert_eq!(scan.listing[0].legacy.as_ref().unwrap().name, "deep/a.md");
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn the_repo_identity_comes_from_the_flag_then_the_origin_and_a_bad_origin_fails() {
        let dir = tempfile::tempdir().unwrap();
        git_in(dir.path(), &["init", "--quiet"]);

        assert!(matches!(
            lookup_repo_identity(dir.path(), None).unwrap(),
            RepoIdentity::Unknown(_)
        ));
        assert_eq!(
            lookup_repo_identity(dir.path(), Some("custom")).unwrap(),
            known("custom")
        );

        git_in(dir.path(), &["remote", "add", "origin", "https://github.com/o/web.git"]);
        assert_eq!(
            lookup_repo_identity(dir.path(), None).unwrap(),
            known("github.com/o/web")
        );
        assert_eq!(
            lookup_repo_identity(dir.path(), Some("custom")).unwrap(),
            known("custom"),
            "the flag wins over the origin"
        );

        // A local-path origin has no stable identity. The run fails and names the remedy, whatever the tier.
        git_in(dir.path(), &["remote", "set-url", "origin", "/srv/repos/web.git"]);
        let err = lookup_repo_identity(dir.path(), None).unwrap_err();
        assert!(err.to_string().contains("--repo-name"), "{err}");
        // So does an origin over the byte cap.
        let long = format!("https://github.com/o/{}.git", "x".repeat(600));
        git_in(dir.path(), &["remote", "set-url", "origin", &long]);
        let err = lookup_repo_identity(dir.path(), None).unwrap_err();
        assert!(err.to_string().contains("--repo-name"), "{err}");
        // The flag still rescues either.
        assert_eq!(
            lookup_repo_identity(dir.path(), Some("custom")).unwrap(),
            known("custom")
        );
    }
}
