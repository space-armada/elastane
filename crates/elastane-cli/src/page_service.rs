//! Pages assembled from ingested `Memory` chunks.
//!
//! A page has no node of its own. Its sections are `Memory` chunks, and its key is the section ID minus its anchor,
//! parsed by the one function that the ID mint shares. This module groups the chunks of every visible layer by that
//! key, picks one layer's version of the page, and rebuilds the page's text.
//!
//! The service takes plain facts: an actor, the visible stack and the visible layer IDs. It holds no session and no
//! HTTP type. The server maps its results and refusals onto responses.
//!
//! One version wins a whole page. A layer's version that holds a decree wins first, then the most authoritative layer.
//! The same choice drives the search filter, so a page read and a search hit never come from different versions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::OnceLock;

use elastane_core::{
    DOC_CANONICAL_ID_PREFIX, DecreeStrength, Layer, WIKI_PAGE_ID_PREFIX, decree_strength_from, parse_section_id,
};
use elastane_engine::{LayerStack, PageShadowFilter};
use grafeo::Value;
use tracing::{debug, warn};

use crate::copy_policy::{CopyRefusal, quoted_layers, require_visible_layer};
use crate::page_links::{CITES_KEY, carries_cites};
use crate::page_write_service::{LayerPageTokens, PAGE_FRONTMATTER_KEY, layer_page_token};

mod backlinks;
mod links;
mod summary;

pub(crate) use backlinks::{Backlinks, page_backlinks};
pub(crate) use links::{Citation, CitationStatus, LinkResolver};
pub(crate) use summary::{Summary, SummarySource};

/// Rows a `page_list` call returns when the caller names no limit.
pub(crate) const PAGE_LIST_DEFAULT_LIMIT: usize = 50;

/// The most rows a `page_list` call returns.
pub(crate) const PAGE_LIST_MAX_LIMIT: usize = 200;

/// The most serialized bytes a whole-page `page_get` response may hold. The service reads any size. The server refuses
/// a whole-page response over this and points to the by-anchor form. It is the size of one remote add-batch request.
pub(crate) const PAGE_GET_MAX_BYTES: usize = 1024 * 1024;

/// The most chunks a page may hold to be read whole.
///
/// The page write service refuses a page over it, and the server refuses a whole-page read over it, so the bound holds
/// by chunk count: a write never accepts a page that this count alone would make unreadable whole. A page near
/// [`PAGE_GET_MAX_BYTES`] can still be refused whole. Chunk count is the shared quantity, since the work a write does under the lock is
/// one upsert or retire per chunk, and redaction can change a body's length but not the chunk count. One heading per
/// line packs this many chunks into a few kilobytes, so a byte bound alone would not stop it.
pub(crate) const PAGE_MAX_CHUNKS: usize = 1000;

/// The most distinct citations one `page_get` call resolves. The rest come back unchecked.
///
/// Each distinct citation costs a read of its page in every visible layer, and a retired one a lineage walk. The bound
/// keeps a page with a great many citations from setting the latency of the read.
pub(crate) const CITATION_RESOLVE_LIMIT: usize = 100;

/// Joins a section's chunks, and sits between the lines of a chunk's prefix.
const BLANK_LINE: &str = "\n\n";

/// Separates the titles in the stored `heading_path` string.
const HEADING_SEPARATOR: &str = " > ";

/// The deepest heading level the chunker writes.
const MAX_HEADING_LEVEL: usize = 6;

/// What the caller asked for and could not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PageError {
    /// The named layer is not visible to the request.
    Refused(CopyRefusal),
    /// No page, layer holding, or section matches.
    NotFound(String),
    /// The target is neither a page key nor a section ID.
    InvalidTarget(String),
    /// A layer could not be read.
    Storage(String),
    /// A whole-page read is over the chunk limit. The message points to the by-anchor form.
    TooLarge(String),
    /// A filter value breaks its rule. The message names the rule.
    InvalidFilter(String),
}

/// The refusal of a whole-page read over a limit.
///
/// `measured` says what was measured and which limit it crossed. The message lists the first sections by anchor, so the
/// caller can read them one at a time.
pub(crate) fn whole_page_refusal(page_key: &str, measured: &str, anchors: &[String]) -> String {
    const LISTED_ANCHORS: usize = 50;
    let listed = anchors
        .iter()
        .take(LISTED_ANCHORS)
        .map(|a| format!("`{a}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let more = anchors.len().saturating_sub(LISTED_ANCHORS);
    let tail = if more > 0 {
        format!(", and {more} more")
    } else {
        String::new()
    };
    format!(
        "page {page_key} is {measured}. \
         Read one section at a time by passing `anchor`. Its sections: {listed}{tail}"
    )
}

impl PageError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Refused(refusal) => refusal.message(),
            Self::NotFound(message)
            | Self::InvalidTarget(message)
            | Self::Storage(message)
            | Self::TooLarge(message)
            | Self::InvalidFilter(message) => message.clone(),
        }
    }
}

impl From<CopyRefusal> for PageError {
    fn from(refusal: CopyRefusal) -> Self {
        Self::Refused(refusal)
    }
}

/// The caller and the layers a page read may use.
#[derive(Clone, Copy)]
pub(crate) struct PageContext<'a> {
    /// Who asked. Recorded in the log, since a read changes nothing.
    pub actor: &'a str,
    pub stack: &'a LayerStack,
    /// The layers the request can see.
    pub visible: &'a [String],
    /// The caller's own writable layer, when the caller has one. A holder entry for it is marked, so a later session
    /// finds its draft without the reply of the write that made it.
    pub writable_layer: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// Layer order
// ---------------------------------------------------------------------------

fn rank_layers(stack: &LayerStack, visible: &[String]) -> Result<Vec<(i32, String)>, String> {
    let mut ranked = Vec::with_capacity(visible.len());
    for id in visible {
        let layer = stack.get_layer(id).ok_or_else(|| format!("layer not found: {id}"))?;
        ranked.push((layer.priority().value(), id.clone()));
    }
    ranked.sort();
    Ok(ranked)
}

/// The visible layers, most authoritative first. Ties break by layer ID.
pub(crate) fn order_visible_layers(stack: &LayerStack, visible: &[String]) -> Result<Vec<String>, String> {
    Ok(rank_layers(stack, visible)?.into_iter().map(|(_, id)| id).collect())
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

/// One live chunk, as the scan sees it. The body is not read here.
#[derive(Debug, Clone)]
struct ChunkRow {
    canonical_id: String,
    /// The anchor from the ID, without any sub-chunk suffix.
    anchor: String,
    ordinal: Option<u64>,
    sub_chunk_index: Option<u64>,
    last_ingested_at: Option<i64>,
    decree: Option<DecreeStrength>,
    title: Option<String>,
    source_url: Option<String>,
    /// The chunk's own path-form page key. Only a page-ID chunk that has a path carries one.
    path_alias: Option<String>,
    /// The chunk carries a page ID, so its key is not a path.
    page_id_form: bool,
    /// The names the page's frontmatter declares. A scalar string counts as one name.
    aliases: Vec<String>,
    /// The chunk's `cites` is a list. A chunk written before links were extracted has none.
    has_cites: bool,
    /// The chunk's `cites` entries. Only a scan of [`ScanDepth::Links`] keeps them.
    links: Vec<links::LinkRef>,
}

/// One layer's live page chunks, grouped by page key.
struct LayerScan {
    layer_id: String,
    pages: HashMap<String, Vec<ChunkRow>>,
    /// Live `ingest:doc:` IDs that form no page.
    unparseable: usize,
    /// Pages with a node whose `_decree_strength` is malformed, and what is wrong. The version of such a page cannot
    /// be decided, so the failure belongs to that page alone.
    undecidable: HashMap<String, String>,
}

/// The page chunks of every scanned layer, in authority order.
struct PageScan {
    layers: Vec<LayerScan>,
}

/// One layer's version of a page.
struct Version<'a> {
    layer: &'a str,
    rows: &'a [ChunkRow],
}

impl Version<'_> {
    fn live_sections(&self) -> usize {
        self.rows
            .iter()
            .map(|r| r.anchor.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn has_decree(&self) -> bool {
        self.rows.iter().any(|r| r.decree.is_some())
    }
}

impl PageScan {
    fn page_keys(&self) -> BTreeSet<&str> {
        self.layers
            .iter()
            .flat_map(|l| l.pages.keys().map(String::as_str))
            .collect()
    }

    /// The layers holding a live section of `page_key`, most authoritative first.
    fn versions(&self, page_key: &str) -> Vec<Version<'_>> {
        self.layers
            .iter()
            .filter_map(|l| {
                l.pages
                    .get(page_key)
                    .filter(|rows| !rows.is_empty())
                    .map(|rows| Version {
                        layer: l.layer_id.as_str(),
                        rows: rows.as_slice(),
                    })
            })
            .collect()
    }

    fn unparseable(&self) -> usize {
        self.layers.iter().map(|l| l.unparseable).sum()
    }

    /// Why the version of `page_key` cannot be decided, when a node of it holds a malformed decree.
    fn undecidable(&self, page_key: &str) -> Option<&str> {
        self.layers
            .iter()
            .find_map(|l| l.undecidable.get(page_key))
            .map(String::as_str)
    }
}

fn text_of(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

/// A stored number. Ingest stores them as strings. A writer that sends a number is read as well.
fn number_of(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Int64(n)) => Some(*n),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn unsigned_of(value: Option<&Value>) -> Option<u64> {
    number_of(value).and_then(|n| u64::try_from(n).ok())
}

/// The names a `frontmatter.aliases` value declares. A scalar string is one name.
fn aliases_of(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(name)) => vec![name.to_string()],
        Some(Value::List(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(name) => Some(name.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// How much of each chunk a scan reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanDepth {
    /// Only what the choice of a version needs: the ID and the decree.
    Choice,
    /// Also order, freshness, title and URL, and what link resolution reads: the path alias, the aliases and whether
    /// `cites` is there.
    Page,
    /// Everything [`ScanDepth::Page`] reads, and the `cites` entries themselves. Only a backlinks call needs them.
    Links,
}

fn scan_layer(layer: &dyn Layer, depth: ScanDepth) -> Result<LayerScan, String> {
    let layer_id = layer.id().as_str().to_owned();
    let query = match depth {
        ScanDepth::Choice => "MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n._decree_strength",
        ScanDepth::Page | ScanDepth::Links => {
            "MATCH (n:Memory) WHERE n.retired_at IS NULL \
             RETURN n.canonical_id, n._decree_strength, n.ordinal, n.sub_chunk_index, n.last_ingested_at, \
             n.title, n.source_url, n.path_alias, n.source_page_id, n.`frontmatter.aliases`, n.cites"
        }
    };
    let result = layer
        .execute_query(query)
        .map_err(|e| format!("layer `{layer_id}` could not be scanned: {e}"))?;

    let mut pages: HashMap<String, Vec<ChunkRow>> = HashMap::new();
    let mut undecidable: HashMap<String, String> = HashMap::new();
    let mut unparseable = 0;
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let canonical_id = canonical_id.to_string();
        let Some(parsed) = parse_section_id(&canonical_id) else {
            if canonical_id.starts_with(DOC_CANONICAL_ID_PREFIX) {
                unparseable += 1;
            }
            continue;
        };
        // A malformed decree makes the page's version undecidable. It is loud for that page and no other.
        let decree = match row.get(1) {
            Some(Value::String(strength)) => {
                let properties = HashMap::from([("_decree_strength".to_owned(), Value::String(strength.clone()))]);
                match decree_strength_from(&properties) {
                    Ok(decree) => decree,
                    Err(e) => {
                        undecidable.entry(parsed.page_key.to_owned()).or_insert_with(|| {
                            format!("layer `{layer_id}` holds `{canonical_id}` with a bad decree: {e}")
                        });
                        None
                    }
                }
            }
            _ => None,
        };
        pages.entry(parsed.page_key.to_owned()).or_default().push(ChunkRow {
            anchor: parsed.anchor.to_owned(),
            ordinal: unsigned_of(row.get(2)),
            sub_chunk_index: unsigned_of(row.get(3)),
            last_ingested_at: number_of(row.get(4)),
            decree,
            title: text_of(row.get(5)),
            source_url: text_of(row.get(6)),
            path_alias: text_of(row.get(7)),
            page_id_form: text_of(row.get(8)).is_some(),
            aliases: aliases_of(row.get(9)),
            has_cites: carries_cites(row.get(10)),
            links: if depth == ScanDepth::Links {
                links::link_refs(row.get(10))
            } else {
                Vec::new()
            },
            canonical_id,
        });
    }
    Ok(LayerScan {
        layer_id,
        pages,
        unparseable,
        undecidable,
    })
}

fn scan_layers(stack: &LayerStack, ordered: &[String], depth: ScanDepth) -> Result<PageScan, String> {
    let mut layers = Vec::with_capacity(ordered.len());
    for id in ordered {
        let layer = stack.get_layer(id).ok_or_else(|| format!("layer not found: {id}"))?;
        layers.push(scan_layer(layer, depth)?);
    }
    Ok(PageScan { layers })
}

fn load_scan(ctx: &PageContext<'_>) -> Result<PageScan, PageError> {
    load_scan_at(ctx, ScanDepth::Page)
}

fn load_scan_at(ctx: &PageContext<'_>, depth: ScanDepth) -> Result<PageScan, PageError> {
    let ordered = order_visible_layers(ctx.stack, ctx.visible).map_err(PageError::Storage)?;
    scan_layers(ctx.stack, &ordered, depth).map_err(PageError::Storage)
}

// ---------------------------------------------------------------------------
// Version choice
// ---------------------------------------------------------------------------

/// Why a version was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChosenBy {
    /// The caller named the layer.
    Explicit,
    /// The most authoritative version that holds a decree.
    Decree,
    /// The most authoritative version.
    Priority,
}

impl ChosenBy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Decree => "decree",
            Self::Priority => "priority",
        }
    }
}

/// What the choice reads about one layer's version of a page.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VersionFacts<'a> {
    pub layer_id: &'a str,
    /// Whether the version holds a live section with a decree.
    pub has_decree: bool,
}

/// Picks the version of a page to read, as an index into `versions`.
///
/// `versions` must hold only layers with a live section, most authoritative first, with ties broken by layer ID.
/// A named layer wins. Otherwise the first version with a decree wins whole, whatever its strength. Otherwise the
/// first version wins. The configured conflict policy plays no part. Returns `None` when a named layer holds no
/// version.
pub(crate) fn choose_version(versions: &[VersionFacts<'_>], explicit: Option<&str>) -> Option<(usize, ChosenBy)> {
    if let Some(layer) = explicit {
        return versions
            .iter()
            .position(|v| v.layer_id == layer)
            .map(|i| (i, ChosenBy::Explicit));
    }
    if let Some(i) = versions.iter().position(|v| v.has_decree) {
        return Some((i, ChosenBy::Decree));
    }
    (!versions.is_empty()).then_some((0, ChosenBy::Priority))
}

fn choose<'a>(versions: &[Version<'a>], explicit: Option<&str>) -> Option<(usize, ChosenBy)> {
    let facts: Vec<VersionFacts<'_>> = versions
        .iter()
        .map(|v| VersionFacts {
            layer_id: v.layer,
            has_decree: v.has_decree(),
        })
        .collect();
    choose_version(&facts, explicit)
}

/// The version of each page a reader sees, and the pages whose version cannot be decided.
struct Choices {
    chosen: HashMap<String, String>,
    undecidable: HashMap<String, String>,
}

/// The search filter. A hit is kept when its layer holds the version of its page that a page read would choose.
///
/// `stack` must hold every layer the reader can see, not only the layers the search covers. A search narrowed to some
/// tiers still agrees with a page read, and a hit from a lower tier is dropped when the winning version sits in a tier
/// the search leaves out.
///
/// The choice is built from one scan of every live `Memory` node in `stack`, reading only the ID and the decree. It
/// runs on the first hit that forms a page, so a search with no such hit pays nothing. Each page's choice is exact,
/// because the key comes from the ID by the shared parse and never from stored source properties. A page the scan
/// cannot see keeps its hits. A page with a malformed decree fails only the hits of that page.
pub(crate) struct PageVersionFilter<'a> {
    stack: &'a LayerStack,
    choices: OnceLock<Result<Choices, String>>,
}

impl<'a> PageVersionFilter<'a> {
    pub(crate) fn new(stack: &'a LayerStack) -> Self {
        Self {
            stack,
            choices: OnceLock::new(),
        }
    }

    fn scan_choices(&self) -> Result<Choices, String> {
        let ordered = self.stack.layer_ids();
        let scan = scan_layers(self.stack, &ordered, ScanDepth::Choice)?;
        let mut chosen = HashMap::new();
        let mut undecidable = HashMap::new();
        for key in scan.page_keys() {
            if let Some(why) = scan.undecidable(key) {
                undecidable.insert(key.to_owned(), why.to_owned());
                continue;
            }
            let versions = scan.versions(key);
            if let Some((i, _)) = choose(&versions, None) {
                chosen.insert(key.to_owned(), versions[i].layer.to_owned());
            }
        }
        Ok(Choices { chosen, undecidable })
    }
}

impl PageShadowFilter for PageVersionFilter<'_> {
    fn keeps(&self, layer_id: &str, page_key: &str) -> elastane_engine::Result<bool> {
        match self.choices.get_or_init(|| self.scan_choices()) {
            Ok(choices) => {
                if let Some(why) = choices.undecidable.get(page_key) {
                    return Err(elastane_engine::Error::PageVersion(why.clone()));
                }
                Ok(choices.chosen.get(page_key).is_none_or(|layer| layer == layer_id))
            }
            Err(message) => Err(elastane_engine::Error::PageVersion(message.clone())),
        }
    }
}

// ---------------------------------------------------------------------------
// Sections: grouping, order and flags
// ---------------------------------------------------------------------------

/// One section's chunks, with the flags the rows alone can set.
struct SectionPlan<'a> {
    anchor: &'a str,
    ordinal: Option<u64>,
    rows: Vec<&'a ChunkRow>,
    /// A chunk was written before the version's newest, or two chunks claim one index.
    probably_stale: bool,
    /// The known indexes are not 0, 1, 2 and so on.
    non_contiguous: bool,
}

impl SectionPlan<'_> {
    /// At least one chunk of the section carries a `cites` list.
    fn has_cites(&self) -> bool {
        self.rows.iter().any(|row| row.has_cites)
    }
}

/// Groups a version's chunks into sections and sorts them by ordinal, then anchor.
///
/// A section is probably stale when one of its chunks has a `last_ingested_at` below the version's maximum, or when
/// two of its chunks share a `sub_chunk_index`. A chunk with no `last_ingested_at` takes no part in the first test.
/// Nothing is dropped. A stale section still reads.
fn plan_sections(rows: &[ChunkRow]) -> Vec<SectionPlan<'_>> {
    let newest = rows.iter().filter_map(|r| r.last_ingested_at).max();
    let mut by_anchor: BTreeMap<&str, Vec<&ChunkRow>> = BTreeMap::new();
    for row in rows {
        by_anchor.entry(row.anchor.as_str()).or_default().push(row);
    }

    let mut plans: Vec<SectionPlan<'_>> = by_anchor
        .into_iter()
        .map(|(anchor, rows)| {
            let older = rows
                .iter()
                .any(|r| matches!((r.last_ingested_at, newest), (Some(at), Some(max)) if at < max));
            let known: Vec<u64> = rows.iter().filter_map(|r| r.sub_chunk_index).collect();
            let distinct: BTreeSet<u64> = known.iter().copied().collect();
            let repeated = distinct.len() < known.len();
            let non_contiguous = distinct.iter().enumerate().any(|(i, index)| *index != i as u64);
            SectionPlan {
                anchor,
                ordinal: rows.iter().filter_map(|r| r.ordinal).min(),
                rows,
                probably_stale: older || repeated,
                non_contiguous,
            }
        })
        .collect();
    plans.sort_by(|a, b| {
        a.ordinal
            .unwrap_or(u64::MAX)
            .cmp(&b.ordinal.unwrap_or(u64::MAX))
            .then_with(|| a.anchor.cmp(b.anchor))
    });
    plans
}

/// The chunk that supplies a version's page-level fields: the first chunk of its lowest-ordinal section that is not
/// probably stale. A stale chunk at an old ordinal cannot win the title. When every section is flagged, the
/// lowest-ordinal section supplies them.
fn supplying_chunk<'a>(plans: &[SectionPlan<'a>]) -> Option<&'a ChunkRow> {
    let plan = plans
        .iter()
        .find(|plan| !plan.probably_stale)
        .or_else(|| plans.first())?;
    plan.rows
        .iter()
        .min_by(|a, b| {
            a.sub_chunk_index
                .unwrap_or(u64::MAX)
                .cmp(&b.sub_chunk_index.unwrap_or(u64::MAX))
                .then_with(|| a.canonical_id.cmp(&b.canonical_id))
        })
        .copied()
}

/// The title and source URL of a version, from its supplying chunk.
fn page_title_and_url(plans: &[SectionPlan<'_>]) -> (Option<String>, Option<String>) {
    match supplying_chunk(plans) {
        Some(row) => (row.title.clone(), row.source_url.clone()),
        None => (None, None),
    }
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

/// Why a chunk's body came back whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unstripped {
    /// The stored offset is the sentinel for a cut point that redaction made unknown.
    UnknownOffset,
    /// The stored offset is negative, past the body, or not a number.
    OffsetOutOfRange,
    /// The stored offset falls inside a character.
    OffsetNotOnBoundary,
    /// The text before the offset is not the prefix the chunk should carry.
    PrefixShape,
    /// A chunk with no stored offset does not match the prefixes that ingest writes.
    LegacyMismatch,
}

impl Unstripped {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::UnknownOffset => "unknown_offset",
            Self::OffsetOutOfRange => "offset_out_of_range",
            Self::OffsetNotOnBoundary => "offset_not_on_boundary",
            Self::PrefixShape => "prefix_shape",
            Self::LegacyMismatch => "legacy_mismatch",
        }
    }
}

/// The stored `body_offset` of a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredOffset {
    Absent,
    Value(i64),
    /// Present, and not a number.
    Invalid,
}

/// Cuts a chunk at its stored offset, after checking the prefix before it.
///
/// The prefix must end in a blank line and hold exactly the blank lines that ingest writes into it. A markdown chunk
/// (`source_file` set) carries a document header, which is one blank line. A chunk after the first in its section also
/// carries one heading line per level of the heading path, which is one blank line each. The check catches a prefix
/// that redaction rewrote under an offset that no longer points at the raw text.
fn cut_at_offset<'b>(
    body: &'b str,
    offset: i64,
    source_file: &str,
    sub_chunk_index: u64,
    heading_levels: usize,
) -> Result<&'b str, Unstripped> {
    if offset == -1 {
        return Err(Unstripped::UnknownOffset);
    }
    let Ok(cut) = usize::try_from(offset) else {
        return Err(Unstripped::OffsetOutOfRange);
    };
    if cut > body.len() {
        return Err(Unstripped::OffsetOutOfRange);
    }
    if !body.is_char_boundary(cut) {
        return Err(Unstripped::OffsetNotOnBoundary);
    }
    let expected = usize::from(!source_file.is_empty()) + if sub_chunk_index > 0 { heading_levels } else { 0 };
    let prefix = &body[..cut];
    let shaped = if expected == 0 {
        prefix.is_empty()
    } else {
        prefix.ends_with(BLANK_LINE) && prefix.matches(BLANK_LINE).count() == expected
    };
    if shaped {
        Ok(&body[cut..])
    } else {
        Err(Unstripped::PrefixShape)
    }
}

/// How the heading lines at the start of a chunk read against its heading path.
enum HeadingPrefix<'b> {
    /// The text starts with no heading line.
    Absent,
    /// The text starts with exactly the section's heading lines. The rest follows them.
    Matches(&'b str),
    /// The text starts with heading lines that are not the section's.
    Mismatch,
}

/// Counts the heading lines (`# title`, then a blank line) at the start of `text`.
fn leading_heading_lines(text: &str) -> usize {
    let mut rest = text;
    let mut count = 0;
    loop {
        let hashes = rest.bytes().take_while(|b| *b == b'#').count();
        if !(1..=MAX_HEADING_LEVEL).contains(&hashes) {
            return count;
        }
        let Some(after) = rest[hashes..].strip_prefix(' ') else {
            return count;
        };
        let Some(end) = after.find(BLANK_LINE) else {
            return count;
        };
        if after[..end].contains('\n') {
            return count;
        }
        count += 1;
        rest = &after[end + BLANK_LINE.len()..];
    }
}

/// Strips the heading lines that the splitter prepends to a later sub-chunk.
///
/// Each line is `#`s, a space, a title from the heading path, and a blank line, in path order.
fn strip_heading_prefix<'b>(text: &'b str, heading_path: &[String]) -> HeadingPrefix<'b> {
    if leading_heading_lines(text) == 0 {
        return HeadingPrefix::Absent;
    }
    if heading_path.is_empty() {
        return HeadingPrefix::Mismatch;
    }
    let mut rest = text;
    for title in heading_path {
        let hashes = rest.bytes().take_while(|b| *b == b'#').count();
        let line = (1..=MAX_HEADING_LEVEL)
            .contains(&hashes)
            .then(|| rest[hashes..].strip_prefix(' '))
            .flatten()
            .and_then(|r| r.strip_prefix(title.as_str()))
            .and_then(|r| r.strip_prefix(BLANK_LINE));
        match line {
            Some(after) => rest = after,
            None => return HeadingPrefix::Mismatch,
        }
    }
    HeadingPrefix::Matches(rest)
}

/// Strips the document header from a markdown chunk. A chunk with no `source_file` has none.
fn strip_document_header<'b>(body: &'b str, source_file: &str) -> Result<&'b str, Unstripped> {
    if source_file.is_empty() {
        return Ok(body);
    }
    let first_line = format!("[Document: {source_file}]\n");
    if !body.starts_with(&first_line) {
        return Err(Unstripped::LegacyMismatch);
    }
    match body.find(BLANK_LINE) {
        Some(end) => Ok(&body[end + BLANK_LINE.len()..]),
        None => Err(Unstripped::LegacyMismatch),
    }
}

/// Strips both prefixes from a chunk that has no stored offset.
///
/// The document header goes only when the body starts with `[Document: {source_file}]` and a newline. The heading
/// lines go only when they are exactly the section's heading path. Any other shape returns the body whole.
fn strip_legacy<'b>(body: &'b str, source_file: &str, heading_path: &[String]) -> Result<&'b str, Unstripped> {
    let after_header = strip_document_header(body, source_file)?;
    match strip_heading_prefix(after_header, heading_path) {
        HeadingPrefix::Absent => Ok(after_header),
        HeadingPrefix::Matches(rest) => Ok(rest),
        HeadingPrefix::Mismatch => Err(Unstripped::LegacyMismatch),
    }
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// A layer that holds a live section of the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub layer: String,
    pub live_sections: usize,
    /// The layer's version token for the page. Only an agent-written page has one.
    pub version: Option<String>,
    /// The layer is the caller's own writable layer.
    pub writable: bool,
}

/// A decree section that the chosen version hides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HiddenDecree {
    pub layer: String,
    pub strength: DecreeStrength,
    pub canonical_id: String,
}

/// One chunk of a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SectionChunk {
    pub canonical_id: String,
    /// Whether the chunk stores its position in the section.
    pub index_known: bool,
}

/// One section of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageSection {
    pub anchor: String,
    pub ordinal: Option<u64>,
    pub heading_path: Vec<String>,
    /// The heading path came from splitting a joined string, and the split may be wrong.
    pub heading_path_ambiguous: bool,
    /// The section's raw text, chunks joined by a blank line.
    pub text: String,
    /// Why chunks came back whole, once each. Empty when every chunk was cut.
    pub unstripped: Vec<Unstripped>,
    /// The section has several chunks and not all of them store their position.
    pub order_unknown: bool,
    pub probably_stale: bool,
    pub non_contiguous: bool,
    /// The section's `cites` entries of every kind, resolved.
    pub citations: Vec<Citation>,
    /// At least one chunk of the section carries a `cites` list.
    pub has_cites: bool,
    pub chunks: Vec<SectionChunk>,
}

/// A page read from one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageView {
    pub page_key: String,
    pub title: Option<String>,
    pub source_url: Option<String>,
    pub chosen_layer: String,
    pub chosen_by: ChosenBy,
    /// Every visible layer with a live section, most authoritative first.
    pub holders: Vec<Holder>,
    /// The version token of the chosen layer's copy. Only an agent-written page has one.
    pub version: Option<String>,
    /// The stored frontmatter block of the chosen copy, without the fences. Only an agent-written page has one.
    pub frontmatter: Option<String>,
    /// The sections in order. Only the one asked for, when the read named an anchor.
    pub sections: Vec<PageSection>,
    /// The live sections of the chosen version, whether or not they are returned.
    pub section_count: usize,
    /// The probably-stale sections of the chosen version.
    pub probably_stale_count: usize,
    /// The returned sections that carry no `cites` list.
    pub sections_without_cites: usize,
    pub hidden_decrees: Vec<HiddenDecree>,
    /// Live `ingest:doc:` IDs in the visible layers that form no page.
    pub unparseable_ids: usize,
    /// The read named a page key and no anchor, so every section is returned.
    pub whole_page: bool,
}

/// One row of a page listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageSummary {
    pub page_key: String,
    pub title: Option<String>,
    pub source_url: Option<String>,
    pub chosen_layer: String,
    pub chosen_by: ChosenBy,
    pub holders: Vec<Holder>,
    /// The version token of the chosen layer's copy. Only an agent-written page has one.
    pub version: Option<String>,
    /// Live sections of the chosen version, probably-stale ones included.
    pub section_count: usize,
    pub probably_stale_count: usize,
    pub hidden_decree_count: usize,
    /// The one-line summary of the chosen version, and where it came from.
    pub summary: Option<Summary>,
    /// The summary could not be read, so the row has none. The catalog call still succeeds.
    pub summary_unreadable: bool,
    /// Live sections of the chosen version that carry no `cites` list.
    pub sections_without_cites: usize,
}

/// A page of the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageListing {
    pub pages: Vec<PageSummary>,
    /// Pass this as `after` for the next page. `None` on the last page. It is the last key the call passed, so a page
    /// in `undecidable` is never reported twice.
    pub next_after: Option<String>,
    pub unparseable_ids: usize,
    /// Pages the call passed over because their version cannot be decided. Not counted against the limit.
    pub undecidable: Vec<UndecidablePage>,
}

/// A page that a listing could not read, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UndecidablePage {
    pub page_key: String,
    pub reason: String,
}

/// The version token of one layer's copy of a page. `None` for a page the page tools did not write.
fn copy_version(stack: &LayerStack, layer_id: &str, page_key: &str) -> Result<Option<String>, PageError> {
    if !page_key.starts_with(WIKI_PAGE_ID_PREFIX) {
        return Ok(None);
    }
    let layer = stack
        .get_layer(layer_id)
        .ok_or_else(|| PageError::Storage(format!("layer not found: {layer_id}")))?;
    layer_page_token(layer, page_key)
        .map(Some)
        .map_err(|e| PageError::Storage(e.message()))
}

/// The tokens of whole layers, each read in one scan the first time a page of the layer asks.
///
/// A listing asks for many pages of each layer. One scan per layer replaces one scan per page and layer.
#[derive(Default)]
struct TokenCache {
    layers: HashMap<String, LayerPageTokens>,
}

impl TokenCache {
    fn copy_version(
        &mut self,
        stack: &LayerStack,
        layer_id: &str,
        page_key: &str,
    ) -> Result<Option<String>, PageError> {
        if !page_key.starts_with(WIKI_PAGE_ID_PREFIX) {
            return Ok(None);
        }
        if !self.layers.contains_key(layer_id) {
            let layer = stack
                .get_layer(layer_id)
                .ok_or_else(|| PageError::Storage(format!("layer not found: {layer_id}")))?;
            let tokens = LayerPageTokens::scan(layer).map_err(|e| PageError::Storage(e.message()))?;
            self.layers.insert(layer_id.to_owned(), tokens);
        }
        Ok(Some(self.layers[layer_id].token(page_key)))
    }
}

/// The holders of a page. With a `cache`, tokens come from one scan per layer. Without one, each holder costs a scan of
/// its layer.
fn holders_of(
    ctx: &PageContext<'_>,
    page_key: &str,
    versions: &[Version<'_>],
    mut cache: Option<&mut TokenCache>,
) -> Result<Vec<Holder>, PageError> {
    versions
        .iter()
        .map(|v| {
            let version = match cache.as_deref_mut() {
                Some(cache) => cache.copy_version(ctx.stack, v.layer, page_key)?,
                None => copy_version(ctx.stack, v.layer, page_key)?,
            };
            Ok(Holder {
                layer: v.layer.to_owned(),
                live_sections: v.live_sections(),
                version,
                writable: ctx.writable_layer == Some(v.layer),
            })
        })
        .collect()
}

/// Where a default read of a page goes, and who holds the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageHolding {
    /// The layer a read with no `layer` picks, and why. `None` when no visible layer holds the page, or when a node of it
    /// holds a malformed decree and the choice cannot be made.
    pub chosen: Option<(String, ChosenBy)>,
    /// Every visible layer with a live section, most authoritative first.
    pub holders: Vec<Holder>,
}

/// Reports who holds one page, and which holder a default read picks.
///
/// A page write calls this after it writes, to tell the writer where a read goes now. It reads the live sections of
/// this one page in each visible layer, through the ID range of the page key. The range query still visits every node of
/// a layer, so the cost grows with the layer and with the layer count.
pub(crate) fn page_holding(ctx: &PageContext<'_>, page_key: &str) -> Result<PageHolding, PageError> {
    let ordered = order_visible_layers(ctx.stack, ctx.visible).map_err(PageError::Storage)?;
    let mut layers = Vec::with_capacity(ordered.len());
    let mut undecidable = false;
    for id in &ordered {
        let layer = ctx
            .stack
            .get_layer(id)
            .ok_or_else(|| PageError::Storage(format!("layer not found: {id}")))?;
        let (pages, bad) = scan_page_range(layer, page_key).map_err(PageError::Storage)?;
        undecidable |= bad;
        layers.push(pages);
    }
    let scan = PageScan { layers };
    let versions = scan.versions(page_key);
    let chosen = if undecidable {
        None
    } else {
        choose(&versions, None).map(|(i, by)| (versions[i].layer.to_owned(), by))
    };
    Ok(PageHolding {
        chosen,
        holders: holders_of(ctx, page_key, &versions, None)?,
    })
}

/// The IDs of every live chunk of `page_key` in `layer`, sorted. A retire acts on exactly this set.
///
/// It reads through the ID range of the key, so a chunk is found by the same parse a page read uses.
pub(crate) fn live_chunk_ids(layer: &dyn Layer, page_key: &str) -> Result<Vec<String>, String> {
    let (scan, _) = scan_page_range(layer, page_key)?;
    let mut ids: Vec<String> = scan.pages.into_values().flatten().map(|row| row.canonical_id).collect();
    ids.sort();
    Ok(ids)
}

/// Reads the live chunks of one page in one layer, through the ID range of its key.
///
/// The second value says a chunk holds a malformed decree, so the version of the page cannot be decided.
fn scan_page_range(layer: &dyn Layer, page_key: &str) -> Result<(LayerScan, bool), String> {
    let layer_id = layer.id().as_str().to_owned();
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(format!("{page_key}:").into()));
    params.insert("hi".to_owned(), Value::String(format!("{page_key};").into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NULL \
             RETURN n.canonical_id, n._decree_strength, n.sub_chunk_index, n.last_ingested_at",
            params,
        )
        .map_err(|e| format!("layer `{layer_id}` could not be scanned: {e}"))?;
    let mut rows = Vec::new();
    let mut undecidable = false;
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let canonical_id = canonical_id.to_string();
        let Some(parsed) = parse_section_id(&canonical_id) else {
            continue;
        };
        if parsed.page_key != page_key {
            continue;
        }
        let decree = match row.get(1) {
            Some(Value::String(strength)) => {
                let properties = HashMap::from([("_decree_strength".to_owned(), Value::String(strength.clone()))]);
                match decree_strength_from(&properties) {
                    Ok(decree) => decree,
                    Err(_) => {
                        undecidable = true;
                        None
                    }
                }
            }
            _ => None,
        };
        rows.push(ChunkRow {
            anchor: parsed.anchor.to_owned(),
            ordinal: None,
            sub_chunk_index: unsigned_of(row.get(2)),
            last_ingested_at: number_of(row.get(3)),
            decree,
            title: None,
            source_url: None,
            path_alias: None,
            page_id_form: false,
            aliases: Vec::new(),
            has_cites: false,
            links: Vec::new(),
            canonical_id,
        });
    }
    let mut pages = HashMap::new();
    if !rows.is_empty() {
        pages.insert(page_key.to_owned(), rows);
    }
    Ok((
        LayerScan {
            layer_id,
            pages,
            unparseable: 0,
            undecidable: HashMap::new(),
        },
        undecidable,
    ))
}

/// The decree sections held by every version but the chosen one.
fn hidden_decrees(versions: &[Version<'_>], chosen: usize) -> Vec<HiddenDecree> {
    let mut hidden = Vec::new();
    for (i, version) in versions.iter().enumerate() {
        if i == chosen {
            continue;
        }
        let mut found: Vec<HiddenDecree> = version
            .rows
            .iter()
            .filter_map(|r| {
                r.decree.map(|strength| HiddenDecree {
                    layer: version.layer.to_owned(),
                    strength,
                    canonical_id: r.canonical_id.clone(),
                })
            })
            .collect();
        found.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
        hidden.extend(found);
    }
    hidden
}

// ---------------------------------------------------------------------------
// Legacy decrees
// ---------------------------------------------------------------------------

/// How a decree on a page-owned section relates to the version of its page that a read chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DecreeVisibility {
    /// The section sits in the chosen version.
    Shown,
    /// The section sits in a version that the choice hides. A binding decree there still refuses lower-layer upserts.
    Hidden,
    /// The page has a malformed decree, so no version can be chosen.
    Undecidable,
    /// The ID is page-owned but forms no page, so no version holds it.
    NoPage,
}

/// A live decree on a page-owned section. No writer creates one now, so every one is a leftover to clear.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct LegacyPageDecree {
    pub layer: String,
    pub canonical_id: String,
    /// `advisory` or `binding`, or `malformed` when the stored strength cannot be read.
    pub strength: String,
    pub page_key: Option<String>,
    pub visibility: DecreeVisibility,
    /// Why the page is undecidable. Present only for [`DecreeVisibility::Undecidable`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LegacyPageDecree {
    /// What clears the decree. A malformed strength has no section to name, so the reason says which node to repair.
    pub(crate) fn remedy(&self) -> String {
        if self.strength == "malformed" {
            return "repair the stored `_decree_strength` of the node named in the reason".to_owned();
        }
        format!(
            "elastane memory clear-decree '{}' --layer {}",
            self.canonical_id, self.layer
        )
    }

    fn rank(&self) -> u8 {
        match (self.visibility, self.strength.as_str()) {
            (DecreeVisibility::Hidden, "binding") => 0,
            (DecreeVisibility::Hidden, _) => 1,
            (DecreeVisibility::Undecidable, _) => 2,
            (_, "binding") => 3,
            _ => 4,
        }
    }
}

/// Lists the live decrees on page-owned sections in `report_layers`.
///
/// Whether a decree is hidden depends on the choice among every layer, so the choice always reads the whole stack and
/// only the rows are narrowed to `report_layers`. The choice is the page service's own, the one a read and a search
/// make. Binding decrees in hidden versions come first, since they still refuse lower-layer upserts of their section.
///
/// A page-owned ID that forms no page has no version. Its decree is listed as such.
pub(crate) fn legacy_page_decrees(
    stack: &LayerStack,
    report_layers: &[String],
) -> Result<Vec<LegacyPageDecree>, String> {
    let ordered = stack.layer_ids();
    let scan = scan_layers(stack, &ordered, ScanDepth::Choice)?;

    let mut found = Vec::new();
    for key in scan.page_keys() {
        let versions = scan.versions(key);
        let shown = |layer: &str, row: &ChunkRow, strength: DecreeStrength| LegacyPageDecree {
            layer: layer.to_owned(),
            canonical_id: row.canonical_id.clone(),
            strength: strength.as_str().to_owned(),
            page_key: Some(key.to_owned()),
            visibility: DecreeVisibility::Shown,
            reason: None,
        };

        if let Some(why) = scan.undecidable(key) {
            for version in &versions {
                for row in version.rows {
                    if let Some(strength) = row.decree {
                        found.push(LegacyPageDecree {
                            visibility: DecreeVisibility::Undecidable,
                            reason: Some(why.to_owned()),
                            ..shown(version.layer, row, strength)
                        });
                    }
                }
            }
            if let Some(first) = versions.first() {
                found.push(LegacyPageDecree {
                    layer: first.layer.to_owned(),
                    canonical_id: key.to_owned(),
                    strength: "malformed".to_owned(),
                    page_key: Some(key.to_owned()),
                    visibility: DecreeVisibility::Undecidable,
                    reason: Some(why.to_owned()),
                });
            }
            continue;
        }

        let Some((chosen, _)) = choose(&versions, None) else {
            continue;
        };
        for hidden in hidden_decrees(&versions, chosen) {
            found.push(LegacyPageDecree {
                layer: hidden.layer,
                canonical_id: hidden.canonical_id,
                strength: hidden.strength.as_str().to_owned(),
                page_key: Some(key.to_owned()),
                visibility: DecreeVisibility::Hidden,
                reason: None,
            });
        }
        for row in versions[chosen].rows {
            if let Some(strength) = row.decree {
                found.push(shown(versions[chosen].layer, row, strength));
            }
        }
    }

    for layer_id in &ordered {
        let layer = stack
            .get_layer(layer_id)
            .ok_or_else(|| format!("layer not found: {layer_id}"))?;
        let result = layer
            .execute_query(
                "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n._decree_strength IS NOT NULL \
                 RETURN n.canonical_id, n._decree_strength",
            )
            .map_err(|e| format!("layer `{layer_id}` could not be scanned: {e}"))?;
        for row in result.rows() {
            let (Some(Value::String(id)), Some(Value::String(strength))) = (row.first(), row.get(1)) else {
                continue;
            };
            if !elastane_core::is_page_owned_id(id) || parse_section_id(id).is_some() {
                continue;
            }
            let properties = HashMap::from([("_decree_strength".to_owned(), Value::String(strength.clone()))]);
            let (strength, reason) = match decree_strength_from(&properties) {
                Ok(Some(parsed)) => (parsed.as_str().to_owned(), None),
                _ => (
                    "malformed".to_owned(),
                    Some(format!(
                        "`{id}` stores a `_decree_strength` that is neither advisory nor binding"
                    )),
                ),
            };
            found.push(LegacyPageDecree {
                layer: layer_id.clone(),
                canonical_id: id.to_string(),
                strength,
                page_key: None,
                visibility: DecreeVisibility::NoPage,
                reason,
            });
        }
    }

    found.retain(|d| report_layers.iter().any(|l| l == &d.layer));
    found.sort_by(|a, b| {
        a.rank()
            .cmp(&b.rank())
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    Ok(found)
}

// ---------------------------------------------------------------------------
// page_list
// ---------------------------------------------------------------------------

/// Lists pages in page-key order, one row per page.
///
/// Without `layer`, each row reads the version that `page_get` would read. With `layer`, the listing holds the pages
/// that layer holds, each read from that layer. `after` is the last page key of the previous page. Every call scans
/// every visible layer, since no page key is stored.
///
/// A page whose version cannot be decided is left out of `pages` and named in `undecidable`, with the reason. It never
/// fails the call and never counts against the limit. `page_get` still fails for that page.
///
/// `namespace` keeps the pages whose key starts with it. It must end in `:` or `/`, so it matches whole segments. It is
/// one key range, and composes with `after`. Each row's summary reads the bodies of at most
/// [`summary::SUMMARY_MAX_SECTIONS`] sections of the chosen version, so the row cap bounds the reads.
pub(crate) fn page_list(
    ctx: &PageContext<'_>,
    layer: Option<&str>,
    namespace: Option<&str>,
    after: Option<&str>,
    limit: Option<usize>,
) -> Result<PageListing, PageError> {
    if let Some(layer) = layer {
        require_visible_layer(ctx.visible, layer)?;
    }
    if let Some(namespace) = namespace {
        validate_namespace(namespace)?;
    }
    debug!(actor = ctx.actor, layer, namespace, after, "page list");
    let scan = load_scan(ctx)?;
    let limit = limit.unwrap_or(PAGE_LIST_DEFAULT_LIMIT).clamp(1, PAGE_LIST_MAX_LIMIT);

    // The BTreeSet orders keys by their UTF-8 bytes, so the keys under a prefix are one run. A cursor below the prefix
    // starts at the prefix, and a cursor inside it starts after itself.
    let keys = scan.page_keys();
    let start = match (after, namespace) {
        (Some(after), Some(prefix)) if after < prefix => Bound::Included(prefix),
        (Some(after), _) => Bound::Excluded(after),
        (None, Some(prefix)) => Bound::Included(prefix),
        (None, None) => Bound::Unbounded,
    };
    let mut tokens = TokenCache::default();
    let mut pages = Vec::new();
    let mut undecidable = Vec::new();
    let mut last_seen: Option<&str> = None;
    let mut more = false;
    for key in keys.range::<str, _>((start, Bound::Unbounded)) {
        if namespace.is_some_and(|prefix| !key.starts_with(prefix)) {
            break;
        }
        let versions = scan.versions(key);
        let Some((chosen, chosen_by)) = choose(&versions, layer) else {
            last_seen = Some(key);
            continue;
        };
        if let Some(why) = scan.undecidable(key) {
            undecidable.push(UndecidablePage {
                page_key: (*key).to_owned(),
                reason: why.to_owned(),
            });
            last_seen = Some(key);
            continue;
        }
        if pages.len() == limit {
            more = true;
            break;
        }
        last_seen = Some(key);
        let plans = plan_sections(versions[chosen].rows);
        let (title, source_url) = page_title_and_url(&plans);
        let holders = holders_of(ctx, key, &versions, Some(&mut tokens))?;
        let version = holders[chosen].version.clone();
        let chosen_layer = ctx
            .stack
            .get_layer(versions[chosen].layer)
            .ok_or_else(|| PageError::Storage(format!("layer not found: {}", versions[chosen].layer)))?;
        let (summary, summary_unreadable) = degrade_summary(key, page_summary(chosen_layer, &plans));
        pages.push(PageSummary {
            page_key: (*key).to_owned(),
            title,
            source_url,
            chosen_layer: versions[chosen].layer.to_owned(),
            chosen_by,
            holders,
            version,
            section_count: plans.len(),
            probably_stale_count: plans.iter().filter(|p| p.probably_stale).count(),
            hidden_decree_count: hidden_decrees(&versions, chosen).len(),
            summary,
            summary_unreadable,
            sections_without_cites: plans.iter().filter(|p| !p.has_cites()).count(),
        });
    }
    let next_after = more.then(|| last_seen.map(str::to_owned)).flatten();
    Ok(PageListing {
        pages,
        next_after,
        unparseable_ids: scan.unparseable(),
        undecidable,
    })
}

/// Refuses a namespace that could match half a segment, such as `.../org/web` against `.../org/webapp`.
fn validate_namespace(namespace: &str) -> Result<(), PageError> {
    if namespace.ends_with(':') || namespace.ends_with('/') {
        return Ok(());
    }
    Err(PageError::InvalidFilter(format!(
        "`namespace` must end in `:` or `/`, so that it matches whole key segments. `{namespace}` does not. \
         Try `wiki:page:` or `ingest:doc:@repo/github.com/org/web:`"
    )))
}

/// A row whose summary could not be read has none and says so. One unreadable page must not fail the whole catalog or
/// stop its cursor, and `page_get` still fails loudly for that page.
fn degrade_summary(page_key: &str, read: Result<Option<Summary>, PageError>) -> (Option<Summary>, bool) {
    match read {
        Ok(summary) => (summary, false),
        Err(e) => {
            warn!(page_key, error = %e.message(), "page summary could not be read");
            (None, true)
        }
    }
}

/// The summary line of a version: its frontmatter `summary`, else its `description`, else its first prose paragraph.
///
/// The frontmatter comes from the supplying chunk, so a stale chunk at an old ordinal cannot set it. A value that is not
/// a string counts as absent. The paragraph search reads the first [`summary::SUMMARY_MAX_SECTIONS`] sections and skips
/// one whose text came back unstripped, since its prefix would stand in for prose. Nothing is stored.
fn page_summary(layer: &dyn Layer, plans: &[SectionPlan<'_>]) -> Result<Option<Summary>, PageError> {
    if let Some(row) = supplying_chunk(plans) {
        let subgraph = layer
            .export_subgraph(&row.canonical_id)
            .map_err(|e| PageError::Storage(format!("section `{}` could not be read: {e}", row.canonical_id)))?;
        for (key, source) in [
            ("frontmatter.summary", SummarySource::FrontmatterSummary),
            ("frontmatter.description", SummarySource::FrontmatterDescription),
        ] {
            if let Some(text) = text_of(subgraph.properties.get(key)).and_then(|text| summary::cut_line(&text)) {
                return Ok(Some(Summary { text, source }));
            }
        }
    }
    for plan in plans.iter().take(summary::SUMMARY_MAX_SECTIONS) {
        let built = build_section(layer, plan).map_err(PageError::Storage)?;
        if !built.section.unstripped.is_empty() {
            continue;
        }
        if let Some(text) = summary::first_paragraph(&built.section.text).and_then(|text| summary::cut_line(&text)) {
            return Ok(Some(Summary {
                text,
                source: SummarySource::FirstParagraph,
            }));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// page_get
// ---------------------------------------------------------------------------

/// Whether `target` is a page key: the prefix and keying segments, with no anchor.
fn is_page_key(target: &str) -> bool {
    parse_section_id(&format!("{target}:x")).is_some_and(|parsed| parsed.page_key == target)
}

/// What a `page_get` target names: a page, and maybe one of its sections.
fn resolve_target(target: &str) -> Result<(String, Option<String>), PageError> {
    if let Some(parsed) = parse_section_id(target) {
        return Ok((parsed.page_key.to_owned(), Some(parsed.anchor.to_owned())));
    }
    if is_page_key(target) {
        return Ok((target.to_owned(), None));
    }
    Err(PageError::InvalidTarget(format!(
        "`{target}` is neither a page key nor a section ID"
    )))
}

/// Reads a page from one layer.
///
/// `target` is a page key or a section `canonical_id`. A section ID reads that section, unless `anchor` names another.
/// A named `layer` reads that layer's version, and must be visible. Without one, the version that holds a decree wins,
/// then the most authoritative layer. The result names the chosen layer, every holder, and the decree sections the
/// chosen version hides.
pub(crate) fn page_get(
    ctx: &PageContext<'_>,
    target: &str,
    anchor: Option<&str>,
    layer: Option<&str>,
) -> Result<PageView, PageError> {
    if let Some(layer) = layer {
        require_visible_layer(ctx.visible, layer)?;
    }
    let (page_key, target_anchor) = resolve_target(target)?;
    let whole_page = anchor.is_none() && target_anchor.is_none();
    let anchor = anchor.map(str::to_owned).or(target_anchor);
    debug!(actor = ctx.actor, page_key, ?anchor, layer, "page get");

    let scan = load_scan(ctx)?;
    if let Some(why) = scan.undecidable(&page_key) {
        return Err(PageError::Storage(format!("page {page_key} cannot be read: {why}")));
    }
    let versions = scan.versions(&page_key);
    if versions.is_empty() {
        return Err(PageError::NotFound(format!(
            "page not found: {page_key} has no live section in a visible layer"
        )));
    }
    let Some((chosen, chosen_by)) = choose(&versions, layer) else {
        let held: Vec<String> = versions.iter().map(|v| v.layer.to_owned()).collect();
        return Err(PageError::NotFound(format!(
            "page not found: {page_key} has no live section in layer `{}`. It is held by: {}",
            layer.unwrap_or_default(),
            quoted_layers(&held)
        )));
    };

    let version = &versions[chosen];
    let plans = plan_sections(version.rows);
    let (title, source_url) = page_title_and_url(&plans);
    let probably_stale_count = plans.iter().filter(|p| p.probably_stale).count();
    let section_count = plans.len();

    // The count is known from the scan, so a whole-page read over the limit is refused before any body is read.
    let chunk_count: usize = plans.iter().map(|p| p.rows.len()).sum();
    if whole_page && chunk_count > PAGE_MAX_CHUNKS {
        let anchors: Vec<String> = plans.iter().map(|p| p.anchor.to_owned()).collect();
        return Err(PageError::TooLarge(whole_page_refusal(
            &page_key,
            &format!("{chunk_count} chunks, over the {PAGE_MAX_CHUNKS} chunk limit"),
            &anchors,
        )));
    }

    let layer_ref = ctx
        .stack
        .get_layer(version.layer)
        .ok_or_else(|| PageError::Storage(format!("layer not found: {}", version.layer)))?;
    let mut resolver = LinkResolver::new(ctx, &scan);
    let mut sections = Vec::new();
    for plan in &plans {
        if anchor.as_deref().is_some_and(|wanted| wanted != plan.anchor) {
            continue;
        }
        let Built {
            mut section,
            links,
            origin,
        } = build_section(layer_ref, plan).map_err(PageError::Storage)?;
        section.citations = resolver.resolve_section(&links, &origin);
        sections.push(section);
    }
    let sections_without_cites = sections.iter().filter(|s| !s.has_cites).count();
    if let Some(wanted) = &anchor
        && sections.is_empty()
    {
        return Err(PageError::NotFound(format!(
            "section not found: {page_key} has no section `{wanted}` in layer `{}`",
            version.layer
        )));
    }

    let holders = holders_of(ctx, &page_key, &versions, None)?;
    let chosen_version = holders[chosen].version.clone();
    let frontmatter = if chosen_version.is_some() {
        stored_frontmatter(layer_ref, version.rows)?
    } else {
        None
    };

    Ok(PageView {
        page_key,
        title,
        source_url,
        chosen_layer: version.layer.to_owned(),
        chosen_by,
        holders,
        version: chosen_version,
        frontmatter,
        sections,
        section_count,
        probably_stale_count,
        sections_without_cites,
        hidden_decrees: hidden_decrees(&versions, chosen),
        unparseable_ids: scan.unparseable(),
        whole_page,
    })
}

/// The frontmatter block an agent-written page stores. Every chunk holds the same block, so one chunk answers for all.
fn stored_frontmatter(layer: &dyn Layer, rows: &[ChunkRow]) -> Result<Option<String>, PageError> {
    let Some(row) = rows.iter().min_by(|a, b| a.canonical_id.cmp(&b.canonical_id)) else {
        return Ok(None);
    };
    let subgraph = layer
        .export_subgraph(&row.canonical_id)
        .map_err(|e| PageError::Storage(format!("section `{}` could not be read: {e}", row.canonical_id)))?;
    Ok(text_of(subgraph.properties.get(PAGE_FRONTMATTER_KEY)))
}

/// A chunk, read in full.
struct LoadedChunk<'a> {
    row: &'a ChunkRow,
    body: String,
    source_file: String,
    offset: StoredOffset,
    heading_path_list: Option<Vec<String>>,
    heading_path: Option<String>,
    links: Vec<links::LinkRef>,
    /// `cites` is a list, empty or not.
    has_cites: bool,
    path_alias: Option<String>,
    page_id_form: bool,
}

/// A section built from its chunks, with the link entries it stores and the citing file they came from.
struct Built {
    section: PageSection,
    links: Vec<links::LinkRef>,
    origin: links::Origin,
}

fn load_chunk<'a>(layer: &dyn Layer, row: &'a ChunkRow) -> Result<LoadedChunk<'a>, String> {
    let subgraph = layer
        .export_subgraph(&row.canonical_id)
        .map_err(|e| format!("section `{}` could not be read: {e}", row.canonical_id))?;
    let properties = &subgraph.properties;
    let offset = match properties.get("body_offset") {
        None | Some(Value::Null) => StoredOffset::Absent,
        value => number_of(value).map_or(StoredOffset::Invalid, StoredOffset::Value),
    };
    let heading_path_list = match properties.get("heading_path_list") {
        Some(Value::List(items)) => items
            .iter()
            .map(|item| text_of(Some(item)))
            .collect::<Option<Vec<String>>>(),
        _ => None,
    };
    Ok(LoadedChunk {
        row,
        body: text_of(properties.get("body")).unwrap_or_default(),
        source_file: text_of(properties.get("source_file")).unwrap_or_default(),
        offset,
        heading_path_list,
        heading_path: text_of(properties.get("heading_path")),
        links: links::link_refs(properties.get(CITES_KEY)),
        has_cites: carries_cites(properties.get(CITES_KEY)),
        path_alias: text_of(properties.get("path_alias")),
        page_id_form: text_of(properties.get("source_page_id")).is_some(),
    })
}

/// The section's heading path, and whether it came from a split that may be wrong.
fn section_heading_path(chunks: &[LoadedChunk<'_>]) -> (Vec<String>, bool) {
    if let Some(list) = chunks.iter().find_map(|c| c.heading_path_list.clone()) {
        return (list, false);
    }
    match chunks.iter().find_map(|c| c.heading_path.as_deref()) {
        Some(joined) => {
            let parts: Vec<String> = joined.split(HEADING_SEPARATOR).map(str::to_owned).collect();
            let empty_part = parts.iter().any(String::is_empty);
            (parts, empty_part)
        }
        None => (Vec::new(), false),
    }
}

/// Orders chunks that store no position: the one without a heading prefix first, the rest by `canonical_id`.
fn legacy_order<'a>(mut chunks: Vec<LoadedChunk<'a>>, heading_path: &[String]) -> Vec<LoadedChunk<'a>> {
    chunks.sort_by(|a, b| a.row.canonical_id.cmp(&b.row.canonical_id));
    let has_prefix = |c: &LoadedChunk<'_>| -> bool {
        let after_header = strip_document_header(&c.body, &c.source_file).unwrap_or(&c.body);
        !matches!(strip_heading_prefix(after_header, heading_path), HeadingPrefix::Absent)
    };
    let bare: Vec<usize> = (0..chunks.len()).filter(|i| !has_prefix(&chunks[*i])).collect();
    if chunks.len() > 1 && bare.len() == 1 {
        let first = chunks.remove(bare[0]);
        chunks.insert(0, first);
    }
    chunks
}

/// Builds a section from its chunks. The links come back unresolved, in chunk order with exact duplicates dropped, and
/// the section's own `citations` are empty.
fn build_section(layer: &dyn Layer, plan: &SectionPlan<'_>) -> Result<Built, String> {
    let mut chunks = plan
        .rows
        .iter()
        .map(|row| load_chunk(layer, row))
        .collect::<Result<Vec<_>, _>>()?;

    let (heading_path, mut ambiguous) = section_heading_path(&chunks);
    let all_indexed = chunks.iter().all(|c| c.row.sub_chunk_index.is_some());
    let order_unknown = chunks.len() > 1 && !all_indexed;
    if all_indexed {
        chunks.sort_by(|a, b| {
            a.row
                .sub_chunk_index
                .cmp(&b.row.sub_chunk_index)
                .then_with(|| a.row.canonical_id.cmp(&b.row.canonical_id))
        });
    } else {
        chunks = legacy_order(chunks, &heading_path);
    }

    let mut texts: Vec<&str> = Vec::with_capacity(chunks.len());
    let mut causes: BTreeSet<Unstripped> = BTreeSet::new();
    for chunk in &chunks {
        let body = chunk.body.as_str();
        let cut = match (chunk.offset, chunk.row.sub_chunk_index) {
            // An offset that says the cut point is unknown, or says nothing usable, never falls back to the legacy
            // strip. The index does not matter for these.
            (StoredOffset::Value(-1), _) => Err(Unstripped::UnknownOffset),
            (StoredOffset::Value(offset), _) if offset < 0 => Err(Unstripped::OffsetOutOfRange),
            (StoredOffset::Invalid, _) => Err(Unstripped::OffsetOutOfRange),
            (StoredOffset::Value(offset), Some(index)) => {
                cut_at_offset(body, offset, &chunk.source_file, index, heading_path.len())
            }
            // No offset, or a valid one with no index to size the prefix by: read it the way a chunk from before
            // the offset is read.
            _ => strip_legacy(body, &chunk.source_file, &heading_path),
        };
        match cut {
            Ok(text) => texts.push(text),
            Err(cause) => {
                if cause == Unstripped::LegacyMismatch && chunk.heading_path_list.is_none() {
                    ambiguous = true;
                }
                causes.insert(cause);
                texts.push(body);
            }
        }
    }

    let mut seen: HashSet<&links::LinkRef> = HashSet::new();
    let links: Vec<links::LinkRef> = chunks
        .iter()
        .flat_map(|c| c.links.iter())
        .filter(|link| seen.insert(*link))
        .cloned()
        .collect();
    let origin = links::Origin::of(
        plan.rows.first().map_or("", |row| row.canonical_id.as_str()),
        chunks.iter().find_map(|c| c.path_alias.as_deref()),
        chunks.iter().any(|c| c.page_id_form),
    );

    let section = PageSection {
        anchor: plan.anchor.to_owned(),
        ordinal: plan.ordinal,
        heading_path,
        heading_path_ambiguous: ambiguous,
        text: texts.join(BLANK_LINE),
        unstripped: causes.into_iter().collect(),
        order_unknown,
        probably_stale: plan.probably_stale,
        non_contiguous: plan.non_contiguous,
        citations: Vec::new(),
        has_cites: chunks.iter().any(|c| c.has_cites),
        chunks: chunks
            .iter()
            .map(|c| SectionChunk {
                canonical_id: c.row.canonical_id.clone(),
                index_known: c.row.sub_chunk_index.is_some(),
            })
            .collect(),
    };
    Ok(Built { section, links, origin })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elastane_core::{LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    use super::links::MatchKind;

    // ── Text ────────────────────────────────────────────────────────

    #[test]
    fn cut_at_offset_strips_a_markdown_header() {
        let body = "[Document: g.md]\n[Section: A]\n\nRaw text.";
        let offset = (body.len() - "Raw text.".len()) as i64;
        assert_eq!(cut_at_offset(body, offset, "g.md", 0, 1), Ok("Raw text."));
    }

    #[test]
    fn cut_at_offset_strips_the_heading_lines_of_a_later_chunk() {
        let body = "[Document: g.md]\n[Section: A > B]\n\n# A\n\n## B\n\nSecond.";
        let offset = (body.len() - "Second.".len()) as i64;
        assert_eq!(cut_at_offset(body, offset, "g.md", 1, 2), Ok("Second."));
        // A chunk of the first position expects no heading lines, so the same cut no longer fits.
        assert_eq!(cut_at_offset(body, offset, "g.md", 0, 2), Err(Unstripped::PrefixShape));
    }

    #[test]
    fn cut_at_offset_accepts_a_connector_chunk_with_no_prefix() {
        assert_eq!(cut_at_offset("Raw.", 0, "", 0, 1), Ok("Raw."));
        // A later connector chunk carries only the heading lines.
        assert_eq!(cut_at_offset("# A\n\nRaw.", 5, "", 1, 1), Ok("Raw."));
    }

    #[test]
    fn cut_at_offset_flags_each_cause() {
        let body = "[Document: g.md]\n\nRaw.";
        assert_eq!(cut_at_offset(body, -1, "g.md", 0, 0), Err(Unstripped::UnknownOffset));
        assert_eq!(cut_at_offset(body, -7, "g.md", 0, 0), Err(Unstripped::OffsetOutOfRange));
        assert_eq!(
            cut_at_offset(body, 999, "g.md", 0, 0),
            Err(Unstripped::OffsetOutOfRange)
        );
        // The prefix does not end in a blank line.
        assert_eq!(cut_at_offset(body, 10, "g.md", 0, 0), Err(Unstripped::PrefixShape));
        // The prefix holds one blank line too many: a server redacted the header and moved the cut.
        assert_eq!(
            cut_at_offset("[Document: g.md]\n\nx\n\nRaw.", 21, "g.md", 0, 0),
            Err(Unstripped::PrefixShape)
        );
        // A connector chunk with a nonzero offset has a prefix it should not have.
        assert_eq!(cut_at_offset("ab\n\nRaw.", 4, "", 0, 0), Err(Unstripped::PrefixShape));
        // The offset falls inside a character.
        assert_eq!(
            cut_at_offset("[Document: é]\n\nRaw.", 12, "é", 0, 0),
            Err(Unstripped::OffsetNotOnBoundary)
        );
    }

    #[test]
    fn legacy_strip_removes_a_header_and_matching_heading_lines() {
        let path = vec!["A".to_owned(), "B".to_owned()];
        let first = "[Document: g.md]\n[Section: A > B]\n\nOne.";
        assert_eq!(strip_legacy(first, "g.md", &path), Ok("One."));
        let later = "[Document: g.md]\n[Section: A > B]\n\n# A\n\n## B\n\nTwo.";
        assert_eq!(strip_legacy(later, "g.md", &path), Ok("Two."));
    }

    #[test]
    fn legacy_strip_flags_a_header_it_does_not_recognise() {
        let path = vec!["A".to_owned()];
        assert_eq!(
            strip_legacy("[Document: other.md]\n\nOne.", "g.md", &path),
            Err(Unstripped::LegacyMismatch)
        );
        assert_eq!(strip_legacy("One.", "g.md", &path), Err(Unstripped::LegacyMismatch));
        // Heading lines whose titles are not the path's.
        assert_eq!(
            strip_legacy("[Document: g.md]\n\n# Z\n\nOne.", "g.md", &path),
            Err(Unstripped::LegacyMismatch)
        );
        // A connector chunk has no header to strip.
        assert_eq!(strip_legacy("One.", "", &path), Ok("One."));
    }

    // ── Choice ──────────────────────────────────────────────────────

    #[test]
    fn choice_prefers_the_decree_version_over_authority() {
        let versions = [
            VersionFacts {
                layer_id: "a",
                has_decree: false,
            },
            VersionFacts {
                layer_id: "b",
                has_decree: true,
            },
            VersionFacts {
                layer_id: "c",
                has_decree: true,
            },
        ];
        assert_eq!(choose_version(&versions, None), Some((1, ChosenBy::Decree)));
        assert_eq!(choose_version(&versions, Some("a")), Some((0, ChosenBy::Explicit)));
        assert_eq!(choose_version(&versions, Some("z")), None);
        assert_eq!(choose_version(&versions[..1], None), Some((0, ChosenBy::Priority)));
        assert_eq!(choose_version(&[], None), None);
    }

    // ── Fixtures ────────────────────────────────────────────────────

    const PAGE: &str = "ingest:doc:docs:guide.md";

    fn stack() -> LayerStack {
        let mut stack = LayerStack::in_memory_audited();
        for (name, priority) in [("shared", 0), ("team", 5), ("alice", 10)] {
            stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
                LayerId::new(name).unwrap(),
                Priority::new(priority),
            )));
        }
        stack
    }

    fn visible() -> Vec<String> {
        vec!["alice".into(), "shared".into(), "team".into()]
    }

    fn s(text: &str) -> Value {
        Value::String(text.into())
    }

    /// Writes a chunk with the keys ingest writes. `extra` overrides or adds properties.
    fn put(stack: &LayerStack, layer: &str, cid: &str, body: &str, extra: &[(&str, Value)]) {
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert("canonical_id".into(), s(cid));
        props.insert("body".into(), s(body));
        for (key, value) in extra {
            props.insert((*key).to_owned(), value.clone());
        }
        stack.get_layer(layer).unwrap().insert_node("Memory", props).unwrap();
    }

    /// A markdown chunk whose body is `[Document: guide.md]` plus the raw text, with a correct offset.
    fn put_md(stack: &LayerStack, layer: &str, cid: &str, ordinal: u64, index: u64, raw: &str, at: i64) {
        let header = "[Document: guide.md]\n\n";
        let body = format!("{header}{raw}");
        put(
            stack,
            layer,
            cid,
            &body,
            &[
                ("source_file", s("guide.md")),
                ("ordinal", s(&ordinal.to_string())),
                ("sub_chunk_index", s(&index.to_string())),
                ("body_offset", s(&header.len().to_string())),
                ("last_ingested_at", Value::Int64(at)),
                ("title", s("Guide")),
                ("source_url", s("https://example.test/guide")),
            ],
        );
    }

    fn get(stack: &LayerStack, target: &str, anchor: Option<&str>, layer: Option<&str>) -> Result<PageView, PageError> {
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack,
            visible: &visible,
            writable_layer: None,
        };
        page_get(&ctx, target, anchor, layer)
    }

    fn list(stack: &LayerStack, layer: Option<&str>, after: Option<&str>, limit: Option<usize>) -> PageListing {
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack,
            visible: &visible,
            writable_layer: None,
        };
        page_list(&ctx, layer, None, after, limit).unwrap()
    }

    fn anchors(view: &PageView) -> Vec<&str> {
        view.sections.iter().map(|s| s.anchor.as_str()).collect()
    }

    // ── page_get ────────────────────────────────────────────────────

    #[test]
    fn sections_sort_by_integer_ordinal_then_anchor() {
        let stack = stack();
        // Ordinals are strings, so a text sort would put 10 before 2.
        put_md(&stack, "shared", &format!("{PAGE}:ten"), 10, 0, "Ten.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:two"), 2, 0, "Two.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:b"), 3, 0, "B.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:a"), 3, 0, "A.", 5);

        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(anchors(&view), vec!["two", "a", "b", "ten"]);
        assert_eq!(view.section_count, 4);
        assert_eq!(view.title.as_deref(), Some("Guide"));
        assert_eq!(view.source_url.as_deref(), Some("https://example.test/guide"));
    }

    #[test]
    fn chunks_sort_by_integer_index_and_join_with_a_blank_line() {
        let stack = stack();
        for (n, raw) in [(0, "First."), (2, "Third."), (10, "Eleventh."), (1, "Second.")] {
            // The hash suffix does not order them.
            let cid = format!("{PAGE}:big#{:08x}", 100 - n);
            put_md(&stack, "shared", &cid, 0, n, raw, 5);
        }
        // Indexes 0, 1, 2 and 10 are not contiguous.
        let view = get(&stack, PAGE, None, None).unwrap();
        let section = &view.sections[0];
        assert_eq!(section.text, "First.\n\nSecond.\n\nThird.\n\nEleventh.");
        assert!(section.non_contiguous);
        assert!(!section.order_unknown);
        assert!(section.unstripped.is_empty());
        assert!(section.chunks.iter().all(|c| c.index_known));
    }

    #[test]
    fn contiguous_indexes_raise_no_flag() {
        let stack = stack();
        for (n, raw) in [(0, "One."), (1, "Two.")] {
            put_md(&stack, "shared", &format!("{PAGE}:big#0000000{n}"), 0, n, raw, 5);
        }
        let view = get(&stack, PAGE, None, None).unwrap();
        assert!(!view.sections[0].non_contiguous);
        assert!(!view.sections[0].probably_stale);
        assert_eq!(view.probably_stale_count, 0);
    }

    #[test]
    fn a_repeated_index_flags_the_section_as_probably_stale() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:big#00000001"), 0, 0, "Old.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:big#00000002"), 0, 0, "New.", 5);
        let view = get(&stack, PAGE, None, None).unwrap();
        assert!(view.sections[0].probably_stale);
        assert_eq!(view.probably_stale_count, 1);
        // Nothing is hidden.
        assert_eq!(view.sections[0].chunks.len(), 2);
    }

    #[test]
    fn an_older_section_is_flagged_and_still_listed() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:kept"), 0, 0, "Kept.", 100);
        put_md(&stack, "shared", &format!("{PAGE}:dropped-heading"), 1, 0, "Gone.", 40);
        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(anchors(&view), vec!["kept", "dropped-heading"]);
        assert!(!view.sections[0].probably_stale);
        assert!(view.sections[1].probably_stale);
        assert_eq!(view.probably_stale_count, 1);
        assert_eq!(view.section_count, 2);
    }

    #[test]
    fn legacy_chunks_without_an_index_read_in_prefix_order_and_are_flagged() {
        let stack = stack();
        let path = [("heading_path", s("Intro")), ("source_file", s("guide.md"))];
        // The later chunk sorts first by ID. It carries the heading line, so it is not the first.
        put(
            &stack,
            "shared",
            &format!("{PAGE}:intro#00000001"),
            "[Document: guide.md]\n[Section: Intro]\n\n# Intro\n\nSecond.",
            &path,
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:intro#00000002"),
            "[Document: guide.md]\n[Section: Intro]\n\nFirst.",
            &path,
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        let section = &view.sections[0];
        assert!(section.order_unknown);
        assert_eq!(section.text, "First.\n\nSecond.");
        assert_eq!(section.chunks[0].canonical_id, format!("{PAGE}:intro#00000002"));
        assert!(section.chunks.iter().all(|c| !c.index_known));
        assert_eq!(section.heading_path, vec!["Intro".to_owned()]);
        assert!(section.unstripped.is_empty());
    }

    #[test]
    fn a_single_legacy_chunk_is_not_order_unknown() {
        let stack = stack();
        put(
            &stack,
            "shared",
            &format!("{PAGE}:intro"),
            "[Document: guide.md]\n\nOnly.",
            &[("source_file", s("guide.md"))],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        assert!(!view.sections[0].order_unknown);
        assert_eq!(view.sections[0].text, "Only.");
    }

    #[test]
    fn a_chunk_that_fails_the_shape_check_comes_back_whole() {
        let stack = stack();
        let body = "[Document: guide.md]\n\nRaw.";
        // A stale ASCII offset, as an old server leaves after redacting the header.
        put(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            body,
            &[
                ("source_file", s("guide.md")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("4")),
            ],
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:b"),
            body,
            &[
                ("source_file", s("guide.md")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("-1")),
                ("ordinal", s("1")),
            ],
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:c"),
            body,
            &[
                ("source_file", s("guide.md")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("9999")),
                ("ordinal", s("2")),
            ],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        let by_anchor = |a: &str| view.sections.iter().find(|s| s.anchor == a).unwrap();
        assert_eq!(by_anchor("a").unstripped, vec![Unstripped::PrefixShape]);
        assert_eq!(by_anchor("a").text, body);
        assert_eq!(by_anchor("b").unstripped, vec![Unstripped::UnknownOffset]);
        assert_eq!(by_anchor("c").unstripped, vec![Unstripped::OffsetOutOfRange]);
    }

    #[test]
    fn heading_path_comes_from_the_list_and_a_legacy_split_flags_a_bad_join() {
        let stack = stack();
        let list = Value::List(vec![s("A > B"), s("C")].into());
        put_md(&stack, "shared", &format!("{PAGE}:listed"), 0, 0, "Listed.", 5);
        // Overwrite is not possible, so use a second chunk that carries the list.
        put(
            &stack,
            "shared",
            &format!("{PAGE}:withlist"),
            "Listed.",
            &[
                ("heading_path_list", list),
                ("heading_path", s("A > B > C")),
                ("ordinal", s("1")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("0")),
            ],
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:joinedonly"),
            "Joined.",
            &[("heading_path", s("A > B > C")), ("ordinal", s("2"))],
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:emptypart"),
            "Empty.",
            &[("heading_path", s("A >  > C")), ("ordinal", s("3"))],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        let by_anchor = |a: &str| view.sections.iter().find(|s| s.anchor == a).unwrap();
        // The list keeps a title that holds the separator.
        assert_eq!(
            by_anchor("withlist").heading_path,
            vec!["A > B".to_owned(), "C".to_owned()]
        );
        assert!(!by_anchor("withlist").heading_path_ambiguous);
        // The joined string splits into three. It cannot be told from three real titles.
        assert_eq!(by_anchor("joinedonly").heading_path.len(), 3);
        assert!(!by_anchor("joinedonly").heading_path_ambiguous);
        assert!(by_anchor("emptypart").heading_path_ambiguous);
    }

    #[test]
    fn a_legacy_title_with_the_separator_is_flagged_when_the_heading_lines_disagree() {
        let stack = stack();
        // The real path is one title, `A > B`. The splitter wrote one heading line for it.
        put(
            &stack,
            "shared",
            &format!("{PAGE}:ab#00000001"),
            "# A > B\n\nSecond.",
            &[("heading_path", s("A > B"))],
        );
        put(
            &stack,
            "shared",
            &format!("{PAGE}:ab#00000002"),
            "First.",
            &[("heading_path", s("A > B"))],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        let section = &view.sections[0];
        assert!(section.heading_path_ambiguous);
        assert_eq!(section.unstripped, vec![Unstripped::LegacyMismatch]);
        // The chunk with the heading line is returned whole. The order still finds the bare chunk first.
        assert_eq!(section.text, "First.\n\n# A > B\n\nSecond.");
    }

    #[test]
    fn a_section_id_reads_that_section_and_an_anchor_overrides() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:two"), 1, 0, "Two.", 5);

        let by_id = get(&stack, &format!("{PAGE}:two"), None, None).unwrap();
        assert_eq!(anchors(&by_id), vec!["two"]);
        assert_eq!(by_id.section_count, 2);

        let by_anchor = get(&stack, &format!("{PAGE}:two"), Some("one"), None).unwrap();
        assert_eq!(anchors(&by_anchor), vec!["one"]);

        let missing = get(&stack, PAGE, Some("nope"), None).unwrap_err();
        assert!(matches!(missing, PageError::NotFound(_)), "{missing:?}");

        let bad = get(&stack, "fact:abc", None, None).unwrap_err();
        assert!(matches!(bad, PageError::InvalidTarget(_)), "{bad:?}");

        let unknown_page = get(&stack, "ingest:doc:docs:none.md", None, None).unwrap_err();
        assert!(matches!(unknown_page, PageError::NotFound(_)), "{unknown_page:?}");
    }

    #[test]
    fn the_most_authoritative_layer_wins_and_the_holders_are_named() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "Shared one.", 5);
        put_md(&stack, "team", &format!("{PAGE}:one"), 0, 0, "Team one.", 5);
        put_md(&stack, "team", &format!("{PAGE}:two"), 1, 0, "Team two.", 5);
        // A retired section does not make alice a holder.
        put_md(&stack, "alice", &format!("{PAGE}:old"), 0, 0, "Old.", 5);
        stack
            .get_layer("alice")
            .unwrap()
            .execute_query("MATCH (n:Memory) SET n.retired_at = 1")
            .unwrap();

        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.chosen_layer, "shared");
        assert_eq!(view.chosen_by, ChosenBy::Priority);
        assert_eq!(view.sections[0].text, "Shared one.");
        assert_eq!(
            view.holders,
            vec![
                Holder {
                    layer: "shared".into(),
                    live_sections: 1,
                    version: None,
                    writable: false,
                },
                Holder {
                    layer: "team".into(),
                    live_sections: 2,
                    version: None,
                    writable: false,
                },
            ]
        );
        assert_eq!(view.version, None, "an ingested page has no version token");
        assert_eq!(view.frontmatter, None);
    }

    #[test]
    fn holders_mark_the_writable_layer_and_an_agent_page_carries_a_token_per_layer() {
        let stack = stack();
        let page = "wiki:page:notes";
        put_md(&stack, "shared", &format!("{page}:one"), 0, 0, "Shared one.", 5);
        put_md(&stack, "alice", &format!("{page}:one"), 0, 0, "Alice one.", 5);
        put_md(&stack, "alice", &format!("{page}:two"), 1, 0, "Alice two.", 5);
        put_md(&stack, "alice", &format!("{PAGE}:ingested"), 0, 0, "Ingested.", 5);
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: Some("alice"),
        };

        let view = page_get(&ctx, page, None, None).unwrap();
        assert_eq!(view.chosen_layer, "shared");
        let marks: Vec<(&str, bool)> = view.holders.iter().map(|h| (h.layer.as_str(), h.writable)).collect();
        assert_eq!(marks, vec![("shared", false), ("alice", true)]);
        let shared = view.holders[0].version.clone().expect("a token for the shared copy");
        let alice = view.holders[1].version.clone().expect("a token for the writable copy");
        assert!(shared.starts_with("v1:") && alice.starts_with("v1:") && shared != alice);
        assert_eq!(view.version, Some(shared), "the page carries the chosen layer's token");
        assert_eq!(view.frontmatter, None, "no frontmatter was stored");

        // Naming the writable layer reads the draft, with its own token.
        let draft = page_get(&ctx, page, None, Some("alice")).unwrap();
        assert_eq!(draft.version, Some(alice.clone()));
        assert_eq!(draft.section_count, 2);

        // The listing carries the same marks and tokens.
        let listing = page_list(&ctx, None, None, None, None).unwrap();
        let row = listing.pages.iter().find(|p| p.page_key == page).unwrap();
        assert_eq!(row.holders[1].version, Some(alice));
        assert!(row.holders[1].writable && !row.holders[0].writable);

        // An ingested page has no token, though the writable layer holds it.
        let ingested = page_get(&ctx, PAGE, None, None).unwrap();
        assert_eq!(ingested.version, None);
        assert!(ingested.holders[0].writable && ingested.holders[0].version.is_none());
    }

    #[test]
    fn the_holding_of_a_page_names_the_default_layer_and_every_holder() {
        let stack = stack();
        let page = "wiki:page:notes";
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: Some("alice"),
        };

        let none = page_holding(&ctx, page).unwrap();
        assert_eq!((none.chosen, none.holders), (None, Vec::new()));

        put_md(&stack, "alice", &format!("{page}:one"), 0, 0, "Alice one.", 5);
        put_md(&stack, "alice", &format!("{page}:two"), 1, 0, "Alice two.", 5);
        let own = page_holding(&ctx, page).unwrap();
        assert_eq!(own.chosen, Some(("alice".to_owned(), ChosenBy::Priority)));

        put_md(&stack, "team", &format!("{page}:one"), 0, 0, "Team one.", 5);
        // A page whose slug extends this one is not this page.
        put_md(&stack, "shared", "wiki:page:notes-more:one", 0, 0, "Other.", 5);
        let shadowed = page_holding(&ctx, page).unwrap();
        assert_eq!(shadowed.chosen, Some(("team".to_owned(), ChosenBy::Priority)));
        let held: Vec<(&str, usize, bool)> = shadowed
            .holders
            .iter()
            .map(|h| (h.layer.as_str(), h.live_sections, h.writable))
            .collect();
        assert_eq!(held, vec![("team", 1, false), ("alice", 2, true)]);
        assert!(shadowed.holders.iter().all(|h| h.version.is_some()));
    }

    #[test]
    fn sibling_layers_of_equal_priority_break_ties_by_layer_id() {
        let mut stack = LayerStack::in_memory_audited();
        for name in ["zeta", "beta"] {
            stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
                LayerId::new(name).unwrap(),
                Priority::new(3),
            )));
        }
        put_md(&stack, "zeta", &format!("{PAGE}:one"), 0, 0, "Zeta.", 5);
        put_md(&stack, "beta", &format!("{PAGE}:one"), 0, 0, "Beta.", 5);
        let visible = vec!["zeta".to_owned(), "beta".to_owned()];
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: None,
        };
        let view = page_get(&ctx, PAGE, None, None).unwrap();
        assert_eq!(view.chosen_layer, "beta");
    }

    #[test]
    fn a_decree_version_beats_a_more_authoritative_plain_one() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "Shared one.", 5);
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "[Document: guide.md]\n\nTeam one.",
            &[
                ("source_file", s("guide.md")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("22")),
                ("_decree_strength", s("advisory")),
            ],
        );
        // A binding decree in a less authoritative layer does not outrank team's advisory one.
        put(
            &stack,
            "alice",
            &format!("{PAGE}:two"),
            "Alice two.",
            &[("_decree_strength", s("binding"))],
        );

        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.chosen_layer, "team");
        assert_eq!(view.chosen_by, ChosenBy::Decree);
        assert_eq!(view.sections[0].text, "Team one.");
        assert_eq!(
            view.hidden_decrees,
            vec![HiddenDecree {
                layer: "alice".into(),
                strength: DecreeStrength::Binding,
                canonical_id: format!("{PAGE}:two"),
            }]
        );
        assert_eq!(view.holders.len(), 3);
    }

    #[test]
    fn the_decree_report_lists_hidden_binding_decrees_first_and_agrees_with_the_page_read() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "Shared one.", 5);
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Team one.",
            &[("_decree_strength", s("advisory"))],
        );
        put(
            &stack,
            "alice",
            &format!("{PAGE}:two"),
            "Alice two.",
            &[("_decree_strength", s("binding"))],
        );
        put(
            &stack,
            "shared",
            "page:x",
            "Node.",
            &[("_decree_strength", s("binding"))],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:only-one-segment",
            "Orphan id.",
            &[("_decree_strength", s("advisory"))],
        );
        put(
            &stack,
            "shared",
            "notes:plain",
            "Plain.",
            &[("_decree_strength", s("binding"))],
        );
        let everywhere = vec!["alice".to_owned(), "shared".to_owned(), "team".to_owned()];

        let report = legacy_page_decrees(&stack, &everywhere).unwrap();

        let rows: Vec<(&str, &str, &str, DecreeVisibility)> = report
            .iter()
            .map(|d| {
                (
                    d.layer.as_str(),
                    d.canonical_id.as_str(),
                    d.strength.as_str(),
                    d.visibility,
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    "alice",
                    "ingest:doc:docs:guide.md:two",
                    "binding",
                    DecreeVisibility::Hidden
                ),
                ("shared", "page:x", "binding", DecreeVisibility::NoPage),
                (
                    "shared",
                    "ingest:doc:only-one-segment",
                    "advisory",
                    DecreeVisibility::NoPage
                ),
                (
                    "team",
                    "ingest:doc:docs:guide.md:one",
                    "advisory",
                    DecreeVisibility::Shown
                ),
            ]
        );
        assert_eq!(report[0].page_key.as_deref(), Some(PAGE));
        assert_eq!(
            report[0].remedy(),
            "elastane memory clear-decree 'ingest:doc:docs:guide.md:two' --layer alice"
        );

        // The report hides the same decree the page read hides.
        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.chosen_layer, "team");
        assert_eq!(view.hidden_decrees[0].canonical_id, report[0].canonical_id);

        // Narrowing the report to one layer keeps the choice made across all of them.
        let team_only = legacy_page_decrees(&stack, &["team".to_owned()]).unwrap();
        assert_eq!(team_only.len(), 1);
        assert_eq!(team_only[0].visibility, DecreeVisibility::Shown);
        let alice_only = legacy_page_decrees(&stack, &["alice".to_owned()]).unwrap();
        assert_eq!(alice_only[0].visibility, DecreeVisibility::Hidden);

        assert!(legacy_page_decrees(&stack, &[]).unwrap().is_empty());
    }

    #[test]
    fn the_decree_report_names_a_page_whose_version_cannot_be_decided() {
        let stack = stack();
        put(
            &stack,
            "shared",
            &format!("{PAGE}:one"),
            "One.",
            &[("_decree_strength", s("mandatory"))],
        );

        let report = legacy_page_decrees(&stack, &["shared".to_owned()]).unwrap();

        assert_eq!(report.len(), 1);
        assert_eq!(report[0].visibility, DecreeVisibility::Undecidable);
        assert_eq!(report[0].strength, "malformed");
        assert!(
            report[0].reason.as_deref().unwrap().contains("bad decree"),
            "{:?}",
            report[0].reason
        );
    }

    #[test]
    fn live_chunk_ids_cover_one_page_and_skip_retired_chunks() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:two#a1b2c3d4"), 1, 0, "Two.", 5);
        put_md(
            &stack,
            "shared",
            "ingest:doc:docs:guide.md.bak:one",
            0,
            0,
            "Neighbor.",
            5,
        );
        put_md(&stack, "shared", &format!("{PAGE}:gone"), 2, 0, "Gone.", 5);
        stack
            .get_layer("shared")
            .unwrap()
            .remove_node(&format!("{PAGE}:gone"))
            .unwrap();

        let ids = live_chunk_ids(stack.get_layer("shared").unwrap(), PAGE).unwrap();

        assert_eq!(ids, vec![format!("{PAGE}:one"), format!("{PAGE}:two#a1b2c3d4")]);
    }

    #[test]
    fn an_explicit_layer_wins_and_flags_the_decrees_it_hides() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "Shared one.", 5);
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Team one.",
            &[("_decree_strength", s("binding"))],
        );

        let view = get(&stack, PAGE, None, Some("shared")).unwrap();
        assert_eq!(view.chosen_layer, "shared");
        assert_eq!(view.chosen_by, ChosenBy::Explicit);
        assert_eq!(view.hidden_decrees.len(), 1);
        assert_eq!(view.hidden_decrees[0].layer, "team");
        assert_eq!(view.hidden_decrees[0].strength, DecreeStrength::Binding);
    }

    #[test]
    fn an_unknown_layer_is_refused_by_name_and_a_visible_one_that_lacks_the_page_is_not_found() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);

        let unknown = get(&stack, PAGE, None, Some("nowhere")).unwrap_err();
        assert_eq!(
            unknown,
            PageError::Refused(CopyRefusal::UnknownLayer {
                layer: "nowhere".into()
            })
        );
        assert_eq!(unknown.message(), "layer `nowhere` is not a visible layer");

        let absent = get(&stack, PAGE, None, Some("team")).unwrap_err();
        assert!(
            matches!(&absent, PageError::NotFound(m) if m.contains("held by: `shared`")),
            "{absent:?}"
        );

        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: None,
        };
        let listing = page_list(&ctx, Some("nowhere"), None, None, None).unwrap_err();
        assert!(matches!(listing, PageError::Refused(_)));
    }

    #[test]
    fn unparseable_document_ids_are_counted_not_grouped() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put(&stack, "shared", "ingest:doc:one-segment", "x", &[]);
        put(&stack, "team", "ingest:doc:docs:no-anchor", "x", &[]);
        // Other namespaces form no page and are not counted.
        put(&stack, "shared", "ingest:commit:repo:abc", "x", &[]);
        put(&stack, "shared", "fact:abc", "x", &[]);

        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.unparseable_ids, 2);
        assert_eq!(list(&stack, None, None, None).unparseable_ids, 2);
        assert_eq!(list(&stack, None, None, None).pages.len(), 1);
    }

    #[test]
    fn source_properties_never_form_a_key() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        // A note with a UUID ID claims the page through its source properties. It joins nothing.
        put(
            &stack,
            "alice",
            "5f0e0f6c-0000-0000-0000-000000000000",
            "Spoof.",
            &[
                ("source_directory", s("docs")),
                ("source_file", s("guide.md")),
                ("section_anchor", s("one")),
            ],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.holders.len(), 1);
        assert_eq!(view.chosen_layer, "shared");
    }

    #[test]
    fn wiki_pages_group_by_their_slug() {
        let stack = stack();
        put(
            &stack,
            "team",
            "wiki:page:onboarding:intro",
            "Welcome.",
            &[
                ("ordinal", s("0")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("0")),
            ],
        );
        put(
            &stack,
            "team",
            "wiki:page:onboarding:setup",
            "Install.",
            &[
                ("ordinal", s("1")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s("0")),
            ],
        );
        let view = get(&stack, "wiki:page:onboarding", None, None).unwrap();
        assert_eq!(view.page_key, "wiki:page:onboarding");
        assert_eq!(anchors(&view), vec!["intro", "setup"]);
        assert_eq!(view.sections[1].text, "Install.");
    }

    // ── page_list ───────────────────────────────────────────────────

    #[test]
    fn listing_sorts_by_key_bytes_and_pages_by_cursor() {
        let stack = stack();
        for name in ["b.md", "a.md", "c.md", "B.md"] {
            put_md(&stack, "shared", &format!("ingest:doc:docs:{name}:one"), 0, 0, "x", 5);
        }
        let first = list(&stack, None, None, Some(3));
        let keys: Vec<&str> = first.pages.iter().map(|p| p.page_key.as_str()).collect();
        // Uppercase sorts before lowercase in UTF-8 byte order.
        assert_eq!(
            keys,
            vec!["ingest:doc:docs:B.md", "ingest:doc:docs:a.md", "ingest:doc:docs:b.md"]
        );
        assert_eq!(first.next_after.as_deref(), Some("ingest:doc:docs:b.md"));

        let second = list(&stack, None, first.next_after.as_deref(), Some(3));
        assert_eq!(second.pages.len(), 1);
        assert_eq!(second.pages[0].page_key, "ingest:doc:docs:c.md");
        assert_eq!(second.next_after, None);
    }

    #[test]
    fn listing_rows_carry_the_chosen_layer_holders_and_counts() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 100);
        put_md(&stack, "shared", &format!("{PAGE}:two"), 1, 0, "Two.", 10);
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Team.",
            &[("_decree_strength", s("binding"))],
        );

        let rows = list(&stack, None, None, None).pages;
        assert_eq!(rows.len(), 1);
        // Team's decree version wins, and it hides nothing. Shared's version holds no decree.
        assert_eq!(rows[0].chosen_layer, "team");
        assert_eq!(rows[0].chosen_by, ChosenBy::Decree);
        assert_eq!(rows[0].section_count, 1);
        assert_eq!(rows[0].hidden_decree_count, 0);
        assert_eq!(rows[0].holders.len(), 2);

        // Read from shared, the same page shows its stale section and the decree it hides.
        let rows = list(&stack, Some("shared"), None, None).pages;
        assert_eq!(rows[0].chosen_layer, "shared");
        assert_eq!(rows[0].section_count, 2);
        assert_eq!(rows[0].probably_stale_count, 1);
        assert_eq!(rows[0].hidden_decree_count, 1);
        assert_eq!(rows[0].title.as_deref(), Some("Guide"));

        // A layer that holds nothing lists nothing.
        assert!(list(&stack, Some("alice"), None, None).pages.is_empty());
    }

    // ── Search filter ───────────────────────────────────────────────

    #[test]
    fn the_filter_keeps_the_chosen_layer_and_what_it_cannot_see() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "team", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        let filter = PageVersionFilter::new(&stack);
        assert!(filter.keeps("shared", PAGE).unwrap());
        assert!(!filter.keeps("team", PAGE).unwrap());
        assert!(filter.keeps("team", "ingest:doc:docs:unseen.md").unwrap());
    }

    #[test]
    fn an_unusable_offset_never_falls_back_to_the_legacy_strip_even_with_no_index() {
        let stack = stack();
        // The body would pass the legacy strip, so a fall back would hide the problem.
        let body = "[Document: guide.md]\n\nRaw.";
        for (anchor, offset, cause) in [
            ("sentinel", "-1", Unstripped::UnknownOffset),
            ("negative", "-5", Unstripped::OffsetOutOfRange),
            ("garbage", "abc", Unstripped::OffsetOutOfRange),
        ] {
            put(
                &stack,
                "shared",
                &format!("{PAGE}:{anchor}"),
                body,
                &[("source_file", s("guide.md")), ("body_offset", s(offset))],
            );
            let view = get(&stack, PAGE, Some(anchor), None).unwrap();
            assert_eq!(view.sections[0].unstripped, vec![cause], "{anchor}");
            assert_eq!(view.sections[0].text, body, "{anchor}");
        }
        // A valid offset with no index is the one case that reads as legacy.
        put(
            &stack,
            "shared",
            &format!("{PAGE}:valid"),
            body,
            &[("source_file", s("guide.md")), ("body_offset", s("22"))],
        );
        let view = get(&stack, PAGE, Some("valid"), None).unwrap();
        assert!(view.sections[0].unstripped.is_empty());
        assert_eq!(view.sections[0].text, "Raw.");
    }

    #[test]
    fn a_malformed_decree_fails_only_its_own_page() {
        let stack = stack();
        let bad = "ingest:doc:docs:bad.md";
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "Fine.", 5);
        put_md(&stack, "team", &format!("{PAGE}:one"), 0, 0, "Fine too.", 5);
        put(
            &stack,
            "shared",
            &format!("{bad}:one"),
            "Bad.",
            &[("_decree_strength", s("mandatory"))],
        );

        // The filter still decides the good page, and fails the bad one by name.
        let filter = PageVersionFilter::new(&stack);
        assert!(filter.keeps("shared", PAGE).unwrap());
        assert!(!filter.keeps("team", PAGE).unwrap());
        let err = filter.keeps("shared", bad).unwrap_err().to_string();
        assert!(err.contains("bad decree") && err.contains("mandatory"), "{err}");

        // Page reads stay loud for the bad page and work for the good one.
        let err = get(&stack, bad, None, None).unwrap_err();
        assert!(
            matches!(&err, PageError::Storage(m) if m.contains("mandatory")),
            "{err:?}"
        );
        assert!(get(&stack, PAGE, None, None).is_ok());
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: None,
        };
        // The listing names the bad page and keeps the good one.
        let listing = page_list(&ctx, None, None, None, None).unwrap();
        assert_eq!(listing.pages.len(), 1);
        assert_eq!(listing.undecidable.len(), 1);
        assert_eq!(listing.undecidable[0].page_key, bad);
        assert!(listing.undecidable[0].reason.contains("mandatory"));
        let past = page_list(&ctx, None, None, Some(bad), None).unwrap();
        assert!(past.undecidable.is_empty(), "the cursor starts past the bad page");
    }

    #[test]
    fn an_undecidable_page_right_after_the_limit_does_not_fail_the_listing() {
        let stack = stack();
        put_md(&stack, "shared", "ingest:doc:docs:a.md:one", 0, 0, "A.", 5);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            "Bad.",
            &[("_decree_strength", s("mandatory"))],
        );
        let first = list(&stack, None, None, Some(1));
        let keys: Vec<&str> = first.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:a.md"]);
        assert_eq!(first.next_after, None);
        let bad: Vec<&str> = first.undecidable.iter().map(|u| u.page_key.as_str()).collect();
        assert_eq!(bad, vec!["ingest:doc:docs:b.md"]);
    }

    #[test]
    fn an_undecidable_page_inside_the_range_is_named_once_and_the_cursor_passes_it() {
        let stack = stack();
        put_md(&stack, "shared", "ingest:doc:docs:a.md:one", 0, 0, "A.", 5);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            "Bad.",
            &[("_decree_strength", s("mandatory"))],
        );
        put_md(&stack, "shared", "ingest:doc:docs:c.md:one", 0, 0, "C.", 5);
        put_md(&stack, "shared", "ingest:doc:docs:d.md:one", 0, 0, "D.", 5);

        let first = list(&stack, None, None, Some(2));
        let keys: Vec<&str> = first.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:a.md", "ingest:doc:docs:c.md"]);
        assert_eq!(first.undecidable.len(), 1);
        assert_eq!(first.next_after.as_deref(), Some("ingest:doc:docs:c.md"));

        let second = list(&stack, None, first.next_after.as_deref(), Some(2));
        let keys: Vec<&str> = second.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:d.md"]);
        assert!(second.undecidable.is_empty());
    }

    #[test]
    fn the_filter_follows_the_decree_version() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Team.",
            &[("_decree_strength", s("advisory"))],
        );
        let filter = PageVersionFilter::new(&stack);
        assert!(!filter.keeps("shared", PAGE).unwrap());
        assert!(filter.keeps("team", PAGE).unwrap());
    }

    // ── Citations ───────────────────────────────────────────────────

    const CITER: &str = "ingest:doc:docs:citer.md";

    fn cite_entry(target: &str, anchor: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "cite",
            "syntax": "md",
            "target": target,
            "raw": format!("[x](elastane:{target}:{anchor})"),
            "fragment": anchor,
        })
    }

    /// Writes the citing section into `shared`, with `entries` as its stored `cites`.
    fn put_citing(stack: &LayerStack, entries: Vec<serde_json::Value>) {
        let header = "[Document: citer.md]\n\n";
        put(
            stack,
            "shared",
            &format!("{CITER}:s"),
            &format!("{header}Cites."),
            &[
                ("source_file", s("citer.md")),
                ("ordinal", s("0")),
                ("sub_chunk_index", s("0")),
                ("body_offset", s(&header.len().to_string())),
                ("last_ingested_at", Value::Int64(5)),
                (
                    "cites",
                    elastane_core::json_to_grafeo(serde_json::Value::Array(entries)),
                ),
            ],
        );
    }

    fn citations(stack: &LayerStack) -> Vec<Citation> {
        get(stack, CITER, None, None).unwrap().sections[0].citations.clone()
    }

    fn retire(stack: &LayerStack, layer: &str, cid: &str) {
        assert!(stack.get_layer(layer).unwrap().remove_node(cid).unwrap());
    }

    #[test]
    fn a_citation_resolves_through_the_chosen_copy_and_a_link_resolves_beside_it() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        let link = serde_json::json!({
            "kind": "link", "syntax": "md", "target": PAGE, "raw": "[y](guide.md)", "fragment": null,
        });
        put_citing(
            &stack,
            vec![
                cite_entry(PAGE, "one"),
                cite_entry(PAGE, "nope"),
                cite_entry("ingest:doc:docs:none.md", "x"),
                link,
            ],
        );
        let found = citations(&stack);
        let statuses: Vec<_> = found.iter().map(|c| c.status).collect();
        assert_eq!(
            statuses,
            vec![
                CitationStatus::Resolved,
                CitationStatus::Missing,
                CitationStatus::Missing,
                CitationStatus::Resolved,
            ]
        );
        assert_eq!(found[0].layer.as_deref(), Some("shared"));
        assert!(!found[0].probably_stale);
        assert_eq!(found[0].fragment.as_deref(), Some("one"));
        assert_eq!(found[0].match_kind, Some(MatchKind::Exact));
        // The link names the page, and not a section.
        assert_eq!(found[3].kind, crate::page_links::LinkKind::Link);
        assert_eq!(found[3].page.as_deref(), Some(PAGE));
        assert_eq!(found[3].section, None);
    }

    #[test]
    fn a_section_only_a_shadowed_copy_holds_is_not_resolved() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "team", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "team", &format!("{PAGE}:two"), 1, 0, "Two.", 5);
        put_md(&stack, "team", &format!("{PAGE}:gone"), 2, 0, "Gone.", 5);
        retire(&stack, "team", &format!("{PAGE}:gone"));
        put_citing(&stack, vec![cite_entry(PAGE, "two"), cite_entry(PAGE, "gone")]);
        // Shared wins the page, and it holds neither section. Team's copy is shadowed as a unit.
        let statuses: Vec<_> = citations(&stack).iter().map(|c| c.status).collect();
        assert_eq!(statuses, vec![CitationStatus::Missing, CitationStatus::Missing]);
    }

    #[test]
    fn a_resolved_citation_carries_the_probably_stale_flag() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:kept"), 0, 0, "Kept.", 100);
        put_md(&stack, "shared", &format!("{PAGE}:old"), 1, 0, "Old.", 40);
        put_citing(&stack, vec![cite_entry(PAGE, "kept"), cite_entry(PAGE, "old")]);
        let found = citations(&stack);
        assert!(!found[0].probably_stale);
        assert_eq!(found[1].status, CitationStatus::Resolved);
        assert!(found[1].probably_stale);
    }

    #[test]
    fn a_retired_section_reports_no_successor_when_the_walk_finds_none() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:one"), 0, 0, "One.", 5);
        put_md(&stack, "shared", &format!("{PAGE}:gone"), 1, 0, "Gone.", 5);
        retire(&stack, "shared", &format!("{PAGE}:gone"));
        put_citing(&stack, vec![cite_entry(PAGE, "gone")]);
        let found = citations(&stack);
        assert_eq!(found[0].status, CitationStatus::Retired);
        assert_eq!(found[0].layer.as_deref(), Some("shared"));
        assert_eq!(found[0].successor, None);
    }

    #[test]
    fn a_retired_section_names_its_live_successor_through_a_retired_copy() {
        let stack = stack();
        let layer = stack.get_layer("shared").unwrap();
        let (old, mid, new) = (format!("{PAGE}:old"), format!("{PAGE}:mid"), format!("{PAGE}:new"));
        for (n, cid) in [&old, &mid, &new].into_iter().enumerate() {
            put_md(&stack, "shared", cid, n as u64, 0, "Text.", 5);
        }
        // The successor of `old` is `mid`, which a later edit left with a retired copy and a live one.
        layer.insert_edge(&mid, &old, "SUPERSEDES", HashMap::new()).unwrap();
        layer.insert_edge(&new, &mid, "SUPERSEDES", HashMap::new()).unwrap();
        retire(&stack, "shared", &old);
        retire(&stack, "shared", &mid);
        put_md(&stack, "shared", &mid, 1, 0, "Text again.", 6);
        put_citing(&stack, vec![cite_entry(PAGE, "old")]);
        let found = citations(&stack);
        assert_eq!(found[0].status, CitationStatus::Retired);
        assert_eq!(found[0].successor.as_deref(), Some(mid.as_str()));
        assert_eq!(found[0].note, None);
    }

    #[test]
    fn a_retired_section_with_several_live_successors_says_so() {
        let stack = stack();
        let layer = stack.get_layer("shared").unwrap();
        let (old, first, second) = (format!("{PAGE}:old"), format!("{PAGE}:first"), format!("{PAGE}:second"));
        for (n, cid) in [&old, &first, &second].into_iter().enumerate() {
            put_md(&stack, "shared", cid, n as u64, 0, "Text.", 5);
        }
        layer.insert_edge(&second, &old, "SUPERSEDES", HashMap::new()).unwrap();
        layer.insert_edge(&first, &old, "SUPERSEDES", HashMap::new()).unwrap();
        retire(&stack, "shared", &old);
        put_citing(&stack, vec![cite_entry(PAGE, "old")]);
        let found = citations(&stack);
        assert_eq!(found[0].status, CitationStatus::Retired);
        assert_eq!(found[0].successor.as_deref(), Some(first.as_str()));
        let note = found[0].note.as_deref().unwrap();
        assert!(note.contains("2 live successors"), "{note}");
    }

    #[test]
    fn a_page_that_is_gone_from_every_layer_reports_its_retired_section() {
        let stack = stack();
        put_md(&stack, "team", &format!("{PAGE}:only"), 0, 0, "Only.", 5);
        retire(&stack, "team", &format!("{PAGE}:only"));
        put_citing(&stack, vec![cite_entry(PAGE, "only")]);
        let found = citations(&stack);
        assert_eq!(found[0].status, CitationStatus::Retired);
        assert_eq!(found[0].layer.as_deref(), Some("team"));
    }

    #[test]
    fn a_citation_of_a_page_with_a_malformed_decree_is_unchecked() {
        let stack = stack();
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Bad.",
            &[("_decree_strength", s("mandatory"))],
        );
        put_citing(&stack, vec![cite_entry(PAGE, "one")]);
        let found = citations(&stack);
        assert_eq!(found[0].status, CitationStatus::Unchecked);
        assert!(found[0].note.as_deref().unwrap().contains("malformed decree"));
    }

    #[test]
    fn an_entry_with_no_address_is_missing_and_an_exact_repeat_is_listed_once() {
        let stack = stack();
        let blank = serde_json::json!({
            "kind": "cite", "syntax": "md", "target": null, "raw": "[x](elastane:nowhere)", "fragment": null,
        });
        let mut reworded = cite_entry(PAGE, "x");
        reworded["raw"] = serde_json::json!("[again](elastane:ingest:doc:docs:guide.md:x)");
        put_citing(
            &stack,
            vec![blank, cite_entry(PAGE, "x"), cite_entry(PAGE, "x"), reworded],
        );
        let found = citations(&stack);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].status, CitationStatus::Missing);
        assert!(found[0].note.is_some());
        // The same address under another wording resolves alike.
        assert_eq!((found[1].status, &found[1].layer), (found[2].status, &found[2].layer));
    }

    #[test]
    fn citations_past_the_bound_come_back_unchecked() {
        let stack = stack();
        put_md(&stack, "shared", &format!("{PAGE}:a0"), 0, 0, "Text.", 5);
        let entries = (0..=CITATION_RESOLVE_LIMIT)
            .map(|n| cite_entry(PAGE, &format!("a{n}")))
            .collect();
        put_citing(&stack, entries);
        let found = citations(&stack);
        assert_eq!(found.len(), CITATION_RESOLVE_LIMIT + 1);
        assert_eq!(found[0].status, CitationStatus::Resolved);
        let unchecked: Vec<_> = found.iter().filter(|c| c.status == CitationStatus::Unchecked).collect();
        assert_eq!(unchecked.len(), 1);
        assert_eq!(found.last().unwrap().status, CitationStatus::Unchecked);
    }

    #[test]
    fn a_section_with_far_more_citations_than_the_bound_lists_one_summary_for_the_rest() {
        let stack = stack();
        let total = CITATION_RESOLVE_LIMIT * 3;
        let entries = (0..total).map(|n| cite_entry(PAGE, &format!("a{n}"))).collect();
        put_citing(&stack, entries);
        let found = citations(&stack);
        assert_eq!(found.len(), CITATION_RESOLVE_LIMIT + 1);
        assert!(
            found[..CITATION_RESOLVE_LIMIT]
                .iter()
                .all(|c| c.status == CitationStatus::Missing)
        );
        let summary = found.last().unwrap();
        assert_eq!(summary.status, CitationStatus::Unchecked);
        assert_eq!((&summary.target, &summary.fragment), (&None, &None));
        let note = summary.note.as_deref().unwrap();
        assert!(
            note.starts_with(&format!("{} more citations", total - CITATION_RESOLVE_LIMIT)),
            "{note}"
        );
    }

    // ── Catalog ─────────────────────────────────────────────────────

    /// A markdown chunk like [`put_md`], with `extra` properties that override or add to its own.
    #[allow(clippy::too_many_arguments)]
    fn put_with(
        stack: &LayerStack,
        layer: &str,
        cid: &str,
        ordinal: u64,
        index: u64,
        raw: &str,
        at: i64,
        extra: &[(&str, Value)],
    ) {
        let header = "[Document: guide.md]\n\n";
        let mut props = vec![
            ("source_file", s("guide.md")),
            ("ordinal", s(&ordinal.to_string())),
            ("sub_chunk_index", s(&index.to_string())),
            ("body_offset", s(&header.len().to_string())),
            ("last_ingested_at", Value::Int64(at)),
            ("title", s("Guide")),
        ];
        props.extend(extra.iter().cloned());
        put(stack, layer, cid, &format!("{header}{raw}"), &props);
    }

    fn json_list(items: serde_json::Value) -> Value {
        elastane_core::json_to_grafeo(items)
    }

    /// A second stack, for a test that already holds a local named `stack`.
    fn new_stack() -> LayerStack {
        stack()
    }

    fn list_in(
        stack: &LayerStack,
        namespace: Option<&str>,
        after: Option<&str>,
        limit: Option<usize>,
    ) -> Result<PageListing, PageError> {
        let visible = visible();
        let ctx = PageContext {
            actor: "tester",
            stack,
            visible: &visible,
            writable_layer: None,
        };
        page_list(&ctx, None, namespace, after, limit)
    }

    fn only_summary(stack: &LayerStack) -> Option<Summary> {
        let listing = list(stack, None, None, None);
        assert_eq!(listing.pages.len(), 1);
        listing.pages[0].summary.clone()
    }

    #[test]
    fn the_title_skips_a_probably_stale_section_unless_every_section_is_flagged() {
        let stack = stack();
        // The old section sits at the lowest ordinal and carries an older stamp.
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:old"),
            0,
            0,
            "Old.",
            40,
            &[("title", s("Stale"))],
        );
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:new"),
            1,
            0,
            "New.",
            100,
            &[("title", s("Fresh"))],
        );
        let view = get(&stack, PAGE, None, None).unwrap();
        assert_eq!(view.title.as_deref(), Some("Fresh"));
        assert_eq!(list(&stack, None, None, None).pages[0].title.as_deref(), Some("Fresh"));

        // Every section flagged: two chunks of each claim one index. The lowest ordinal supplies the title.
        let flagged = new_stack();
        for (anchor, ordinal, title) in [("a", 0, "First"), ("b", 1, "Second")] {
            for hash in 1..=2 {
                let cid = format!("{PAGE}:{anchor}#0000000{hash}");
                put_with(&flagged, "shared", &cid, ordinal, 0, "Text.", 5, &[("title", s(title))]);
            }
        }
        let view = get(&flagged, PAGE, None, None).unwrap();
        assert_eq!(view.probably_stale_count, 2);
        assert_eq!(view.title.as_deref(), Some("First"));
    }

    #[test]
    fn a_summary_comes_from_frontmatter_summary_before_description_or_any_paragraph() {
        let stack = stack();
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "A paragraph.",
            5,
            &[
                ("frontmatter.summary", s("  The   author's\nline. ")),
                ("frontmatter.description", s("Ignored.")),
            ],
        );
        let summary = only_summary(&stack).unwrap();
        assert_eq!(summary.text, "The author's line.");
        assert_eq!(summary.source, SummarySource::FrontmatterSummary);
    }

    #[test]
    fn a_summary_falls_back_to_description_when_summary_is_absent_or_not_a_string() {
        let stack = stack();
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "A paragraph.",
            5,
            &[
                ("frontmatter.summary", Value::Int64(2024)),
                ("frontmatter.description", s("Described.")),
            ],
        );
        let summary = only_summary(&stack).unwrap();
        assert_eq!(summary.text, "Described.");
        assert_eq!(summary.source, SummarySource::FrontmatterDescription);

        let list_valued = new_stack();
        put_with(
            &list_valued,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "The prose.",
            5,
            &[("frontmatter.summary", json_list(serde_json::json!(["a", "b"])))],
        );
        let summary = only_summary(&list_valued).unwrap();
        assert_eq!(
            (summary.text.as_str(), summary.source),
            ("The prose.", SummarySource::FirstParagraph)
        );
    }

    #[test]
    fn a_summary_falls_back_to_the_first_prose_paragraph_in_section_order() {
        let stack = stack();
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "- a list\n- of items",
            5,
            &[],
        );
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:b"),
            1,
            0,
            "```\ncode\n```\n\nThe first\nprose.\n\nMore.",
            5,
            &[],
        );
        let summary = only_summary(&stack).unwrap();
        assert_eq!(summary.text, "The first prose.");
        assert_eq!(summary.source, SummarySource::FirstParagraph);
    }

    #[test]
    fn a_page_with_no_frontmatter_line_and_no_prose_has_no_summary() {
        let stack = stack();
        put_with(&stack, "shared", &format!("{PAGE}:a"), 0, 0, "- only\n- a list", 5, &[]);
        assert_eq!(only_summary(&stack), None);
    }

    #[test]
    fn a_section_that_came_back_unstripped_does_not_supply_the_paragraph() {
        let stack = stack();
        // An offset of -1 marks a cut point that redaction made unknown, so the body comes back whole.
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "Text that would read as prose.",
            5,
            &[("body_offset", s("-1"))],
        );
        put_with(&stack, "shared", &format!("{PAGE}:b"), 1, 0, "The clean prose.", 5, &[]);
        assert_eq!(only_summary(&stack).unwrap().text, "The clean prose.");
    }

    #[test]
    fn the_paragraph_search_reads_at_most_the_fixed_number_of_sections() {
        let stack = stack();
        for n in 0..summary::SUMMARY_MAX_SECTIONS {
            put_with(&stack, "shared", &format!("{PAGE}:s{n}"), n as u64, 0, "- list", 5, &[]);
        }
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:late"),
            summary::SUMMARY_MAX_SECTIONS as u64,
            0,
            "Past the bound.",
            5,
            &[],
        );
        assert_eq!(only_summary(&stack), None);
    }

    #[test]
    fn a_stale_section_at_a_low_ordinal_does_not_supply_the_frontmatter_line() {
        let stack = stack();
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:old"),
            0,
            0,
            "Old.",
            40,
            &[("frontmatter.summary", s("Stale line."))],
        );
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:new"),
            1,
            0,
            "New.",
            100,
            &[("frontmatter.summary", s("Fresh line."))],
        );
        assert_eq!(only_summary(&stack).unwrap().text, "Fresh line.");
    }

    #[test]
    fn a_long_summary_is_cut_at_a_word_boundary() {
        let stack = stack();
        let long = "word ".repeat(100);
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:a"),
            0,
            0,
            "Text.",
            5,
            &[("frontmatter.summary", s(&long))],
        );
        let text = only_summary(&stack).unwrap().text;
        assert!(text.chars().count() <= summary::SUMMARY_MAX_CHARS, "{text}");
        assert!(text.ends_with("word"), "{text}");
    }

    #[test]
    fn a_wiki_page_summary_comes_from_its_typed_frontmatter() {
        let stack = stack();
        put(
            &stack,
            "shared",
            "wiki:page:notes:_root",
            "Body.",
            &[
                ("ordinal", s("0")),
                ("sub_chunk_index", s("0")),
                ("frontmatter.summary", s("A wiki line.")),
            ],
        );
        let listing = list_in(&stack, Some("wiki:page:"), None, None).unwrap();
        assert_eq!(listing.pages.len(), 1);
        assert_eq!(
            listing.pages[0].summary.as_ref().unwrap().source,
            SummarySource::FrontmatterSummary
        );
    }

    #[test]
    fn a_namespace_must_end_in_a_delimiter_and_matches_whole_segments() {
        let stack = stack();
        for key in [
            "ingest:doc:@repo/h/org/web:a.md",
            "ingest:doc:@repo/h/org/webapp:a.md",
            "ingest:doc:@repo/h/org/web2:a.md",
            "wiki:page:notes",
        ] {
            put_md(&stack, "shared", &format!("{key}:one"), 0, 0, "Text.", 5);
        }
        let keys = |namespace| {
            list_in(&stack, Some(namespace), None, None)
                .unwrap()
                .pages
                .into_iter()
                .map(|p| p.page_key)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys("ingest:doc:@repo/h/org/web:"),
            vec!["ingest:doc:@repo/h/org/web:a.md"]
        );
        assert_eq!(keys("wiki:page:"), vec!["wiki:page:notes"]);
        assert_eq!(keys("ingest:doc:").len(), 3);
        assert!(keys("nothing:").is_empty());

        let refused = list_in(&stack, Some("ingest:doc:@repo/h/org/web"), None, None).unwrap_err();
        let PageError::InvalidFilter(message) = &refused else {
            panic!("{refused:?}");
        };
        assert!(message.contains("must end in `:` or `/`"), "{message}");
        assert!(matches!(
            list_in(&stack, Some(""), None, None),
            Err(PageError::InvalidFilter(_))
        ));
    }

    #[test]
    fn a_namespace_composes_with_the_cursor_and_the_limit() {
        let stack = stack();
        for n in 0..5 {
            put_md(
                &stack,
                "shared",
                &format!("ingest:doc:docs:p{n}.md:one"),
                0,
                0,
                "Text.",
                5,
            );
        }
        put_md(&stack, "shared", "ingest:doc:zzz:z.md:one", 0, 0, "Text.", 5);
        let first = list_in(&stack, Some("ingest:doc:docs:"), None, Some(2)).unwrap();
        let keys: Vec<_> = first.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:p0.md", "ingest:doc:docs:p1.md"]);
        let cursor = first.next_after.unwrap();
        let second = list_in(&stack, Some("ingest:doc:docs:"), Some(&cursor), Some(10)).unwrap();
        assert_eq!(second.pages.len(), 3);
        assert_eq!(second.next_after, None, "the run ends at the prefix, not at the corpus");

        // A cursor below the prefix starts at the prefix. A cursor past it ends the run.
        let below = list_in(&stack, Some("ingest:doc:docs:"), Some("a"), None).unwrap();
        assert_eq!(below.pages.len(), 5);
        let past = list_in(&stack, Some("ingest:doc:docs:"), Some("ingest:doc:zzz:z.md"), None).unwrap();
        assert!(past.pages.is_empty() && past.next_after.is_none());
    }

    #[test]
    fn sections_without_a_cites_list_are_counted_per_row_and_per_read() {
        let stack = stack();
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:has"),
            0,
            0,
            "One.",
            5,
            &[("cites", json_list(serde_json::json!([])))],
        );
        put_with(&stack, "shared", &format!("{PAGE}:none"), 1, 0, "Two.", 5, &[]);
        put_with(
            &stack,
            "shared",
            &format!("{PAGE}:text"),
            2,
            0,
            "Three.",
            5,
            &[("cites", s("oops"))],
        );
        assert_eq!(list(&stack, None, None, None).pages[0].sections_without_cites, 2);
        assert_eq!(get(&stack, PAGE, None, None).unwrap().sections_without_cites, 2);
        assert_eq!(get(&stack, PAGE, Some("has"), None).unwrap().sections_without_cites, 0);
        assert_eq!(get(&stack, PAGE, Some("none"), None).unwrap().sections_without_cites, 1);
    }

    // ── Links ───────────────────────────────────────────────────────

    fn link(syntax: &str, target: Option<&str>, raw: &str, fragment: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "kind": "link", "syntax": syntax, "target": target, "raw": raw, "fragment": fragment,
        })
    }

    /// Writes one section that holds `entries` as its stored `cites`, in `shared`, under the citing page `page`.
    fn put_citer(stack: &LayerStack, page: &str, extra: &[(&str, Value)], entries: Vec<serde_json::Value>) {
        let mut props = vec![
            ("ordinal", s("0")),
            ("sub_chunk_index", s("0")),
            ("last_ingested_at", Value::Int64(5)),
            ("cites", json_list(serde_json::Value::Array(entries))),
        ];
        props.extend(extra.iter().cloned());
        // A test may write the citing section again with other entries. The old copy is retired first.
        let id = format!("{page}:s");
        let _ = stack.get_layer("shared").unwrap().remove_node(&id);
        put(stack, "shared", &id, "Links.", &props);
    }

    fn put_doc(stack: &LayerStack, layer: &str, page: &str, anchor: &str, ordinal: u64, extra: &[(&str, Value)]) {
        put_with(stack, layer, &format!("{page}:{anchor}"), ordinal, 0, "Text.", 5, extra);
    }

    /// The entries of the one section of the citing page, resolved.
    fn resolved_links(stack: &LayerStack, page: &str) -> Vec<Citation> {
        get(stack, page, None, None).unwrap().sections[0].citations.clone()
    }

    fn one_link(stack: &LayerStack, entry: serde_json::Value) -> Citation {
        put_citer(stack, CITER, &[], vec![entry]);
        resolved_links(stack, CITER).remove(0)
    }

    #[test]
    fn a_md_link_resolves_to_the_page_and_a_fragment_names_one_section() {
        let stack = stack();
        put_doc(&stack, "shared", PAGE, "setup", 0, &[]);
        put_doc(&stack, "shared", PAGE, "setup/install", 1, &[]);
        put_doc(&stack, "shared", PAGE, "other/setup", 2, &[]);
        let md = |fragment| link("md", Some(PAGE), "[g](guide.md)", fragment);

        let page = one_link(&stack, md(None));
        assert_eq!(page.status, CitationStatus::Resolved);
        assert_eq!(page.match_kind, Some(MatchKind::Exact));
        assert_eq!(page.page.as_deref(), Some(PAGE));
        assert_eq!((page.section, page.layer.as_deref()), (None, Some("shared")));

        // The fragment is the last heading only. It is slugged like an anchor, and percent escapes are decoded.
        for (fragment, section) in [("Install", Some("setup/install")), ("%49nstall", Some("setup/install"))] {
            let found = one_link(&stack, md(Some(fragment)));
            assert_eq!(found.status, CitationStatus::Resolved, "{fragment}");
            assert_eq!(found.section.as_deref(), section, "{fragment}");
            assert_eq!(found.note, None);
        }
        // Two anchors end in `setup`, and none ends in `nope`. The link names the page, and the note says why.
        let several = one_link(&stack, md(Some("Setup")));
        assert_eq!((several.status, several.section), (CitationStatus::Resolved, None));
        assert!(several.note.unwrap().contains("2 sections"));
        let none = one_link(&stack, md(Some("Nope")));
        assert_eq!((none.status, none.section), (CitationStatus::Resolved, None));
        assert!(none.note.unwrap().contains("no section"));
    }

    #[test]
    fn a_link_to_a_section_of_a_stale_chunk_carries_the_flag() {
        let stack = stack();
        put_with(&stack, "shared", &format!("{PAGE}:kept"), 0, 0, "Kept.", 100, &[]);
        put_with(&stack, "shared", &format!("{PAGE}:old"), 1, 0, "Old.", 40, &[]);
        let found = one_link(&stack, link("md", Some(PAGE), "[g](guide.md#old)", Some("old")));
        assert_eq!(found.section.as_deref(), Some("old"));
        assert!(found.probably_stale);
    }

    #[test]
    fn a_md_link_reaches_a_page_id_page_through_its_path_alias() {
        let stack = stack();
        let id_page = "ingest:doc:wiki:123";
        put_doc(
            &stack,
            "shared",
            id_page,
            "intro",
            0,
            &[("source_page_id", s("123")), ("path_alias", s(PAGE))],
        );
        let found = one_link(&stack, link("md", Some(PAGE), "[g](guide.md)", None));
        assert_eq!(found.status, CitationStatus::Resolved);
        assert_eq!(found.page.as_deref(), Some(id_page));
        assert_eq!(found.match_kind, Some(MatchKind::Exact));

        // Until the old page is retired, the key and the alias name two live pages. Nothing is picked.
        put_doc(&stack, "team", PAGE, "old", 0, &[]);
        let both = one_link(&stack, link("md", Some(PAGE), "[g](guide.md)", None));
        assert_eq!(both.status, CitationStatus::Ambiguous);
        assert_eq!(both.page, None);
        let named: Vec<_> = both
            .candidates
            .iter()
            .map(|c| (c.page_key.as_str(), c.layers.clone()))
            .collect();
        assert_eq!(
            named,
            vec![(PAGE, vec!["team".to_owned()]), (id_page, vec!["shared".to_owned()])]
        );
        assert!(both.note.unwrap().contains("2 pages"));
    }

    #[test]
    fn a_link_resolves_through_the_page_rule_not_the_citing_layer() {
        let stack = stack();
        put_doc(&stack, "shared", PAGE, "a", 0, &[]);
        put_doc(&stack, "team", PAGE, "b", 0, &[]);
        let chosen = get(&stack, PAGE, None, None).unwrap().chosen_layer;
        let found = one_link(&stack, link("md", Some(PAGE), "[g](guide.md)", None));
        assert_eq!(found.layer.as_deref(), Some(chosen.as_str()));
        // A fragment is matched against the chosen copy alone.
        let shadowed = one_link(&stack, link("md", Some(PAGE), "[g](guide.md#a)", Some("a")));
        assert_eq!(shadowed.section.is_some(), chosen == "shared");
    }

    #[test]
    fn a_wiki_link_matches_a_file_name_inside_the_citers_namespace_only() {
        let stack = stack();
        let notes = "ingest:doc:docs:notes/Guide.md";
        put_doc(&stack, "shared", notes, "a", 0, &[]);
        put_doc(&stack, "shared", "ingest:doc:other:guide.md", "a", 0, &[]);
        let found = one_link(&stack, link("wiki", Some("guide"), "[[guide]]", None));
        assert_eq!(found.status, CitationStatus::Resolved);
        assert_eq!(found.match_kind, Some(MatchKind::Filename));
        assert_eq!(found.page.as_deref(), Some(notes));

        // The name may carry the extension or a folder tail, in any case.
        for name in ["Guide.md", "notes/guide", "NOTES/GUIDE.MD"] {
            let found = one_link(&stack, link("wiki", Some(name), "[[x]]", None));
            assert_eq!(found.page.as_deref(), Some(notes), "{name}");
        }
        // A path that merely contains the name does not match.
        let near = one_link(&stack, link("wiki", Some("uide"), "[[uide]]", None));
        assert_eq!(near.status, CitationStatus::Missing);

        // A second page of the same file name makes the link ambiguous.
        put_doc(&stack, "shared", "ingest:doc:docs:ref/guide.md", "a", 0, &[]);
        let both = one_link(&stack, link("wiki", Some("guide"), "[[guide]]", None));
        assert_eq!(both.status, CitationStatus::Ambiguous);
        assert_eq!(both.match_kind, Some(MatchKind::Filename));
        assert_eq!(both.candidates.len(), 2);
    }

    #[test]
    fn an_exact_match_decides_before_a_file_name_match() {
        let stack = stack();
        put_doc(&stack, "shared", "ingest:doc:docs:guide.md", "a", 0, &[]);
        put_doc(&stack, "shared", "ingest:doc:docs:notes/guide.md", "a", 0, &[]);
        let found = one_link(&stack, link("wiki", Some("guide"), "[[guide]]", None));
        assert_eq!(found.status, CitationStatus::Resolved);
        assert_eq!(found.match_kind, Some(MatchKind::Exact));
        assert_eq!(found.page.as_deref(), Some("ingest:doc:docs:guide.md"));
    }

    #[test]
    fn a_wiki_link_matches_a_declared_alias_after_the_file_name_step() {
        let stack = stack();
        let page = "ingest:doc:docs:notes/x.md";
        put_doc(
            &stack,
            "shared",
            page,
            "a",
            0,
            &[(
                "frontmatter.aliases",
                json_list(serde_json::json!(["Quick Start", "qs"])),
            )],
        );
        let found = one_link(&stack, link("wiki", Some("quick start"), "[[quick start]]", None));
        assert_eq!(
            (found.status, found.match_kind),
            (CitationStatus::Resolved, Some(MatchKind::Alias))
        );
        assert_eq!(found.page.as_deref(), Some(page));

        // A scalar string counts as one name.
        put_doc(
            &stack,
            "shared",
            "ingest:doc:docs:y.md",
            "a",
            0,
            &[("frontmatter.aliases", s("Solo"))],
        );
        let solo = one_link(&stack, link("wiki", Some("SOLO"), "[[SOLO]]", None));
        assert_eq!(solo.page.as_deref(), Some("ingest:doc:docs:y.md"));

        // A file name decides before an alias does.
        put_doc(&stack, "shared", "ingest:doc:docs:notes/qs.md", "a", 0, &[]);
        let by_name = one_link(&stack, link("wiki", Some("qs"), "[[qs]]", None));
        assert_eq!(by_name.match_kind, Some(MatchKind::Filename));

        // Two pages that declare one name are ambiguous.
        put_doc(
            &stack,
            "shared",
            "ingest:doc:docs:z.md",
            "a",
            0,
            &[("frontmatter.aliases", json_list(serde_json::json!(["quick start"])))],
        );
        let two = one_link(&stack, link("wiki", Some("Quick Start"), "[[Quick Start]]", None));
        assert_eq!((two.status, two.candidates.len()), (CitationStatus::Ambiguous, 2));

        // Titles are never matched.
        put_doc(
            &stack,
            "shared",
            "ingest:doc:docs:t.md",
            "a",
            0,
            &[("title", s("Unique Title"))],
        );
        let by_title = one_link(&stack, link("wiki", Some("Unique Title"), "[[Unique Title]]", None));
        assert_eq!(by_title.status, CitationStatus::Missing);
    }

    #[test]
    fn a_wiki_citer_resolves_by_slug_and_reports_the_match_kind() {
        let stack = stack();
        put_citer(
            &stack,
            "wiki:page:citer",
            &[],
            vec![
                link("wiki", Some("foo-bar"), "[[foo-bar]]", None),
                link("wiki", Some("Foo Bar"), "[[Foo Bar]]", None),
                link("wiki", Some("The Other"), "[[The Other]]", None),
                link("wiki", Some("nowhere"), "[[nowhere]]", None),
            ],
        );
        put(
            &stack,
            "shared",
            "wiki:page:foo-bar:_root",
            "Text.",
            &[("ordinal", s("0"))],
        );
        put(
            &stack,
            "shared",
            "wiki:page:z:_root",
            "Text.",
            &[
                ("ordinal", s("0")),
                ("frontmatter.aliases", json_list(serde_json::json!(["the other"]))),
            ],
        );
        let found = resolved_links(&stack, "wiki:page:citer");
        let seen: Vec<_> = found
            .iter()
            .map(|c| (c.status, c.match_kind, c.page.as_deref()))
            .collect();
        assert_eq!(
            seen,
            vec![
                (
                    CitationStatus::Resolved,
                    Some(MatchKind::Exact),
                    Some("wiki:page:foo-bar")
                ),
                (
                    CitationStatus::Resolved,
                    Some(MatchKind::Slug),
                    Some("wiki:page:foo-bar")
                ),
                (CitationStatus::Resolved, Some(MatchKind::Alias), Some("wiki:page:z")),
                (CitationStatus::Missing, None, None),
            ]
        );
    }

    #[test]
    fn a_wiki_link_finds_a_page_id_page_in_the_citers_source_system() {
        let stack = stack();
        let id_page = "ingest:doc:wiki:123";
        put_doc(&stack, "shared", id_page, "a", 0, &[("source_page_id", s("123"))]);
        let citer = "ingest:doc:wiki:456";
        put_citer(
            &stack,
            citer,
            &[("source_page_id", s("456"))],
            vec![link("wiki", Some("123"), "[[123]]", None)],
        );
        let found = resolved_links(&stack, citer);
        assert_eq!(
            (found[0].status, found[0].match_kind),
            (CitationStatus::Resolved, Some(MatchKind::Exact))
        );
        assert_eq!(found[0].page.as_deref(), Some(id_page));
    }

    #[test]
    fn a_retired_page_reports_its_successor_and_a_page_never_written_is_missing() {
        let stack = stack();
        let layer = stack.get_layer("shared").unwrap();
        let (old, new) = ("ingest:doc:docs:old.md", "ingest:doc:docs:new.md");
        put_doc(&stack, "shared", old, "a", 0, &[]);
        put_doc(&stack, "shared", new, "a", 0, &[]);
        layer
            .insert_edge(&format!("{new}:a"), &format!("{old}:a"), "SUPERSEDES", HashMap::new())
            .unwrap();
        retire(&stack, "shared", &format!("{old}:a"));
        let moved = one_link(&stack, link("md", Some(old), "[o](old.md)", None));
        assert_eq!(moved.status, CitationStatus::Retired);
        assert_eq!(moved.page.as_deref(), Some(old));
        assert_eq!(moved.layer.as_deref(), Some("shared"));
        assert_eq!(moved.successor, Some(format!("{new}:a")));

        // A wiki-link reaches the same page by its exact keys.
        let named = one_link(&stack, link("wiki", Some("old"), "[[old]]", None));
        assert_eq!(
            (named.status, named.match_kind),
            (CitationStatus::Retired, Some(MatchKind::Exact))
        );
        assert_eq!(named.page.as_deref(), Some("ingest:doc:docs:old.md"));

        put_doc(&stack, "shared", "ingest:doc:docs:gone.md", "a", 0, &[]);
        retire(&stack, "shared", "ingest:doc:docs:gone.md:a");
        let lost = one_link(
            &stack,
            link("md", Some("ingest:doc:docs:gone.md"), "[g](gone.md)", None),
        );
        assert_eq!((lost.status, lost.successor), (CitationStatus::Retired, None));

        let never = one_link(
            &stack,
            link("md", Some("ingest:doc:docs:never.md"), "[n](never.md)", None),
        );
        assert_eq!(never.status, CitationStatus::Missing);
    }

    #[test]
    fn a_redacted_entry_and_an_entry_with_no_target_are_reported_and_not_resolved() {
        let stack = stack();
        put_doc(&stack, "shared", PAGE, "a", 0, &[]);
        let redacted = serde_json::json!({"kind": "link", "syntax": "md", "redacted": true});
        put_citer(
            &stack,
            CITER,
            &[],
            vec![redacted, link("md", None, "[x](../../out.md)", None)],
        );
        let found = resolved_links(&stack, CITER);
        assert_eq!(found[0].status, CitationStatus::Unchecked);
        assert!(found[0].redacted);
        assert_eq!((found[0].target.as_deref(), found[0].raw.as_str()), (None, ""));
        assert!(found[0].note.as_deref().unwrap().contains("redacted"));
        assert_eq!(found[1].status, CitationStatus::Missing);
        assert!(found[1].note.is_some());
    }

    #[test]
    fn a_candidate_with_a_malformed_decree_leaves_the_link_unchecked() {
        let stack = stack();
        put(
            &stack,
            "team",
            &format!("{PAGE}:one"),
            "Bad.",
            &[("_decree_strength", s("mandatory"))],
        );
        let found = one_link(&stack, link("md", Some(PAGE), "[g](guide.md)", None));
        assert_eq!(found.status, CitationStatus::Unchecked);
        assert!(found.note.unwrap().contains("malformed decree"));
    }

    #[test]
    fn links_resolve_when_a_page_is_read_by_anchor_too() {
        let stack = stack();
        put_doc(&stack, "shared", PAGE, "a", 0, &[]);
        put_citer(&stack, CITER, &[], vec![link("md", Some(PAGE), "[g](guide.md)", None)]);
        let view = get(&stack, CITER, Some("s"), None).unwrap();
        assert_eq!(view.sections.len(), 1);
        assert_eq!(view.sections[0].citations[0].status, CitationStatus::Resolved);
        assert_eq!(view.sections_without_cites, 0);
    }

    #[test]
    fn stored_entries_of_an_unknown_kind_or_syntax_are_left_out() {
        let stack = stack();
        put_doc(&stack, "shared", PAGE, "a", 0, &[]);
        let odd_kind =
            serde_json::json!({"kind": "edge", "syntax": "md", "target": PAGE, "raw": "x", "fragment": null});
        let odd_syntax =
            serde_json::json!({"kind": "link", "syntax": "org", "target": PAGE, "raw": "x", "fragment": null});
        put_citer(
            &stack,
            CITER,
            &[],
            vec![odd_kind, odd_syntax, link("md", Some(PAGE), "[g](guide.md)", None)],
        );
        assert_eq!(resolved_links(&stack, CITER).len(), 1);
    }

    #[test]
    fn the_citing_file_decides_the_namespace_of_a_name() {
        let origin = |id, alias, page_id| links::Origin::of(id, alias, page_id);
        assert_eq!(origin("wiki:page:a:_root", None, false), links::Origin::Wiki);
        // A path-form ID names no source system.
        let path_form = origin("ingest:doc:@repo/h/o/w:docs/a.md:s", None, false);
        assert_eq!(
            path_form,
            links::Origin::Doc {
                system: None,
                path_ns: Some("@repo/h/o/w".to_owned())
            }
        );
        let page_id = origin(
            "ingest:doc:confluence:42:s",
            Some("ingest:doc:@repo/h/o/w:docs/a.md"),
            true,
        );
        assert_eq!(
            page_id,
            links::Origin::Doc {
                system: Some("confluence".to_owned()),
                path_ns: Some("@repo/h/o/w".to_owned())
            }
        );
        let connector = origin("ingest:doc:confluence:42:s", None, true);
        assert_eq!(
            connector,
            links::Origin::Doc {
                system: Some("confluence".to_owned()),
                path_ns: None
            }
        );
    }

    #[test]
    fn an_unreadable_summary_degrades_the_row_and_not_the_call() {
        let failed = degrade_summary("k", Err(PageError::Storage("section could not be read".to_owned())));
        assert_eq!(failed, (None, true));
        let none = degrade_summary("k", Ok(None));
        assert_eq!(none, (None, false));
    }

    #[test]
    fn a_forged_source_system_does_not_steer_which_page_id_key_a_name_resolves_to() {
        let stack = stack();
        put_doc(
            &stack,
            "shared",
            "ingest:doc:wiki:123",
            "a",
            0,
            &[("source_page_id", s("123"))],
        );
        // A path-form note that claims to come from the `wiki` system.
        put_citer(
            &stack,
            CITER,
            &[("source_system", s("wiki"))],
            vec![link("wiki", Some("123"), "[[123]]", None)],
        );
        let found = resolved_links(&stack, CITER);
        assert_eq!(found[0].status, CitationStatus::Missing);
        assert_eq!(found[0].page, None);
    }
}
