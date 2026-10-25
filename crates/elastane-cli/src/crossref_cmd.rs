//! `elastane db crossref` — deterministic cross-reference seeding pass.
//!
//! Local-only direct-DB maintenance: a bulk sweep over ingested doc `Memory`
//! nodes that emits content → referent `REFERENCES` edges from two deterministic
//! (no-LLM) signals:
//!
//! 1. **Stable reference tokens** — the structural *shape* of an external ID
//!    (`\b[A-Z][A-Z0-9]*-\d+\b` — JIRA `FOO-123`, `RFC-2119`, …). The referent is
//!    a placeholder `Reference` node keyed `ref:{slug}:{layer}`. No reference
//!    vocabulary is hardcoded; the captured key (`FOO`, `RFC`) is data.
//! 2. **Inter-page links** — markdown relative links `[text](other.md#frag)` and
//!    wiki-links `[[page-id]]` between ingested pages. These resolve to the
//!    *actual* ingested target page node, so the edge is
//!    `(citing chunk Memory) -[:REFERENCES]-> (target page chunk Memory)`. A link
//!    whose target is not in the corpus falls back to the same placeholder
//!    `Reference` node, so every recognized reference yields an edge.
//!
//! The referent placeholder is a `Reference` node, not an `Entity`: it carries a
//! distinct label so it stays invisible to the entity-resolution ladder (which
//! scopes to `MATCH (n:Entity …)` and would otherwise fuse near-identical tokens
//! like `FOO-1`/`FOO-2`), the same label-scoping inertness the graph already
//! relies on. Placeholder identity is global-by-default (per-token, per-layer);
//! two docs citing the same token join through one shared placeholder. Mirrors
//! `gc_cmd.rs` for per-layer iteration and the local DB open.
//!
//! Link resolution is intentionally deterministic: a page is a set of section
//! chunks with no single "page node", so a link resolves to a synthesized
//! *representative* chunk (lowest section ordinal, then lowest canonical ID).
//! Targets match only on exact identity (path or page ID), never on a fuzzy
//! title slug, so the pass never invents a join that re-routes when a page is
//! retitled.

use std::collections::{HashMap, HashSet};

use elastane_core::{DOC_CANONICAL_ID_PREFIX as DOC_NODE_PREFIX, Layer, normalize_relative_path};
use grafeo::Value;
use pulldown_cmark::{Event, Parser, Tag};
use regex::Regex;
use tracing::warn;

use crate::slug::slug_heading;
use crate::{CliError, CliResult, instance, transport};

const REFERENCE_LABEL: &str = "Reference";
const REFERENCES_EDGE_TYPE: &str = "REFERENCES";
const CROSSREF_ACTOR: &str = "crossref-seed";

/// A stable-reference token recognized in a document body. `token` is the full
/// match (`FOO-123`); `key` is the leading key segment (`FOO`), kept as a node
/// property for filtering — never as a resolvable `entity_type`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reference {
    token: String,
    key: String,
}

/// Recognizes stable-reference tokens by shape: an uppercase key, a hyphen, and
/// a number (`\b[A-Z][A-Z0-9]*-\d+\b`). Returns each distinct token once, in
/// first-seen order. Uppercase-only by design — stable IDs are uppercase by
/// convention, and this keeps incidental lowercase `word-12` text out.
fn extract_references(body: &str) -> Vec<Reference> {
    // Compiled once per call; an occasional maintenance pass, so the cost is
    // negligible next to the per-layer query.
    let shape = Regex::new(r"\b([A-Z][A-Z0-9]*)-\d+\b").expect("static stable-reference shape");

    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Reference> = Vec::new();
    for caps in shape.captures_iter(body) {
        let token = caps[0].to_owned();
        if !seen.insert(token.clone()) {
            continue;
        }
        let key = caps[1].to_owned();
        out.push(Reference { token, key });
    }
    out
}

/// The deterministic, per-token, per-layer placeholder identity. Global by
/// default: one node per token string in a layer, so every doc in that layer
/// citing the token joins through it.
fn reference_canonical_id(token: &str, layer_id: &str) -> String {
    format!("ref:{}:{}", slug_heading(token), layer_id)
}

// ---------------------------------------------------------------------------
// Doc-chunk scan model + page index
// ---------------------------------------------------------------------------

/// One scanned `ingest:doc:` chunk with the source coordinates needed to group
/// chunks into pages and resolve inter-page links. Metadata fields are
/// `Option` because older or test-inserted nodes may predate the metadata
/// contract; a chunk missing them is still token-scanned but cannot be a link
/// target or a relative-link origin.
#[derive(Debug, Clone)]
struct DocChunk {
    canonical_id: String,
    body: String,
    source_dir: Option<String>,
    source_file: Option<String>,
    source_system: Option<String>,
    source_page_id: Option<String>,
    section_anchor: Option<String>,
    /// Section position within the document, parsed from the stored string
    /// (`ordinal` persists as text). `None` when absent or unparseable.
    ordinal: Option<u64>,
}

/// A page identified by its path coordinates, with the chunks needed to resolve
/// a link to a concrete node.
#[derive(Debug, Clone)]
struct Page {
    /// `(source_dir, source_file)` — always present for an indexed page.
    path_key: (String, String),
    /// Deterministic representative chunk: lowest section ordinal, then lowest
    /// canonical ID. The node a whole-page link resolves to.
    rep_cid: String,
    /// `section_anchor` → canonical ID for every chunk of the page, for
    /// best-effort `#fragment` refinement.
    anchors: HashMap<String, String>,
}

/// Per-layer lookup from a link target to the page that owns it.
#[derive(Debug, Default)]
struct PageIndex {
    pages: Vec<Page>,
    /// `(source_dir, relative_path)` → page index.
    by_path: HashMap<(String, String), usize>,
    /// `(source_system, source_page_id)` → page index.
    by_page_id: HashMap<(String, String), usize>,
}

impl PageIndex {
    fn page_at_path(&self, dir: &str, rel: &str) -> Option<&Page> {
        self.by_path
            .get(&(dir.to_string(), rel.to_string()))
            .map(|&i| &self.pages[i])
    }

    fn page_at_page_id(&self, system: &str, page_id: &str) -> Option<&Page> {
        self.by_page_id
            .get(&(system.to_string(), page_id.to_string()))
            .map(|&i| &self.pages[i])
    }
}

/// Group scanned chunks into pages and index them for link resolution.
///
/// Chunks are grouped by their `(source_dir, source_file)` path key — the one
/// coordinate every ingested chunk carries — so a page with an external page ID
/// is still reachable by a relative path link. The representative chunk is the
/// lowest `(ordinal, canonical_id)`: `ordinal` orders sections within the page
/// (parsed numerically so `"2"` precedes `"10"`), and the canonical ID breaks
/// ties deterministically, so even a page of ordinal-less chunks resolves
/// stably.
///
/// `source_dir` is the first segment of the path-form doc ID, marker included. That is a repo or corpus key, or the
/// directory basename for legacy IDs. Two repos that hold the same path index two pages.
fn build_page_index(chunks: &[DocChunk]) -> PageIndex {
    // Gather chunks per path key, preserving everything needed for the rep pick
    // and anchor map.
    let mut groups: HashMap<(String, String), Vec<&DocChunk>> = HashMap::new();
    for chunk in chunks {
        let (Some(dir), Some(file)) = (&chunk.source_dir, &chunk.source_file) else {
            continue;
        };
        groups.entry((dir.clone(), file.clone())).or_default().push(chunk);
    }

    let mut index = PageIndex::default();
    for (path_key, members) in groups {
        let rep_cid = members
            .iter()
            .min_by(|a, b| {
                a.ordinal
                    .unwrap_or(u64::MAX)
                    .cmp(&b.ordinal.unwrap_or(u64::MAX))
                    .then_with(|| a.canonical_id.cmp(&b.canonical_id))
            })
            .map(|c| c.canonical_id.clone())
            .expect("group is non-empty");

        let mut anchors: HashMap<String, String> = HashMap::new();
        for chunk in &members {
            if let Some(anchor) = &chunk.section_anchor {
                anchors
                    .entry(anchor.clone())
                    .or_insert_with(|| chunk.canonical_id.clone());
            }
        }

        // A page ID, when present, agrees across the page's chunks; take the
        // first that carries one.
        let page_id_key = members
            .iter()
            .find_map(|c| match (&c.source_system, &c.source_page_id) {
                (Some(system), Some(pid)) => Some((system.clone(), pid.clone())),
                _ => None,
            });

        let page_idx = index.pages.len();
        index.pages.push(Page {
            path_key: path_key.clone(),
            rep_cid,
            anchors,
        });
        index.by_path.insert(path_key, page_idx);
        if let Some(key) = page_id_key {
            index.by_page_id.insert(key, page_idx);
        }
    }
    index
}

// ---------------------------------------------------------------------------
// Inter-page link extraction
// ---------------------------------------------------------------------------

/// A recognized inter-page reference in a chunk body.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Link {
    /// A markdown relative link `[text](dest#fragment)`; `dest` is the
    /// path portion (query stripped), `fragment` the optional heading anchor.
    Markdown { dest: String, fragment: Option<String> },
    /// A wiki-link `[[target]]` (alias and fragment already stripped).
    Wiki { target: String },
}

/// Recognize inter-page links in a chunk body, in first-seen order, deduped.
///
/// Markdown links are read from the parsed event stream (so code spans and
/// fenced blocks are excluded, and `Tag::Image` destinations are ignored).
/// Only local `.md` destinations survive classification; external schemes,
/// anchor-only links, images, and non-`.md` targets are dropped. Wiki-links are
/// matched by shape over the raw body, the same way stable-reference tokens are.
fn extract_links(body: &str) -> Vec<Link> {
    let mut seen: HashSet<Link> = HashSet::new();
    let mut out: Vec<Link> = Vec::new();

    for event in Parser::new(body) {
        if let Event::Start(Tag::Link { dest_url, .. }) = event {
            if let Some(link) = classify_markdown_dest(&dest_url) {
                if seen.insert(link.clone()) {
                    out.push(link);
                }
            }
        }
    }

    for target in extract_wiki_targets(body) {
        let link = Link::Wiki { target };
        if seen.insert(link.clone()) {
            out.push(link);
        }
    }

    out
}

/// Classify a markdown link destination, keeping only local `.md` references.
///
/// Returns `None` (drop, no edge) for external schemes (`http://`, `mailto:`,
/// …), anchor-only links (`#frag`), empty destinations, and non-`.md` targets
/// (images, attachments). A surviving destination keeps its path portion (query
/// string stripped) and an optional `#fragment`.
fn classify_markdown_dest(dest: &str) -> Option<Link> {
    let dest = dest.trim();
    if dest.is_empty() {
        return None;
    }
    // Anchor-only link: same page, never a cross-reference.
    if dest.starts_with('#') {
        return None;
    }
    // A scheme (`mailto:`, `http:`, …) has a `:` before any `/`. Relative `.md`
    // paths never do, so this cleanly drops external links.
    let first_slash = dest.find('/').unwrap_or(dest.len());
    if dest[..first_slash].contains(':') {
        return None;
    }

    let (path, fragment) = match dest.split_once('#') {
        Some((p, f)) => (p, (!f.is_empty()).then(|| f.to_string())),
        None => (dest, None),
    };
    // Strip a query string, then re-check emptiness.
    let path = path.split('?').next().unwrap_or(path);
    if path.is_empty() {
        return None;
    }
    if !path.to_ascii_lowercase().ends_with(".md") {
        return None;
    }

    Some(Link::Markdown {
        dest: path.to_string(),
        fragment,
    })
}

/// Extract `[[target]]` / `[[target|alias]]` wiki-link targets by shape, deduped
/// in first-seen order. Alias and any `#fragment` are stripped; whitespace is
/// trimmed.
fn extract_wiki_targets(body: &str) -> Vec<String> {
    let shape = Regex::new(r"\[\[([^\]]+)\]\]").expect("static wiki-link shape");
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for caps in shape.captures_iter(body) {
        let inner = &caps[1];
        // Drop alias (`target|alias`) and fragment (`target#frag`).
        let target = inner.split('|').next().unwrap_or(inner);
        let target = target.split('#').next().unwrap_or(target).trim();
        if target.is_empty() {
            continue;
        }
        if seen.insert(target.to_string()) {
            out.push(target.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Link resolution
// ---------------------------------------------------------------------------

/// Outcome of resolving one [`Link`] against the page index.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolution {
    /// Target is an ingested page; the canonical ID is a real chunk node.
    Page(String),
    /// Target is not in the corpus; mint/join a placeholder keyed on this token.
    Placeholder(String),
    /// Not an edge: an intra-page link or a self-reference.
    Skip,
}

/// Resolve one link from `citing` to a [`Resolution`].
///
/// Markdown links normalize against the citing file and look up by path.
/// Wiki-links match, exact only, by page ID then by path (with and without a
/// `.md` suffix). A hit on the citing chunk's own page is suppressed as
/// intra-page noise; a miss falls back to a placeholder keyed on the raw token.
fn resolve(link: &Link, citing: &DocChunk, index: &PageIndex) -> Resolution {
    match link {
        Link::Markdown { dest, fragment } => {
            let (Some(dir), Some(file)) = (&citing.source_dir, &citing.source_file) else {
                // Caller gates on path coordinates, so this is unreachable in
                // practice; without them a relative path cannot be resolved.
                let _ = dest;
                return Resolution::Skip;
            };
            let Some(rel) = normalize_relative_path(file, dest) else {
                return Resolution::Placeholder(dest.clone());
            };
            match index.page_at_path(dir, &rel) {
                Some(page) => resolve_to_page(page, fragment.as_deref(), citing),
                None => Resolution::Placeholder(rel),
            }
        }
        Link::Wiki { target } => {
            // Exact identity match only: page ID first, then path (± `.md`).
            let page = citing
                .source_system
                .as_deref()
                .and_then(|system| index.page_at_page_id(system, target))
                .or_else(|| {
                    citing.source_dir.as_deref().and_then(|dir| {
                        index
                            .page_at_path(dir, target)
                            .or_else(|| index.page_at_path(dir, &format!("{target}.md")))
                    })
                });
            match page {
                Some(page) => resolve_to_page(page, None, citing),
                None => Resolution::Placeholder(target.clone()),
            }
        }
    }
}

/// Map a resolved page to a concrete target chunk, suppressing intra-page and
/// self links. A `#fragment` refines to the matching section chunk when exactly
/// one matches; otherwise the page representative is used (a real-page hit is
/// never downgraded to a placeholder).
fn resolve_to_page(page: &Page, fragment: Option<&str>, citing: &DocChunk) -> Resolution {
    // Same-page (TOC / self) links are not cross-references.
    if let (Some(dir), Some(file)) = (&citing.source_dir, &citing.source_file) {
        if page.path_key == (dir.clone(), file.clone()) {
            return Resolution::Skip;
        }
    }

    let target_cid = fragment
        .and_then(|frag| refine_to_section(page, frag))
        .unwrap_or_else(|| page.rep_cid.clone());

    if target_cid == citing.canonical_id {
        return Resolution::Skip;
    }
    Resolution::Page(target_cid)
}

/// Best-effort match of a markdown `#fragment` to a section chunk of the page.
///
/// A markdown fragment is a GitHub-style heading slug, while a section anchor is
/// a `/`-joined heading hierarchy, so the fragment is compared against the
/// anchor's last segment. Returns the chunk only on a unique match.
fn refine_to_section(page: &Page, fragment: &str) -> Option<String> {
    let want = slug_heading(fragment);
    if want.is_empty() {
        return None;
    }
    let mut matches = page
        .anchors
        .iter()
        .filter(|(anchor, _)| anchor.rsplit('/').next().map(slug_heading).as_deref() == Some(want.as_str()))
        .map(|(_, cid)| cid.clone());
    let first = matches.next()?;
    match matches.next() {
        Some(_) => None, // Ambiguous; fall back to the representative.
        None => Some(first),
    }
}

/// Per-layer outcome of the seeding pass.
#[derive(Debug, Default, Clone, Copy)]
struct LayerCounts {
    docs_scanned: u64,
    references_found: u64,
    edges_created: u64,
    edges_already_linked: u64,
    referents_minted: u64,
    /// Inter-page link edges resolved to a real ingested page node.
    link_page_edges: u64,
    /// Inter-page link edges that fell back to a placeholder (target absent).
    link_placeholder_edges: u64,
}

pub(crate) fn cmd_db_crossref(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    links: bool,
    dry_run: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let stack = manager.build_layer_stack()?;

    let targets: Vec<String> = if let Some(id) = layer_filter {
        if !manager.layer_ids().contains(&id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        vec![id.to_string()]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        manager.layer_ids().iter().map(|s| (*s).to_string()).collect()
    };

    let mut total = LayerCounts::default();
    let mut layers_processed: u64 = 0;

    for layer_id in &targets {
        let counts = seed_layer(&stack, layer_id, links, dry_run)?;
        layers_processed += 1;
        total.docs_scanned += counts.docs_scanned;
        total.references_found += counts.references_found;
        total.edges_created += counts.edges_created;
        total.edges_already_linked += counts.edges_already_linked;
        total.referents_minted += counts.referents_minted;
        total.link_page_edges += counts.link_page_edges;
        total.link_placeholder_edges += counts.link_placeholder_edges;

        let verb = if dry_run { "would create" } else { "created" };
        println!(
            "Layer {layer_id}: {} reference(s) over {} doc(s): {verb} {} edge(s), {} already linked, {} referent(s) minted",
            counts.references_found,
            counts.docs_scanned,
            counts.edges_created,
            counts.edges_already_linked,
            counts.referents_minted,
        );
        if links {
            println!(
                "         links: {verb} {} page->page edge(s), {} placeholder edge(s)",
                counts.link_page_edges, counts.link_placeholder_edges,
            );
        }
    }

    if dry_run {
        println!(
            "\nDry run complete across {layers_processed} layer(s). No nodes or edges were modified ({} edge(s), {} referent(s) would be created).",
            total.edges_created, total.referents_minted,
        );
    } else {
        println!(
            "\nCross-reference seeding complete across {layers_processed} layer(s): created {} edge(s), {} already linked, minted {} referent(s).",
            total.edges_created, total.edges_already_linked, total.referents_minted,
        );
    }
    if links {
        println!(
            "Inter-page links: {} resolved to a page, {} placeholder.",
            total.link_page_edges, total.link_placeholder_edges,
        );
    }
    Ok(())
}

/// Scans one layer's live doc `Memory` nodes and emits `REFERENCES` edges.
///
/// Two deterministic signals feed the same edge type: stable-reference tokens
/// (always) seed edges to placeholder `Reference` nodes, and — when `links` is
/// set — inter-page links seed edges to the real ingested target page (or a
/// placeholder when the target is absent). Idempotent: a placeholder is minted
/// only when absent, and an edge inserted only when no matching `REFERENCES`
/// edge already exists (`insert_edge` is a bare INSERT with no dedup). When
/// `dry_run` is set, nothing is written; an in-memory set tracks would-be mints
/// so the reported counts stay accurate.
fn seed_layer(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    links: bool,
    dry_run: bool,
) -> CliResult<LayerCounts> {
    let mut counts = LayerCounts::default();
    // Placeholder cids known to exist (already present, just minted, or — in
    // dry-run — already counted as would-mint), so the same token is not
    // re-checked or double-counted across docs.
    let mut known_refs: HashSet<String> = HashSet::new();

    let chunks = {
        let Some(layer) = stack.get_layer(layer_id) else {
            warn!(layer_id = %layer_id, "skipped: layer not accessible");
            return Ok(counts);
        };
        let result = layer.execute_query(
            "MATCH (n:Memory) WHERE n.retired_at IS NULL \
             RETURN n.canonical_id, n.body, n.source_directory, n.source_file, \
             n.source_system, n.source_page_id, n.section_anchor, n.ordinal",
        )?;
        let mut chunks: Vec<DocChunk> = Vec::new();
        for row in result.rows() {
            let cid = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            if !cid.starts_with(DOC_NODE_PREFIX) {
                continue;
            }
            chunks.push(DocChunk {
                canonical_id: cid,
                body: string_col(row.get(1)).unwrap_or_default(),
                source_dir: string_col(row.get(2)),
                source_file: string_col(row.get(3)),
                source_system: string_col(row.get(4)),
                source_page_id: string_col(row.get(5)),
                section_anchor: string_col(row.get(6)),
                // `ordinal` persists as a string; parse for numeric ordering.
                ordinal: string_col(row.get(7)).and_then(|s| s.parse::<u64>().ok()),
            });
        }
        chunks
    };

    let index = if links {
        build_page_index(&chunks)
    } else {
        PageIndex::default()
    };

    for chunk in &chunks {
        for reference in extract_references(&chunk.body) {
            counts.references_found += 1;
            let ref_cid = reference_canonical_id(&reference.token, layer_id);
            ensure_placeholder(
                stack,
                layer_id,
                &ref_cid,
                &reference.token,
                &reference.key,
                dry_run,
                &mut known_refs,
                &mut counts,
            )?;
            let layer = stack.get_layer(layer_id).expect("layer present");
            // Token edges are accounted only by the shared edge counters.
            emit_edge(layer, &chunk.canonical_id, &ref_cid, dry_run, &mut counts)?;
        }

        // Link resolution needs the citing chunk's own path coordinates to
        // normalize relative links; a chunk that predates the metadata contract
        // is token-scanned only.
        if links && chunk.source_dir.is_some() && chunk.source_file.is_some() {
            for link in extract_links(&chunk.body) {
                match resolve(&link, chunk, &index) {
                    Resolution::Skip => {}
                    Resolution::Page(target_cid) => {
                        let layer = stack.get_layer(layer_id).expect("layer present");
                        if emit_edge(layer, &chunk.canonical_id, &target_cid, dry_run, &mut counts)? {
                            counts.link_page_edges += 1;
                        }
                    }
                    Resolution::Placeholder(token) => {
                        let ref_cid = reference_canonical_id(&token, layer_id);
                        ensure_placeholder(
                            stack,
                            layer_id,
                            &ref_cid,
                            &token,
                            "",
                            dry_run,
                            &mut known_refs,
                            &mut counts,
                        )?;
                        let layer = stack.get_layer(layer_id).expect("layer present");
                        if emit_edge(layer, &chunk.canonical_id, &ref_cid, dry_run, &mut counts)? {
                            counts.link_placeholder_edges += 1;
                        }
                    }
                }
            }
        }

        counts.docs_scanned += 1;
    }

    Ok(counts)
}

/// Read a string-typed query column, returning `None` for any other type.
fn string_col(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

/// Mint the placeholder `Reference` node for `ref_cid` if it is not already
/// known to exist, tracking it in `known_refs` so the same token is not
/// re-checked across chunks. `key` is the leading token segment for
/// stable-reference tokens, empty for link-target placeholders.
#[allow(clippy::too_many_arguments)]
fn ensure_placeholder(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    ref_cid: &str,
    name: &str,
    key: &str,
    dry_run: bool,
    known_refs: &mut HashSet<String>,
    counts: &mut LayerCounts,
) -> CliResult<()> {
    if known_refs.contains(ref_cid) {
        return Ok(());
    }
    let exists = {
        let layer = stack.get_layer(layer_id).expect("layer present");
        layer.node_by_canonical_id(ref_cid)?.is_some()
    };
    if !exists {
        counts.referents_minted += 1;
        if !dry_run {
            let mut props: HashMap<String, Value> = HashMap::new();
            props.insert("canonical_id".to_owned(), Value::String(ref_cid.into()));
            props.insert("name".to_owned(), Value::String(name.into()));
            props.insert("key".to_owned(), Value::String(key.into()));
            stack.insert_node(layer_id, REFERENCE_LABEL, props, CROSSREF_ACTOR)?;
        }
    }
    known_refs.insert(ref_cid.to_string());
    Ok(())
}

/// Emit the content → referent edge if it does not already exist. Returns
/// `true` when a new edge was created (or, in dry-run, would be), so the caller
/// can attribute it to a category counter. Updates the shared edge counters.
fn emit_edge(
    layer: &dyn Layer,
    from_cid: &str,
    to_cid: &str,
    dry_run: bool,
    counts: &mut LayerCounts,
) -> CliResult<bool> {
    if reference_edge_exists(layer, from_cid, to_cid)? {
        counts.edges_already_linked += 1;
        return Ok(false);
    }
    counts.edges_created += 1;
    if !dry_run {
        // Pinned to the live copies. A bare insert also attaches the edge to every retired copy of either end.
        layer.insert_edge_between_live(from_cid, to_cid, REFERENCES_EDGE_TYPE, HashMap::new())?;
    }
    Ok(true)
}

/// Probes for an existing `REFERENCES` edge from the live copy of `doc_cid` to the live copy of `ref_cid`.
///
/// A re-ingest that changes a chunk retires its old copy and inserts a fresh one with no edges. The edge on the
/// retired copy must not count, or the fresh copy never gets its edge back.
fn reference_edge_exists(layer: &dyn Layer, doc_cid: &str, ref_cid: &str) -> CliResult<bool> {
    let mut params = HashMap::new();
    params.insert("d".to_owned(), Value::String(doc_cid.into()));
    params.insert("e".to_owned(), Value::String(ref_cid.into()));
    let result = layer.execute_query_with_params(
        &format!(
            "MATCH (a {{canonical_id: $d}})-[r:{REFERENCES_EDGE_TYPE}]->(b {{canonical_id: $e}}) \
             WHERE a.retired_at IS NULL AND b.retired_at IS NULL RETURN type(r)"
        ),
        params,
    )?;
    Ok(!result.rows().is_empty())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use elastane_core::{LayerId, TierHierarchy, TierName};
    use elastane_engine::DatabaseManager;

    use super::*;

    // -------------------------------------------------------------------
    // extract_references
    // -------------------------------------------------------------------

    #[test]
    fn extracts_tokens_with_their_keys() {
        let refs = extract_references("Depends on FOO-123 and RFC-2119 here.");
        assert_eq!(
            refs,
            vec![
                Reference {
                    token: "FOO-123".to_owned(),
                    key: "FOO".to_owned()
                },
                Reference {
                    token: "RFC-2119".to_owned(),
                    key: "RFC".to_owned()
                },
            ]
        );
    }

    #[test]
    fn dedups_repeated_tokens() {
        let refs = extract_references("FOO-7, again FOO-7, and FOO-7.");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].token, "FOO-7");
    }

    #[test]
    fn ignores_lowercase_and_keyless_and_numberless() {
        // lowercase key, bare digits, key with no number, hyphen with no digits.
        let refs = extract_references("widget-12 bare 051 PROJ- ALLCAPS justtext");
        assert!(refs.is_empty(), "nothing matches the uppercase shape: {refs:?}");
    }

    #[test]
    fn matches_token_inside_filename() {
        let refs = extract_references("see PROJ-42-design-notes.md");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].token, "PROJ-42");
        assert_eq!(refs[0].key, "PROJ");
    }

    #[test]
    fn key_may_contain_digits_after_first_letter() {
        let refs = extract_references("ship UTF-8 support");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].token, "UTF-8");
        assert_eq!(refs[0].key, "UTF");
    }

    // -------------------------------------------------------------------
    // seed_layer (temp-DB)
    // -------------------------------------------------------------------

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn init_db(dir: &Path, layer_id: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(layer_id).unwrap();
        manager
            .create_layer(&id, layer_id, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_doc_node(layer: &dyn Layer, canonical_id: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    fn count_reference_edges(layer: &dyn Layer, from_cid: &str) -> usize {
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(from_cid.into()));
        let result = layer
            .execute_query_with_params(
                &format!("MATCH (a {{canonical_id: $c}})-[r:{REFERENCES_EDGE_TYPE}]->(b) RETURN b.canonical_id"),
                params,
            )
            .unwrap();
        result.rows().len()
    }

    fn reference_node_exists(layer: &dyn Layer, ref_cid: &str) -> bool {
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(ref_cid.into()));
        let result = layer
            .execute_query_with_params(
                &format!("MATCH (n:{REFERENCE_LABEL} {{canonical_id: $c}}) RETURN n.canonical_id"),
                params,
            )
            .unwrap();
        !result.rows().is_empty()
    }

    fn entity_node_exists(layer: &dyn Layer, ref_cid: &str) -> bool {
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(ref_cid.into()));
        let result = layer
            .execute_query_with_params("MATCH (n:Entity {canonical_id: $c}) RETURN n.canonical_id", params)
            .unwrap();
        !result.rows().is_empty()
    }

    #[test]
    fn seeds_reference_nodes_and_edges() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc = "ingest:doc:specs:guide.md:context";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, doc, "Implements FOO-6 and RFC-2119.");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", false, false).unwrap();
        assert_eq!(counts.docs_scanned, 1);
        assert_eq!(counts.references_found, 2);
        assert_eq!(counts.edges_created, 2);
        assert_eq!(counts.referents_minted, 2);

        let l = stack.get_layer("alice").unwrap();
        let foo = reference_canonical_id("FOO-6", "alice");
        assert!(
            reference_node_exists(l, &foo),
            "placeholder minted under Reference label"
        );
        assert!(
            !entity_node_exists(l, &foo),
            "placeholder must NOT be an Entity (stays out of the resolution ladder)"
        );
        assert!(reference_node_exists(l, &reference_canonical_id("RFC-2119", "alice")));
        assert_eq!(count_reference_edges(l, doc), 2);
    }

    #[test]
    fn two_docs_join_through_one_placeholder() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc_a = "ingest:doc:specs:a.md:x";
        let doc_b = "ingest:doc:specs:b.md:y";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, doc_a, "cites BAR-9");
            insert_doc_node(l, doc_b, "also cites BAR-9");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", false, false).unwrap();
        assert_eq!(counts.referents_minted, 1, "one shared placeholder for BAR-9");
        assert_eq!(counts.edges_created, 2, "each doc links to it");

        let l = stack.get_layer("alice").unwrap();
        // The single placeholder has both docs pointing in.
        let bar = reference_canonical_id("BAR-9", "alice");
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(bar.into()));
        let incoming = l
            .execute_query_with_params(
                &format!("MATCH (a)-[r:{REFERENCES_EDGE_TYPE}]->(b {{canonical_id: $c}}) RETURN a.canonical_id"),
                params,
            )
            .unwrap();
        assert_eq!(incoming.rows().len(), 2);
    }

    #[test]
    fn re_run_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc = "ingest:doc:specs:guide.md:intro";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, doc, "Builds on FOO-51.");
        }

        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", false, false).unwrap();
        }
        let second = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", false, false).unwrap()
        };
        assert_eq!(second.edges_created, 0);
        assert_eq!(second.edges_already_linked, 1);
        assert_eq!(second.referents_minted, 0);

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_reference_edges(l, doc), 1, "no duplicate edge on re-run");
    }

    #[test]
    fn re_ingested_chunk_gets_its_token_edge_back() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc = "ingest:doc:specs:guide.md:intro";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, doc, "Builds on FOO-51.");
        }
        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", false, false).unwrap();
        }

        // A re-ingest that changes the content retires the old copy and inserts a fresh one with no edges.
        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            assert!(l.retire_live_node(doc).unwrap());
            insert_doc_node(l, doc, "Still builds on FOO-51.");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let second = seed_layer(&stack, "alice", false, false).unwrap();
        assert_eq!(second.edges_created, 1, "the live copy needs its own edge");
        assert_eq!(second.edges_already_linked, 0, "the retired copy's edge does not count");

        let l = stack.get_layer("alice").unwrap();
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(doc.into()));
        let live = l
            .execute_query_with_params(
                &format!(
                    "MATCH (a {{canonical_id: $c}})-[r:{REFERENCES_EDGE_TYPE}]->(b) \
                     WHERE a.retired_at IS NULL AND b.retired_at IS NULL RETURN b.canonical_id"
                ),
                params,
            )
            .unwrap();
        assert_eq!(live.rows().len(), 1, "exactly one edge from the live copy");

        // The edge now exists on the live copy, so a further run adds nothing.
        let third = seed_layer(&stack, "alice", false, false).unwrap();
        assert_eq!(third.edges_created, 0, "a further run is idempotent");
        assert_eq!(third.edges_already_linked, 1);
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc = "ingest:doc:specs:guide.md:intro";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_doc_node(l, doc, "Builds on FOO-51 and BAR-2.");
        }

        let counts = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", false, true).unwrap()
        };
        assert_eq!(counts.edges_created, 2, "dry-run reports would-be edges");
        assert_eq!(counts.referents_minted, 2, "dry-run reports would-be mints");

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert_eq!(count_reference_edges(l, doc), 0, "dry-run inserted no edges");
        assert!(
            !reference_node_exists(l, &reference_canonical_id("FOO-51", "alice")),
            "dry-run minted no placeholder"
        );
    }

    #[test]
    fn skips_non_doc_memory_nodes() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            // A non-doc Memory node (e.g. a fact) must not be scanned.
            insert_doc_node(l, "fact:abc123", "Mentions FOO-6 but is not a doc.");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", false, false).unwrap();
        assert_eq!(counts.docs_scanned, 0);
        assert_eq!(counts.edges_created, 0);
    }

    // -------------------------------------------------------------------
    // classify_markdown_dest / extract_wiki_targets / extract_links
    // -------------------------------------------------------------------

    #[test]
    fn classifies_local_md_links_and_fragments() {
        assert_eq!(
            classify_markdown_dest("other.md"),
            Some(Link::Markdown {
                dest: "other.md".into(),
                fragment: None
            })
        );
        assert_eq!(
            classify_markdown_dest("other.md#setup"),
            Some(Link::Markdown {
                dest: "other.md".into(),
                fragment: Some("setup".into())
            })
        );
        // Query string stripped; fragment kept.
        assert_eq!(
            classify_markdown_dest("other.md?v=1#setup"),
            Some(Link::Markdown {
                dest: "other.md".into(),
                fragment: Some("setup".into())
            })
        );
    }

    #[test]
    fn drops_external_anchor_image_and_non_md_dests() {
        for dest in [
            "http://example.com/x.md",
            "https://example.com",
            "mailto:a@b.com",
            "#section-only",
            "",
            "logo.png",
            "data.csv",
        ] {
            assert_eq!(classify_markdown_dest(dest), None, "should drop `{dest}`");
        }
    }

    #[test]
    fn extracts_wiki_targets_stripping_alias_and_fragment() {
        assert_eq!(extract_wiki_targets("see [[other-page]] now"), vec!["other-page"]);
        assert_eq!(extract_wiki_targets("[[Target|see here]]"), vec!["Target"]);
        assert_eq!(extract_wiki_targets("[[ spaced ]]"), vec!["spaced"]);
        assert_eq!(extract_wiki_targets("[[page#frag]]"), vec!["page"]);
        // Deduped in first-seen order.
        assert_eq!(extract_wiki_targets("[[a]] and [[a]] and [[b]]"), vec!["a", "b"]);
    }

    #[test]
    fn extract_links_reads_markdown_and_wiki() {
        let links = extract_links("[Other](other.md#setup) and [[wiki-page]]");
        assert_eq!(
            links,
            vec![
                Link::Markdown {
                    dest: "other.md".into(),
                    fragment: Some("setup".into())
                },
                Link::Wiki {
                    target: "wiki-page".into()
                },
            ]
        );
    }

    #[test]
    fn markdown_link_inside_code_fence_is_ignored() {
        // pulldown-cmark does not emit a Link event for text inside a fence.
        let links = extract_links("```\n[x](other.md)\n```\n");
        assert!(
            !links.iter().any(|l| matches!(l, Link::Markdown { .. })),
            "fenced link must not parse: {links:?}"
        );
    }

    // -------------------------------------------------------------------
    // build_page_index + resolve (pure)
    // -------------------------------------------------------------------

    fn doc_chunk(cid: &str, dir: &str, file: &str, anchor: &str, ordinal: Option<u64>) -> DocChunk {
        DocChunk {
            canonical_id: cid.into(),
            body: String::new(),
            source_dir: Some(dir.into()),
            source_file: Some(file.into()),
            source_system: None,
            source_page_id: None,
            section_anchor: Some(anchor.into()),
            ordinal,
        }
    }

    #[test]
    fn page_index_picks_lowest_ordinal_representative() {
        // Numeric ordinal ordering: "2" must precede "10".
        let chunks = vec![
            doc_chunk("ingest:doc:docs:p.md:s10", "docs", "p.md", "s10", Some(10)),
            doc_chunk("ingest:doc:docs:p.md:_root", "docs", "p.md", "_root", Some(0)),
            doc_chunk("ingest:doc:docs:p.md:s2", "docs", "p.md", "s2", Some(2)),
        ];
        let index = build_page_index(&chunks);
        let page = index.page_at_path("docs", "p.md").unwrap();
        assert_eq!(page.rep_cid, "ingest:doc:docs:p.md:_root");
    }

    #[test]
    fn page_index_breaks_ordinal_ties_and_handles_ordinal_less_pages() {
        let chunks = vec![
            doc_chunk("ingest:doc:docs:p.md:b", "docs", "p.md", "b", None),
            doc_chunk("ingest:doc:docs:p.md:a", "docs", "p.md", "a", None),
        ];
        let index = build_page_index(&chunks);
        let page = index.page_at_path("docs", "p.md").unwrap();
        // Lowest canonical_id wins when ordinals are absent/equal.
        assert_eq!(page.rep_cid, "ingest:doc:docs:p.md:a");
    }

    #[test]
    fn page_index_indexes_page_id_form_and_skips_metadata_less() {
        let mut with_pid = doc_chunk("ingest:doc:wiki:42:_root", "docs", "p.md", "_root", Some(0));
        with_pid.source_system = Some("wiki".into());
        with_pid.source_page_id = Some("42".into());
        let metadata_less = DocChunk {
            canonical_id: "ingest:doc:legacy".into(),
            body: String::new(),
            source_dir: None,
            source_file: None,
            source_system: None,
            source_page_id: None,
            section_anchor: None,
            ordinal: None,
        };
        let index = build_page_index(&[with_pid, metadata_less]);
        assert!(index.page_at_page_id("wiki", "42").is_some());
        assert!(index.page_at_path("docs", "p.md").is_some());
        assert_eq!(index.pages.len(), 1, "metadata-less chunk is not indexed");
    }

    #[test]
    fn resolve_markdown_hits_representative_and_refines_fragment() {
        let chunks = vec![
            doc_chunk("ingest:doc:docs:other.md:_root", "docs", "other.md", "_root", Some(0)),
            doc_chunk("ingest:doc:docs:other.md:setup", "docs", "other.md", "setup", Some(1)),
        ];
        let index = build_page_index(&chunks);
        let citing = doc_chunk("ingest:doc:docs:guide.md:_root", "docs", "guide.md", "_root", Some(0));

        // Whole-page link → representative chunk.
        let whole = Link::Markdown {
            dest: "other.md".into(),
            fragment: None,
        };
        assert_eq!(
            resolve(&whole, &citing, &index),
            Resolution::Page("ingest:doc:docs:other.md:_root".into())
        );

        // Fragment refines to the matching section chunk.
        let frag = Link::Markdown {
            dest: "other.md".into(),
            fragment: Some("setup".into()),
        };
        assert_eq!(
            resolve(&frag, &citing, &index),
            Resolution::Page("ingest:doc:docs:other.md:setup".into())
        );

        // Unknown fragment falls back to the representative (never a placeholder).
        let bad_frag = Link::Markdown {
            dest: "other.md".into(),
            fragment: Some("does-not-exist".into()),
        };
        assert_eq!(
            resolve(&bad_frag, &citing, &index),
            Resolution::Page("ingest:doc:docs:other.md:_root".into())
        );
    }

    #[test]
    fn pages_of_two_repos_with_one_path_stay_apart_and_links_stay_in_the_repo() {
        // `source_directory` is the first segment of the path-form ID, marker included. Two repos that both hold
        // `docs/other.md` therefore index two pages, and a relative link resolves inside the citing repo.
        let web = "@repo/github.com/o/web";
        let api = "@repo/github.com/o/api";
        let chunks = vec![
            doc_chunk(
                &format!("ingest:doc:{web}:docs/other.md:_root"),
                web,
                "docs/other.md",
                "_root",
                Some(0),
            ),
            doc_chunk(
                &format!("ingest:doc:{api}:docs/other.md:_root"),
                api,
                "docs/other.md",
                "_root",
                Some(0),
            ),
        ];
        let index = build_page_index(&chunks);
        assert_eq!(index.pages.len(), 2, "one page per repo");

        let link = Link::Markdown {
            dest: "other.md".into(),
            fragment: None,
        };
        let from_web = doc_chunk(
            &format!("ingest:doc:{web}:docs/guide.md:_root"),
            web,
            "docs/guide.md",
            "_root",
            Some(0),
        );
        assert_eq!(
            resolve(&link, &from_web, &index),
            Resolution::Page(format!("ingest:doc:{web}:docs/other.md:_root"))
        );
        let from_api = doc_chunk(
            &format!("ingest:doc:{api}:docs/guide.md:_root"),
            api,
            "docs/guide.md",
            "_root",
            Some(0),
        );
        assert_eq!(
            resolve(&link, &from_api, &index),
            Resolution::Page(format!("ingest:doc:{api}:docs/other.md:_root"))
        );
    }

    #[test]
    fn resolve_miss_falls_back_to_placeholder() {
        let index = build_page_index(&[]);
        let citing = doc_chunk("ingest:doc:docs:guide.md:_root", "docs", "guide.md", "_root", Some(0));
        let link = Link::Markdown {
            dest: "nope.md".into(),
            fragment: None,
        };
        assert_eq!(
            resolve(&link, &citing, &index),
            Resolution::Placeholder("nope.md".into())
        );
    }

    #[test]
    fn resolve_same_page_link_is_skipped() {
        let chunks = vec![doc_chunk(
            "ingest:doc:docs:guide.md:_root",
            "docs",
            "guide.md",
            "_root",
            Some(0),
        )];
        let index = build_page_index(&chunks);
        let citing = doc_chunk("ingest:doc:docs:guide.md:intro", "docs", "guide.md", "intro", Some(1));
        let link = Link::Markdown {
            dest: "guide.md".into(),
            fragment: None,
        };
        assert_eq!(resolve(&link, &citing, &index), Resolution::Skip);
    }

    #[test]
    fn resolve_wiki_link_matches_page_id_then_path() {
        let mut by_pid = doc_chunk("ingest:doc:wiki:42:_root", "docs", "p.md", "_root", Some(0));
        by_pid.source_system = Some("wiki".into());
        by_pid.source_page_id = Some("42".into());
        let by_path = doc_chunk("ingest:doc:docs:other.md:_root", "docs", "other.md", "_root", Some(0));
        let index = build_page_index(&[by_pid, by_path]);

        let mut citing = doc_chunk("ingest:doc:wiki:1:_root", "docs", "guide.md", "_root", Some(0));
        citing.source_system = Some("wiki".into());
        citing.source_page_id = Some("1".into());

        // Page-id match.
        let pid = Link::Wiki { target: "42".into() };
        assert_eq!(
            resolve(&pid, &citing, &index),
            Resolution::Page("ingest:doc:wiki:42:_root".into())
        );

        // Path match, with and without the `.md` suffix.
        let bare = Link::Wiki { target: "other".into() };
        assert_eq!(
            resolve(&bare, &citing, &index),
            Resolution::Page("ingest:doc:docs:other.md:_root".into())
        );
        let with_ext = Link::Wiki {
            target: "other.md".into(),
        };
        assert_eq!(
            resolve(&with_ext, &citing, &index),
            Resolution::Page("ingest:doc:docs:other.md:_root".into())
        );
    }

    #[test]
    fn resolve_wiki_link_does_not_join_on_title_slug() {
        // A page exists at `setup-guide.md`; a `[[Setup Guide]]` token slugs to
        // the same value but must NOT join — exact identity only.
        let chunks = vec![doc_chunk(
            "ingest:doc:docs:setup-guide.md:_root",
            "docs",
            "setup-guide.md",
            "_root",
            Some(0),
        )];
        let index = build_page_index(&chunks);
        let citing = doc_chunk("ingest:doc:docs:guide.md:_root", "docs", "guide.md", "_root", Some(0));
        let link = Link::Wiki {
            target: "Setup Guide".into(),
        };
        assert_eq!(
            resolve(&link, &citing, &index),
            Resolution::Placeholder("Setup Guide".into())
        );
    }

    // -------------------------------------------------------------------
    // seed_layer link resolution (temp-DB)
    // -------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn insert_chunk(
        layer: &dyn Layer,
        cid: &str,
        body: &str,
        dir: &str,
        file: &str,
        anchor: &str,
        ordinal: u64,
        system: Option<&str>,
        page_id: Option<&str>,
    ) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        props.insert("source_directory".to_owned(), Value::String(dir.into()));
        props.insert("source_file".to_owned(), Value::String(file.into()));
        props.insert("section_anchor".to_owned(), Value::String(anchor.into()));
        // `ordinal` persists as a string, matching the ingestion contract.
        props.insert("ordinal".to_owned(), Value::String(ordinal.to_string().into()));
        if let Some(s) = system {
            props.insert("source_system".to_owned(), Value::String(s.into()));
        }
        if let Some(p) = page_id {
            props.insert("source_page_id".to_owned(), Value::String(p.into()));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    fn references_to(layer: &dyn Layer, from_cid: &str, to_cid: &str) -> bool {
        let mut params = HashMap::new();
        params.insert("d".to_owned(), Value::String(from_cid.into()));
        params.insert("e".to_owned(), Value::String(to_cid.into()));
        let result = layer
            .execute_query_with_params(
                &format!(
                    "MATCH (a {{canonical_id: $d}})-[r:{REFERENCES_EDGE_TYPE}]->(b {{canonical_id: $e}}) RETURN type(r)"
                ),
                params,
            )
            .unwrap();
        !result.rows().is_empty()
    }

    #[test]
    fn seeds_real_page_edge_for_markdown_link() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let guide = "ingest:doc:docs:guide.md:_root";
        let other = "ingest:doc:docs:other.md:_root";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(
                l,
                guide,
                "See [Other](other.md).",
                "docs",
                "guide.md",
                "_root",
                0,
                None,
                None,
            );
            insert_chunk(l, other, "Other page.", "docs", "other.md", "_root", 0, None, None);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", true, false).unwrap();
        assert_eq!(counts.link_page_edges, 1, "resolved to the real page");
        assert_eq!(counts.link_placeholder_edges, 0, "no placeholder minted");
        assert_eq!(counts.referents_minted, 0);

        let l = stack.get_layer("alice").unwrap();
        assert!(references_to(l, guide, other), "guide -> other page edge");
        assert!(
            !reference_node_exists(l, &reference_canonical_id("other.md", "alice")),
            "a real-page hit must not mint a placeholder"
        );
    }

    #[test]
    fn seeds_wiki_link_and_placeholder_for_dangling() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let guide = "ingest:doc:docs:guide.md:_root";
        let other = "ingest:doc:docs:other.md:_root";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(
                l,
                guide,
                "[[other]] and [gone](nope.md).",
                "docs",
                "guide.md",
                "_root",
                0,
                None,
                None,
            );
            insert_chunk(l, other, "Other page.", "docs", "other.md", "_root", 0, None, None);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", true, false).unwrap();
        assert_eq!(counts.link_page_edges, 1, "wiki-link resolved to other.md");
        assert_eq!(counts.link_placeholder_edges, 1, "dangling nope.md placeholdered");

        let l = stack.get_layer("alice").unwrap();
        assert!(references_to(l, guide, other));
        assert!(references_to(l, guide, &reference_canonical_id("nope.md", "alice")));
    }

    #[test]
    fn link_seeding_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(
                l,
                "ingest:doc:docs:guide.md:_root",
                "[Other](other.md)",
                "docs",
                "guide.md",
                "_root",
                0,
                None,
                None,
            );
            insert_chunk(
                l,
                "ingest:doc:docs:other.md:_root",
                "x",
                "docs",
                "other.md",
                "_root",
                0,
                None,
                None,
            );
        }

        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", true, false).unwrap();
        }
        let second = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", true, false).unwrap()
        };
        assert_eq!(second.link_page_edges, 0, "no new page edge on re-run");
        assert_eq!(second.edges_already_linked, 1);
    }

    #[test]
    fn dry_run_links_report_but_write_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let guide = "ingest:doc:docs:guide.md:_root";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(
                l,
                guide,
                "[Other](other.md) and [gone](nope.md)",
                "docs",
                "guide.md",
                "_root",
                0,
                None,
                None,
            );
            insert_chunk(
                l,
                "ingest:doc:docs:other.md:_root",
                "x",
                "docs",
                "other.md",
                "_root",
                0,
                None,
                None,
            );
        }

        let counts = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            seed_layer(&stack, "alice", true, true).unwrap()
        };
        assert_eq!(counts.link_page_edges, 1, "dry-run reports the would-be page edge");
        assert_eq!(
            counts.link_placeholder_edges, 1,
            "dry-run reports the would-be placeholder edge"
        );

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(
            !references_to(l, guide, "ingest:doc:docs:other.md:_root"),
            "dry-run wrote no edge"
        );
        assert!(
            !reference_node_exists(l, &reference_canonical_id("nope.md", "alice")),
            "dry-run minted no placeholder"
        );
    }

    #[test]
    fn token_and_link_edges_coexist_and_count_distinctly() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let guide = "ingest:doc:docs:guide.md:_root";
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(
                l,
                guide,
                "Implements FOO-1; see [Other](other.md).",
                "docs",
                "guide.md",
                "_root",
                0,
                None,
                None,
            );
            insert_chunk(
                l,
                "ingest:doc:docs:other.md:_root",
                "x",
                "docs",
                "other.md",
                "_root",
                0,
                None,
                None,
            );
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", true, false).unwrap();
        assert_eq!(counts.references_found, 1, "FOO-1 token");
        assert_eq!(counts.link_page_edges, 1, "other.md link");
        assert_eq!(counts.edges_created, 2, "token edge + link edge");
    }

    #[test]
    fn metadata_less_chunk_is_token_scanned_but_link_skipped() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            // No source_directory/source_file: predates the metadata contract.
            insert_doc_node(l, "ingest:doc:legacy", "Implements FOO-1; see [Other](other.md).");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&stack, "alice", true, false).unwrap();
        assert_eq!(counts.references_found, 1, "token still scanned");
        assert_eq!(counts.link_page_edges, 0);
        assert_eq!(counts.link_placeholder_edges, 0, "no link edges without coordinates");
    }
}
