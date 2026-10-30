//! Resolving the `cites` entries of a section through the page rule.
//!
//! An entry is a citation (`kind: cite`, an `elastane:` address of a section) or a link (`kind: link`, a `.md` path or
//! a wiki-link name). Both resolve against the pages of every visible layer. A page answers through the page rule, so
//! the layer that a page read would pick is the layer that answers.
//!
//! A citation resolves exactly, by its page key and section anchor. A link tries its steps in order, and the first step
//! with any live page decides:
//!
//! - `exact`: the candidate page keys the entry's own text builds. A candidate is also reached through the path alias a
//!   page-ID page carries.
//! - `slug`: a wiki citer's name, normalized with the page-name recipe.
//! - `filename`: a name that matches the end of a path in the citer's namespace.
//! - `alias`: a name that a page in the citer's namespace declares in its frontmatter.
//!
//! One page gives `resolved`. Several give `ambiguous`, and none is picked. No live page but a retired one gives
//! `retired`, with the live successor when the lineage walk finds one. Nothing at all gives `missing`. Titles are never
//! matched.
//!
//! The resolver reads a [`PageScan`] that the caller already holds. The index of aliases and paths is built from that
//! scan on the first link that needs it, and once per resolver.

use std::collections::{BTreeSet, HashMap, HashSet};

use elastane_core::{
    Layer, PageNamespace, WIKI_PAGE_ID_PREFIX, mint_doc_page_key, mint_wiki_page_key, parse_section_id, slug_segment,
    wiki_section_anchor,
};
use elastane_engine::lineage::find_live_successor;
use grafeo::Value;
use grafeo_common::types::PropertyKey;

use super::{
    CITATION_RESOLVE_LIMIT, PageContext, PageScan, SectionPlan, choose, order_visible_layers, plan_sections,
    supplying_chunk, text_of,
};
use crate::page_links::{LinkKind, LinkSyntax, percent_decode};
use crate::slug::slug_section_anchor;

/// The most retired sections of one page that a link's lineage walk starts from.
const RETIRED_WALK_SECTIONS: usize = 8;

/// How an entry resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CitationStatus {
    /// Exactly one page answers, in the layer the page rule picks.
    Resolved,
    /// More than one page answers. None is picked.
    Ambiguous,
    /// The page or section is retired. A successor may have been found.
    Retired,
    /// No visible layer holds the page or section, live or retired.
    Missing,
    /// The read did not resolve it. The note says why.
    Unchecked,
}

impl CitationStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Ambiguous => "ambiguous",
            Self::Retired => "retired",
            Self::Missing => "missing",
            Self::Unchecked => "unchecked",
        }
    }
}

/// How a link's target was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatchKind {
    /// The page key the entry names, or a key built from its text.
    Exact,
    /// A path in the citer's namespace ends in the name.
    Filename,
    /// The name, normalized as a page slug.
    Slug,
    /// A page in the citer's namespace declares the name in its frontmatter.
    Alias,
}

impl MatchKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Filename => "filename",
            Self::Slug => "slug",
            Self::Alias => "alias",
        }
    }
}

/// A page that an entry could name, and the layers that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub page_key: String,
    /// Every visible layer with a live section of the page, most authoritative first.
    pub layers: Vec<String>,
}

/// One entry of a section's `cites` and how it resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Citation {
    pub kind: LinkKind,
    pub syntax: Option<LinkSyntax>,
    pub target: Option<String>,
    pub fragment: Option<String>,
    pub raw: String,
    pub redacted: bool,
    pub status: CitationStatus,
    pub match_kind: Option<MatchKind>,
    /// The page that a `resolved` entry names, or the retired page that a `retired` one names.
    pub page: Option<String>,
    /// The section a link's fragment names, when it names exactly one.
    pub section: Option<String>,
    /// For `ambiguous`, every page the entry could name.
    pub candidates: Vec<Candidate>,
    /// The layer of the resolved copy, or of the retired section.
    pub layer: Option<String>,
    /// The target section sits among older chunks. It is not the flag of the citing section.
    pub probably_stale: bool,
    /// The live node that supersedes a retired section.
    pub successor: Option<String>,
    pub note: Option<String>,
}

/// An entry of a chunk's stored `cites`, before it is resolved.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct LinkRef {
    pub(super) kind: LinkKind,
    pub(super) syntax: LinkSyntax,
    pub(super) target: Option<String>,
    fragment: Option<String>,
    raw: String,
    /// The server redacted the entry, so it holds no target, fragment or text.
    pub(super) redacted: bool,
}

/// The entries of a chunk's stored `cites`. An entry that is not a map, or whose kind or syntax is unknown, is left out.
pub(super) fn link_refs(value: Option<&Value>) -> Vec<LinkRef> {
    let Some(Value::List(entries)) = value else {
        return Vec::new();
    };
    let field =
        |map: &std::collections::BTreeMap<PropertyKey, Value>, name: &str| text_of(map.get(&PropertyKey::from(name)));
    entries
        .iter()
        .filter_map(|entry| {
            let Value::Map(map) = entry else { return None };
            let kind = match field(map, "kind")?.as_str() {
                "cite" => LinkKind::Cite,
                "link" => LinkKind::Link,
                _ => return None,
            };
            let syntax = match field(map, "syntax")?.as_str() {
                "md" => LinkSyntax::Md,
                "wiki" => LinkSyntax::Wiki,
                _ => return None,
            };
            if matches!(map.get(&PropertyKey::from("redacted")), Some(Value::Bool(true))) {
                return Some(LinkRef {
                    kind,
                    syntax,
                    target: None,
                    fragment: None,
                    raw: String::new(),
                    redacted: true,
                });
            }
            Some(LinkRef {
                kind,
                syntax,
                target: field(map, "target"),
                fragment: field(map, "fragment"),
                raw: field(map, "raw").unwrap_or_default(),
                redacted: false,
            })
        })
        .collect()
}

/// The citing file, as far as link resolution reads it.
///
/// A wiki citer resolves names in the wiki namespace. A document citer has the source system its page-ID pages live in,
/// and the first segment of the path keys of its files. A path-form citer takes the second from its own page key, and
/// has no source system. A page-ID citer takes the first from its own page key and the second from its path alias, when
/// it has one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Origin {
    Wiki,
    Doc {
        system: Option<String>,
        path_ns: Option<String>,
    },
}

impl Origin {
    /// `canonical_id` is the ID of any chunk of the citing page. The other arguments are read from the citing chunks.
    ///
    /// No candidate key is built from a stored `source_*` property, since a caller can set those on any note. A
    /// path-form citer names no source system, because its ID carries none.
    pub(super) fn of(canonical_id: &str, path_alias: Option<&str>, page_id_form: bool) -> Self {
        let Some(parsed) = parse_section_id(canonical_id) else {
            return Self::Doc {
                system: None,
                path_ns: None,
            };
        };
        if parsed.namespace == PageNamespace::WikiPage {
            return Self::Wiki;
        }
        if page_id_form {
            return Self::Doc {
                system: Some(parsed.first_segment.to_owned()),
                path_ns: path_alias.and_then(alias_namespace),
            };
        }
        Self::Doc {
            system: None,
            path_ns: Some(parsed.first_segment.to_owned()),
        }
    }
}

/// The first keying segment of a path-form page key.
fn alias_namespace(alias: &str) -> Option<String> {
    let probe = format!("{alias}:x");
    let parsed = parse_section_id(&probe)?;
    (parsed.namespace == PageNamespace::IngestDoc).then(|| parsed.first_segment.to_owned())
}

/// What one distinct entry resolved to. Shared by every section that holds the same entry.
#[derive(Clone)]
struct Resolution {
    status: CitationStatus,
    match_kind: Option<MatchKind>,
    page: Option<String>,
    section: Option<String>,
    candidates: Vec<Candidate>,
    layer: Option<String>,
    probably_stale: bool,
    successor: Option<String>,
    note: Option<String>,
}

impl Resolution {
    fn of(status: CitationStatus) -> Self {
        Self {
            status,
            match_kind: None,
            page: None,
            section: None,
            candidates: Vec::new(),
            layer: None,
            probably_stale: false,
            successor: None,
            note: None,
        }
    }

    fn unchecked(note: String) -> Self {
        Self {
            note: Some(note),
            ..Self::of(CitationStatus::Unchecked)
        }
    }

    fn missing(note: &str) -> Self {
        Self {
            note: Some(note.to_owned()),
            ..Self::of(CitationStatus::Missing)
        }
    }
}

/// What the resolver caches an entry under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ResolveKey {
    Cite {
        page_key: String,
        anchor: String,
    },
    Link {
        syntax: LinkSyntax,
        target: String,
        fragment: Option<String>,
        origin: Origin,
    },
}

/// A page of the namespace, as link steps read it.
struct IndexedPage {
    key: String,
    /// The first keying segment of the path keys it answers in, or [`WIKI_PAGE_ID_PREFIX`] for a wiki page.
    namespace: String,
    /// The names a file-name link can use for a document page, from [`file_names_of`]. A wiki page has none.
    file_names: BTreeSet<String>,
    /// The lowercased, trimmed names its frontmatter declares.
    aliases: Vec<String>,
}

/// The names a file-name link can use for a document path.
///
/// `path` is lowercase. A name matches when the path equals it or ends in `/` and it, with or without the `.md` the path
/// ends in, or when it is the file stem. This one function is the whole rule. The backlinks prefilter reads the same
/// set, so it can never reject a name that the resolver would accept.
pub(super) fn file_names_of(path: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = path;
    loop {
        names.insert(rest.to_owned());
        if let Some(bare) = rest.strip_suffix(".md") {
            names.insert(bare.to_owned());
        }
        match rest.split_once('/') {
            Some((_, tail)) => rest = tail,
            None => break,
        }
    }
    let base = path.rsplit('/').next().unwrap_or(path);
    names.insert(base.rsplit_once('.').map_or(base, |(stem, _)| stem).to_owned());
    names
}

/// The pages of a scan, indexed by what link steps look up. It is built from each page's chosen version, once.
#[derive(Default)]
struct LinkIndex {
    /// Pages by the path alias their chosen version carries.
    by_alias: HashMap<String, Vec<String>>,
    pages: Vec<IndexedPage>,
}

impl LinkIndex {
    fn build(scan: &PageScan) -> Self {
        let mut index = Self::default();
        for key in scan.page_keys() {
            if scan.undecidable(key).is_some() {
                continue;
            }
            let versions = scan.versions(key);
            let Some((chosen, _)) = choose(&versions, None) else {
                continue;
            };
            let plans = plan_sections(versions[chosen].rows);
            let Some(row) = supplying_chunk(&plans) else {
                continue;
            };
            let probe = format!("{key}:x");
            let Some(parsed) = parse_section_id(&probe) else {
                continue;
            };
            if let Some(alias) = &row.path_alias {
                index.by_alias.entry(alias.clone()).or_default().push(key.to_owned());
            }
            let aliases: Vec<String> = row
                .aliases
                .iter()
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
                .collect();
            let (namespace, path) = match parsed.namespace {
                PageNamespace::WikiPage => (WIKI_PAGE_ID_PREFIX.to_owned(), None),
                // A path alias carries the file's path. A page-ID page without one has no path to match.
                PageNamespace::IngestDoc => match &row.path_alias {
                    Some(alias) => {
                        let alias_probe = format!("{alias}:x");
                        match parse_section_id(&alias_probe) {
                            Some(a) => (a.first_segment.to_owned(), a.second_segment.map(str::to_lowercase)),
                            None => continue,
                        }
                    }
                    None if row.page_id_form => continue,
                    None => (
                        parsed.first_segment.to_owned(),
                        parsed.second_segment.map(str::to_lowercase),
                    ),
                },
            };
            index.pages.push(IndexedPage {
                key: key.to_owned(),
                namespace,
                file_names: path.as_deref().map(file_names_of).unwrap_or_default(),
                aliases,
            });
        }
        index
    }

    /// The pages of `namespace` whose path ends in the name, or whose file stem is the name.
    fn filename_matches(&self, namespace: &str, name: &str) -> Vec<String> {
        let name = name.to_lowercase();
        self.pages
            .iter()
            .filter(|page| page.namespace == namespace && page.file_names.contains(&name))
            .map(|page| page.key.clone())
            .collect()
    }

    /// The pages of `namespace` whose frontmatter declares the name.
    fn alias_matches(&self, namespace: &str, name: &str) -> Vec<String> {
        let name = name.trim().to_lowercase();
        self.pages
            .iter()
            .filter(|page| page.namespace == namespace && page.aliases.contains(&name))
            .map(|page| page.key.clone())
            .collect()
    }
}

/// One step of a link's resolution: the page keys it looks up, and how a match is reported.
struct Step {
    kind: MatchKind,
    keys: Vec<String>,
}

/// A live page that a step found.
struct LivePage {
    key: String,
    chosen_layer: String,
    layers: Vec<String>,
}

/// Resolves the entries of sections through the page rule.
///
/// An entry names a page, and the version that answers is the one a default read of that page picks, whatever layer the
/// citing read came from. The scan gives every page of every visible layer, so no page is read again.
///
/// Two bounds keep the cost and the reply size in check, and both are [`CITATION_RESOLVE_LIMIT`]. A call resolves at
/// most that many distinct entries, and a section lists at most that many. The rest of a section collapses into one
/// unchecked summary entry. A failure to resolve one entry leaves it unchecked and never fails the read.
pub(crate) struct LinkResolver<'a, 'c> {
    ctx: &'c PageContext<'a>,
    scan: &'c PageScan,
    /// The visible layers, most authoritative first, or why they could not be ordered.
    ordered: Result<Vec<String>, String>,
    index: Option<LinkIndex>,
    resolved: HashMap<ResolveKey, Resolution>,
    /// The most distinct entries the resolver resolves.
    distinct_limit: usize,
}

impl<'a, 'c> LinkResolver<'a, 'c> {
    pub(super) fn new(ctx: &'c PageContext<'a>, scan: &'c PageScan) -> Self {
        Self {
            ctx,
            scan,
            ordered: order_visible_layers(ctx.stack, ctx.visible),
            index: None,
            resolved: HashMap::new(),
            distinct_limit: CITATION_RESOLVE_LIMIT,
        }
    }

    /// A resolver with no bound on distinct entries.
    ///
    /// A backlinks call resolves only the entries that could name its target, so a popular target may have more than
    /// [`CITATION_RESOLVE_LIMIT`] of them. An entry past a bound would be dropped from the answer, and that would hide
    /// a link.
    pub(super) fn unbounded(ctx: &'c PageContext<'a>, scan: &'c PageScan) -> Self {
        Self {
            distinct_limit: usize::MAX,
            ..Self::new(ctx, scan)
        }
    }

    /// Resolves one section's entries, in order. The overflow past either bound is counted and not listed.
    pub(super) fn resolve_section(&mut self, links: &[LinkRef], origin: &Origin) -> Vec<Citation> {
        let mut listed = Vec::new();
        let mut overflow = 0usize;
        for link in links {
            if listed.len() >= CITATION_RESOLVE_LIMIT {
                overflow += 1;
                continue;
            }
            match self.resolve(link, origin) {
                Some(citation) => listed.push(citation),
                None => overflow += 1,
            }
        }
        if overflow > 0 {
            listed.push(Citation {
                kind: LinkKind::Cite,
                syntax: None,
                target: None,
                fragment: None,
                raw: String::new(),
                redacted: false,
                status: CitationStatus::Unchecked,
                match_kind: None,
                page: None,
                section: None,
                candidates: Vec::new(),
                layer: None,
                probably_stale: false,
                successor: None,
                note: Some(format!(
                    "{overflow} more citations in this section were not resolved. A read lists at most \
                     {CITATION_RESOLVE_LIMIT} entries per section and resolves at most {CITATION_RESOLVE_LIMIT} \
                     distinct ones"
                )),
            });
        }
        listed
    }

    /// `None` when the entry is past the bound on distinct entries.
    pub(super) fn resolve(&mut self, link: &LinkRef, origin: &Origin) -> Option<Citation> {
        let key = match (link.redacted, link.kind, &link.target, &link.fragment) {
            (true, ..) => None,
            (false, LinkKind::Cite, Some(page_key), Some(anchor)) => Some(ResolveKey::Cite {
                page_key: page_key.clone(),
                anchor: anchor.clone(),
            }),
            (false, LinkKind::Link, Some(target), _) => Some(ResolveKey::Link {
                syntax: link.syntax,
                target: target.clone(),
                fragment: link.fragment.clone(),
                origin: origin.clone(),
            }),
            _ => None,
        };
        let resolution = match key {
            Some(key) => {
                if !self.resolved.contains_key(&key) && self.resolved.len() >= self.distinct_limit {
                    return None;
                }
                self.resolve_cached(key)
            }
            None if link.redacted => {
                Resolution::unchecked("the server redacted this entry, so its target is not stored".to_owned())
            }
            None if link.kind == LinkKind::Cite => Resolution::missing("the address names no page and section"),
            None => Resolution::missing("the link names no page that the citing file can reach"),
        };
        Some(Citation {
            kind: link.kind,
            syntax: Some(link.syntax),
            target: link.target.clone(),
            fragment: link.fragment.clone(),
            raw: link.raw.clone(),
            redacted: link.redacted,
            status: resolution.status,
            match_kind: resolution.match_kind,
            page: resolution.page,
            section: resolution.section,
            candidates: resolution.candidates,
            layer: resolution.layer,
            probably_stale: resolution.probably_stale,
            successor: resolution.successor,
            note: resolution.note,
        })
    }

    fn resolve_cached(&mut self, key: ResolveKey) -> Resolution {
        if let Some(found) = self.resolved.get(&key) {
            return found.clone();
        }
        let outcome = match &key {
            ResolveKey::Cite { page_key, anchor } => self.resolve_cite(page_key, anchor),
            ResolveKey::Link {
                syntax,
                target,
                fragment,
                origin,
            } => self.resolve_link(*syntax, target, fragment.as_deref(), origin),
        };
        let resolution =
            outcome.unwrap_or_else(|e| Resolution::unchecked(format!("the entry could not be resolved: {e}")));
        self.resolved.insert(key, resolution.clone());
        resolution
    }

    fn layers(&self) -> Result<Vec<String>, String> {
        self.ordered.clone()
    }

    // ── Citations ───────────────────────────────────────────────────

    fn resolve_cite(&mut self, page_key: &str, anchor: &str) -> Result<Resolution, String> {
        let ctx = self.ctx;
        let scan = self.scan;
        if scan.undecidable(page_key).is_some() {
            return Ok(Resolution::unchecked(
                "a node of the cited page holds a malformed decree, so its version cannot be decided".to_owned(),
            ));
        }
        let versions = scan.versions(page_key);
        let chosen = choose(&versions, None).map(|(i, _)| i);
        if let Some(i) = chosen {
            let version = &versions[i];
            if let Some(plan) = plan_sections(version.rows).into_iter().find(|p| p.anchor == anchor) {
                return Ok(Resolution {
                    match_kind: Some(MatchKind::Exact),
                    page: Some(page_key.to_owned()),
                    section: Some(anchor.to_owned()),
                    layer: Some(version.layer.to_owned()),
                    probably_stale: plan.probably_stale,
                    ..Resolution::of(CitationStatus::Resolved)
                });
            }
        }
        // The page rule picked a copy that lacks the section, or no layer holds the page. A retired section is looked
        // for in the picked copy's layer alone, since a lower layer's copy of the page is shadowed.
        let layers: Vec<String> = match chosen {
            Some(i) => vec![versions[i].layer.to_owned()],
            None => self.layers()?,
        };
        for layer_id in layers {
            let layer = ctx
                .stack
                .get_layer(&layer_id)
                .ok_or_else(|| format!("layer not found: {layer_id}"))?;
            let retired = retired_section_ids(layer, page_key, anchor)?;
            if retired.is_empty() {
                continue;
            }
            let found = find_live_successor(layer, &retired).map_err(|e| e.to_string())?;
            return Ok(Resolution {
                match_kind: Some(MatchKind::Exact),
                page: Some(page_key.to_owned()),
                section: Some(anchor.to_owned()),
                layer: Some(layer_id),
                note: successor_note(found.as_ref()),
                successor: found.map(|f| f.canonical_id),
                ..Resolution::of(CitationStatus::Retired)
            });
        }
        Ok(Resolution::of(CitationStatus::Missing))
    }

    // ── Links ───────────────────────────────────────────────────────

    fn index(&mut self) -> &LinkIndex {
        let scan = self.scan;
        self.index.get_or_insert_with(|| LinkIndex::build(scan))
    }

    /// The steps of a link, in order. A step that has no key to look up is left out.
    fn steps(&mut self, syntax: LinkSyntax, target: &str, origin: &Origin) -> Vec<Step> {
        let mut steps = Vec::new();
        if syntax == LinkSyntax::Md {
            // A `.md` link names a key. The name-based steps are for wiki-links.
            steps.push(Step {
                kind: MatchKind::Exact,
                keys: vec![target.to_owned()],
            });
            return steps;
        }
        let name = target.trim();
        let exact: Vec<String> = match origin {
            Origin::Wiki => mint_wiki_page_key(name).into_iter().collect(),
            Origin::Doc { system, path_ns } => {
                let mut keys = Vec::new();
                if let Some(system) = system {
                    keys.extend(mint_doc_page_key(system, name));
                }
                if let Some(namespace) = path_ns {
                    for candidate in [name.to_owned(), format!("{name}.md")] {
                        keys.extend(mint_doc_page_key(namespace, &candidate));
                    }
                }
                keys
            }
        };
        let tried: HashSet<String> = exact.iter().cloned().collect();
        steps.push(Step {
            kind: MatchKind::Exact,
            keys: exact,
        });
        match origin {
            Origin::Wiki => {
                if let Ok(key) = mint_wiki_page_key(&slug_segment(name))
                    && !tried.contains(&key)
                {
                    steps.push(Step {
                        kind: MatchKind::Slug,
                        keys: vec![key],
                    });
                }
                let keys = self.index().alias_matches(WIKI_PAGE_ID_PREFIX, name);
                steps.push(Step {
                    kind: MatchKind::Alias,
                    keys,
                });
            }
            Origin::Doc { path_ns, .. } => {
                if let Some(namespace) = path_ns {
                    let index = self.index();
                    let by_name = index.filename_matches(namespace, name);
                    let by_alias = index.alias_matches(namespace, name);
                    steps.push(Step {
                        kind: MatchKind::Filename,
                        keys: by_name,
                    });
                    steps.push(Step {
                        kind: MatchKind::Alias,
                        keys: by_alias,
                    });
                }
            }
        }
        steps
    }

    /// The live pages that a step's keys name, each key also standing for the pages whose path alias it is.
    fn live_pages(&mut self, keys: &[String]) -> Result<Vec<LivePage>, String> {
        let scan = self.scan;
        let mut wanted: Vec<String> = Vec::new();
        for key in keys {
            wanted.push(key.clone());
            if let Some(aliased) = self.index().by_alias.get(key) {
                wanted.extend(aliased.iter().cloned());
            }
        }
        let mut seen = HashSet::new();
        let mut live = Vec::new();
        for key in wanted {
            if !seen.insert(key.clone()) {
                continue;
            }
            if scan.undecidable(&key).is_some() {
                return Err(format!(
                    "a node of the page `{key}` holds a malformed decree, so its version cannot be decided"
                ));
            }
            let versions = scan.versions(&key);
            if let Some((chosen, _)) = choose(&versions, None) {
                live.push(LivePage {
                    chosen_layer: versions[chosen].layer.to_owned(),
                    layers: versions.iter().map(|v| v.layer.to_owned()).collect(),
                    key,
                });
            }
        }
        Ok(live)
    }

    fn resolve_link(
        &mut self,
        syntax: LinkSyntax,
        target: &str,
        fragment: Option<&str>,
        origin: &Origin,
    ) -> Result<Resolution, String> {
        let steps = self.steps(syntax, target, origin);
        // Keys that could name a page with retired sections: the ones a step builds from the entry's own text.
        let mut retired_candidates: Vec<(MatchKind, String)> = Vec::new();
        for step in &steps {
            if step.keys.is_empty() {
                continue;
            }
            let mut live = match self.live_pages(&step.keys) {
                Ok(live) => live,
                Err(why) => return Ok(Resolution::unchecked(why)),
            };
            if matches!(step.kind, MatchKind::Exact | MatchKind::Slug) {
                retired_candidates.extend(step.keys.iter().map(|key| (step.kind, key.clone())));
            }
            match live.len() {
                0 => {}
                1 => {
                    let page = live.remove(0);
                    return Ok(self.resolved_link(step.kind, page, fragment));
                }
                _ => {
                    let note = format!(
                        "{} pages answer the link, and none is picked. Name the page by its key",
                        live.len()
                    );
                    return Ok(Resolution {
                        match_kind: Some(step.kind),
                        candidates: live
                            .into_iter()
                            .map(|page| Candidate {
                                page_key: page.key,
                                layers: page.layers,
                            })
                            .collect(),
                        note: Some(note),
                        ..Resolution::of(CitationStatus::Ambiguous)
                    });
                }
            }
        }
        self.retired_link(&retired_candidates)
    }

    /// One live page answers. A fragment that names exactly one of its sections narrows the link to that section.
    fn resolved_link(&self, kind: MatchKind, page: LivePage, fragment: Option<&str>) -> Resolution {
        let mut resolution = Resolution {
            match_kind: Some(kind),
            layer: Some(page.chosen_layer.clone()),
            ..Resolution::of(CitationStatus::Resolved)
        };
        if let Some(fragment) = fragment {
            let (section, stale, note) = self.locate_section(&page, fragment);
            resolution.section = section;
            resolution.probably_stale = stale;
            resolution.note = note;
        }
        resolution.page = Some(page.key);
        resolution
    }

    /// The section that a heading fragment names in the chosen version of a page.
    ///
    /// The fragment is normalized with the recipe of the page's namespace. It matches the last segment of an anchor,
    /// since a fragment names the last heading only. Anything but one match leaves the link on the page.
    fn locate_section(&self, page: &LivePage, fragment: &str) -> (Option<String>, bool, Option<String>) {
        let decoded = percent_decode(fragment);
        let wanted = if page.key.starts_with(WIKI_PAGE_ID_PREFIX) {
            wiki_section_anchor(&[decoded.trim().to_owned()]).unwrap_or_default()
        } else {
            slug_section_anchor(&[decoded.trim().to_owned()])
        };
        if wanted.is_empty() {
            return (None, false, None);
        }
        let versions = self.scan.versions(&page.key);
        let Some(version) = versions.iter().find(|v| v.layer == page.chosen_layer) else {
            return (None, false, None);
        };
        let plans = plan_sections(version.rows);
        let matched: Vec<&SectionPlan<'_>> = plans
            .iter()
            .filter(|plan| plan.anchor.rsplit('/').next() == Some(wanted.as_str()))
            .collect();
        match matched.as_slice() {
            [only] => (Some(only.anchor.to_owned()), only.probably_stale, None),
            [] => (
                None,
                false,
                Some(format!(
                    "no section of the page matches `#{fragment}`, so the link names the page"
                )),
            ),
            many => (
                None,
                false,
                Some(format!(
                    "{} sections of the page match `#{fragment}`, so the link names the page",
                    many.len()
                )),
            ),
        }
    }

    /// No candidate has a live page. Looks for retired sections of the candidates, in order, in the visible layers.
    fn retired_link(&mut self, candidates: &[(MatchKind, String)]) -> Result<Resolution, String> {
        let ctx = self.ctx;
        let ordered = self.layers()?;
        let mut seen = HashSet::new();
        let mut first: Option<Resolution> = None;
        let mut also_retired = 0usize;
        for (kind, key) in candidates {
            if !seen.insert(key.as_str()) {
                continue;
            }
            for layer_id in &ordered {
                let layer = ctx
                    .stack
                    .get_layer(layer_id)
                    .ok_or_else(|| format!("layer not found: {layer_id}"))?;
                let retired = retired_page_ids(layer, key)?;
                if retired.is_empty() {
                    continue;
                }
                if first.is_some() {
                    also_retired += 1;
                    break;
                }
                let mut found = None;
                for id in &retired {
                    found = find_live_successor(layer, std::slice::from_ref(id)).map_err(|e| e.to_string())?;
                    if found.is_some() {
                        break;
                    }
                }
                first = Some(Resolution {
                    match_kind: Some(*kind),
                    page: Some(key.clone()),
                    layer: Some(layer_id.clone()),
                    note: successor_note(found.as_ref()),
                    successor: found.map(|f| f.canonical_id),
                    ..Resolution::of(CitationStatus::Retired)
                });
                break;
            }
        }
        let Some(mut resolution) = first else {
            return Ok(Resolution::of(CitationStatus::Missing));
        };
        if also_retired > 0 {
            let extra = format!(
                "{} other candidate pages are retired too, and the first is named",
                also_retired
            );
            resolution.note = Some(match resolution.note.take() {
                Some(note) => format!("{note}. {extra}"),
                None => extra,
            });
        }
        Ok(resolution)
    }
}

/// The walk names one successor. Says so when it set others aside, so a pick is never silent.
fn successor_note(found: Option<&elastane_engine::lineage::LiveSuccessor>) -> Option<String> {
    found.filter(|f| f.others > 0).map(|f| {
        format!(
            "{} live successors were found, and the smallest ID is named",
            f.others + 1
        )
    })
}

/// The IDs of the retired chunks in an ID range, as the section addresses they belong to under `page_key`.
fn retired_ids_in(
    layer: &dyn Layer,
    lo: String,
    hi: String,
    page_key: &str,
    anchor: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(lo.into()));
    params.insert("hi".to_owned(), Value::String(hi.into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NOT NULL \
             RETURN DISTINCT n.canonical_id",
            params,
        )
        .map_err(|e| format!("layer `{}` could not be scanned: {e}", layer.id().as_str()))?;
    let mut ids: Vec<String> = result
        .rows()
        .iter()
        .filter_map(|row| match row.first() {
            Some(Value::String(id)) => Some(id.to_string()),
            _ => None,
        })
        .filter(|id| {
            parse_section_id(id).is_some_and(|p| p.page_key == page_key && anchor.is_none_or(|a| p.anchor == a))
        })
        .collect();
    ids.sort();
    Ok(ids)
}

/// The IDs of the retired chunks of one section in one layer. A section's chunks share its anchor, and a split section's
/// chunks carry a `#` suffix.
fn retired_section_ids(layer: &dyn Layer, page_key: &str, anchor: &str) -> Result<Vec<String>, String> {
    let lo = format!("{page_key}:{anchor}");
    // Every ID that starts with the address sorts below the address followed by the highest code point.
    let hi = format!("{lo}\u{10FFFF}");
    retired_ids_in(layer, lo, hi, page_key, Some(anchor))
}

/// One retired chunk ID for each section of a page that a layer holds retired, in ID order.
fn retired_page_ids(layer: &dyn Layer, page_key: &str) -> Result<Vec<String>, String> {
    // Every section ID of the page starts with the key and a colon. A semicolon sorts right after a colon.
    let ids = retired_ids_in(layer, format!("{page_key}:"), format!("{page_key};"), page_key, None)?;
    let mut anchors = BTreeSet::new();
    Ok(ids
        .into_iter()
        .filter(|id| parse_section_id(id).is_some_and(|p| anchors.insert(p.anchor.to_owned())))
        .take(RETIRED_WALK_SECTIONS)
        .collect())
}
