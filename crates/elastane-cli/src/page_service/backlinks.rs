//! Backlinks: the pages that link to a page or a section.
//!
//! A link lives on its citing section as a `cites` entry, so nothing stores the reverse direction. A backlinks call
//! reads the entries of every live section in every visible layer, keeps the ones that could name the target, and
//! resolves those through the same resolver that `page_get` uses. An entry counts when it resolves to the target, or
//! when it is ambiguous among pages that include it, or when it is retired and the target supersedes what it named.
//!
//! Only the version of a citing page that a page read would pick is read, or the named layer's version. A shadowed
//! draft is therefore invisible to a default call, as it is to a search.
//!
//! The scan covers every layer on every call, and the cursor and the limit do not shrink it. They bound the resolving.

use std::collections::{BTreeSet, HashSet};
use std::ops::Bound;

use elastane_core::{PageNamespace, parse_section_id, slug_segment};
use elastane_engine::lineage::find_page_predecessors;
use tracing::debug;

use super::links::{Citation, CitationStatus, LinkRef, LinkResolver, MatchKind, Origin, file_names_of};
use super::{
    Holder, PAGE_LIST_DEFAULT_LIMIT, PAGE_LIST_MAX_LIMIT, PageContext, PageError, PageScan, ScanDepth, SectionPlan,
    UndecidablePage, Version, choose, load_scan_at, page_title_and_url, plan_sections, resolve_target, supplying_chunk,
};
use crate::copy_policy::require_visible_layer;
use crate::page_links::{LinkKind, LinkSyntax};

/// One entry of a citing section that names the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BacklinkEntry {
    /// The anchor of the citing section.
    pub section: String,
    pub kind: LinkKind,
    pub syntax: Option<LinkSyntax>,
    pub match_kind: Option<MatchKind>,
    /// The cited anchor for a `cite`. The heading fragment as written for a link.
    pub fragment: Option<String>,
    pub raw: String,
    pub status: CitationStatus,
    /// The page the entry names, which is the target or a page it superseded.
    pub page: Option<String>,
    /// The section of the target that the entry names, when it names exactly one.
    pub target_section: Option<String>,
    /// For `retired`, the live node that supersedes what the entry named.
    pub successor: Option<String>,
    pub note: Option<String>,
    /// The citing section is probably stale. It is not the flag of the section that the entry names.
    pub probably_stale: bool,
}

/// One citing page, with the entries of its sections that name the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BacklinkRow {
    pub page_key: String,
    pub title: Option<String>,
    /// The layer whose version of the citing page was read.
    pub layer: String,
    /// Every visible layer with a live section of the citing page, most authoritative first. The version token is
    /// left out.
    pub holders: Vec<Holder>,
    pub entries: Vec<BacklinkEntry>,
}

/// The answer to a backlinks call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Backlinks {
    pub page_key: String,
    /// The anchor, when the target was a section address.
    pub section: Option<String>,
    /// A visible layer holds a live section of the target page.
    pub target_live: bool,
    /// The layer whose version of the target a default read picks.
    pub target_layer: Option<String>,
    /// Every visible layer with a live section of the target page, most authoritative first.
    pub target_holders: Vec<Holder>,
    /// Pages the target's sections superseded, found by the lineage walk. A link to one reads `retired`.
    pub predecessors: Vec<String>,
    /// The walk hit a bound with more to follow, so a link to an older name may be missing.
    pub predecessors_truncated: bool,
    /// Entries that could name the target and did not resolve, so they are in no row. The pages the call read are
    /// counted. A redacted entry holds no target and cannot be told apart, so it is not counted.
    pub entries_withheld: usize,
    pub rows: Vec<BacklinkRow>,
    /// Pass this as `after` for the next page. `None` on the last page.
    pub next_after: Option<String>,
    /// Live sections without a `cites` list in the chosen version of every decidable page the scan holds. That includes
    /// the target's page and the pages before the cursor, so it is the same on every cursor page. Those sections'
    /// links are unknown.
    pub sections_without_cites: usize,
    /// Pages the call passed over because their version cannot be decided.
    pub undecidable: Vec<UndecidablePage>,
}

/// What the target is, and every form a link could name it by.
struct Target {
    page_key: String,
    anchor: Option<String>,
    live: bool,
    layer: Option<String>,
    /// Page keys that an `elastane:` address or a `.md` link could carry: the page, its path alias, and its
    /// predecessors.
    keys: BTreeSet<String>,
    predecessors: BTreeSet<String>,
    predecessors_truncated: bool,
    /// Lowercase names that a wiki-link could carry: the page's path forms, its slug and its frontmatter aliases.
    names: BTreeSet<String>,
}

impl Target {
    fn read(ctx: &PageContext<'_>, scan: &PageScan, page_key: &str, anchor: Option<String>) -> Result<Self, PageError> {
        if let Some(why) = scan.undecidable(page_key) {
            return Err(PageError::Storage(format!("page {page_key} cannot be read: {why}")));
        }
        let versions = scan.versions(page_key);
        let mut keys = BTreeSet::from([page_key.to_owned()]);
        let mut names = BTreeSet::new();
        add_key_names(page_key, &mut names);
        let mut predecessors = BTreeSet::new();
        let mut predecessors_truncated = false;
        let mut layer = None;
        if let Some((chosen, _)) = choose(&versions, None) {
            layer = Some(versions[chosen].layer.to_owned());
            let plans = plan_sections(versions[chosen].rows);
            if let Some(row) = supplying_chunk(&plans) {
                if let Some(alias) = &row.path_alias {
                    keys.insert(alias.clone());
                    add_key_names(alias, &mut names);
                }
                for name in &row.aliases {
                    let name = name.trim().to_lowercase();
                    if !name.is_empty() {
                        names.insert(name);
                    }
                }
            }
            // The edge from a renamed page to its predecessor sits in the layer that holds the new page, so every
            // holder is walked.
            for version in &versions {
                let holder = ctx
                    .stack
                    .get_layer(version.layer)
                    .ok_or_else(|| PageError::Storage(format!("layer not found: {}", version.layer)))?;
                let found = find_page_predecessors(holder, page_key).map_err(|e| {
                    PageError::Storage(format!(
                        "the predecessors of {page_key} could not be read from layer `{}`: {e}",
                        version.layer
                    ))
                })?;
                predecessors_truncated |= found.truncated;
                for id in found.ids {
                    if let Some(parsed) = parse_section_id(&id)
                        && parsed.page_key != page_key
                    {
                        predecessors.insert(parsed.page_key.to_owned());
                    }
                }
            }
        }
        for key in &predecessors {
            keys.insert(key.clone());
            add_key_names(key, &mut names);
        }
        Ok(Self {
            page_key: page_key.to_owned(),
            anchor,
            live: layer.is_some(),
            layer,
            keys,
            predecessors,
            predecessors_truncated,
            names,
        })
    }

    /// Whether an entry could name the target, judged from the entry's own text alone. It may say yes to an entry that
    /// resolves elsewhere. It never says no to one that resolves here.
    fn could_name(&self, link: &LinkRef) -> bool {
        if link.redacted {
            return false;
        }
        let Some(target) = link.target.as_deref() else {
            return false;
        };
        match (link.kind, link.syntax) {
            (LinkKind::Cite, _) | (_, LinkSyntax::Md) => self.keys.contains(target),
            (LinkKind::Link, LinkSyntax::Wiki) => {
                let name = target.trim().to_lowercase();
                let bare = name.strip_suffix(".md").unwrap_or(&name);
                self.names.contains(&name)
                    || self.names.contains(bare)
                    || self.names.contains(&slug_segment(target.trim()))
            }
        }
    }

    /// Whether a resolved entry names the target page, or a page it superseded.
    fn names_page(&self, c: &Citation) -> bool {
        let key = self.page_key.as_str();
        let addresses_target = c.kind == LinkKind::Cite || c.syntax == Some(LinkSyntax::Md);
        if self.live {
            match c.status {
                CitationStatus::Resolved => c.page.as_deref() == Some(key),
                CitationStatus::Ambiguous => c.candidates.iter().any(|candidate| candidate.page_key == key),
                CitationStatus::Retired => {
                    c.page
                        .as_deref()
                        .is_some_and(|page| page == key || self.predecessors.contains(page))
                        || successor_page(c) == Some(key)
                }
                // A citation of a section that never existed is a broken link to the page.
                CitationStatus::Missing => c.kind == LinkKind::Cite && c.target.as_deref() == Some(key),
                CitationStatus::Unchecked => false,
            }
        } else {
            match c.status {
                CitationStatus::Retired => c.page.as_deref() == Some(key),
                CitationStatus::Missing => addresses_target && c.target.as_deref() == Some(key),
                _ => false,
            }
        }
    }

    /// Whether a section address target keeps the entry. A page target keeps every entry that names the page.
    fn names_section(&self, c: &Citation) -> bool {
        let Some(anchor) = self.anchor.as_deref() else {
            return true;
        };
        // A link to a retired page names the page, so only an address carries its section to the successor.
        let by_successor = c.kind == LinkKind::Cite
            && c.successor
                .as_deref()
                .and_then(parse_section_id)
                .is_some_and(|parsed| parsed.page_key == self.page_key && parsed.anchor == anchor);
        let on_target_page = c.page.as_deref() == Some(self.page_key.as_str())
            || (c.page.is_none() && c.target.as_deref() == Some(self.page_key.as_str()));
        let by_anchor = match c.kind {
            LinkKind::Cite => c.fragment.as_deref() == Some(anchor),
            LinkKind::Link => c.section.as_deref() == Some(anchor),
        };
        by_successor || (on_target_page && by_anchor)
    }
}

/// The page of the live node that supersedes what an entry named.
fn successor_page(c: &Citation) -> Option<&str> {
    c.successor
        .as_deref()
        .and_then(parse_section_id)
        .map(|parsed| parsed.page_key)
}

/// Adds the names a wiki-link could use for a page key: its slug for a wiki page, or its path forms for a document.
fn add_key_names(page_key: &str, names: &mut BTreeSet<String>) {
    let probe = format!("{page_key}:x");
    let Some(parsed) = parse_section_id(&probe) else {
        return;
    };
    match (parsed.namespace, parsed.second_segment) {
        (PageNamespace::WikiPage, _) => {
            names.insert(parsed.first_segment.to_lowercase());
        }
        (PageNamespace::IngestDoc, Some(path)) => names.extend(file_names_of(&path.to_lowercase())),
        (PageNamespace::IngestDoc, None) => {}
    }
}

/// The entries of a section's chunks, in chunk order, with exact repeats dropped.
fn section_links<'a>(plan: &'a SectionPlan<'a>) -> Vec<&'a LinkRef> {
    let mut rows = plan.rows.clone();
    rows.sort_by(|a, b| {
        a.sub_chunk_index
            .cmp(&b.sub_chunk_index)
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    let mut seen: HashSet<&LinkRef> = HashSet::new();
    rows.into_iter()
        .flat_map(|row| row.links.iter())
        .filter(|link| seen.insert(*link))
        .collect()
}

/// The origin of a citing section, as link resolution reads it.
fn section_origin(plan: &SectionPlan<'_>) -> Origin {
    Origin::of(
        plan.rows.first().map_or("", |row| row.canonical_id.as_str()),
        plan.rows.iter().find_map(|row| row.path_alias.as_deref()),
        plan.rows.iter().any(|row| row.page_id_form),
    )
}

/// Live sections without a `cites` list, over the chosen version of every decidable page in the scan.
///
/// The target's page and the pages before the cursor are counted. The count does not depend on `after` or the limit.
fn sections_without_cites(scan: &PageScan, layer: Option<&str>) -> usize {
    scan.page_keys()
        .into_iter()
        .filter(|key| scan.undecidable(key).is_none())
        .filter_map(|key| {
            let versions = scan.versions(key);
            choose(&versions, layer).map(|(chosen, _)| {
                plan_sections(versions[chosen].rows)
                    .iter()
                    .filter(|plan| !plan.has_cites())
                    .count()
            })
        })
        .sum()
}

/// Lists the pages that link to `target`, one row per citing page, in page-key order.
///
/// `target` is a page key or a section address. A page target returns the entries that name the page. A section
/// address returns the entries whose fragment or address resolves to that section.
///
/// Without `layer`, each citing page is read from the version a page read would pick. With `layer`, only that layer's
/// versions are read. Either way a target resolves through the page rule, so a citing entry names the page a default
/// read of it picks. A target with no live section still answers, with the entries that name its key and the status
/// they resolve to.
///
/// `after` is the last page key of the previous call. The limit defaults to 50 and is capped at 200.
pub(crate) fn page_backlinks(
    ctx: &PageContext<'_>,
    target: &str,
    layer: Option<&str>,
    after: Option<&str>,
    limit: Option<usize>,
) -> Result<Backlinks, PageError> {
    if let Some(layer) = layer {
        require_visible_layer(ctx.visible, layer)?;
    }
    let (page_key, anchor) = resolve_target(target)?;
    debug!(actor = ctx.actor, page_key, ?anchor, layer, after, "page backlinks");
    let limit = limit.unwrap_or(PAGE_LIST_DEFAULT_LIMIT).clamp(1, PAGE_LIST_MAX_LIMIT);

    let scan = load_scan_at(ctx, ScanDepth::Links)?;
    let target = Target::read(ctx, &scan, &page_key, anchor)?;
    let mut resolver = LinkResolver::unbounded(ctx, &scan);

    let keys = scan.page_keys();
    let start = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut rows: Vec<BacklinkRow> = Vec::new();
    let mut undecidable = Vec::new();
    let mut previous: Option<&str> = None;
    let mut next_after = None;
    let mut entries_withheld = 0;
    for key in keys.range::<str, _>((start, Bound::Unbounded)) {
        let key: &str = key;
        if key != target.page_key {
            if let Some(why) = scan.undecidable(key) {
                undecidable.push(UndecidablePage {
                    page_key: key.to_owned(),
                    reason: why.to_owned(),
                });
            } else {
                let (row, withheld) = citing_row(ctx, &scan, &mut resolver, &target, key, layer);
                if let Some(row) = row {
                    if rows.len() == limit {
                        next_after = previous.map(str::to_owned);
                        break;
                    }
                    rows.push(row);
                }
                entries_withheld += withheld;
            }
        }
        previous = Some(key);
    }

    let target_versions = scan.versions(&target.page_key);
    Ok(Backlinks {
        page_key: target.page_key.clone(),
        section: target.anchor.clone(),
        target_live: target.live,
        target_layer: target.layer.clone(),
        target_holders: holders_of_versions(ctx, &target_versions),
        predecessors: target.predecessors.iter().cloned().collect(),
        predecessors_truncated: target.predecessors_truncated,
        entries_withheld,
        rows,
        next_after,
        sections_without_cites: sections_without_cites(&scan, layer),
        undecidable,
    })
}

/// Every visible layer with a live section of a page, with its live section count. Version tokens are left out, since
/// they serve the page write tools.
fn holders_of_versions(ctx: &PageContext<'_>, versions: &[Version<'_>]) -> Vec<Holder> {
    versions
        .iter()
        .map(|v| Holder {
            layer: v.layer.to_owned(),
            live_sections: v.live_sections(),
            version: None,
            writable: ctx.writable_layer == Some(v.layer),
        })
        .collect()
}

/// The row of one citing page, or `None` when no entry of its read version names the target. The count is the entries
/// that could name the target and did not resolve, so they are in no row.
fn citing_row(
    ctx: &PageContext<'_>,
    scan: &PageScan,
    resolver: &mut LinkResolver<'_, '_>,
    target: &Target,
    key: &str,
    layer: Option<&str>,
) -> (Option<BacklinkRow>, usize) {
    let versions = scan.versions(key);
    let Some((chosen, _)) = choose(&versions, layer) else {
        return (None, 0);
    };
    let mut withheld = 0;
    let version = &versions[chosen];
    let plans = plan_sections(version.rows);
    let mut entries = Vec::new();
    for plan in &plans {
        let links = section_links(plan);
        if !links.iter().any(|link| target.could_name(link)) {
            continue;
        }
        let origin = section_origin(plan);
        for link in links.into_iter().filter(|link| target.could_name(link)) {
            let Some(c) = resolver.resolve(link, &origin) else {
                continue;
            };
            if c.status == CitationStatus::Unchecked {
                withheld += 1;
                continue;
            }
            if !target.names_page(&c) || !target.names_section(&c) {
                continue;
            }
            entries.push(BacklinkEntry {
                section: plan.anchor.to_owned(),
                kind: c.kind,
                syntax: c.syntax,
                match_kind: c.match_kind,
                fragment: c.fragment,
                raw: c.raw,
                status: c.status,
                page: c.page,
                target_section: c.section,
                successor: c.successor,
                note: c.note,
                probably_stale: plan.probably_stale,
            });
        }
    }
    if entries.is_empty() {
        return (None, withheld);
    }
    let row = BacklinkRow {
        page_key: key.to_owned(),
        title: page_title_and_url(&plans).0,
        layer: version.layer.to_owned(),
        holders: holders_of_versions(ctx, &versions),
        entries,
    };
    (Some(row), withheld)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use elastane_core::{LayerId, Priority};
    use elastane_engine::LayerStack;
    use elastane_layer::SeparateDbLayer;
    use grafeo::Value;

    use super::super::links::link_refs;
    use super::*;

    const GUIDE: &str = "ingest:doc:docs:guide.md";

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

    fn s(text: &str) -> Value {
        Value::String(text.into())
    }

    /// Writes a section. `cites` is its stored list, or none for a section written before links were extracted.
    fn put(stack: &LayerStack, layer: &str, cid: &str, cites: Option<Vec<serde_json::Value>>, extra: &[(&str, Value)]) {
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert("canonical_id".into(), s(cid));
        props.insert("body".into(), s("Text."));
        props.insert("ordinal".into(), s("0"));
        props.insert("sub_chunk_index".into(), s("0"));
        if let Some(entries) = cites {
            props.insert(
                "cites".into(),
                elastane_core::json_to_grafeo(serde_json::Value::Array(entries)),
            );
        }
        for (key, value) in extra {
            props.insert((*key).to_owned(), value.clone());
        }
        stack.get_layer(layer).unwrap().insert_node("Memory", props).unwrap();
    }

    fn md_link(target: &str, fragment: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "kind": "link", "syntax": "md", "target": target, "raw": format!("[x]({target})"), "fragment": fragment,
        })
    }

    fn wiki_link(name: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "link", "syntax": "wiki", "target": name, "raw": format!("[[{name}]]"), "fragment": null,
        })
    }

    fn cite(target: &str, anchor: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "cite", "syntax": "md", "target": target, "raw": format!("[x](elastane:{target}:{anchor})"),
            "fragment": anchor,
        })
    }

    fn retire(stack: &LayerStack, layer: &str, cid: &str) {
        assert!(stack.get_layer(layer).unwrap().remove_node(cid).unwrap());
    }

    fn backlinks(
        stack: &LayerStack,
        target: &str,
        layer: Option<&str>,
        after: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Backlinks, PageError> {
        let visible: Vec<String> = vec!["alice".into(), "shared".into(), "team".into()];
        let ctx = PageContext {
            actor: "tester",
            stack,
            visible: &visible,
            writable_layer: None,
        };
        page_backlinks(&ctx, target, layer, after, limit)
    }

    fn keys(found: &Backlinks) -> Vec<&str> {
        found.rows.iter().map(|row| row.page_key.as_str()).collect()
    }

    #[test]
    fn a_page_target_returns_one_row_per_citing_page_and_leaves_out_self_links() {
        let stack = stack();
        put(
            &stack,
            "shared",
            &format!("{GUIDE}:intro"),
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        put(&stack, "shared", &format!("{GUIDE}:more"), Some(vec![]), &[]);
        let a = "ingest:doc:docs:a.md";
        put(
            &stack,
            "shared",
            &format!("{a}:one"),
            Some(vec![md_link(GUIDE, Some("intro"))]),
            &[],
        );
        put(
            &stack,
            "shared",
            &format!("{a}:two"),
            Some(vec![cite(GUIDE, "more")]),
            &[],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:c.md:x",
            Some(vec![md_link("ingest:doc:docs:other.md", None)]),
            &[],
        );
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert!(found.target_live);
        assert_eq!(keys(&found), vec![a]);
        let entries = &found.rows[0].entries;
        assert_eq!(entries.len(), 2);
        let link = entries.iter().find(|e| e.kind == LinkKind::Link).unwrap();
        assert_eq!((link.section.as_str(), link.status), ("one", CitationStatus::Resolved));
        assert_eq!(link.match_kind, Some(MatchKind::Exact));
        assert_eq!(link.fragment.as_deref(), Some("intro"));
        let by_address = entries.iter().find(|e| e.kind == LinkKind::Cite).unwrap();
        assert_eq!(
            (by_address.section.as_str(), by_address.fragment.as_deref()),
            ("two", Some("more"))
        );
    }

    #[test]
    fn sections_without_cites_are_counted_over_the_scanned_pages() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), None, &[]);
        put(&stack, "shared", "ingest:doc:docs:a.md:one", Some(vec![]), &[]);
        put(&stack, "shared", "ingest:doc:docs:b.md:one", None, &[]);
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert!(found.rows.is_empty());
        assert_eq!(found.sections_without_cites, 2);
    }

    #[test]
    fn a_wiki_link_reaches_the_target_by_file_name_and_by_alias_and_says_which() {
        let stack = stack();
        let target = "ingest:doc:docs:notes/guide.md";
        put(
            &stack,
            "shared",
            &format!("{target}:intro"),
            Some(vec![]),
            &[(
                "frontmatter.aliases",
                elastane_core::json_to_grafeo(serde_json::json!(["Handbook"])),
            )],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![wiki_link("guide")]),
            &[],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            Some(vec![wiki_link("handbook")]),
            &[],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:c.md:one",
            Some(vec![wiki_link("unrelated")]),
            &[],
        );
        let found = backlinks(&stack, target, None, None, None).unwrap();
        assert_eq!(keys(&found), vec!["ingest:doc:docs:a.md", "ingest:doc:docs:b.md"]);
        assert_eq!(found.rows[0].entries[0].match_kind, Some(MatchKind::Filename));
        assert_eq!(found.rows[1].entries[0].match_kind, Some(MatchKind::Alias));
    }

    /// The prefilter may say yes to an entry that resolves elsewhere. It may never say no to one that resolves here.
    #[test]
    fn every_name_the_resolver_accepts_passes_the_prefilter() {
        let stack = stack();
        let doc = "ingest:doc:docs:Notes/Deep/Intro Guide.md";
        let wiki = "wiki:page:my-page";
        let aliases = elastane_core::json_to_grafeo(serde_json::json!(["Start Here"]));
        put(
            &stack,
            "shared",
            &format!("{doc}:intro"),
            Some(vec![]),
            &[("frontmatter.aliases", aliases)],
        );
        put(&stack, "shared", &format!("{wiki}:intro"), Some(vec![]), &[]);
        put(&stack, "shared", "ingest:doc:docs:citer.md:one", Some(vec![]), &[]);

        let visible: Vec<String> = vec!["alice".into(), "shared".into(), "team".into()];
        let ctx = PageContext {
            actor: "tester",
            stack: &stack,
            visible: &visible,
            writable_layer: None,
        };
        let scan = load_scan_at(&ctx, ScanDepth::Links).unwrap();
        let mut resolver = LinkResolver::unbounded(&ctx, &scan);
        let doc_origin = Origin::of("ingest:doc:docs:citer.md:one", None, false);
        let cases = [
            (
                doc,
                doc_origin,
                vec![
                    "Intro Guide",
                    "intro guide",
                    "INTRO GUIDE.MD",
                    "Deep/Intro Guide",
                    "deep/intro guide.md",
                    "Notes/Deep/Intro Guide.md",
                    "notes/deep/intro guide",
                    " Intro Guide ",
                    "Start Here",
                    "start here",
                    "Intro",
                ],
            ),
            (
                wiki,
                Origin::Wiki,
                vec!["My Page", "my-page", "MY-PAGE", "my  page", "My_Page", "unrelated"],
            ),
        ];

        let mut accepted = 0;
        for (key, origin, names) in cases {
            let target = Target::read(&ctx, &scan, key, None).unwrap();
            for name in names {
                let value = elastane_core::json_to_grafeo(serde_json::json!([wiki_link(name)]));
                let links = link_refs(Some(&value));
                let found = resolver.resolve(&links[0], &origin).unwrap();
                if found.page.as_deref() == Some(key) {
                    accepted += 1;
                    assert!(target.could_name(&links[0]), "the resolver takes `{name}` for {key}");
                }
            }
        }
        assert!(
            accepted >= 10,
            "only {accepted} names resolved, so the test proves little"
        );
    }

    #[test]
    fn the_prefilter_and_the_resolver_read_one_set_of_file_names() {
        let names = file_names_of("notes/deep/guide.v2.md");
        for expected in [
            "notes/deep/guide.v2.md",
            "notes/deep/guide.v2",
            "deep/guide.v2.md",
            "deep/guide.v2",
            "guide.v2.md",
            "guide.v2",
        ] {
            assert!(names.contains(expected), "{expected} is missing from {names:?}");
        }
        assert!(!names.contains("notes/deep"), "a directory is not a file name");
    }

    #[test]
    fn a_link_that_is_ambiguous_among_pages_that_include_the_target_is_kept() {
        let stack = stack();
        let (one, two) = ("ingest:doc:docs:x/guide.md", "ingest:doc:docs:y/guide.md");
        put(&stack, "shared", &format!("{one}:intro"), Some(vec![]), &[]);
        put(&stack, "shared", &format!("{two}:intro"), Some(vec![]), &[]);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![wiki_link("guide")]),
            &[],
        );
        for target in [one, two] {
            let found = backlinks(&stack, target, None, None, None).unwrap();
            assert_eq!(keys(&found), vec!["ingest:doc:docs:a.md"], "{target}");
            assert_eq!(found.rows[0].entries[0].status, CitationStatus::Ambiguous);
        }
    }

    #[test]
    fn a_section_address_keeps_only_the_entries_that_resolve_to_that_section() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        put(&stack, "shared", &format!("{GUIDE}:more"), Some(vec![]), &[]);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![cite(GUIDE, "intro"), cite(GUIDE, "more"), md_link(GUIDE, None)]),
            &[],
        );
        let found = backlinks(&stack, &format!("{GUIDE}:intro"), None, None, None).unwrap();
        assert_eq!(found.section.as_deref(), Some("intro"));
        let entries = &found.rows[0].entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].fragment.as_deref(), Some("intro"));
        // The page target returns all three.
        let whole = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert_eq!(whole.rows[0].entries.len(), 3);
    }

    #[test]
    fn a_shadowed_draft_counts_only_with_an_explicit_layer() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        let citer = "ingest:doc:docs:a.md";
        put(&stack, "shared", &format!("{citer}:one"), Some(vec![]), &[]);
        put(
            &stack,
            "alice",
            &format!("{citer}:one"),
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        assert!(backlinks(&stack, GUIDE, None, None, None).unwrap().rows.is_empty());
        let found = backlinks(&stack, GUIDE, Some("alice"), None, None).unwrap();
        assert_eq!(keys(&found), vec![citer]);
        assert_eq!(found.rows[0].layer, "alice");
        let missing = backlinks(&stack, GUIDE, Some("nowhere"), None, None);
        assert!(matches!(missing, Err(PageError::Refused(_))));
    }

    #[test]
    fn a_citing_section_carries_its_own_probably_stale_flag() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        let citer = "ingest:doc:docs:a.md";
        put(
            &stack,
            "shared",
            &format!("{citer}:old"),
            Some(vec![md_link(GUIDE, None)]),
            &[("last_ingested_at", Value::Int64(40))],
        );
        put(
            &stack,
            "shared",
            &format!("{citer}:new"),
            Some(vec![]),
            &[("last_ingested_at", Value::Int64(100))],
        );
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert!(found.rows[0].entries[0].probably_stale);
    }

    #[test]
    fn a_target_with_no_live_section_answers_retired_or_missing() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        retire(&stack, "shared", &format!("{GUIDE}:intro"));
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert!(!found.target_live);
        assert_eq!(found.rows[0].entries[0].status, CitationStatus::Retired);
        let never = "ingest:doc:docs:never.md";
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            Some(vec![md_link(never, None)]),
            &[],
        );
        let found = backlinks(&stack, never, None, None, None).unwrap();
        assert_eq!(keys(&found), vec!["ingest:doc:docs:b.md"]);
        assert_eq!(found.rows[0].entries[0].status, CitationStatus::Missing);
    }

    #[test]
    fn a_link_to_a_renamed_pages_old_key_is_returned_as_retired_with_its_successor() {
        let stack = stack();
        let (old, new) = ("ingest:doc:docs:old.md", "ingest:doc:docs:new.md");
        put(&stack, "shared", &format!("{old}:intro"), Some(vec![]), &[]);
        put(&stack, "shared", &format!("{new}:intro"), Some(vec![]), &[]);
        stack
            .get_layer("shared")
            .unwrap()
            .insert_edge(
                &format!("{new}:intro"),
                &format!("{old}:intro"),
                "SUPERSEDES",
                HashMap::new(),
            )
            .unwrap();
        retire(&stack, "shared", &format!("{old}:intro"));
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![md_link(old, None)]),
            &[],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            Some(vec![cite(old, "intro")]),
            &[],
        );
        let found = backlinks(&stack, new, None, None, None).unwrap();
        assert_eq!(found.predecessors, vec![old.to_owned()]);
        assert_eq!(keys(&found), vec!["ingest:doc:docs:a.md", "ingest:doc:docs:b.md"]);
        for row in &found.rows {
            let entry = &row.entries[0];
            assert_eq!(entry.status, CitationStatus::Retired);
            assert_eq!(entry.successor.as_deref(), Some(format!("{new}:intro").as_str()));
        }
        // A section address finds the citation of the section that the new section replaced.
        let section = backlinks(&stack, &format!("{new}:intro"), None, None, None).unwrap();
        assert_eq!(keys(&section), vec!["ingest:doc:docs:b.md"]);
    }

    #[test]
    fn rows_page_by_citing_page_key() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        for name in ["a", "b", "c"] {
            put(
                &stack,
                "shared",
                &format!("ingest:doc:docs:{name}.md:one"),
                Some(vec![md_link(GUIDE, None)]),
                &[],
            );
        }
        let first = backlinks(&stack, GUIDE, None, None, Some(2)).unwrap();
        assert_eq!(keys(&first), vec!["ingest:doc:docs:a.md", "ingest:doc:docs:b.md"]);
        assert!(first.next_after.is_some());
        let second = backlinks(&stack, GUIDE, None, first.next_after.as_deref(), Some(2)).unwrap();
        assert_eq!(keys(&second), vec!["ingest:doc:docs:c.md"]);
        assert_eq!(second.next_after, None);
    }

    #[test]
    fn a_redacted_entry_is_never_returned_and_an_unchecked_one_is_counted_as_withheld() {
        let stack = stack();
        let (old, new) = ("ingest:doc:docs:old.md", "ingest:doc:docs:new.md");
        // The old page is live with a malformed decree, so a link to it cannot be decided.
        put(
            &stack,
            "shared",
            &format!("{old}:intro"),
            Some(vec![]),
            &[("_decree_strength", s("mandatory"))],
        );
        put(&stack, "shared", &format!("{new}:intro"), Some(vec![]), &[]);
        stack
            .get_layer("shared")
            .unwrap()
            .insert_edge(
                &format!("{new}:intro"),
                &format!("{old}:intro"),
                "SUPERSEDES",
                HashMap::new(),
            )
            .unwrap();
        let redacted = serde_json::json!({"kind": "link", "syntax": "md", "redacted": true});
        put(&stack, "shared", "ingest:doc:docs:a.md:one", Some(vec![redacted]), &[]);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:b.md:one",
            Some(vec![md_link(old, None)]),
            &[],
        );
        let found = backlinks(&stack, new, None, None, None).unwrap();
        assert!(found.rows.is_empty(), "{found:?}");
        assert_eq!(found.entries_withheld, 1);
    }

    #[test]
    fn a_citer_whose_version_cannot_be_decided_is_named_and_the_rest_still_answer() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        put(
            &stack,
            "shared",
            "ingest:doc:docs:bad.md:one",
            Some(vec![md_link(GUIDE, None)]),
            &[("_decree_strength", s("mandatory"))],
        );
        put(
            &stack,
            "shared",
            "ingest:doc:docs:good.md:one",
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        assert_eq!(keys(&found), vec!["ingest:doc:docs:good.md"]);
        let named: Vec<&str> = found.undecidable.iter().map(|u| u.page_key.as_str()).collect();
        assert_eq!(named, vec!["ingest:doc:docs:bad.md"]);
    }

    #[test]
    fn a_section_address_leaves_out_a_page_level_link_to_a_retired_page() {
        let stack = stack();
        let (old, new) = ("ingest:doc:docs:old.md", "ingest:doc:docs:new.md");
        put(&stack, "shared", &format!("{old}:intro"), Some(vec![]), &[]);
        put(&stack, "shared", &format!("{new}:intro"), Some(vec![]), &[]);
        stack
            .get_layer("shared")
            .unwrap()
            .insert_edge(
                &format!("{new}:intro"),
                &format!("{old}:intro"),
                "SUPERSEDES",
                HashMap::new(),
            )
            .unwrap();
        retire(&stack, "shared", &format!("{old}:intro"));
        put(
            &stack,
            "shared",
            "ingest:doc:docs:a.md:one",
            Some(vec![md_link(old, None)]),
            &[],
        );
        let page = backlinks(&stack, new, None, None, None).unwrap();
        assert_eq!(keys(&page), vec!["ingest:doc:docs:a.md"]);
        let section = backlinks(&stack, &format!("{new}:intro"), None, None, None).unwrap();
        assert!(section.rows.is_empty(), "{section:?}");
    }

    #[test]
    fn the_predecessor_walk_says_when_it_hit_the_node_bound() {
        use elastane_engine::lineage::SUCCESSOR_WALK_MAX_NODES;

        let stack = stack();
        let hub = "ingest:doc:docs:hub.md";
        put(&stack, "shared", &format!("{hub}:intro"), Some(vec![]), &[]);
        for n in 0..=SUCCESSOR_WALK_MAX_NODES {
            let old = format!("ingest:doc:docs:old{n:03}.md:intro");
            put(&stack, "shared", &old, Some(vec![]), &[]);
            retire(&stack, "shared", &old);
            stack
                .get_layer("shared")
                .unwrap()
                .insert_edge(&format!("{hub}:intro"), &old, "SUPERSEDES", HashMap::new())
                .unwrap();
        }
        let found = backlinks(&stack, hub, None, None, None).unwrap();
        assert_eq!(found.predecessors.len(), SUCCESSOR_WALK_MAX_NODES);
        assert!(found.predecessors_truncated);
        let small = backlinks(&stack, "ingest:doc:docs:old000.md", None, None, None).unwrap();
        assert!(!small.predecessors_truncated);
    }

    #[test]
    fn the_cursor_passes_over_pages_with_no_matching_entry() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        for (name, links) in [("a", true), ("b", false), ("c", true), ("d", false), ("e", true)] {
            let cites = if links { vec![md_link(GUIDE, None)] } else { vec![] };
            put(
                &stack,
                "shared",
                &format!("ingest:doc:docs:{name}.md:one"),
                Some(cites),
                &[],
            );
        }
        let first = backlinks(&stack, GUIDE, None, None, Some(2)).unwrap();
        assert_eq!(keys(&first), vec!["ingest:doc:docs:a.md", "ingest:doc:docs:c.md"]);
        assert_eq!(first.next_after.as_deref(), Some("ingest:doc:docs:d.md"));
        let second = backlinks(&stack, GUIDE, None, first.next_after.as_deref(), Some(2)).unwrap();
        assert_eq!(keys(&second), vec!["ingest:doc:docs:e.md"]);
        assert_eq!(second.next_after, None);
    }

    #[test]
    fn rows_and_the_target_name_every_holder_with_its_live_section_count() {
        let stack = stack();
        put(&stack, "shared", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        put(&stack, "alice", &format!("{GUIDE}:intro"), Some(vec![]), &[]);
        put(&stack, "alice", &format!("{GUIDE}:more"), Some(vec![]), &[]);
        let citer = "ingest:doc:docs:a.md";
        put(
            &stack,
            "shared",
            &format!("{citer}:one"),
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        put(
            &stack,
            "alice",
            &format!("{citer}:one"),
            Some(vec![md_link(GUIDE, None)]),
            &[],
        );
        put(&stack, "alice", &format!("{citer}:two"), Some(vec![]), &[]);
        let found = backlinks(&stack, GUIDE, None, None, None).unwrap();
        let holders = |h: &[Holder]| h.iter().map(|h| (h.layer.clone(), h.live_sections)).collect::<Vec<_>>();
        assert_eq!(
            holders(&found.target_holders),
            vec![("shared".to_owned(), 1), ("alice".to_owned(), 2)]
        );
        assert_eq!(
            holders(&found.rows[0].holders),
            vec![("shared".to_owned(), 1), ("alice".to_owned(), 2)]
        );
    }

    #[test]
    fn a_target_that_is_not_a_page_key_is_refused() {
        let stack = stack();
        assert!(matches!(
            backlinks(&stack, "notes:plain", None, None, None),
            Err(PageError::InvalidTarget(_))
        ));
    }
}
