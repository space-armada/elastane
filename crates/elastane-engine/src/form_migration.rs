//! The ingest form-migration step: retire a file's other pages once its own page is live.
//!
//! A document file can be minted under more than one identity form. The legacy form keys a page by the ingested
//! directory's basename. A repo-scoped form keys it by repo identity and the path from the repo root. A file with a
//! frontmatter page ID keys its page by that ID, and carries the path-form key it would otherwise have had as a
//! `path_alias`. Neither dedup nor GC pairs these, so without this step a file's old sections stay live beside their
//! successors.
//!
//! The step takes the keys the client names and computes the targets itself. For each file the targets are:
//!
//! - the legacy page, when the run mints a repo or corpus form;
//! - the path-form page under the key the run mints, when the file's own page is a page-ID page;
//! - every page-ID page whose `path_alias` equals the key the run mints.
//!
//! A target is retired only when the file's own page has live chunks in the layer, checked in the same pass that
//! retires. That keeps one form alive whatever order checkouts on different commits run in. The file's own page is
//! never a target, and neither is a page another file in the run owns or a page ID the run claims. An alias matches
//! only the key the run mints. A legacy-form key is a directory basename that unrelated sources can share, so it
//! matches only in the run's `source_system`.
//!
//! Each new section is linked to the old section with the same anchor by a `SUPERSEDES` edge, in the direction the
//! lineage edge convention sets. The edge is written before the retire. Both ends are pinned to the live copy, and the
//! retire stamps only the live copy, so an ID that an older binary revived and re-retired does not gain a second edge
//! or lose an earlier retire time. An old section with no unambiguous match gets no edge and is still retired.
//!
//! The step writes nothing to the registry. It reports the skip entries the caller must clear: a retired page's own
//! entry, so a byte-identical revert is not skipped, and the entry of a file whose own page is not live.

use std::collections::{HashMap, HashSet};

use grafeo::Value;

use elastane_core::{DOC_CANONICAL_ID_PREFIX, PageNamespace, is_scoped_first_segment, parse_section_id};
use elastane_protocol::{DocPageKey, FormMigrationReport, FormMigrationRequest, MigratedFile};

use crate::lineage::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, METHOD_FORM_MIGRATION, SUPERSEDES_EDGE_TYPE,
    read_existing_supersedes_targets,
};
use crate::{Error, LayerStack, Result};

/// The actor on every timeline entry a form-migration step writes. It is distinct from the `system:gc:*` actors and
/// from the lineage actors, so an operator can tell an ingest-time retire from a GC retire.
pub const FORM_MIGRATION_ACTOR: &str = "system:ingest:form-migration";

/// A skip entry the caller clears, so the next catch-up run reads the file as changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipClear {
    /// The first segment of the doc IDs the entry is filed under.
    pub key: String,
    pub relative_path: String,
}

/// What the step found and did, and the skip entries it asks the caller to clear.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Migration {
    pub report: FormMigrationReport,
    /// Empty on a dry run.
    pub clear_skip: Vec<SkipClear>,
}

/// One live section of a page: its canonical ID and the anchor part of it.
#[derive(Debug, Clone)]
struct LiveSection {
    canonical_id: String,
    anchor: String,
}

/// The anchor without its `#hash` sub-chunk suffix.
fn anchor_base(anchor: &str) -> &str {
    elastane_core::strip_sub_chunk_suffix(anchor)
}

/// The doc page a section ID belongs to, when it is an ingested document's.
fn doc_page_of(canonical_id: &str) -> Option<(DocPageKey, String)> {
    let parsed = parse_section_id(canonical_id)?;
    let (PageNamespace::IngestDoc, Some(name)) = (parsed.namespace, parsed.second_segment) else {
        return None;
    };
    let key = DocPageKey {
        namespace: parsed.first_segment.to_owned(),
        name: name.to_owned(),
    };
    // The anchor keeps its sub-chunk suffix, so the exact-match rule below tells sub-chunks apart.
    Some((key, parsed.anchor_with_suffix.to_owned()))
}

/// The page key a `path_alias` holds for a path-form page.
fn alias_of(page: &DocPageKey) -> String {
    format!("{DOC_CANONICAL_ID_PREFIX}{}:{}", page.namespace, page.name)
}

/// The live pages a pass read.
#[derive(Debug, Default)]
struct LivePages {
    /// The live sections of every wanted page.
    pages: HashMap<DocPageKey, Vec<LiveSection>>,
    /// For each wanted alias, the pages that have a live section carrying it.
    by_alias: HashMap<String, HashSet<DocPageKey>>,
}

/// Reads the live sections of the pages in `wanted`, and the pages whose sections carry a wanted alias, in one pass
/// over the layer's live memories.
///
/// The doc-ID prefix and the page split happen in Rust, as in [`crate::gc`] and [`crate::lineage`], so the pass is not
/// bound to a GQL string-operator dialect. A page found only through its alias has its sections read by [`read_pages`].
fn read_live_pages(
    stack: &LayerStack,
    layer_id: &str,
    wanted: &HashSet<DocPageKey>,
    aliases: &HashSet<String>,
) -> Result<LivePages> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let result =
        layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.path_alias")?;

    let mut live = LivePages::default();
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let Some((key, anchor)) = doc_page_of(canonical_id) else {
            continue;
        };
        if let Some(Value::String(alias)) = row.get(1)
            && aliases.contains(alias.as_str())
        {
            live.by_alias.entry(alias.to_string()).or_default().insert(key.clone());
        }
        if wanted.contains(&key) {
            live.pages.entry(key).or_default().push(LiveSection {
                canonical_id: canonical_id.to_string(),
                anchor,
            });
        }
    }
    for sections in live.pages.values_mut() {
        sections.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
    }
    Ok(live)
}

/// The new section that replaces an old one, or `None` when no single section does.
///
/// An exact anchor match wins. A sub-chunk hash comes from the chunk body, and the body of a repo-scoped chunk names a
/// different path, so the hashes of a split section differ between forms. The next rule matches on the anchor without
/// its hash, and only when one section of each form shares it.
fn successor_of<'a>(old: &LiveSection, old_page: &[LiveSection], own_page: &'a [LiveSection]) -> Option<&'a str> {
    if let Some(exact) = own_page.iter().find(|section| section.anchor == old.anchor) {
        return Some(exact.canonical_id.as_str());
    }
    let base = anchor_base(&old.anchor);
    let same_base = |section: &&LiveSection| anchor_base(&section.anchor) == base;
    let mut own = own_page.iter().filter(same_base);
    let successor = own.next()?;
    if own.next().is_some() || old_page.iter().filter(same_base).count() != 1 {
        return None;
    }
    Some(successor.canonical_id.as_str())
}

/// How a target page is keyed, which decides the skip entry it leaves behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    /// Keyed by a path: the legacy page, or the path-form page under the key the run mints.
    Path,
    /// Keyed by a page ID, and found through its `path_alias`.
    PageId,
}

/// The pages other than the file's own that name it, in the order they are retired.
fn targets_of(
    file: &MigratedFile,
    source_system: Option<&str>,
    protected: &HashSet<&DocPageKey>,
    by_alias: &HashMap<String, HashSet<DocPageKey>>,
) -> Vec<(DocPageKey, TargetKind)> {
    let mut targets: Vec<(DocPageKey, TargetKind)> = Vec::new();
    let mut add = |page: &DocPageKey, kind: TargetKind| {
        if !protected.contains(page) && !targets.iter().any(|(held, _)| held == page) {
            targets.push((page.clone(), kind));
        }
    };
    if let Some(legacy) = &file.legacy {
        add(legacy, TargetKind::Path);
    }
    let Some(path) = &file.path else {
        return targets;
    };
    // A page-ID file's own page differs from the path page. A path-form file's is the path page, which `protected`
    // holds.
    add(path, TargetKind::Path);
    if let Some(holders) = by_alias.get(&alias_of(path)) {
        let anywhere = is_scoped_first_segment(&path.namespace);
        let mut holders: Vec<&DocPageKey> = holders.iter().collect();
        holders.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        for holder in holders {
            if anywhere || source_system == Some(holder.namespace.as_str()) {
                add(holder, TargetKind::PageId);
            }
        }
    }
    targets
}

/// Whether the file has any key beyond its own page to look for.
fn has_work(file: &MigratedFile) -> bool {
    file.path.is_some() || file.legacy.as_ref().is_some_and(|legacy| legacy != &file.own)
}

/// Reads the sections of `pages` that a first pass did not hold.
fn read_pages(stack: &LayerStack, layer_id: &str, pages: HashSet<DocPageKey>, live: &mut LivePages) -> Result<()> {
    if pages.is_empty() {
        return Ok(());
    }
    let more = read_live_pages(stack, layer_id, &pages, &HashSet::new())?;
    live.pages.extend(more.pages);
    Ok(())
}

/// One section the step retires, and the successor to link it from when it has none linked yet.
struct Retirement {
    link_from: Option<String>,
    old: String,
}

/// Runs the form-migration step over the request's files in one layer.
///
/// With `dry_run`, it reports the targets and writes nothing. `now_ms` stamps the edges.
///
/// The step plans every retirement from the layer as it stands, then writes them in bounded transactions of
/// [`crate::WRITE_CHUNK_SIZE`] sections. A section's edge and its retirement share a transaction. A failure rolls the
/// chunk back, and earlier chunks stay committed.
pub fn migrate_forms(
    stack: &mut LayerStack,
    layer_id: &str,
    request: &FormMigrationRequest,
    dry_run: bool,
    now_ms: i64,
) -> Result<Migration> {
    let files = &request.files;
    let mut migration = Migration {
        report: FormMigrationReport {
            files: files.len(),
            ..FormMigrationReport::default()
        },
        clear_skip: Vec::new(),
    };
    let working: Vec<&MigratedFile> = files.iter().filter(|file| has_work(file)).collect();
    if working.is_empty() {
        return Ok(migration);
    }
    // A dry run can name a layer that no write has created yet. It holds nothing, so no file has a live page.
    if dry_run && stack.get_layer(layer_id).is_none() {
        migration.report.own_not_live = working.len();
        return Ok(migration);
    }

    let mut wanted: HashSet<DocPageKey> = HashSet::new();
    let mut aliases: HashSet<String> = HashSet::new();
    for file in &working {
        wanted.insert(file.own.clone());
        wanted.extend(file.legacy.iter().cloned());
        if let Some(path) = &file.path {
            wanted.insert(path.clone());
            aliases.insert(alias_of(path));
        }
    }
    let mut live = read_live_pages(stack, layer_id, &wanted, &aliases)?;
    let found_by_alias: HashSet<DocPageKey> = live
        .by_alias
        .values()
        .flatten()
        .filter(|page| !live.pages.contains_key(*page))
        .cloned()
        .collect();
    read_pages(stack, layer_id, found_by_alias, &mut live)?;

    // No file's own page, and no page ID the run claims, is another file's target.
    let protected: HashSet<&DocPageKey> = files.iter().map(|file| &file.own).chain(&request.claimed).collect();
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    let mut plan: Vec<Retirement> = Vec::new();
    for file in working {
        let own_page = live.pages.get(&file.own).cloned().unwrap_or_default();
        if own_page.is_empty() {
            migration.report.own_not_live += 1;
            // The entry says the file landed, but its page is not live. A run that reads it as unchanged leaves it so.
            if let (false, Some(path)) = (dry_run, &file.path) {
                migration.clear_skip.push(SkipClear {
                    key: file.own.namespace.clone(),
                    relative_path: path.name.clone(),
                });
            }
            continue;
        }
        for (target, kind) in targets_of(file, request.source_system.as_deref(), &protected, &live.by_alias) {
            let target_page = live.pages.get(&target).cloned().unwrap_or_default();
            if target_page.is_empty() {
                continue;
            }
            migration.report.targets += 1;
            if dry_run {
                continue;
            }
            for old in &target_page {
                let mut link_from = None;
                if let Some(successor) = successor_of(old, &target_page, &own_page) {
                    let linked = read_existing_supersedes_targets(layer, successor)?;
                    if !linked.contains(&old.canonical_id) {
                        link_from = Some(successor.to_owned());
                    }
                }
                plan.push(Retirement {
                    link_from,
                    old: old.canonical_id.clone(),
                });
            }
            // The target has no live section now, so a later file naming it finds nothing to retire twice.
            live.pages.remove(&target);
            if let Some(clear) = skip_entry_of(file, &target, kind) {
                migration.clear_skip.push(clear);
            }
        }
    }

    stack.write_in_chunks(layer_id, &plan, |chunk_stack, write_time, retirement| {
        if let Some(successor) = &retirement.link_from {
            let props = HashMap::from([
                (
                    EDGE_PROP_DETECTION_METHOD.to_owned(),
                    Value::String(METHOD_FORM_MIGRATION.into()),
                ),
                (EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_ms)),
            ]);
            if chunk_stack.insert_edge_between_live(
                layer_id,
                successor,
                &retirement.old,
                SUPERSEDES_EDGE_TYPE,
                props,
                FORM_MIGRATION_ACTOR,
            )? {
                migration.report.edges += 1;
            }
        }
        if chunk_stack.remove_node_at(layer_id, &retirement.old, FORM_MIGRATION_ACTOR, Some(write_time))? {
            migration.report.retired_nodes += 1;
        }
        Ok(())
    })?;
    Ok(migration)
}

/// The skip entry a retired target leaves behind.
///
/// A path-form page is filed under its own key and path. A page-ID page is filed under its source system and the path
/// of the file it came from, which is the path this run mints. When that is also the file's own entry, it stays: the
/// file's own chunks have just landed under it.
fn skip_entry_of(file: &MigratedFile, target: &DocPageKey, kind: TargetKind) -> Option<SkipClear> {
    match kind {
        TargetKind::Path => Some(SkipClear {
            key: target.namespace.clone(),
            relative_path: target.name.clone(),
        }),
        TargetKind::PageId => {
            let path = file.path.as_ref()?;
            (target.namespace != file.own.namespace).then(|| SkipClear {
                key: target.namespace.clone(),
                relative_path: path.name.clone(),
            })
        }
    }
}

/// The document files with a live section in a layer, in the two ways a skip entry can name one.
///
/// A skip entry is filed under a doc key, which is the first segment of the section IDs, and a relative path. An entry
/// whose file is not live stands for chunks that are no longer live.
///
/// A path-form page is keyed by its path, so its liveness is read from the section ID alone. A caller cannot set it on
/// another file's behalf. A page-ID page carries no path in its ID, so its file is read from the stored `source_file`.
/// A caller can set that on any note, which can keep a stale page-ID entry served.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LiveDocFiles {
    /// `(first segment, second segment)` of every live document section.
    by_page: HashSet<(String, String)>,
    /// `(first segment, source_file)` of every live document section that stores a file.
    by_source_file: HashSet<(String, String)>,
}

impl LiveDocFiles {
    /// Builds the set from its two parts.
    pub fn new(by_page: HashSet<(String, String)>, by_source_file: HashSet<(String, String)>) -> Self {
        Self {
            by_page,
            by_source_file,
        }
    }

    /// Whether the file a skip entry names still has a live page.
    ///
    /// An entry that records an alias form belongs to a page-ID file, so only the stored `source_file` can place it. An
    /// entry with no form is a path-form file's, and the section IDs place it. An older client also writes a page-ID
    /// file's entry with no form. That entry reads as not live and its file as changed, which costs a re-chunk and
    /// loses nothing.
    pub fn serves(&self, key: &str, relative_path: &str, has_form: bool) -> bool {
        let set = if has_form { &self.by_source_file } else { &self.by_page };
        set.contains(&(key.to_owned(), relative_path.to_owned()))
    }
}

/// The document files with a live section in the layer. A layer that is not in the stack holds none.
pub fn live_doc_files(stack: &LayerStack, layer_id: &str) -> Result<LiveDocFiles> {
    let Some(layer) = stack.get_layer(layer_id) else {
        return Ok(LiveDocFiles::default());
    };
    let result =
        layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.source_file")?;
    let mut files = LiveDocFiles::default();
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let Some((page, _)) = doc_page_of(canonical_id) else {
            continue;
        };
        if let Some(Value::String(source_file)) = row.get(1) {
            files
                .by_source_file
                .insert((page.namespace.clone(), source_file.to_string()));
        }
        files.by_page.insert((page.namespace, page.name));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use elastane_core::{Layer, LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    use super::*;

    const LAYER: &str = "shared";

    /// A layer holding the IDs given, each with the `path_alias` and `source_file` listed beside it.
    fn stack_with_props(nodes: &[(&str, Option<&str>, Option<&str>)]) -> LayerStack {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new(LAYER).unwrap(), Priority::new(0));
        for (id, alias, source_file) in nodes {
            let mut props = HashMap::from([("canonical_id".to_owned(), Value::String((*id).into()))]);
            if let Some(alias) = alias {
                props.insert("path_alias".to_owned(), Value::String((*alias).into()));
            }
            if let Some(source_file) = source_file {
                props.insert("source_file".to_owned(), Value::String((*source_file).into()));
            }
            layer.insert_node("Memory", props).unwrap();
        }
        let mut stack = LayerStack::in_memory_audited();
        stack.add_layer(Box::new(layer));
        stack
    }

    fn stack_with(ids: &[&str]) -> LayerStack {
        let nodes: Vec<_> = ids.iter().map(|id| (*id, None, None)).collect();
        stack_with_props(&nodes)
    }

    fn page(namespace: &str, name: &str) -> DocPageKey {
        DocPageKey {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        }
    }

    /// The narrow shape: a path-form file and its legacy page.
    fn file(own: (&str, &str), legacy: (&str, &str)) -> MigratedFile {
        MigratedFile {
            own: page(own.0, own.1),
            legacy: Some(page(legacy.0, legacy.1)),
            path: None,
        }
    }

    fn request(files: Vec<MigratedFile>) -> FormMigrationRequest {
        FormMigrationRequest {
            files,
            claimed: Vec::new(),
            source_system: None,
        }
    }

    fn run(stack: &mut LayerStack, files: Vec<MigratedFile>, dry_run: bool, now_ms: i64) -> Migration {
        migrate_forms(stack, LAYER, &request(files), dry_run, now_ms).unwrap()
    }

    fn live(stack: &LayerStack, id: &str) -> bool {
        stack
            .get_layer(LAYER)
            .unwrap()
            .node_by_canonical_id(id)
            .unwrap()
            .is_some()
    }

    fn supersedes(stack: &LayerStack, from: &str) -> HashSet<String> {
        read_existing_supersedes_targets(stack.get_layer(LAYER).unwrap(), from).unwrap()
    }

    const NEW_INTRO: &str = "ingest:doc:@repo/github.com/o/r:docs/a.md:intro";
    const NEW_SETUP: &str = "ingest:doc:@repo/github.com/o/r:docs/a.md:setup";
    const OLD_INTRO: &str = "ingest:doc:docs:a.md:intro";
    const OLD_SETUP: &str = "ingest:doc:docs:a.md:setup";
    const OLD_GONE: &str = "ingest:doc:docs:a.md:removed";

    fn a_file() -> MigratedFile {
        file(("@repo/github.com/o/r", "docs/a.md"), ("docs", "a.md"))
    }

    fn section(id: &str, anchor: &str) -> LiveSection {
        LiveSection {
            canonical_id: id.to_owned(),
            anchor: anchor.to_owned(),
        }
    }

    #[test]
    fn the_hash_free_match_keeps_a_native_hash_in_the_anchor() {
        // Both forms split the section, so their sub-chunk hashes differ. The `#` inside the anchor stays.
        let old = section("old", "notes#1#aaaaaaaa");
        let own = [section("new", "notes#1#bbbbbbbb"), section("other", "notes#2#bbbbbbbb")];
        assert_eq!(anchor_base("notes#1#aaaaaaaa"), "notes#1");
        assert_eq!(successor_of(&old, std::slice::from_ref(&old), &own), Some("new"));
    }

    #[test]
    fn a_live_own_page_retires_the_legacy_page_and_links_each_matching_section() {
        let mut stack = stack_with(&[NEW_INTRO, NEW_SETUP, OLD_INTRO, OLD_SETUP, OLD_GONE]);

        let migration = run(&mut stack, vec![a_file()], false, 7);
        let report = migration.report;

        assert_eq!(report.targets, 1);
        assert_eq!(report.retired_nodes, 3);
        assert_eq!(report.edges, 2, "the section with no successor gets no edge");
        for old in [OLD_INTRO, OLD_SETUP, OLD_GONE] {
            assert!(!live(&stack, old), "{old} is retired");
        }
        assert!(
            live(&stack, NEW_INTRO) && live(&stack, NEW_SETUP),
            "the own page stays live"
        );
        assert_eq!(supersedes(&stack, NEW_INTRO), HashSet::from([OLD_INTRO.to_owned()]));
        assert_eq!(supersedes(&stack, NEW_SETUP), HashSet::from([OLD_SETUP.to_owned()]));
        assert_eq!(
            migration.clear_skip,
            [SkipClear {
                key: "docs".to_owned(),
                relative_path: "a.md".to_owned()
            }],
            "a revert of the legacy file is not skipped"
        );
    }

    #[test]
    fn an_own_page_that_is_not_live_blocks_the_retire() {
        let mut stack = stack_with(&[OLD_INTRO, OLD_SETUP]);

        let report = run(&mut stack, vec![a_file()], false, 7).report;

        assert_eq!(report.own_not_live, 1);
        assert_eq!(report.targets, 0);
        assert_eq!(report.retired_nodes, 0);
        assert!(
            live(&stack, OLD_INTRO) && live(&stack, OLD_SETUP),
            "one form always survives"
        );
    }

    #[test]
    fn a_dry_run_reports_the_targets_and_changes_nothing() {
        let mut stack = stack_with(&[NEW_INTRO, OLD_INTRO]);

        let migration = run(&mut stack, vec![a_file()], true, 7);

        assert_eq!(migration.report.targets, 1);
        assert_eq!((migration.report.retired_nodes, migration.report.edges), (0, 0));
        assert!(migration.clear_skip.is_empty());
        assert!(live(&stack, OLD_INTRO));
        assert!(supersedes(&stack, NEW_INTRO).is_empty());
    }

    #[test]
    fn a_second_run_finds_nothing_and_a_revived_legacy_node_gains_no_second_edge() {
        let mut stack = stack_with(&[NEW_INTRO, OLD_INTRO]);
        run(&mut stack, vec![a_file()], false, 7);

        let again = run(&mut stack, vec![a_file()], false, 8).report;
        assert_eq!((again.targets, again.retired_nodes, again.edges), (0, 0, 0));

        // An older binary upserts the legacy ID again: a live copy beside the retired one.
        let layer = stack.get_layer(LAYER).unwrap();
        let props = HashMap::from([("canonical_id".to_owned(), Value::String(OLD_INTRO.into()))]);
        layer.insert_node("Memory", props).unwrap();
        let revived = run(&mut stack, vec![a_file()], false, 9).report;
        assert_eq!(revived.retired_nodes, 1, "the live copy is retired again");
        assert_eq!(revived.edges, 0, "the edge from the first run still stands");
        assert!(!live(&stack, OLD_INTRO));
    }

    #[test]
    fn a_file_whose_forms_coincide_is_left_alone() {
        let mut stack = stack_with(&[OLD_INTRO]);
        let same = file(("docs", "a.md"), ("docs", "a.md"));

        let report = run(&mut stack, vec![same], false, 7).report;

        assert_eq!((report.targets, report.own_not_live, report.retired_nodes), (0, 0, 0));
        assert!(live(&stack, OLD_INTRO), "the own page is never a target");
    }

    #[test]
    fn a_split_section_is_linked_only_when_one_section_of_each_form_shares_its_anchor() {
        // Sub-chunk hashes differ between forms, so only the anchor without the hash can match.
        let mut stack = stack_with(&[
            "ingest:doc:@repo/github.com/o/r:docs/a.md:intro#aaaaaaaa",
            "ingest:doc:docs:a.md:intro#bbbbbbbb",
            "ingest:doc:@repo/github.com/o/r:docs/a.md:big#11111111",
            "ingest:doc:@repo/github.com/o/r:docs/a.md:big#22222222",
            "ingest:doc:docs:a.md:big#33333333",
            "ingest:doc:docs:a.md:big#44444444",
        ]);

        let report = run(&mut stack, vec![a_file()], false, 7).report;

        assert_eq!(report.retired_nodes, 3);
        assert_eq!(
            report.edges, 1,
            "the ambiguous `big` sections are retired without an edge"
        );
        assert_eq!(
            supersedes(&stack, "ingest:doc:@repo/github.com/o/r:docs/a.md:intro#aaaaaaaa"),
            HashSet::from(["ingest:doc:docs:a.md:intro#bbbbbbbb".to_owned()])
        );
    }

    #[test]
    fn the_actor_is_not_a_gc_actor() {
        assert!(FORM_MIGRATION_ACTOR.starts_with("system:ingest:"));
        assert!(!FORM_MIGRATION_ACTOR.starts_with("system:gc:"));
    }

    // A page-ID file whose path key the run mints under the repo form.
    const REPO: &str = "@repo/github.com/o/r";
    const ALIAS: &str = "ingest:doc:@repo/github.com/o/r:docs/a.md";
    const ID_INTRO: &str = "ingest:doc:wiki:P-1:intro";
    const ID_SETUP: &str = "ingest:doc:wiki:P-1:setup";

    /// A page-ID file under `wiki`, with its path in the repo form and the legacy page of the same path.
    fn page_id_file() -> MigratedFile {
        MigratedFile {
            own: page("wiki", "P-1"),
            legacy: Some(page("docs", "a.md")),
            path: Some(page(REPO, "docs/a.md")),
        }
    }

    fn path_file() -> MigratedFile {
        MigratedFile {
            own: page(REPO, "docs/a.md"),
            legacy: Some(page("docs", "a.md")),
            path: Some(page(REPO, "docs/a.md")),
        }
    }

    #[test]
    fn a_file_that_gained_an_id_retires_its_path_page_and_clears_that_entry() {
        let mut stack = stack_with_props(&[
            (ID_INTRO, Some(ALIAS), Some("docs/a.md")),
            (NEW_INTRO, None, None),
            (NEW_SETUP, None, None),
        ]);

        let migration = run(&mut stack, vec![page_id_file()], false, 7);

        assert_eq!(migration.report.targets, 1);
        assert_eq!(migration.report.retired_nodes, 2);
        assert!(live(&stack, ID_INTRO), "the own page stays live");
        assert!(!live(&stack, NEW_INTRO) && !live(&stack, NEW_SETUP));
        assert_eq!(supersedes(&stack, ID_INTRO), HashSet::from([NEW_INTRO.to_owned()]));
        assert_eq!(
            migration.clear_skip,
            [SkipClear {
                key: REPO.to_owned(),
                relative_path: "docs/a.md".to_owned()
            }]
        );
    }

    #[test]
    fn a_file_that_lost_its_id_retires_the_page_id_page_that_carries_its_alias() {
        let mut stack = stack_with_props(&[
            (NEW_INTRO, None, None),
            (ID_INTRO, Some(ALIAS), Some("docs/a.md")),
            (ID_SETUP, Some(ALIAS), Some("docs/a.md")),
        ]);
        let mut request = request(vec![path_file()]);
        request.source_system = Some("wiki".to_owned());

        let migration = migrate_forms(&mut stack, LAYER, &request, false, 7).unwrap();

        assert_eq!(migration.report.targets, 1);
        assert_eq!(migration.report.retired_nodes, 2);
        assert!(live(&stack, NEW_INTRO) && !live(&stack, ID_INTRO) && !live(&stack, ID_SETUP));
        assert_eq!(
            migration.clear_skip,
            [SkipClear {
                key: "wiki".to_owned(),
                relative_path: "docs/a.md".to_owned()
            }]
        );
    }

    #[test]
    fn an_id_edited_to_another_value_retires_the_old_page_but_not_the_new_one() {
        // The file now carries P-2. Its old page P-1 has the same alias, and the new page does too.
        let mut stack = stack_with_props(&[
            ("ingest:doc:wiki:P-1:intro", Some(ALIAS), Some("docs/a.md")),
            ("ingest:doc:wiki:P-2:intro", Some(ALIAS), Some("docs/a.md")),
        ]);
        let file = MigratedFile {
            own: page("wiki", "P-2"),
            legacy: None,
            path: Some(page(REPO, "docs/a.md")),
        };

        let migration = run(&mut stack, vec![file], false, 7);

        assert_eq!(migration.report.retired_nodes, 1);
        assert!(
            live(&stack, "ingest:doc:wiki:P-2:intro"),
            "the file's own page is never a target"
        );
        assert!(!live(&stack, "ingest:doc:wiki:P-1:intro"));
        // Both pages share one skip entry, which the own page just wrote, so it stays.
        assert!(migration.clear_skip.is_empty(), "{:?}", migration.clear_skip);
    }

    #[test]
    fn a_page_id_another_file_in_the_run_owns_or_claims_is_never_a_target() {
        // P-1 carries this file's alias, but another file in the run owns P-1. P-3 is claimed by a later request.
        let mut stack = stack_with_props(&[
            ("ingest:doc:wiki:P-1:intro", Some(ALIAS), Some("docs/b.md")),
            ("ingest:doc:wiki:P-2:intro", Some(ALIAS), Some("docs/a.md")),
            ("ingest:doc:wiki:P-3:intro", Some(ALIAS), Some("docs/c.md")),
        ]);
        let this = MigratedFile {
            own: page("wiki", "P-2"),
            legacy: None,
            path: Some(page(REPO, "docs/a.md")),
        };
        let other = MigratedFile {
            own: page("wiki", "P-1"),
            legacy: None,
            path: Some(page(REPO, "docs/b.md")),
        };
        let mut request = request(vec![this, other]);
        request.claimed = vec![page("wiki", "P-3")];

        let migration = migrate_forms(&mut stack, LAYER, &request, false, 7).unwrap();

        assert_eq!(migration.report.retired_nodes, 0);
        for id in ["P-1", "P-2", "P-3"] {
            assert!(live(&stack, &format!("ingest:doc:wiki:{id}:intro")), "{id}");
        }
    }

    #[test]
    fn a_legacy_alias_matches_only_in_the_runs_source_system() {
        // Two sources share the basename `docs`. Their legacy-form aliases are the same string.
        let legacy_alias = "ingest:doc:docs:a.md";
        let mut stack = stack_with_props(&[
            ("ingest:doc:docs:a.md:intro", None, None),
            ("ingest:doc:wiki:P-1:intro", Some(legacy_alias), Some("a.md")),
            ("ingest:doc:other:Q-1:intro", Some(legacy_alias), Some("a.md")),
        ]);
        let file = MigratedFile {
            own: page("docs", "a.md"),
            legacy: None,
            path: Some(page("docs", "a.md")),
        };
        let mut request = request(vec![file]);
        request.source_system = Some("wiki".to_owned());

        let migration = migrate_forms(&mut stack, LAYER, &request, false, 7).unwrap();

        assert_eq!(migration.report.retired_nodes, 1);
        assert!(!live(&stack, "ingest:doc:wiki:P-1:intro"));
        assert!(
            live(&stack, "ingest:doc:other:Q-1:intro"),
            "another source's page stays"
        );

        // With no source system, a legacy-form alias matches nothing.
        let mut none = request.clone();
        none.source_system = None;
        let again = migrate_forms(&mut stack, LAYER, &none, false, 8).unwrap();
        assert_eq!(again.report.retired_nodes, 0);
        assert!(live(&stack, "ingest:doc:other:Q-1:intro"));
    }

    #[test]
    fn a_repo_form_alias_matches_across_source_systems() {
        let mut stack = stack_with_props(&[
            (NEW_INTRO, None, None),
            ("ingest:doc:wiki:P-1:intro", Some(ALIAS), Some("docs/a.md")),
            ("ingest:doc:other:Q-1:intro", Some(ALIAS), Some("docs/a.md")),
        ]);

        // No source system is named, and the key still names one repo's file.
        let migration = run(&mut stack, vec![path_file()], false, 7);

        assert_eq!(migration.report.targets, 2);
        assert!(!live(&stack, "ingest:doc:wiki:P-1:intro") && !live(&stack, "ingest:doc:other:Q-1:intro"));
    }

    #[test]
    fn a_page_id_file_whose_own_page_is_not_live_retires_nothing_and_clears_its_entry() {
        let mut stack = stack_with(&[NEW_INTRO, NEW_SETUP]);

        let migration = run(&mut stack, vec![page_id_file()], false, 7);

        assert_eq!(migration.report.own_not_live, 1);
        assert_eq!(migration.report.retired_nodes, 0);
        assert!(live(&stack, NEW_INTRO), "one form always survives");
        assert_eq!(
            migration.clear_skip,
            [SkipClear {
                key: "wiki".to_owned(),
                relative_path: "docs/a.md".to_owned()
            }],
            "the entry that says the file landed is cleared"
        );
        let dry = run(&mut stack, vec![page_id_file()], true, 7);
        assert!(dry.clear_skip.is_empty(), "a dry run clears nothing");
    }

    #[test]
    fn live_doc_files_names_each_file_that_has_a_live_section() {
        let stack = stack_with_props(&[
            (NEW_INTRO, None, Some("docs/a.md")),
            (ID_INTRO, Some(ALIAS), Some("docs/a.md")),
            ("ingest:doc:docs:b.md:intro", None, None),
            ("wiki:page:x:intro", None, Some("x.md")),
        ]);

        let files = live_doc_files(&stack, LAYER).unwrap();

        assert!(
            files.serves(REPO, "docs/a.md", false),
            "a path-form page is placed by its ID"
        );
        assert!(files.serves("docs", "b.md", false), "no stored file is needed for it");
        assert!(
            files.serves("wiki", "docs/a.md", true),
            "a page-ID page is placed by its stored file"
        );
        assert!(!files.serves("wiki", "x.md", true));
        assert!(
            !files.serves("docs", "b.md", true),
            "an entry with a form is not placed by an ID"
        );
        assert!(
            !live_doc_files(&stack, "nowhere")
                .unwrap()
                .serves(REPO, "docs/a.md", false)
        );
    }

    #[test]
    fn a_forged_source_file_does_not_keep_a_path_form_entry_served() {
        // A note under the doc key names a file that has no page of its own.
        let stack = stack_with_props(&[(NEW_INTRO, None, Some("docs/gone.md"))]);

        let files = live_doc_files(&stack, LAYER).unwrap();

        assert!(!files.serves(REPO, "gone.md", false));
        assert!(!files.serves(REPO, "docs/gone.md", false));
        assert!(
            files.serves(REPO, "docs/gone.md", true),
            "a page-ID entry still trusts the stored file"
        );
    }
}
