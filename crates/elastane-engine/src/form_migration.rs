//! The ingest form-migration step: retire a file's legacy page once its new page is live.
//!
//! A document file can be minted under more than one identity form. The legacy form keys a page by the ingested
//! directory's basename. A repo-scoped form keys it by repo identity and the path from the repo root. Neither dedup
//! nor GC pairs the two, so without this step a file's legacy sections stay live beside their successors.
//!
//! The step takes the pages the client names and computes the targets itself. For each file, the legacy page is a
//! target only when the file's own page has live chunks in the layer, checked in the same pass that retires. That
//! keeps one form alive whatever order checkouts on different commits run in. The file's own page is never a target.
//!
//! Each new section is linked to the legacy section with the same anchor by a `SUPERSEDES` edge, in the direction the
//! lineage edge convention sets. The edge is written before the retire. Both ends are pinned to the live copy, and the
//! retire stamps only the live copy, so a legacy ID that an older binary revived and re-retired does not gain a second
//! edge or lose an earlier retire time. A legacy section with no unambiguous match gets no edge and is still retired.
//!
//! This is the only target kind so far. The request names pages as `(namespace, name)` pairs, so a later identity
//! switch adds its targets to [`MigratedFile`] and to the loop below, not a second mechanism.

use std::collections::{HashMap, HashSet};

use grafeo::Value;

use elastane_core::{PageNamespace, parse_section_id};
use elastane_protocol::{DocPageKey, FormMigrationReport, MigratedFile};

use crate::lineage::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, METHOD_FORM_MIGRATION, SUPERSEDES_EDGE_TYPE,
    read_existing_supersedes_targets,
};
use crate::{Error, LayerStack, Result};

/// The actor on every timeline entry a form-migration step writes. It is distinct from the `system:gc:*` actors and
/// from the lineage actors, so an operator can tell an ingest-time retire from a GC retire.
pub const FORM_MIGRATION_ACTOR: &str = "system:ingest:form-migration";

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

/// Reads the live sections of the pages in `wanted`, in one pass over the layer's live memories.
///
/// The doc-ID prefix and the page split happen in Rust, as in [`crate::gc`] and [`crate::lineage`], so the pass is not
/// bound to a GQL string-operator dialect.
fn read_live_pages(
    stack: &LayerStack,
    layer_id: &str,
    wanted: &HashSet<&DocPageKey>,
) -> Result<HashMap<DocPageKey, Vec<LiveSection>>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let result = layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id")?;

    let mut pages: HashMap<DocPageKey, Vec<LiveSection>> = HashMap::new();
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let Some(parsed) = parse_section_id(canonical_id) else {
            continue;
        };
        let (PageNamespace::IngestDoc, Some(name)) = (parsed.namespace, parsed.second_segment) else {
            continue;
        };
        let key = DocPageKey {
            namespace: parsed.first_segment.to_owned(),
            name: name.to_owned(),
        };
        if !wanted.contains(&key) {
            continue;
        }
        // The anchor keeps its sub-chunk suffix, so the exact-match rule below tells sub-chunks apart.
        pages.entry(key).or_default().push(LiveSection {
            canonical_id: canonical_id.to_string(),
            anchor: parsed.anchor_with_suffix.to_owned(),
        });
    }
    for sections in pages.values_mut() {
        sections.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
    }
    Ok(pages)
}

/// The new section that replaces a legacy one, or `None` when no single section does.
///
/// An exact anchor match wins. A sub-chunk hash comes from the chunk body, and the body of a repo-scoped chunk names a
/// different path, so the hashes of a split section differ between forms. The next rule matches on the anchor without
/// its hash, and only when one section of each form shares it.
fn successor_of<'a>(legacy: &LiveSection, legacy_page: &[LiveSection], own_page: &'a [LiveSection]) -> Option<&'a str> {
    if let Some(exact) = own_page.iter().find(|section| section.anchor == legacy.anchor) {
        return Some(exact.canonical_id.as_str());
    }
    let base = anchor_base(&legacy.anchor);
    let same_base = |section: &&LiveSection| anchor_base(&section.anchor) == base;
    let mut own = own_page.iter().filter(same_base);
    let successor = own.next()?;
    if own.next().is_some() || legacy_page.iter().filter(same_base).count() != 1 {
        return None;
    }
    Some(successor.canonical_id.as_str())
}

/// Runs the form-migration step over `files` in one layer.
///
/// With `dry_run`, it reports the targets and writes nothing. `now_ms` stamps the edges.
pub fn migrate_forms(
    stack: &LayerStack,
    layer_id: &str,
    files: &[MigratedFile],
    dry_run: bool,
    now_ms: i64,
) -> Result<FormMigrationReport> {
    let mut report = FormMigrationReport {
        files: files.len(),
        ..FormMigrationReport::default()
    };
    let wanted: HashSet<&DocPageKey> = files
        .iter()
        .filter(|file| file.own != file.legacy)
        .flat_map(|file| [&file.own, &file.legacy])
        .collect();
    if wanted.is_empty() {
        return Ok(report);
    }
    // A dry run can name a layer that no write has created yet. It holds nothing, so no file has a live page.
    if dry_run && stack.get_layer(layer_id).is_none() {
        report.own_not_live = files.iter().filter(|file| file.own != file.legacy).count();
        return Ok(report);
    }
    let mut pages = read_live_pages(stack, layer_id, &wanted)?;

    for file in files.iter().filter(|file| file.own != file.legacy) {
        let own_page = pages.get(&file.own).cloned().unwrap_or_default();
        if own_page.is_empty() {
            report.own_not_live += 1;
            continue;
        }
        let legacy_page = pages.get(&file.legacy).cloned().unwrap_or_default();
        if legacy_page.is_empty() {
            continue;
        }
        report.targets += 1;
        if dry_run {
            continue;
        }

        let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;
        for legacy in &legacy_page {
            if let Some(successor) = successor_of(legacy, &legacy_page, &own_page) {
                let linked = read_existing_supersedes_targets(layer, successor)?;
                if !linked.contains(&legacy.canonical_id) {
                    let props = HashMap::from([
                        (
                            EDGE_PROP_DETECTION_METHOD.to_owned(),
                            Value::String(METHOD_FORM_MIGRATION.into()),
                        ),
                        (EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_ms)),
                    ]);
                    let inserted = stack.insert_edge_between_live(
                        layer_id,
                        successor,
                        &legacy.canonical_id,
                        SUPERSEDES_EDGE_TYPE,
                        props,
                        FORM_MIGRATION_ACTOR,
                    )?;
                    if inserted {
                        report.edges += 1;
                    }
                }
            }
            if stack.retire_live_node(layer_id, &legacy.canonical_id, FORM_MIGRATION_ACTOR)? {
                report.retired_nodes += 1;
            }
        }
        // The legacy page has no live section now, so a later file naming it finds nothing to retire twice.
        pages.remove(&file.legacy);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use elastane_core::{Layer, LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    use super::*;

    const LAYER: &str = "shared";

    fn stack_with(ids: &[&str]) -> LayerStack {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new(LAYER).unwrap(), Priority::new(0));
        for id in ids {
            let props = HashMap::from([("canonical_id".to_owned(), Value::String((*id).into()))]);
            layer.insert_node("Memory", props).unwrap();
        }
        let mut stack = LayerStack::new();
        stack.add_layer(Box::new(layer));
        stack
    }

    fn page(namespace: &str, name: &str) -> DocPageKey {
        DocPageKey {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        }
    }

    fn file(own: (&str, &str), legacy: (&str, &str)) -> MigratedFile {
        MigratedFile {
            own: page(own.0, own.1),
            legacy: page(legacy.0, legacy.1),
        }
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
        let legacy = section("old", "notes#1#aaaaaaaa");
        let own = [section("new", "notes#1#bbbbbbbb"), section("other", "notes#2#bbbbbbbb")];
        assert_eq!(anchor_base("notes#1#aaaaaaaa"), "notes#1");
        assert_eq!(successor_of(&legacy, std::slice::from_ref(&legacy), &own), Some("new"));
    }

    #[test]
    fn a_live_own_page_retires_the_legacy_page_and_links_each_matching_section() {
        let stack = stack_with(&[NEW_INTRO, NEW_SETUP, OLD_INTRO, OLD_SETUP, OLD_GONE]);

        let report = migrate_forms(&stack, LAYER, &[a_file()], false, 7).unwrap();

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
    }

    #[test]
    fn an_own_page_that_is_not_live_blocks_the_retire() {
        let stack = stack_with(&[OLD_INTRO, OLD_SETUP]);

        let report = migrate_forms(&stack, LAYER, &[a_file()], false, 7).unwrap();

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
        let stack = stack_with(&[NEW_INTRO, OLD_INTRO]);

        let report = migrate_forms(&stack, LAYER, &[a_file()], true, 7).unwrap();

        assert_eq!(report.targets, 1);
        assert_eq!((report.retired_nodes, report.edges), (0, 0));
        assert!(live(&stack, OLD_INTRO));
        assert!(supersedes(&stack, NEW_INTRO).is_empty());
    }

    #[test]
    fn a_second_run_finds_nothing_and_a_revived_legacy_node_gains_no_second_edge() {
        let stack = stack_with(&[NEW_INTRO, OLD_INTRO]);
        migrate_forms(&stack, LAYER, &[a_file()], false, 7).unwrap();

        let again = migrate_forms(&stack, LAYER, &[a_file()], false, 8).unwrap();
        assert_eq!((again.targets, again.retired_nodes, again.edges), (0, 0, 0));

        // An older binary upserts the legacy ID again: a live copy beside the retired one.
        let layer = stack.get_layer(LAYER).unwrap();
        let props = HashMap::from([("canonical_id".to_owned(), Value::String(OLD_INTRO.into()))]);
        layer.insert_node("Memory", props).unwrap();
        let revived = migrate_forms(&stack, LAYER, &[a_file()], false, 9).unwrap();
        assert_eq!(revived.retired_nodes, 1, "the live copy is retired again");
        assert_eq!(revived.edges, 0, "the edge from the first run still stands");
        assert!(!live(&stack, OLD_INTRO));
    }

    #[test]
    fn a_file_whose_forms_coincide_is_left_alone() {
        let stack = stack_with(&[OLD_INTRO]);
        let same = file(("docs", "a.md"), ("docs", "a.md"));

        let report = migrate_forms(&stack, LAYER, &[same], false, 7).unwrap();

        assert_eq!((report.targets, report.own_not_live, report.retired_nodes), (0, 0, 0));
        assert!(live(&stack, OLD_INTRO), "the own page is never a target");
    }

    #[test]
    fn a_split_section_is_linked_only_when_one_section_of_each_form_shares_its_anchor() {
        // Sub-chunk hashes differ between forms, so only the anchor without the hash can match.
        let stack = stack_with(&[
            "ingest:doc:@repo/github.com/o/r:docs/a.md:intro#aaaaaaaa",
            "ingest:doc:docs:a.md:intro#bbbbbbbb",
            "ingest:doc:@repo/github.com/o/r:docs/a.md:big#11111111",
            "ingest:doc:@repo/github.com/o/r:docs/a.md:big#22222222",
            "ingest:doc:docs:a.md:big#33333333",
            "ingest:doc:docs:a.md:big#44444444",
        ]);

        let report = migrate_forms(&stack, LAYER, &[a_file()], false, 7).unwrap();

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
}
