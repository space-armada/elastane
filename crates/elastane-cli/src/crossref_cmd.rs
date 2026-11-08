//! `elastane db crossref` — deterministic cross-reference seeding pass.
//!
//! Local-only direct-DB maintenance: a bulk sweep over ingested doc `Memory` nodes that emits content → referent
//! `REFERENCES` edges from **stable reference tokens**. A token is the structural *shape* of an external ID
//! (`\b[A-Z][A-Z0-9]*-\d+\b` — JIRA `FOO-123`, `RFC-2119`, …). The referent is a placeholder `Reference` node keyed
//! `ref:{slug}:{layer}`. No reference vocabulary is hardcoded; the captured key (`FOO`, `RFC`) is data.
//!
//! Inter-page links are not seeded here. Ingest records them on each section as `cites`, and `page_backlinks`
//! resolves them at read time. Older runs of this pass wrote link edges. Each run first removes those edges from every
//! live chunk that already carries `cites`, so links stay visible until the new key exists. It then seeds tokens, and
//! retires the link-only placeholders that no live node points at any more.
//!
//! The referent placeholder is a `Reference` node, not an `Entity`: it carries a distinct label so it stays invisible
//! to the entity-resolution ladder (which scopes to `MATCH (n:Entity …)` and would otherwise fuse near-identical
//! tokens like `FOO-1`/`FOO-2`), the same label-scoping inertness the graph already relies on. Placeholder identity is
//! global-by-default (per-token, per-layer); two docs citing the same token join through one shared placeholder.
//! Mirrors `gc_cmd.rs` for per-layer iteration and the local DB open.

use std::collections::{BTreeSet, HashMap, HashSet};

use elastane_core::{DOC_CANONICAL_ID_PREFIX as DOC_NODE_PREFIX, Layer};
use grafeo::Value;
use regex::Regex;
use tracing::warn;

use crate::page_links::carries_cites;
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

/// One scanned `ingest:doc:` chunk. `has_cites` is true when the chunk carries a `cites` list, even an empty one.
#[derive(Debug, Clone)]
struct DocChunk {
    canonical_id: String,
    body: String,
    has_cites: bool,
}

/// Per-layer outcome of the pass.
#[derive(Debug, Default, Clone, Copy)]
struct LayerCounts {
    docs_scanned: u64,
    references_found: u64,
    edges_created: u64,
    edges_already_linked: u64,
    referents_minted: u64,
    /// Outgoing link edges removed from live chunks that carry `cites`.
    link_edges_removed: u64,
    /// Link-only placeholders retired once no live node points at them.
    placeholders_retired: u64,
}

pub(crate) fn cmd_db_crossref(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    no_links: bool,
    dry_run: bool,
) -> CliResult<()> {
    if no_links {
        eprintln!("warning: --no-links has no effect. Crossref no longer seeds page links.");
    }
    println!("Page links now come from ingest and are read with `page_backlinks`. Crossref seeds stable tokens only.");

    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;
    let mut stack = manager.build_layer_stack()?;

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
        let counts = seed_layer(&mut stack, layer_id, dry_run)?;
        layers_processed += 1;
        total.docs_scanned += counts.docs_scanned;
        total.references_found += counts.references_found;
        total.edges_created += counts.edges_created;
        total.edges_already_linked += counts.edges_already_linked;
        total.referents_minted += counts.referents_minted;
        total.link_edges_removed += counts.link_edges_removed;
        total.placeholders_retired += counts.placeholders_retired;

        let verb = if dry_run { "would create" } else { "created" };
        println!(
            "Layer {layer_id}: {} reference(s) over {} doc(s): {verb} {} edge(s), {} already linked, {} referent(s) minted",
            counts.references_found,
            counts.docs_scanned,
            counts.edges_created,
            counts.edges_already_linked,
            counts.referents_minted,
        );
        if counts.link_edges_removed > 0 || counts.placeholders_retired > 0 {
            let verb = if dry_run { "would remove" } else { "removed" };
            let retire = if dry_run { "would retire" } else { "retired" };
            println!(
                "         page-link edges: {verb} {}, {retire} {} placeholder(s)",
                counts.link_edges_removed, counts.placeholders_retired,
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
    if total.link_edges_removed > 0 || total.placeholders_retired > 0 {
        let (removed, retired) = if dry_run {
            ("would remove", "would retire")
        } else {
            ("removed", "retired")
        };
        println!(
            "Old page-link edges: {removed} {}, {retired} {} placeholder(s).",
            total.link_edges_removed, total.placeholders_retired,
        );
    }
    Ok(())
}

/// Runs the pass over one layer.
///
/// Three steps, in order. First, the live chunks that carry `cites` lose their outgoing `REFERENCES` edges, except
/// the ones that token seeding would write. Second, token seeding mints placeholders and edges for every live doc
/// chunk. Third, a placeholder with an empty `key` is retired when no live node points at it. The third step runs
/// after the second, so a token edge written to the same placeholder keeps it. The first and third steps run only in
/// a layer where a live chunk carries `cites`.
///
/// Idempotent: a placeholder is minted only when absent, and an edge inserted only when no matching `REFERENCES`
/// edge already exists between the live copies (`insert_edge` is a bare INSERT with no dedup). When `dry_run` is
/// set, nothing is written, and in-memory sets track what would change so the counts stay accurate.
///
/// Every write commits in bounded transactions on the layer, one chunk at a time. The node inserts and removes record
/// their entries in the transaction. An edge write records an update to its source node in the same transaction.
fn seed_layer(stack: &mut elastane_engine::LayerStack, layer_id: &str, dry_run: bool) -> CliResult<LayerCounts> {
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
             RETURN n.canonical_id, n.body, n.cites",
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
                has_cites: carries_cites(row.get(2)),
            });
        }
        chunks
    };

    // The migration acts only in a layer where a live chunk already carries `cites`.
    let migrate = chunks.iter().any(|c| c.has_cites);
    let removed = if migrate {
        remove_link_edges(stack, layer_id, &chunks, dry_run, &mut counts)?
    } else {
        RemovedLinkEdges { pairs: HashSet::new() }
    };

    // Every referent that token seeding gives an edge, whether the edge exists or would be written.
    let mut token_targets: HashSet<String> = HashSet::new();
    let mut seed_doc = |view: &elastane_engine::LayerStack, _: i64, chunk: &DocChunk| -> elastane_engine::Result<()> {
        for reference in extract_references(&chunk.body) {
            counts.references_found += 1;
            let ref_cid = reference_canonical_id(&reference.token, layer_id);
            ensure_placeholder(
                view,
                layer_id,
                &ref_cid,
                &reference.token,
                &reference.key,
                dry_run,
                &mut known_refs,
                &mut counts,
            )?;
            emit_edge(view, layer_id, &chunk.canonical_id, &ref_cid, dry_run, &mut counts)?;
            token_targets.insert(ref_cid);
        }
        counts.docs_scanned += 1;
        Ok(())
    };
    if dry_run {
        for chunk in &chunks {
            seed_doc(stack, 0, chunk)?;
        }
    } else {
        stack.write_in_chunks(layer_id, &chunks, seed_doc)?;
    }

    if migrate {
        let orphans = orphan_placeholders(stack, layer_id, &removed, &token_targets)?;
        counts.placeholders_retired += orphans.len() as u64;
        if !dry_run {
            stack.write_in_chunks(layer_id, &orphans, |view, _, target| {
                view.remove_node(layer_id, target, CROSSREF_ACTOR).map(|_| ())
            })?;
        }
    }

    Ok(counts)
}

/// The link edges the pass removed (or, in dry-run, would remove): `(source chunk, target)` pairs.
struct RemovedLinkEdges {
    pairs: HashSet<(String, String)>,
}

/// Removes the outgoing `REFERENCES` edges of every live chunk that carries `cites`, except the edges to the
/// referents its own tokens name.
///
/// Those token edges are exactly what token seeding would write, so keeping them leaves the final graph as if every
/// edge were removed and the tokens re-seeded. It also keeps a second run from rewriting them. A chunk without
/// `cites` keeps every edge. Only the live copy of a chunk loses edges: an edge on a retired copy is history, and
/// removing it would also reach copies this pass has no reason to touch. Each removal records a node update on the
/// live source, as the edge insert does.
fn remove_link_edges(
    stack: &mut elastane_engine::LayerStack,
    layer_id: &str,
    chunks: &[DocChunk],
    dry_run: bool,
    counts: &mut LayerCounts,
) -> CliResult<RemovedLinkEdges> {
    let mut removed = RemovedLinkEdges { pairs: HashSet::new() };
    let layer = stack.get_layer(layer_id).expect("layer present");

    let mut outgoing: HashMap<String, BTreeSet<String>> = HashMap::new();
    let result = layer.execute_query(&format!(
        "MATCH (a:Memory)-[r:{REFERENCES_EDGE_TYPE}]->(b) WHERE a.retired_at IS NULL \
         RETURN a.canonical_id, b.canonical_id"
    ))?;
    for row in result.rows() {
        if let (Some(from), Some(to)) = (string_col(row.first()), string_col(row.get(1))) {
            outgoing.entry(from).or_default().insert(to);
        }
    }

    let mut doomed: Vec<(String, String)> = Vec::new();
    for chunk in chunks.iter().filter(|c| c.has_cites) {
        let Some(targets) = outgoing.get(&chunk.canonical_id) else {
            continue;
        };
        let keep: HashSet<String> = extract_references(&chunk.body)
            .iter()
            .map(|r| reference_canonical_id(&r.token, layer_id))
            .collect();
        for to in targets.iter().filter(|to| !keep.contains(*to)) {
            doomed.push((chunk.canonical_id.clone(), to.clone()));
            counts.link_edges_removed += 1;
            removed.pairs.insert((chunk.canonical_id.clone(), to.clone()));
        }
    }
    if !dry_run {
        stack.write_in_chunks(layer_id, &doomed, |view, _, (from, to)| {
            view.remove_edge_from_live(layer_id, from, to, REFERENCES_EDGE_TYPE, CROSSREF_ACTOR)
                .map(|_| ())
        })?;
    }
    Ok(removed)
}

/// Retires every link-only placeholder that no live node points at.
///
/// A placeholder qualifies only when its `key` is the empty string, which marks one minted for a link target. A
/// token placeholder carries its key segment and is never retired here. The candidates are all such placeholders in
/// the layer, not only the ones that lost an edge in this run. A re-ingest leaves its edges on a retired copy, and an
/// interrupted run leaves the placeholder after the edges are gone. A placeholder that a token pointed at, or that a
/// live node outside the migrated chunks still points at, stays. In dry-run the removed edges are still in the graph,
/// so the removal set and the token targets are subtracted from what the queries return.
fn orphan_placeholders(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    removed: &RemovedLinkEdges,
    token_targets: &HashSet<String>,
) -> CliResult<Vec<String>> {
    let layer = stack.get_layer(layer_id).expect("layer present");
    let nodes = layer.execute_query(&format!(
        "MATCH (n:{REFERENCE_LABEL}) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.key"
    ))?;
    let candidates: BTreeSet<String> = nodes
        .rows()
        .iter()
        .filter(|row| matches!(row.get(1), Some(Value::String(key)) if key.is_empty()))
        .filter_map(|row| string_col(row.first()))
        .filter(|cid| !token_targets.contains(cid))
        .collect();

    let mut orphans = Vec::new();
    for target in &candidates {
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(target.as_str().into()));

        let incoming = layer.execute_query_with_params(
            &format!(
                "MATCH (a)-[r:{REFERENCES_EDGE_TYPE}]->(b:{REFERENCE_LABEL} {{canonical_id: $c}}) \
                 WHERE a.retired_at IS NULL AND b.retired_at IS NULL RETURN a.canonical_id"
            ),
            params,
        )?;
        let still_pointed_at = incoming
            .rows()
            .iter()
            .any(|row| string_col(row.first()).is_some_and(|from| !removed.pairs.contains(&(from, target.clone()))));
        if still_pointed_at {
            continue;
        }

        orphans.push(target.clone());
    }
    Ok(orphans)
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
/// re-checked across chunks. `key` is the leading token segment.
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
) -> elastane_engine::Result<()> {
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

/// Emit the content → referent edge if it does not already exist. Updates the shared edge counters.
fn emit_edge(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    from_cid: &str,
    to_cid: &str,
    dry_run: bool,
    counts: &mut LayerCounts,
) -> elastane_engine::Result<()> {
    let layer = stack
        .get_layer(layer_id)
        .ok_or_else(|| elastane_engine::Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;
    if reference_edge_exists(layer, from_cid, to_cid)? {
        counts.edges_already_linked += 1;
        return Ok(());
    }
    counts.edges_created += 1;
    if !dry_run {
        // Pinned to the live copies. A bare insert also attaches the edge to every retired copy of either end.
        stack.insert_edge_between_live(
            layer_id,
            from_cid,
            to_cid,
            REFERENCES_EDGE_TYPE,
            HashMap::new(),
            CROSSREF_ACTOR,
        )?;
    }
    Ok(())
}

/// Probes for an existing `REFERENCES` edge from the live copy of `doc_cid` to the live copy of `ref_cid`.
///
/// A re-ingest that changes a chunk retires its old copy and inserts a fresh one with no edges. The edge on the
/// retired copy must not count, or the fresh copy never gets its edge back.
fn reference_edge_exists(layer: &dyn Layer, doc_cid: &str, ref_cid: &str) -> elastane_engine::Result<bool> {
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
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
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

        // Contract: the minted referents reach the timeline under the pass's actor, copied from the outbox after
        // the commit. Each edge records one node update on the document that carries it.
        let timeline = stack
            .existing_timeline()
            .unwrap()
            .expect("the pass created the timeline");
        let entries = timeline.query_actor(CROSSREF_ACTOR, std::time::UNIX_EPOCH).unwrap();
        let creates = entries
            .iter()
            .filter(|e| e.action == elastane_timeline::ChangeAction::Create)
            .count();
        let updates: Vec<_> = entries
            .iter()
            .filter(|e| e.action == elastane_timeline::ChangeAction::Update)
            .map(|e| e.entity_id.as_str())
            .collect();
        assert_eq!(creates, 2, "one Create per minted referent: {entries:?}");
        assert_eq!(updates, [doc, doc], "one Update per edge, on its source: {entries:?}");
        assert_eq!(
            elastane_engine::pending_outbox_count(l).unwrap(),
            0,
            "the entries were copied"
        );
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
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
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
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", false).unwrap();
        }
        let second = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", false).unwrap()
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
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", false).unwrap();
        }

        // A re-ingest that changes the content retires the old copy and inserts a fresh one with no edges.
        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            assert!(l.remove_node(doc).unwrap());
            insert_doc_node(l, doc, "Still builds on FOO-51.");
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let second = seed_layer(&mut stack, "alice", false).unwrap();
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
        let third = seed_layer(&mut stack, "alice", false).unwrap();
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
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", true).unwrap()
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
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.docs_scanned, 0);
        assert_eq!(counts.edges_created, 0);
    }

    // -------------------------------------------------------------------
    // Page-link edge migration (temp-DB)
    // -------------------------------------------------------------------

    const GUIDE: &str = "ingest:doc:docs:guide.md:_root";
    const OTHER: &str = "ingest:doc:docs:other.md:_root";
    const LINK_ONLY: &str = "ref:nope-md:alice";

    fn insert_chunk(layer: &dyn Layer, cid: &str, body: &str, has_cites: bool) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        if has_cites {
            props.insert("cites".to_owned(), Value::List(Vec::<Value>::new().into()));
        }
        layer.insert_node("Memory", props).unwrap();
    }

    /// A placeholder as the old link half minted it: an empty `key`.
    fn insert_link_placeholder(layer: &dyn Layer, cid: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String("nope.md".into()));
        props.insert("key".to_owned(), Value::String("".into()));
        layer.insert_node(REFERENCE_LABEL, props).unwrap();
    }

    fn link(layer: &dyn Layer, from: &str, to: &str) {
        assert!(
            layer
                .insert_edge_between_live(from, to, REFERENCES_EDGE_TYPE, HashMap::new())
                .unwrap()
        );
    }

    fn live_reference_edge(layer: &dyn Layer, from: &str, to: &str) -> bool {
        reference_edge_exists(layer, from, to).unwrap()
    }

    fn live_placeholder_exists(layer: &dyn Layer, cid: &str) -> bool {
        let mut params = HashMap::new();
        params.insert("c".to_owned(), Value::String(cid.into()));
        let result = layer
            .execute_query_with_params(
                &format!("MATCH (n:{REFERENCE_LABEL} {{canonical_id: $c}}) WHERE n.retired_at IS NULL RETURN n.key"),
                params,
            )
            .unwrap();
        !result.rows().is_empty()
    }

    /// A layer holding old link edges: `GUIDE` links to `OTHER` and to the link-only placeholder, and cites `FOO-1`.
    fn old_link_graph(dir: &Path, guide_has_cites: bool) {
        init_db(dir, "alice");
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        insert_chunk(
            l,
            GUIDE,
            "Implements FOO-1; see [Other](other.md) and [gone](nope.md).",
            guide_has_cites,
        );
        insert_chunk(l, OTHER, "Other page.", true);
        insert_link_placeholder(l, LINK_ONLY);
        link(l, GUIDE, OTHER);
        link(l, GUIDE, LINK_ONLY);
    }

    #[test]
    fn a_chunk_without_cites_keeps_its_link_edges() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), false);

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 0);
        assert_eq!(counts.placeholders_retired, 0);

        let l = stack.get_layer("alice").unwrap();
        assert!(live_reference_edge(l, GUIDE, OTHER));
        assert!(live_reference_edge(l, GUIDE, LINK_ONLY));
        assert!(live_placeholder_exists(l, LINK_ONLY));
        assert!(
            live_reference_edge(l, GUIDE, &reference_canonical_id("FOO-1", "alice")),
            "its token edge is still seeded"
        );
    }

    #[test]
    fn a_chunk_with_cites_loses_its_link_edges_and_keeps_its_token_edges() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 2);
        assert_eq!(counts.edges_created, 1, "the token edge");

        let l = stack.get_layer("alice").unwrap();
        assert!(!live_reference_edge(l, GUIDE, OTHER));
        assert!(!live_reference_edge(l, GUIDE, LINK_ONLY));
        assert!(live_reference_edge(l, GUIDE, &reference_canonical_id("FOO-1", "alice")));
        assert_eq!(count_reference_edges(l, GUIDE), 1);
    }

    #[test]
    fn a_link_placeholder_with_no_live_incoming_edge_is_retired() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.placeholders_retired, 1);

        let l = stack.get_layer("alice").unwrap();
        assert!(!live_placeholder_exists(l, LINK_ONLY));
        assert!(reference_node_exists(l, LINK_ONLY), "retired, not deleted");
        assert!(
            live_placeholder_exists(l, &reference_canonical_id("FOO-1", "alice")),
            "a token placeholder is never retired"
        );
    }

    #[test]
    fn a_link_placeholder_that_a_live_node_still_points_at_stays() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            // A chunk the migration does not reach still links to it.
            insert_chunk(l, "ingest:doc:docs:old.md:_root", "[gone](nope.md)", false);
            link(l, "ingest:doc:docs:old.md:_root", LINK_ONLY);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 2);
        assert_eq!(counts.placeholders_retired, 0);

        let l = stack.get_layer("alice").unwrap();
        assert!(live_placeholder_exists(l, LINK_ONLY));
        assert!(live_reference_edge(l, "ingest:doc:docs:old.md:_root", LINK_ONLY));
        assert!(!live_reference_edge(l, GUIDE, LINK_ONLY));
    }

    #[test]
    fn a_token_that_shares_a_dangling_links_placeholder_keeps_both() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let shared = reference_canonical_id("FOO-1", "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            // `[[FOO-1]]` minted this placeholder with an empty key. The body also holds the token.
            insert_chunk(l, GUIDE, "See [[FOO-1]].", true);
            insert_link_placeholder(l, &shared);
            link(l, GUIDE, &shared);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 0, "the edge is the token's too");
        assert_eq!(counts.placeholders_retired, 0);

        let l = stack.get_layer("alice").unwrap();
        assert!(live_reference_edge(l, GUIDE, &shared));
        assert!(live_placeholder_exists(l, &shared));
    }

    #[test]
    fn a_retired_copy_of_a_chunk_keeps_its_old_edges() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);
        {
            // A re-ingest retires the copy that holds the link edges and inserts a fresh one with none.
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            assert!(l.remove_node(GUIDE).unwrap());
            insert_chunk(l, GUIDE, "Implements FOO-1; see [Other](other.md).", true);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 0, "the live copy has no link edge");
        assert_eq!(counts.placeholders_retired, 1, "only the retired copy pointed at it");

        let l = stack.get_layer("alice").unwrap();
        assert!(!live_placeholder_exists(l, LINK_ONLY));
        let retired_edges = l
            .execute_query(&format!(
                "MATCH (a)-[r:{REFERENCES_EDGE_TYPE}]->(b) WHERE a.retired_at IS NOT NULL RETURN b.canonical_id"
            ))
            .unwrap();
        assert_eq!(retired_edges.rows().len(), 2, "history stays on the retired copy");
    }

    /// Catches a link edge removal that leaves no entry, so a sync target keeps the edge. Each removal records one
    /// update on the live chunk that carried the edge. It cannot show the retired copy's edges, which the test above
    /// covers.
    #[test]
    fn removing_a_link_edge_records_an_update_on_its_live_source() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert!(counts.link_edges_removed > 0);

        let timeline = stack.existing_timeline().unwrap().expect("the pass recorded entries");
        let updates = timeline
            .query_actor(CROSSREF_ACTOR, std::time::UNIX_EPOCH)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action == elastane_timeline::ChangeAction::Update && entry.entity_id == GUIDE)
            .count();
        assert!(
            updates as u64 >= counts.link_edges_removed,
            "{updates} updates for {} removed edges",
            counts.link_edges_removed
        );
    }

    #[test]
    fn a_rerun_after_an_interrupted_run_retires_the_orphan() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);
        {
            // The edges are gone and the placeholder was left live, as after a crash between the two steps.
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            l.remove_edge_from_live(GUIDE, OTHER, REFERENCES_EDGE_TYPE).unwrap();
            l.remove_edge_from_live(GUIDE, LINK_ONLY, REFERENCES_EDGE_TYPE).unwrap();
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.link_edges_removed, 0);
        assert_eq!(counts.placeholders_retired, 1);

        let l = stack.get_layer("alice").unwrap();
        assert!(!live_placeholder_exists(l, LINK_ONLY));
    }

    #[test]
    fn a_layer_without_cites_leaves_its_placeholders_alone() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        {
            let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            let stack = manager.build_layer_stack().unwrap();
            let l = stack.get_layer("alice").unwrap();
            insert_chunk(l, GUIDE, "See [gone](nope.md).", false);
            insert_link_placeholder(l, LINK_ONLY);
        }

        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let counts = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(counts.placeholders_retired, 0);

        let l = stack.get_layer("alice").unwrap();
        assert!(live_placeholder_exists(l, LINK_ONLY));
    }

    #[test]
    fn dry_run_reports_the_migration_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);

        let counts = {
            let manager = transport::open_existing(dir.path()).unwrap();
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", true).unwrap()
        };
        assert_eq!(counts.link_edges_removed, 2);
        assert_eq!(counts.placeholders_retired, 1);
        assert_eq!(counts.edges_created, 1);

        let manager = transport::open_existing(dir.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let l = stack.get_layer("alice").unwrap();
        assert!(live_reference_edge(l, GUIDE, OTHER));
        assert!(live_reference_edge(l, GUIDE, LINK_ONLY));
        assert!(live_placeholder_exists(l, LINK_ONLY));
        assert!(!reference_node_exists(l, &reference_canonical_id("FOO-1", "alice")));
        assert_eq!(count_reference_edges(l, GUIDE), 2);
    }

    #[test]
    fn the_migration_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        old_link_graph(dir.path(), true);

        {
            let manager = transport::open_existing(dir.path()).unwrap();
            let mut stack = manager.build_layer_stack().unwrap();
            seed_layer(&mut stack, "alice", false).unwrap();
        }
        let manager = transport::open_existing(dir.path()).unwrap();
        let mut stack = manager.build_layer_stack().unwrap();
        let second = seed_layer(&mut stack, "alice", false).unwrap();
        assert_eq!(second.link_edges_removed, 0);
        assert_eq!(second.placeholders_retired, 0);
        assert_eq!(second.edges_created, 0);
        assert_eq!(second.edges_already_linked, 1, "the token edge stays put");
    }
}
