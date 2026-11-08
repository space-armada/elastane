//! Per-chunk provenance from an extracted fact to the source chunk it was
//! derived from: the `DERIVED_FROM` peer edge.
//!
//! Extraction turns a source document chunk into sibling content-identified
//! fact `Memory` nodes (the dedup/reinforcement model). This module records the
//! per-chunk provenance that ties each fact back to the chunk it came from:
//!
//! ```text
//! (fact Memory) -[DERIVED_FROM]-> (source chunk Memory)
//! ```
//!
//! Both endpoints are *live* nodes, so this is a **peer edge**, not a lineage
//! edge: direction follows content → referent (the fact carries the reference;
//! the chunk is the referent), and it does **not** inherit the free
//! retired-filter inertness lineage edges (which point at soft-marked targets)
//! enjoy. It is inert to default search/ranking/consensus by the peer-edge
//! mechanism instead — those paths are `Memory`-label scoped and never traverse
//! arbitrary edges, so an edge between two `Memory` nodes is dormant until an
//! explicit edge-walking consumer reads it.
//!
//! This is distinct from the run-level `(memory) -[PRODUCED_BY]-> (IngestionRun)`
//! provenance, which is retained for run attribution; `DERIVED_FROM` adds the
//! per-chunk granularity that re-enrichment edge-diffing and orphan-prune
//! retirement need. The edge carries no properties — the provenance *is* the
//! edge's existence and its endpoints.
//!
//! `DERIVED_FROM` is a fixed code-minted label (never LLM-supplied), so it is
//! safe to interpolate into the unparameterized edge-label position of
//! `insert_edge`, matching the `MENTIONS` / `RELATES_TO` / `PRODUCED_BY`
//! precedents.
//!
//! The mint helper writes the edge through [`crate::LayerStack::insert_edge`], so a
//! new edge records a `ChangeAction::Update` on the fact node. A sync target
//! learns of the edge only when the fact is exported again. Re-enrichment diffs
//! these edges every run, and an edge that already exists records nothing.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::Layer;

use crate::{Error, LayerStack, Result};

/// Edge type linking an extracted fact to the source chunk it was derived
/// from. A content → referent peer edge (`(fact) -[DERIVED_FROM]-> (chunk)`),
/// both endpoints live `Memory` nodes.
pub const DERIVED_FROM_EDGE_TYPE: &str = "DERIVED_FROM";

/// Links `fact_cid` to the source chunk `chunk_cid` with a single
/// `(fact) -[DERIVED_FROM]-> (chunk)` edge, returning whether a new edge was
/// written.
///
/// Idempotent: when the fact already carries a `DERIVED_FROM` edge to the same
/// chunk the call is a no-op and returns `Ok(false)`; a freshly written edge
/// returns `Ok(true)`. Both endpoints must already exist in the layer.
///
/// A new edge records a node update on the fact, since a sync target learns of the
/// edge only when the fact is exported again. An edge that already exists records
/// nothing.
pub fn link_derived_from(
    stack: &LayerStack,
    layer_id: &str,
    fact_cid: &str,
    chunk_cid: &str,
    actor: &str,
) -> Result<bool> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let existing = read_string_column(
        layer,
        "MATCH (f {canonical_id: $cid})-[:DERIVED_FROM]->(c) RETURN c.canonical_id",
        fact_cid,
    )?;
    if existing.iter().any(|c| c == chunk_cid) {
        return Ok(false);
    }
    stack.insert_edge(
        layer_id,
        fact_cid,
        chunk_cid,
        DERIVED_FROM_EDGE_TYPE,
        HashMap::new(),
        actor,
    )?;
    Ok(true)
}

/// Removes the `(fact) -[DERIVED_FROM]-> (chunk)` edge between `fact_cid` and
/// `chunk_cid`, returning whether an edge was actually removed.
///
/// The inverse of [`link_derived_from`], used by re-enrichment to drop a now-false
/// anchor when a chunk's changed text no longer produces a fact it once did. Only
/// the edge is removed — both nodes are left untouched; a fact left with no live
/// anchor is retired separately through the operator-controlled orphan prune,
/// never here.
///
/// Idempotent: removing an absent edge is a no-op returning `Ok(false)`; a removed
/// edge returns `Ok(true)`. A removed edge records a node update on the fact, so a
/// sync target that holds the fact learns the edge is gone. An absent edge records
/// nothing. A retired fact has no live copy to record, so its edge is removed
/// without an entry.
pub fn unlink_derived_from(
    stack: &LayerStack,
    layer_id: &str,
    fact_cid: &str,
    chunk_cid: &str,
    actor: &str,
) -> Result<bool> {
    let removed = stack.remove_edge_or_rewrite(layer_id, fact_cid, chunk_cid, DERIVED_FROM_EDGE_TYPE, actor)?;
    Ok(removed > 0)
}

/// Returns the canonical IDs of every fact anchored to `chunk_cid` — the facts
/// `f` with `(f) -[DERIVED_FROM]-> (chunk_cid)`.
///
/// This is the "old anchor set" a re-enrichment diff reads before re-extracting
/// a chunk's new text. Output is sorted and de-duplicated for determinism.
pub fn facts_derived_from(layer: &dyn Layer, chunk_cid: &str) -> Result<Vec<String>> {
    read_string_column(
        layer,
        "MATCH (f)-[:DERIVED_FROM]->(c {canonical_id: $cid}) RETURN f.canonical_id",
        chunk_cid,
    )
}

/// Returns the canonical IDs of every source chunk `fact_cid` is anchored to —
/// the chunks `c` with `(fact_cid) -[DERIVED_FROM]-> (c)`.
///
/// A fact left with an empty anchor set has no live source and becomes an
/// orphan-prune candidate. Output is sorted and de-duplicated for determinism.
pub fn source_chunks_of_fact(layer: &dyn Layer, fact_cid: &str) -> Result<Vec<String>> {
    read_string_column(
        layer,
        "MATCH (f {canonical_id: $cid})-[:DERIVED_FROM]->(c) RETURN c.canonical_id",
        fact_cid,
    )
}

/// Runs a single-`$cid`-parameter query and collects the first column's string
/// values, sorted and de-duplicated. Both endpoints of a `DERIVED_FROM` edge
/// are live, so the default `retired_at IS NULL` semantics of a plain `MATCH`
/// are correct here — no retired-filter bypass is wanted.
fn read_string_column(layer: &dyn Layer, gql: &str, cid: &str) -> Result<Vec<String>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer.execute_query_with_params(gql, params)?;
    let mut out: Vec<String> = result
        .rows()
        .iter()
        .filter_map(|row| match row.first() {
            Some(Value::String(s)) => Some(s.to_string()),
            _ => None,
        })
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::path::Path;

    use elastane_core::{TierHierarchy, TierName};

    use crate::DatabaseManager;

    fn test_hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("shared").unwrap(), TierName::new("user").unwrap()]).unwrap()
    }

    /// Initializes a temp DB and registers a single user-tier layer.
    fn init_layer(dir: &Path, layer_name: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, test_hierarchy()).unwrap();
        let id = elastane_core::LayerId::new(layer_name).unwrap();
        manager
            .create_layer(&id, layer_name, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    /// Inserts a `Memory` node carrying `canonical_id` and a `body` string.
    fn insert_memory(layer: &dyn Layer, canonical_id: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    /// Returns every outgoing edge from `canonical_id` as
    /// `(edge_type, target_canonical_id)`.
    fn outgoing_edges(layer: &dyn Layer, canonical_id: &str) -> Vec<(String, String)> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid})-[r]->(t) RETURN type(r), t.canonical_id",
                params,
            )
            .unwrap();
        let mut out = Vec::new();
        for row in result.rows() {
            let edge_type = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            let target = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            out.push((edge_type, target));
        }
        out
    }

    fn build_stack(dir: &Path) -> crate::LayerStack {
        DatabaseManager::open_with_registry(dir, test_hierarchy())
            .unwrap()
            .build_layer_stack()
            .unwrap()
    }

    /// Runs `body` in one write transaction on the `alice` layer and commits it.
    fn write<T>(stack: &mut crate::LayerStack, body: impl FnOnce(&crate::LayerStack) -> T) -> T {
        let transaction = stack.begin_write("alice").unwrap();
        let out = body(&transaction);
        transaction.finish().unwrap();
        out
    }

    #[test]
    fn link_derived_from_creates_edge_in_content_to_referent_direction() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        let fact = "fact:alice:abcd";
        let chunk = "ingest:doc:docs:guide.md:setup";
        let minted = write(&mut stack, |tx| {
            insert_memory(tx.get_layer("alice").unwrap(), fact, "alice owns billing");
            insert_memory(tx.get_layer("alice").unwrap(), chunk, "Billing is owned by Alice.");
            link_derived_from(tx, "alice", fact, chunk, "test").unwrap()
        });
        let layer = stack.get_layer("alice").unwrap();
        assert!(minted, "first mint should write a new edge");

        // The edge points fact -> chunk, not the reverse.
        let from_fact: Vec<_> = outgoing_edges(layer, fact)
            .into_iter()
            .filter(|(t, _)| t == DERIVED_FROM_EDGE_TYPE)
            .collect();
        assert_eq!(from_fact, vec![(DERIVED_FROM_EDGE_TYPE.to_owned(), chunk.to_owned())]);

        let from_chunk: Vec<_> = outgoing_edges(layer, chunk)
            .into_iter()
            .filter(|(t, _)| t == DERIVED_FROM_EDGE_TYPE)
            .collect();
        assert!(from_chunk.is_empty(), "chunk must not carry an outgoing DERIVED_FROM");
    }

    /// Catches a link that leaves no entry, so a sync target never learns of the anchor. Only a new edge may record, and
    /// a retired fact has no live copy to carry an entry, so removing its anchor records nothing. It cannot show how a
    /// target treats the update.
    #[test]
    fn a_new_link_records_an_update_on_the_fact_and_a_retired_fact_records_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());
        let (live, retired, chunk) = ("fact:live", "fact:retired", "ingest:doc:docs:guide.md:setup");
        write(&mut stack, |tx| {
            let layer = tx.get_layer("alice").unwrap();
            for cid in [live, retired, chunk] {
                insert_memory(layer, cid, "body");
            }
            layer
                .insert_edge(retired, chunk, DERIVED_FROM_EDGE_TYPE, HashMap::new())
                .unwrap();
            layer.remove_node(retired).unwrap();
        });

        write(&mut stack, |tx| {
            assert!(link_derived_from(tx, "alice", live, chunk, "linker").unwrap());
            assert!(!link_derived_from(tx, "alice", live, chunk, "linker").unwrap());
            assert!(unlink_derived_from(tx, "alice", retired, chunk, "linker").unwrap());
        });

        let timeline = stack.existing_timeline().unwrap().expect("the link recorded an entry");
        let entries = timeline.query_entity(live).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].action, elastane_timeline::ChangeAction::Update);
        assert_eq!(entries[0].actor, "linker");
        assert!(timeline.query_entity(retired).unwrap().is_empty());
    }

    #[test]
    fn link_derived_from_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        let fact = "fact:alice:abcd";
        let chunk = "ingest:doc:docs:guide.md:setup";
        write(&mut stack, |tx| {
            insert_memory(tx.get_layer("alice").unwrap(), fact, "x");
            insert_memory(tx.get_layer("alice").unwrap(), chunk, "y");
            assert!(link_derived_from(tx, "alice", fact, chunk, "test").unwrap());
            assert!(
                !link_derived_from(tx, "alice", fact, chunk, "test").unwrap(),
                "re-mint of the same pair must be a no-op"
            );
        });
        let layer = stack.get_layer("alice").unwrap();

        let count = outgoing_edges(layer, fact)
            .into_iter()
            .filter(|(t, target)| t == DERIVED_FROM_EDGE_TYPE && target == chunk)
            .count();
        assert_eq!(count, 1, "no duplicate edge after re-mint");
    }

    #[test]
    fn unlink_derived_from_removes_only_the_named_edge() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        let fact = "fact:alice:abcd";
        let chunk_1 = "ingest:doc:docs:a.md:setup";
        let chunk_2 = "ingest:doc:docs:b.md:setup";
        let (first, second) = write(&mut stack, |tx| {
            insert_memory(tx.get_layer("alice").unwrap(), fact, "alice owns billing");
            insert_memory(tx.get_layer("alice").unwrap(), chunk_1, "Billing is owned by Alice.");
            insert_memory(tx.get_layer("alice").unwrap(), chunk_2, "Alice owns billing.");
            link_derived_from(tx, "alice", fact, chunk_1, "test").unwrap();
            link_derived_from(tx, "alice", fact, chunk_2, "test").unwrap();
            (
                unlink_derived_from(tx, "alice", fact, chunk_1, "test").unwrap(),
                unlink_derived_from(tx, "alice", fact, chunk_1, "test").unwrap(),
            )
        });
        let layer = stack.get_layer("alice").unwrap();

        // Removing one anchor leaves the other anchor and both nodes intact.
        assert!(first, "edge was present");
        assert_eq!(source_chunks_of_fact(layer, fact).unwrap(), vec![chunk_2.to_owned()]);
        assert!(
            layer.node_by_canonical_id(fact).unwrap().is_some(),
            "fact node untouched"
        );
        assert!(
            layer.node_by_canonical_id(chunk_1).unwrap().is_some(),
            "chunk node untouched"
        );

        // Removing an already-absent edge is a no-op.
        assert!(!second, "re-removal of an absent edge is a no-op");
    }

    #[test]
    fn facts_derived_from_returns_all_anchored_facts() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        let chunk = "ingest:doc:docs:guide.md:setup";
        let fact_a = "fact:alice:aaaa";
        let fact_b = "fact:alice:bbbb";
        let unrelated = "fact:alice:cccc";
        let other_chunk = "ingest:doc:docs:guide.md:other";
        write(&mut stack, |tx| {
            let layer = tx.get_layer("alice").unwrap();
            insert_memory(layer, chunk, "c");
            insert_memory(layer, fact_a, "a");
            insert_memory(layer, fact_b, "b");
            insert_memory(layer, unrelated, "u");
            insert_memory(layer, other_chunk, "o");

            link_derived_from(tx, "alice", fact_a, chunk, "test").unwrap();
            link_derived_from(tx, "alice", fact_b, chunk, "test").unwrap();
            // Unrelated fact anchored elsewhere must not appear for `chunk`.
            link_derived_from(tx, "alice", unrelated, other_chunk, "test").unwrap();
        });
        let layer = stack.get_layer("alice").unwrap();

        let anchored = facts_derived_from(layer, chunk).unwrap();
        assert_eq!(anchored, vec![fact_a.to_owned(), fact_b.to_owned()]);
    }

    #[test]
    fn source_chunks_of_fact_returns_all_anchors() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        // The same claim asserted by two source chunks (multi-source
        // reinforcement): one fact, two anchors.
        let fact = "fact:alice:abcd";
        let chunk_1 = "ingest:doc:docs:a.md:setup";
        let chunk_2 = "ingest:doc:docs:b.md:setup";
        write(&mut stack, |tx| {
            let layer = tx.get_layer("alice").unwrap();
            insert_memory(layer, fact, "alice owns billing");
            insert_memory(layer, chunk_1, "Billing is owned by Alice.");
            insert_memory(layer, chunk_2, "Alice owns billing.");

            link_derived_from(tx, "alice", fact, chunk_1, "test").unwrap();
            link_derived_from(tx, "alice", fact, chunk_2, "test").unwrap();
        });
        let layer = stack.get_layer("alice").unwrap();

        let anchors = source_chunks_of_fact(layer, fact).unwrap();
        assert_eq!(anchors, vec![chunk_1.to_owned(), chunk_2.to_owned()]);
    }

    #[test]
    fn default_search_is_unaffected_by_derived_from_edge() {
        let dir = tempfile::tempdir().unwrap();
        init_layer(dir.path(), "alice");
        let mut stack = build_stack(dir.path());

        let fact_a = "fact:alice:aaaa";
        let fact_b = "fact:alice:bbbb";
        write(&mut stack, |tx| {
            let layer = tx.get_layer("alice").unwrap();
            insert_memory(layer, fact_a, "billing ownership belongs to alice");
            insert_memory(layer, fact_b, "billing ownership belongs to alice");
        });
        let layer = stack.get_layer("alice").unwrap();
        layer.create_text_index("Memory", "body").unwrap();

        // Compare result *membership*, not order: the two facts share identical
        // body text, so their BM25 scores tie and the tie-break order is not
        // meaningful. Inertness is "the edge adds or removes no result".
        let search_ids = |layer: &dyn Layer| -> Vec<Option<String>> {
            let mut ids: Vec<_> = layer
                .text_search("Memory", "body", "billing ownership", 10)
                .unwrap()
                .into_iter()
                .map(|h| h.canonical_id)
                .collect();
            ids.sort();
            ids
        };

        let before_ids = search_ids(layer);

        // A DERIVED_FROM edge between two Memory nodes must not change the
        // default (label-scoped, non-edge-traversing) search result set.
        write(&mut stack, |tx| {
            link_derived_from(tx, "alice", fact_a, fact_b, "test").unwrap();
        });
        let layer = stack.get_layer("alice").unwrap();

        let after_ids = search_ids(layer);

        assert_eq!(before_ids, after_ids, "default search must be inert to the peer edge");
    }
}
