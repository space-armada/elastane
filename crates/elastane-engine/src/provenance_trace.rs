//! Operator-facing provenance trace: walks a fact, entity, or relation back
//! to the source chunk(s) it was derived from.
//!
//! A chunk carries its own page/section coordinates as ordinary properties
//! (`source_document::chunk_metadata` in `elastane-cli`) — there is no
//! separate page or section node — so "chunk -> section -> page" is a single
//! `DERIVED_FROM` hop plus reading the target chunk's existing properties.
//!
//! Unlike [`crate::provenance`] and [`crate::graph_traversal`], these queries
//! deliberately do **not** apply the `retired_at IS NULL` filter: a fact or
//! its source chunk may have since been soft-retired (orphan-pruned, or
//! drifted at the source), and an operator tracing provenance specifically
//! needs to see that state rather than have it silently hidden. This matches
//! the retired-inclusive read [`crate::lineage::read_existing_supersedes_targets`]
//! (informally — that function is private) uses: a plain `MATCH` with no
//! `WHERE retired_at` clause naturally includes retired nodes, since the
//! filter is never automatic on a direct GQL query.
//!
//! Relations are not reified nodes: `(Entity) -[RELATES_TO
//! {relation_type}]-> (Entity)` carries no back-reference to the fact(s) that
//! asserted it. [`trace_relation`] surfaces the facts that `MENTIONS` both
//! endpoints as **candidates** — the best available signal, not a claim of
//! exact attribution.

use std::collections::HashMap;

use grafeo::Value;
use serde::Serialize;

use crate::{Error, LayerStack, Result};

/// A chunk's source coordinates: enough to identify the page and section it
/// came from. Optional fields are `None` exactly when the chunk never carried
/// that property (see `source_document::chunk_metadata` in `elastane-cli`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChunkCoordinate {
    pub canonical_id: String,
    pub retired_at: Option<i64>,
    pub source_system: Option<String>,
    pub source_collection: Option<String>,
    pub source_directory: Option<String>,
    pub source_file: Option<String>,
    pub source_page_id: Option<String>,
    pub source_url: Option<String>,
    pub title: Option<String>,
    pub section_anchor: Option<String>,
    pub heading_path: Option<String>,
}

/// A fact's provenance: the source chunk(s) it was `DERIVED_FROM`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FactProvenance {
    pub fact_canonical_id: String,
    pub retired_at: Option<i64>,
    pub body: Option<String>,
    pub chunks: Vec<ChunkCoordinate>,
}

/// An entity's provenance: the fact(s) that `MENTIONS` it, each expanded to
/// its own source chunk(s).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntityProvenance {
    pub entity_canonical_id: String,
    pub retired_at: Option<i64>,
    pub name: Option<String>,
    pub entity_type: Option<String>,
    pub facts: Vec<FactProvenance>,
}

/// A relation's provenance: whether the named `RELATES_TO` edge currently
/// exists, plus the candidate fact(s) that mention both endpoints.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RelationProvenance {
    pub source_canonical_id: String,
    pub target_canonical_id: String,
    pub relation_type: String,
    pub edge_found: bool,
    pub candidate_facts: Vec<FactProvenance>,
}

/// Traces `fact_cid` back to its `DERIVED_FROM` source chunk(s). Returns
/// `Ok(None)` when no node with that canonical ID exists at all — live or
/// retired.
pub fn trace_fact(stack: &LayerStack, layer_id: &str, fact_cid: &str) -> Result<Option<FactProvenance>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let Some((retired_at, props)) = fetch_node_any(layer, fact_cid)? else {
        return Ok(None);
    };
    let chunks = fetch_chunks_derived_from(layer, fact_cid)?;
    Ok(Some(FactProvenance {
        fact_canonical_id: fact_cid.to_owned(),
        retired_at,
        body: string_prop(&props, "body"),
        chunks,
    }))
}

/// Traces `entity_cid` back to every fact that mentions it, each expanded via
/// [`trace_fact`]. Returns `Ok(None)` when no node with that canonical ID
/// exists at all — live or retired.
pub fn trace_entity(stack: &LayerStack, layer_id: &str, entity_cid: &str) -> Result<Option<EntityProvenance>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    let Some((retired_at, props)) = fetch_node_any(layer, entity_cid)? else {
        return Ok(None);
    };
    let mut facts = Vec::new();
    for fact_cid in fetch_facts_mentioning(layer, entity_cid)? {
        if let Some(fact) = trace_fact(stack, layer_id, &fact_cid)? {
            facts.push(fact);
        }
    }
    Ok(Some(EntityProvenance {
        entity_canonical_id: entity_cid.to_owned(),
        retired_at,
        name: string_prop(&props, "name"),
        entity_type: string_prop(&props, "entity_type"),
        facts,
    }))
}

/// Traces the `RELATES_TO` relation named by `(source_cid, relation_type,
/// target_cid)` back to its candidate source fact(s). Returns `Ok(None)` when
/// either endpoint canonical ID does not exist at all — live or retired.
pub fn trace_relation(
    stack: &LayerStack,
    layer_id: &str,
    source_cid: &str,
    relation_type: &str,
    target_cid: &str,
) -> Result<Option<RelationProvenance>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    if fetch_node_any(layer, source_cid)?.is_none() || fetch_node_any(layer, target_cid)?.is_none() {
        return Ok(None);
    }

    let edge_found = relates_to_edge_exists(layer, source_cid, relation_type, target_cid)?;

    let mut candidate_facts = Vec::new();
    for fact_cid in fetch_facts_mentioning_both(layer, source_cid, target_cid)? {
        if let Some(fact) = trace_fact(stack, layer_id, &fact_cid)? {
            candidate_facts.push(fact);
        }
    }

    Ok(Some(RelationProvenance {
        source_canonical_id: source_cid.to_owned(),
        target_canonical_id: target_cid.to_owned(),
        relation_type: relation_type.to_owned(),
        edge_found,
        candidate_facts,
    }))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// A node's `retired_at` and full property map.
type NodeRow = (Option<i64>, HashMap<String, Value>);

/// Fetches a node's `retired_at` and full property map regardless of retired
/// state. `None` means the canonical ID has no node at all.
fn fetch_node_any(layer: &dyn elastane_core::Layer, cid: &str) -> Result<Option<NodeRow>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer.execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN properties(n)", params)?;
    let Some(row) = result.rows().first() else {
        return Ok(None);
    };
    let props = property_map(row.first());
    let retired_at = int_prop(&props, "retired_at");
    Ok(Some((retired_at, props)))
}

/// Every chunk `fact_cid` is `DERIVED_FROM`, regardless of retired state on
/// either endpoint, sorted by `canonical_id` for determinism.
fn fetch_chunks_derived_from(layer: &dyn elastane_core::Layer, fact_cid: &str) -> Result<Vec<ChunkCoordinate>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(fact_cid.into()));
    let result = layer.execute_query_with_params(
        "MATCH (f {canonical_id: $cid})-[:DERIVED_FROM]->(c) RETURN c.canonical_id, properties(c)",
        params,
    )?;

    let mut out = Vec::new();
    for row in result.rows() {
        let Some(Value::String(cid)) = row.first() else {
            continue;
        };
        let props = property_map(row.get(1));
        out.push(ChunkCoordinate {
            canonical_id: cid.to_string(),
            retired_at: int_prop(&props, "retired_at"),
            source_system: string_prop(&props, "source_system"),
            source_collection: string_prop(&props, "source_collection"),
            source_directory: string_prop(&props, "source_directory"),
            source_file: string_prop(&props, "source_file"),
            source_page_id: string_prop(&props, "source_page_id"),
            source_url: string_prop(&props, "source_url"),
            title: string_prop(&props, "title"),
            section_anchor: string_prop(&props, "section_anchor"),
            heading_path: string_prop(&props, "heading_path"),
        });
    }
    out.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
    Ok(out)
}

/// Every fact with a `MENTIONS` edge to `entity_cid`, regardless of retired
/// state on either endpoint, sorted and de-duplicated.
fn fetch_facts_mentioning(layer: &dyn elastane_core::Layer, entity_cid: &str) -> Result<Vec<String>> {
    let mut params = HashMap::new();
    params.insert("e".to_owned(), Value::String(entity_cid.into()));
    let result = layer.execute_query_with_params(
        "MATCH (f)-[:MENTIONS]->(e {canonical_id: $e}) RETURN f.canonical_id",
        params,
    )?;
    Ok(collect_first_string_column(&result))
}

/// Every fact with a `MENTIONS` edge to *both* `a` and `b`, regardless of
/// retired state on any endpoint, sorted and de-duplicated.
fn fetch_facts_mentioning_both(layer: &dyn elastane_core::Layer, a: &str, b: &str) -> Result<Vec<String>> {
    let mut params = HashMap::new();
    params.insert("a".to_owned(), Value::String(a.into()));
    params.insert("b".to_owned(), Value::String(b.into()));
    let result = layer.execute_query_with_params(
        "MATCH (f)-[:MENTIONS]->(x {canonical_id: $a}), (f)-[:MENTIONS]->(y {canonical_id: $b}) \
         RETURN f.canonical_id",
        params,
    )?;
    Ok(collect_first_string_column(&result))
}

/// Whether a `(source)-[:RELATES_TO {relation_type}]->(target)` edge exists,
/// regardless of retired state on either endpoint.
///
/// `pub(crate)` so [`crate::relation_review::accept_relation`] can reuse this
/// exact query rather than duplicating it.
pub(crate) fn relates_to_edge_exists(
    layer: &dyn elastane_core::Layer,
    source_cid: &str,
    relation_type: &str,
    target_cid: &str,
) -> Result<bool> {
    let mut params = HashMap::new();
    params.insert("s".to_owned(), Value::String(source_cid.into()));
    params.insert("t".to_owned(), Value::String(target_cid.into()));
    params.insert("rt".to_owned(), Value::String(relation_type.into()));
    let result = layer.execute_query_with_params(
        "MATCH (a {canonical_id: $s})-[r:RELATES_TO]->(b {canonical_id: $t}) \
         WHERE r.relation_type = $rt RETURN a.canonical_id",
        params,
    )?;
    Ok(!result.is_empty())
}

fn collect_first_string_column(result: &grafeo::QueryResult) -> Vec<String> {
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
    out
}

fn property_map(value: Option<&Value>) -> HashMap<String, Value> {
    let mut props = HashMap::new();
    if let Some(Value::Map(map)) = value {
        for (key, value) in map.as_ref() {
            props.insert(key.to_string(), value.clone());
        }
    }
    props
}

fn string_prop(props: &HashMap<String, Value>, key: &str) -> Option<String> {
    match props.get(key) {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

fn int_prop(props: &HashMap<String, Value>, key: &str) -> Option<i64> {
    match props.get(key) {
        Some(Value::Int64(i)) => Some(*i),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use elastane_core::{Layer, LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    const LAYER: &str = "team";

    fn build_stack() -> LayerStack {
        // The trace is a read path. The tests build fixtures and retire nodes outside a transaction, and no audit
        // entry is under test.
        let mut stack = LayerStack::with_audit_mode(crate::AuditMode::Unaudited);
        let id = LayerId::new(LAYER).unwrap();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
        stack
    }

    fn layer(stack: &LayerStack) -> &dyn Layer {
        stack.get_layer(LAYER).unwrap()
    }

    fn insert_memory(stack: &LayerStack, cid: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer(stack).insert_node("Memory", props).unwrap();
    }

    fn insert_chunk(stack: &LayerStack, cid: &str, source_file: &str, section_anchor: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("source_system".to_owned(), Value::String("markdown".into()));
        props.insert("source_directory".to_owned(), Value::String("docs".into()));
        props.insert("source_file".to_owned(), Value::String(source_file.into()));
        props.insert("section_anchor".to_owned(), Value::String(section_anchor.into()));
        layer(stack).insert_node("Memory", props).unwrap();
    }

    fn insert_entity(stack: &LayerStack, cid: &str, name: &str, entity_type: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        props.insert("entity_type".to_owned(), Value::String(entity_type.into()));
        layer(stack).insert_node("Entity", props).unwrap();
    }

    fn link_derived_from(stack: &LayerStack, fact_cid: &str, chunk_cid: &str) {
        layer(stack)
            .insert_edge(fact_cid, chunk_cid, "DERIVED_FROM", HashMap::new())
            .unwrap();
    }

    fn link_mentions(stack: &LayerStack, fact_cid: &str, entity_cid: &str) {
        layer(stack)
            .insert_edge(fact_cid, entity_cid, "MENTIONS", HashMap::new())
            .unwrap();
    }

    fn link_relates_to(stack: &LayerStack, source_cid: &str, relation_type: &str, target_cid: &str) {
        let mut props = HashMap::new();
        props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
        layer(stack)
            .insert_edge(source_cid, target_cid, "RELATES_TO", props)
            .unwrap();
    }

    #[test]
    fn trace_fact_returns_none_for_unknown_canonical_id() {
        let stack = build_stack();
        assert!(trace_fact(&stack, LAYER, "fact:ghost").unwrap().is_none());
    }

    #[test]
    fn trace_fact_reports_source_chunk_coordinates() {
        let stack = build_stack();
        insert_memory(&stack, "fact:a", "alice owns billing");
        insert_chunk(&stack, "ingest:doc:docs:guide.md:setup", "guide.md", "setup");
        link_derived_from(&stack, "fact:a", "ingest:doc:docs:guide.md:setup");

        let trace = trace_fact(&stack, LAYER, "fact:a").unwrap().unwrap();
        assert_eq!(trace.fact_canonical_id, "fact:a");
        assert_eq!(trace.retired_at, None);
        assert_eq!(trace.body.as_deref(), Some("alice owns billing"));
        assert_eq!(trace.chunks.len(), 1);
        let chunk = &trace.chunks[0];
        assert_eq!(chunk.canonical_id, "ingest:doc:docs:guide.md:setup");
        assert_eq!(chunk.source_file.as_deref(), Some("guide.md"));
        assert_eq!(chunk.section_anchor.as_deref(), Some("setup"));
        assert_eq!(chunk.retired_at, None);
    }

    #[test]
    fn trace_fact_still_reports_a_retired_chunk() {
        let stack = build_stack();
        insert_memory(&stack, "fact:a", "alice owns billing");
        insert_chunk(&stack, "ingest:doc:docs:guide.md:setup", "guide.md", "setup");
        link_derived_from(&stack, "fact:a", "ingest:doc:docs:guide.md:setup");

        stack
            .remove_node(LAYER, "ingest:doc:docs:guide.md:setup", "test")
            .unwrap();

        let trace = trace_fact(&stack, LAYER, "fact:a").unwrap().unwrap();
        assert_eq!(trace.chunks.len(), 1, "retired chunk is still traced, not hidden");
        assert!(trace.chunks[0].retired_at.is_some());
    }

    #[test]
    fn trace_fact_still_reports_when_the_fact_itself_is_retired() {
        let stack = build_stack();
        insert_memory(&stack, "fact:a", "alice owns billing");
        insert_chunk(&stack, "ingest:doc:docs:guide.md:setup", "guide.md", "setup");
        link_derived_from(&stack, "fact:a", "ingest:doc:docs:guide.md:setup");

        stack.remove_node(LAYER, "fact:a", "test").unwrap();

        let trace = trace_fact(&stack, LAYER, "fact:a").unwrap().unwrap();
        assert!(trace.retired_at.is_some());
        assert_eq!(trace.chunks.len(), 1);
    }

    #[test]
    fn trace_entity_returns_none_for_unknown_canonical_id() {
        let stack = build_stack();
        assert!(trace_entity(&stack, LAYER, "entity:ghost").unwrap().is_none());
    }

    #[test]
    fn trace_entity_aggregates_mentioning_facts_and_their_chunks() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice", "Person");
        insert_memory(&stack, "fact:a", "alice owns billing");
        insert_memory(&stack, "fact:b", "alice manages payroll");
        insert_chunk(&stack, "ingest:doc:docs:a.md:root", "a.md", "root");
        insert_chunk(&stack, "ingest:doc:docs:b.md:root", "b.md", "root");
        link_mentions(&stack, "fact:a", "entity:alice");
        link_mentions(&stack, "fact:b", "entity:alice");
        link_derived_from(&stack, "fact:a", "ingest:doc:docs:a.md:root");
        link_derived_from(&stack, "fact:b", "ingest:doc:docs:b.md:root");

        let trace = trace_entity(&stack, LAYER, "entity:alice").unwrap().unwrap();
        assert_eq!(trace.name.as_deref(), Some("Alice"));
        assert_eq!(trace.entity_type.as_deref(), Some("Person"));
        assert_eq!(trace.facts.len(), 2);
        let fact_cids: Vec<&str> = trace.facts.iter().map(|f| f.fact_canonical_id.as_str()).collect();
        assert!(fact_cids.contains(&"fact:a"));
        assert!(fact_cids.contains(&"fact:b"));
        for fact in &trace.facts {
            assert_eq!(fact.chunks.len(), 1, "each fact's own chunk trace is nested");
        }
    }

    #[test]
    fn trace_relation_returns_none_when_an_endpoint_is_unknown() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice", "Person");
        assert!(
            trace_relation(&stack, LAYER, "entity:alice", "owns", "entity:ghost")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn trace_relation_reports_edge_found_and_candidate_facts() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice", "Person");
        insert_entity(&stack, "entity:billing", "Billing", "System");
        insert_memory(&stack, "fact:a", "alice owns billing");
        link_mentions(&stack, "fact:a", "entity:alice");
        link_mentions(&stack, "fact:a", "entity:billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");

        let trace = trace_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing")
            .unwrap()
            .unwrap();
        assert!(trace.edge_found);
        assert_eq!(trace.candidate_facts.len(), 1);
        assert_eq!(trace.candidate_facts[0].fact_canonical_id, "fact:a");
    }

    #[test]
    fn trace_relation_reports_edge_not_found_but_still_lists_candidates() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice", "Person");
        insert_entity(&stack, "entity:billing", "Billing", "System");
        insert_memory(&stack, "fact:a", "alice owns billing");
        link_mentions(&stack, "fact:a", "entity:alice");
        link_mentions(&stack, "fact:a", "entity:billing");
        // No RELATES_TO edge minted, e.g. a rejected/removed relation.

        let trace = trace_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing")
            .unwrap()
            .unwrap();
        assert!(!trace.edge_found);
        assert_eq!(
            trace.candidate_facts.len(),
            1,
            "candidates are reported independent of edge_found"
        );
    }
}
