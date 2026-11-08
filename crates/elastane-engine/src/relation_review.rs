//! Operator-facing review verdicts over `RELATES_TO` relation edges that
//! graph enrichment extracts between entities.
//!
//! Unlike entity duplicate review, there is no separate "candidate" edge type
//! for relations — `RELATES_TO` is minted directly during extraction, so
//! review reads and reverts that same edge type rather than a distinct
//! candidate tier:
//!
//! - **Accept** confirms a relation is correct. There is nothing to merge or
//!   promote — the edge already reflects the live state — so accept only
//!   validates the edge exists, and errors if it does not.
//! - **Reject** hard-deletes the specific `(source, relation_type, target)`
//!   `RELATES_TO` edge, leaving any other relation type between the same pair
//!   untouched, and records a `NOT_RELATES_TO` marker edge in the same
//!   direction and relation type so re-extraction does not resurrect it.
//!   Unconditionally successful and idempotent, mirroring
//!   [`crate::entity_review::reject_duplicate`]: an operator can pre-emptively
//!   suppress a relation before it has ever been extracted.
//!
//! `NOT_RELATES_TO` is **not** a symmetric peer edge like `NOT_DUPLICATE`.
//! `RELATES_TO` is directional and typed (`alice OWNS billing` is not the
//! same claim as `billing OWNS alice`), so the marker preserves direction and
//! `relation_type` exactly rather than canonically reordering the pair.

use std::collections::HashMap;

use grafeo::Value;
use serde::Serialize;

use elastane_core::Layer;

use crate::entity_fuzzy::{EDGE_PROP_DETECTED_AT, now_millis};
use crate::provenance_trace::relates_to_edge_exists;
use crate::{Error, LayerStack, Result};

/// Edge type recording an operator's verdict that a specific `(source,
/// relation_type, target)` relation is wrong. Directional, mirroring
/// `RELATES_TO` itself — not canonically reordered like `NOT_DUPLICATE`.
pub const NOT_RELATES_TO_EDGE_TYPE: &str = "NOT_RELATES_TO";

/// One live `RELATES_TO` relation between two entities.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RelatesToEdge {
    pub source_canonical_id: String,
    pub source_name: Option<String>,
    pub relation_type: String,
    pub target_canonical_id: String,
    pub target_name: Option<String>,
}

/// Returns the live `RELATES_TO` relations in `layer_id`, optionally filtered
/// to a single `relation_type`, sorted by `(source, relation_type, target)`
/// for reproducible output and truncated to `limit`.
///
/// This is a direct-DB read off the server's filtered read path, so it
/// applies the `retired_at` filter to both endpoints itself: a relation with
/// a merged/retired endpoint is no longer reviewable and is omitted.
pub fn list_relations(
    stack: &LayerStack,
    layer_id: &str,
    relation_type: Option<&str>,
    limit: usize,
) -> Result<Vec<RelatesToEdge>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    let mut params = HashMap::new();
    let mut gql = "MATCH (s)-[r:RELATES_TO]->(t) WHERE s.retired_at IS NULL AND t.retired_at IS NULL".to_owned();
    if let Some(rt) = relation_type {
        gql.push_str(" AND r.relation_type = $rt");
        params.insert("rt".to_owned(), Value::String(rt.into()));
    }
    gql.push_str(" RETURN s.canonical_id, s.name, r.relation_type, t.canonical_id, t.name");

    let result = layer.execute_query_with_params(&gql, params)?;

    let mut edges: Vec<RelatesToEdge> = result
        .rows()
        .iter()
        .filter_map(|row| {
            let source_canonical_id = string_at(row, 0)?;
            let source_name = string_at(row, 1);
            let relation_type = string_at(row, 2)?;
            let target_canonical_id = string_at(row, 3)?;
            let target_name = string_at(row, 4);
            Some(RelatesToEdge {
                source_canonical_id,
                source_name,
                relation_type,
                target_canonical_id,
                target_name,
            })
        })
        .collect();
    edges.sort_by(|a, b| {
        a.source_canonical_id
            .cmp(&b.source_canonical_id)
            .then_with(|| a.relation_type.cmp(&b.relation_type))
            .then_with(|| a.target_canonical_id.cmp(&b.target_canonical_id))
    });
    edges.truncate(limit);
    Ok(edges)
}

/// Accept verdict: confirms the named relation is correct. There is no merge
/// or promotion to perform — the edge already reflects the live state — so
/// this only validates the edge exists.
pub fn accept_relation(
    stack: &LayerStack,
    layer_id: &str,
    source_cid: &str,
    relation_type: &str,
    target_cid: &str,
) -> Result<()> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    if relates_to_edge_exists(layer, source_cid, relation_type, target_cid)? {
        Ok(())
    } else {
        Err(Error::RelationNotFound {
            source_canonical_id: source_cid.to_owned(),
            relation_type: relation_type.to_owned(),
            target_canonical_id: target_cid.to_owned(),
            layer_id: layer_id.to_owned(),
        })
    }
}

/// Reject verdict: removes the specific `(source_cid, relation_type,
/// target_cid)` `RELATES_TO` edge (leaving any other relation type on the
/// same pair untouched) and records a `NOT_RELATES_TO` marker so re-
/// extraction does not resurrect it. Unconditionally successful and
/// idempotent: works even when no such `RELATES_TO` edge exists yet, so an
/// operator can pre-emptively suppress a relation.
pub fn reject_relation(
    stack: &LayerStack,
    layer_id: &str,
    source_cid: &str,
    relation_type: &str,
    target_cid: &str,
    actor: &str,
) -> Result<()> {
    stack.remove_relation_edge(layer_id, source_cid, relation_type, target_cid, actor)?;

    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;
    if not_relates_to_exists(layer, source_cid, relation_type, target_cid)? {
        return Ok(());
    }

    let mut props = HashMap::with_capacity(2);
    props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
    props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(now_millis()));
    // A pre-emptive rejection may name a source with no live copy. Its marker goes through the named raw rewrite.
    stack.insert_edge_or_rewrite(layer_id, source_cid, target_cid, NOT_RELATES_TO_EDGE_TYPE, props, actor)?;
    Ok(())
}

/// Whether a `NOT_RELATES_TO` marker already records `(source_cid,
/// relation_type, target_cid)` as rejected. The extraction write path
/// consults this to skip re-creating a rejected relation.
pub fn not_relates_to_exists(
    layer: &dyn Layer,
    source_cid: &str,
    relation_type: &str,
    target_cid: &str,
) -> Result<bool> {
    let mut params = HashMap::new();
    params.insert("s".to_owned(), Value::String(source_cid.into()));
    params.insert("t".to_owned(), Value::String(target_cid.into()));
    params.insert("rt".to_owned(), Value::String(relation_type.into()));
    let result = layer.execute_query_with_params(
        "MATCH (s {canonical_id: $s})-[r:NOT_RELATES_TO]->(t {canonical_id: $t}) \
         WHERE r.relation_type = $rt RETURN count(r)",
        params,
    )?;
    Ok(matches!(
        result.rows().first().and_then(|row| row.first()),
        Some(Value::Int64(n)) if *n > 0
    ))
}

fn string_at(row: &[Value], idx: usize) -> Option<String> {
    match row.get(idx) {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use elastane_core::{LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    const LAYER: &str = "team";

    fn build_stack() -> LayerStack {
        // The tests check the verdicts' effect on the graph. They write outside a transaction, and no audit entry is
        // under test.
        let mut stack = LayerStack::with_audit_mode(crate::AuditMode::Unaudited);
        let id = LayerId::new(LAYER).unwrap();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
        stack
    }

    fn layer(stack: &LayerStack) -> &dyn Layer {
        stack.get_layer(LAYER).unwrap()
    }

    fn insert_entity(stack: &LayerStack, cid: &str, name: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        layer(stack).insert_node("Entity", props).unwrap();
    }

    fn link_relates_to(stack: &LayerStack, source_cid: &str, relation_type: &str, target_cid: &str) {
        let mut props = HashMap::new();
        props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
        layer(stack)
            .insert_edge(source_cid, target_cid, "RELATES_TO", props)
            .unwrap();
    }

    #[test]
    fn list_relations_returns_live_relation() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");

        let relations = list_relations(&stack, LAYER, None, 50).unwrap();
        assert_eq!(relations.len(), 1);
        assert_eq!(relations[0].source_canonical_id, "entity:alice");
        assert_eq!(relations[0].relation_type, "owns");
        assert_eq!(relations[0].target_canonical_id, "entity:billing");
        assert_eq!(relations[0].target_name.as_deref(), Some("Billing"));
    }

    #[test]
    fn list_relations_filters_by_relation_type() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");
        link_relates_to(&stack, "entity:alice", "manages", "entity:billing");

        let owns_only = list_relations(&stack, LAYER, Some("owns"), 50).unwrap();
        assert_eq!(owns_only.len(), 1);
        assert_eq!(owns_only[0].relation_type, "owns");
    }

    #[test]
    fn list_relations_omits_a_retired_endpoint() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");

        stack.remove_node(LAYER, "entity:billing", "test").unwrap();

        assert!(list_relations(&stack, LAYER, None, 50).unwrap().is_empty());
    }

    #[test]
    fn accept_relation_errors_when_the_edge_is_missing() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");

        let err = accept_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing").unwrap_err();
        assert!(matches!(err, Error::RelationNotFound { .. }));
    }

    #[test]
    fn accept_relation_succeeds_when_the_edge_exists() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");

        accept_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing").unwrap();
    }

    #[test]
    fn reject_relation_removes_only_the_targeted_relation_type() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");
        link_relates_to(&stack, "entity:alice", "manages", "entity:billing");

        reject_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing", "test").unwrap();

        let remaining = list_relations(&stack, LAYER, None, 50).unwrap();
        assert_eq!(remaining.len(), 1, "sibling relation type must survive");
        assert_eq!(remaining[0].relation_type, "manages");
    }

    #[test]
    fn reject_relation_records_a_suppression_marker() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");
        link_relates_to(&stack, "entity:alice", "owns", "entity:billing");

        reject_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing", "test").unwrap();

        let layer = layer(&stack);
        assert!(not_relates_to_exists(layer, "entity:alice", "owns", "entity:billing").unwrap());
        assert!(!not_relates_to_exists(layer, "entity:alice", "manages", "entity:billing").unwrap());
    }

    #[test]
    fn reject_relation_is_idempotent_and_preemptive() {
        let stack = build_stack();
        insert_entity(&stack, "entity:alice", "Alice");
        insert_entity(&stack, "entity:billing", "Billing");

        // No RELATES_TO edge exists yet; reject still succeeds.
        reject_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing", "test").unwrap();
        reject_relation(&stack, LAYER, "entity:alice", "owns", "entity:billing", "test").unwrap();

        let layer = layer(&stack);
        assert!(not_relates_to_exists(layer, "entity:alice", "owns", "entity:billing").unwrap());
    }
}
