use std::collections::HashMap;

use elastane_core::{
    ImportMetadata, ImportResult, Layer, SYNC_EDGES_COMPLETE, Subgraph, SubgraphEdge, SyncEdgeCompletion,
    SyncProvenanceFilter,
};
use grafeo::Value;

use crate::{Error, Result};

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidSyncCursor { reason: reason.into() }
}

fn stamp(subgraph: &Subgraph) -> Option<i64> {
    match subgraph.properties.get("inserted_at") {
        Some(Value::Int64(value)) => Some(*value),
        _ => None,
    }
}

fn pin(alias: &str, name: &str, at: Option<i64>, params: &mut HashMap<String, Value>) -> String {
    match at {
        Some(at) => {
            params.insert(name.into(), Value::Int64(at));
            format!("{alias}.inserted_at = ${name}")
        }
        None => format!("{alias}.inserted_at IS NULL"),
    }
}

fn map(value: &Value) -> HashMap<String, Value> {
    match value {
        Value::Map(values) => values
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect(),
        _ => HashMap::new(),
    }
}

/// Inserts one pinned edge idempotently. Returns whether an edge was written.
fn insert_pinned_edge(
    layer: &dyn Layer,
    from: &str,
    from_at: Option<i64>,
    to: &str,
    to_at: Option<i64>,
    edge: &SubgraphEdge,
) -> Result<bool> {
    let mut params = HashMap::from([
        ("from".into(), Value::String(from.into())),
        ("to".into(), Value::String(to.into())),
    ]);
    let from_pin = pin("a", "from_at", from_at, &mut params);
    let to_pin = pin("b", "to_at", to_at, &mut params);
    let ends = format!(
        "(a {{canonical_id: $from}}), (b {{canonical_id: $to}}) WHERE a.retired_at IS NULL AND b.retired_at IS NULL AND {from_pin} AND {to_pin}"
    );
    let rows = layer.execute_query_with_params(&format!("MATCH {ends} RETURN a.canonical_id"), params.clone())?;
    if rows.rows().len() != 1 {
        return Err(invalid(format!(
            "sync edge endpoints changed or are ambiguous: `{from}` -> `{to}`; retry a full sync"
        )));
    }
    let existing = layer.execute_query_with_params(
        &format!("MATCH (a {{canonical_id: $from}})-[r]->(b {{canonical_id: $to}}) WHERE a.retired_at IS NULL AND b.retired_at IS NULL AND {from_pin} AND {to_pin} RETURN type(r), properties(r)"),
        params.clone(),
    )?;
    if existing.rows().iter().any(|row| {
        matches!(row.first(), Some(Value::String(kind)) if kind.as_ref() == edge.edge_type)
            && row.get(1).is_some_and(|value| map(value) == edge.properties)
    }) {
        return Ok(false);
    }
    if let (Some(from_at), Some(to_at)) = (from_at, to_at) {
        if !layer.insert_edge_between_instances(
            &elastane_core::NodeInstance {
                canonical_id: from,
                inserted_at: from_at,
            },
            &elastane_core::NodeInstance {
                canonical_id: to,
                inserted_at: to_at,
            },
            &edge.edge_type,
            edge.properties.clone(),
        )? {
            return Err(invalid(format!(
                "sync edge endpoints disappeared: `{from}` -> `{to}`; retry a full sync"
            )));
        }
        return Ok(true);
    }
    let properties = edge
        .properties
        .iter()
        .enumerate()
        .map(|(index, (key, value))| {
            let name = format!("property{index}");
            params.insert(name.clone(), value.clone());
            format!("`{}`: ${name}", key.replace('`', "``"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let kind = edge.edge_type.replace('`', "``");
    layer.execute_query_with_params(
        &format!("MATCH {ends} INSERT (a)-[:`{kind}` {{{properties}}}]->(b)"),
        params,
    )?;
    Ok(true)
}

/// Inserts one pinned live copy's edge list idempotently, then marks that copy complete.
///
/// A failed edge leaves the completion key absent, so the next run can finish the list. Both transports use this
/// service while holding exclusive ownership of the database. Returns whether any edge was written.
pub(crate) fn complete_sync_edges(
    layer: &dyn Layer,
    id: &str,
    source_filter: &SyncProvenanceFilter,
    completion: &SyncEdgeCompletion,
) -> Result<bool> {
    let source = layer.export_subgraph(id)?;
    let string = |key: &str| match source.properties.get(key) {
        Some(Value::String(value)) => Some(value.as_ref()),
        _ => None,
    };
    let legacy = string("_provenance_sync_source_db_id").is_none()
        && string("_provenance_sync_source_instance") == Some(source_filter.source_instance.as_str());
    if string("_provenance_sync_source_layer") != Some(source_filter.source_layer.as_str())
        || (!legacy && string("_provenance_sync_source_db_id") != Some(source_filter.source_db_id.as_str()))
    {
        return Err(invalid(format!(
            "sync copy `{id}` is not owned by this source; retry a full sync"
        )));
    }
    if stamp(&source) != completion.inserted_at {
        return Err(invalid(format!(
            "sync copy `{id}` changed before its edges completed; retry a full sync"
        )));
    }
    let mut wrote_edge = false;
    for edge in &completion.edges {
        let target = layer.export_subgraph(&edge.target_canonical_id)?;
        wrote_edge |= insert_pinned_edge(
            layer,
            id,
            completion.inserted_at,
            &edge.target_canonical_id,
            stamp(&target),
            edge,
        )?;
    }
    let mut params = HashMap::from([("id".into(), Value::String(id.into()))]);
    let source_pin = pin("n", "at", completion.inserted_at, &mut params);
    layer.execute_query_with_params(
        &format!("MATCH (n {{canonical_id: $id}}) WHERE n.retired_at IS NULL AND {source_pin} SET n.{SYNC_EDGES_COMPLETE} = true"),
        params,
    )?;
    Ok(wrote_edge)
}

/// `DERIVED_FROM` is a live provenance peer in this system, despite its name.
fn retired_lineage(kind: &str) -> bool {
    matches!(
        kind,
        crate::lineage::SUPERSEDES_EDGE_TYPE | crate::entity_merge::MERGED_FROM_EDGE_TYPE | "REPLACES"
    )
}

struct IncomingEdge {
    source: String,
    inserted_at: Option<i64>,
    edge: SubgraphEdge,
}

fn property_parts(properties: &HashMap<String, Value>, prefix: &str, params: &mut HashMap<String, Value>) -> String {
    properties
        .iter()
        .enumerate()
        .map(|(index, (key, value))| {
            let name = format!("{prefix}{index}");
            params.insert(name.clone(), value.clone());
            format!("`{}`: ${name}", key.replace('`', "``"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Imports a sync copy with its incoming peer edges in one statement transaction.
///
/// Grafeo commits or rolls back the node and every captured edge together. A retry therefore cannot skip a live copy
/// whose incoming edges never committed. Retirement lineage keeps pointing at the predecessor.
pub(crate) fn import_sync_subgraph(
    layer: &dyn Layer,
    subgraph: &Subgraph,
    metadata: &ImportMetadata,
) -> Result<ImportResult> {
    if !subgraph.edges.is_empty() {
        return Err(invalid("sync imports nodes before completing their pinned edge lists"));
    }
    if layer.node_by_canonical_id(&subgraph.canonical_id)?.is_some() {
        return Err(invalid(format!(
            "sync import `{}` still has a live target copy; retry a full sync",
            subgraph.canonical_id
        )));
    }
    let params = HashMap::from([("id".into(), Value::String(subgraph.canonical_id.clone().into()))]);
    let copies = layer.execute_query_with_params(
        "MATCH (n {canonical_id: $id}) WHERE n.retired_at IS NOT NULL RETURN n.retired_at",
        params.clone(),
    )?;
    let newest = copies
        .rows()
        .iter()
        .filter_map(|row| match row.first() {
            Some(Value::Int64(at)) => Some(*at),
            _ => None,
        })
        .max();
    let mut incoming = Vec::new();
    type IncomingIdentity = (String, Option<i64>, String);
    type EdgeProperties = HashMap<String, Value>;
    let mut seen: HashMap<IncomingIdentity, Vec<EdgeProperties>> = HashMap::new();
    if let Some(newest) = newest {
        if copies
            .rows()
            .iter()
            .filter(|row| row.first() == Some(&Value::Int64(newest)))
            .count()
            != 1
        {
            return Err(invalid(format!(
                "sync cannot select newest retired copy of `{}`: tied retirement times",
                subgraph.canonical_id
            )));
        }
        let mut params = params;
        params.insert("retired".into(), Value::Int64(newest));
        let rows = layer.execute_query_with_params(
            "MATCH (s)-[r]->(n {canonical_id: $id}) WHERE s.retired_at IS NULL AND n.retired_at = $retired RETURN s.canonical_id, s.inserted_at, type(r), properties(r)",
            params,
        )?;
        for row in rows.rows() {
            let (Some(Value::String(source)), Some(Value::String(kind)), Some(properties)) =
                (row.first(), row.get(2), row.get(3))
            else {
                continue;
            };
            if retired_lineage(kind.as_ref()) {
                continue;
            }
            let at = match row.get(1) {
                Some(Value::Int64(at)) => Some(*at),
                _ => None,
            };
            let properties = map(properties);
            let variants = seen.entry((source.to_string(), at, kind.to_string())).or_default();
            if variants.contains(&properties) {
                continue;
            }
            variants.push(properties.clone());
            incoming.push(IncomingEdge {
                source: source.to_string(),
                inserted_at: at,
                edge: SubgraphEdge {
                    target_canonical_id: subgraph.canonical_id.clone(),
                    edge_type: kind.to_string(),
                    properties,
                },
            });
        }
    }
    let at = layer.next_write_time(&subgraph.canonical_id, None)?;
    let elastane_core::ImportProperties {
        mut properties,
        discarded_commit_source,
    } = elastane_core::build_import_properties(subgraph, metadata);
    properties.insert("inserted_at".into(), Value::Int64(at));
    let mut params = HashMap::new();
    let node_properties = property_parts(&properties, "node", &mut params);
    let mut inserts = vec![format!(
        "(n:`{}` {{{node_properties}}})",
        subgraph.label.replace('`', "``")
    )];
    let mut sources = Vec::new();
    let mut filters = Vec::new();
    for (index, incoming) in incoming.iter().enumerate() {
        let mut probe = HashMap::from([("id".into(), Value::String(incoming.source.clone().into()))]);
        let source_pin = pin("s", "at", incoming.inserted_at, &mut probe);
        let rows = layer.execute_query_with_params(
            &format!(
                "MATCH (s {{canonical_id: $id}}) WHERE s.retired_at IS NULL AND {source_pin} RETURN s.canonical_id"
            ),
            probe,
        )?;
        if rows.rows().len() != 1 {
            return Err(invalid(format!(
                "sync incoming source `{}` changed or has ambiguous live copies; retry a full sync",
                incoming.source
            )));
        }
        let alias = format!("source{index}");
        let key = format!("source_id{index}");
        params.insert(key.clone(), Value::String(incoming.source.clone().into()));
        sources.push(format!("({alias} {{canonical_id: ${key}}})"));
        filters.push(format!("{alias}.retired_at IS NULL"));
        filters.push(pin(
            &alias,
            &format!("source_at{index}"),
            incoming.inserted_at,
            &mut params,
        ));
        let edge_properties = property_parts(&incoming.edge.properties, &format!("edge{index}_"), &mut params);
        inserts.push(format!(
            "({alias})-[:`{}` {{{edge_properties}}}]->(n)",
            incoming.edge.edge_type.replace('`', "``")
        ));
    }
    let prefix = if sources.is_empty() {
        String::new()
    } else {
        format!("MATCH {} WHERE {} ", sources.join(", "), filters.join(" AND "))
    };
    layer.execute_query_with_params(&format!("{prefix}INSERT {}", inserts.join(", ")), params)?;
    let copy = layer.export_subgraph(&subgraph.canonical_id)?;
    if stamp(&copy) != Some(at) {
        return Err(invalid(format!(
            "sync import `{}` did not create the expected copy; retry a full sync",
            subgraph.canonical_id
        )));
    }
    Ok(ImportResult {
        canonical_id: subgraph.canonical_id.clone(),
        edges_imported: 0,
        dropped_edges: Vec::new(),
        discarded_commit_sources: usize::from(discarded_commit_source),
    })
}
