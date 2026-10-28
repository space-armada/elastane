//! Shared property overlays for every subgraph import.

use std::collections::HashMap;

use grafeo::Value;

use crate::{ImportMetadata, NEVER_CARRIED_KEYS, Subgraph};

/// The layer a page section was published from.
pub const PROVENANCE_PUBLISHED_FROM_LAYER: &str = "_provenance_published_from_layer";
/// Who published a page section.
pub const PROVENANCE_PUBLISHED_BY: &str = "_provenance_published_by";
/// When a page section was published, in epoch milliseconds.
pub const PROVENANCE_PUBLISHED_AT: &str = "_provenance_published_at";

/// Applies import provenance while dropping stamps that describe a different stored copy.
pub fn build_import_properties(subgraph: &Subgraph, metadata: &ImportMetadata) -> HashMap<String, Value> {
    let mut props = subgraph.properties.clone();
    props.insert(
        "canonical_id".to_owned(),
        Value::String(subgraph.canonical_id.clone().into()),
    );

    if let Some(provenance) = &metadata.provenance {
        props.insert(
            "_provenance_origin_layer".to_owned(),
            Value::String(provenance.origin_layer.as_str().into()),
        );
        props.insert(
            "_provenance_created_by".to_owned(),
            Value::String(provenance.created_by.clone().into()),
        );
        props.insert("_provenance_created_at".to_owned(), Value::Int64(provenance.created_at));
        if let Some(ref layer_id) = provenance.promoted_from {
            props.insert(
                "_provenance_promoted_from".to_owned(),
                Value::String(layer_id.as_str().into()),
            );
        }
        if let Some(ref by) = provenance.promoted_by {
            props.insert("_provenance_promoted_by".to_owned(), Value::String(by.clone().into()));
        }
        if let Some(ref layer_id) = provenance.demoted_from {
            props.insert(
                "_provenance_demoted_from".to_owned(),
                Value::String(layer_id.as_str().into()),
            );
        }
        if let Some(ref by) = provenance.demoted_by {
            props.insert("_provenance_demoted_by".to_owned(), Value::String(by.clone().into()));
        }
        if let Some(ref entity_id) = provenance.internalized_from_entity {
            props.insert(
                "_provenance_internalized_from_entity".to_owned(),
                Value::String(entity_id.clone().into()),
            );
        }
        if let Some(ref layer_id) = provenance.internalized_from_layer {
            props.insert(
                "_provenance_internalized_from_layer".to_owned(),
                Value::String(layer_id.as_str().into()),
            );
        }
        if let Some(at) = provenance.internalized_at {
            props.insert("_provenance_internalized_at".to_owned(), Value::Int64(at));
        }
        if let Some(ref by) = provenance.internalized_by {
            props.insert(
                "_provenance_internalized_by".to_owned(),
                Value::String(by.clone().into()),
            );
        }
        if let Some(at) = provenance.transferred_at {
            props.insert("_provenance_transferred_at".to_owned(), Value::Int64(at));
        }
        if !provenance.agreeing_layers.is_empty() {
            let val = provenance
                .agreeing_layers
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>()
                .join(",");
            props.insert("_provenance_agreeing_layers".to_owned(), Value::String(val.into()));
        }
        if !provenance.dissenting_layers.is_empty() {
            let val = provenance
                .dissenting_layers
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>()
                .join(",");
            props.insert("_provenance_dissenting_layers".to_owned(), Value::String(val.into()));
        }
        if !provenance.materialized_from.is_empty() {
            let val = provenance
                .materialized_from
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>()
                .join(",");
            props.insert("_provenance_materialized_from".to_owned(), Value::String(val.into()));
        }
        if let Some(ref mtype) = provenance.materialization_type {
            props.insert(
                "_provenance_materialization_type".to_owned(),
                Value::String(mtype.clone().into()),
            );
        }
        if let Some(ref strength) = provenance.derived_from_decree {
            props.insert(
                "_provenance_derived_from_decree".to_owned(),
                Value::String(strength.clone().into()),
            );
        }
        if let Some(ref layer_id) = provenance.published_from_layer {
            props.insert(
                PROVENANCE_PUBLISHED_FROM_LAYER.to_owned(),
                Value::String(layer_id.as_str().into()),
            );
        }
        if let Some(ref by) = provenance.published_by {
            props.insert(PROVENANCE_PUBLISHED_BY.to_owned(), Value::String(by.clone().into()));
        }
        if let Some(at) = provenance.published_at {
            props.insert(PROVENANCE_PUBLISHED_AT.to_owned(), Value::Int64(at));
        }
    }

    if let Some(sync) = &metadata.sync {
        props.remove("_provenance_sync_source_db_id");
        if let Some(id) = &sync.source_db_id {
            props.insert("_provenance_sync_source_db_id".into(), Value::String(id.clone().into()));
        }
        props.insert(
            "_provenance_sync_source_instance".to_owned(),
            Value::String(sync.source_instance.clone().into()),
        );
        props.insert(
            "_provenance_sync_source_layer".to_owned(),
            Value::String(sync.source_layer.as_str().into()),
        );
        if let Some(rule_id) = &sync.rule_id {
            props.insert(
                "_provenance_sync_rule_id".to_owned(),
                Value::String(rule_id.clone().into()),
            );
        }
        props.insert(
            "_provenance_sync_imported_at".to_owned(),
            Value::Int64(sync.imported_at),
        );
    }

    props.retain(|key, _| !NEVER_CARRIED_KEYS.contains(&key.as_str()));
    props
}
