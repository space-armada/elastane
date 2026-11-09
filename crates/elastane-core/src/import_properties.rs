//! Shared property overlays for every subgraph import.

use std::collections::HashMap;

use grafeo::Value;

use crate::{
    COMMIT_CANONICAL_ID_PREFIX, COORDINATE_SOURCE_KEY, ImportMetadata, NEVER_CARRIED_KEYS, Subgraph,
    derive_commit_source,
};

/// The layer a page section was published from.
pub const PROVENANCE_PUBLISHED_FROM_LAYER: &str = "_provenance_published_from_layer";
/// Who published a page section.
pub const PROVENANCE_PUBLISHED_BY: &str = "_provenance_published_by";
/// When a page section was published, in epoch milliseconds.
pub const PROVENANCE_PUBLISHED_AT: &str = "_provenance_published_at";

/// The property map a copy is stored with.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportProperties {
    pub properties: HashMap<String, Value>,
    /// True when the copy arrived carrying a `_coord_source` that the copy did not keep. The copy's own properties
    /// derive nothing, so the key was dropped, or they derive another value, so the key was replaced.
    pub discarded_commit_source: bool,
}

/// Applies import provenance while dropping stamps that describe a different stored copy.
///
/// A commit copy re-derives `_coord_source` from its own `repository`, `commit_sha` and `canonical_id`, whatever its
/// origin carried. The derived value is set. A carried value the copy does not keep, because it is dropped or replaced,
/// is flagged in the result. No copy is refused, since the copy is already stored somewhere.
pub fn build_import_properties(subgraph: &Subgraph, metadata: &ImportMetadata) -> ImportProperties {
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

    let discarded_commit_source = rederive_commit_source(&mut props);
    ImportProperties {
        properties: props,
        discarded_commit_source,
    }
}

/// Sets `_coord_source` on a commit copy to the value its own properties derive, or removes it when they derive none.
///
/// Returns true when the copy carried a value and does not keep it, whether the value was removed or replaced. A
/// mismatch between the copy's values and its ID is the same as deriving nothing here, so a copy that fails the re-mint
/// check is stored unstamped and never refused.
fn rederive_commit_source(props: &mut HashMap<String, Value>) -> bool {
    let is_commit = matches!(
        props.get("canonical_id"),
        Some(Value::String(id)) if id.starts_with(COMMIT_CANONICAL_ID_PREFIX)
    );
    if !is_commit {
        return false;
    }

    let carried = props.remove(COORDINATE_SOURCE_KEY);
    let derived = derive_commit_source(props)
        .ok()
        .flatten()
        .map(|source| Value::String(source.into()));
    let discarded = carried.is_some() && carried != derived;
    if let Some(derived) = derived {
        props.insert(COORDINATE_SOURCE_KEY.to_owned(), derived);
    }
    discarded
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn copy_of(canonical_id: &str, repository: &str, carried: Option<&str>) -> Subgraph {
        let mut properties = HashMap::new();
        properties.insert("repository".to_owned(), Value::String(repository.into()));
        properties.insert("commit_sha".to_owned(), Value::String(SHA.into()));
        if let Some(carried) = carried {
            properties.insert(COORDINATE_SOURCE_KEY.to_owned(), Value::String(carried.into()));
        }
        Subgraph {
            canonical_id: canonical_id.to_owned(),
            label: "Memory".to_owned(),
            properties,
            edges: Vec::new(),
        }
    }

    fn source(imported: &ImportProperties) -> Option<&Value> {
        imported.properties.get(COORDINATE_SOURCE_KEY)
    }

    /// Catches a copy that keeps its origin's value, or loses it. A copy of a stamped origin gets the same value.
    #[test]
    fn a_commit_copy_of_a_stamped_origin_keeps_the_value_its_origin_held() {
        let id = format!("ingest:commit:a:{SHA}");
        let imported = build_import_properties(&copy_of(&id, "a", Some("@repo/a")), &ImportMetadata::empty());
        assert_eq!(source(&imported), Some(&Value::String("@repo/a".into())));
        assert!(!imported.discarded_commit_source);
    }

    /// Catches a copy from an origin that never stamped, which would stay out of a source retire.
    #[test]
    fn a_commit_copy_of_an_unstamped_origin_gets_the_derived_value() {
        let id = format!("ingest:commit:a:{SHA}");
        let imported = build_import_properties(&copy_of(&id, "a", None), &ImportMetadata::empty());
        assert_eq!(source(&imported), Some(&Value::String("@repo/a".into())));
        assert!(!imported.discarded_commit_source);
    }

    /// Catches a forged value that a copy replaces without telling anyone. The copy takes the derived value and the
    /// replacement is counted.
    #[test]
    fn a_forged_carried_value_the_copy_derives_differently_is_replaced_and_flagged() {
        let id = format!("ingest:commit:a:{SHA}");
        let imported = build_import_properties(&copy_of(&id, "a", Some("@repo/b")), &ImportMetadata::empty());
        assert_eq!(source(&imported), Some(&Value::String("@repo/a".into())));
        assert!(imported.discarded_commit_source);
    }

    /// Catches a copy path that lets a caller plant a phantom copy claiming another repo. The copy is stored, never
    /// refused, and the drop is counted.
    #[test]
    fn a_forged_or_non_deriving_carried_value_is_dropped_and_flagged() {
        let id = format!("ingest:commit:a:{SHA}");
        let mismatched = build_import_properties(&copy_of(&id, "b", Some("@repo/b")), &ImportMetadata::empty());
        assert_eq!(source(&mismatched), None);
        assert!(mismatched.discarded_commit_source);

        let marker = format!("ingest:commit:@repo/x:{SHA}");
        let marked = build_import_properties(
            &copy_of(&marker, "@repo/x", Some("@repo/@repo/x")),
            &ImportMetadata::empty(),
        );
        assert_eq!(source(&marked), None);
        assert!(marked.discarded_commit_source);

        let nothing_carried = build_import_properties(&copy_of(&id, "b", None), &ImportMetadata::empty());
        assert!(!nothing_carried.discarded_commit_source);
    }

    /// Catches a copy rule that touches another node's key.
    #[test]
    fn a_node_that_is_not_a_commit_keeps_its_carried_source() {
        let imported = build_import_properties(
            &copy_of("ingest:doc:@repo/a:x.md:intro", "a", Some("@repo/a")),
            &ImportMetadata::empty(),
        );
        assert_eq!(source(&imported), Some(&Value::String("@repo/a".into())));
        assert!(!imported.discarded_commit_source);
    }
}
