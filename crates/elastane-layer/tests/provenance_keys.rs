//! Every `_provenance_*` key `import_subgraph` writes is classified.
//!
//! A write carries origin keys and drops agreement keys. A new provenance field
//! must pick a side, so these tests fail to compile or fail to pass until it does.

use std::collections::{BTreeSet, HashMap};

use elastane_core::{ImportMetadata, Layer, LayerId, Priority, Provenance, Subgraph, SyncMetadata};
use elastane_layer::{AGREEMENT_PROVENANCE_KEYS, ORIGIN_PROVENANCE_KEYS, SeparateDbLayer};

fn lid(id: &str) -> LayerId {
    LayerId::new(id).unwrap()
}

/// A provenance record with every field set. The exhaustive destructure makes a
/// new field a compile error here, so the key lists below get revisited.
fn full_provenance() -> Provenance {
    let provenance = Provenance {
        origin_layer: lid("origin"),
        created_by: "alice".to_string(),
        created_at: 1,
        promoted_from: Some(lid("below")),
        promoted_by: Some("bob".to_string()),
        demoted_from: Some(lid("above")),
        demoted_by: Some("carol".to_string()),
        internalized_from_entity: Some("entity:x".to_string()),
        internalized_from_layer: Some(lid("source")),
        internalized_at: Some(2),
        internalized_by: Some("dave".to_string()),
        transferred_at: Some(3),
        agreeing_layers: vec![lid("a"), lid("b")],
        dissenting_layers: vec![lid("c")],
        materialized_from: vec![lid("a"), lid("b")],
        materialization_type: Some("consensus".to_string()),
        derived_from_decree: Some("advisory".to_string()),
        published_from_layer: Some(lid("drafts")),
        published_by: Some("erin".to_string()),
        published_at: Some(5),
    };
    let Provenance {
        origin_layer: _,
        created_by: _,
        created_at: _,
        promoted_from: _,
        promoted_by: _,
        demoted_from: _,
        demoted_by: _,
        internalized_from_entity: _,
        internalized_from_layer: _,
        internalized_at: _,
        internalized_by: _,
        transferred_at: _,
        agreeing_layers: _,
        dissenting_layers: _,
        materialized_from: _,
        materialization_type: _,
        derived_from_decree: _,
        published_from_layer: _,
        published_by: _,
        published_at: _,
    } = &provenance;
    provenance
}

fn full_sync() -> SyncMetadata {
    let sync = SyncMetadata {
        source_db_id: Some("source-db".into()),
        source_instance: "local://other".to_string(),
        source_layer: lid("peer"),
        rule_id: Some("rule-1".to_string()),
        imported_at: 4,
    };
    let SyncMetadata {
        source_db_id: _,
        source_instance: _,
        source_layer: _,
        rule_id: _,
        imported_at: _,
    } = &sync;
    sync
}

#[test]
fn every_written_provenance_key_is_classified() {
    let layer = SeparateDbLayer::new_in_memory(lid("classify"), Priority::new(0));
    let subgraph = Subgraph {
        canonical_id: "classify-1".to_string(),
        label: "Memory".to_string(),
        properties: HashMap::new(),
        edges: vec![],
    };
    layer
        .import_subgraph(
            &subgraph,
            &ImportMetadata {
                provenance: Some(full_provenance()),
                sync: Some(full_sync()),
            },
        )
        .unwrap();

    let exported = layer.export_subgraph("classify-1").unwrap();
    let written: BTreeSet<&str> = exported
        .properties
        .keys()
        .map(String::as_str)
        .filter(|k| k.starts_with("_provenance_"))
        .collect();
    let classified: BTreeSet<&str> = AGREEMENT_PROVENANCE_KEYS
        .iter()
        .chain(ORIGIN_PROVENANCE_KEYS)
        .copied()
        .collect();

    assert_eq!(written, classified);
}

#[test]
fn agreement_and_origin_keys_do_not_overlap() {
    for key in AGREEMENT_PROVENANCE_KEYS {
        assert!(!ORIGIN_PROVENANCE_KEYS.contains(key), "{key} is in both lists");
    }
}
