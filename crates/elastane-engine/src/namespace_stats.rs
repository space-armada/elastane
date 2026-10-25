//! Live and retired node counts per ID namespace.
//!
//! Retired nodes are never purged, so how many a layer holds is a quantity worth reporting. A page rewrite leaves a
//! retired copy of every section it changes. The counts let an operator see that growth, and tell which namespace it
//! comes from.
//!
//! A node belongs to the namespace of its canonical ID, by [`elastane_core::id_namespace`]. A node with no canonical ID
//! is left out, such as the layer's metadata sentinel.

use std::collections::BTreeMap;

use grafeo::Value;

use elastane_core::{Layer, id_namespace};

use crate::Result;

/// Live and retired counts of one namespace in one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceCount {
    /// The namespace label, such as `wiki:page:` or `other`.
    pub namespace: &'static str,
    pub live: u64,
    pub retired: u64,
}

/// The node counts of one layer, split by namespace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LayerNamespaceStats {
    /// Live nodes that have a canonical ID.
    pub live: u64,
    /// Retired nodes that have a canonical ID. Each rewrite of a node leaves one.
    pub retired: u64,
    /// Namespaces that hold at least one node, sorted by label.
    pub namespaces: Vec<NamespaceCount>,
}

/// Counts the live and retired nodes of `layer`, by namespace.
///
/// It reads two properties of every node, so the cost grows with the layer.
pub fn layer_namespace_stats(layer: &dyn Layer) -> Result<LayerNamespaceStats> {
    let result = layer.execute_query("MATCH (n) RETURN n.canonical_id, n.retired_at")?;
    let mut by_namespace: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    let mut stats = LayerNamespaceStats::default();
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let retired = matches!(row.get(1), Some(Value::Int64(_)));
        let entry = by_namespace.entry(id_namespace(canonical_id)).or_default();
        if retired {
            entry.1 += 1;
            stats.retired += 1;
        } else {
            entry.0 += 1;
            stats.live += 1;
        }
    }
    stats.namespaces = by_namespace
        .into_iter()
        .map(|(namespace, (live, retired))| NamespaceCount {
            namespace,
            live,
            retired,
        })
        .collect();
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use elastane_core::{LayerId, Priority};
    use elastane_layer::SeparateDbLayer;

    use super::*;

    fn insert(layer: &dyn Layer, canonical_id: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    #[test]
    fn nodes_are_counted_live_and_retired_per_namespace() {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new("alice").unwrap(), Priority::new(0));
        insert(&layer, "wiki:page:notes:intro");
        insert(&layer, "wiki:page:notes:setup");
        insert(&layer, "fact:alice:abc");
        insert(&layer, "ingest:doc:docs:g.md:intro");
        insert(&layer, "plain-note");
        assert!(layer.remove_node("wiki:page:notes:setup").unwrap());
        assert!(layer.remove_node("plain-note").unwrap());

        let stats = layer_namespace_stats(&layer).unwrap();

        let rows: Vec<(&str, u64, u64)> = stats
            .namespaces
            .iter()
            .map(|n| (n.namespace, n.live, n.retired))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("fact:", 1, 0),
                ("ingest:doc:", 1, 0),
                ("other", 0, 1),
                ("wiki:page:", 1, 1),
            ]
        );
        assert_eq!((stats.live, stats.retired), (3, 2));
    }

    #[test]
    fn an_empty_layer_has_no_namespaces() {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new("empty").unwrap(), Priority::new(0));
        assert_eq!(layer_namespace_stats(&layer).unwrap(), LayerNamespaceStats::default());
    }
}
