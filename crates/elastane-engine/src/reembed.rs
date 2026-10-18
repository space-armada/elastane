use std::collections::HashMap;

use elastane_core::{Layer, LayerId};
use elastane_inference::{EmbedKind, EmbeddingProvider, ProgressCallback};
use grafeo::Value;

use crate::Result;

/// Configuration for a reembedding operation.
pub struct ReembedConfig {
    /// The target embedding config ID that nodes should be migrated to.
    pub target_config_id: i64,
    /// Whether to rebuild the HNSW index after migration completes.
    pub rebuild_index: bool,
    /// Preview what would change without modifying nodes.
    pub dry_run: bool,
}

/// Result of reembedding a single layer.
#[derive(Debug)]
pub struct ReembedLayerResult {
    /// The layer that was processed.
    pub layer_id: LayerId,
    /// Number of nodes that needed reembedding (regardless of whether they were
    /// actually updated). In dry-run mode this is the would-be count; otherwise
    /// it equals `nodes_migrated`.
    pub nodes_pending: u64,
    /// Number of nodes whose embeddings were updated.
    pub nodes_migrated: u64,
    /// Number of nodes already at the target config (skipped).
    pub nodes_skipped: u64,
    /// Whether the HNSW index was rebuilt.
    pub index_rebuilt: bool,
    /// Whether a dimension change was detected (triggers auto-rebuild).
    pub dimension_change: bool,
}

/// A node that needs reembedding.
struct PendingNode {
    canonical_id: String,
    body: String,
}

/// Reembeds all Memory nodes in `layer` whose `embedding_config_id` differs
/// from `config.target_config_id`.
///
/// Each node update is atomic: the new embedding vector and updated
/// `embedding_config_id` are written together. This makes the operation
/// resumable — re-running after a crash processes only unmigrated nodes.
///
/// When `old_dimensions` differs from the provider's dimensions, the HNSW
/// index is automatically dropped and recreated (dimension changes make the
/// existing index invalid). The `rebuild_index` flag triggers a rebuild even
/// when dimensions match, producing a cleaner index after bulk updates.
pub async fn reembed_layer(
    layer: &dyn Layer,
    provider: &dyn EmbeddingProvider,
    config: &ReembedConfig,
    old_dimensions: Option<usize>,
    progress: Option<&ProgressCallback>,
) -> Result<ReembedLayerResult> {
    let layer_id = layer.id().clone();
    let new_dimensions = provider.dimensions();

    // Count nodes already at the target config.
    let total_result = layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN count(n)")?;
    let total_count = extract_count(&total_result);

    // Find nodes needing migration.
    let pending = scan_pending_nodes(layer, config.target_config_id)?;
    let nodes_pending = pending.len() as u64;
    let nodes_skipped = total_count.saturating_sub(nodes_pending);

    if config.dry_run {
        return Ok(ReembedLayerResult {
            layer_id,
            nodes_pending,
            nodes_migrated: 0,
            nodes_skipped,
            index_rebuilt: false,
            dimension_change: old_dimensions.is_some_and(|d| d != new_dimensions),
        });
    }

    if pending.is_empty() {
        return Ok(ReembedLayerResult {
            layer_id,
            nodes_pending: 0,
            nodes_migrated: 0,
            nodes_skipped,
            index_rebuilt: false,
            dimension_change: false,
        });
    }

    // Collect texts for batch embedding.
    let texts: Vec<&str> = pending.iter().map(|n| n.body.as_str()).collect();

    // Call embedding provider.
    let embeddings = provider
        .embed(&texts, EmbedKind::Document, progress)
        .await
        .map_err(|e| crate::Error::Reembed(format!("embedding provider failed: {e}")))?;

    if embeddings.len() != pending.len() {
        return Err(crate::Error::Reembed(format!(
            "embedding provider returned {} vectors for {} texts",
            embeddings.len(),
            pending.len(),
        )));
    }

    // Atomically update each node's embedding and config ID.
    for (node, embedding) in pending.iter().zip(embeddings.iter()) {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(node.canonical_id.clone().into()));
        params.insert("vec".to_owned(), Value::from(embedding.as_slice()));
        params.insert("config_id".to_owned(), Value::Int64(config.target_config_id));
        layer.execute_query_with_params(
            "MATCH (n:Memory WHERE n.canonical_id = $cid) \
             SET n.embedding = $vec, n.embedding_config_id = $config_id",
            params,
        )?;
    }

    let nodes_migrated = pending.len() as u64;

    // Handle index rebuild.
    let dimension_change = old_dimensions.is_some_and(|d| d != new_dimensions);
    let index_rebuilt = if dimension_change {
        // Dimension change: must drop and recreate with new dimensions.
        layer.remove_vector_index("Memory", "embedding")?;
        layer.create_vector_index("Memory", "embedding", Some(new_dimensions), Some("cosine"))?;
        true
    } else if config.rebuild_index {
        layer.rebuild_vector_index("Memory", "embedding")?;
        true
    } else {
        false
    };

    Ok(ReembedLayerResult {
        layer_id,
        nodes_pending,
        nodes_migrated,
        nodes_skipped,
        index_rebuilt,
        dimension_change,
    })
}

/// Counts of non-retired Memory nodes that a reembed to some target would migrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCounts {
    /// Nodes with no embedding config stamp.
    pub unstamped: u64,
    /// Nodes stamped with an id other than the target.
    pub other_stamp: u64,
}

impl PendingCounts {
    /// Every node a reembed would migrate.
    pub fn total(&self) -> u64 {
        self.unstamped + self.other_stamp
    }
}

/// The two halves of the pending-node predicate, as WHERE fragments over `n`.
///
/// This is the single source of truth. `scan_pending_nodes` and `count_pending_nodes` both
/// build their queries from it. A `Some` target binds `$target_id`. A `None` target means no
/// config matches, so every stamped node is pending.
fn pending_predicates(target: Option<i64>) -> (&'static str, &'static str) {
    let unstamped = "n.embedding_config_id IS NULL";
    let other = match target {
        Some(_) => "n.embedding_config_id <> $target_id",
        None => "n.embedding_config_id IS NOT NULL",
    };
    (unstamped, other)
}

/// Reads a `count(...)` cell. Only a non-negative `Int64` is a count.
fn strict_count(result: &grafeo::QueryResult) -> Result<u64> {
    let malformed = || crate::Error::Reembed("pending-node count returned an unexpected result".to_owned());
    let [row] = result.rows() else {
        return Err(malformed());
    };
    let [cell] = row.as_slice() else {
        return Err(malformed());
    };
    match cell {
        Value::Int64(n) => u64::try_from(*n).map_err(|_| malformed()),
        _ => Err(malformed()),
    }
}

/// Counts the non-retired Memory nodes in `layer` that a reembed to `target` would migrate.
///
/// This shares its predicate with `scan_pending_nodes`. A malformed count is an error. Reading
/// it as zero would silently hide pending nodes.
pub fn count_pending_nodes(layer: &dyn Layer, target: Option<i64>) -> Result<PendingCounts> {
    let (unstamped_pred, other_pred) = pending_predicates(target);
    let unstamped = strict_count(&layer.execute_query(&format!(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL AND {unstamped_pred} RETURN count(n)"
    ))?)?;

    let other_query = format!("MATCH (n:Memory) WHERE n.retired_at IS NULL AND {other_pred} RETURN count(n)");
    let other_result = match target {
        Some(id) => {
            let mut params = HashMap::new();
            params.insert("target_id".to_owned(), Value::Int64(id));
            layer.execute_query_with_params(&other_query, params)?
        }
        None => layer.execute_query(&other_query)?,
    };
    Ok(PendingCounts {
        unstamped,
        other_stamp: strict_count(&other_result)?,
    })
}

/// Finds Memory nodes whose `embedding_config_id` does not match the target.
///
/// Returns nodes that either have a different config ID or are missing the
/// property entirely (NULL). The predicate is shared with `count_pending_nodes`.
///
/// A node whose `canonical_id` or `body` is not a string is an error. Skipping it would leave
/// the node unmigrated while the pending count still includes it.
fn scan_pending_nodes(layer: &dyn Layer, target_config_id: i64) -> Result<Vec<PendingNode>> {
    let mut params = HashMap::new();
    params.insert("target_id".to_owned(), Value::Int64(target_config_id));

    let (unstamped_pred, other_pred) = pending_predicates(Some(target_config_id));
    let result = layer.execute_query_with_params(
        &format!(
            "MATCH (n:Memory) \
             WHERE n.retired_at IS NULL AND ({unstamped_pred} OR {other_pred}) \
             RETURN n.canonical_id, n.body"
        ),
        params,
    )?;

    result
        .rows()
        .iter()
        .map(|row| {
            let Some(Value::String(cid)) = row.first() else {
                return Err(crate::Error::Reembed(
                    "pending Memory node has a missing or non-string canonical_id".to_owned(),
                ));
            };
            let Some(Value::String(body)) = row.get(1) else {
                return Err(crate::Error::Reembed(format!(
                    "pending Memory node `{cid}` has a missing or non-string body"
                )));
            };
            Ok(PendingNode {
                canonical_id: cid.to_string(),
                body: body.to_string(),
            })
        })
        .collect()
}

/// Extracts a count from a single-row, single-column query result.
fn extract_count(result: &grafeo::QueryResult) -> u64 {
    result
        .rows()
        .first()
        .and_then(|row| row.first())
        .and_then(|v| match v {
            Value::Int64(n) => Some(*n as u64),
            _ => None,
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_count_from_int64() {
        let result = grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![vec![Value::Int64(42)]]);
        assert_eq!(extract_count(&result), 42);
    }

    fn count_result(cell: Value) -> grafeo::QueryResult {
        grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![vec![cell]])
    }

    #[test]
    fn strict_count_accepts_only_non_negative_int64() {
        assert_eq!(strict_count(&count_result(Value::Int64(7))).unwrap(), 7);
        assert!(strict_count(&count_result(Value::Int64(-1))).is_err());
        assert!(strict_count(&count_result(Value::String("7".into()))).is_err());
        assert!(strict_count(&grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![])).is_err());
        let two_rows = grafeo::QueryResult::from_rows(
            vec!["count(n)".to_owned()],
            vec![vec![Value::Int64(1)], vec![Value::Int64(2)]],
        );
        assert!(strict_count(&two_rows).is_err());
    }

    #[test]
    fn pending_predicates_with_a_target_compare_against_it() {
        let (unstamped, other) = pending_predicates(Some(3));
        assert_eq!(unstamped, "n.embedding_config_id IS NULL");
        assert_eq!(other, "n.embedding_config_id <> $target_id");
    }

    #[test]
    fn pending_predicates_without_a_target_count_every_stamp() {
        let (_, other) = pending_predicates(None);
        assert_eq!(other, "n.embedding_config_id IS NOT NULL");
    }

    #[test]
    fn pending_counts_total_adds_both_halves() {
        let counts = PendingCounts {
            unstamped: 2,
            other_stamp: 5,
        };
        assert_eq!(counts.total(), 7);
    }

    #[test]
    fn extract_count_empty_result() {
        let result = grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![]);
        assert_eq!(extract_count(&result), 0);
    }
}
