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

/// Finds Memory nodes whose `embedding_config_id` does not match the target.
///
/// Returns nodes that either have a different config ID or are missing the
/// property entirely (NULL).
fn scan_pending_nodes(layer: &dyn Layer, target_config_id: i64) -> Result<Vec<PendingNode>> {
    let mut params = HashMap::new();
    params.insert("target_id".to_owned(), Value::Int64(target_config_id));

    let result = layer.execute_query_with_params(
        "MATCH (n:Memory) \
         WHERE n.retired_at IS NULL \
           AND (n.embedding_config_id IS NULL OR n.embedding_config_id <> $target_id) \
         RETURN n.canonical_id, n.body",
        params,
    )?;

    let nodes = result
        .rows()
        .iter()
        .filter_map(|row| {
            let cid = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => return None,
            };
            let body = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => return None,
            };
            Some(PendingNode {
                canonical_id: cid,
                body,
            })
        })
        .collect();

    Ok(nodes)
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

    #[test]
    fn extract_count_empty_result() {
        let result = grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![]);
        assert_eq!(extract_count(&result), 0);
    }
}
