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
    /// Number of retired nodes whose stale vector was (or, in dry-run mode, would be) cleared.
    pub retired_cleared: u64,
    /// Whether a rebuild was forced (`rebuild_index`) or a dimension change was detected.
    /// The index is built on every real run regardless.
    pub index_rebuilt: bool,
    /// Whether any pending node holds a vector of a different width than the provider's.
    pub dimension_change: bool,
}

/// A node that needs reembedding.
struct PendingNode {
    canonical_id: String,
    body: String,
    /// Width of the vector the node holds now, when it holds one.
    stored_width: Option<usize>,
}

/// Reembeds all Memory nodes in `layer` whose `embedding_config_id` differs
/// from `config.target_config_id`, and every node that holds no embedding.
///
/// Each node update is atomic: the new embedding vector and updated
/// `embedding_config_id` are written together. This makes the operation
/// resumable — re-running after a crash processes only unmigrated nodes.
///
/// Retired nodes are not reembedded. A retired node that holds a vector from another config
/// has that vector and its stamp cleared instead. The vector index spans every Memory node,
/// retired ones included, and refuses to build over mixed widths. A cleared node claims no
/// vector space, so it is pending again if it is ever un-retired.
///
/// A real run ends by building the layer's vector index at the provider's width. A width
/// change drops the built index first, because a built index refuses a write of another
/// width. The final build checks that the stored vectors are uniform. It fails loudly when
/// they are not. `rebuild_index` additionally forces a rebuild of the built index.
pub async fn reembed_layer(
    layer: &dyn Layer,
    provider: &dyn EmbeddingProvider,
    config: &ReembedConfig,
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
    let dimension_change = pending
        .iter()
        .any(|n| n.stored_width.is_some_and(|w| w != new_dimensions));

    if config.dry_run {
        let retired_cleared = count_stale_retired(layer, config.target_config_id)?;
        return Ok(ReembedLayerResult {
            layer_id,
            nodes_pending,
            nodes_migrated: 0,
            nodes_skipped,
            retired_cleared,
            index_rebuilt: false,
            dimension_change,
        });
    }

    let retired_cleared = clear_stale_retired(layer, config.target_config_id)?;

    if dimension_change {
        // A built index refuses a write of another width. Drop it here. The run ends by building
        // it again at the new width.
        layer.remove_vector_index("Memory", "embedding")?;
    }

    if !pending.is_empty() {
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
    }

    // Building the index scans every Memory node and fails on any vector of another width.
    layer
        .create_vector_index("Memory", "embedding", Some(new_dimensions), Some("cosine"))
        .map_err(|e| {
            crate::Error::Reembed(format!(
                "layer `{layer_id}` still holds Memory vectors that are not {new_dimensions} dimensions wide, \
                 so its vector index cannot be built: {e}. Reembed cannot fix this. Look for a live node \
                 already stamped with the target config id that still holds a vector of another width"
            ))
        })?;
    if config.rebuild_index {
        layer.rebuild_vector_index("Memory", "embedding")?;
    }

    Ok(ReembedLayerResult {
        layer_id,
        nodes_pending,
        nodes_migrated: nodes_pending,
        nodes_skipped,
        retired_cleared,
        index_rebuilt: config.rebuild_index || dimension_change,
        dimension_change,
    })
}

/// The WHERE clause for retired Memory nodes that hold a vector the target config did not
/// produce.
const STALE_RETIRED: &str = "n.retired_at IS NOT NULL AND n.embedding IS NOT NULL \
     AND (n.embedding_config_id IS NULL OR n.embedding_config_id <> $target_id)";

fn target_params(target_config_id: i64) -> HashMap<String, Value> {
    let mut params = HashMap::new();
    params.insert("target_id".to_owned(), Value::Int64(target_config_id));
    params
}

/// Counts retired Memory nodes whose vector `clear_stale_retired` would remove.
fn count_stale_retired(layer: &dyn Layer, target_config_id: i64) -> Result<u64> {
    strict_count(&layer.execute_query_with_params(
        &format!("MATCH (n:Memory) WHERE {STALE_RETIRED} RETURN count(n)"),
        target_params(target_config_id),
    )?)
}

/// Removes the vector and the config stamp from retired Memory nodes that hold a vector
/// from another config. Returns how many nodes were cleared.
///
/// A second run finds nothing to clear, so a crash between the count and the write is safe.
fn clear_stale_retired(layer: &dyn Layer, target_config_id: i64) -> Result<u64> {
    let count = count_stale_retired(layer, target_config_id)?;
    if count > 0 {
        layer.execute_query_with_params(
            &format!("MATCH (n:Memory) WHERE {STALE_RETIRED} REMOVE n.embedding, n.embedding_config_id"),
            target_params(target_config_id),
        )?;
    }
    Ok(count)
}

/// Counts of non-retired Memory nodes that a reembed to some target would migrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCounts {
    /// Nodes with no embedding config stamp.
    pub unstamped: u64,
    /// Nodes stamped with an id other than the target.
    pub other_stamp: u64,
    /// Nodes stamped with the target that hold no embedding. This is not a config change.
    pub missing_embedding: u64,
}

impl PendingCounts {
    /// Every node a reembed would migrate.
    pub fn total(&self) -> u64 {
        self.unstamped + self.other_stamp + self.missing_embedding
    }
}

/// The parts of the pending-node predicate, as WHERE fragments over `n`.
///
/// This is the single source of truth. `scan_pending_nodes` and `count_pending_nodes` both
/// build their queries from it. A `Some` target binds `$target_id`. A `None` target means no
/// config matches, so every stamped node is pending.
///
/// A node with no embedding is pending whatever its stamp. Writes without a provider leave
/// such nodes, and so does a vector store that lost its embeddings. The parts partition the
/// pending nodes by stamp, so a node is never counted twice. A missing embedding under the
/// target stamp is its own part, so callers that report config changes can leave it out.
struct PendingPredicates {
    unstamped: &'static str,
    other: &'static str,
    /// Absent for a `None` target, since no stamp equals it.
    missing_embedding: Option<&'static str>,
}

fn pending_predicates(target: Option<i64>) -> PendingPredicates {
    match target {
        Some(_) => PendingPredicates {
            unstamped: "n.embedding_config_id IS NULL",
            other: "(n.embedding_config_id IS NOT NULL AND n.embedding_config_id <> $target_id)",
            missing_embedding: Some("(n.embedding_config_id = $target_id AND n.embedding IS NULL)"),
        },
        None => PendingPredicates {
            unstamped: "n.embedding_config_id IS NULL",
            other: "n.embedding_config_id IS NOT NULL",
            missing_embedding: None,
        },
    }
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
    let preds = pending_predicates(target);
    let count = |pred: &str| -> Result<u64> {
        let query = format!("MATCH (n:Memory) WHERE n.retired_at IS NULL AND {pred} RETURN count(n)");
        let result = match target {
            Some(id) => {
                let mut params = HashMap::new();
                params.insert("target_id".to_owned(), Value::Int64(id));
                layer.execute_query_with_params(&query, params)?
            }
            None => layer.execute_query(&query)?,
        };
        strict_count(&result)
    };
    Ok(PendingCounts {
        unstamped: count(preds.unstamped)?,
        other_stamp: count(preds.other)?,
        missing_embedding: match preds.missing_embedding {
            Some(pred) => count(pred)?,
            None => 0,
        },
    })
}

/// Finds Memory nodes whose `embedding_config_id` does not match the target.
///
/// Returns nodes that have a different config ID, are missing the stamp
/// entirely (NULL), or hold no embedding. The predicate is shared with
/// `count_pending_nodes`.
///
/// A node whose `canonical_id` or `body` is not a string is an error. Skipping it would leave
/// the node unmigrated while the pending count still includes it.
fn scan_pending_nodes(layer: &dyn Layer, target_config_id: i64) -> Result<Vec<PendingNode>> {
    let mut params = HashMap::new();
    params.insert("target_id".to_owned(), Value::Int64(target_config_id));

    let preds = pending_predicates(Some(target_config_id));
    let unstamped_pred = preds.unstamped;
    let other_pred = preds.other;
    // A `Some` target always has this part.
    let missing_pred = preds
        .missing_embedding
        .ok_or_else(|| crate::Error::Reembed("pending predicate lost its missing-embedding part".to_owned()))?;
    let result = layer.execute_query_with_params(
        &format!(
            "MATCH (n:Memory) \
             WHERE n.retired_at IS NULL AND ({unstamped_pred} OR {other_pred} OR {missing_pred}) \
             RETURN n.canonical_id, n.body, n.embedding"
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
            let stored_width = match row.get(2) {
                Some(Value::Vector(v)) => Some(v.len()),
                _ => None,
            };
            Ok(PendingNode {
                canonical_id: cid.to_string(),
                body: body.to_string(),
                stored_width,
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
        let result = grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![vec![Value::Int64(42)]]).unwrap();
        assert_eq!(extract_count(&result), 42);
    }

    fn count_result(cell: Value) -> grafeo::QueryResult {
        grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![vec![cell]]).unwrap()
    }

    #[test]
    fn strict_count_accepts_only_non_negative_int64() {
        assert_eq!(strict_count(&count_result(Value::Int64(7))).unwrap(), 7);
        assert!(strict_count(&count_result(Value::Int64(-1))).is_err());
        assert!(strict_count(&count_result(Value::String("7".into()))).is_err());
        assert!(strict_count(&grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![]).unwrap()).is_err());
        let two_rows = grafeo::QueryResult::from_rows(
            vec!["count(n)".to_owned()],
            vec![vec![Value::Int64(1)], vec![Value::Int64(2)]],
        )
        .unwrap();
        assert!(strict_count(&two_rows).is_err());
    }

    #[test]
    fn pending_predicates_with_a_target_compare_against_it() {
        let preds = pending_predicates(Some(3));
        assert_eq!(preds.unstamped, "n.embedding_config_id IS NULL");
        assert!(preds.other.contains("n.embedding_config_id <> $target_id"));
        let missing = preds.missing_embedding.unwrap();
        assert!(missing.contains("n.embedding_config_id = $target_id"));
        assert!(missing.contains("n.embedding IS NULL"));
    }

    #[test]
    fn pending_predicates_without_a_target_count_every_stamp() {
        let preds = pending_predicates(None);
        assert_eq!(preds.other, "n.embedding_config_id IS NOT NULL");
        assert!(preds.missing_embedding.is_none());
    }

    #[test]
    fn pending_counts_total_adds_both_halves() {
        let counts = PendingCounts {
            unstamped: 2,
            other_stamp: 5,
            missing_embedding: 3,
        };
        assert_eq!(counts.total(), 10);
    }

    #[test]
    fn extract_count_empty_result() {
        let result = grafeo::QueryResult::from_rows(vec!["count(n)".to_owned()], vec![]).unwrap();
        assert_eq!(extract_count(&result), 0);
    }
}
