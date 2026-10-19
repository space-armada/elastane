use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::reembed::{ReembedConfig, reembed_layer};
use elastane_inference::{EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use elastane_layer::SeparateDbLayer;

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

/// Insert a Memory node with a body, embedding vector, and config ID.
fn insert_memory(l: &dyn Layer, cid: &str, body: &str, embedding: &[f32], config_id: i64) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    props.insert("embedding_config_id".to_owned(), Value::Int64(config_id));
    l.insert_node("Memory", props).unwrap();
}

/// Read a node's embedding_config_id.
fn read_config_id(l: &dyn Layer, cid: &str) -> Option<i64> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = l
        .execute_query_with_params(
            "MATCH (n:Memory WHERE n.canonical_id = $cid) RETURN n.embedding_config_id",
            params,
        )
        .unwrap();
    result.rows().first().and_then(|row| match row.first() {
        Some(Value::Int64(n)) => Some(*n),
        _ => None,
    })
}

/// Read a node's embedding vector.
fn read_embedding(l: &dyn Layer, cid: &str) -> Option<Vec<f32>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = l
        .execute_query_with_params(
            "MATCH (n:Memory WHERE n.canonical_id = $cid) RETURN n.embedding",
            params,
        )
        .unwrap();
    result.rows().first().and_then(|row| match row.first() {
        Some(Value::Vector(v)) => Some(v.to_vec()),
        _ => None,
    })
}

/// A mock embedding provider that returns deterministic vectors.
struct MockProvider {
    dimensions: usize,
}

impl MockProvider {
    fn new(dimensions: usize) -> Self {
        Self { dimensions }
    }
}

#[async_trait]
impl EmbeddingProvider for MockProvider {
    async fn embed(
        &self,
        texts: &[&str],
        _kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> elastane_inference::Result<Vec<Vec<f32>>> {
        let mut results = Vec::with_capacity(texts.len());
        for (i, text) in texts.iter().enumerate() {
            // Deterministic: hash text length into a vector.
            let mut vec = vec![0.0f32; self.dimensions];
            if !vec.is_empty() {
                vec[0] = text.len() as f32;
            }
            results.push(vec);

            if let Some(cb) = progress {
                if let ControlFlow::Break(()) = cb(EmbedProgress {
                    completed: i + 1,
                    total: texts.len(),
                }) {
                    return Err(elastane_inference::Error::Cancelled);
                }
            }
        }
        Ok(results)
    }

    fn model_id(&self) -> &str {
        "mock-model"
    }

    fn dimensions(&self) -> usize {
        self.dimensions
    }
}

// ── basic migration ──────────────────────────────────────────

#[tokio::test]
async fn reembed_migrates_nodes_with_mismatched_config() {
    let l = layer("re_basic", 0);
    // Old config ID = 1, target = 2.
    insert_memory(&l, "m-1", "hello world", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "m-2", "goodbye", &[0.0, 1.0, 0.0], 1);

    l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    assert_eq!(result.nodes_pending, 2);
    assert_eq!(result.nodes_migrated, 2);
    assert_eq!(result.nodes_skipped, 0);
    assert!(!result.index_rebuilt);
    assert!(!result.dimension_change);

    // Both nodes should now have config_id = 2.
    assert_eq!(read_config_id(&l, "m-1"), Some(2));
    assert_eq!(read_config_id(&l, "m-2"), Some(2));

    // Embeddings should have been replaced by the mock provider.
    let emb1 = read_embedding(&l, "m-1").unwrap();
    assert_eq!(emb1[0], 11.0); // "hello world".len() = 11
    let emb2 = read_embedding(&l, "m-2").unwrap();
    assert_eq!(emb2[0], 7.0); // "goodbye".len() = 7
}

// ── skips already-migrated nodes ─────────────────────────────

#[tokio::test]
async fn reembed_skips_already_migrated_nodes() {
    let l = layer("re_skip", 0);
    insert_memory(&l, "m-1", "old node", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "m-2", "new node", &[0.0, 1.0, 0.0], 2); // already at target

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    assert_eq!(result.nodes_pending, 1);
    assert_eq!(result.nodes_migrated, 1);
    assert_eq!(result.nodes_skipped, 1);

    // m-1 updated, m-2 untouched.
    assert_eq!(read_config_id(&l, "m-1"), Some(2));
    assert_eq!(read_config_id(&l, "m-2"), Some(2));

    // m-2's embedding should be unchanged.
    let emb2 = read_embedding(&l, "m-2").unwrap();
    assert_eq!(emb2, vec![0.0, 1.0, 0.0]);
}

// ── resumption after partial migration ───────────────────────

#[tokio::test]
async fn reembed_resumes_after_partial_migration() {
    let l = layer("re_resume", 0);
    insert_memory(&l, "m-1", "first", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "m-2", "second", &[0.0, 1.0, 0.0], 1);
    insert_memory(&l, "m-3", "third", &[0.0, 0.0, 1.0], 1);

    let provider = MockProvider::new(3);

    // Simulate partial migration: manually update m-1 to target config.
    {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String("m-1".into()));
        params.insert("config_id".to_owned(), Value::Int64(2));
        l.execute_query_with_params(
            "MATCH (n:Memory WHERE n.canonical_id = $cid) SET n.embedding_config_id = $config_id",
            params,
        )
        .unwrap();
    }

    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    // Only m-2 and m-3 should be migrated.
    assert_eq!(result.nodes_pending, 2);
    assert_eq!(result.nodes_migrated, 2);
    assert_eq!(result.nodes_skipped, 1);
}

// ── dry run ──────────────────────────────────────────────────

#[tokio::test]
async fn reembed_dry_run_does_not_modify() {
    let l = layer("re_dry", 0);
    insert_memory(&l, "m-1", "hello", &[1.0, 0.0, 0.0], 1);

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: true,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    // Dry run reports the would-be count via nodes_pending.
    assert_eq!(result.nodes_pending, 1);
    assert_eq!(result.nodes_migrated, 0);
    assert_eq!(result.nodes_skipped, 0);
    assert!(!result.index_rebuilt);

    // Node should still have old config ID.
    assert_eq!(read_config_id(&l, "m-1"), Some(1));

    // Embedding unchanged.
    let emb = read_embedding(&l, "m-1").unwrap();
    assert_eq!(emb, vec![1.0, 0.0, 0.0]);
}

// ── dimension change triggers auto-rebuild ───────────────────

#[tokio::test]
async fn reembed_dimension_change_triggers_index_rebuild() {
    let l = layer("re_dim", 0);
    insert_memory(&l, "m-1", "hello", &[1.0, 0.0, 0.0], 1);
    l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
        .unwrap();

    // New provider has 4 dimensions (was 3).
    let provider = MockProvider::new(4);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false, // not requested, but should auto-rebuild
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    assert_eq!(result.nodes_pending, 1);
    assert_eq!(result.nodes_migrated, 1);
    assert!(result.index_rebuilt);
    assert!(result.dimension_change);

    // Embedding should now be 4-dimensional.
    let emb = read_embedding(&l, "m-1").unwrap();
    assert_eq!(emb.len(), 4);
}

// ── retired nodes ────────────────────────────────────────────

/// Marks a node retired.
fn retire(l: &dyn Layer, cid: &str) {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    l.execute_query_with_params(
        "MATCH (n:Memory WHERE n.canonical_id = $cid) SET n.retired_at = 1",
        params,
    )
    .unwrap();
}

fn run_config(target: i64, dry_run: bool) -> ReembedConfig {
    ReembedConfig {
        target_config_id: target,
        rebuild_index: false,
        dry_run,
    }
}

#[tokio::test]
async fn reembed_dry_run_counts_retired_vectors_without_clearing() {
    let l = layer("re_retired_dry", 0);
    insert_memory(&l, "live", "hello", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "gone", "bye", &[0.0, 1.0, 0.0], 1);
    retire(&l, "gone");

    let result = reembed_layer(&l, &MockProvider::new(4), &run_config(2, true), None)
        .await
        .unwrap();

    assert_eq!(result.retired_cleared, 1);
    assert_eq!(read_embedding(&l, "gone"), Some(vec![0.0, 1.0, 0.0]));
    assert_eq!(read_config_id(&l, "gone"), Some(1));
}

#[tokio::test]
async fn reembed_clears_retired_vectors_and_the_index_builds_at_the_new_width() {
    let l = layer("re_retired_clear", 0);
    insert_memory(&l, "live", "hello", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "gone", "bye", &[0.0, 1.0, 0.0], 1);
    retire(&l, "gone");

    let result = reembed_layer(&l, &MockProvider::new(4), &run_config(2, false), None)
        .await
        .unwrap();

    assert_eq!(result.retired_cleared, 1);
    assert_eq!(result.nodes_migrated, 1);
    assert!(result.dimension_change);
    assert_eq!(read_embedding(&l, "gone"), None);
    assert_eq!(read_config_id(&l, "gone"), None);
    assert_eq!(read_embedding(&l, "live").map(|v| v.len()), Some(4));
    assert_eq!(read_config_id(&l, "live"), Some(2));
    l.create_vector_index("Memory", "embedding", Some(4), Some("cosine"))
        .unwrap();

    // A second run has nothing left to clear or migrate.
    let again = reembed_layer(&l, &MockProvider::new(4), &run_config(2, false), None)
        .await
        .unwrap();
    assert_eq!(again.retired_cleared, 0);
    assert_eq!(again.nodes_pending, 0);
}

#[tokio::test]
async fn reembed_keeps_a_retired_vector_already_at_the_target() {
    let l = layer("re_retired_keep", 0);
    insert_memory(&l, "gone", "bye", &[0.0, 1.0, 0.0], 2);
    retire(&l, "gone");

    let result = reembed_layer(&l, &MockProvider::new(3), &run_config(2, false), None)
        .await
        .unwrap();

    assert_eq!(result.retired_cleared, 0);
    assert_eq!(read_embedding(&l, "gone"), Some(vec![0.0, 1.0, 0.0]));
}

#[tokio::test]
async fn reembed_fails_loudly_when_a_skipped_node_keeps_the_old_width() {
    let l = layer("re_mixed", 0);
    insert_memory(&l, "live", "hello", &[1.0, 0.0, 0.0], 1);
    // Stamped with the target, so reembed skips it, yet it holds a 3-wide vector.
    insert_memory(&l, "odd", "odd", &[1.0, 0.0, 0.0], 2);

    let err = reembed_layer(&l, &MockProvider::new(4), &run_config(2, false), None)
        .await
        .unwrap_err()
        .to_string();

    assert!(err.contains("re_mixed"), "{err}");
    assert!(err.contains("4 dimensions"), "{err}");
}

// ── rebuild-index flag ───────────────────────────────────────

#[tokio::test]
async fn reembed_rebuild_index_flag() {
    let l = layer("re_rebuild", 0);
    insert_memory(&l, "m-1", "hello", &[1.0, 0.0, 0.0], 1);
    l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: true,
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    assert_eq!(result.nodes_pending, 1);
    assert_eq!(result.nodes_migrated, 1);
    assert!(result.index_rebuilt);
    assert!(!result.dimension_change);

    // Search should still work after rebuild.
    let emb = read_embedding(&l, "m-1").unwrap();
    let hits = l.vector_search("Memory", "embedding", &emb, 1, None, None).unwrap();
    assert_eq!(hits.len(), 1);
}

// ── progress callback ────────────────────────────────────────

#[tokio::test]
async fn reembed_invokes_progress_callback() {
    let l = layer("re_progress", 0);
    insert_memory(&l, "m-1", "alpha", &[1.0, 0.0, 0.0], 1);
    insert_memory(&l, "m-2", "beta", &[0.0, 1.0, 0.0], 1);

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: false,
    };

    let progress_count = Arc::new(AtomicUsize::new(0));
    let counter = progress_count.clone();
    let callback = move |_progress: EmbedProgress| -> ControlFlow<()> {
        counter.fetch_add(1, Ordering::SeqCst);
        ControlFlow::Continue(())
    };

    let result = reembed_layer(&l, &provider, &config, Some(&callback)).await.unwrap();

    assert_eq!(result.nodes_pending, 2);
    assert_eq!(result.nodes_migrated, 2);
    assert!(progress_count.load(Ordering::SeqCst) > 0);
}

// ── no-op when all nodes already migrated ────────────────────

#[tokio::test]
async fn reembed_no_op_when_all_migrated() {
    let l = layer("re_noop", 0);
    insert_memory(&l, "m-1", "hello", &[1.0, 0.0, 0.0], 2);
    insert_memory(&l, "m-2", "world", &[0.0, 1.0, 0.0], 2);

    let provider = MockProvider::new(3);
    let config = ReembedConfig {
        target_config_id: 2,
        rebuild_index: false,
        dry_run: false,
    };

    let result = reembed_layer(&l, &provider, &config, None).await.unwrap();

    assert_eq!(result.nodes_pending, 0);
    assert_eq!(result.nodes_migrated, 0);
    assert_eq!(result.nodes_skipped, 2);
    assert!(!result.index_rebuilt);
}

// ── nodes with no embedding ──────────────────────────────────

/// Insert a Memory node that holds no embedding, as a provider-less write leaves it.
fn insert_without_embedding(l: &dyn Layer, cid: &str, body: &str, config_id: Option<i64>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    if let Some(id) = config_id {
        props.insert("embedding_config_id".to_owned(), Value::Int64(id));
    }
    l.insert_node("Memory", props).unwrap();
}

#[tokio::test]
async fn reembed_selects_nodes_with_no_embedding_even_when_stamped_at_the_target() {
    let l = layer("re_missing", 0);
    insert_memory(&l, "m-ok", "has a vector", &[1.0, 0.0, 0.0], 2);
    // Stamped at the target, but the vector is gone.
    insert_without_embedding(&l, "m-stamped", "stamped but empty", Some(2));
    insert_without_embedding(&l, "m-unstamped", "never embedded", None);

    let provider = MockProvider::new(3);
    let result = reembed_layer(&l, &provider, &run_config(2, false), None).await.unwrap();

    assert_eq!(result.nodes_pending, 2);
    assert_eq!(result.nodes_migrated, 2);
    assert_eq!(result.nodes_skipped, 1);
    assert_eq!(read_embedding(&l, "m-stamped").unwrap()[0], 17.0);
    assert_eq!(read_embedding(&l, "m-unstamped").unwrap()[0], 14.0);
    assert_eq!(read_config_id(&l, "m-unstamped"), Some(2));
    // The node that already had a vector is untouched.
    assert_eq!(read_embedding(&l, "m-ok").unwrap(), vec![1.0, 0.0, 0.0]);
}

#[test]
fn pending_count_includes_nodes_with_no_embedding_without_double_counting() {
    let l = layer("re_count", 0);
    insert_memory(&l, "m-ok", "has a vector", &[1.0, 0.0, 0.0], 2);
    insert_memory(&l, "m-old", "old config", &[1.0, 0.0, 0.0], 1);
    insert_without_embedding(&l, "m-stamped", "stamped but empty", Some(2));
    insert_without_embedding(&l, "m-other", "other stamp, empty", Some(1));
    insert_without_embedding(&l, "m-unstamped", "never embedded", None);

    let counts = elastane_engine::reembed::count_pending_nodes(&l, Some(2)).unwrap();
    assert_eq!(counts.unstamped, 1);
    // Only the node stamped with another id is a config change.
    assert_eq!(counts.other_stamp, 2);
    assert_eq!(counts.missing_embedding, 1);
    assert_eq!(counts.total(), 4);

    // Sync-check counts with the same function.
    let none = elastane_engine::reembed::count_pending_nodes(&l, None).unwrap();
    assert_eq!(none.total(), 5);
}
