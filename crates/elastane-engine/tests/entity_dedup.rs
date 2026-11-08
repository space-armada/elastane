//! Verifies the batch deduplication sweep: it drives the fuzzy and semantic
//! scan primitives over a whole layer and *applies* their results — auto-merging
//! high-confidence pairs (collapsing chains onto one survivor), recording
//! review-band `POSSIBLE_DUPLICATE` edges, previewing without mutating in a dry
//! run, and failing loudly when the fuzzy comparison budget is exceeded.

use std::collections::HashMap;
use std::ops::ControlFlow;

use async_trait::async_trait;
use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::entity_fuzzy::EDGE_PROP_DETECTION_METHOD;
use elastane_engine::entity_merge::MERGED_FROM_EDGE_TYPE;
use elastane_engine::entity_semantic::METHOD_SEMANTIC;
use elastane_engine::{DedupConfig, Error, FuzzyScanConfig, LayerStack, dedup_layer};
use elastane_inference::{EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const DIMS: usize = 8;

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn insert_entity(stack: &LayerStack, cid: &str, name: &str, entity_type: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("entity_type".to_owned(), Value::String(entity_type.into()));
    layer(stack).insert_node("Entity", props).unwrap();
}

fn insert_fact(stack: &LayerStack, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    layer(stack).insert_node("Memory", props).unwrap();
}

fn mention(stack: &LayerStack, fact: &str, entity: &str) {
    layer(stack)
        .insert_edge(fact, entity, "MENTIONS", HashMap::new())
        .unwrap();
}

fn is_live(stack: &LayerStack, cid: &str) -> bool {
    layer(stack).node_by_canonical_id(cid).unwrap().is_some()
}

/// Outgoing `(edge_type, target_cid)` edges of `cid`, bypassing the retired
/// filter so the test can see `MERGED_FROM` edges to a soft-marked loser.
fn outgoing(stack: &LayerStack, cid: &str) -> Vec<(String, String)> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[r]->(t) RETURN type(r), t.canonical_id",
            params,
        )
        .unwrap();
    result
        .rows()
        .iter()
        .filter_map(|row| match (row.first(), row.get(1)) {
            (Some(Value::String(ty)), Some(Value::String(t))) => Some((ty.to_string(), t.to_string())),
            _ => None,
        })
        .collect()
}

fn possible_duplicate_method(stack: &LayerStack, a: &str, b: &str) -> Option<String> {
    let (high, low) = if a >= b { (a, b) } else { (b, a) };
    let mut params = HashMap::new();
    params.insert("high".to_owned(), Value::String(high.into()));
    params.insert("low".to_owned(), Value::String(low.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (h {canonical_id: $high})-[r:POSSIBLE_DUPLICATE]->(l {canonical_id: $low}) RETURN properties(r)",
            params,
        )
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Map(map)) => map
            .as_ref()
            .iter()
            .find(|(k, _)| k.to_string() == EDGE_PROP_DETECTION_METHOD)
            .and_then(|(_, v)| match v {
                Value::String(s) => Some(s.to_string()),
                _ => None,
            }),
        _ => None,
    }
}

fn live_entity_count(stack: &LayerStack) -> u64 {
    let result = layer(stack)
        .execute_query("MATCH (n:Entity) WHERE n.retired_at IS NULL RETURN count(n)")
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n as u64,
        _ => 0,
    }
}

/// Maps each text to a unit vector whose angle is keyword-driven, so cosine
/// similarity between two resolution strings is engineered rather than hashed.
/// `variant` adds a fixed offset (`cos(0.55) ~= 0.852`) that lands a pair in the
/// semantic review band; texts sharing a base keyword and no offset are identical
/// (cosine 1.0) and auto-merge.
struct DirectedProvider;

impl DirectedProvider {
    fn angle(text: &str) -> f32 {
        let lower = text.to_lowercase();
        let mut theta = if lower.contains("redis") {
            1.2
        } else if lower.contains("postgres") {
            0.0
        } else {
            2.0
        };
        if lower.contains("variant") {
            theta += 0.55;
        }
        theta
    }

    fn embed_one(text: &str) -> Vec<f32> {
        let theta = Self::angle(text);
        let mut v = vec![0.0f32; DIMS];
        v[0] = theta.cos();
        v[1] = theta.sin();
        v
    }
}

#[async_trait]
impl EmbeddingProvider for DirectedProvider {
    async fn embed(
        &self,
        texts: &[&str],
        _kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> elastane_inference::Result<Vec<Vec<f32>>> {
        let out: Vec<Vec<f32>> = texts.iter().map(|t| Self::embed_one(t)).collect();
        if let Some(cb) = progress
            && let ControlFlow::Break(()) = cb(EmbedProgress {
                completed: texts.len(),
                total: texts.len(),
            })
        {
            return Err(elastane_inference::Error::Cancelled);
        }
        Ok(out)
    }

    fn model_id(&self) -> &str {
        "directed-model"
    }

    fn dimensions(&self) -> usize {
        DIMS
    }
}

async fn run(stack: &mut LayerStack, config: &DedupConfig) -> elastane_engine::DedupLayerResult {
    dedup_layer(stack, LAYER, &DirectedProvider, config, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn fuzzy_auto_merge_collapses_near_duplicate() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");

    let result = run(&mut stack, &DedupConfig::default()).await;

    assert_eq!(result.merges_applied, 1);
    assert_eq!(result.entities_embedded, 2);
    assert_eq!(live_entity_count(&stack), 1, "the near-duplicate is collapsed");

    // The surviving node records a MERGED_FROM edge to the retired loser.
    let survivor = if is_live(&stack, "e:pg") { "e:pg" } else { "e:pgsql" };
    let loser = if survivor == "e:pg" { "e:pgsql" } else { "e:pg" };
    assert!(!is_live(&stack, loser));
    assert!(
        outgoing(&stack, survivor)
            .iter()
            .any(|(ty, t)| ty == MERGED_FROM_EDGE_TYPE && t == loser),
        "survivor records MERGED_FROM to loser"
    );

    // Contract: the sweep's merge reaches the timeline under the sweep's actor. The loser's Delete and the
    // survivor's MERGED_FROM Update commit with the merge and are copied afterwards, so none stays pending and
    // none is judged late.
    let timeline = stack
        .existing_timeline()
        .unwrap()
        .expect("the sweep recorded into a timeline");
    let entries = timeline
        .query_actor(elastane_engine::entity_dedup::DEDUP_ACTOR, std::time::UNIX_EPOCH)
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.entity_id == loser && e.action == elastane_timeline::ChangeAction::Delete),
        "the loser's retirement is recorded: {entries:?}"
    );
    assert!(
        timeline
            .query_actor("outbox-recovery", std::time::UNIX_EPOCH)
            .unwrap()
            .is_empty()
    );
    assert_eq!(elastane_engine::pending_outbox_count(layer(&stack)).unwrap(), 0);
}

#[tokio::test]
async fn semantic_auto_merge_collapses_overlap_free_pair() {
    let mut stack = build_stack();
    // Fuzzy-dissimilar names that both fall in the same semantic angle bucket, so
    // only the semantic tier flags them.
    insert_entity(&stack, "e:a", "the datastore", "Concept");
    insert_entity(&stack, "e:b", "primary record keeper", "Concept");

    let result = run(&mut stack, &DedupConfig::default()).await;

    assert_eq!(result.fuzzy_auto_merges, 0, "names do not fuzzy-match");
    assert_eq!(result.semantic_auto_merges, 1);
    assert_eq!(result.merges_applied, 1);
    assert_eq!(live_entity_count(&stack), 1);
}

#[tokio::test]
async fn semantic_review_band_records_possible_duplicate_edge() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    // Fuzzy-dissimilar name; the mention body carries the `postgres`+`variant`
    // keywords that land the resolution embedding in the semantic review band.
    insert_entity(&stack, "e:store", "Storage engine", "Technology");
    insert_fact(&stack, "f:1", "postgres variant internal details");
    mention(&stack, "f:1", "e:store");

    let result = run(&mut stack, &DedupConfig::default()).await;

    assert_eq!(result.merges_applied, 0, "review band does not merge");
    assert_eq!(result.review_edges_written, 1);
    assert!(is_live(&stack, "e:pg") && is_live(&stack, "e:store"), "both stay live");
    assert_eq!(
        possible_duplicate_method(&stack, "e:pg", "e:store").as_deref(),
        Some(METHOD_SEMANTIC),
    );
}

#[tokio::test]
async fn rejected_pair_is_not_re_flagged_by_the_sweep() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:store", "Storage engine", "Technology");
    insert_fact(&stack, "f:1", "postgres variant internal details");
    mention(&stack, "f:1", "e:store");

    // First sweep flags the review-band pair.
    let first = run(&mut stack, &DedupConfig::default()).await;
    assert_eq!(first.review_edges_written, 1);

    // An operator rejects it, then a second sweep must not re-flag it.
    let write = stack.begin_write(LAYER).unwrap();
    elastane_engine::reject_duplicate(&write, LAYER, "e:pg", "e:store", "test").unwrap();
    write.finish().unwrap();
    let second = run(&mut stack, &DedupConfig::default()).await;
    assert_eq!(second.review_edges_written, 0, "the rejected pair is suppressed");
    assert_eq!(
        possible_duplicate_method(&stack, "e:pg", "e:store"),
        None,
        "no POSSIBLE_DUPLICATE edge is re-created for the rejected pair",
    );
}

/// Catches a sweep that rolls its chunk back when a retired fact mentions the loser. A retired fact has no live copy to
/// carry an audit entry, so its re-anchoring goes through the raw rewrite. The merge must commit, and the retired fact
/// must end up mentioning the survivor.
#[tokio::test]
async fn a_merge_commits_when_a_retired_fact_mentions_the_loser() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:keep", "kubernetes", "Technology");
    insert_entity(&stack, "e:lose", "kubernetesx", "Technology");
    insert_fact(&stack, "f:live-1", "live one");
    insert_fact(&stack, "f:live-2", "live two");
    insert_fact(&stack, "f:old", "retired");
    mention(&stack, "f:live-1", "e:keep");
    mention(&stack, "f:live-2", "e:keep");
    mention(&stack, "f:old", "e:lose");
    layer(&stack).remove_node("f:old").unwrap();

    let result = run(&mut stack, &DedupConfig::default()).await;

    assert_eq!(result.merges_applied, 1);
    assert!(is_live(&stack, "e:keep") && !is_live(&stack, "e:lose"));
    let mentions: Vec<String> = outgoing(&stack, "f:old")
        .into_iter()
        .filter(|(ty, _)| ty == "MENTIONS")
        .map(|(_, target)| target)
        .collect();
    assert_eq!(
        mentions,
        ["e:keep"],
        "the retired fact mentions the survivor, not the loser"
    );
}

#[tokio::test]
async fn chain_of_duplicates_collapses_onto_one_survivor() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:1", "kubernetes", "Technology");
    insert_entity(&stack, "e:2", "kubernetesx", "Technology");
    insert_entity(&stack, "e:3", "kubernetesy", "Technology");

    let result = run(&mut stack, &DedupConfig::default()).await;

    // Three mutually-merging pairs collapse to a single survivor: the first merge
    // retires a node, and the remaining candidates remap through the chain rather
    // than acting on a stale (retired) canonical_id.
    assert_eq!(result.merges_applied, 2);
    assert_eq!(live_entity_count(&stack), 1);
}

#[tokio::test]
async fn dry_run_previews_without_merging_but_still_embeds() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");

    let config = DedupConfig {
        dry_run: true,
        ..DedupConfig::default()
    };
    let result = run(&mut stack, &config).await;

    assert!(result.dry_run);
    assert!(result.merges_planned >= 1);
    assert_eq!(result.merges_applied, 0);
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(
        result.entities_embedded, 2,
        "embeddings are generated even in a dry run"
    );
    assert_eq!(live_entity_count(&stack), 2, "nothing is merged");
    assert!(
        outgoing(&stack, "e:pg").is_empty() && outgoing(&stack, "e:pgsql").is_empty(),
        "no MERGED_FROM or POSSIBLE_DUPLICATE edges written"
    );
}

#[tokio::test]
async fn fails_loudly_when_fuzzy_budget_exceeded() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:1", "alpha", "Technology");
    insert_entity(&stack, "e:2", "beta", "Technology");
    insert_entity(&stack, "e:3", "gamma", "Technology");

    let config = DedupConfig {
        fuzzy: FuzzyScanConfig {
            max_comparisons_per_type: 1,
            ..FuzzyScanConfig::default()
        },
        ..DedupConfig::default()
    };
    let err = dedup_layer(&mut stack, LAYER, &DirectedProvider, &config, None)
        .await
        .unwrap_err();

    assert!(
        matches!(err, Error::FuzzyBudgetExceeded { entities, .. } if entities == 3),
        "expected loud budget error, got {err:?}"
    );
    // The sweep fails before mutating: all three nodes remain live.
    assert_eq!(live_entity_count(&stack), 3);
}

#[tokio::test]
async fn second_run_is_idempotent() {
    let mut stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");

    let first = run(&mut stack, &DedupConfig::default()).await;
    assert_eq!(first.merges_applied, 1);

    let second = run(&mut stack, &DedupConfig::default()).await;
    assert_eq!(second.merges_applied, 0, "nothing new to merge");
    assert_eq!(second.review_edges_written, 0);
    assert_eq!(live_entity_count(&stack), 1);
}

/// Metrics emission for the entity-dedup batch sweep. Uses a local
/// `DebuggingRecorder` per test so the global recorder stays untouched.
mod metrics_tests {
    use super::*;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use metrics_util::{CompositeKey, MetricKind};
    use std::collections::HashMap as StdHashMap;

    type SnapshotEntry = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    );

    fn capture<F: FnOnce()>(body: F) -> Vec<SnapshotEntry> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, body);
        snapshotter.snapshot().into_vec()
    }

    fn counters_named(snapshot: &[SnapshotEntry], name: &str) -> Vec<(StdHashMap<String, String>, u64)> {
        snapshot
            .iter()
            .filter_map(|(ck, _, _, value)| {
                if ck.kind() != MetricKind::Counter || ck.key().name() != name {
                    return None;
                }
                let labels: StdHashMap<String, String> = ck
                    .key()
                    .labels()
                    .map(|l| (l.key().to_string(), l.value().to_string()))
                    .collect();
                match value {
                    DebugValue::Counter(n) => Some((labels, *n)),
                    _ => None,
                }
            })
            .collect()
    }

    fn find_counter(snapshot: &[SnapshotEntry], name: &str, labels: &[(&str, &str)]) -> Option<u64> {
        counters_named(snapshot, name).into_iter().find_map(|(actual, n)| {
            for (k, v) in labels {
                if actual.get(*k).map(String::as_str) != Some(*v) {
                    return None;
                }
            }
            Some(n)
        })
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn apply_sweep_emits_counters_with_expected_labels() {
        let snapshot = capture(|| {
            block_on(async {
                let mut stack = build_stack();
                insert_entity(&stack, "e:pg", "Postgres", "Technology");
                insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");
                dedup_layer(&mut stack, LAYER, &DirectedProvider, &DedupConfig::default(), None)
                    .await
                    .unwrap();
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_sweeps_total",
                &[("layer", LAYER), ("mode", "apply"), ("outcome", "ok")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_entities_embedded_total",
                &[("layer", LAYER)]
            ),
            Some(2),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_candidates_total",
                &[("layer", LAYER), ("tier", "fuzzy"), ("decision", "auto_merge")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "applied")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "planned")],
            ),
            Some(1),
        );
        // No error path on a happy sweep.
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_sweeps_total",
                &[("layer", LAYER), ("mode", "apply"), ("outcome", "error")],
            ),
            None,
        );
    }

    #[test]
    fn dry_run_sweep_labels_mode_as_preview() {
        let snapshot = capture(|| {
            block_on(async {
                let mut stack = build_stack();
                insert_entity(&stack, "e:pg", "Postgres", "Technology");
                insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");
                let config = DedupConfig {
                    dry_run: true,
                    ..DedupConfig::default()
                };
                dedup_layer(&mut stack, LAYER, &DirectedProvider, &config, None)
                    .await
                    .unwrap();
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_sweeps_total",
                &[("layer", LAYER), ("mode", "preview"), ("outcome", "ok")],
            ),
            Some(1),
        );
        // Embeddings still ran in dry-run mode, so the candidate-finding
        // counters still increment; only the applied-merges counter stays at 0.
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_candidates_total",
                &[("layer", LAYER), ("tier", "fuzzy"), ("decision", "auto_merge")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "applied")],
            ),
            Some(0),
        );
    }

    #[test]
    fn failed_sweep_emits_error_outcome_and_no_work_counters() {
        let snapshot = capture(|| {
            block_on(async {
                let mut stack = build_stack();
                // Layer not added to the stack — sweep errors out before any work.
                let err = dedup_layer(
                    &mut stack,
                    "missing-layer",
                    &DirectedProvider,
                    &DedupConfig::default(),
                    None,
                )
                .await
                .unwrap_err();
                assert!(matches!(err, Error::LayerNotFound { .. }));
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_entity_dedup_sweeps_total",
                &[("layer", "missing-layer"), ("mode", "apply"), ("outcome", "error")],
            ),
            Some(1),
        );
        assert!(
            counters_named(&snapshot, "elastane_entity_dedup_entities_embedded_total").is_empty(),
            "no work counters on the error path",
        );
        assert!(
            counters_named(&snapshot, "elastane_entity_dedup_merges_total").is_empty(),
            "no work counters on the error path",
        );
    }
}
