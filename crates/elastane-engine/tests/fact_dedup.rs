//! Verifies the batch fact-dedup sweep: it drives the semantic scan over a whole
//! layer, gates every merge behind the verifier, applies the merge-eligible pairs
//! (collapsing chains onto one survivor), records review-band `POSSIBLE_DUPLICATE`
//! edges for ambiguous pairs, and previews without mutating in a dry run.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::{Error, FactDedupConfig, FactVerifyConfig, LayerStack, fact_dedup_layer};
use elastane_inference::FakeFactVerifier;
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const DIMS: usize = 8;
const CONFIG: i64 = 1;

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    let l = stack.get_layer(LAYER).unwrap();
    l.create_vector_index("Memory", "embedding", Some(DIMS), Some("cosine"))
        .unwrap();
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

/// Unit vector at angle `theta`; cosine similarity between two such is
/// `cos(theta_a - theta_b)`, so a test can engineer recall scores. Angles within
/// ~0.64 rad clear the 0.80 recall floor.
fn unit(theta: f32) -> Vec<f32> {
    let mut v = vec![0.0f32; DIMS];
    v[0] = theta.cos();
    v[1] = theta.sin();
    v
}

/// Inserts a `Memory` fact with an explicit body and a near-identical embedding so
/// the semantic scan recalls it as a candidate of any other inserted fact.
fn insert_fact(stack: &LayerStack, cid: &str, body: &str, theta: f32) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("memory_type".to_owned(), Value::String("semantic".into()));
    props.insert("embedding".to_owned(), Value::from(unit(theta).as_slice()));
    props.insert("embedding_config_id".to_owned(), Value::Int64(CONFIG));
    layer(stack).insert_node("Memory", props).unwrap();
    layer(stack).rebuild_vector_index("Memory", "embedding").unwrap();
}

fn is_live(stack: &LayerStack, cid: &str) -> bool {
    layer(stack).node_by_canonical_id(cid).unwrap().is_some()
}

fn live_fact_count(stack: &LayerStack) -> u64 {
    let result = layer(stack)
        .execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN count(n)")
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n as u64,
        _ => 0,
    }
}

fn possible_duplicate_count(stack: &LayerStack) -> i64 {
    let result = layer(stack)
        .execute_query("MATCH ()-[r:POSSIBLE_DUPLICATE]->() RETURN count(r)")
        .unwrap();
    match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n,
        _ => 0,
    }
}

#[tokio::test]
async fn same_pair_merges() {
    let mut stack = build_stack();
    // One body is a substring of the other, so the verifier returns Same (0.95).
    insert_fact(&stack, "m1", "MVCC", 0.0);
    insert_fact(&stack, "m2", "Postgres uses MVCC", 0.1);

    let result = fact_dedup_layer(
        &mut stack,
        LAYER,
        &FakeFactVerifier,
        &FactDedupConfig::for_config(CONFIG),
    )
    .await
    .unwrap();

    assert_eq!(result.merge_eligible, 1);
    assert_eq!(result.merges_applied, 1);
    assert_eq!(result.merges_skipped, 0);
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(live_fact_count(&stack), 1, "the loser is retired");

    // Contract: a merge reaches the timeline under the sweep's actor and leaves nothing pending.
    let timeline = stack
        .existing_timeline()
        .unwrap()
        .expect("the sweep recorded into a timeline");
    let entries = timeline
        .query_actor(elastane_engine::FACT_DEDUP_ACTOR, std::time::UNIX_EPOCH)
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.action == elastane_timeline::ChangeAction::Delete),
        "the loser's retirement is recorded: {entries:?}"
    );
    assert_eq!(elastane_engine::pending_outbox_count(layer(&stack)).unwrap(), 0);
}

#[tokio::test]
async fn ambiguous_pair_reviews_without_merging() {
    let mut stack = build_stack();
    // Shares a token, neither is a substring, no negation → Ambiguous → review.
    insert_fact(&stack, "m1", "cats sleep often", 0.0);
    insert_fact(&stack, "m2", "cats hunt mice", 0.1);

    let result = fact_dedup_layer(
        &mut stack,
        LAYER,
        &FakeFactVerifier,
        &FactDedupConfig::for_config(CONFIG),
    )
    .await
    .unwrap();

    assert_eq!(result.ambiguous, 1);
    assert_eq!(result.merge_eligible, 0);
    assert_eq!(result.merges_applied, 0);
    assert_eq!(result.review_edges_written, 1);
    assert_eq!(possible_duplicate_count(&stack), 1);
    assert!(is_live(&stack, "m1") && is_live(&stack, "m2"), "both stay live");
}

#[tokio::test]
async fn chained_same_collapses_to_one_survivor() {
    let mut stack = build_stack();
    // Three identical-body facts: every pair is Same, so the ladder proposes all
    // three pairs. The chain-remap must collapse them onto one survivor rather
    // than failing or skipping a merge when an endpoint is already retired.
    insert_fact(&stack, "m1", "Postgres uses MVCC", 0.0);
    insert_fact(&stack, "m2", "Postgres uses MVCC", 0.0);
    insert_fact(&stack, "m3", "Postgres uses MVCC", 0.0);

    let result = fact_dedup_layer(
        &mut stack,
        LAYER,
        &FakeFactVerifier,
        &FactDedupConfig::for_config(CONFIG),
    )
    .await
    .unwrap();

    assert_eq!(result.merge_eligible, 3, "all three ordered pairs are Same");
    assert_eq!(result.merges_applied, 2);
    assert_eq!(
        result.merges_skipped, 1,
        "the pair whose endpoints both remapped is skipped"
    );
    assert_eq!(live_fact_count(&stack), 1, "the chain collapses onto one survivor");
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    let mut stack = build_stack();
    insert_fact(&stack, "m1", "MVCC", 0.0);
    insert_fact(&stack, "m2", "Postgres uses MVCC", 0.1);
    insert_fact(&stack, "m3", "cats sleep often", 0.2);
    insert_fact(&stack, "m4", "cats hunt mice", 0.25);

    let config = FactDedupConfig {
        verify: FactVerifyConfig {
            dry_run: true,
            ..Default::default()
        },
        ..FactDedupConfig::for_config(CONFIG)
    };
    let result = fact_dedup_layer(&mut stack, LAYER, &FakeFactVerifier, &config)
        .await
        .unwrap();

    assert!(result.dry_run);
    assert!(result.merge_eligible >= 1, "a merge is planned");
    assert!(result.review_edges_planned >= 1, "a review is planned");
    assert_eq!(result.merges_applied, 0);
    assert_eq!(result.review_edges_written, 0);
    assert_eq!(live_fact_count(&stack), 4, "nothing retired");
    assert_eq!(possible_duplicate_count(&stack), 0, "no edge written");
}

/// Metrics emission for the fact-dedup batch sweep. Uses a local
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
                insert_fact(&stack, "m1", "MVCC", 0.0);
                insert_fact(&stack, "m2", "Postgres uses MVCC", 0.1);
                fact_dedup_layer(
                    &mut stack,
                    LAYER,
                    &FakeFactVerifier,
                    &FactDedupConfig::for_config(CONFIG),
                )
                .await
                .unwrap();
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_sweeps_total",
                &[("layer", LAYER), ("mode", "apply"), ("outcome", "ok")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_facts_scanned_total",
                &[("layer", LAYER)]
            ),
            Some(2),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_candidates_total",
                &[("layer", LAYER), ("status", "recalled")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_verdicts_total",
                &[("layer", LAYER), ("verdict", "same")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "applied")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "planned")],
            ),
            Some(1),
        );
    }

    #[test]
    fn dry_run_sweep_labels_mode_as_preview() {
        let snapshot = capture(|| {
            block_on(async {
                let mut stack = build_stack();
                insert_fact(&stack, "m1", "MVCC", 0.0);
                insert_fact(&stack, "m2", "Postgres uses MVCC", 0.1);
                let config = FactDedupConfig {
                    verify: FactVerifyConfig {
                        dry_run: true,
                        ..Default::default()
                    },
                    ..FactDedupConfig::for_config(CONFIG)
                };
                fact_dedup_layer(&mut stack, LAYER, &FakeFactVerifier, &config)
                    .await
                    .unwrap();
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_sweeps_total",
                &[("layer", LAYER), ("mode", "preview"), ("outcome", "ok")],
            ),
            Some(1),
        );
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_merges_total",
                &[("layer", LAYER), ("outcome", "planned")],
            ),
            Some(1),
        );
        // Apply step never ran, so no applied merges.
        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_merges_total",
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
                let err = fact_dedup_layer(
                    &mut stack,
                    "missing-layer",
                    &FakeFactVerifier,
                    &FactDedupConfig::for_config(CONFIG),
                )
                .await
                .unwrap_err();
                assert!(matches!(err, Error::LayerNotFound { .. }));
            });
        });

        assert_eq!(
            find_counter(
                &snapshot,
                "elastane_fact_dedup_sweeps_total",
                &[("layer", "missing-layer"), ("mode", "apply"), ("outcome", "error")],
            ),
            Some(1),
        );
        assert!(
            counters_named(&snapshot, "elastane_fact_dedup_facts_scanned_total").is_empty(),
            "no work counters on the error path",
        );
        assert!(
            counters_named(&snapshot, "elastane_fact_dedup_merges_total").is_empty(),
            "no work counters on the error path",
        );
    }
}
