use std::collections::HashMap;
use std::sync::Arc;

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use grafeo::Value;

use elastane_core::{ConflictPolicy, LayerId, Priority, RankingPolicy, SearchHit};
use elastane_engine::{DatabaseManager, LayerSearchResult, LayerStack, fuse_cross_layer};
use elastane_layer::SeparateDbLayer;

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

fn seed_layer(layer: &SeparateDbLayer, prefix: &str, count: usize) {
    for i in 0..count {
        layer
            .insert(&format!(
                "INSERT (:Item {{canonical_id: '{prefix}-{i}', name: 'item_{i}', updated_at: {i}}})"
            ))
            .unwrap();
    }
}

fn build_stack(layer_count: usize, nodes_per_layer: usize) -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    for i in 0..layer_count {
        let l = layer(&format!("layer_{i}"), i as i32);
        seed_layer(&l, &format!("L{i}"), nodes_per_layer);
        stack.add_layer(Box::new(l));
    }
    stack
}

/// Build a stack where every layer has the same canonical_ids (full overlap).
fn build_overlapping_stack(layer_count: usize, nodes_per_layer: usize) -> LayerStack {
    let mut stack = LayerStack::in_memory_audited();
    for i in 0..layer_count {
        let l = layer(&format!("layer_{i}"), i as i32);
        seed_layer(&l, "shared", nodes_per_layer);
        stack.add_layer(Box::new(l));
    }
    stack
}

/// Build a stack with a given overlap ratio (0.0 = unique, 1.0 = fully overlapping).
fn build_partial_overlap_stack(layer_count: usize, nodes_per_layer: usize, overlap_ratio: f64) -> LayerStack {
    let shared_count = (nodes_per_layer as f64 * overlap_ratio) as usize;
    let unique_count = nodes_per_layer - shared_count;

    let mut stack = LayerStack::in_memory_audited();
    for i in 0..layer_count {
        let l = layer(&format!("layer_{i}"), i as i32);
        // Shared canonical_ids across layers.
        seed_layer(&l, "shared", shared_count);
        // Unique canonical_ids per layer.
        seed_layer(&l, &format!("L{i}"), unique_count);
        stack.add_layer(Box::new(l));
    }
    stack
}

const QUERY: &str = "MATCH (n:Item) RETURN n";

// ── Fan-out by layer count ────────────────────────────────────

fn bench_fan_out_by_layer_count(c: &mut Criterion) {
    let mut group = c.benchmark_group("fan_out_by_layer_count");

    for layer_count in [2, 5, 10] {
        let stack = build_stack(layer_count, 50);

        group.bench_function(format!("{layer_count}_layers"), |b| {
            b.iter(|| black_box(stack.query(QUERY).unwrap()));
        });
    }

    group.finish();
}

// ── Fan-out by result size ────────────────────────────────────

fn bench_fan_out_by_result_size(c: &mut Criterion) {
    let mut group = c.benchmark_group("fan_out_by_result_size");

    for result_size in [10, 50, 200] {
        let stack = build_stack(5, result_size);

        group.bench_function(format!("{result_size}_per_layer"), |b| {
            b.iter(|| black_box(stack.query(QUERY).unwrap()));
        });
    }

    group.finish();
}

// ── Conflict policy comparison ────────────────────────────────

fn bench_conflict_policy_comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("conflict_policy");

    // Use overlapping canonical_ids to exercise dedup logic.
    let mut stack = build_overlapping_stack(5, 50);

    stack.set_conflict_policy(ConflictPolicy::HigherPriorityWins);
    group.bench_function("higher_priority_wins", |b| {
        b.iter(|| black_box(stack.query(QUERY).unwrap()));
    });

    stack.set_conflict_policy(ConflictPolicy::MostRecentWins);
    group.bench_function("most_recent_wins", |b| {
        b.iter(|| black_box(stack.query(QUERY).unwrap()));
    });

    stack.set_conflict_policy(ConflictPolicy::ReturnAll);
    group.bench_function("return_all", |b| {
        b.iter(|| black_box(stack.query(QUERY).unwrap()));
    });

    stack.set_conflict_policy(ConflictPolicy::Custom(Arc::new(|candidates| candidates[0].clone())));
    group.bench_function("custom_pick_first", |b| {
        b.iter(|| black_box(stack.query(QUERY).unwrap()));
    });

    group.finish();
}

// ── Deduplication ratio impact ────────────────────────────────

fn bench_dedup_ratio(c: &mut Criterion) {
    let mut group = c.benchmark_group("dedup_ratio");

    for (label, ratio) in [("0pct_overlap", 0.0), ("50pct_overlap", 0.5), ("100pct_overlap", 1.0)] {
        let stack = build_partial_overlap_stack(5, 50, ratio);

        group.bench_function(label, |b| {
            b.iter(|| black_box(stack.query(QUERY).unwrap()));
        });
    }

    group.finish();
}

// ── Database overhead: disk-based open + query ───────────────

fn build_disk_stack(base_dir: &std::path::Path, layer_count: usize, nodes_per_layer: usize) -> LayerStack {
    let mut mgr = DatabaseManager::open(base_dir).unwrap();
    let mut stack = LayerStack::in_memory_audited();

    for i in 0..layer_count {
        let name = format!("layer_{i}");
        let id = LayerId::new(&name).unwrap();
        let _db = mgr.open_layer(&id).unwrap();
        let l = SeparateDbLayer::open(base_dir, id, Priority::new(i as i32)).unwrap();
        seed_disk_layer(&l, &format!("L{i}"), nodes_per_layer);
        stack.add_layer(Box::new(l));
    }
    stack
}

fn seed_disk_layer(layer: &SeparateDbLayer, prefix: &str, count: usize) {
    for i in 0..count {
        layer
            .insert(&format!(
                "INSERT (:Item {{canonical_id: '{prefix}-{i}', name: 'item_{i}', updated_at: {i}}})"
            ))
            .unwrap();
    }
}

fn bench_disk_db_open(c: &mut Criterion) {
    let mut group = c.benchmark_group("disk_db_open");

    for layer_count in [2, 5, 10] {
        group.bench_function(format!("{layer_count}_layers"), |b| {
            b.iter_with_setup(
                || tempfile::tempdir().unwrap(),
                |tmp| {
                    let mut mgr = DatabaseManager::open(tmp.path()).unwrap();
                    for i in 0..layer_count {
                        let name = format!("layer_{i}");
                        let id = LayerId::new(&name).unwrap();
                        black_box(mgr.open_layer(&id).unwrap());
                    }
                },
            );
        });
    }

    group.finish();
}

fn bench_disk_db_query(c: &mut Criterion) {
    let mut group = c.benchmark_group("disk_db_query");

    for layer_count in [2, 5, 10] {
        let tmp = tempfile::tempdir().unwrap();
        let stack = build_disk_stack(tmp.path(), layer_count, 50);

        group.bench_function(format!("{layer_count}_layers"), |b| {
            b.iter(|| black_box(stack.query(QUERY).unwrap()));
        });
    }

    group.finish();
}

fn bench_disk_db_overhead_report(c: &mut Criterion) {
    use std::io::Write;

    c.bench_function("disk_db_overhead_report", |b| {
        b.iter_with_setup(
            || tempfile::tempdir().unwrap(),
            |tmp| {
                let base = tmp.path();
                let mut mgr = DatabaseManager::open(base).unwrap();

                for count in [2, 5, 10] {
                    // Open `count` databases and seed them.
                    let mut layers: Vec<SeparateDbLayer> = Vec::new();
                    for i in 0..count {
                        let name = format!("bench_{count}_{i}");
                        let id = LayerId::new(&name).unwrap();
                        let _ = mgr.get_or_open_layer(&id).unwrap();
                        let l = SeparateDbLayer::open(base, id, Priority::new(i)).unwrap();
                        seed_disk_layer(&l, &format!("L{i}"), 100);
                        layers.push(l);
                    }

                    // Measure fd count (macOS / Linux).
                    let fd_count = count_open_fds();
                    let rss_kb = resident_memory_kb();
                    let _ = writeln!(
                        std::io::stderr(),
                        "[overhead] {count} databases: fds={fd_count}, rss={rss_kb} KB"
                    );
                }
            },
        );
    });
}

#[cfg(target_os = "macos")]
fn count_open_fds() -> usize {
    // /dev/fd lists open file descriptors on macOS.
    std::fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn count_open_fds() -> usize {
    0
}

fn resident_memory_kb() -> u64 {
    // Use rusage to get max RSS.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            // On macOS, ru_maxrss is in bytes; on Linux, in KB.
            if cfg!(target_os = "macos") {
                usage.ru_maxrss as u64 / 1024
            } else {
                usage.ru_maxrss as u64
            }
        } else {
            0
        }
    }
}

// ── Provenance dedup helpers ─────────────────────────────────

/// Builds a `SearchHit` with no materialization provenance.
fn plain_hit(cid: &str, node_id: u64, score: f64) -> SearchHit {
    SearchHit {
        canonical_id: Some(cid.to_owned()),
        node_id: grafeo::NodeId::new(node_id),
        score,
        label: "Doc".to_owned(),
        properties: HashMap::new(),
    }
}

/// Builds a `SearchHit` with materialization provenance properties.
fn materialized_bench_hit(cid: &str, node_id: u64, score: f64, source_layers: &[&str]) -> SearchHit {
    let mut properties = HashMap::new();
    properties.insert(
        "_provenance_materialization_type".to_owned(),
        Value::String("consensus".into()),
    );
    properties.insert(
        "_provenance_materialized_from".to_owned(),
        Value::String(source_layers.join(",").into()),
    );
    SearchHit {
        canonical_id: Some(cid.to_owned()),
        node_id: grafeo::NodeId::new(node_id),
        score,
        label: "Doc".to_owned(),
        properties,
    }
}

/// Builds `LayerSearchResult` vectors simulating a 3-tier provenance scenario.
///
/// - 1 ancestor layer (priority 0) with `shared_count` materialized hits
/// - 2 child layers (priority 10, 20) each with `shared_count` source hits
///   (same canonical_ids) + `unique_count` unique hits
fn build_provenance_layer_results(nodes_per_layer: usize, materialization_density: f64) -> Vec<LayerSearchResult> {
    let shared_count = (nodes_per_layer as f64 * materialization_density) as usize;
    let unique_count = nodes_per_layer - shared_count;

    let mut next_id: u64 = 1;

    // Ancestor layer: only materialized hits.
    let ancestor_hits: Vec<SearchHit> = (0..shared_count)
        .map(|i| {
            let id = next_id;
            next_id += 1;
            materialized_bench_hit(
                &format!("shared-{i}"),
                id,
                0.8 - (i as f64 * 0.001),
                &["child-a", "child-b"],
            )
        })
        .collect();

    // Child A: shared (source) + unique hits.
    let mut child_a_hits: Vec<SearchHit> = (0..shared_count)
        .map(|i| {
            let id = next_id;
            next_id += 1;
            plain_hit(&format!("shared-{i}"), id, 0.9 - (i as f64 * 0.001))
        })
        .collect();
    child_a_hits.extend((0..unique_count).map(|i| {
        let id = next_id;
        next_id += 1;
        plain_hit(&format!("unique-a-{i}"), id, 0.7 - (i as f64 * 0.001))
    }));

    // Child B: shared (source) + unique hits.
    let mut child_b_hits: Vec<SearchHit> = (0..shared_count)
        .map(|i| {
            let id = next_id;
            next_id += 1;
            plain_hit(&format!("shared-{i}"), id, 0.85 - (i as f64 * 0.001))
        })
        .collect();
    child_b_hits.extend((0..unique_count).map(|i| {
        let id = next_id;
        next_id += 1;
        plain_hit(&format!("unique-b-{i}"), id, 0.65 - (i as f64 * 0.001))
    }));

    vec![
        LayerSearchResult {
            layer_id: LayerId::new("ancestor").unwrap(),
            priority: Priority::new(0),
            hits: ancestor_hits,
        },
        LayerSearchResult {
            layer_id: LayerId::new("child-a").unwrap(),
            priority: Priority::new(10),
            hits: child_a_hits,
        },
        LayerSearchResult {
            layer_id: LayerId::new("child-b").unwrap(),
            priority: Priority::new(20),
            hits: child_b_hits,
        },
    ]
}

// ── Provenance dedup overhead: density sweep ─────────────────

fn bench_provenance_dedup_density(c: &mut Criterion) {
    let mut group = c.benchmark_group("provenance_dedup_density");
    let nodes_per_layer = 100;
    let policy = RankingPolicy::Rrf { k: 60 };

    for (label, density) in [
        ("0pct", 0.0),
        ("25pct", 0.25),
        ("50pct", 0.5),
        ("75pct", 0.75),
        ("100pct", 1.0),
    ] {
        group.bench_function(format!("{label}_dedup_on"), |b| {
            b.iter_with_setup(
                || build_provenance_layer_results(nodes_per_layer, density),
                |data| black_box(fuse_cross_layer(data, &policy, nodes_per_layer, false)),
            );
        });

        group.bench_function(format!("{label}_dedup_off"), |b| {
            b.iter_with_setup(
                || build_provenance_layer_results(nodes_per_layer, density),
                |data| black_box(fuse_cross_layer(data, &policy, nodes_per_layer, true)),
            );
        });
    }

    group.finish();
}

// ── Provenance dedup overhead: scale sweep ───────────────────

fn bench_provenance_dedup_scale(c: &mut Criterion) {
    let mut group = c.benchmark_group("provenance_dedup_scale");
    let density = 0.5;
    let policy = RankingPolicy::Rrf { k: 60 };

    for nodes_per_layer in [50, 200, 500] {
        group.bench_function(format!("{nodes_per_layer}_nodes_dedup_on"), |b| {
            b.iter_with_setup(
                || build_provenance_layer_results(nodes_per_layer, density),
                |data| black_box(fuse_cross_layer(data, &policy, nodes_per_layer, false)),
            );
        });

        group.bench_function(format!("{nodes_per_layer}_nodes_dedup_off"), |b| {
            b.iter_with_setup(
                || build_provenance_layer_results(nodes_per_layer, density),
                |data| black_box(fuse_cross_layer(data, &policy, nodes_per_layer, true)),
            );
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_fan_out_by_layer_count,
    bench_fan_out_by_result_size,
    bench_conflict_policy_comparison,
    bench_dedup_ratio,
    bench_disk_db_open,
    bench_disk_db_query,
    bench_disk_db_overhead_report,
    bench_provenance_dedup_density,
    bench_provenance_dedup_scale,
);
criterion_main!(benches);
