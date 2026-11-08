//! Expansion-quality validation harness.
//!
//! Search-time graph expansion's `decay`/`max_per_anchor` defaults (and the
//! OFF→ON default flip) had to be chosen from a measured report, not hand-picked.
//! This harness builds a deterministic ground-truth graph corpus and sweeps a
//! `decay` × `cap` grid, reporting expansion-off-vs-on recall, precision, and
//! latency so the defaults can be read off real numbers. Its recommendation
//! (decay=0.3, max_per_anchor=3, net-positive within the precision/latency
//! bounds) is the on-by-default policy now baked into `GraphExpansionConfig`.
//!
//! The corpus seeds three fact roles per scenario:
//!
//! - **direct-relevant** — match the query; retrievable with expansion OFF, and
//!   the anchors the expansion walks from (they mention every anchor entity).
//! - **connected-relevant** — do *not* match the query; reachable only by walking
//!   a shared-entity (`MENTIONS`) edge from a direct hit. These are the expansion
//!   ground truth and the better-linked neighbors (highest bridge counts).
//! - **connected-distractor** — reachable through fewer shared entities (a weaker
//!   graph link) and not relevant; they sit below every relevant neighbor in
//!   bridge count, so a tight per-anchor cap excludes them and a loose one lets
//!   them dilute precision.
//!
//! The harness exercises the standard (non-diversity) search path, where the
//! retrieved set is the top-K direct hits plus the cap-bounded neighbors ordered
//! by descending bridge count — fully deterministic, so the recommended defaults
//! are reproducible. In that path the cap is the active recall/precision lever;
//! decay only rescales neighbor ranking *below* the direct hits and does not
//! change the retrieved set, so the report's recall/precision are decay-invariant
//! and the decay sweep measures (and documents) that invariance rather than
//! relying on the MMR rerank, whose tie-breaking among equally-scored injected
//! neighbors is not reproducible.
//!
//! Run with: `cargo bench -p elastane-engine --bench expansion_validation`.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use grafeo::Value;

use elastane_core::{ExpansionPolicy, Layer, LayerId, Priority, RankedHit, RankingPolicy, SearchRequest, TextQuery};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;

// ── Sweep grid and selection bounds ──────────────────────────

/// Decay multipliers swept for injected-neighbor scores.
const DECAYS: &[f64] = &[0.3, 0.5, 0.7, 0.9];
/// Per-anchor neighbor caps swept.
const CAPS: &[usize] = &[1, 2, 3, 5];

/// A grid point's mean precision may not fall more than this far below the
/// expansion-OFF baseline to be eligible (recall gains must not come at a
/// disproportionate precision cost).
const PRECISION_FLOOR_DROP: f64 = 0.10;
/// Absolute per-search latency ceiling. Expansion adds a graph-traversal hop, so
/// it is inherently a large multiple of a bare in-memory search; the bound that
/// matters is the absolute cost staying well under a sub-second interactive
/// budget, not a multiple of a microsecond baseline.
const LATENCY_CEILING: Duration = Duration::from_millis(5);

/// Repetitions per config when timing, to smooth per-call jitter.
const TIMING_REPS: u32 = 30;

// ── Corpus construction ──────────────────────────────────────

const LAYER: &str = "team";

/// One labelled retrieval scenario: an isolated corpus, the query against it, and
/// the set of `canonical_id`s that are relevant ground truth.
struct Scenario {
    name: &'static str,
    stack: LayerStack,
    request: SearchRequest,
    relevant: HashSet<String>,
}

/// Shape parameters for a scenario's corpus.
struct Shape {
    name: &'static str,
    term: &'static str,
    /// Facts that match the query and anchor the expansion (relevant).
    rel_direct: usize,
    /// Facts that match the query but carry no graph edges (relevant noise floor).
    filler: usize,
    /// Facts reachable only via shared anchor entities (relevant, expansion-only),
    /// the best-linked neighbors (highest bridge counts).
    rel_connected: usize,
    /// Facts reachable via fewer shared anchor entities (not relevant); they sit
    /// below every relevant neighbor in bridge count, so a tight cap excludes them.
    distractor: usize,
}

impl Shape {
    /// Result cap, kept equal to the direct-hit count so every direct hit becomes
    /// an expansion anchor (none is truncated out of the fused survivors).
    fn k(&self) -> usize {
        self.rel_direct + self.filler
    }

    /// Distinct anchor entities, one per neighbor, so neighbors can be given
    /// strictly descending bridge counts (deterministic cap ordering).
    fn entity_count(&self) -> usize {
        self.rel_connected + self.distractor
    }
}

const SHAPES: &[Shape] = &[
    Shape {
        name: "dense-anchors",
        term: "alpha",
        rel_direct: 2,
        filler: 2,
        rel_connected: 2,
        distractor: 1,
    },
    Shape {
        name: "sparse-anchor",
        term: "beta",
        rel_direct: 1,
        filler: 3,
        rel_connected: 3,
        distractor: 2,
    },
    Shape {
        name: "no-distractor",
        term: "gamma",
        rel_direct: 2,
        filler: 1,
        rel_connected: 2,
        distractor: 0,
    },
];

fn insert_fact(layer: &dyn Layer, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    layer.insert_node("Memory", props).unwrap();
}

fn insert_entity(layer: &dyn Layer, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(cid.into()));
    props.insert("entity_type".to_owned(), Value::String("Thing".into()));
    layer.insert_node("Entity", props).unwrap();
}

fn mention(layer: &dyn Layer, fact: &str, entity: &str) {
    layer.insert_edge(fact, entity, "MENTIONS", HashMap::new()).unwrap();
}

/// Builds one scenario's isolated corpus.
///
/// The expansion anchors mention every anchor entity; each neighbor mentions a
/// strictly descending prefix of those entities, giving neighbors distinct,
/// strictly ordered bridge counts. The top `rel_connected` (best-linked) are the
/// relevant ground truth; the remaining `distractor` (weaker-linked) are not — so
/// a tight per-anchor cap keeps the relevant neighbors and drops the distractors.
fn build_scenario(shape: &Shape) -> Scenario {
    let mut stack = LayerStack::in_memory_audited();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    let layer = stack.get_layer(LAYER).unwrap();

    let entities: Vec<String> = (0..shape.entity_count())
        .map(|i| format!("entity:{}:{i}", shape.term))
        .collect();
    for e in &entities {
        insert_entity(layer, e);
    }

    let mut relevant = HashSet::new();

    // Direct-relevant: query term, mention every entity so they anchor the full
    // neighbor set.
    for i in 0..shape.rel_direct {
        let cid = format!("{}:direct:{i}", shape.term);
        let body = format!("{term} {term} core {i}", term = shape.term);
        insert_fact(layer, &cid, &body);
        for e in &entities {
            mention(layer, &cid, e);
        }
        relevant.insert(cid);
    }

    // Filler: query term, no edges — relevant-looking noise that is not an anchor.
    for i in 0..shape.filler {
        let cid = format!("{}:filler:{i}", shape.term);
        let body = format!("{term} filler note {i}", term = shape.term);
        insert_fact(layer, &cid, &body);
    }

    // Neighbors: no query term, strictly descending bridge counts. Neighbor `i`
    // mentions entities `0..(total - i)`, so earlier neighbors are better-linked.
    let total_neighbors = shape.rel_connected + shape.distractor;
    for i in 0..total_neighbors {
        let relevant_neighbor = i < shape.rel_connected;
        let kind = if relevant_neighbor { "connected" } else { "distractor" };
        let cid = format!("{}:{kind}:{i}", shape.term);
        let body = format!("supplementary context detail {i}");
        insert_fact(layer, &cid, &body);
        let bridges = total_neighbors - i;
        for e in entities.iter().take(bridges) {
            mention(layer, &cid, e);
        }
        if relevant_neighbor {
            relevant.insert(cid);
        }
    }

    layer.create_text_index("Memory", "body").unwrap();

    let request = SearchRequest {
        label: "Memory".to_owned(),
        vector: None,
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: shape.term.to_owned(),
        }),
        k: shape.k(),
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    };

    Scenario {
        name: shape.name,
        stack,
        request,
        relevant,
    }
}

fn scenarios() -> Vec<Scenario> {
    SHAPES.iter().map(build_scenario).collect()
}

// ── Metrics ──────────────────────────────────────────────────

fn relevant_in(hits: &[RankedHit], relevant: &HashSet<String>) -> usize {
    hits.iter()
        .filter_map(|h| h.canonical_id.as_deref())
        .filter(|c| relevant.contains(*c))
        .count()
}

/// recall = relevant retrieved / total relevant. An empty ground-truth set
/// counts as perfectly recalled.
fn recall(hits: &[RankedHit], relevant: &HashSet<String>) -> f64 {
    if relevant.is_empty() {
        return 1.0;
    }
    relevant_in(hits, relevant) as f64 / relevant.len() as f64
}

/// precision = relevant retrieved / retrieved. An empty result is zero-precision.
fn precision(hits: &[RankedHit], relevant: &HashSet<String>) -> f64 {
    if hits.is_empty() {
        return 0.0;
    }
    relevant_in(hits, relevant) as f64 / hits.len() as f64
}

fn f1(recall: f64, precision: f64) -> f64 {
    if recall + precision == 0.0 {
        0.0
    } else {
        2.0 * recall * precision / (recall + precision)
    }
}

/// Aggregate metrics across all scenarios for one expansion setting.
struct Metrics {
    recall: f64,
    precision: f64,
    f1: f64,
    latency: Duration,
}

/// Runs every scenario once under `policy` (None = OFF), averaging recall and
/// precision and timing the search latency over [`TIMING_REPS`] reps.
fn measure(scenarios: &[Scenario], policy: Option<&ExpansionPolicy>) -> Metrics {
    let mut recall_sum = 0.0;
    let mut precision_sum = 0.0;
    for s in scenarios {
        let hits = s.stack.search_with_expansion(&s.request, policy).unwrap();
        recall_sum += recall(&hits, &s.relevant);
        precision_sum += precision(&hits, &s.relevant);
    }

    let start = Instant::now();
    for _ in 0..TIMING_REPS {
        for s in scenarios {
            let hits = s.stack.search_with_expansion(&s.request, policy).unwrap();
            black_box(&hits);
        }
    }
    let calls = TIMING_REPS * scenarios.len() as u32;
    let latency = start.elapsed() / calls;

    let n = scenarios.len() as f64;
    let r = recall_sum / n;
    let p = precision_sum / n;
    Metrics {
        recall: r,
        precision: p,
        f1: f1(r, p),
        latency,
    }
}

// ── Report ───────────────────────────────────────────────────

struct Row {
    decay: f64,
    cap: usize,
    metrics: Metrics,
}

/// Applies the selection rule and returns the chosen row, if any qualifies.
///
/// Eligible rows keep precision within [`PRECISION_FLOOR_DROP`] of the OFF
/// baseline and mean latency under [`LATENCY_CEILING`]. Among those, pick the
/// highest recall; tie-break on higher F1, then the most conservative knobs
/// (lower decay, then lower cap) — keeping injected neighbors clearly subordinate
/// to direct hits, consistent with expansion's opt-in recall-amplifier role.
/// Returns `None` when no grid point is a net-positive within bounds — the signal
/// to keep expansion OFF.
fn recommend<'a>(off: &Metrics, rows: &'a [Row]) -> Option<&'a Row> {
    let precision_floor = off.precision - PRECISION_FLOOR_DROP;
    rows.iter()
        .filter(|r| r.metrics.precision >= precision_floor && r.metrics.latency <= LATENCY_CEILING)
        .filter(|r| r.metrics.recall > off.recall)
        .min_by(|a, b| {
            b.metrics
                .recall
                .total_cmp(&a.metrics.recall)
                .then(b.metrics.f1.total_cmp(&a.metrics.f1))
                .then(a.decay.total_cmp(&b.decay))
                .then(a.cap.cmp(&b.cap))
        })
}

fn report() {
    let scenarios = scenarios();

    let off = measure(&scenarios, None);

    let mut rows = Vec::new();
    for &decay in DECAYS {
        for &cap in CAPS {
            let policy = ExpansionPolicy {
                decay,
                max_per_anchor: cap,
            };
            let metrics = measure(&scenarios, Some(&policy));
            rows.push(Row { decay, cap, metrics });
        }
    }

    println!("\n=== Graph-expansion validation report ===");
    println!(
        "corpus: {} scenarios ({})",
        scenarios.len(),
        scenarios.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
    );
    println!(
        "selection bounds: precision drop <= {:.2}, mean latency <= {:.0} us",
        PRECISION_FLOOR_DROP,
        LATENCY_CEILING.as_secs_f64() * 1e6
    );
    println!("path: standard (non-diversity); cap is the recall/precision lever, decay is set-invariant here");
    println!();
    println!(
        "{:>5} {:>3} {:>8} {:>9} {:>6} {:>11} {:>9} {:>9}",
        "decay", "cap", "recall", "precision", "f1", "latency_us", "d_recall", "d_prec"
    );
    println!(
        "{:>5} {:>3} {:>8.3} {:>9.3} {:>6.3} {:>11.1} {:>9} {:>9}",
        "off",
        "-",
        off.recall,
        off.precision,
        off.f1,
        off.latency.as_secs_f64() * 1e6,
        "-",
        "-"
    );
    for r in &rows {
        println!(
            "{:>5.1} {:>3} {:>8.3} {:>9.3} {:>6.3} {:>11.1} {:>+9.3} {:>+9.3}",
            r.decay,
            r.cap,
            r.metrics.recall,
            r.metrics.precision,
            r.metrics.f1,
            r.metrics.latency.as_secs_f64() * 1e6,
            r.metrics.recall - off.recall,
            r.metrics.precision - off.precision,
        );
    }

    println!();
    match recommend(&off, &rows) {
        Some(r) => println!(
            "RECOMMENDED: decay={:.1}, max_per_anchor={}  (recall {:+.3}, precision {:+.3} vs off)",
            r.decay,
            r.cap,
            r.metrics.recall - off.recall,
            r.metrics.precision - off.precision,
        ),
        None => println!("RECOMMENDED: keep expansion OFF — no grid point is net-positive within bounds"),
    }
    println!("=========================================\n");
}

// ── Criterion entry points ───────────────────────────────────

/// Hosts the one-shot sweep report (mirrors the disk-overhead report bench).
fn bench_expansion_quality_report(c: &mut Criterion) {
    c.bench_function("expansion_quality_report", |b| {
        b.iter_with_large_drop(report);
    });
}

/// Rigorous off-vs-on latency over the corpus, at a representative mid-grid
/// policy, for Criterion's statistical backing of the latency delta.
fn bench_expansion_latency(c: &mut Criterion) {
    let scenarios = scenarios();
    let policy = ExpansionPolicy {
        decay: 0.5,
        max_per_anchor: 3,
    };

    let mut group = c.benchmark_group("expansion_latency");
    group.bench_function("off", |b| {
        b.iter(|| {
            for s in &scenarios {
                black_box(s.stack.search_with_expansion(&s.request, None).unwrap());
            }
        });
    });
    group.bench_function("on", |b| {
        b.iter(|| {
            for s in &scenarios {
                black_box(s.stack.search_with_expansion(&s.request, Some(&policy)).unwrap());
            }
        });
    });
    group.finish();
}

criterion_group!(benches, bench_expansion_quality_report, bench_expansion_latency);
criterion_main!(benches);
