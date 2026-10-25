//! Verifies that extracted-entity graph structure is inert to default query
//! paths.
//!
//! The write path persists three new graph elements alongside the `Memory`
//! fact nodes: `Entity` nodes, `(fact) -[MENTIONS]-> (entity)` edges, and
//! `(entity) -[RELATES_TO]-> (entity)` edges. Neither endpoint of these edges
//! is retired, so the `retired_at IS NULL` filter is not what keeps them out of
//! retrieval. Two distinct structural guarantees do:
//!
//! 1. **Label scoping.** Search, ranking, and consensus are scoped to the
//!    `Memory` label — the search methods take a label argument, indexes are
//!    per `(label, property)`, and consensus scans by `canonical_id`. `Entity`
//!    nodes carry a distinct label and a distinct `canonical_id` namespace, so
//!    they fall outside every `Memory`-scoped query by construction.
//! 2. **No default edge traversal.** No default search/ranking/consensus path
//!    walks arbitrary outbound edges, so `MENTIONS`/`RELATES_TO` edges sit
//!    dormant until an explicit traversal consumer reads them.
//!
//! Each inertness test builds two independent stacks from the same `Memory`
//! corpus — one bare, one with the entity graph overlaid — and asserts a
//! normalized projection of the query output is identical (snapshot-of-self, no
//! magic numbers). The final test reads an `Entity` node through a
//! label-scoped GQL query to confirm the node is present and simply outside the
//! `Memory`-scoped path, isolating the inertness to label scoping.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{
    ConsensusCandidate, ConsensusConfig, Layer, LayerId, Priority, RankingPolicy, SearchRequest, TextQuery, VectorQuery,
};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

fn insert_memory(layer: &dyn Layer, canonical_id: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer.insert_node("Memory", props).unwrap();
}

/// Mints an `Entity` node — distinct label, distinct `canonical_id` namespace,
/// and deliberately no `embedding` (entity nodes are never added to the
/// `Memory` vector/text index).
fn insert_entity(layer: &dyn Layer, canonical_id: &str, name: &str, entity_type: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("name".to_owned(), Value::String(name.into()));
    props.insert("entity_type".to_owned(), Value::String(entity_type.into()));
    layer.insert_node("Entity", props).unwrap();
}

fn create_memory_indexes(stack: &LayerStack, layer_names: &[&str]) {
    for name in layer_names {
        let l = stack.get_layer(name).unwrap();
        l.create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
            .unwrap();
        l.create_text_index("Memory", "body").unwrap();
    }
}

/// Overlays the entity graph on one layer: two `Entity` nodes, a `MENTIONS`
/// edge from each given fact to each entity, and a `RELATES_TO` edge between the
/// two entities. Mirrors the shape the persist helper produces (`Entity` label,
/// `MENTIONS`/`RELATES_TO` peer edges, `relation_type` edge property).
fn overlay_entity_graph(stack: &LayerStack, layer_id: &str, fact_cids: &[&str]) {
    let l = stack.get_layer(layer_id).unwrap();
    let rust = format!("entity:rust:language:{layer_id}");
    let ownership = format!("entity:ownership:concept:{layer_id}");
    insert_entity(l, &rust, "Rust", "Language");
    insert_entity(l, &ownership, "Ownership", "Concept");

    for fact_cid in fact_cids {
        l.insert_edge(fact_cid, &rust, "MENTIONS", HashMap::new()).unwrap();
        l.insert_edge(fact_cid, &ownership, "MENTIONS", HashMap::new()).unwrap();
    }

    let mut rel_props = HashMap::new();
    rel_props.insert("relation_type".to_owned(), Value::String("enforces".into()));
    l.insert_edge(&rust, &ownership, "RELATES_TO", rel_props).unwrap();
}

fn build_search_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("personal", 10)));
    stack
}

fn build_consensus_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack
}

/// Projects a hybrid-search hit list to `(canonical_id, label)` tuples for
/// cross-stack equality. Excludes raw scores so fusion-parameter tweaks do not
/// cause spurious diffs.
fn project_hits(hits: &[elastane_core::SearchHit]) -> Vec<(Option<String>, String)> {
    hits.iter().map(|h| (h.canonical_id.clone(), h.label.clone())).collect()
}

fn project_ranked(hits: &[elastane_core::RankedHit]) -> Vec<(Option<String>, String, String)> {
    hits.iter()
        .map(|h| {
            (
                h.canonical_id.clone(),
                h.label.clone(),
                h.source_layer.as_str().to_owned(),
            )
        })
        .collect()
}

fn seed_search_corpus(stack: &LayerStack) {
    insert_memory(
        stack.get_layer("shared").unwrap(),
        "fact-1",
        "rust enforces ownership",
        &[1.0, 0.0, 0.0],
    );
    insert_memory(
        stack.get_layer("team").unwrap(),
        "fact-2",
        "ownership prevents data races",
        &[0.9, 0.1, 0.0],
    );
    create_memory_indexes(stack, &["shared", "team", "personal"]);
}

// ── Inertness tests ──────────────────────────────────────────

#[test]
fn memory_search_shape_unchanged_by_entity_graph() {
    let baseline_stack = build_search_stack();
    seed_search_corpus(&baseline_stack);
    let baseline = baseline_stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    let with_graph_stack = build_search_stack();
    seed_search_corpus(&with_graph_stack);
    overlay_entity_graph(&with_graph_stack, "shared", &["fact-1"]);
    let with_graph = with_graph_stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();

    assert_eq!(
        project_hits(&baseline),
        project_hits(&with_graph),
        "hybrid search projection must not change when the entity graph is added"
    );
    let cids: Vec<_> = with_graph.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.iter().any(|c| c.starts_with("entity:")),
        "entity nodes carry a distinct label and must stay outside Memory-scoped search; got {cids:?}"
    );
}

#[test]
fn rrf_ranking_shape_unchanged_by_entity_graph() {
    let request = SearchRequest {
        label: "Memory".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: vec![1.0, 0.0, 0.0],
            ef: None,
        }),
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "ownership".to_owned(),
        }),
        k: 10,
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    };

    fn seed_ranking_corpus(stack: &LayerStack) {
        // boost-1 in two layers so RRF boosts it above single-layer hits.
        insert_memory(
            stack.get_layer("shared").unwrap(),
            "boost-1",
            "rust enforces ownership",
            &[1.0, 0.0, 0.0],
        );
        insert_memory(
            stack.get_layer("team").unwrap(),
            "boost-1",
            "rust enforces ownership",
            &[1.0, 0.0, 0.0],
        );
        insert_memory(
            stack.get_layer("personal").unwrap(),
            "single-1",
            "ownership prevents data races",
            &[0.95, 0.05, 0.0],
        );
        create_memory_indexes(stack, &["shared", "team", "personal"]);
    }

    let baseline_stack = build_search_stack();
    seed_ranking_corpus(&baseline_stack);
    let baseline = baseline_stack.search(&request).unwrap();

    let with_graph_stack = build_search_stack();
    seed_ranking_corpus(&with_graph_stack);
    overlay_entity_graph(&with_graph_stack, "shared", &["boost-1"]);
    let with_graph = with_graph_stack.search(&request).unwrap();

    assert_eq!(
        project_ranked(&baseline),
        project_ranked(&with_graph),
        "RRF ranked projection must not change when the entity graph is added"
    );
    let cids: Vec<_> = with_graph.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.iter().any(|c| c.starts_with("entity:")),
        "entity nodes must stay outside the default ranking path; got {cids:?}"
    );
}

#[test]
fn consensus_scan_unchanged_by_entity_graph() {
    fn seed_consensus_corpus(stack: &LayerStack) {
        for layer_id in ["team", "alice", "bob"] {
            insert_memory(
                stack.get_layer(layer_id).unwrap(),
                "cons-1",
                "rust enforces ownership",
                &[1.0, 0.0, 0.0],
            );
        }
    }

    // Each copy is stamped with the clock when it is inserted, so two builds never match on that key.
    fn without_insertion_stamp(mut candidates: Vec<ConsensusCandidate>) -> Vec<ConsensusCandidate> {
        for candidate in &mut candidates {
            candidate.properties.remove("inserted_at");
        }
        candidates
    }

    let baseline_stack = build_consensus_stack();
    seed_consensus_corpus(&baseline_stack);
    let baseline_candidates =
        without_insertion_stamp(baseline_stack.scan_consensus_candidates("cons-1", "shared").unwrap());
    let baseline_decision = baseline_stack
        .evaluate_consensus("cons-1", "shared", ConsensusConfig::default())
        .unwrap();

    let with_graph_stack = build_consensus_stack();
    seed_consensus_corpus(&with_graph_stack);
    // Overlay the entity graph in every agreeing layer.
    for layer_id in ["team", "alice", "bob"] {
        overlay_entity_graph(&with_graph_stack, layer_id, &["cons-1"]);
    }
    let with_graph_candidates =
        without_insertion_stamp(with_graph_stack.scan_consensus_candidates("cons-1", "shared").unwrap());
    let with_graph_decision = with_graph_stack
        .evaluate_consensus("cons-1", "shared", ConsensusConfig::default())
        .unwrap();

    assert_eq!(
        baseline_candidates, with_graph_candidates,
        "consensus candidates must not change when the entity graph is added"
    );
    assert_eq!(
        baseline_decision, with_graph_decision,
        "consensus decision must not change when the entity graph is added"
    );
    assert!(
        !with_graph_candidates
            .iter()
            .any(|c| c.canonical_id.starts_with("entity:")),
        "entity nodes must never appear in the candidate list"
    );
}

#[test]
fn entity_node_visible_to_label_scoped_read() {
    let stack = build_search_stack();
    seed_search_corpus(&stack);
    overlay_entity_graph(&stack, "shared", &["fact-1"]);

    // A label-scoped GQL read surfaces the entity node, proving it is present.
    let shared = stack.get_layer("shared").unwrap();
    let entity_cid = "entity:rust:language:shared";
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(entity_cid.into()));
    let result = shared
        .execute_query_with_params("MATCH (e:Entity {canonical_id: $cid}) RETURN e.name", params)
        .unwrap();
    let rows: Vec<_> = result.rows().iter().collect();
    assert_eq!(rows.len(), 1, "label-scoped read should surface the entity node");
    let name = match rows[0].first() {
        Some(Value::String(s)) => s.to_string(),
        other => panic!("expected name string, got {other:?}"),
    };
    assert_eq!(name, "Rust");

    // The default Memory-scoped search never surfaces it.
    let hits = stack
        .hybrid_search("Memory", "body", "embedding", "ownership", &[1.0, 0.0, 0.0], 10, None)
        .unwrap();
    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.contains(&entity_cid),
        "the entity node must stay outside the default Memory-scoped query path; got {cids:?}"
    );
}
