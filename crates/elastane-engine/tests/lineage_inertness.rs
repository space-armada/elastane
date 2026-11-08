//! Verifies that `SUPERSEDES` lineage edges are inert to default query paths.
//!
//! The retired target of every `SUPERSEDES` edge is a soft-marked orphan, so
//! the auto-applied `retired_at IS NULL` filter at
//! `crates/elastane-query/src/query.rs:504` hides the target from default
//! queries. Federation, ranking, and consensus therefore see no shape change
//! whether `SUPERSEDES` edges are present or absent. Each inertness test
//! builds two independent stacks from the same corpus (one with the edge,
//! one without) and asserts a normalized projection of the query output is
//! identical — snapshot-of-self, no magic numbers. The final test uses a
//! raw GQL read to bypass the filter and confirms the retired target does
//! become visible, isolating the inertness to the filter primitive.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{
    ConsensusCandidate, ConsensusConfig, ConsensusDecision, Layer, LayerId, Priority, RankingPolicy, SearchRequest,
    TextQuery, VectorQuery,
};
use elastane_engine::LayerStack;
use elastane_engine::lineage::{
    EDGE_PROP_DETECTED_AT, EDGE_PROP_DETECTION_METHOD, GC_LINEAGE_ACTOR, METHOD_ANCHOR_STEM, SUPERSEDES_EDGE_TYPE,
};
use elastane_layer::SeparateDbLayer;

fn layer(name: &str, priority: i32) -> SeparateDbLayer {
    let id = LayerId::new(name).unwrap();
    SeparateDbLayer::new_in_memory(id, Priority::new(priority))
}

fn insert_hybrid(layer: &dyn Layer, canonical_id: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer.insert_node("Doc", props).unwrap();
}

fn insert_hybrid_retired(layer: &dyn Layer, canonical_id: &str, body: &str, embedding: &[f32], retired_at: i64) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    props.insert("retired_at".to_owned(), Value::Int64(retired_at));
    layer.insert_node("Doc", props).unwrap();
}

fn insert_concept(layer: &dyn Layer, canonical_id: &str, properties: &[(&str, Value)]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    for (k, v) in properties {
        props.insert((*k).to_owned(), v.clone());
    }
    layer.insert_node("Concept", props).unwrap();
}

fn insert_concept_retired(layer: &dyn Layer, canonical_id: &str, retired_at: i64, properties: &[(&str, Value)]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
    props.insert("retired_at".to_owned(), Value::Int64(retired_at));
    for (k, v) in properties {
        props.insert((*k).to_owned(), v.clone());
    }
    layer.insert_node("Concept", props).unwrap();
}

fn create_doc_indexes(stack: &LayerStack, layer_names: &[&str]) {
    for name in layer_names {
        let l = stack.get_layer(name).unwrap();
        l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
            .unwrap();
        l.create_text_index("Doc", "body").unwrap();
    }
}

/// Builds the canonical `SUPERSEDES` property bag used by the heuristic pass:
/// `detection_method = "anchor-stem"`, `detected_at` present, no `confidence`.
fn supersedes_props() -> HashMap<String, Value> {
    let mut props = HashMap::new();
    props.insert(
        EDGE_PROP_DETECTION_METHOD.to_owned(),
        Value::String(METHOD_ANCHOR_STEM.into()),
    );
    props.insert(EDGE_PROP_DETECTED_AT.to_owned(), Value::Int64(999));
    props
}

fn insert_supersedes(stack: &LayerStack, layer_id: &str, from_cid: &str, to_cid: &str) {
    stack
        .insert_edge(
            layer_id,
            from_cid,
            to_cid,
            SUPERSEDES_EDGE_TYPE,
            supersedes_props(),
            GC_LINEAGE_ACTOR,
        )
        .unwrap();
}

fn build_search_stack() -> LayerStack {
    // No audit entry is under test. The tests write lineage edges outside a transaction, so the stack is declared
    // unaudited.
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("personal", 10)));
    stack
}

fn build_consensus_stack() -> LayerStack {
    let mut stack = LayerStack::with_audit_mode(elastane_engine::AuditMode::Unaudited);
    stack.add_layer(Box::new(layer("shared", 0)));
    stack.add_layer(Box::new(layer("team", 5)));
    stack.add_layer(Box::new(layer("alice", 10)));
    stack.add_layer(Box::new(layer("bob", 20)));
    stack
}

/// Seeds a 3-layer hybrid-search stack with one live doc, one retired doc in
/// the same layer as the live doc, and one unique doc in another layer.
fn seed_search_corpus(stack: &LayerStack) {
    insert_hybrid(
        stack.get_layer("shared").unwrap(),
        "doc-live",
        "machine learning overview",
        &[1.0, 0.0, 0.0],
    );
    insert_hybrid_retired(
        stack.get_layer("shared").unwrap(),
        "doc-retired",
        "machine learning primer",
        &[0.95, 0.05, 0.0],
        100,
    );
    insert_hybrid(
        stack.get_layer("team").unwrap(),
        "doc-other",
        "neural network training",
        &[0.9, 0.1, 0.0],
    );
    create_doc_indexes(stack, &["shared", "team", "personal"]);
}

/// Projects a hybrid-search hit list to `(canonical_id, label)` tuples for
/// cross-stack equality comparison. Excludes raw scores so RRF constants and
/// fusion-parameter tweaks do not cause spurious diffs.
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

// ── Inertness tests ──────────────────────────────────────────

#[test]
fn federated_search_shape_unchanged_by_supersedes_edges() {
    let baseline_stack = build_search_stack();
    seed_search_corpus(&baseline_stack);
    let baseline = baseline_stack
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "machine learning",
            &[1.0, 0.0, 0.0],
            10,
            None,
        )
        .unwrap();

    let with_edges_stack = build_search_stack();
    seed_search_corpus(&with_edges_stack);
    insert_supersedes(&with_edges_stack, "shared", "doc-live", "doc-retired");
    let with_edges = with_edges_stack
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "machine learning",
            &[1.0, 0.0, 0.0],
            10,
            None,
        )
        .unwrap();

    assert_eq!(
        project_hits(&baseline),
        project_hits(&with_edges),
        "hybrid search projection must not change when SUPERSEDES edges are added"
    );
    let cids: Vec<_> = with_edges.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.contains(&"doc-retired"),
        "retired predecessor must stay hidden by the retired_at filter; got {cids:?}"
    );
}

#[test]
fn rrf_ranking_shape_unchanged_by_supersedes_edges() {
    let request = SearchRequest {
        label: "Doc".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: vec![1.0, 0.0, 0.0],
            ef: None,
        }),
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "machine learning".to_owned(),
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
        insert_hybrid(
            stack.get_layer("shared").unwrap(),
            "boost-1",
            "machine learning overview",
            &[1.0, 0.0, 0.0],
        );
        insert_hybrid(
            stack.get_layer("team").unwrap(),
            "boost-1",
            "machine learning overview",
            &[1.0, 0.0, 0.0],
        );
        insert_hybrid(
            stack.get_layer("personal").unwrap(),
            "single-1",
            "machine learning tutorial",
            &[0.95, 0.05, 0.0],
        );
        // Retired predecessor in shared, superseded by boost-1.
        insert_hybrid_retired(
            stack.get_layer("shared").unwrap(),
            "legacy-1",
            "machine learning primer",
            &[0.9, 0.1, 0.0],
            100,
        );
        create_doc_indexes(stack, &["shared", "team", "personal"]);
    }

    let baseline_stack = build_search_stack();
    seed_ranking_corpus(&baseline_stack);
    let baseline = baseline_stack.search(&request).unwrap();

    let with_edges_stack = build_search_stack();
    seed_ranking_corpus(&with_edges_stack);
    insert_supersedes(&with_edges_stack, "shared", "boost-1", "legacy-1");
    let with_edges = with_edges_stack.search(&request).unwrap();

    assert_eq!(
        project_ranked(&baseline),
        project_ranked(&with_edges),
        "RRF ranked result projection must not change when SUPERSEDES edges are added"
    );
    let cids: Vec<_> = with_edges.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.contains(&"legacy-1"),
        "retired predecessor must stay hidden from the default ranking path; got {cids:?}"
    );
}

#[test]
fn consensus_scan_unchanged_by_supersedes_edges() {
    fn seed_consensus_corpus(stack: &LayerStack) {
        for layer_id in ["team", "alice", "bob"] {
            insert_concept(
                stack.get_layer(layer_id).unwrap(),
                "cons-q1",
                &[
                    ("name", Value::String("consensus".into())),
                    ("confidence", Value::Int64(9)),
                ],
            );
        }
        // Retired predecessor in `team`, superseded by the live cons-q1 there.
        insert_concept_retired(
            stack.get_layer("team").unwrap(),
            "cons-q1-old",
            100,
            &[
                ("name", Value::String("consensus".into())),
                ("confidence", Value::Int64(9)),
            ],
        );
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
        without_insertion_stamp(baseline_stack.scan_consensus_candidates("cons-q1", "shared").unwrap());
    let baseline_decision = baseline_stack
        .evaluate_consensus("cons-q1", "shared", ConsensusConfig::default())
        .unwrap();

    let with_edges_stack = build_consensus_stack();
    seed_consensus_corpus(&with_edges_stack);
    insert_supersedes(&with_edges_stack, "team", "cons-q1", "cons-q1-old");
    let with_edges_candidates =
        without_insertion_stamp(with_edges_stack.scan_consensus_candidates("cons-q1", "shared").unwrap());
    let with_edges_decision = with_edges_stack
        .evaluate_consensus("cons-q1", "shared", ConsensusConfig::default())
        .unwrap();

    assert_eq!(
        baseline_candidates, with_edges_candidates,
        "consensus candidates must not change when SUPERSEDES edges are added"
    );
    assert_eq!(
        baseline_decision, with_edges_decision,
        "consensus decision must not change when SUPERSEDES edges are added"
    );
    assert!(
        !with_edges_candidates.iter().any(|c| c.canonical_id == "cons-q1-old"),
        "retired predecessor must not appear in candidate list"
    );
}

#[test]
fn promote_by_consensus_unchanged_by_supersedes_edges() {
    fn seed_promote_corpus(stack: &LayerStack) {
        for layer_id in ["team", "alice", "bob"] {
            insert_concept(
                stack.get_layer(layer_id).unwrap(),
                "cp-x",
                &[("name", Value::String("agreed".into()))],
            );
            insert_concept_retired(
                stack.get_layer(layer_id).unwrap(),
                "cp-x-old",
                100,
                &[("name", Value::String("agreed".into()))],
            );
        }
    }

    fn normalize_decision(d: &ConsensusDecision) -> ConsensusDecision {
        // The decision struct is deterministic; nothing to normalize. A helper
        // is kept for symmetry with future ranking tweaks.
        d.clone()
    }

    let mut baseline_stack = build_consensus_stack();
    seed_promote_corpus(&baseline_stack);
    let (baseline_decision, baseline_import) = baseline_stack
        .promote_by_consensus("cp-x", "shared", ConsensusConfig::default(), "system")
        .unwrap()
        .expect("quorum should be met");

    let mut with_edges_stack = build_consensus_stack();
    seed_promote_corpus(&with_edges_stack);
    for layer_id in ["team", "alice", "bob"] {
        insert_supersedes(&with_edges_stack, layer_id, "cp-x", "cp-x-old");
    }
    let (with_edges_decision, with_edges_import) = with_edges_stack
        .promote_by_consensus("cp-x", "shared", ConsensusConfig::default(), "system")
        .unwrap()
        .expect("quorum should be met");

    assert_eq!(
        normalize_decision(&baseline_decision),
        normalize_decision(&with_edges_decision),
        "consensus decision must not change when SUPERSEDES edges are added"
    );
    assert_eq!(
        baseline_import.canonical_id, with_edges_import.canonical_id,
        "promoted canonical_id must match"
    );
    assert_eq!(
        baseline_import.dropped_edges, with_edges_import.dropped_edges,
        "no SUPERSEDES edges should survive the promotion export (targets are retired, \
         so export_subgraph filters them out before import)"
    );

    // The promoted shared node should carry provenance for the winning source
    // layer in both stacks; it should never reflect the retired predecessor.
    let baseline_shared = baseline_stack.get_layer("shared").unwrap();
    let with_edges_shared = with_edges_stack.get_layer("shared").unwrap();
    let baseline_sg = baseline_shared.export_subgraph("cp-x").unwrap();
    let with_edges_sg = with_edges_shared.export_subgraph("cp-x").unwrap();
    assert_eq!(
        baseline_sg.properties.get("_provenance_promoted_from"),
        with_edges_sg.properties.get("_provenance_promoted_from"),
    );
    assert_eq!(
        baseline_sg.properties.get("_provenance_agreeing_layers"),
        with_edges_sg.properties.get("_provenance_agreeing_layers"),
    );
}

#[test]
fn supersedes_target_visible_when_retired_filter_bypassed() {
    let stack = build_search_stack();
    seed_search_corpus(&stack);
    insert_supersedes(&stack, "shared", "doc-live", "doc-retired");

    // Bypass path: a raw GQL read with no `retired_at IS NULL` guard. Mirrors
    // the helper at crates/elastane-engine/src/lineage.rs:805 and the
    // production `read_existing_supersedes_targets` bypass at :379.
    let shared = stack.get_layer("shared").unwrap();
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String("doc-live".into()));
    let result = shared
        .execute_query_with_params(
            "MATCH (n {canonical_id: $cid})-[:SUPERSEDES]->(t) \
             RETURN t.canonical_id",
            params,
        )
        .unwrap();
    let rows: Vec<_> = result.rows().iter().collect();
    assert_eq!(
        rows.len(),
        1,
        "bypass read should surface exactly one SUPERSEDES target"
    );
    let target = match rows[0].first() {
        Some(Value::String(s)) => s.to_string(),
        other => panic!("expected canonical_id string, got {other:?}"),
    };
    assert_eq!(target, "doc-retired");

    // Default path still filters the retired predecessor out.
    let hits = stack
        .hybrid_search(
            "Doc",
            "body",
            "embedding",
            "machine learning",
            &[1.0, 0.0, 0.0],
            10,
            None,
        )
        .unwrap();
    let cids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
    assert!(
        !cids.contains(&"doc-retired"),
        "the retired predecessor must stay hidden from the default query path; got {cids:?}"
    );
}
