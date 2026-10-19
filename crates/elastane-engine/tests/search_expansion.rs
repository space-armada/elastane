//! Verifies search-time graph expansion folded into `LayerStack::search`:
//! fused survivors are anchors, their layer-local neighbors are injected
//! post-fusion / pre-MMR as discounted candidates (decay × the anchor's fused
//! score), capped per anchor, deduped by `canonical_id` against the result set,
//! and reranked by MMR when diversity is active.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{
    DiversityPolicy, ExpansionPolicy, Layer, LayerId, Priority, RankedHit, RankingPolicy, SearchRequest, TextQuery,
    VectorQuery,
};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer<'a>(stack: &'a LayerStack) -> &'a dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn fact(stack: &LayerStack, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    layer(stack).insert_node("Memory", props).unwrap();
}

fn fact_vec(stack: &LayerStack, cid: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer(stack).insert_node("Memory", props).unwrap();
}

fn entity(stack: &LayerStack, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(cid.into()));
    props.insert("entity_type".to_owned(), Value::String("Thing".into()));
    layer(stack).insert_node("Entity", props).unwrap();
}

fn mention(stack: &LayerStack, fact: &str, entity: &str) {
    layer(stack)
        .insert_edge(fact, entity, "MENTIONS", HashMap::new())
        .unwrap();
}

fn index_text(stack: &LayerStack) {
    layer(stack).create_text_index("Memory", "body").unwrap();
}

fn index_vector(stack: &LayerStack) {
    layer(stack)
        .create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
        .unwrap();
}

/// A text-only `Memory` search matching `query`.
fn text_request(query: &str, k: usize) -> SearchRequest {
    SearchRequest {
        label: "Memory".to_owned(),
        vector: None,
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: query.to_owned(),
        }),
        k,
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    }
}

fn policy(decay: f64, max_per_anchor: usize) -> ExpansionPolicy {
    ExpansionPolicy { decay, max_per_anchor }
}

fn score_of(hits: &[RankedHit], cid: &str) -> f64 {
    hits.iter()
        .find(|h| h.canonical_id.as_deref() == Some(cid))
        .unwrap_or_else(|| panic!("hit {cid} present"))
        .score
}

fn cids(hits: &[RankedHit]) -> Vec<String> {
    hits.iter().filter_map(|h| h.canonical_id.clone()).collect()
}

// ── Discounted injection ─────────────────────────────────────

#[test]
fn injects_neighbor_at_decayed_score_below_the_anchor() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    fact(&stack, "fact:1", "alpha anchor");
    fact(&stack, "fact:2", "gamma neighbor");
    mention(&stack, "fact:1", "entity:a");
    mention(&stack, "fact:2", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);

    // Off: only the direct hit.
    let plain = stack.search_with_expansion(&request, None).unwrap();
    assert_eq!(cids(&plain), vec!["fact:1".to_string()]);

    // On: the neighbor is injected at decay × the anchor's fused score.
    let expanded = stack.search_with_expansion(&request, Some(&policy(0.5, 5))).unwrap();
    let anchor_score = score_of(&expanded, "fact:1");
    let neighbor_score = score_of(&expanded, "fact:2");
    assert!(
        (neighbor_score - 0.5 * anchor_score).abs() < 1e-9,
        "neighbor score should be decay × anchor score"
    );
    assert!(
        anchor_score > neighbor_score,
        "the discounted neighbor ranks below the anchor"
    );
    assert_eq!(cids(&expanded), vec!["fact:1".to_string(), "fact:2".to_string()]);
}

// ── Per-anchor cap ───────────────────────────────────────────

#[test]
fn caps_injected_neighbors_per_anchor() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    fact(&stack, "fact:1", "alpha anchor");
    for i in 0..5 {
        let cid = format!("fact:n{i}");
        fact(&stack, &cid, "gamma neighbor");
        mention(&stack, &cid, "entity:a");
    }
    mention(&stack, "fact:1", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let expanded = stack.search_with_expansion(&request, Some(&policy(0.5, 2))).unwrap();

    let injected = expanded
        .iter()
        .filter(|h| h.canonical_id.as_deref() != Some("fact:1"))
        .count();
    assert_eq!(injected, 2, "the per-anchor cap bounds the injected neighbors");
}

// ── Dedup against direct hits ────────────────────────────────

#[test]
fn does_not_reinject_a_neighbor_that_is_already_a_direct_hit() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    // Both facts match the query (both direct hits) and share an entity, so each
    // is the other's neighbor.
    fact(&stack, "fact:1", "alpha shared");
    fact(&stack, "fact:2", "alpha shared");
    mention(&stack, "fact:1", "entity:a");
    mention(&stack, "fact:2", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let plain = stack.search_with_expansion(&request, None).unwrap();
    let expanded = stack.search_with_expansion(&request, Some(&policy(0.5, 5))).unwrap();

    // No new rows, and the would-be neighbor keeps its full (non-decayed) score.
    let count = expanded
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("fact:2"))
        .count();
    assert_eq!(count, 1, "an existing direct hit is not double-counted");
    assert_eq!(
        score_of(&expanded, "fact:2"),
        score_of(&plain, "fact:2"),
        "the direct hit keeps its full score, not a decayed one"
    );
    let mut expanded_cids = cids(&expanded);
    let mut plain_cids = cids(&plain);
    expanded_cids.sort();
    plain_cids.sort();
    assert_eq!(
        expanded_cids, plain_cids,
        "expansion adds nothing when all neighbors are direct hits"
    );
}

// ── Multi-anchor neighbor keeps the higher decayed score ─────

#[test]
fn neighbor_reached_from_multiple_anchors_keeps_the_higher_decayed_score() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    // Two direct hits of differing strength (term frequency), both anchors.
    fact(&stack, "fact:strong", "alpha alpha alpha");
    fact(&stack, "fact:weak", "alpha");
    // A shared neighbor reachable from both, not itself a direct hit.
    fact(&stack, "fact:n", "gamma neighbor");
    mention(&stack, "fact:strong", "entity:a");
    mention(&stack, "fact:weak", "entity:a");
    mention(&stack, "fact:n", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let expanded = stack.search_with_expansion(&request, Some(&policy(0.5, 5))).unwrap();

    let strong = score_of(&expanded, "fact:strong");
    let weak = score_of(&expanded, "fact:weak");
    let neighbor = score_of(&expanded, "fact:n");
    let higher = strong.max(weak);
    assert!(strong > weak, "the two anchors should have different fused scores");
    assert!(
        (neighbor - 0.5 * higher).abs() < 1e-9,
        "the neighbor takes decay × the higher anchor score"
    );
}

// ── Off by default ───────────────────────────────────────────

#[test]
fn search_without_expansion_matches_plain_search() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    fact(&stack, "fact:1", "alpha anchor");
    fact(&stack, "fact:2", "gamma neighbor");
    mention(&stack, "fact:1", "entity:a");
    mention(&stack, "fact:2", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let direct = stack.search(&request).unwrap();
    let none = stack.search_with_expansion(&request, None).unwrap();
    assert_eq!(cids(&direct), cids(&none));
    assert_eq!(direct.len(), none.len());
    for (a, b) in direct.iter().zip(none.iter()) {
        assert_eq!(a.score, b.score);
    }
}

// ── MMR reranks the union ────────────────────────────────────

#[test]
fn mmr_reranks_the_union_including_injected_neighbors() {
    let stack = build_stack();
    entity(&stack, "entity:a");

    // The anchor matches text and is vector-identical to the query.
    fact_vec(&stack, "fact:1", "alpha anchor", &[1.0, 0.0, 0.0]);
    mention(&stack, "fact:1", "entity:a");

    // Enough fillers near the query vector to push the neighbor outside the
    // vector fetch window (effective_k = k * 4 with diversity), so it can only
    // enter via expansion rather than as a direct hit. Their body avoids the
    // query token "alpha" so they occupy the vector window only. That leaves
    // fact:1 the sole text hit, so it always tops fusion and stays an anchor —
    // fillers that also matched "alpha" could tie-break past fact:1 out of the
    // top-k anchor set on some runs, dropping the neighbor from the union.
    for i in 0..12 {
        let cid = format!("fact:filler{i}");
        fact_vec(&stack, &cid, "beta filler", &[0.8, 0.2, 0.0]);
    }

    // The injected neighbor: no text match, vector orthogonal (far), reachable
    // only through the shared entity. It carries an embedding so MMR can keep it.
    fact_vec(&stack, "fact:n", "gamma neighbor", &[0.0, 1.0, 0.0]);
    mention(&stack, "fact:n", "entity:a");

    index_text(&stack);
    index_vector(&stack);

    let request = SearchRequest {
        label: "Memory".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: vec![1.0, 0.0, 0.0],
            ef: None,
        }),
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "alpha".to_owned(),
        }),
        k: 3,
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        // Favor diversity so the orthogonal injected neighbor is selected.
        diversity: Some(DiversityPolicy {
            lambda: 0.2,
            fetch_k: None,
        }),
        expansion: None,
        filter: None,
    };

    // Sanity: the neighbor is not a direct hit (it would be deduped if it were).
    let plain = stack.search(&request).unwrap();
    assert!(
        !cids(&plain).contains(&"fact:n".to_string()),
        "neighbor must not be a direct hit, else this does not exercise injection"
    );

    let expanded = stack.search_with_expansion(&request, Some(&policy(0.9, 5))).unwrap();
    assert_eq!(expanded.len(), 3, "MMR caps the expanded union to k");
    assert!(
        cids(&expanded).contains(&"fact:n".to_string()),
        "the injected neighbor carries its embedding and is reranked into the diverse result"
    );
}
