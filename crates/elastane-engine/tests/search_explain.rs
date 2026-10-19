//! Verifies `LayerStack::search_with_expansion_explained`: the per-stage
//! scoring breakdown it captures (raw text/vector scores, per-layer and
//! cross-layer fusion contributions, graph-expansion anchor/decay/discount,
//! and direct/derived/expanded classification) must be faithful to the
//! ranking the plain (non-explain) search path produces.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{
    CrossLayerFusionExplain, ExpansionPolicy, HitClassification, Layer, LayerId, MetadataFilter, PerLayerFusionExplain,
    Priority, RankedHit, RankingPolicy, SearchRequest, TextQuery, VectorQuery,
};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const LAYER_A: &str = "shared";
const LAYER_B: &str = "private";

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn build_two_layer_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
        LayerId::new(LAYER_A).unwrap(),
        Priority::new(0),
    )));
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
        LayerId::new(LAYER_B).unwrap(),
        Priority::new(10),
    )));
    stack
}

fn layer_named<'a>(stack: &'a LayerStack, name: &str) -> &'a dyn Layer {
    stack.get_layer(name).unwrap()
}

fn fact_in(stack: &LayerStack, layer_name: &str, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    layer_named(stack, layer_name).insert_node("Memory", props).unwrap();
}

fn fact(stack: &LayerStack, cid: &str, body: &str) {
    fact_in(stack, LAYER, cid, body);
}

fn fact_vec(stack: &LayerStack, cid: &str, body: &str, embedding: &[f32]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    layer_named(stack, LAYER).insert_node("Memory", props).unwrap();
}

fn entity(stack: &LayerStack, cid: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("name".to_owned(), Value::String(cid.into()));
    props.insert("entity_type".to_owned(), Value::String("Thing".into()));
    layer_named(stack, LAYER).insert_node("Entity", props).unwrap();
}

fn mention(stack: &LayerStack, fact: &str, entity: &str) {
    layer_named(stack, LAYER)
        .insert_edge(fact, entity, "MENTIONS", HashMap::new())
        .unwrap();
}

fn index_text_in(stack: &LayerStack, layer_name: &str) {
    layer_named(stack, layer_name)
        .create_text_index("Memory", "body")
        .unwrap();
}

fn index_text(stack: &LayerStack) {
    index_text_in(stack, LAYER);
}

fn index_vector(stack: &LayerStack) {
    layer_named(stack, LAYER)
        .create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
        .unwrap();
}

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

fn hybrid_request(query: &str, embedding: &[f32], k: usize) -> SearchRequest {
    SearchRequest {
        label: "Memory".to_owned(),
        vector: Some(VectorQuery {
            property: "embedding".to_owned(),
            query_vector: embedding.to_vec(),
            ef: None,
        }),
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

fn cids(hits: &[RankedHit]) -> Vec<String> {
    hits.iter().filter_map(|h| h.canonical_id.clone()).collect()
}

// ── Stage-1 breakdown: hybrid search ─────────────────────────

#[test]
fn hybrid_search_explain_reports_text_and_vector_scores_and_fusion() {
    let stack = build_stack();
    fact_vec(&stack, "fact:1", "alpha anchor", &[1.0, 0.0, 0.0]);
    index_text(&stack);
    index_vector(&stack);

    let request = hybrid_request("alpha", &[1.0, 0.0, 0.0], 10);
    let explained = stack.search_with_expansion_explained(&request, None).unwrap();

    let (hit, explain) = explained
        .iter()
        .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:1"))
        .expect("fact:1 present");
    assert!(explain.text_score.is_some(), "text query was part of the search");
    assert!(explain.vector_score.is_some(), "vector query was part of the search");

    match &explain.per_layer_fusion {
        Some(PerLayerFusionExplain::Rrf {
            k,
            text_contribution,
            vector_contribution,
        }) => {
            assert_eq!(*k, 60, "default per-layer fusion is RRF k=60");
            assert!(text_contribution.is_some());
            assert!(vector_contribution.is_some());
        }
        other => panic!("expected per-layer RRF breakdown, got {other:?}"),
    }
    assert_eq!(explain.classification, HitClassification::Direct);
    assert!(hit.score > 0.0);
}

#[test]
fn hybrid_search_explain_omits_vector_score_when_vector_index_missing() {
    let stack = build_stack();
    fact(&stack, "fact:1", "alpha anchor");
    index_text(&stack);
    // No vector index created for this layer.

    let request = hybrid_request("alpha", &[1.0, 0.0, 0.0], 10);
    let explained = stack
        .search_with_expansion_explained(&request, None)
        .expect("a missing vector index is silently omitted, not an error");

    let (_, explain) = explained
        .iter()
        .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:1"))
        .expect("fact:1 present via the text source alone");
    assert!(explain.text_score.is_some());
    assert_eq!(explain.vector_score, None);
    assert_eq!(
        explain.per_layer_fusion, None,
        "only one source contributed, so no real stage-1 fusion ran"
    );
}

// ── Stage-2 breakdown: cross-layer fusion ────────────────────

#[test]
fn cross_layer_fusion_explain_lists_contributing_layers() {
    for ranking in [
        RankingPolicy::Rrf { k: 60 },
        RankingPolicy::PriorityWeighted { base_weight: 0.6 },
        RankingPolicy::RelevanceOnly,
    ] {
        let stack = build_two_layer_stack();
        fact_in(&stack, LAYER_A, "fact:shared", "alpha shared");
        fact_in(&stack, LAYER_B, "fact:shared", "alpha shared");
        fact_in(&stack, LAYER_A, "fact:only_a", "alpha solo");
        index_text_in(&stack, LAYER_A);
        index_text_in(&stack, LAYER_B);

        let request = SearchRequest {
            ranking: ranking.clone(),
            ..text_request("alpha", 10)
        };
        let explained = stack.search_with_expansion_explained(&request, None).unwrap();

        let (shared_hit, shared_explain) = explained
            .iter()
            .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:shared"))
            .unwrap_or_else(|| panic!("fact:shared present under {ranking:?}"));
        let (_, solo_explain) = explained
            .iter()
            .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:only_a"))
            .unwrap_or_else(|| panic!("fact:only_a present under {ranking:?}"));

        let shared_contributions = match shared_explain.cross_layer_fusion.as_ref().unwrap() {
            CrossLayerFusionExplain::Rrf {
                layer_contributions, ..
            } => layer_contributions,
            CrossLayerFusionExplain::PriorityWeighted {
                layer_contributions, ..
            } => layer_contributions,
            CrossLayerFusionExplain::RelevanceOnly { layer_contributions } => layer_contributions,
            other => panic!("unexpected cross-layer explain variant: {other:?}"),
        };
        assert_eq!(
            shared_contributions.len(),
            2,
            "fact:shared appears in both layers under {ranking:?}"
        );
        let sum: f64 = shared_contributions.iter().map(|(_, c)| c).sum();
        assert!(
            (sum - shared_hit.score).abs() < 1e-9,
            "decomposed layer contributions must sum to the fused score under {ranking:?}"
        );

        let solo_contributions = match solo_explain.cross_layer_fusion.as_ref().unwrap() {
            CrossLayerFusionExplain::Rrf {
                layer_contributions, ..
            } => layer_contributions,
            CrossLayerFusionExplain::PriorityWeighted {
                layer_contributions, ..
            } => layer_contributions,
            CrossLayerFusionExplain::RelevanceOnly { layer_contributions } => layer_contributions,
            other => panic!("unexpected cross-layer explain variant: {other:?}"),
        };
        assert_eq!(
            solo_contributions.len(),
            1,
            "fact:only_a appears in a single layer under {ranking:?}"
        );
    }
}

// ── Stage-3 breakdown: graph expansion ───────────────────────

#[test]
fn expanded_neighbor_carries_anchor_decay_and_discount() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    fact(&stack, "fact:1", "alpha anchor");
    fact(&stack, "fact:2", "gamma neighbor");
    mention(&stack, "fact:1", "entity:a");
    mention(&stack, "fact:2", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let explained = stack
        .search_with_expansion_explained(&request, Some(&policy(0.5, 5)))
        .unwrap();

    let (anchor_hit, anchor_explain) = explained
        .iter()
        .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:1"))
        .expect("anchor present");
    assert_eq!(anchor_explain.classification, HitClassification::Direct);

    let (neighbor_hit, neighbor_explain) = explained
        .iter()
        .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:2"))
        .expect("injected neighbor present");
    assert_eq!(neighbor_explain.classification, HitClassification::Expanded);
    assert_eq!(neighbor_explain.cross_layer_fusion, None);

    let expansion = neighbor_explain.expansion.as_ref().expect("expansion explain present");
    assert_eq!(expansion.anchor_canonical_id, "fact:1");
    assert!((expansion.decay - 0.5).abs() < 1e-9);
    assert!(
        (expansion.discount - 0.5 * anchor_hit.score).abs() < 1e-9,
        "discount must equal decay times the anchor's fused score"
    );
    assert!((neighbor_hit.score - expansion.discount).abs() < 1e-9);
}

// ── Faithfulness: explain must not change the ranking ────────

#[test]
fn explain_mode_matches_the_ranking_of_plain_search() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    fact(&stack, "fact:1", "alpha alpha anchor");
    fact(&stack, "fact:2", "alpha weak");
    fact(&stack, "fact:3", "gamma neighbor");
    mention(&stack, "fact:1", "entity:a");
    mention(&stack, "fact:2", "entity:a");
    mention(&stack, "fact:3", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let plain = stack.search_with_expansion(&request, Some(&policy(0.5, 5))).unwrap();
    let explained = stack
        .search_with_expansion_explained(&request, Some(&policy(0.5, 5)))
        .unwrap();

    assert_eq!(
        cids(&plain),
        explained
            .iter()
            .filter_map(|(h, _)| h.canonical_id.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(plain.len(), explained.len());
    for (plain_hit, (explained_hit, _)) in plain.iter().zip(explained.iter()) {
        assert_eq!(plain_hit.canonical_id, explained_hit.canonical_id);
        assert!(
            (plain_hit.score - explained_hit.score).abs() < 1e-12,
            "explain mode must reproduce the exact same score as the plain path"
        );
    }
}

// ── Metadata filter ──────────────────────────────────────────

fn tagged_fact(stack: &LayerStack, layer_name: &str, cid: &str, body: &str, embedding: &[f32], tag: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    props.insert("embedding".to_owned(), Value::from(embedding));
    props.insert("meta.tag".to_owned(), Value::String(tag.into()));
    layer_named(stack, layer_name).insert_node("Memory", props).unwrap();
}

fn tag_filter(tag: &str) -> MetadataFilter {
    MetadataFilter::equals("meta.tag", Value::String(tag.into()))
}

/// Three facts. `best` is the strongest hit on both legs and is tagged `other`.
fn filtered_stack() -> LayerStack {
    let stack = build_stack();
    tagged_fact(&stack, LAYER, "best", "learning algorithms", &[1.0, 0.0, 0.0], "other");
    tagged_fact(&stack, LAYER, "ok", "learning to cook", &[0.7, 0.3, 0.0], "wanted");
    tagged_fact(&stack, LAYER, "off", "cooking recipes", &[0.0, 0.0, 1.0], "wanted");
    index_text(&stack);
    index_vector(&stack);
    stack
}

#[test]
fn filtered_hybrid_search_no_longer_drops_the_filter() {
    let stack = filtered_stack();
    let mut request = hybrid_request("learning", &[1.0, 0.0, 0.0], 10);

    let unfiltered = stack.search(&request).unwrap();
    assert!(cids(&unfiltered).contains(&"best".to_owned()));

    request.filter = Some(tag_filter("wanted"));
    let hits = stack.search(&request).unwrap();
    let got = cids(&hits);
    assert!(!got.contains(&"best".to_owned()), "{got:?}");
    assert!(got.contains(&"ok".to_owned()), "{got:?}");
}

#[test]
fn filtered_text_only_and_vector_only_search_apply_the_filter() {
    let stack = filtered_stack();

    let mut text = text_request("learning", 10);
    text.filter = Some(tag_filter("wanted"));
    assert_eq!(cids(&stack.search(&text).unwrap()), vec!["ok".to_owned()]);

    let mut vector = hybrid_request("unused", &[1.0, 0.0, 0.0], 10);
    vector.text = None;
    vector.filter = Some(tag_filter("wanted"));
    let mut got = cids(&stack.search(&vector).unwrap());
    got.sort();
    assert_eq!(got, vec!["off".to_owned(), "ok".to_owned()]);
}

#[test]
fn filtered_explain_mode_ranks_like_filtered_plain_search() {
    let stack = filtered_stack();
    let mut request = hybrid_request("learning", &[1.0, 0.0, 0.0], 10);
    request.filter = Some(tag_filter("wanted"));

    let plain = stack.search_with_expansion(&request, None).unwrap();
    let explained = stack.search_with_expansion_explained(&request, None).unwrap();
    assert_eq!(
        cids(&plain),
        explained
            .iter()
            .filter_map(|(h, _)| h.canonical_id.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_filter_that_matches_nothing_returns_no_hits_but_a_missing_text_index_still_fails() {
    let stack = filtered_stack();
    let mut request = text_request("learning", 10);
    request.filter = Some(tag_filter("nobody"));
    assert!(stack.search(&request).unwrap().is_empty());

    let bare = build_stack();
    tagged_fact(&bare, LAYER, "a", "learning", &[1.0, 0.0, 0.0], "wanted");
    let err = bare.search(&request).unwrap_err();
    assert!(err.to_string().contains("No text index"), "{err}");
}

#[test]
fn graph_expansion_only_injects_neighbours_that_match_the_filter() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    tagged_fact(&stack, LAYER, "anchor", "alpha anchor", &[1.0, 0.0, 0.0], "wanted");
    tagged_fact(&stack, LAYER, "kin", "gamma kin", &[0.0, 1.0, 0.0], "wanted");
    tagged_fact(&stack, LAYER, "stranger", "delta stranger", &[0.0, 0.0, 1.0], "other");
    for cid in ["anchor", "kin", "stranger"] {
        mention(&stack, cid, "entity:a");
    }
    index_text(&stack);

    let mut request = text_request("alpha", 10);
    let expand = policy(0.5, 5);

    // Without a filter both neighbours are injected.
    let mut all = cids(&stack.search_with_expansion(&request, Some(&expand)).unwrap());
    all.sort();
    assert_eq!(all, vec!["anchor", "kin", "stranger"]);

    request.filter = Some(tag_filter("wanted"));
    let mut plain = cids(&stack.search_with_expansion(&request, Some(&expand)).unwrap());
    plain.sort();
    assert_eq!(plain, vec!["anchor", "kin"]);

    let explained = stack.search_with_expansion_explained(&request, Some(&expand)).unwrap();
    let mut explained: Vec<String> = explained.iter().filter_map(|(h, _)| h.canonical_id.clone()).collect();
    explained.sort();
    assert_eq!(explained, vec!["anchor", "kin"]);
}

fn decreed_fact(stack: &LayerStack, layer_name: &str, cid: &str, tag: &str, decree: bool) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String("learning policy".into()));
    props.insert("meta.tag".to_owned(), Value::String(tag.into()));
    if decree {
        props.insert("_decree_strength".to_owned(), Value::String("binding".into()));
    }
    layer_named(stack, layer_name).insert_node("Memory", props).unwrap();
}

#[test]
fn a_decree_that_fails_the_filter_still_shadows_lower_copies() {
    let stack = build_two_layer_stack();
    // The decree sits in the higher-authority layer and fails the filter. The lower copy passes.
    decreed_fact(&stack, LAYER_A, "policy", "other", true);
    decreed_fact(&stack, LAYER_B, "policy", "wanted", false);
    decreed_fact(&stack, LAYER_B, "plain", "wanted", false);
    index_text_in(&stack, LAYER_A);
    index_text_in(&stack, LAYER_B);

    let mut request = text_request("learning", 10);
    let unfiltered = stack.search(&request).unwrap();
    let got: Vec<_> = unfiltered
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("policy"))
        .map(|h| h.source_layer.as_str().to_owned())
        .collect();
    assert_eq!(got, vec![LAYER_A.to_owned()]);

    // The decree wins by fiat, so the shadowed copy does not come back through the filter.
    request.filter = Some(tag_filter("wanted"));
    for explained in [false, true] {
        let got = if explained {
            let hits = stack.search_with_expansion_explained(&request, None).unwrap();
            hits.into_iter().filter_map(|(h, _)| h.canonical_id).collect::<Vec<_>>()
        } else {
            cids(&stack.search(&request).unwrap())
        };
        assert_eq!(got, vec!["plain".to_owned()], "explained {explained}");
    }
}

#[test]
fn stack_vector_search_keeps_a_decree_that_fails_the_filter_shadowing() {
    let stack = build_two_layer_stack();
    // The decreed copy fails the filter. The lower copy passes.
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String("policy".into()));
    props.insert("body".to_owned(), Value::String("learning policy".into()));
    props.insert("embedding".to_owned(), Value::from([1.0f32, 0.0, 0.0].as_slice()));
    props.insert("meta.tag".to_owned(), Value::String("other".into()));
    props.insert("_decree_strength".to_owned(), Value::String("binding".into()));
    layer_named(&stack, LAYER_A).insert_node("Memory", props).unwrap();
    tagged_fact(&stack, LAYER_B, "policy", "learning policy", &[1.0, 0.0, 0.0], "wanted");
    tagged_fact(&stack, LAYER_B, "plain", "learning plain", &[0.9, 0.1, 0.0], "wanted");
    for layer in [LAYER_A, LAYER_B] {
        layer_named(&stack, layer)
            .create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
            .unwrap();
    }

    let query = [1.0f32, 0.0, 0.0];
    let filter = tag_filter("wanted");
    let hits = stack
        .vector_search("Memory", "embedding", &query, 10, None, Some(&filter))
        .unwrap();
    let got: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.clone()).collect();
    assert_eq!(got, vec!["plain".to_owned()]);

    // Without a filter the decreed copy wins and the lower copy is shadowed.
    let hits = stack
        .vector_search("Memory", "embedding", &query, 10, None, None)
        .unwrap();
    let policy: Vec<_> = hits
        .iter()
        .filter(|h| h.canonical_id.as_deref() == Some("policy"))
        .collect();
    assert_eq!(policy.len(), 1);
}

#[test]
fn ordinary_shadowing_stays_per_copy_under_a_filter() {
    let stack = build_two_layer_stack();
    decreed_fact(&stack, LAYER_A, "note", "other", false);
    decreed_fact(&stack, LAYER_B, "note", "wanted", false);
    index_text_in(&stack, LAYER_A);
    index_text_in(&stack, LAYER_B);

    let mut request = text_request("learning", 10);
    request.filter = Some(tag_filter("wanted"));
    let hits = stack.search(&request).unwrap();
    assert_eq!(cids(&hits), vec!["note".to_owned()]);
    assert_eq!(hits[0].source_layer.as_str(), LAYER_B);
}

#[test]
fn the_filter_applies_in_every_layer() {
    let stack = build_two_layer_stack();
    for layer in [LAYER_A, LAYER_B] {
        tagged_fact(
            &stack,
            layer,
            &format!("{layer}-keep"),
            "learning",
            &[1.0, 0.0, 0.0],
            "wanted",
        );
        tagged_fact(
            &stack,
            layer,
            &format!("{layer}-drop"),
            "learning",
            &[1.0, 0.0, 0.0],
            "other",
        );
        layer_named(&stack, layer).create_text_index("Memory", "body").unwrap();
        layer_named(&stack, layer)
            .create_vector_index("Memory", "embedding", Some(3), Some("cosine"))
            .unwrap();
    }
    let mut request = hybrid_request("learning", &[1.0, 0.0, 0.0], 10);
    request.filter = Some(tag_filter("wanted"));

    let mut got = cids(&stack.search(&request).unwrap());
    got.sort();
    assert_eq!(got, vec!["private-keep".to_owned(), "shared-keep".to_owned()]);
}
