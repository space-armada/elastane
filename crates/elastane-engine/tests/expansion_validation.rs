//! Guards the ground-truth assumptions the expansion-quality harness
//! (`benches/expansion_validation.rs`) relies on:
//!
//! 1. expansion ON recovers a connected fact a direct search misses (so the
//!    corpus genuinely exercises expansion and is net-positive on recall), and
//! 2. under a tight per-anchor cap the better-linked neighbor (more shared
//!    entities) is injected ahead of a weaker-linked one (so the cap sweep
//!    trades recall against distractor precision the way the report assumes).
//!
//! Text-only, matching the harness's deterministic non-diversity path; the bench
//! owns the full decay × cap sweep and the measured numbers.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{ExpansionPolicy, Layer, LayerId, Priority, RankedHit, RankingPolicy, SearchRequest, TextQuery};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::new();
    let id = LayerId::new(LAYER).unwrap();
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(id, Priority::new(5))));
    stack
}

fn layer(stack: &LayerStack) -> &dyn Layer {
    stack.get_layer(LAYER).unwrap()
}

fn fact(stack: &LayerStack, cid: &str, body: &str) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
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

fn cids(hits: &[RankedHit]) -> Vec<String> {
    hits.iter().filter_map(|h| h.canonical_id.clone()).collect()
}

#[test]
fn expansion_recovers_a_connected_fact_a_direct_search_misses() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    // Direct hit: matches the query and anchors the walk.
    fact(&stack, "fact:direct", "alpha core");
    // Connected-relevant: no query term, reachable only through the shared entity.
    fact(&stack, "fact:connected", "supplementary context");
    mention(&stack, "fact:direct", "entity:a");
    mention(&stack, "fact:connected", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);

    let off = cids(&stack.search_with_expansion(&request, None).unwrap());
    assert!(off.contains(&"fact:direct".to_string()), "the direct hit is retrieved");
    assert!(
        !off.contains(&"fact:connected".to_string()),
        "the connected fact is invisible to a direct search"
    );

    let on = cids(
        &stack
            .search_with_expansion(
                &request,
                Some(&ExpansionPolicy {
                    decay: 0.5,
                    max_per_anchor: 3,
                }),
            )
            .unwrap(),
    );
    assert!(
        on.contains(&"fact:connected".to_string()),
        "expansion recovers the connected fact, so it is net-positive on recall"
    );
}

#[test]
fn a_tight_cap_injects_the_better_linked_neighbor_first() {
    let stack = build_stack();
    entity(&stack, "entity:a");
    entity(&stack, "entity:b");
    // The anchor mentions both entities.
    fact(&stack, "fact:direct", "alpha core");
    mention(&stack, "fact:direct", "entity:a");
    mention(&stack, "fact:direct", "entity:b");
    // Two shared entities → the stronger graph link (relevant).
    fact(&stack, "fact:connected", "supplementary context");
    mention(&stack, "fact:connected", "entity:a");
    mention(&stack, "fact:connected", "entity:b");
    // One shared entity → the weaker graph link (distractor).
    fact(&stack, "fact:distractor", "unrelated tangent");
    mention(&stack, "fact:distractor", "entity:a");
    index_text(&stack);

    let request = text_request("alpha", 10);
    let on = cids(
        &stack
            .search_with_expansion(
                &request,
                Some(&ExpansionPolicy {
                    decay: 0.5,
                    max_per_anchor: 1,
                }),
            )
            .unwrap(),
    );

    assert!(
        on.contains(&"fact:connected".to_string()),
        "the better-linked neighbor wins the single cap slot"
    );
    assert!(
        !on.contains(&"fact:distractor".to_string()),
        "the weaker-linked distractor is dropped by the tight cap"
    );
}
