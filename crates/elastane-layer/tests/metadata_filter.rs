//! Metadata filtering on the layer's list primitive and on its text, vector and hybrid legs.

use std::collections::HashMap;

use elastane_core::{Layer, LayerId, MetadataFilter, Priority};
use elastane_layer::SeparateDbLayer;
use grafeo::Value;
use serde_json::json;

fn layer(name: &str) -> SeparateDbLayer {
    SeparateDbLayer::new_in_memory(LayerId::new(name).unwrap(), Priority::new(0))
}

fn filter(value: serde_json::Value) -> MetadataFilter {
    let map: HashMap<String, serde_json::Value> = serde_json::from_value(value).unwrap();
    MetadataFilter::from_json(map).unwrap().unwrap()
}

fn s(text: &str) -> Value {
    Value::String(text.into())
}

/// Inserts a `Doc` node with extra properties.
fn insert_doc(l: &SeparateDbLayer, cid: &str, body: &str, embedding: Option<&[f32]>, extra: Vec<(&str, Value)>) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), s(cid));
    props.insert("body".to_owned(), s(body));
    if let Some(embedding) = embedding {
        props.insert("embedding".to_owned(), Value::from(embedding));
    }
    for (key, value) in extra {
        props.insert(key.to_owned(), value);
    }
    l.insert_node("Doc", props).unwrap();
}

fn cids(hits: &[elastane_core::SearchHit]) -> Vec<&str> {
    hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect()
}

fn match_ids(l: &SeparateDbLayer, f: &MetadataFilter) -> Vec<String> {
    let mut ids: Vec<String> = l
        .matching_nodes("Doc", f)
        .unwrap()
        .into_iter()
        .filter_map(|m| m.canonical_id)
        .collect();
    ids.sort();
    ids
}

// ── matching_nodes ─────────────────────────────────────────────

#[test]
fn matching_nodes_matches_equality_by_stored_type() {
    let l = layer("mf_equality");
    insert_doc(&l, "a", "x", None, vec![("meta.priority", Value::Int64(5))]);
    insert_doc(&l, "b", "x", None, vec![("meta.priority", Value::Float64(5.0))]);
    insert_doc(&l, "c", "x", None, vec![("meta.priority", s("5"))]);
    insert_doc(&l, "d", "x", None, vec![]);

    assert_eq!(match_ids(&l, &filter(json!({ "meta.priority": 5 }))), vec!["a"]);
}

#[test]
fn matching_nodes_matches_membership() {
    let l = layer("mf_membership");
    insert_doc(&l, "a", "x", None, vec![("meta.tag", s("red"))]);
    insert_doc(&l, "b", "x", None, vec![("meta.tag", s("blue"))]);
    insert_doc(&l, "c", "x", None, vec![("meta.tag", s("green"))]);

    assert_eq!(
        match_ids(&l, &filter(json!({ "meta.tag": ["red", "green"] }))),
        vec!["a", "c"]
    );
}

#[test]
fn matching_nodes_requires_every_key() {
    let l = layer("mf_conjunction");
    insert_doc(
        &l,
        "a",
        "x",
        None,
        vec![("meta.tag", s("red")), ("frontmatter.author", s("ada"))],
    );
    insert_doc(&l, "b", "x", None, vec![("meta.tag", s("red"))]);
    insert_doc(&l, "c", "x", None, vec![("frontmatter.author", s("ada"))]);

    let f = filter(json!({ "meta.tag": "red", "frontmatter.author": "ada" }));
    assert_eq!(match_ids(&l, &f), vec!["a"]);
}

#[test]
fn matching_nodes_excludes_retired_nodes() {
    let l = layer("mf_retired");
    insert_doc(&l, "old", "x", None, vec![("meta.tag", s("red"))]);
    insert_doc(&l, "new", "x", None, vec![("meta.tag", s("red"))]);
    l.remove_node("old").unwrap();

    assert_eq!(match_ids(&l, &filter(json!({ "meta.tag": "red" }))), vec!["new"]);
}

#[test]
fn matching_nodes_only_looks_at_the_label() {
    let l = layer("mf_label");
    insert_doc(&l, "a", "x", None, vec![("meta.tag", s("red"))]);
    l.insert("INSERT (:Other {canonical_id: 'o', `meta.tag`: 'red'})")
        .unwrap();

    assert_eq!(match_ids(&l, &filter(json!({ "meta.tag": "red" }))), vec!["a"]);
}

#[test]
fn a_stored_map_with_dollar_keys_is_data_not_an_operator() {
    let l = layer("mf_dollar");
    let stored = elastane_core::json_to_grafeo(json!({ "$gt": 0 }));
    insert_doc(&l, "a", "x", None, vec![("meta.n", stored)]);
    insert_doc(&l, "b", "x", None, vec![("meta.n", Value::Int64(1))]);

    assert_eq!(match_ids(&l, &filter(json!({ "meta.n": 1 }))), vec!["b"]);
}

// ── text leg ───────────────────────────────────────────────────

#[test]
fn filtered_text_search_finds_a_match_the_top_k_would_not() {
    let l = layer("mf_text_selective");
    // Thirty documents outscore the one that matches the filter.
    for i in 0..30 {
        insert_doc(
            &l,
            &format!("noise-{i}"),
            "orchid orchid orchid orchid",
            None,
            vec![("meta.keep", Value::Bool(false))],
        );
    }
    insert_doc(
        &l,
        "wanted",
        "a single orchid among many other words that dilute the score",
        None,
        vec![("meta.keep", Value::Bool(true))],
    );
    l.create_text_index("Doc", "body").unwrap();

    let unfiltered = l.text_search("Doc", "body", "orchid", 3).unwrap();
    assert!(!cids(&unfiltered).contains(&"wanted"));

    let hits = l
        .text_search_filtered("Doc", "body", "orchid", 3, &filter(json!({ "meta.keep": true })))
        .unwrap();
    assert_eq!(cids(&hits), vec!["wanted"]);
}

#[test]
fn filtered_text_search_keeps_the_unfiltered_score() {
    let l = layer("mf_text_score");
    insert_doc(&l, "a", "orchid garden", None, vec![("meta.tag", s("x"))]);
    insert_doc(&l, "b", "orchid garden path", None, vec![("meta.tag", s("y"))]);
    l.create_text_index("Doc", "body").unwrap();

    let all = l.text_search("Doc", "body", "orchid", 10).unwrap();
    let want = all
        .iter()
        .find(|h| h.canonical_id.as_deref() == Some("a"))
        .unwrap()
        .score;
    let hits = l
        .text_search_filtered("Doc", "body", "orchid", 10, &filter(json!({ "meta.tag": "x" })))
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert!((hits[0].score - want).abs() < 1e-9);
}

#[test]
fn filtered_text_search_drops_retired_matches() {
    let l = layer("mf_text_retired");
    insert_doc(&l, "gone", "orchid", None, vec![("meta.tag", s("x"))]);
    insert_doc(&l, "kept", "orchid", None, vec![("meta.tag", s("x"))]);
    l.create_text_index("Doc", "body").unwrap();
    l.remove_node("gone").unwrap();

    let hits = l
        .text_search_filtered("Doc", "body", "orchid", 10, &filter(json!({ "meta.tag": "x" })))
        .unwrap();
    assert_eq!(cids(&hits), vec!["kept"]);
}

#[test]
fn filtered_text_search_with_no_match_is_empty() {
    let l = layer("mf_text_empty");
    insert_doc(&l, "a", "orchid", None, vec![("meta.tag", s("x"))]);
    l.create_text_index("Doc", "body").unwrap();

    let hits = l
        .text_search_filtered("Doc", "body", "orchid", 10, &filter(json!({ "meta.tag": "nope" })))
        .unwrap();
    assert!(hits.is_empty());
}

#[test]
fn filtered_text_search_reports_a_missing_index_even_when_nothing_matches() {
    let l = layer("mf_text_missing");
    insert_doc(&l, "a", "orchid", None, vec![("meta.tag", s("x"))]);

    let err = l
        .text_search_filtered("Doc", "body", "orchid", 10, &filter(json!({ "meta.tag": "nope" })))
        .unwrap_err();
    assert!(err.to_string().contains("No text index"), "{err}");
}

// ── vector leg ─────────────────────────────────────────────────

fn small_vector_layer(name: &str) -> SeparateDbLayer {
    let l = layer(name);
    insert_doc(&l, "near", "x", Some(&[1.0, 0.0, 0.0]), vec![("meta.tag", s("other"))]);
    insert_doc(&l, "mid", "x", Some(&[0.8, 0.2, 0.0]), vec![("meta.tag", s("wanted"))]);
    insert_doc(&l, "far", "x", Some(&[0.0, 1.0, 0.0]), vec![("meta.tag", s("wanted"))]);
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();
    l
}

#[test]
fn filtered_vector_search_returns_only_matches_nearest_first() {
    let l = small_vector_layer("mf_vec_small");
    let f = filter(json!({ "meta.tag": "wanted" }));

    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 5, None, Some(&f))
        .unwrap();
    assert_eq!(cids(&hits), vec!["mid", "far"]);
    assert!(hits[0].score <= hits[1].score);
}

#[test]
fn filtered_vector_search_skips_retired_predecessors() {
    let l = small_vector_layer("mf_vec_retired");
    l.remove_node("mid").unwrap();

    let f = filter(json!({ "meta.tag": "wanted" }));
    let hits = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 5, None, Some(&f))
        .unwrap();
    assert_eq!(cids(&hits), vec!["far"]);
}

#[test]
fn filtered_vector_search_scores_with_the_index_metric() {
    let l = layer("mf_vec_metric");
    insert_doc(&l, "a", "x", Some(&[3.0, 0.0]), vec![("meta.tag", s("t"))]);
    insert_doc(&l, "b", "x", Some(&[1.0, 1.0]), vec![("meta.tag", s("t"))]);
    l.create_vector_index("Doc", "embedding", Some(2), Some("euclidean"))
        .unwrap();

    let f = filter(json!({ "meta.tag": "t" }));
    let exact = l
        .vector_search("Doc", "embedding", &[1.0, 0.0], 2, None, Some(&f))
        .unwrap();
    let plain = l.vector_search("Doc", "embedding", &[1.0, 0.0], 2, None, None).unwrap();
    assert_eq!(cids(&exact), cids(&plain));
    for (e, p) in exact.iter().zip(&plain) {
        assert!((e.score - p.score).abs() < 1e-5, "{} vs {}", e.score, p.score);
    }
}

#[test]
fn vector_search_refuses_a_query_of_the_wrong_width() {
    let l = small_vector_layer("mf_vec_dims");
    let f = filter(json!({ "meta.tag": "wanted" }));

    for filter in [None, Some(&f)] {
        let err = l
            .vector_search("Doc", "embedding", &[1.0, 0.0], 5, None, filter)
            .unwrap_err();
        assert!(
            matches!(err, elastane_core::Error::VectorDimensionMismatch { .. }),
            "{err}"
        );
    }
}

#[test]
fn vector_search_reports_a_missing_index() {
    let l = layer("mf_vec_missing");
    insert_doc(&l, "a", "x", Some(&[1.0, 0.0, 0.0]), vec![("meta.tag", s("t"))]);
    let f = filter(json!({ "meta.tag": "t" }));

    let err = l
        .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0], 5, None, Some(&f))
        .unwrap_err();
    assert!(err.to_string().contains("No vector index"), "{err}");
}

/// A deterministic spread of four-wide vectors along a half circle. None equals the query
/// `[1, 0, 0, 0]`, and the last ones sit far from it.
fn spread(i: usize) -> [f32; 4] {
    let t = 0.2 + (i as f32) * 0.0015;
    [t.cos(), t.sin(), ((i % 7) as f32) * 0.05, ((i % 11) as f32) * 0.05]
}

/// The exact-scoring limit for the default index (beam 50, 32 links) is 1600 at 2000 nodes.
/// Allowlists of 1600 and 1601 sit on either side of it. Both must find the planted match.
#[test]
fn filtered_vector_search_finds_a_known_match_on_both_sides_of_the_exact_scoring_limit() {
    let l = layer("mf_vec_threshold");
    for i in 0..2000 {
        let in_1600 = i < 1599;
        let in_1601 = i < 1600;
        insert_doc(
            &l,
            &format!("n-{i}"),
            "x",
            Some(&spread(i)),
            vec![("meta.a", Value::Bool(in_1600)), ("meta.b", Value::Bool(in_1601))],
        );
    }
    // The planted match is the query itself, and it sits in both allowlists.
    insert_doc(
        &l,
        "planted",
        "x",
        Some(&[1.0, 0.0, 0.0, 0.0]),
        vec![("meta.a", Value::Bool(true)), ("meta.b", Value::Bool(true))],
    );
    l.create_vector_index("Doc", "embedding", Some(4), Some("cosine"))
        .unwrap();

    for (key, size) in [("meta.a", 1600), ("meta.b", 1601)] {
        let f = filter(json!({ key: true }));
        assert_eq!(match_ids(&l, &f).len(), size);
        let hits = l
            .vector_search("Doc", "embedding", &[1.0, 0.0, 0.0, 0.0], 3, None, Some(&f))
            .unwrap();
        assert_eq!(
            hits.first().and_then(|h| h.canonical_id.as_deref()),
            Some("planted"),
            "{key}"
        );
        assert_eq!(hits.len(), 3, "{key}");
    }
}

/// Vectors on a full circle, so the last ones sit right next to the query `[1, 0, 0, 0]`.
fn wrapped(i: usize) -> [f32; 4] {
    let t = 0.2 + (i as f32) * 0.0031;
    [t.cos(), t.sin(), ((i % 7) as f32) * 0.05, ((i % 11) as f32) * 0.05]
}

fn cosine_distance(a: &[f32; 4], b: &[f32; 4]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    1.0 - dot / (na * nb)
}

/// An allowlist of 85% of the index, over the exact-scoring limit, whose nearest neighbours are
/// all excluded. The index walk is trapped in the excluded cluster, so the search must fall back to
/// scoring the allowlist exactly.
#[test]
fn filtered_vector_walk_that_comes_back_short_falls_back_to_exact_scoring() {
    let l = layer("mf_vec_trapped");
    for i in 0..2000 {
        insert_doc(
            &l,
            &format!("n-{i}"),
            "x",
            Some(&wrapped(i)),
            vec![("meta.keep", Value::Bool(i < 1700))],
        );
    }
    l.create_vector_index("Doc", "embedding", Some(4), Some("cosine"))
        .unwrap();
    let f = filter(json!({ "meta.keep": true }));
    assert_eq!(match_ids(&l, &f).len(), 1700);

    let query = [1.0, 0.0, 0.0, 0.0];
    let mut want: Vec<(f32, usize)> = (0..1700).map(|i| (cosine_distance(&query, &wrapped(i)), i)).collect();
    want.sort_by(|a, b| a.0.total_cmp(&b.0));
    let want: Vec<String> = want.iter().take(3).map(|(_, i)| format!("n-{i}")).collect();

    for ef in [None, Some(40)] {
        let hits = l.vector_search("Doc", "embedding", &query, 3, ef, Some(&f)).unwrap();
        let got: Vec<String> = cids(&hits).iter().map(|s| s.to_string()).collect();
        assert_eq!(got, want, "ef {ef:?}");
    }
}

// ── hybrid ─────────────────────────────────────────────────────

fn hybrid_layer(name: &str) -> SeparateDbLayer {
    let l = layer(name);
    insert_doc(
        &l,
        "best",
        "learning algorithms",
        Some(&[1.0, 0.0, 0.0]),
        vec![("meta.tag", s("y"))],
    );
    insert_doc(
        &l,
        "ok",
        "learning to cook",
        Some(&[0.7, 0.3, 0.0]),
        vec![("meta.tag", s("x"))],
    );
    insert_doc(
        &l,
        "off",
        "cooking recipes",
        Some(&[0.0, 0.0, 1.0]),
        vec![("meta.tag", s("x"))],
    );
    l.create_text_index("Doc", "body").unwrap();
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();
    l
}

#[test]
fn filtered_hybrid_search_restricts_both_legs() {
    let l = hybrid_layer("mf_hybrid");
    let q = [1.0, 0.0, 0.0];

    let unfiltered = l
        .hybrid_search_explained("Doc", "body", "embedding", "learning", &q, 5, None, None)
        .unwrap();
    assert!(
        unfiltered
            .iter()
            .any(|(h, _)| h.canonical_id.as_deref() == Some("best"))
    );

    let f = filter(json!({ "meta.tag": "x" }));
    let hits = l
        .hybrid_search_explained("Doc", "body", "embedding", "learning", &q, 5, None, Some(&f))
        .unwrap();
    let ids: Vec<_> = hits.iter().filter_map(|(h, _)| h.canonical_id.as_deref()).collect();
    assert!(!ids.contains(&"best"), "{ids:?}");
    assert_eq!(ids.first(), Some(&"ok"));
}

#[test]
fn filtered_hybrid_search_tolerates_a_missing_text_index() {
    let l = layer("mf_hybrid_no_text");
    insert_doc(&l, "ok", "x", Some(&[1.0, 0.0, 0.0]), vec![("meta.tag", s("x"))]);
    insert_doc(&l, "no", "x", Some(&[0.9, 0.1, 0.0]), vec![("meta.tag", s("y"))]);
    l.create_vector_index("Doc", "embedding", Some(3), Some("cosine"))
        .unwrap();

    let f = filter(json!({ "meta.tag": "x" }));
    let hits = l
        .hybrid_search_explained("Doc", "body", "embedding", "x", &[1.0, 0.0, 0.0], 5, None, Some(&f))
        .unwrap();
    let ids: Vec<_> = hits.iter().filter_map(|(h, _)| h.canonical_id.as_deref()).collect();
    assert_eq!(ids, vec!["ok"]);
}

#[test]
fn hybrid_search_refuses_a_query_of_the_wrong_width() {
    let l = hybrid_layer("mf_hybrid_dims");
    let err = l
        .hybrid_search_explained("Doc", "body", "embedding", "learning", &[1.0, 0.0], 5, None, None)
        .unwrap_err();
    assert!(
        matches!(err, elastane_core::Error::VectorDimensionMismatch { .. }),
        "{err}"
    );
}
