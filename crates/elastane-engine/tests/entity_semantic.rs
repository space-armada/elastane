//! Verifies the semantic resolution tier: resolution-embedding generation from
//! name + type + bounded mention context, candidate recall via `vector_search`
//! over the separate resolution index, per-tier cosine bands, `entity_type`
//! scoping, and isolation of the resolution index from fact retrieval.

use std::collections::HashMap;
use std::ops::ControlFlow;

use async_trait::async_trait;
use grafeo::Value;

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::{
    LayerStack, ResolutionEmbeddingConfig, SemanticCandidate, SemanticDecision, SemanticScanConfig,
    generate_resolution_embeddings, semantic_scan_layer,
};
use elastane_inference::{EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use elastane_layer::SeparateDbLayer;

const LAYER: &str = "team";
const DIMS: usize = 8;

fn build_stack() -> LayerStack {
    let mut stack = LayerStack::new();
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

fn read_resolution_embedding(stack: &LayerStack, cid: &str) -> Option<Vec<f32>> {
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer(stack)
        .execute_query_with_params(
            "MATCH (n:Entity WHERE n.canonical_id = $cid) RETURN n.resolution_embedding",
            params,
        )
        .unwrap();
    result.rows().first().and_then(|row| match row.first() {
        Some(Value::Vector(v)) => Some(v.to_vec()),
        _ => None,
    })
}

fn find_pair<'a>(result: &'a [SemanticCandidate], a: &str, b: &str) -> Option<&'a SemanticCandidate> {
    result.iter().find(|c| {
        (c.high_canonical_id == a && c.low_canonical_id == b) || (c.high_canonical_id == b && c.low_canonical_id == a)
    })
}

fn involves(result: &[SemanticCandidate], cid: &str) -> bool {
    result
        .iter()
        .any(|c| c.high_canonical_id == cid || c.low_canonical_id == cid)
}

/// Embedding provider that maps each text to a controllable unit vector, so the
/// cosine similarity between any two texts is engineered, not hashed. The angle
/// is chosen from keywords present in the text (which includes the entity name,
/// type, and mention context), letting a test force auto-merge / review / no
/// pairs and verify that mention context — not just the name — drives a match.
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
        if let Some(cb) = progress {
            if let ControlFlow::Break(()) = cb(EmbedProgress {
                completed: texts.len(),
                total: texts.len(),
            }) {
                return Err(elastane_inference::Error::Cancelled);
            }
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

#[tokio::test]
async fn generates_embeddings_on_separate_index() {
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:redis", "Redis", "Technology");
    insert_fact(&stack, "f:1", "postgres stores relational data");
    mention(&stack, "f:1", "e:pg");

    let result = generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();

    assert_eq!(result.entities_embedded, 2);
    assert_eq!(result.dimensions, DIMS);

    let pg = read_resolution_embedding(&stack, "e:pg").expect("postgres embedding written");
    assert_eq!(pg.len(), DIMS);
    assert!(read_resolution_embedding(&stack, "e:redis").is_some());
}

#[tokio::test]
async fn scan_auto_merges_near_pair_and_ignores_far() {
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");
    insert_entity(&stack, "e:redis", "Redis", "Technology");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();

    let scan = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();

    let pair = find_pair(&scan.candidates, "e:pg", "e:pgsql").expect("postgres pair recalled");
    assert!(matches!(pair.decision, SemanticDecision::AutoMerge(_)));
    assert!(pair.score >= 0.92);
    assert!(!involves(&scan.candidates, "e:redis"));
    assert_eq!(scan.entities_scanned, 3);
}

#[tokio::test]
async fn scan_classifies_review_band() {
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:var", "Postgres variant", "Technology");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();

    let scan = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();

    let pair = find_pair(&scan.candidates, "e:pg", "e:var").expect("review pair recalled");
    assert!(matches!(pair.decision, SemanticDecision::Review(_)));
    assert!(
        pair.score >= 0.80 && pair.score < 0.92,
        "score {} not in review band",
        pair.score
    );
}

#[tokio::test]
async fn mention_context_drives_match_not_name_alone() {
    // "the database" shares no name keyword with "Postgres", so without a
    // mention it sits far away and no pair forms.
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:db", "the database", "Technology");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();
    let before = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();
    assert!(find_pair(&before.candidates, "e:pg", "e:db").is_none());

    // Adding a fact that mentions "the database" with Postgres context pulls its
    // resolution embedding into the Postgres cluster.
    insert_fact(&stack, "f:1", "postgres backs the database");
    mention(&stack, "f:1", "e:db");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();
    let after = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();
    assert!(
        find_pair(&after.candidates, "e:pg", "e:db").is_some(),
        "mention context should make 'the database' a semantic match for Postgres"
    );
}

#[tokio::test]
async fn scan_separates_entity_types() {
    // Identical names and identical resolution vectors, but distinct types must
    // not pair: the vector_search is scoped to the querying entity's type.
    let stack = build_stack();
    insert_entity(&stack, "e:pg-tech", "Postgres", "Technology");
    insert_entity(&stack, "e:pg-co", "Postgres", "Company");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();

    let scan = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();
    assert!(find_pair(&scan.candidates, "e:pg-tech", "e:pg-co").is_none());
}

#[tokio::test]
async fn scan_scopes_each_entity_type_and_skips_retired_entities() {
    // The filter is built once per type. A retired entity keeps its vector in the
    // index but is not a live candidate.
    let stack = build_stack();
    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    insert_entity(&stack, "e:pgsql", "PostgreSQL", "Technology");
    insert_entity(&stack, "e:old", "Postgres legacy", "Technology");
    insert_entity(&stack, "e:redis", "Redis", "Company");
    insert_entity(&stack, "e:redis2", "Redis Labs", "Company");

    generate_resolution_embeddings(
        layer(&stack),
        &DirectedProvider,
        &ResolutionEmbeddingConfig::default(),
        None,
    )
    .await
    .unwrap();
    layer(&stack).remove_node("e:old").unwrap();

    let scan = semantic_scan_layer(&stack, LAYER, &SemanticScanConfig::default()).unwrap();

    assert!(find_pair(&scan.candidates, "e:pg", "e:pgsql").is_some());
    assert!(find_pair(&scan.candidates, "e:redis", "e:redis2").is_some());
    assert!(!involves(&scan.candidates, "e:old"));
}

#[tokio::test]
async fn resolution_index_isolated_from_fact_retrieval() {
    let stack = build_stack();
    let l = layer(&stack);

    // Fact-retrieval index on Memory.embedding, plus one fact with a vector.
    l.create_vector_index("Memory", "embedding", Some(DIMS), Some("cosine"))
        .unwrap();
    let mut fact = HashMap::new();
    fact.insert("canonical_id".to_owned(), Value::String("f:1".into()));
    fact.insert(
        "body".to_owned(),
        Value::String("postgres stores relational data".into()),
    );
    fact.insert(
        "embedding".to_owned(),
        Value::from(DirectedProvider::embed_one("postgres").as_slice()),
    );
    l.insert_node("Memory", fact).unwrap();
    l.rebuild_vector_index("Memory", "embedding").unwrap();

    insert_entity(&stack, "e:pg", "Postgres", "Technology");
    generate_resolution_embeddings(l, &DirectedProvider, &ResolutionEmbeddingConfig::default(), None)
        .await
        .unwrap();

    let query = DirectedProvider::embed_one("postgres");

    // Fact retrieval queries (Memory, embedding): never returns Entity nodes.
    let fact_hits = l.vector_search("Memory", "embedding", &query, 10, None, None).unwrap();
    assert!(
        fact_hits.iter().all(|h| h.label == "Memory"),
        "fact retrieval leaked a non-Memory node"
    );
    assert!(fact_hits.iter().any(|h| h.canonical_id.as_deref() == Some("f:1")));

    // The resolution index (Entity, resolution_embedding) holds only entities.
    let res_hits = l
        .vector_search("Entity", "resolution_embedding", &query, 10, None, None)
        .unwrap();
    assert!(
        res_hits.iter().all(|h| h.label == "Entity"),
        "resolution index leaked a non-Entity node"
    );
    assert!(res_hits.iter().any(|h| h.canonical_id.as_deref() == Some("e:pg")));
}
