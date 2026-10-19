//! Semantic resolution tier: cosine-similarity matching over a
//! resolution-purpose entity embedding for co-references the exact and fuzzy
//! tiers structurally cannot reach — synonyms and aliases with little or no
//! surface overlap (`the database` =~ `Postgres`).
//!
//! Two responsibilities, both batch-only (the resolution embedding does not
//! exist at write time, so semantic matching never runs on the hot path):
//!
//! - [`generate_resolution_embeddings`] mints the embedding for every live
//!   entity from `name` + `entity_type` + a bounded sample of the facts that
//!   `MENTION` it, using the configured fact embedding provider. Mention context
//!   is what earns the tier its place: a bare name embedding only catches what
//!   the model knows lexically (which the Jaro-Winkler fuzzy tier already
//!   covers), whereas mention context places overlap-free co-references near
//!   each other. The vectors live on their own `(Entity, resolution_embedding)`
//!   HNSW index, disjoint from the `(Memory, embedding)` fact-retrieval index,
//!   so they never pollute fact search.
//! - [`semantic_scan_layer`] recalls near neighbours per entity via
//!   `vector_search`, scoped to the same `entity_type`, and *reports* candidate
//!   pairs (no mutation). Applying them — auto-merge and `POSSIBLE_DUPLICATE`
//!   edges — is the batch dedup command's job.
//!
//! Thresholds are per-tier and independent: cosine similarity is not comparable
//! to the fuzzy Jaro-Winkler scale, so there is no cross-tier `max()`. The
//! boundary biases toward under-merge — ambiguous pairs surface for review
//! rather than auto-merging.

use std::collections::{HashMap, HashSet};

use grafeo::Value;

use elastane_core::{Layer, MetadataFilter};
use elastane_inference::{EmbedKind, EmbeddingProvider, ProgressCallback};

use crate::entity_fuzzy::ordered_pair;
use crate::{Error, LayerStack, Result};

/// `detection_method` value for the semantic cosine tier, stored on the
/// `POSSIBLE_DUPLICATE` edges this tier's matches produce (in the batch dedup
/// command). Distinguishes semantic matches from fuzzy ones during review.
pub const METHOD_SEMANTIC: &str = "semantic-cosine";

/// Node label carrying the resolution embedding.
const ENTITY_LABEL: &str = "Entity";

/// Property holding the resolution-purpose entity embedding. Distinct from the
/// `Memory.embedding` fact-retrieval property, so the two HNSW indexes never
/// overlap and fact search never sees a resolution vector.
pub const RESOLUTION_EMBEDDING_PROP: &str = "resolution_embedding";

/// Default auto-merge cutoff for the semantic tier. At or above this cosine
/// similarity two entities collapse without review.
pub const DEFAULT_SEMANTIC_AUTO_MERGE: f64 = 0.92;

/// Default review cutoff for the semantic tier. Between this and the auto-merge
/// cutoff a pair is recorded for review but not merged.
pub const DEFAULT_SEMANTIC_REVIEW: f64 = 0.80;

/// Default number of mentioning facts sampled into the resolution string.
pub const DEFAULT_MAX_MENTIONS: usize = 8;

/// Default per-mention character budget; each sampled fact body is truncated to
/// this many characters so one verbose fact cannot dominate the embedding.
pub const DEFAULT_MENTION_CHARS: usize = 280;

/// Default number of neighbours recalled per entity in the semantic scan. At
/// least two so a runner-up is visible if needed downstream.
pub const DEFAULT_SEMANTIC_TOP_K: usize = 10;

/// Per-tier auto-merge / review cutoffs, calibrated to the cosine-similarity
/// scale. Independent of the fuzzy tier's Jaro-Winkler cutoffs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SemanticThresholds {
    /// At or above this similarity, collapse the pair without review.
    pub auto_merge: f64,
    /// At or above this similarity (but below `auto_merge`), record for review.
    pub review: f64,
}

impl Default for SemanticThresholds {
    fn default() -> Self {
        Self {
            auto_merge: DEFAULT_SEMANTIC_AUTO_MERGE,
            review: DEFAULT_SEMANTIC_REVIEW,
        }
    }
}

/// The decision the semantic tier reaches for one candidate pair.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SemanticDecision {
    /// Similarity at or above the auto-merge cutoff: collapse the pair.
    AutoMerge(f64),
    /// Similarity in the review band: record a `POSSIBLE_DUPLICATE` edge.
    Review(f64),
    /// Similarity below the review cutoff: not a match.
    NoMatch,
}

impl SemanticDecision {
    /// The similarity score, regardless of band; `0.0` for
    /// [`SemanticDecision::NoMatch`].
    pub fn score(self) -> f64 {
        match self {
            SemanticDecision::AutoMerge(s) | SemanticDecision::Review(s) => s,
            SemanticDecision::NoMatch => 0.0,
        }
    }
}

/// Classifies a cosine similarity against the thresholds.
pub fn classify(similarity: f64, thresholds: &SemanticThresholds) -> SemanticDecision {
    if similarity >= thresholds.auto_merge {
        SemanticDecision::AutoMerge(similarity)
    } else if similarity >= thresholds.review {
        SemanticDecision::Review(similarity)
    } else {
        SemanticDecision::NoMatch
    }
}

/// Configuration for [`generate_resolution_embeddings`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolutionEmbeddingConfig {
    /// Maximum mentioning facts sampled into the resolution string.
    pub max_mentions: usize,
    /// Per-mention character budget; each sampled fact body is truncated here.
    pub max_mention_chars: usize,
}

impl Default for ResolutionEmbeddingConfig {
    fn default() -> Self {
        Self {
            max_mentions: DEFAULT_MAX_MENTIONS,
            max_mention_chars: DEFAULT_MENTION_CHARS,
        }
    }
}

/// Result of one [`generate_resolution_embeddings`] run.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolutionEmbeddingResult {
    /// Number of live entities that received a resolution embedding.
    pub entities_embedded: u64,
    /// Dimensionality of the embeddings written (the provider's dimension).
    pub dimensions: usize,
}

/// Configuration for the semantic candidate scan.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SemanticScanConfig {
    pub thresholds: SemanticThresholds,
    /// Neighbours recalled per entity from the resolution index.
    pub top_k: usize,
    /// HNSW `ef` search-quality parameter; `None` uses the index default.
    pub ef: Option<usize>,
}

impl Default for SemanticScanConfig {
    fn default() -> Self {
        Self {
            thresholds: SemanticThresholds::default(),
            top_k: DEFAULT_SEMANTIC_TOP_K,
            ef: None,
        }
    }
}

/// A candidate duplicate pair the semantic scan found, ordered high->low.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticCandidate {
    pub high_canonical_id: String,
    pub low_canonical_id: String,
    pub score: f64,
    pub decision: SemanticDecision,
}

/// Result of one [`semantic_scan_layer`] sweep: the candidate pairs (no mutation
/// performed) and the number of entities scanned.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticScanResult {
    pub candidates: Vec<SemanticCandidate>,
    pub entities_scanned: u64,
}

/// Generates the resolution-purpose embedding for every live entity in `layer`
/// and stores it on the separate `(Entity, resolution_embedding)` HNSW index.
///
/// The resolution string is `name` + `entity_type` + a bounded, deterministic
/// sample of the bodies of facts that `MENTION` the entity. Embeddings are
/// generated in one batch call to `provider` (the configured fact provider) and
/// written back per entity; the index is then rebuilt so the bulk write is
/// fully searchable. Co-located with the batch sweep so the hot insert path
/// mints no resolution vector.
#[tracing::instrument(level = "info", skip_all, name = "generate_resolution_embeddings", fields(model = %provider.model_id(), dimensions = provider.dimensions(), max_mentions = config.max_mentions))]
pub async fn generate_resolution_embeddings(
    layer: &dyn Layer,
    provider: &dyn EmbeddingProvider,
    config: &ResolutionEmbeddingConfig,
    progress: Option<&ProgressCallback>,
) -> Result<ResolutionEmbeddingResult> {
    let dimensions = provider.dimensions();

    // Build (canonical_id, resolution_string) for every live entity, skipping
    // any whose resolution string is empty (no name and no type to anchor on).
    let mut targets: Vec<(String, String)> = Vec::new();
    for (cid, name, entity_type) in live_entities(layer)? {
        let mentions = mention_context(layer, &cid, config.max_mentions, config.max_mention_chars)?;
        let resolution = resolution_string(&name, &entity_type, &mentions);
        if resolution.is_empty() {
            continue;
        }
        targets.push((cid, resolution));
    }

    if targets.is_empty() {
        // Still ensure the index exists so a later scan does not fail on a
        // missing index for an entity set that simply has no embeddable names.
        layer.create_vector_index(
            ENTITY_LABEL,
            RESOLUTION_EMBEDDING_PROP,
            Some(dimensions),
            Some("cosine"),
        )?;
        return Ok(ResolutionEmbeddingResult {
            entities_embedded: 0,
            dimensions,
        });
    }

    let texts: Vec<&str> = targets.iter().map(|(_, s)| s.as_str()).collect();
    let embeddings = provider
        .embed(&texts, EmbedKind::Document, progress)
        .await
        .map_err(|e| Error::Semantic(format!("embedding provider failed: {e}")))?;
    if embeddings.len() != targets.len() {
        return Err(Error::Semantic(format!(
            "embedding provider returned {} vectors for {} entities",
            embeddings.len(),
            targets.len(),
        )));
    }

    // Ensure the resolution index exists before writing so the per-node writes
    // index incrementally, then rebuild after the bulk write for a clean index.
    layer.create_vector_index(
        ENTITY_LABEL,
        RESOLUTION_EMBEDDING_PROP,
        Some(dimensions),
        Some("cosine"),
    )?;

    for ((cid, _), embedding) in targets.iter().zip(embeddings.iter()) {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(cid.clone().into()));
        params.insert("vec".to_owned(), Value::from(embedding.as_slice()));
        layer.execute_query_with_params(
            "MATCH (n:Entity WHERE n.canonical_id = $cid) SET n.resolution_embedding = $vec",
            params,
        )?;
    }

    layer.rebuild_vector_index(ENTITY_LABEL, RESOLUTION_EMBEDDING_PROP)?;

    Ok(ResolutionEmbeddingResult {
        entities_embedded: targets.len() as u64,
        dimensions,
    })
}

/// Scans a layer's live entities for semantic duplicate pairs by recalling each
/// entity's nearest same-type neighbours from the resolution index.
///
/// Reports candidate pairs without merging or writing edges; applying them is
/// the batch dedup command's responsibility. Requires
/// [`generate_resolution_embeddings`] to have run first — entities without a
/// resolution embedding are skipped.
#[tracing::instrument(level = "info", skip_all, name = "semantic_scan_layer", fields(layer_id, top_k = config.top_k))]
pub fn semantic_scan_layer(
    stack: &LayerStack,
    layer_id: &str,
    config: &SemanticScanConfig,
) -> Result<SemanticScanResult> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
        id: layer_id.to_owned(),
    })?;

    let embedded = embedded_entities(layer)?;
    let entities_scanned = embedded.len() as u64;

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut candidates: Vec<SemanticCandidate> = Vec::new();

    // One filter per entity type, built before the loop.
    let type_filters: HashMap<&str, MetadataFilter> = embedded
        .iter()
        .map(|(_, entity_type, _)| entity_type.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .map(|entity_type| {
            (
                entity_type,
                MetadataFilter::equals("entity_type", Value::String(entity_type.into())),
            )
        })
        .collect();

    for (cid, entity_type, vector) in &embedded {
        let hits = layer.vector_search(
            ENTITY_LABEL,
            RESOLUTION_EMBEDDING_PROP,
            vector,
            config.top_k,
            config.ef,
            type_filters.get(entity_type.as_str()),
        )?;

        for hit in hits {
            let Some(other) = hit.canonical_id.as_deref() else {
                continue;
            };
            if other == cid {
                continue;
            }
            let similarity = 1.0 - hit.score;
            let decision = classify(similarity, &config.thresholds);
            if matches!(decision, SemanticDecision::NoMatch) {
                continue;
            }
            let (high, low) = ordered_pair(cid, other);
            if !seen.insert((high.to_owned(), low.to_owned())) {
                continue;
            }
            candidates.push(SemanticCandidate {
                high_canonical_id: high.to_owned(),
                low_canonical_id: low.to_owned(),
                score: decision.score(),
                decision,
            });
        }
    }

    candidates.sort_by(|a, b| {
        a.high_canonical_id
            .cmp(&b.high_canonical_id)
            .then(a.low_canonical_id.cmp(&b.low_canonical_id))
    });

    Ok(SemanticScanResult {
        candidates,
        entities_scanned,
    })
}

/// Builds the resolution string from `name`, `entity_type`, and the already
/// truncated/sampled mention bodies. Whitespace-joined; empty parts dropped so
/// a typeless or mentionless entity still produces a clean string.
pub(crate) fn resolution_string(name: &str, entity_type: &str, mentions: &[String]) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(2 + mentions.len());
    if !name.is_empty() {
        parts.push(name);
    }
    if !entity_type.is_empty() {
        parts.push(entity_type);
    }
    for m in mentions {
        if !m.is_empty() {
            parts.push(m);
        }
    }
    parts.join(" ")
}

/// Reads a bounded, deterministic sample of the bodies of live facts that
/// `MENTION` the entity. Ordered by fact `canonical_id` so the sample — and thus
/// the embedding — is reproducible across runs; each body is truncated to
/// `max_chars` characters.
fn mention_context(layer: &dyn Layer, cid: &str, max_mentions: usize, max_chars: usize) -> Result<Vec<String>> {
    if max_mentions == 0 {
        return Ok(Vec::new());
    }
    let mut params = HashMap::new();
    params.insert("cid".to_owned(), Value::String(cid.into()));
    let result = layer.execute_query_with_params(
        "MATCH (m:Memory)-[:MENTIONS]->(n:Entity {canonical_id: $cid}) \
         WHERE m.retired_at IS NULL \
         RETURN m.canonical_id, m.body ORDER BY m.canonical_id",
        params,
    )?;
    Ok(result
        .rows()
        .iter()
        .filter_map(|row| match row.get(1) {
            Some(Value::String(body)) => Some(truncate_chars(body, max_chars)),
            _ => None,
        })
        .take(max_mentions)
        .collect())
}

/// Truncates `s` to at most `max` characters (not bytes), so multi-byte text is
/// never split mid-character.
fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Reads all live `(canonical_id, name, entity_type)` triples for `Entity`
/// nodes. A missing `entity_type` reads as the empty string.
fn live_entities(layer: &dyn Layer) -> Result<Vec<(String, String, String)>> {
    let result = layer
        .execute_query("MATCH (n:Entity) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.name, n.entity_type")?;
    Ok(result
        .rows()
        .iter()
        .filter_map(|row| {
            let cid = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => return None,
            };
            let name = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            };
            let entity_type = match row.get(2) {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            };
            Some((cid, name, entity_type))
        })
        .collect())
}

/// Reads live `(canonical_id, entity_type, vector)` triples for `Entity` nodes
/// that carry a resolution embedding.
fn embedded_entities(layer: &dyn Layer) -> Result<Vec<(String, String, Vec<f32>)>> {
    let result = layer.execute_query(
        "MATCH (n:Entity) WHERE n.retired_at IS NULL AND n.resolution_embedding IS NOT NULL \
         RETURN n.canonical_id, n.entity_type, n.resolution_embedding",
    )?;
    Ok(result
        .rows()
        .iter()
        .filter_map(|row| {
            let cid = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => return None,
            };
            let entity_type = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            };
            let vector = match row.get(2) {
                Some(v) => v.as_vector()?.to_vec(),
                _ => return None,
            };
            Some((cid, entity_type, vector))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_string_joins_present_parts() {
        assert_eq!(resolution_string("Postgres", "Technology", &[]), "Postgres Technology");
        assert_eq!(
            resolution_string("Postgres", "Technology", &["uses sql".to_owned()]),
            "Postgres Technology uses sql"
        );
    }

    #[test]
    fn resolution_string_drops_empty_parts() {
        assert_eq!(resolution_string("Postgres", "", &[]), "Postgres");
        assert_eq!(resolution_string("", "", &[]), "");
        assert_eq!(resolution_string("", "", &["lonely body".to_owned()]), "lonely body");
    }

    #[test]
    fn truncate_chars_respects_char_boundaries() {
        assert_eq!(truncate_chars("hello", 3), "hel");
        assert_eq!(truncate_chars("héllo", 2), "hé");
        assert_eq!(truncate_chars("hi", 10), "hi");
    }

    #[test]
    fn classify_bands() {
        let t = SemanticThresholds::default();
        assert_eq!(classify(0.95, &t), SemanticDecision::AutoMerge(0.95));
        assert_eq!(classify(0.85, &t), SemanticDecision::Review(0.85));
        assert_eq!(classify(0.5, &t), SemanticDecision::NoMatch);
    }
}
