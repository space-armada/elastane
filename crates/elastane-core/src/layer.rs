use std::collections::HashMap;

use grafeo::{NodeId, QueryResult, Value};

use crate::{
    HitExplain, ImportMetadata, ImportResult, LayerId, MetadataFilter, PerLayerFusion, Priority, Result, SearchHit,
    Subgraph,
};

/// A live node that matched a [`MetadataFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeMatch {
    /// The Grafeo node ID.
    pub node_id: NodeId,
    /// The node's `canonical_id`, if it has a string one.
    pub canonical_id: Option<String>,
}

/// A knowledge layer backed by a Grafeo named graph.
///
/// Each layer maps to a Grafeo named graph. Implementations create a fresh
/// session per method call, scope it to the layer's named graph via
/// `session.use_graph()`, and drop it on return.
///
/// Read methods exclude soft-deleted nodes (those with a `retired_at`
/// property set). Use [`Self::execute_query`] to access retired nodes
/// directly.
pub trait Layer: Send + Sync {
    /// Returns the unique identifier for this layer.
    fn id(&self) -> &LayerId;

    /// Returns this layer's priority for conflict resolution.
    fn priority(&self) -> Priority;

    /// Executes a GQL query scoped to this layer's graph.
    fn execute_query(&self, gql: &str) -> Result<QueryResult>;

    /// Executes a parameterized GQL query scoped to this layer's graph.
    fn execute_query_with_params(&self, gql: &str, params: HashMap<String, Value>) -> Result<QueryResult>;

    /// Returns all nodes with the given label.
    ///
    /// Excludes soft-deleted nodes.
    fn nodes_by_label(&self, label: &str) -> Result<QueryResult>;

    /// Returns the node with the given `canonical_id`, or `None` if absent.
    ///
    /// Excludes soft-deleted nodes.
    fn node_by_canonical_id(&self, canonical_id: &str) -> Result<Option<QueryResult>>;

    /// Returns all `canonical_id` values present in this layer.
    ///
    /// Excludes soft-deleted nodes.
    fn list_canonical_ids(&self) -> Result<Vec<String>>;

    /// Returns the total number of nodes in this layer.
    ///
    /// Excludes soft-deleted nodes.
    fn node_count(&self) -> Result<u64>;

    /// Inserts a node with the given label and properties.
    ///
    /// The `properties` map must contain a `canonical_id` key with a
    /// [`Value::String`] value. Returns the canonical ID of the inserted
    /// node.
    fn insert_node(&self, label: &str, properties: HashMap<String, Value>) -> Result<String>;

    /// Inserts a directed edge between two nodes identified by canonical ID.
    ///
    /// Both the source and target nodes must exist in this layer.
    fn insert_edge(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> Result<()>;

    /// Hard-deletes every directed edge of type `edge_type` from
    /// `from_canonical_id` to `to_canonical_id`.
    ///
    /// Returns the number of edges actually removed — `0` when no matching
    /// edge exists, normally `1`, and `>1` only in the fringe case of a
    /// duplicate-edge graph state. The match must not filter on
    /// `retired_at`: lineage and other successor→predecessor edge types
    /// intentionally point at soft-marked targets.
    fn remove_edge(&self, from_canonical_id: &str, to_canonical_id: &str, edge_type: &str) -> Result<u64>;

    /// Soft-deletes a node by setting a `retired_at` timestamp property.
    ///
    /// Returns `Ok(true)` if the node was found and retired, `Ok(false)` if
    /// no node with the given canonical ID exists.
    fn remove_node(&self, canonical_id: &str) -> Result<bool>;

    /// Soft-deletes only the live copy of a node, leaving every retired copy's own `retired_at` alone.
    ///
    /// [`Self::remove_node`] stamps every copy with the ID. An upsert that changes content leaves the old copy
    /// retired beside the new one, so stamping them all overwrites the earlier retire times. Returns `Ok(true)` if a
    /// live copy was found and retired, `Ok(false)` if none exists.
    fn retire_live_node(&self, canonical_id: &str) -> Result<bool>;

    /// Inserts a directed edge between the live copies of two nodes, matched by canonical ID.
    ///
    /// [`Self::insert_edge`] matches every copy of each end, so a node with retired copies gains one edge per pair.
    /// This pins both ends to the live copy. Returns `Ok(true)` if both ends have a live copy and the edge was
    /// written, `Ok(false)` if either end has none.
    fn insert_edge_between_live(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> Result<bool>;

    /// Inverse of [`Self::remove_node`]: clears the `retired_at` property on a
    /// soft-deleted node so it becomes visible to default queries again.
    ///
    /// Returns `Ok(true)` if a retired node existed and was un-retired,
    /// `Ok(false)` if no node with the given canonical ID exists or the node
    /// was not retired.
    fn unretire_node(&self, canonical_id: &str) -> Result<bool>;

    /// Exports a node and its immediate outgoing edges as a portable [`Subgraph`].
    ///
    /// Returns the node's label, properties, and all outgoing edges with their
    /// types and properties. Excludes soft-deleted nodes.
    fn export_subgraph(&self, canonical_id: &str) -> Result<Subgraph>;

    /// Imports a [`Subgraph`] into this layer with import metadata.
    ///
    /// The node is inserted with all its properties plus provenance fields
    /// (prefixed with `_provenance_`). Only edges whose target nodes already
    /// exist in this layer (matched by `canonical_id`) are imported. Edges
    /// to missing targets are dropped and reported in the [`ImportResult`].
    fn import_subgraph(&self, subgraph: &Subgraph, metadata: &ImportMetadata) -> Result<ImportResult>;

    /// Returns the live nodes with `label` that match `filter`.
    ///
    /// This is the one allowlist primitive. List, the text leg and the vector leg all use it.
    /// Retired nodes are excluded, so a predecessor kept by an upsert never matches on its old
    /// values.
    fn matching_nodes(&self, label: &str, filter: &MetadataFilter) -> Result<Vec<NodeMatch>>;

    /// Searches for the k nearest neighbors of a query vector.
    ///
    /// Uses the HNSW index created by [`Self::create_vector_index`].
    /// Excludes soft-deleted nodes.
    ///
    /// With a `filter`, only matching nodes can appear. The result is exact when the filter
    /// matches few nodes. A query whose width differs from the index's is an error.
    fn vector_search(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<SearchHit>>;

    /// Searches a text index using BM25 scoring.
    ///
    /// Returns up to `k` results sorted by descending relevance score.
    /// Excludes soft-deleted nodes.
    fn text_search(&self, label: &str, property: &str, query: &str, k: usize) -> Result<Vec<SearchHit>>;

    /// As [`Self::text_search`], but scores only nodes that match `filter`.
    ///
    /// A missing text index is an error, even when the filter matches nothing.
    fn text_search_filtered(
        &self,
        label: &str,
        property: &str,
        query: &str,
        k: usize,
        filter: &MetadataFilter,
    ) -> Result<Vec<SearchHit>>;

    /// Performs hybrid search combining text (BM25) and vector similarity.
    ///
    /// Runs both text and vector search, then fuses results using
    /// Reciprocal Rank Fusion. Excludes soft-deleted nodes.
    #[allow(clippy::too_many_arguments)]
    fn hybrid_search(
        &self,
        label: &str,
        text_property: &str,
        vector_property: &str,
        query_text: &str,
        query_vector: &[f32],
        k: usize,
        fusion: Option<&PerLayerFusion>,
    ) -> Result<Vec<SearchHit>>;

    /// As [`Self::hybrid_search`], but also returns the stage-1 scoring
    /// breakdown behind each fused hit (raw text/vector scores and the
    /// fusion method's per-source contribution), for search-explain mode.
    ///
    /// Runs text search and vector search independently and fuses them
    /// itself, rather than delegating to a single opaque fused call, so the
    /// raw per-source scores are visible. Uses the exact same fusion
    /// function and inputs as [`Self::hybrid_search`], so the resulting
    /// fused score is identical — this is not a re-derivation. A source
    /// whose index is missing is silently omitted (matching
    /// [`Self::hybrid_search`]'s contract), not an error.
    ///
    /// With a `filter`, both legs score only matching nodes. [`Self::hybrid_search`] takes no
    /// filter, so a filtered hybrid search goes through here.
    #[allow(clippy::too_many_arguments)]
    fn hybrid_search_explained(
        &self,
        label: &str,
        text_property: &str,
        vector_property: &str,
        query_text: &str,
        query_vector: &[f32],
        k: usize,
        fusion: Option<&PerLayerFusion>,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<(SearchHit, HitExplain)>>;

    /// Creates an HNSW vector index on a node property, replacing any existing one.
    ///
    /// Replaces any existing index. A repeat call with the same arguments succeeds. The build
    /// scans every node with the label, retired ones included. It errors when a stored vector
    /// has a different width than `dimensions`. Indexes are not persisted, so each process
    /// must build its own.
    ///
    /// - `dimensions`: expected vector size (inferred from data if `None`)
    /// - `metric`: `"cosine"` (default), `"euclidean"`, `"dot_product"`, or `"manhattan"`
    fn create_vector_index(
        &self,
        label: &str,
        property: &str,
        dimensions: Option<usize>,
        metric: Option<&str>,
    ) -> Result<()>;

    /// Drops the HNSW vector index for the given label and property.
    ///
    /// Returns `Ok(true)` if the index existed and was removed,
    /// `Ok(false)` if no such index existed.
    fn remove_vector_index(&self, label: &str, property: &str) -> Result<bool>;

    /// Drops and recreates the HNSW vector index, rescanning all matching nodes.
    ///
    /// Preserves the previous index configuration (dimensions, metric) when the
    /// index still exists. Useful after bulk vector updates to eliminate
    /// incremental fragmentation.
    fn rebuild_vector_index(&self, label: &str, property: &str) -> Result<()>;

    /// Creates a BM25 text index on a node property for full-text search.
    ///
    /// Idempotent — safe to call when the index already exists.
    fn create_text_index(&self, label: &str, property: &str) -> Result<()>;
}

/// Merges content from multiple agreeing subgraphs into a single materialized
/// subgraph.
///
/// Implementations may call an LLM or apply any other synthesis strategy.
/// The returned [`Subgraph`] must have the same `canonical_id` as the sources.
pub trait ContentSynthesizer: Send + Sync {
    /// Synthesizes a single subgraph from multiple source subgraphs.
    fn synthesize(&self, sources: &[&Subgraph]) -> Result<Subgraph>;
}
