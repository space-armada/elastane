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

/// One stored copy of a node, named by its `canonical_id` and the `inserted_at` stamp of that copy.
///
/// Every update leaves a retired copy under the same `canonical_id`. The stamp tells the copies apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInstance<'a> {
    /// The node's `canonical_id`.
    pub canonical_id: &'a str,
    /// The copy's `inserted_at` stamp, in epoch milliseconds.
    pub inserted_at: i64,
}

/// The current time in epoch milliseconds, the unit of `inserted_at` and `retired_at`.
pub fn now_epoch_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_millis() as i64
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
    /// Opens a caller-owned transaction. Every primitive on the returned layer shares its session.
    fn begin_write(&self) -> Result<Box<dyn Layer>> {
        Err(crate::Error::InvalidCanonicalId(
            "layer does not support write transactions".into(),
        ))
    }

    /// Commits the transaction opened by `begin_write`.
    fn commit_write(&self) -> Result<()> {
        Err(crate::Error::InvalidCanonicalId(
            "layer has no write transaction".into(),
        ))
    }

    /// Syncs acknowledged writes to persistent storage.
    fn sync_log(&self) -> Result<()> {
        Ok(())
    }

    /// Whether a transaction owns this database, including one reached through another layer handle.
    fn has_write_transaction(&self) -> bool {
        false
    }

    /// Why writes are refused until restart, when fenced.
    fn fence_cause(&self) -> Option<String> {
        None
    }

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

    /// Lists live copies owned by this source, including matching unstamped legacy copies.
    fn sync_canonical_ids(&self, source: &crate::SyncProvenanceFilter) -> Result<Vec<String>> {
        let rows = self.execute_query_with_params(
            "MATCH (n) WHERE n.retired_at IS NULL AND n.canonical_id IS NOT NULL AND n._provenance_sync_source_layer = $layer AND (n._provenance_sync_source_db_id = $db OR (n._provenance_sync_source_db_id IS NULL AND n._provenance_sync_source_instance = $instance)) RETURN n.canonical_id",
            HashMap::from([("layer".into(), Value::String(source.source_layer.as_str().into())), ("db".into(), Value::String(source.source_db_id.clone().into())), ("instance".into(), Value::String(source.source_instance.clone().into()))]),
        )?;
        Ok(rows
            .rows()
            .iter()
            .filter_map(|r| match r.first() {
                Some(Value::String(id)) => Some(id.to_string()),
                _ => None,
            })
            .collect())
    }

    /// Returns deletion evidence only for IDs without a live source copy.
    fn sync_retired_times(&self, ids: &[String]) -> Result<std::collections::BTreeMap<String, i64>> {
        let mut times = std::collections::BTreeMap::new();
        for id in ids {
            if self.node_by_canonical_id(id)?.is_some() {
                continue;
            }
            let rows = self.execute_query_with_params(
                "MATCH (n {canonical_id: $id}) RETURN n.retired_at",
                HashMap::from([("id".into(), Value::String(id.clone().into()))]),
            )?;
            if let Some(time) = rows
                .rows()
                .iter()
                .filter_map(|r| match r.first() {
                    Some(Value::Int64(t)) => Some(*t),
                    _ => None,
                })
                .max()
            {
                times.insert(id.clone(), time);
            }
        }
        Ok(times)
    }

    /// Stamps only a matching legacy live copy, preserving ownership of native and other-source copies.
    fn stamp_sync_source(&self, id: &str, source: &crate::SyncProvenanceFilter) -> Result<()> {
        self.execute_query_with_params(
            "MATCH (n {canonical_id: $id}) WHERE n.retired_at IS NULL AND n._provenance_sync_source_db_id IS NULL AND n._provenance_sync_source_instance = $instance AND n._provenance_sync_source_layer = $layer SET n._provenance_sync_source_db_id = $db",
            HashMap::from([("id".into(), Value::String(id.into())), ("instance".into(), Value::String(source.source_instance.clone().into())), ("layer".into(), Value::String(source.source_layer.as_str().into())), ("db".into(), Value::String(source.source_db_id.clone().into()))]),
        )?;
        Ok(())
    }

    /// Returns the total number of nodes in this layer.
    ///
    /// Excludes soft-deleted nodes.
    fn node_count(&self) -> Result<u64>;

    /// Inserts a node with the given label and properties, stamped with the current time.
    ///
    /// The `properties` map must contain a `canonical_id` key with a
    /// [`Value::String`] value. Returns the canonical ID of the inserted
    /// node. See [`Self::insert_node_at`].
    fn insert_node(&self, label: &str, properties: HashMap<String, Value>) -> Result<String> {
        self.insert_node_at(label, properties, None)
    }

    /// As [`Self::insert_node`], stamping the copy with `inserted_at`.
    ///
    /// `write_time` is the stamp in epoch milliseconds, or `None` for the current time. A caller that writes several
    /// copies as one operation passes one time for all of them. The layer overwrites any `inserted_at` in
    /// `properties`, since a copy takes its own insertion time and never a carried one. The layer stamps what it is
    /// given. Keeping the copies of one ID apart is the caller's job, using [`Self::latest_write_time`].
    fn insert_node_at(
        &self,
        label: &str,
        properties: HashMap<String, Value>,
        write_time: Option<i64>,
    ) -> Result<String>;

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

    /// Hard-deletes every directed edge of type `edge_type` that leaves the live copy of `from_canonical_id` for
    /// `to_canonical_id`.
    ///
    /// [`Self::remove_edge`] matches every copy of each end. This keeps the edges that sit on a retired copy of the
    /// source, since an edge there is history and not part of the live graph. The target is matched by canonical ID
    /// alone. Returns the number of edges removed, `0` when the source has no live copy.
    fn remove_edge_from_live(&self, from_canonical_id: &str, to_canonical_id: &str, edge_type: &str) -> Result<u64>;

    /// Soft-deletes the live copy of a node by setting a `retired_at` timestamp property.
    ///
    /// Only the live copy is stamped. An upsert that changes content leaves the old copy retired beside the new
    /// one, and that copy keeps its own retire time. Returns `Ok(true)` if a live copy was found and retired,
    /// `Ok(false)` if the ID has none. See [`Self::remove_node_at`].
    fn remove_node(&self, canonical_id: &str) -> Result<bool> {
        self.remove_node_at(canonical_id, None)
    }

    /// As [`Self::remove_node`], stamping `retired_at` with `write_time`.
    ///
    /// `write_time` is epoch milliseconds, or `None` for the current time.
    fn remove_node_at(&self, canonical_id: &str, write_time: Option<i64>) -> Result<bool>;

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

    /// Inserts a directed edge between two node instances, each named by `(canonical_id, inserted_at)`.
    ///
    /// Each end is one copy, live or retired. An older copy of either ID gains no edge. Returns `Ok(true)` if the
    /// edge was written and `Ok(false)` if either end names no copy. An end that names several copies is an error,
    /// since the edge would attach to more than one instance.
    fn insert_edge_between_instances(
        &self,
        from: &NodeInstance<'_>,
        to: &NodeInstance<'_>,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> Result<bool>;

    /// Returns the latest `inserted_at` or `retired_at` stamp on any copy of the ID, live or retired.
    ///
    /// `None` when the ID has no stamped copy. A caller that rewrites the ID picks a write time above this, so the
    /// copies of one ID never share a stamp.
    fn latest_write_time(&self, canonical_id: &str) -> Result<Option<i64>>;

    /// Returns the latest `inserted_at` or `retired_at` stamp on any node in the layer, of any ID, live or retired.
    ///
    /// `None` when no node is stamped. It reads every node, so call it once per write and not per node.
    fn latest_layer_write_time(&self) -> Result<Option<i64>> {
        let stamps = self.execute_query("MATCH (n) RETURN max(n.inserted_at), max(n.retired_at)")?;
        Ok(stamps
            .rows()
            .iter()
            .flat_map(|row| row.iter())
            .filter_map(|value| match value {
                Value::Int64(at) => Some(*at),
                _ => None,
            })
            .max())
    }

    /// Picks the write time of a transaction that stamps several IDs: the clock, or one past the layer's latest stamp
    /// when the clock is not past it. It refuses an exhausted clock.
    ///
    /// The audit outbox keys each event by layer, write time and ordinal. Two transactions in one layer at one write
    /// time would key a later event like an earlier one, and the copy to the timeline would skip it.
    fn next_layer_write_time(&self) -> Result<i64> {
        let now = now_epoch_millis();
        match self.latest_layer_write_time()? {
            Some(latest) => latest.checked_add(1).map(|next| now.max(next)).ok_or_else(|| {
                crate::Error::InvalidCanonicalId(format!("cannot advance the layer's write time past {latest}"))
            }),
            None => Ok(now),
        }
    }

    /// Picks a write time strictly after this ID's stored copy spans, refusing an exhausted clock.
    fn next_write_time(&self, canonical_id: &str, requested: Option<i64>) -> Result<i64> {
        let wanted = requested.unwrap_or_else(now_epoch_millis);
        match self.latest_write_time(canonical_id)? {
            Some(latest) => latest.checked_add(1).map(|next| wanted.max(next)).ok_or_else(|| {
                crate::Error::InvalidCanonicalId(format!(
                    "cannot advance write time for `{canonical_id}` past {latest}"
                ))
            }),
            None => Ok(wanted),
        }
    }

    /// Inverse of [`Self::remove_node`]: clears the `retired_at` property on the newest retired copy so it becomes
    /// visible to default queries again.
    ///
    /// Returns `Ok(true)` if a retired copy was un-retired, `Ok(false)` if no node with the given canonical ID exists
    /// or no copy is retired. Fails with [`crate::Error::ReviveBlockedByLiveCopy`] when a live copy exists beside the
    /// retired ones, and with [`crate::Error::ReviveTiedRetiredCopies`] when several retired copies share the newest
    /// `retired_at`.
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
