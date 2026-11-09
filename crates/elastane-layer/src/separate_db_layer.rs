use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use elastane_core::Database as GrafeoDB;
use grafeo::{Config, NodeId, QueryResult, Value};
use grafeo_common::types::{PropertyKey, ReadView};

use grafeo_core::graph::GraphStore;
use grafeo_core::index::text::{FusionMethod, fuse_results};
use grafeo_core::index::vector::{PropertyVectorAccessor, compute_distance};

use elastane_core::{
    FilterCondition, HitClassification, HitExplain, ImportMetadata, ImportResult, Layer, LayerId, MetadataFilter,
    NodeInstance, NodeMatch, PerLayerFusion, PerLayerFusionExplain, Priority, SearchHit, Subgraph, SubgraphEdge,
    decompose_fusion_contributions, now_epoch_millis,
};

use crate::Error;

/// A [`Layer`] backed by its own dedicated [`GrafeoDB`] instance.
///
/// Each layer owns an independent database. All operations target the default
/// graph — no `session.use_graph()` is needed.
///
/// This design allows Grafeo's search and index APIs (which operate on the root
/// `LpgStore`) to naturally scope to a single layer.
pub struct SeparateDbLayer {
    db: Arc<GrafeoDB>,
    transaction: Option<Arc<Mutex<elastane_core::DatabaseSession>>>,
    id: LayerId,
    priority: Priority,
}

/// The floor grafeo puts under the allowlist-to-index ratio when it widens the beam for a filter.
///
/// Below this ratio (one in a hundred) the beam stops growing, so a walk with a sparser allowlist
/// can return short. Kept as a divisor so the cut is exact integer math.
const BEAM_SELECTIVITY_FLOOR_DIVISOR: usize = 100;

/// The largest allowlist that is scored exactly instead of walked through the index.
///
/// Two limits apply, and the larger wins. Scoring `beam * links` vectors costs no more than the
/// distance computations one beam walk makes, so the exact answer is free below that. Below the
/// selectivity floor the walk's beam no longer widens, so the walk cannot be trusted there at
/// any cost.
fn exact_scoring_threshold(beam: usize, links: usize, indexed: usize) -> usize {
    let walk_cost = beam.saturating_mul(links);
    let below_floor = indexed.div_ceil(BEAM_SELECTIVITY_FLOOR_DIVISOR);
    walk_cost.max(below_floor)
}

/// The error for a search over an index that does not exist.
///
/// It carries the same wording as grafeo's own error for the unfiltered call.
fn missing_index_error(kind: &str, label: &str, property: &str) -> grafeo::Error {
    grafeo::Error::Internal(format!(
        "No {kind} index found for :{label}({property}). Call create_{kind}_index() first."
    ))
}

/// Render a property name as a GQL delimited identifier.
///
/// Property keys are interpolated into the GQL text of `INSERT` statements, so a
/// key outside the bare-identifier grammar — one containing a `.` (the
/// `frontmatter.<key>` namespace), a space, or other punctuation — would
/// otherwise be a parse error. Backtick-quoting accepts any key; a literal
/// backtick is escaped by doubling, matching the lexer's escape rule.
fn quote_property_key(key: &str) -> String {
    format!("`{}`", key.replace('`', "``"))
}

impl SeparateDbLayer {
    /// Opens (or creates) a layer database at `{base_dir}/{id}.db`.
    pub fn open(base_dir: &Path, id: LayerId, priority: Priority) -> crate::Result<Self> {
        let db_path = base_dir.join(format!("{}.db", id.as_str()));
        let db = Arc::new(
            elastane_core::open_database(&db_path).map_err(|e| Error::DatabaseOpenFailed {
                path: db_path.display().to_string(),
                reason: e.to_string(),
            })?,
        );
        Ok(Self {
            db,
            id,
            priority,
            transaction: None,
        })
    }

    /// Creates a layer backed by an in-memory database (for tests).
    pub fn new_in_memory(id: LayerId, priority: Priority) -> Self {
        let db = Arc::new(GrafeoDB::new_in_memory());
        Self {
            db,
            id,
            priority,
            transaction: None,
        }
    }

    /// Creates a layer from a pre-opened database.
    ///
    /// This allows callers (such as `DatabaseManager`) to open the database
    /// themselves and hand it to the layer without re-deriving the filename.
    pub fn from_db(db: Arc<GrafeoDB>, id: LayerId, priority: Priority) -> Self {
        Self {
            db,
            id,
            priority,
            transaction: None,
        }
    }

    /// Creates a layer backed by an in-memory database with CDC enabled (for tests).
    pub fn new_in_memory_with_cdc(id: LayerId, priority: Priority) -> crate::Result<Self> {
        let db =
            Arc::new(
                GrafeoDB::with_config(Config::in_memory().with_cdc()).map_err(|e| Error::DatabaseOpenFailed {
                    path: "<in-memory>".to_string(),
                    reason: e.to_string(),
                })?,
            );
        Ok(Self {
            db,
            id,
            priority,
            transaction: None,
        })
    }

    /// Returns a reference to this layer's database.
    pub fn db(&self) -> &GrafeoDB {
        &self.db
    }

    /// Resolves index candidates against the committed live graph before exposing a search hit.
    ///
    /// Index entries can outlive retirement or rollback. Missing and retired nodes never become hits.
    fn resolve_hits(
        &self,
        raw: impl IntoIterator<Item = (NodeId, f64)>,
        k: usize,
    ) -> elastane_core::Result<Vec<SearchHit>> {
        let retired_key = PropertyKey::new("retired_at");
        let canonical_key = PropertyKey::new("canonical_id");
        let store = self.db.store()?;
        let view = self.read_view();

        let mut hits = Vec::with_capacity(k);
        for (node_id, score) in raw {
            if hits.len() >= k {
                break;
            }
            let Some(node) = store.node(node_id, view)? else {
                continue;
            };
            if node.properties.get(&retired_key).is_some() {
                continue;
            }

            let canonical_id = match node.properties.get(&canonical_key) {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            };
            let label = node.labels.first().map_or(String::new(), |l| l.to_string());
            let properties = node
                .properties
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.clone()))
                .collect();

            hits.push(SearchHit {
                canonical_id,
                node_id,
                score,
                label,
                properties,
            });
        }
        Ok(hits)
    }

    /// The view every direct read of this layer uses: committed data as of the current epoch.
    ///
    /// This is the view grafeo's own direct reads (`get_node`) take.
    fn read_view(&self) -> ReadView {
        ReadView::committed(self.db.current_epoch())
    }

    /// The node IDs of the live nodes that match `filter`.
    fn allowlist(&self, label: &str, filter: &MetadataFilter) -> elastane_core::Result<HashSet<NodeId>> {
        Ok(self
            .matching_nodes(label, filter)?
            .into_iter()
            .map(|m| m.node_id)
            .collect())
    }

    /// Every text match that is also on `allowlist`, best first, cut to `fetch`.
    ///
    /// Takes every match from the index and then intersects. BM25 scores come from index-wide
    /// statistics, so a filter never changes a node's score. Returns `None` when the text index
    /// is missing, and an error when the store cannot be read.
    fn text_leg(
        &self,
        label: &str,
        property: &str,
        query: &str,
        fetch: usize,
        allowlist: &HashSet<NodeId>,
    ) -> elastane_core::Result<Option<Vec<(NodeId, f64)>>> {
        let Some(mut matches) = self.db.text_candidates(label, property, query)? else {
            return Ok(None);
        };
        matches.retain(|(id, _)| allowlist.contains(id));
        matches.truncate(fetch);
        Ok(Some(matches))
    }

    /// The nearest vectors to `query`, as `(node, distance)` pairs.
    ///
    /// Returns `None` when the vector index is missing. A query of the wrong width is an error,
    /// checked before either path runs. Without an allowlist this is grafeo's own search. With
    /// one, a small allowlist is scored exactly and a large one is walked through the index.
    fn vector_leg(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        fetch: usize,
        ef: Option<usize>,
        allowlist: Option<&HashSet<NodeId>>,
    ) -> elastane_core::Result<Option<Vec<(NodeId, f32)>>> {
        let store = self.db.store()?;
        let view = self.read_view();
        let Some(index) = self.db.vector_index(label, property)? else {
            return Ok(None);
        };
        let config = index.config();
        if query.len() != config.dimensions {
            return Err(elastane_core::Error::VectorDimensionMismatch {
                label: label.to_owned(),
                property: property.to_owned(),
                expected: config.dimensions,
                actual: query.len(),
            });
        }
        let Some(allowlist) = allowlist else {
            return Ok(Some(self.db.vector_search(label, property, query, fetch, ef, None)?));
        };
        if allowlist.is_empty() {
            return Ok(Some(Vec::new()));
        }

        let beam = ef.unwrap_or(config.ef);
        let score_exactly = || {
            let key = PropertyKey::new(property);
            let mut scored: Vec<(NodeId, f32)> = Vec::new();
            for id in allowlist.iter().filter(|id| index.contains(**id)) {
                if let Some(Value::Vector(v)) = store.node_property(*id, key.as_str(), view)?
                    && v.len() == config.dimensions
                {
                    scored.push((*id, compute_distance(query, &v, config.metric)));
                }
            }
            scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            scored.truncate(fetch);
            Ok::<_, elastane_core::Error>(scored)
        };
        if allowlist.len() <= exact_scoring_threshold(beam, config.m_max, index.len()) {
            return Ok(Some(score_exactly()?));
        }

        // The vector store is pinned to RAM (see `open_database`), so a plain property accessor
        // sees every vector.
        let graph: &dyn GraphStore = &*store;
        let accessor = PropertyVectorAccessor::new(graph, property, view);
        let found = match ef {
            Some(ef) => index.search_with_ef_and_filter(query, fetch, ef, allowlist, &accessor),
            None => index.search_with_filter(query, fetch, allowlist, &accessor),
        };
        // The accessor keeps a read the store could not do as an absent vector. Fail on it here.
        accessor.check()?;
        // The walk is a post-filter beam. A cluster of excluded nodes nearer than the beam is wide
        // can trap it, and it then comes back short or empty. Score the whole allowlist exactly
        // when that happens.
        if found.len() < fetch.min(allowlist.len()) {
            return Ok(Some(score_exactly()?));
        }
        Ok(Some(found))
    }

    /// Inserts data into this layer by executing a GQL mutation.
    ///
    /// This is a convenience for seeding test data; it is intentionally
    /// not part of the read-only [`Layer`] trait.
    pub fn insert(&self, gql: &str) -> elastane_core::Result<QueryResult> {
        self.execute_query_with_params(gql, HashMap::new())
    }

    /// Counts the stored copies, live or retired, that carry `canonical_id` and `inserted_at`.
    fn count_instances(&self, canonical_id: &str, inserted_at: i64) -> elastane_core::Result<usize> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        params.insert("at".to_owned(), Value::Int64(inserted_at));
        let result = self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid, inserted_at: $at}) RETURN n.canonical_id",
            params,
        )?;
        Ok(result.rows().len())
    }

    /// Writes an edge between the nodes that `ends` selects for the two canonical IDs.
    fn run_insert_edge(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
        ends: EdgeEnds,
    ) -> elastane_core::Result<()> {
        let edge_type = quote_property_key(edge_type);
        let mut params = HashMap::new();
        params.insert("from_cid".to_owned(), Value::String(from_canonical_id.into()));
        params.insert("to_cid".to_owned(), Value::String(to_canonical_id.into()));

        let (pattern, filter) = match ends {
            EdgeEnds::AllCopies => ("(a {canonical_id: $from_cid}), (b {canonical_id: $to_cid})", ""),
            EdgeEnds::LiveCopies => (
                "(a {canonical_id: $from_cid}), (b {canonical_id: $to_cid})",
                " WHERE a.retired_at IS NULL AND b.retired_at IS NULL",
            ),
            EdgeEnds::Instances { from_at, to_at } => {
                params.insert("from_at".to_owned(), Value::Int64(from_at));
                params.insert("to_at".to_owned(), Value::Int64(to_at));
                (
                    "(a {canonical_id: $from_cid, inserted_at: $from_at}), \
                     (b {canonical_id: $to_cid, inserted_at: $to_at})",
                    "",
                )
            }
        };
        let query = if properties.is_empty() {
            format!("MATCH {pattern}{filter} INSERT (a)-[:{edge_type}]->(b)")
        } else {
            let mut prop_parts = Vec::new();
            for (i, (key, value)) in properties.iter().enumerate() {
                let param_name = format!("ep{i}");
                prop_parts.push(format!("{}: ${param_name}", quote_property_key(key)));
                params.insert(param_name, value.clone());
            }
            let props_str = prop_parts.join(", ");
            format!("MATCH {pattern}{filter} INSERT (a)-[:{edge_type} {{{props_str}}}]->(b)")
        };

        self.execute_query_with_params(&query, params)?;
        Ok(())
    }
}

/// Which stored copies of the two IDs an edge insert attaches to.
enum EdgeEnds {
    /// Every copy of each ID, retired ones too.
    AllCopies,
    /// The live copy of each ID.
    LiveCopies,
    /// The one copy of each ID with the given `inserted_at`.
    Instances { from_at: i64, to_at: i64 },
}

/// `_provenance_*` keys that record what consensus agreed on.
///
/// They describe a node's content. An edit that changes what consensus
/// compares makes them false, so a write drops them. Keep in step with
/// `elastane_core::build_import_properties`. A test fails when a written key is in neither list.
pub const AGREEMENT_PROVENANCE_KEYS: &[&str] = &[
    "_provenance_agreeing_layers",
    "_provenance_dissenting_layers",
    "_provenance_materialized_from",
    "_provenance_materialization_type",
];

pub use elastane_core::{PROVENANCE_PUBLISHED_AT, PROVENANCE_PUBLISHED_BY, PROVENANCE_PUBLISHED_FROM_LAYER};

/// `_provenance_*` keys that record where a node came from.
///
/// They stay true after an edit, so a write carries them. A `_provenance_*`
/// key in neither list is carried too.
pub const ORIGIN_PROVENANCE_KEYS: &[&str] = &[
    "_provenance_origin_layer",
    "_provenance_created_by",
    "_provenance_created_at",
    "_provenance_promoted_from",
    "_provenance_promoted_by",
    "_provenance_demoted_from",
    "_provenance_demoted_by",
    "_provenance_internalized_from_entity",
    "_provenance_internalized_from_layer",
    "_provenance_internalized_at",
    "_provenance_internalized_by",
    "_provenance_transferred_at",
    "_provenance_derived_from_decree",
    PROVENANCE_PUBLISHED_FROM_LAYER,
    PROVENANCE_PUBLISHED_BY,
    PROVENANCE_PUBLISHED_AT,
    "_provenance_sync_source_db_id",
    "_provenance_sync_source_instance",
    "_provenance_sync_source_layer",
    "_provenance_sync_rule_id",
    "_provenance_sync_imported_at",
];

impl Layer for SeparateDbLayer {
    fn begin_write(&self) -> elastane_core::Result<Box<dyn Layer>> {
        let mut session = self.db.session();
        session.begin_transaction()?;
        Ok(Box::new(Self {
            db: Arc::clone(&self.db),
            id: self.id.clone(),
            priority: self.priority,
            transaction: Some(Arc::new(Mutex::new(session))),
        }))
    }

    fn commit_write(&self) -> elastane_core::Result<()> {
        let session = self
            .transaction
            .as_ref()
            .ok_or_else(|| elastane_core::Error::InvalidCanonicalId("no write transaction".into()))?;
        Ok(session.lock().expect("transaction session poisoned").commit()?)
    }

    fn sync_log(&self) -> elastane_core::Result<()> {
        Ok(self.db.sync_log()?)
    }

    fn has_write_transaction(&self) -> bool {
        self.db.transaction_is_active()
    }

    fn fence_cause(&self) -> Option<String> {
        self.db.fence_cause()
    }

    fn id(&self) -> &LayerId {
        &self.id
    }

    fn priority(&self) -> Priority {
        self.priority
    }

    fn execute_query(&self, gql: &str) -> elastane_core::Result<QueryResult> {
        self.execute_query_with_params(gql, HashMap::new())
    }

    fn execute_query_with_params(
        &self,
        gql: &str,
        params: HashMap<String, Value>,
    ) -> elastane_core::Result<QueryResult> {
        match &self.transaction {
            Some(session) => Ok(session
                .lock()
                .expect("transaction session poisoned")
                .execute_with_params(gql, params)?),
            None => Ok(self.db.session().execute_with_params(gql, params)?),
        }
    }

    fn nodes_by_label(&self, label: &str) -> elastane_core::Result<QueryResult> {
        let query = format!("MATCH (n:{label}) WHERE n.retired_at IS NULL RETURN n");
        self.execute_query(&query)
    }

    fn node_by_canonical_id(&self, canonical_id: &str) -> elastane_core::Result<Option<QueryResult>> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = self.execute_query_with_params(
            "MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL RETURN n",
            params,
        )?;
        if result.is_empty() { Ok(None) } else { Ok(Some(result)) }
    }

    fn list_canonical_ids(&self) -> elastane_core::Result<Vec<String>> {
        let result = self.execute_query(
            "MATCH (n) WHERE n.canonical_id IS NOT NULL AND n.retired_at IS NULL RETURN n.canonical_id",
        )?;
        let ids = result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            })
            .collect();
        Ok(ids)
    }

    fn node_count(&self) -> elastane_core::Result<u64> {
        let count = |query| -> elastane_core::Result<u64> {
            let result = self.execute_query(query)?;
            Ok(match result.rows().first().and_then(|row| row.first()) {
                Some(Value::Int64(n)) => *n as u64,
                _ => 0,
            })
        };
        // The sentinel and the audit rows are the layer's own bookkeeping, not its data.
        Ok(count("MATCH (n) WHERE n.retired_at IS NULL RETURN count(n)")?
            .saturating_sub(count("MATCH (n:_ElastaneOutbox) RETURN count(n)")?)
            .saturating_sub(count("MATCH (n:_ElastaneAuditOnlyOutbox) RETURN count(n)")?)
            .saturating_sub(count("MATCH (n:_ElastaneMeta) RETURN count(n)")?))
    }

    fn insert_node_at(
        &self,
        label: &str,
        mut properties: HashMap<String, Value>,
        write_time: Option<i64>,
    ) -> elastane_core::Result<String> {
        let canonical_id = match properties.get("canonical_id") {
            Some(Value::String(s)) => s.to_string(),
            _ => {
                return Err(elastane_core::Error::InvalidCanonicalId(
                    "missing canonical_id property".into(),
                ));
            }
        };
        // A copy takes its own insertion time. An `inserted_at` that came with the properties, such as one
        // exported from another layer, describes a different copy.
        properties.insert(
            "inserted_at".to_owned(),
            Value::Int64(write_time.unwrap_or_else(now_epoch_millis)),
        );
        properties.remove(elastane_core::SYNC_EDGES_COMPLETE);

        let mut prop_parts = Vec::new();
        let mut params = HashMap::new();
        for (i, (key, value)) in properties.iter().enumerate() {
            let param_name = format!("p{i}");
            prop_parts.push(format!("{}: ${param_name}", quote_property_key(key)));
            params.insert(param_name, value.clone());
        }
        let props_str = prop_parts.join(", ");
        let query = format!("INSERT (:{label} {{{props_str}}})");

        self.execute_query_with_params(&query, params)?;
        Ok(canonical_id)
    }

    fn insert_edge(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> elastane_core::Result<()> {
        self.run_insert_edge(
            from_canonical_id,
            to_canonical_id,
            edge_type,
            properties,
            EdgeEnds::AllCopies,
        )
    }

    fn insert_edge_between_live(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> elastane_core::Result<bool> {
        if self.node_by_canonical_id(from_canonical_id)?.is_none()
            || self.node_by_canonical_id(to_canonical_id)?.is_none()
        {
            return Ok(false);
        }
        self.run_insert_edge(
            from_canonical_id,
            to_canonical_id,
            edge_type,
            properties,
            EdgeEnds::LiveCopies,
        )?;
        Ok(true)
    }

    fn insert_edge_between_instances(
        &self,
        from: &NodeInstance<'_>,
        to: &NodeInstance<'_>,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> elastane_core::Result<bool> {
        let mut found = [0; 2];
        for (count, end) in found.iter_mut().zip([from, to]) {
            *count = self.count_instances(end.canonical_id, end.inserted_at)?;
            if *count > 1 {
                return Err(elastane_core::Error::AmbiguousNodeInstance {
                    canonical_id: end.canonical_id.to_owned(),
                    inserted_at: end.inserted_at,
                    copies: *count,
                });
            }
        }
        if found.contains(&0) {
            return Ok(false);
        }
        self.run_insert_edge(
            from.canonical_id,
            to.canonical_id,
            edge_type,
            properties,
            EdgeEnds::Instances {
                from_at: from.inserted_at,
                to_at: to.inserted_at,
            },
        )?;
        Ok(true)
    }

    fn remove_edge(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
    ) -> elastane_core::Result<u64> {
        let mut probe_params = HashMap::new();
        probe_params.insert("from_cid".to_owned(), Value::String(from_canonical_id.into()));
        probe_params.insert("to_cid".to_owned(), Value::String(to_canonical_id.into()));
        let probe = self.execute_query_with_params(
            &format!(
                "MATCH (a {{canonical_id: $from_cid}})-[r:{edge_type}]->(b {{canonical_id: $to_cid}}) \
                 RETURN type(r)"
            ),
            probe_params,
        )?;
        let count = probe.rows().len() as u64;
        if count == 0 {
            return Ok(0);
        }

        let mut delete_params = HashMap::new();
        delete_params.insert("from_cid".to_owned(), Value::String(from_canonical_id.into()));
        delete_params.insert("to_cid".to_owned(), Value::String(to_canonical_id.into()));
        self.execute_query_with_params(
            &format!(
                "MATCH (a {{canonical_id: $from_cid}})-[r:{edge_type}]->(b {{canonical_id: $to_cid}}) \
                 DELETE r"
            ),
            delete_params,
        )?;
        Ok(count)
    }

    fn remove_edge_from_live(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
    ) -> elastane_core::Result<u64> {
        let mut params = HashMap::new();
        params.insert("from_cid".to_owned(), Value::String(from_canonical_id.into()));
        params.insert("to_cid".to_owned(), Value::String(to_canonical_id.into()));
        let pattern = format!(
            "MATCH (a {{canonical_id: $from_cid}})-[r:{edge_type}]->(b {{canonical_id: $to_cid}}) \
             WHERE a.retired_at IS NULL"
        );
        let probe = self.execute_query_with_params(&format!("{pattern} RETURN type(r)"), params.clone())?;
        let count = probe.rows().len() as u64;
        if count > 0 {
            self.execute_query_with_params(&format!("{pattern} DELETE r"), params)?;
        }
        Ok(count)
    }

    fn remove_node_at(&self, canonical_id: &str, write_time: Option<i64>) -> elastane_core::Result<bool> {
        if self.node_by_canonical_id(canonical_id)?.is_none() {
            return Ok(false);
        }

        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        params.insert(
            "retired".to_owned(),
            Value::Int64(match write_time {
                Some(time) => time,
                None => self.next_write_time(canonical_id, None)?,
            }),
        );

        self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL SET n.retired_at = $retired",
            params,
        )?;
        Ok(true)
    }

    fn latest_write_time(&self, canonical_id: &str) -> elastane_core::Result<Option<i64>> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) RETURN n.inserted_at, n.retired_at",
            params,
        )?;
        let latest = result
            .rows()
            .iter()
            .flat_map(|row| row.iter())
            .filter_map(|value| match value {
                Value::Int64(at) => Some(*at),
                _ => None,
            })
            .max();
        Ok(latest)
    }

    fn unretire_node(&self, canonical_id: &str) -> elastane_core::Result<bool> {
        let mut probe_params = HashMap::new();
        probe_params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let probe =
            self.execute_query_with_params("MATCH (n {canonical_id: $cid}) RETURN n.retired_at", probe_params)?;

        let mut has_live = false;
        let mut retired_times: Vec<i64> = Vec::new();
        for row in probe.rows() {
            match row.first() {
                Some(Value::Int64(at)) => retired_times.push(*at),
                _ => has_live = true,
            }
        }
        let Some(&newest) = retired_times.iter().max() else {
            return Ok(false);
        };
        if has_live {
            return Err(elastane_core::Error::ReviveBlockedByLiveCopy {
                canonical_id: canonical_id.to_owned(),
            });
        }
        let tied = retired_times.iter().filter(|at| **at == newest).count();
        if tied > 1 {
            return Err(elastane_core::Error::ReviveTiedRetiredCopies {
                canonical_id: canonical_id.to_owned(),
                retired_at: newest,
                copies: tied,
            });
        }

        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        params.insert("newest".to_owned(), Value::Int64(newest));
        params.insert("cleared".to_owned(), Value::Null);

        self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at = $newest SET n.retired_at = $cleared",
            params,
        )?;
        Ok(true)
    }

    fn export_subgraph(&self, canonical_id: &str) -> elastane_core::Result<Subgraph> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));

        let node_result = self.execute_query_with_params(
            "MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL \
             RETURN labels(n), properties(n)",
            params.clone(),
        )?;

        let row = node_result
            .rows()
            .first()
            .ok_or_else(|| elastane_core::Error::InvalidCanonicalId(format!("node not found: {canonical_id}")))?;

        let label = match &row[0] {
            Value::List(labels) => match labels.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            },
            _ => String::new(),
        };

        let mut properties = HashMap::new();
        if let Value::Map(map) = &row[1] {
            for (key, value) in map.as_ref() {
                let key_str = key.to_string();
                if key_str != "canonical_id" {
                    properties.insert(key_str, value.clone());
                }
            }
        }

        let edge_result = self.execute_query_with_params(
            "MATCH (n)-[r]->(t) \
             WHERE n.canonical_id = $cid AND n.retired_at IS NULL AND t.retired_at IS NULL \
             RETURN t.canonical_id, type(r), properties(r)",
            params,
        )?;

        let mut edges = Vec::new();
        for row in edge_result.rows() {
            let target_cid = match &row[0] {
                Value::String(s) => s.to_string(),
                _ => continue,
            };
            let edge_type = match &row[1] {
                Value::String(s) => s.to_string(),
                _ => continue,
            };
            let mut edge_props = HashMap::new();
            if let Value::Map(map) = &row[2] {
                for (key, value) in map.as_ref() {
                    edge_props.insert(key.to_string(), value.clone());
                }
            }
            edges.push(SubgraphEdge {
                target_canonical_id: target_cid,
                edge_type,
                properties: edge_props,
            });
        }

        Ok(Subgraph {
            canonical_id: canonical_id.to_string(),
            label,
            properties,
            edges,
        })
    }

    fn matching_nodes(&self, label: &str, filter: &MetadataFilter) -> elastane_core::Result<Vec<NodeMatch>> {
        let store = self.db.store()?;
        let view = self.read_view();
        let tests: Vec<(&str, &FilterCondition)> = filter.conditions().collect();

        let mut matches = Vec::new();
        for node_id in store.nodes_by_label(label, view)? {
            if store.node_property(node_id, "retired_at", view)?.is_some() {
                continue;
            }
            let mut all_pass = true;
            for (key, condition) in &tests {
                let passes = store
                    .node_property(node_id, key, view)?
                    .is_some_and(|stored| condition.matches(&stored));
                if !passes {
                    all_pass = false;
                    break;
                }
            }
            if !all_pass {
                continue;
            }
            let canonical_id = match store.node_property(node_id, "canonical_id", view)? {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            };
            matches.push(NodeMatch { node_id, canonical_id });
        }
        Ok(matches)
    }

    fn vector_search(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
        filter: Option<&MetadataFilter>,
    ) -> elastane_core::Result<Vec<SearchHit>> {
        let allowlist = filter.map(|f| self.allowlist(label, f)).transpose()?;
        let raw = match self.vector_leg(label, property, query, k * 2, ef, allowlist.as_ref())? {
            Some(raw) => raw,
            // An absent index is loud here, as it is in the unfiltered call into grafeo.
            None => return Err(missing_index_error("vector", label, property).into()),
        };
        self.resolve_hits(raw.into_iter().map(|(id, dist)| (id, f64::from(dist))), k)
    }

    fn text_search(&self, label: &str, property: &str, query: &str, k: usize) -> elastane_core::Result<Vec<SearchHit>> {
        let raw = self.db.text_search(label, property, query, k * 2, None)?;
        self.resolve_hits(raw, k)
    }

    fn text_search_filtered(
        &self,
        label: &str,
        property: &str,
        query: &str,
        k: usize,
        filter: &MetadataFilter,
    ) -> elastane_core::Result<Vec<SearchHit>> {
        // The index check comes first, so a filter that matches nothing cannot hide a missing index.
        if !self.db.has_text_index(label, property)? {
            return Err(missing_index_error("text", label, property).into());
        }
        let allowlist = self.allowlist(label, filter)?;
        let raw = self
            .text_leg(label, property, query, k * 2, &allowlist)?
            .unwrap_or_default();
        self.resolve_hits(raw, k)
    }

    fn hybrid_search(
        &self,
        label: &str,
        text_property: &str,
        vector_property: &str,
        query_text: &str,
        query_vector: &[f32],
        k: usize,
        fusion: Option<&PerLayerFusion>,
    ) -> elastane_core::Result<Vec<SearchHit>> {
        let grafeo_fusion = fusion.map(|f| match f {
            PerLayerFusion::Rrf { k } => FusionMethod::Rrf { k: *k },
            PerLayerFusion::Weighted {
                text_weight,
                vector_weight,
            } => FusionMethod::Weighted {
                weights: vec![*text_weight, *vector_weight],
            },
        });
        let raw = self.db.hybrid_search(
            label,
            text_property,
            vector_property,
            query_text,
            Some(query_vector),
            k * 2,
            grafeo_fusion,
            None,
        )?;
        self.resolve_hits(raw, k)
    }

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
    ) -> elastane_core::Result<Vec<(SearchHit, HitExplain)>> {
        let grafeo_fusion = fusion
            .map(|f| match f {
                PerLayerFusion::Rrf { k } => FusionMethod::Rrf { k: *k },
                PerLayerFusion::Weighted {
                    text_weight,
                    vector_weight,
                } => FusionMethod::Weighted {
                    weights: vec![*text_weight, *vector_weight],
                },
            })
            .unwrap_or_default();

        // Run each source independently instead of delegating to a single
        // opaque fused call, so the raw per-source scores are visible.
        // Fetch sizes mirror Grafeo's own hybrid_search exactly (k*4 per
        // source, k*2 after fusion, k after resolve_hits) so the result set
        // this produces is identical to the non-explain path.
        //
        // A missing index is silently omitted, matching hybrid_search's documented contract,
        // rather than propagated as an error. A query vector of the wrong width is an error.
        //
        // With a filter, both legs score only the allowlisted nodes. The fusion below is
        // unchanged, so a filter never changes a node's score within a leg.
        let allowlist = filter.map(|f| self.allowlist(label, f)).transpose()?;
        let text_results = match &allowlist {
            Some(allowlist) => self
                .text_leg(label, text_property, query_text, k * 4, allowlist)?
                .unwrap_or_default(),
            None => self
                .db
                .text_search(label, text_property, query_text, k * 4, None)
                .unwrap_or_default(),
        };
        let vector_results = self
            .vector_leg(label, vector_property, query_vector, k * 4, None, allowlist.as_ref())?
            .unwrap_or_default();

        let raw_text_score: HashMap<NodeId, f64> = text_results.iter().copied().collect();
        // Distances are negated so "closer = higher score," matching the text
        // source convention Grafeo's internal hybrid_search uses for fusion.
        // The un-negated distance is still what's reported as `vector_score`,
        // matching plain (non-hybrid) vector_search's score convention.
        let raw_vector_score: HashMap<NodeId, f64> = vector_results
            .iter()
            .map(|(id, dist)| (*id, f64::from(*dist)))
            .collect();

        let mut sources: Vec<Vec<(NodeId, f64)>> = Vec::new();
        let mut text_source_idx: Option<usize> = None;
        let mut vector_source_idx: Option<usize> = None;
        if !text_results.is_empty() {
            text_source_idx = Some(sources.len());
            sources.push(text_results);
        }
        if !vector_results.is_empty() {
            vector_source_idx = Some(sources.len());
            sources.push(
                vector_results
                    .into_iter()
                    .map(|(id, dist)| (id, -f64::from(dist)))
                    .collect(),
            );
        }

        if sources.is_empty() {
            return Ok(Vec::new());
        }

        let fused = fuse_results(&sources, &grafeo_fusion, k * 2);
        // Fusion only actually ran when more than one source contributed;
        // `fuse_results` short-circuits a single source to a plain truncation.
        let per_layer_fusion_ran = sources.len() > 1;
        let contributions = decompose_fusion_contributions(&sources, &grafeo_fusion);

        let mut explains: HashMap<NodeId, HitExplain> = HashMap::with_capacity(fused.len());
        for (node_id, _fused_score) in &fused {
            let text_contribution = text_source_idx.and_then(|i| contributions[i].get(node_id).copied());
            let vector_contribution = vector_source_idx.and_then(|i| contributions[i].get(node_id).copied());

            let per_layer_fusion = per_layer_fusion_ran.then(|| match &grafeo_fusion {
                FusionMethod::Rrf { k } => PerLayerFusionExplain::Rrf {
                    k: *k,
                    text_contribution,
                    vector_contribution,
                },
                FusionMethod::Weighted { weights } => PerLayerFusionExplain::Weighted {
                    text_weight: weights.first().copied().unwrap_or(0.0),
                    vector_weight: weights.get(1).copied().unwrap_or(0.0),
                    text_contribution,
                    vector_contribution,
                },
                // FusionMethod is #[non_exhaustive]; report as RRF with the
                // library default rather than panicking on a future variant.
                _ => PerLayerFusionExplain::Rrf {
                    k: 60,
                    text_contribution,
                    vector_contribution,
                },
            });

            explains.insert(
                *node_id,
                HitExplain {
                    text_score: raw_text_score.get(node_id).copied(),
                    vector_score: raw_vector_score.get(node_id).copied(),
                    per_layer_fusion,
                    // Filled in by the engine once cross-layer fusion runs.
                    cross_layer_fusion: None,
                    expansion: None,
                    classification: HitClassification::Direct,
                },
            );
        }

        let hits = self.resolve_hits(fused.iter().copied(), k)?;
        Ok(hits
            .into_iter()
            .filter_map(|hit| {
                let explain = explains.remove(&hit.node_id)?;
                Some((hit, explain))
            })
            .collect())
    }

    fn create_vector_index(
        &self,
        label: &str,
        property: &str,
        dimensions: Option<usize>,
        metric: Option<&str>,
    ) -> elastane_core::Result<()> {
        self.db
            .create_vector_index(label, property, dimensions, metric, None, None, None)?;
        Ok(())
    }

    fn remove_vector_index(&self, label: &str, property: &str) -> elastane_core::Result<bool> {
        Ok(self.db.drop_vector_index(label, property)?)
    }

    fn rebuild_vector_index(&self, label: &str, property: &str) -> elastane_core::Result<()> {
        self.db.rebuild_vector_index(label, property)?;
        Ok(())
    }

    fn create_text_index(&self, label: &str, property: &str) -> elastane_core::Result<()> {
        self.db.create_text_index(label, property)?;
        Ok(())
    }

    fn import_subgraph(&self, subgraph: &Subgraph, metadata: &ImportMetadata) -> elastane_core::Result<ImportResult> {
        let elastane_core::ImportProperties {
            properties: props,
            discarded_commit_source,
        } = elastane_core::build_import_properties(subgraph, metadata);
        let write_time = self.next_write_time(&subgraph.canonical_id, None)?;
        self.insert_node_at(&subgraph.label, props, Some(write_time))?;

        let mut edges_imported = 0;
        let mut dropped_edges = Vec::new();

        for edge in &subgraph.edges {
            if self.node_by_canonical_id(&edge.target_canonical_id)?.is_some() {
                self.insert_edge(
                    &subgraph.canonical_id,
                    &edge.target_canonical_id,
                    &edge.edge_type,
                    edge.properties.clone(),
                )?;
                edges_imported += 1;
            } else {
                dropped_edges.push((edge.target_canonical_id.clone(), edge.edge_type.clone()));
            }
        }

        Ok(ImportResult {
            canonical_id: subgraph.canonical_id.clone(),
            edges_imported,
            dropped_edges,
            discarded_commit_sources: usize::from(discarded_commit_source),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_rechecks_missing_and_retired_graph_nodes() {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new("search").unwrap(), Priority::new(0));
        let live = NodeId(0);
        layer.execute_query("INSERT (:Memory {canonical_id: 'live'})").unwrap();
        let retired = NodeId(1);
        layer
            .execute_query("INSERT (:Memory {canonical_id: 'retired', retired_at: 2})")
            .unwrap();
        let hits = layer
            .resolve_hits([(NodeId(u64::MAX), 3.0), (retired, 2.0), (live, 1.0)], 3)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].canonical_id.as_deref(), Some("live"));
    }

    #[test]
    fn a_fenced_read_only_layer_rebuilds_indexes_and_answers_search() {
        let directory = std::env::temp_dir().join(format!(
            "elastane-readonly-search-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("layer.grafeo");
        {
            let db = elastane_core::open_database(&path).unwrap();
            db.execute_with_params(
                "INSERT (:Memory {canonical_id: 'live', body: 'recoverable section', embedding: $embedding})",
                HashMap::from([("embedding".into(), Value::from(&[1.0_f32, 0.0][..]))]),
            )
            .unwrap();
            db.sync_log().unwrap();
        }
        {
            let db = elastane_core::open_database_read_only(&path).unwrap();
            db.fence("read-write recovery failed");
            let layer = SeparateDbLayer::from_db(Arc::new(db), LayerId::new("search").unwrap(), Priority::new(0));
            layer.create_text_index("Memory", "body").unwrap();
            layer
                .create_vector_index("Memory", "embedding", Some(2), Some("cosine"))
                .unwrap();
            assert_eq!(layer.text_search("Memory", "body", "recoverable", 2).unwrap().len(), 1);
            assert_eq!(
                layer
                    .vector_search("Memory", "embedding", &[1.0, 0.0], 2, None, None)
                    .unwrap()
                    .len(),
                1
            );
            assert!(
                layer
                    .execute_query("INSERT (:Memory {canonical_id: 'refused'})")
                    .is_err()
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn exact_scoring_limit_is_the_cost_of_one_beam_walk() {
        // Default index: beam 50, 32 links. A walk touches about 1600 vectors.
        assert_eq!(exact_scoring_threshold(50, 32, 2000), 1600);
        assert_eq!(exact_scoring_threshold(50, 32, 10), 1600);
        // A wider beam raises the limit with it.
        assert_eq!(exact_scoring_threshold(100, 32, 2000), 3200);
    }

    #[test]
    fn exact_scoring_limit_covers_everything_below_the_selectivity_floor() {
        // Past 160,000 nodes the floor (1%) is the larger limit.
        assert_eq!(exact_scoring_threshold(50, 32, 160_000), 1600);
        assert_eq!(exact_scoring_threshold(50, 32, 200_000), 2000);
    }

    #[test]
    fn exact_scoring_limit_does_not_overflow() {
        assert_eq!(exact_scoring_threshold(usize::MAX, 32, 10), usize::MAX);
    }
}
