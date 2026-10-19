use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::{Config, GrafeoDB, NodeId, QueryResult, Value};
use grafeo_common::types::PropertyKey;

use grafeo_core::index::text::{FusionMethod, fuse_results};

use elastane_core::{
    HitClassification, HitExplain, ImportMetadata, ImportResult, Layer, LayerId, PerLayerFusion, PerLayerFusionExplain,
    Priority, SearchHit, Subgraph, SubgraphEdge, decompose_fusion_contributions,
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
    id: LayerId,
    priority: Priority,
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
        Ok(Self { db, id, priority })
    }

    /// Creates a layer backed by an in-memory database (for tests).
    pub fn new_in_memory(id: LayerId, priority: Priority) -> Self {
        let db = Arc::new(GrafeoDB::new_in_memory());
        Self { db, id, priority }
    }

    /// Creates a layer from a pre-opened database.
    ///
    /// This allows callers (such as `DatabaseManager`) to open the database
    /// themselves and hand it to the layer without re-deriving the filename.
    pub fn from_db(db: Arc<GrafeoDB>, id: LayerId, priority: Priority) -> Self {
        Self { db, id, priority }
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
        Ok(Self { db, id, priority })
    }

    /// Returns a reference to this layer's database.
    pub fn db(&self) -> &GrafeoDB {
        &self.db
    }

    /// Resolves raw search hits into [`SearchHit`] values, filtering out
    /// soft-deleted nodes and truncating to `k` results.
    fn resolve_hits(&self, raw: impl IntoIterator<Item = (NodeId, f64)>, k: usize) -> Vec<SearchHit> {
        let retired_key = PropertyKey::new("retired_at");
        let canonical_key = PropertyKey::new("canonical_id");
        let store = self.db.store();

        let mut hits = Vec::with_capacity(k);
        for (node_id, score) in raw {
            if hits.len() >= k {
                break;
            }
            let Some(node) = store.get_node(node_id) else {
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
        hits
    }

    /// Inserts data into this layer by executing a GQL mutation.
    ///
    /// This is a convenience for seeding test data; it is intentionally
    /// not part of the read-only [`Layer`] trait.
    pub fn insert(&self, gql: &str) -> elastane_core::Result<QueryResult> {
        let session = self.db.session();
        Ok(session.execute(gql)?)
    }
}

/// `_provenance_*` keys that record what consensus agreed on.
///
/// They describe a node's content. An edit that changes what consensus
/// compares makes them false, so a write drops them. Keep in step with
/// `import_subgraph` below. A test fails when a written key is in neither list.
pub const AGREEMENT_PROVENANCE_KEYS: &[&str] = &[
    "_provenance_agreeing_layers",
    "_provenance_dissenting_layers",
    "_provenance_materialized_from",
    "_provenance_materialization_type",
];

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
    "_provenance_sync_source_instance",
    "_provenance_sync_source_layer",
    "_provenance_sync_rule_id",
    "_provenance_sync_imported_at",
];

impl Layer for SeparateDbLayer {
    fn id(&self) -> &LayerId {
        &self.id
    }

    fn priority(&self) -> Priority {
        self.priority
    }

    fn execute_query(&self, gql: &str) -> elastane_core::Result<QueryResult> {
        let session = self.db.session();
        Ok(session.execute(gql)?)
    }

    fn execute_query_with_params(
        &self,
        gql: &str,
        params: HashMap<String, Value>,
    ) -> elastane_core::Result<QueryResult> {
        let session = self.db.session();
        Ok(session.execute_with_params(gql, params)?)
    }

    fn nodes_by_label(&self, label: &str) -> elastane_core::Result<QueryResult> {
        let query = format!("MATCH (n:{label}) WHERE n.retired_at IS NULL RETURN n");
        self.execute_query(&query)
    }

    fn node_by_canonical_id(&self, canonical_id: &str) -> elastane_core::Result<Option<QueryResult>> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let result = self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL RETURN n",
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
        let result = self.execute_query("MATCH (n) WHERE n.retired_at IS NULL RETURN count(n)")?;
        match result.rows().first().and_then(|row| row.first()) {
            Some(Value::Int64(n)) => Ok(*n as u64),
            _ => Ok(0),
        }
    }

    fn insert_node(&self, label: &str, properties: HashMap<String, Value>) -> elastane_core::Result<String> {
        let canonical_id = match properties.get("canonical_id") {
            Some(Value::String(s)) => s.to_string(),
            _ => {
                return Err(elastane_core::Error::InvalidCanonicalId(
                    "missing canonical_id property".into(),
                ));
            }
        };

        let mut prop_parts = Vec::new();
        let mut params = HashMap::new();
        for (i, (key, value)) in properties.iter().enumerate() {
            let param_name = format!("p{i}");
            prop_parts.push(format!("{}: ${param_name}", quote_property_key(key)));
            params.insert(param_name, value.clone());
        }
        let props_str = prop_parts.join(", ");
        let query = format!("INSERT (:{label} {{{props_str}}})");

        let session = self.db.session();
        session.execute_with_params(&query, params)?;
        Ok(canonical_id)
    }

    fn insert_edge(
        &self,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> elastane_core::Result<()> {
        let mut params = HashMap::new();
        params.insert("from_cid".to_owned(), Value::String(from_canonical_id.into()));
        params.insert("to_cid".to_owned(), Value::String(to_canonical_id.into()));

        let query = if properties.is_empty() {
            format!(
                "MATCH (a {{canonical_id: $from_cid}}), (b {{canonical_id: $to_cid}}) \
                 INSERT (a)-[:{edge_type}]->(b)"
            )
        } else {
            let mut prop_parts = Vec::new();
            for (i, (key, value)) in properties.iter().enumerate() {
                let param_name = format!("ep{i}");
                prop_parts.push(format!("{}: ${param_name}", quote_property_key(key)));
                params.insert(param_name, value.clone());
            }
            let props_str = prop_parts.join(", ");
            format!(
                "MATCH (a {{canonical_id: $from_cid}}), (b {{canonical_id: $to_cid}}) \
                 INSERT (a)-[:{edge_type} {{{props_str}}}]->(b)"
            )
        };

        let session = self.db.session();
        session.execute_with_params(&query, params)?;
        Ok(())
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
        let session = self.db.session();
        session.execute_with_params(
            &format!(
                "MATCH (a {{canonical_id: $from_cid}})-[r:{edge_type}]->(b {{canonical_id: $to_cid}}) \
                 DELETE r"
            ),
            delete_params,
        )?;
        Ok(count)
    }

    fn remove_node(&self, canonical_id: &str) -> elastane_core::Result<bool> {
        if self.node_by_canonical_id(canonical_id)?.is_none() {
            return Ok(false);
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_millis() as i64;

        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        params.insert("retired".to_owned(), Value::Int64(now_ms));

        let session = self.db.session();
        session.execute_with_params("MATCH (n {canonical_id: $cid}) SET n.retired_at = $retired", params)?;
        Ok(true)
    }

    fn unretire_node(&self, canonical_id: &str) -> elastane_core::Result<bool> {
        let mut probe_params = HashMap::new();
        probe_params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        let probe = self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NOT NULL RETURN n.canonical_id",
            probe_params,
        )?;
        if probe.is_empty() {
            return Ok(false);
        }

        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));
        params.insert("cleared".to_owned(), Value::Null);

        let session = self.db.session();
        session.execute_with_params("MATCH (n {canonical_id: $cid}) SET n.retired_at = $cleared", params)?;
        Ok(true)
    }

    fn export_subgraph(&self, canonical_id: &str) -> elastane_core::Result<Subgraph> {
        let mut params = HashMap::new();
        params.insert("cid".to_owned(), Value::String(canonical_id.into()));

        let node_result = self.execute_query_with_params(
            "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL \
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
            "MATCH (n {canonical_id: $cid})-[r]->(t) \
             WHERE n.retired_at IS NULL AND t.retired_at IS NULL \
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

    fn vector_search(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
        filters: Option<&HashMap<String, Value>>,
    ) -> elastane_core::Result<Vec<SearchHit>> {
        let raw = self.db.vector_search(label, property, query, k * 2, ef, filters)?;
        Ok(self.resolve_hits(raw.into_iter().map(|(id, dist)| (id, f64::from(dist))), k))
    }

    fn text_search(&self, label: &str, property: &str, query: &str, k: usize) -> elastane_core::Result<Vec<SearchHit>> {
        let raw = self.db.text_search(label, property, query, k * 2)?;
        Ok(self.resolve_hits(raw, k))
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
        )?;
        Ok(self.resolve_hits(raw, k))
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
        // A missing index is silently omitted, matching hybrid_search's
        // documented contract, rather than propagated as an error.
        let text_results = self
            .db
            .text_search(label, text_property, query_text, k * 4)
            .unwrap_or_default();
        let vector_results = self
            .db
            .vector_search(label, vector_property, query_vector, k * 4, None, None)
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

        let hits = self.resolve_hits(fused.iter().copied(), k);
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
        Ok(self.db.drop_vector_index(label, property))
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
        let mut props = subgraph.properties.clone();
        props.insert(
            "canonical_id".to_owned(),
            Value::String(subgraph.canonical_id.clone().into()),
        );

        if let Some(provenance) = &metadata.provenance {
            props.insert(
                "_provenance_origin_layer".to_owned(),
                Value::String(provenance.origin_layer.as_str().into()),
            );
            props.insert(
                "_provenance_created_by".to_owned(),
                Value::String(provenance.created_by.clone().into()),
            );
            props.insert("_provenance_created_at".to_owned(), Value::Int64(provenance.created_at));
            if let Some(ref layer_id) = provenance.promoted_from {
                props.insert(
                    "_provenance_promoted_from".to_owned(),
                    Value::String(layer_id.as_str().into()),
                );
            }
            if let Some(ref by) = provenance.promoted_by {
                props.insert("_provenance_promoted_by".to_owned(), Value::String(by.clone().into()));
            }
            if let Some(ref layer_id) = provenance.demoted_from {
                props.insert(
                    "_provenance_demoted_from".to_owned(),
                    Value::String(layer_id.as_str().into()),
                );
            }
            if let Some(ref by) = provenance.demoted_by {
                props.insert("_provenance_demoted_by".to_owned(), Value::String(by.clone().into()));
            }
            if let Some(ref entity_id) = provenance.internalized_from_entity {
                props.insert(
                    "_provenance_internalized_from_entity".to_owned(),
                    Value::String(entity_id.clone().into()),
                );
            }
            if let Some(ref layer_id) = provenance.internalized_from_layer {
                props.insert(
                    "_provenance_internalized_from_layer".to_owned(),
                    Value::String(layer_id.as_str().into()),
                );
            }
            if let Some(at) = provenance.internalized_at {
                props.insert("_provenance_internalized_at".to_owned(), Value::Int64(at));
            }
            if let Some(ref by) = provenance.internalized_by {
                props.insert(
                    "_provenance_internalized_by".to_owned(),
                    Value::String(by.clone().into()),
                );
            }
            if let Some(at) = provenance.transferred_at {
                props.insert("_provenance_transferred_at".to_owned(), Value::Int64(at));
            }
            if !provenance.agreeing_layers.is_empty() {
                let val = provenance
                    .agreeing_layers
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                props.insert("_provenance_agreeing_layers".to_owned(), Value::String(val.into()));
            }
            if !provenance.dissenting_layers.is_empty() {
                let val = provenance
                    .dissenting_layers
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                props.insert("_provenance_dissenting_layers".to_owned(), Value::String(val.into()));
            }
            if !provenance.materialized_from.is_empty() {
                let val = provenance
                    .materialized_from
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                props.insert("_provenance_materialized_from".to_owned(), Value::String(val.into()));
            }
            if let Some(ref mtype) = provenance.materialization_type {
                props.insert(
                    "_provenance_materialization_type".to_owned(),
                    Value::String(mtype.clone().into()),
                );
            }
            if let Some(ref strength) = provenance.derived_from_decree {
                props.insert(
                    "_provenance_derived_from_decree".to_owned(),
                    Value::String(strength.clone().into()),
                );
            }
        }

        if let Some(sync) = &metadata.sync {
            props.insert(
                "_provenance_sync_source_instance".to_owned(),
                Value::String(sync.source_instance.clone().into()),
            );
            props.insert(
                "_provenance_sync_source_layer".to_owned(),
                Value::String(sync.source_layer.as_str().into()),
            );
            if let Some(rule_id) = &sync.rule_id {
                props.insert(
                    "_provenance_sync_rule_id".to_owned(),
                    Value::String(rule_id.clone().into()),
                );
            }
            props.insert(
                "_provenance_sync_imported_at".to_owned(),
                Value::Int64(sync.imported_at),
            );
        }

        self.insert_node(&subgraph.label, props)?;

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
        })
    }
}
