//! `elastane db enrich-docs` — opt-in batch semantic enrichment over ingested
//! document chunks.
//!
//! Local-only direct-DB maintenance, the sibling of `db crossref` and
//! `db fact-dedup`: a synchronous, operator-run sweep that scans the eligible
//! `ingest:doc:` `Memory` chunks already in a layer, runs LLM extraction over
//! each chunk's body, and persists the result as sibling content-identified
//! nodes:
//!
//! ```text
//! (fact Memory) -[MENTIONS]->   (Entity)
//! (Entity)      -[RELATES_TO]-> (Entity)
//! (fact Memory) -[DERIVED_FROM]-> (source chunk Memory)
//! ```
//!
//! Facts are content-keyed (`fact:{layer}:{hash}`), so a claim re-extracted from
//! the same or another chunk collapses onto one node; the per-chunk
//! `DERIVED_FROM` anchor records which chunk each fact came from. The pass is
//! idempotent: a surviving fact hits the content-id existence-skip and its
//! anchor edge is a no-op on re-run.
//!
//! Facts are minted *without* an embedding. The embedding backfill is a separate
//! operator pass — `db reembed` already migrates `Memory` nodes whose
//! `embedding_config_id` is unset — so semantic recall over these facts becomes
//! available after a reembed, without coupling enrichment to the embedding
//! provider.
//!
//! Re-extraction cost: every scanned chunk is sent to the extraction provider on
//! each run. Skipping chunks whose source text is unchanged, and retiring facts a
//! changed chunk no longer asserts, are deliberately not handled here — the pass
//! only ever *adds* anchors.

use std::collections::{HashMap, HashSet};

use tracing::warn;

use elastane_inference::{ExtractionContext, ExtractionProvider, MemoryType};
use grafeo::Value;

use crate::{CliError, CliResult, instance, serve, transport};

/// Canonical-id prefix shared by every ingested document chunk; the eligibility
/// gate for enrichment.
const DOC_NODE_PREFIX: &str = "ingest:doc:";

/// Actor recorded for nodes and edges this pass writes (mirrors the
/// `crossref-seed` convention).
pub(crate) const ENRICH_ACTOR: &str = "enrich-docs";

/// Per-layer outcome of one enrichment pass. `facts_extracted` counts every fact
/// the provider returned (including duplicates that collapse onto an existing
/// node); `facts_new` counts only the fact `Memory` nodes actually minted.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct LayerCounts {
    pub(crate) chunks_scanned: u64,
    pub(crate) facts_extracted: u64,
    pub(crate) facts_new: u64,
    pub(crate) entities_extracted: u64,
    pub(crate) relations_extracted: u64,
    pub(crate) derived_from_created: u64,
    pub(crate) derived_from_existing: u64,
}

impl LayerCounts {
    fn add(&mut self, other: &LayerCounts) {
        self.chunks_scanned += other.chunks_scanned;
        self.facts_extracted += other.facts_extracted;
        self.facts_new += other.facts_new;
        self.entities_extracted += other.entities_extracted;
        self.relations_extracted += other.relations_extracted;
        self.derived_from_created += other.derived_from_created;
        self.derived_from_existing += other.derived_from_existing;
    }
}

pub(crate) fn cmd_db_enrich_docs(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;

    // A real run needs the extraction provider; build it up-front so a
    // misconfiguration fails before any layer is touched. A dry-run only counts
    // eligible chunks and makes no provider call, so it skips the build — an
    // operator can preview scope without the provider's API key in the
    // environment.
    let provider = if dry_run {
        None
    } else {
        let registry = manager.registry().ok_or_else(|| CliError::Server {
            reason: "registry unavailable after opening database".to_string(),
        })?;
        let provider = serve::build_extraction_provider(registry)
            .map_err(|reason| CliError::Validation { reason })?
            .ok_or_else(|| CliError::Validation {
                reason: format!("no extraction provider configured for database `{name}`; enrichment requires one"),
            })?;
        Some(provider)
    };

    let stack = manager.build_layer_stack()?;

    let targets: Vec<String> = if let Some(id) = layer_filter {
        if !manager.layer_ids().contains(&id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        vec![id.to_string()]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        manager.layer_ids().iter().map(|s| (*s).to_string()).collect()
    };

    // Extraction is async; drive it on a short-lived runtime, the same pattern
    // the other provider-backed maintenance commands use.
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;

    let mut total = LayerCounts::default();
    let mut layers_processed: u64 = 0;

    for layer_id in &targets {
        let counts = enrich_layer(
            &runtime,
            &stack,
            layer_id,
            provider.as_deref(),
            None,
            dry_run,
            ENRICH_ACTOR,
        )?;
        layers_processed += 1;
        total.add(&counts);

        if dry_run {
            println!(
                "Layer {layer_id}: {} eligible chunk(s) would be enriched",
                counts.chunks_scanned,
            );
        } else {
            println!(
                "Layer {layer_id}: scanned {} chunk(s); minted {} new fact(s) of {} extracted, {} entity/-ies and {} relation(s); anchored {} DERIVED_FROM edge(s) ({} already present)",
                counts.chunks_scanned,
                counts.facts_new,
                counts.facts_extracted,
                counts.entities_extracted,
                counts.relations_extracted,
                counts.derived_from_created,
                counts.derived_from_existing,
            );
        }
    }

    if dry_run {
        println!(
            "\nDry run complete across {layers_processed} layer(s): {} chunk(s) eligible. No nodes or edges were modified and no extraction was performed.",
            total.chunks_scanned,
        );
    } else {
        println!(
            "\nEnrichment complete across {layers_processed} layer(s): minted {} new fact(s), anchored {} DERIVED_FROM edge(s).",
            total.facts_new, total.derived_from_created,
        );
        if total.facts_new > 0 {
            println!("Facts were minted without embeddings; run `db reembed` to index them for semantic search.");
        }
    }
    Ok(())
}

/// Enriches one layer's eligible `ingest:doc:` chunks, returning the pass
/// counters. With `only_chunks = Some(set)` only chunks whose canonical id is in
/// `set` are processed (the inline-ingest path enriches just the chunks it wrote);
/// `None` processes every eligible chunk in the layer.
///
/// When `dry_run` is set the function counts eligible chunks and returns without
/// calling `extraction` or writing anything — so `extraction` may be `None`. A
/// real run requires `extraction` to be `Some`.
///
/// Idempotent: a fact that already exists (content-id existence-skip) is left
/// untouched and its `DERIVED_FROM` anchor is a no-op; only genuinely new facts
/// and anchors are written.
pub(crate) fn enrich_layer(
    rt: &tokio::runtime::Runtime,
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    extraction: Option<&dyn ExtractionProvider>,
    only_chunks: Option<&HashSet<String>>,
    dry_run: bool,
    actor: &str,
) -> CliResult<LayerCounts> {
    let mut counts = LayerCounts::default();

    // Collect eligible chunks up-front so the per-chunk extraction loop does not
    // hold a borrow of the layer across the async provider call.
    let chunks: Vec<(String, String)> = {
        let Some(layer) = stack.get_layer(layer_id) else {
            warn!(layer_id = %layer_id, "skipped: layer not accessible");
            return Ok(counts);
        };
        let result =
            layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.body")?;
        let mut chunks: Vec<(String, String)> = Vec::new();
        for row in result.rows() {
            let cid = match row.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => continue,
            };
            if !cid.starts_with(DOC_NODE_PREFIX) {
                continue;
            }
            if let Some(filter) = only_chunks {
                if !filter.contains(&cid) {
                    continue;
                }
            }
            let body = match row.get(1) {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            };
            chunks.push((cid, body));
        }
        chunks
    };

    counts.chunks_scanned = chunks.len() as u64;
    if dry_run {
        return Ok(counts);
    }

    let extraction = extraction.ok_or_else(|| CliError::Server {
        reason: "enrichment requires an extraction provider for a non-dry-run pass".to_string(),
    })?;

    for (chunk_cid, body) in &chunks {
        // An empty-bodied chunk has nothing to extract; skip the provider call.
        if body.trim().is_empty() {
            continue;
        }

        let result = rt
            .block_on(extraction.extract(body, &ExtractionContext::new(MemoryType::Semantic)))
            .map_err(|e| CliError::Server {
                reason: format!("extraction failed for chunk `{chunk_cid}`: {e}"),
            })?;

        // One extraction group per chunk run, matching the per-call grouping the
        // server's inline `infer` path stamps.
        let group_id = uuid::Uuid::new_v4().to_string();
        let mut fact_cids: Vec<String> = Vec::with_capacity(result.facts.len());

        for fact in &result.facts {
            counts.facts_extracted += 1;
            // Doc chunks are semantic memories; key the fact accordingly so it
            // matches a fact the server's semantic `infer` path would mint.
            let cid = serve::fact_canonical_id(layer_id, Some("semantic"), &fact.text);

            let already_present = {
                let layer = stack.get_layer(layer_id).ok_or_else(|| CliError::Server {
                    reason: format!("layer missing from stack: {layer_id}"),
                })?;
                layer.node_by_canonical_id(&cid)?.is_some()
            };

            if !already_present {
                counts.facts_new += 1;
                let mut properties: HashMap<String, Value> = HashMap::new();
                properties.insert("canonical_id".to_owned(), Value::String(cid.clone().into()));
                properties.insert("body".to_owned(), Value::String(fact.text.clone().into()));
                properties.insert("created_at".to_owned(), Value::Int64(serve::now_epoch_ms()));
                properties.insert("extraction_group".to_owned(), Value::String(group_id.clone().into()));
                properties.insert("memory_type".to_owned(), Value::String("semantic".into()));
                stack.insert_node(layer_id, "Memory", properties, actor)?;
            }

            // Dedup within the chunk so a repeated claim does not double-attach
            // MENTIONS or DERIVED_FROM edges (neither insert dedups).
            if !fact_cids.contains(&cid) {
                fact_cids.push(cid);
            }
        }

        counts.entities_extracted += result.entities.len() as u64;
        counts.relations_extracted += result.relations.len() as u64;

        serve::persist_entities_relations_and_mentions(
            stack,
            layer_id,
            &result.entities,
            &result.relations,
            &fact_cids,
            actor,
        )
        .map_err(|(_, reason)| CliError::Server { reason })?;

        // Anchor every fact (new and pre-existing) to this chunk: a fact already
        // asserted by another chunk gains a second live anchor here.
        let layer = stack.get_layer(layer_id).ok_or_else(|| CliError::Server {
            reason: format!("layer missing from stack: {layer_id}"),
        })?;
        for fact_cid in &fact_cids {
            if elastane_engine::link_derived_from(layer, fact_cid, chunk_cid)? {
                counts.derived_from_created += 1;
            } else {
                counts.derived_from_existing += 1;
            }
        }
    }

    Ok(counts)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use elastane_core::{Layer, LayerId, TierHierarchy, TierName};
    use elastane_engine::DatabaseManager;
    use elastane_inference::{Entity, ExtractionResult, Fact, Relation};

    use super::*;

    /// Extraction provider that returns a fixed result for every input and
    /// counts how many times it was called (so a dry-run can assert zero calls).
    struct StubExtraction {
        result: ExtractionResult,
        calls: AtomicUsize,
    }

    impl StubExtraction {
        fn new(result: ExtractionResult) -> Self {
            Self {
                result,
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl ExtractionProvider for StubExtraction {
        async fn extract(
            &self,
            _text: &str,
            _context: &ExtractionContext,
        ) -> elastane_inference::Result<ExtractionResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.result.clone())
        }
    }

    /// `(fact "Alice owns billing", entities Alice/Billing, relation owns)`.
    fn ownership_result() -> ExtractionResult {
        ExtractionResult {
            facts: vec![Fact {
                text: "Alice owns billing".to_owned(),
            }],
            entities: vec![
                Entity {
                    name: "Alice".to_owned(),
                    entity_type: "person".to_owned(),
                },
                Entity {
                    name: "Billing".to_owned(),
                    entity_type: "service".to_owned(),
                },
            ],
            relations: vec![Relation {
                source: "Alice".to_owned(),
                target: "Billing".to_owned(),
                relation_type: "owns".to_owned(),
            }],
        }
    }

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn init_db(dir: &Path, layer_id: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(layer_id).unwrap();
        manager
            .create_layer(&id, layer_id, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_doc_node(layer: &dyn Layer, canonical_id: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    fn build_stack(dir: &Path) -> elastane_engine::LayerStack {
        transport::open_existing(dir).unwrap().build_layer_stack().unwrap()
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Runtime::new().unwrap()
    }

    /// Counts live nodes carrying `label`.
    fn count_label(layer: &dyn Layer, label: &str) -> usize {
        layer
            .execute_query(&format!(
                "MATCH (n:{label}) WHERE n.retired_at IS NULL RETURN n.canonical_id"
            ))
            .unwrap()
            .rows()
            .len()
    }

    /// Counts edges of `edge_type` across the layer.
    fn count_edge_type(layer: &dyn Layer, edge_type: &str) -> usize {
        layer
            .execute_query(&format!("MATCH (a)-[r:{edge_type}]->(b) RETURN type(r)"))
            .unwrap()
            .rows()
            .len()
    }

    fn node_exists(layer: &dyn Layer, cid: &str) -> bool {
        layer.node_by_canonical_id(cid).unwrap().is_some()
    }

    #[test]
    fn enriches_chunk_into_facts_entities_relations_and_anchors() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk = "ingest:doc:specs:billing.md:owners";
        {
            let stack = build_stack(dir.path());
            insert_doc_node(stack.get_layer("alice").unwrap(), chunk, "Alice owns billing.");
        }

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.chunks_scanned, 1);
        assert_eq!(counts.facts_new, 1);
        assert_eq!(counts.derived_from_created, 1);

        let layer = stack.get_layer("alice").unwrap();
        let fact_cid = serve::fact_canonical_id("alice", Some("semantic"), "Alice owns billing");
        assert!(node_exists(layer, &fact_cid), "fact Memory node minted");
        assert_eq!(count_label(layer, "Entity"), 2, "two entities minted");
        assert_eq!(count_edge_type(layer, "MENTIONS"), 2, "fact mentions each entity");
        assert_eq!(count_edge_type(layer, "RELATES_TO"), 1, "one relation between entities");
        assert_eq!(
            count_edge_type(layer, "DERIVED_FROM"),
            1,
            "fact anchored to its source chunk"
        );

        // The anchor points fact -> chunk.
        assert_eq!(
            elastane_engine::source_chunks_of_fact(layer, &fact_cid).unwrap(),
            vec![chunk.to_owned()]
        );
    }

    #[test]
    fn re_run_is_idempotent_for_facts_and_anchors() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk = "ingest:doc:specs:billing.md:owners";
        {
            let stack = build_stack(dir.path());
            insert_doc_node(stack.get_layer("alice").unwrap(), chunk, "Alice owns billing.");
        }

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());

        {
            let stack = build_stack(dir.path());
            enrich_layer(
                &rt,
                &stack,
                "alice",
                Some(&stub as &dyn ExtractionProvider),
                None,
                false,
                ENRICH_ACTOR,
            )
            .unwrap();
        }

        let stack = build_stack(dir.path());
        let second = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(second.facts_new, 0, "no new fact node on re-run");
        assert_eq!(second.derived_from_created, 0, "no new anchor on re-run");
        assert_eq!(second.derived_from_existing, 1, "the surviving anchor is recognized");

        let layer = stack.get_layer("alice").unwrap();
        assert_eq!(count_edge_type(layer, "DERIVED_FROM"), 1, "no duplicate anchor edge");
    }

    #[test]
    fn dry_run_writes_nothing_and_makes_no_extraction_call() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk = "ingest:doc:specs:billing.md:owners";
        {
            let stack = build_stack(dir.path());
            insert_doc_node(stack.get_layer("alice").unwrap(), chunk, "Alice owns billing.");
        }

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            true,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.chunks_scanned, 1, "dry-run still reports eligible chunks");
        assert_eq!(counts.facts_new, 0);
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0, "dry-run calls no provider");

        let layer = stack.get_layer("alice").unwrap();
        assert_eq!(count_label(layer, "Entity"), 0, "dry-run minted nothing");
        assert_eq!(count_edge_type(layer, "DERIVED_FROM"), 0);
    }

    #[test]
    fn skips_non_doc_memory_nodes() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        {
            let stack = build_stack(dir.path());
            // A fact-shaped Memory node must not be treated as a source chunk.
            insert_doc_node(stack.get_layer("alice").unwrap(), "fact:alice:abc123", "Some claim.");
        }

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.chunks_scanned, 0);
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn only_chunks_filter_restricts_scope() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk_a = "ingest:doc:specs:a.md:owners";
        let chunk_b = "ingest:doc:specs:b.md:owners";
        {
            let stack = build_stack(dir.path());
            let layer = stack.get_layer("alice").unwrap();
            insert_doc_node(layer, chunk_a, "Alice owns billing.");
            insert_doc_node(layer, chunk_b, "Alice owns billing too.");
        }

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let stack = build_stack(dir.path());
        let mut only = HashSet::new();
        only.insert(chunk_a.to_owned());
        let counts = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            Some(&only),
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.chunks_scanned, 1, "only the filtered chunk is scanned");

        let layer = stack.get_layer("alice").unwrap();
        let fact_cid = serve::fact_canonical_id("alice", Some("semantic"), "Alice owns billing");
        // The fact is anchored to chunk_a only; chunk_b was never enriched.
        assert_eq!(
            elastane_engine::source_chunks_of_fact(layer, &fact_cid).unwrap(),
            vec![chunk_a.to_owned()]
        );
        assert!(elastane_engine::facts_derived_from(layer, chunk_b).unwrap().is_empty());
    }

    #[test]
    fn same_fact_from_two_chunks_gets_two_anchors() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk_a = "ingest:doc:specs:a.md:owners";
        let chunk_b = "ingest:doc:specs:b.md:owners";
        {
            let stack = build_stack(dir.path());
            let layer = stack.get_layer("alice").unwrap();
            insert_doc_node(layer, chunk_a, "Billing is owned by Alice.");
            insert_doc_node(layer, chunk_b, "Alice owns billing.");
        }

        let rt = runtime();
        // The same claim is extracted from both chunks.
        let stub = StubExtraction::new(ownership_result());
        let stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.chunks_scanned, 2);
        assert_eq!(counts.facts_new, 1, "one content-identified fact node for both chunks");
        assert_eq!(counts.derived_from_created, 2, "an anchor from each chunk");

        let layer = stack.get_layer("alice").unwrap();
        let fact_cid = serve::fact_canonical_id("alice", Some("semantic"), "Alice owns billing");
        assert_eq!(
            elastane_engine::source_chunks_of_fact(layer, &fact_cid).unwrap(),
            vec![chunk_a.to_owned(), chunk_b.to_owned()],
        );
    }
}
