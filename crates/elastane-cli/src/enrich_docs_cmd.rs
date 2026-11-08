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
//! Re-enrichment diffs the `DERIVED_FROM` anchors of each chunk at the edge level.
//! For a chunk `C`, `Old` is the set of facts anchored to `C` before re-extraction
//! and `New` is the set the chunk's current text produces:
//!
//! ```text
//! in both     -> no-op   (content-id existence-skip; anchor already present)
//! New − Old   -> mint fact (if new) + add DERIVED_FROM -> C
//! Old − New   -> remove the now-false DERIVED_FROM -> C edge (fact node untouched)
//! ```
//!
//! Removing a stale anchor is a non-destructive correctness update: only the edge
//! is dropped, never the fact node. A fact left with no live anchor becomes an
//! orphan-prune candidate, retired only through the operator-controlled orphan
//! prune (`gc`) — enrichment never auto-retires a fact node.
//!
//! Facts are minted *without* an embedding. The embedding backfill is a separate
//! operator pass — `db reembed` already migrates `Memory` nodes whose
//! `embedding_config_id` is unset — so semantic recall over these facts becomes
//! available after a reembed, without coupling enrichment to the embedding
//! provider.
//!
//! Re-extraction cost: every scanned chunk is sent to the extraction provider on
//! each run. Skipping chunks whose source text is unchanged is deliberately not
//! handled here.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tracing::warn;

use elastane_core::{DOC_CANONICAL_ID_PREFIX as DOC_NODE_PREFIX, LayerRegistry};
use elastane_inference::{ExtractionContext, ExtractionProvider, MemoryType, RateLimitConfig, RateLimited};
use grafeo::Value;

use crate::{CliError, CliResult, instance, serve, transport};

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
    /// Stale anchors removed: facts a chunk used to assert but its changed text no
    /// longer produces. The fact nodes are left untouched.
    pub(crate) derived_from_removed: u64,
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
        self.derived_from_removed += other.derived_from_removed;
    }
}

/// Aggregate projection of an enrichment run's work, summed across target layers.
/// Tokens and pages are projected from already-stored chunk bodies and canonical
/// ids; no dollar figure is computed — operators price tokens dashboard-side from
/// the per-call usage telemetry the providers already emit.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Projection {
    pub(crate) chunks: u64,
    pub(crate) pages: u64,
    pub(crate) projected_tokens: u64,
}

/// The page a chunk belongs to: its canonical id with the section anchor removed,
/// i.e. `ingest:doc:{seg_a}:{seg_b}`. Derived purely from the canonical id the
/// scan already collects, by the parse the mint shares. A malformed id groups
/// under itself.
fn page_key(canonical_id: &str) -> &str {
    elastane_core::page_key_of(canonical_id).unwrap_or(canonical_id)
}

/// Project the token/page cost of a layer's eligible chunks. Per-layer because a
/// page is layer-local; the run-wide projection sums these so the same page id in
/// two layers counts as the two units of work it is.
fn project_chunks(chunks: &[(String, String)]) -> Projection {
    let mut pages: HashSet<&str> = HashSet::new();
    let mut projected_tokens: u64 = 0;
    for (cid, body) in chunks {
        pages.insert(page_key(cid));
        projected_tokens += crate::ingest_docs::estimate_tokens(body) as u64;
    }
    Projection {
        chunks: chunks.len() as u64,
        pages: pages.len() as u64,
        projected_tokens,
    }
}

/// Resolve the bounded `&'static str` provider label for the configured
/// extraction provider, kept in sync with the `PROVIDER_*` constants so the
/// rate-limiter's retry counter shares the `provider` axis with usage telemetry.
fn extraction_provider_label(registry: &LayerRegistry) -> CliResult<&'static str> {
    let config = registry
        .load_extraction_config()
        .map_err(|e| CliError::Server {
            reason: format!("failed to load extraction config: {e}"),
        })?
        .ok_or_else(|| CliError::Validation {
            reason: "no extraction provider configured; enrichment requires one".to_owned(),
        })?;
    match config.provider.as_str() {
        "openai" => Ok(elastane_inference::usage::PROVIDER_OPENAI),
        other => Err(CliError::Validation {
            reason: format!("rate limiting is not supported for extraction provider `{other}`"),
        }),
    }
}

/// Wrap `inner` in the rate limiter when the operator set a pacing flag, reusing
/// the same `RateLimited` wrapper the embedding path uses. With no pacing flag the
/// provider is returned unwrapped, so enrichment is unrate-limited by default.
fn maybe_rate_limit(
    registry: &LayerRegistry,
    inner: Arc<dyn ExtractionProvider>,
    requests_per_minute: Option<usize>,
    tokens_per_minute: Option<usize>,
) -> CliResult<Arc<dyn ExtractionProvider>> {
    if requests_per_minute.is_none() && tokens_per_minute.is_none() {
        return Ok(inner);
    }

    let label = extraction_provider_label(registry)?;
    let config = RateLimitConfig {
        requests_per_minute,
        tokens_per_minute,
        ..RateLimitConfig::default()
    };

    let wrapped: Arc<dyn ExtractionProvider> = if tokens_per_minute.is_some() {
        // The token budget paces against the same whitespace word-count estimate
        // the projection and ingest use, so the cap and the pacing agree.
        Arc::new(
            RateLimited::with_token_estimator(label, inner, config, |texts: &[&str]| {
                texts.iter().map(|t| crate::ingest_docs::estimate_tokens(t)).sum()
            })
            .map_err(|e| CliError::Validation {
                reason: format!("invalid rate-limit configuration: {e}"),
            })?,
        )
    } else {
        Arc::new(
            RateLimited::new(label, inner, config).map_err(|e| CliError::Validation {
                reason: format!("invalid rate-limit configuration: {e}"),
            })?,
        )
    };

    Ok(wrapped)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_db_enrich_docs(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
    max_pages: Option<u64>,
    max_tokens: Option<u64>,
    requests_per_minute: Option<usize>,
    tokens_per_minute: Option<usize>,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;

    // Extraction is async; drive it on a short-lived runtime, the same pattern
    // the other provider-backed maintenance commands use. Building the provider
    // is itself async (the Bedrock arm loads the AWS credential chain), so the
    // runtime is created before the provider build rather than after.
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;

    // A real run needs the extraction provider; build it up-front so a
    // misconfiguration fails before any layer is touched. A dry-run only counts
    // eligible chunks and makes no provider call, so it skips the build — an
    // operator can preview scope (and cap exposure) without the provider's API key
    // in the environment.
    let provider = if dry_run {
        None
    } else {
        let registry = manager.registry().ok_or_else(|| CliError::Server {
            reason: "registry unavailable after opening database".to_string(),
        })?;
        let inner = runtime
            .block_on(serve::build_extraction_provider(registry))
            .map_err(|reason| CliError::Validation { reason })?
            .ok_or_else(|| CliError::Validation {
                reason: format!("no extraction provider configured for database `{name}`; enrichment requires one"),
            })?;
        Some(maybe_rate_limit(
            registry,
            inner,
            requests_per_minute,
            tokens_per_minute,
        )?)
    };

    let mut stack = manager.build_layer_stack()?;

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

    let (projection, per_layer) = run_enrichment(
        &runtime,
        &mut stack,
        &targets,
        provider.as_deref(),
        dry_run,
        max_pages,
        max_tokens,
        ENRICH_ACTOR,
    )?;

    if dry_run {
        println!(
            "Dry run: {} eligible chunk(s) across {} page(s), ~{} projected token(s) over {} layer(s).",
            projection.chunks,
            projection.pages,
            projection.projected_tokens,
            targets.len(),
        );
        if let Some(cap) = max_pages {
            let exceeded = projection.pages > cap;
            println!(
                "  --max-pages {cap}: {} ({} page(s))",
                if exceeded { "WOULD EXCEED" } else { "within cap" },
                projection.pages,
            );
        }
        if let Some(cap) = max_tokens {
            let exceeded = projection.projected_tokens > cap;
            println!(
                "  --max-tokens {cap}: {} (~{} token(s))",
                if exceeded { "WOULD EXCEED" } else { "within cap" },
                projection.projected_tokens,
            );
        }
        println!("No nodes or edges were modified and no extraction was performed.");
        return Ok(());
    }

    let mut total = LayerCounts::default();
    for (layer_id, counts) in &per_layer {
        total.add(counts);
        println!(
            "Layer {layer_id}: scanned {} chunk(s); minted {} new fact(s) of {} extracted, {} entity/-ies and {} relation(s); anchored {} DERIVED_FROM edge(s) ({} already present, {} stale removed)",
            counts.chunks_scanned,
            counts.facts_new,
            counts.facts_extracted,
            counts.entities_extracted,
            counts.relations_extracted,
            counts.derived_from_created,
            counts.derived_from_existing,
            counts.derived_from_removed,
        );
    }

    println!(
        "\nEnrichment complete across {} layer(s): minted {} new fact(s), anchored {} DERIVED_FROM edge(s), removed {} stale anchor(s).",
        per_layer.len(),
        total.facts_new,
        total.derived_from_created,
        total.derived_from_removed,
    );
    if total.facts_new > 0 {
        println!("Facts were minted without embeddings; run `db reembed` to index them for semantic search.");
    }
    Ok(())
}

/// Scan, project, cap-gate, and (for a real run) extract over `targets`.
///
/// Scanning every target layer up-front lets the run-bound caps gate the whole
/// run before any extraction call, and lets the dry-run projection and a real run
/// share one scan. A dry run returns the projection with no per-layer counts and
/// touches nothing. A real run that would breach `max_pages`/`max_tokens` stops
/// loudly before any extraction — it never silently enriches a truncated subset.
#[allow(clippy::too_many_arguments)]
fn run_enrichment(
    rt: &tokio::runtime::Runtime,
    stack: &mut elastane_engine::LayerStack,
    targets: &[String],
    extraction: Option<&dyn ExtractionProvider>,
    dry_run: bool,
    max_pages: Option<u64>,
    max_tokens: Option<u64>,
    actor: &str,
) -> CliResult<(Projection, Vec<(String, LayerCounts)>)> {
    let mut scanned: Vec<(String, Vec<(String, String)>)> = Vec::with_capacity(targets.len());
    let mut projection = Projection::default();
    for layer_id in targets {
        let chunks = scan_layer_chunks(stack, layer_id, None)?;
        let layer_projection = project_chunks(&chunks);
        projection.chunks += layer_projection.chunks;
        projection.pages += layer_projection.pages;
        projection.projected_tokens += layer_projection.projected_tokens;
        scanned.push((layer_id.clone(), chunks));
    }

    if dry_run {
        return Ok((projection, Vec::new()));
    }

    if max_pages.is_some_and(|cap| projection.pages > cap) {
        return Err(CliError::Validation {
            reason: format!(
                "enrichment would process {} page(s), over the --max-pages {} cap; \
                 narrow the layer/source scope or raise the cap (use --dry-run to preview)",
                projection.pages,
                max_pages.unwrap(),
            ),
        });
    }
    if max_tokens.is_some_and(|cap| projection.projected_tokens > cap) {
        return Err(CliError::Validation {
            reason: format!(
                "enrichment is projected to send ~{} token(s), over the --max-tokens {} cap; \
                 narrow the layer/source scope or raise the cap (use --dry-run to preview)",
                projection.projected_tokens,
                max_tokens.unwrap(),
            ),
        });
    }

    let extraction = extraction.ok_or_else(|| CliError::Server {
        reason: "enrichment requires an extraction provider for a non-dry-run pass".to_string(),
    })?;

    let mut per_layer: Vec<(String, LayerCounts)> = Vec::with_capacity(scanned.len());
    for (layer_id, chunks) in &scanned {
        let counts = enrich_chunks(rt, stack, layer_id, extraction, chunks, actor)?;
        per_layer.push((layer_id.clone(), counts));
    }

    Ok((projection, per_layer))
}

/// Collect one layer's eligible `ingest:doc:` chunks as `(canonical_id, body)`
/// pairs. With `only_chunks = Some(set)` only chunks whose canonical id is in `set`
/// are returned (the inline-ingest path enriches just the chunks it wrote); `None`
/// returns every eligible chunk. A layer that is not accessible yields an empty
/// list (with a warning), not an error.
pub(crate) fn scan_layer_chunks(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    only_chunks: Option<&HashSet<String>>,
) -> CliResult<Vec<(String, String)>> {
    let Some(layer) = stack.get_layer(layer_id) else {
        warn!(layer_id = %layer_id, "skipped: layer not accessible");
        return Ok(Vec::new());
    };
    let result = layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.body")?;
    let mut chunks: Vec<(String, String)> = Vec::new();
    for row in result.rows() {
        let cid = match row.first() {
            Some(Value::String(s)) => s.to_string(),
            _ => continue,
        };
        if !cid.starts_with(DOC_NODE_PREFIX) {
            continue;
        }
        if let Some(filter) = only_chunks
            && !filter.contains(&cid)
        {
            continue;
        }
        let body = match row.get(1) {
            Some(Value::String(s)) => s.to_string(),
            _ => String::new(),
        };
        chunks.push((cid, body));
    }
    Ok(chunks)
}

/// Run extraction over already-scanned `chunks`, returning the pass counters.
///
/// Idempotent: a fact that already exists (content-id existence-skip) is left
/// untouched and its `DERIVED_FROM` anchor is a no-op; only genuinely new facts
/// and anchors are written. Anchors a chunk's changed text no longer produces are
/// removed (the `Old − New` edge diff); the de-anchored fact nodes are left for
/// the orphan prune and never retired here.
fn enrich_chunks(
    rt: &tokio::runtime::Runtime,
    stack: &mut elastane_engine::LayerStack,
    layer_id: &str,
    extraction: &dyn ExtractionProvider,
    chunks: &[(String, String)],
    actor: &str,
) -> CliResult<LayerCounts> {
    let mut counts = LayerCounts {
        chunks_scanned: chunks.len() as u64,
        ..LayerCounts::default()
    };

    for (chunk_cid, body) in chunks {
        // Old anchor set: the facts currently DERIVED_FROM this chunk, read before
        // re-extraction so the post-extraction diff can drop anchors the chunk's
        // changed text no longer produces.
        let old_anchors: Vec<String> = {
            let layer = stack.get_layer(layer_id).ok_or_else(|| CliError::Server {
                reason: format!("layer missing from stack: {layer_id}"),
            })?;
            elastane_engine::facts_derived_from(layer, chunk_cid)?
        };

        // An empty-bodied chunk has nothing to extract (skip the provider call), so its
        // new anchor set is empty and every old anchor below is treated as stale.
        let extracted = if body.trim().is_empty() {
            None
        } else {
            Some(
                rt.block_on(extraction.extract(body, &ExtractionContext::new(MemoryType::Semantic)))
                    .map_err(|e| CliError::Server {
                        reason: format!("extraction failed for chunk `{chunk_cid}`: {e}"),
                    })?,
            )
        };
        if extracted.is_none() && old_anchors.is_empty() {
            continue;
        }

        // The provider call is the expensive step, so each chunk's writes commit as soon as that chunk is
        // extracted. A failure stops the run and keeps the chunks already committed. The extraction above runs
        // before the transaction opens, so no layer transaction waits on the network.
        let transaction = stack.begin_write(layer_id)?;
        let mut new_anchors: Vec<String> = Vec::new();

        if let Some(result) = &extracted {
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
                    let layer = transaction.get_layer(layer_id).ok_or_else(|| CliError::Server {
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
                    transaction.insert_node_at(
                        layer_id,
                        "Memory",
                        properties,
                        actor,
                        Some(transaction.write_time()),
                    )?;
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
                &transaction,
                layer_id,
                &result.entities,
                &result.relations,
                &fact_cids,
                actor,
            )
            .map_err(|(_, reason)| CliError::Server { reason })?;

            // Anchor every fact (new and pre-existing) to this chunk: a fact already
            // asserted by another chunk gains a second live anchor here.
            let layer = transaction.get_layer(layer_id).ok_or_else(|| CliError::Server {
                reason: format!("layer missing from stack: {layer_id}"),
            })?;
            for fact_cid in &fact_cids {
                if elastane_engine::link_derived_from(layer, fact_cid, chunk_cid)? {
                    counts.derived_from_created += 1;
                } else {
                    counts.derived_from_existing += 1;
                }
            }

            new_anchors = fact_cids;
        }

        // Old − New: drop the anchors this chunk no longer produces. Only the edge
        // is removed; a fact left with no live anchor is an orphan-prune candidate
        // retired separately by `gc`, never here.
        let layer = transaction.get_layer(layer_id).ok_or_else(|| CliError::Server {
            reason: format!("layer missing from stack: {layer_id}"),
        })?;
        for stale in &old_anchors {
            if !new_anchors.contains(stale) && elastane_engine::unlink_derived_from(layer, stale, chunk_cid)? {
                counts.derived_from_removed += 1;
            }
        }

        transaction.finish()?;
    }

    Ok(counts)
}

/// Scan and enrich one layer in a single call — the inline-ingest convenience
/// path. With `only_chunks = Some(set)` only those chunks are processed; `None`
/// processes every eligible chunk. When `dry_run` is set the function counts
/// eligible chunks without calling `extraction` (so it may be `None`); a real run
/// requires `extraction` to be `Some`. The batch command drives `scan_layer_chunks`
/// and `enrich_chunks` directly so its run-bound caps gate the whole run.
pub(crate) fn enrich_layer(
    rt: &tokio::runtime::Runtime,
    stack: &mut elastane_engine::LayerStack,
    layer_id: &str,
    extraction: Option<&dyn ExtractionProvider>,
    only_chunks: Option<&HashSet<String>>,
    dry_run: bool,
    actor: &str,
) -> CliResult<LayerCounts> {
    let chunks = scan_layer_chunks(stack, layer_id, only_chunks)?;
    if dry_run {
        return Ok(LayerCounts {
            chunks_scanned: chunks.len() as u64,
            ..LayerCounts::default()
        });
    }
    let extraction = extraction.ok_or_else(|| CliError::Server {
        reason: "enrichment requires an extraction provider for a non-dry-run pass".to_string(),
    })?;
    enrich_chunks(rt, stack, layer_id, extraction, &chunks, actor)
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

    /// `(fact "Bob owns billing", entities Bob/Billing, relation owns)` — a
    /// different claim than `ownership_result`, for re-extraction diff tests.
    fn bob_result() -> ExtractionResult {
        ExtractionResult {
            facts: vec![Fact {
                text: "Bob owns billing".to_owned(),
            }],
            entities: vec![
                Entity {
                    name: "Bob".to_owned(),
                    entity_type: "person".to_owned(),
                },
                Entity {
                    name: "Billing".to_owned(),
                    entity_type: "service".to_owned(),
                },
            ],
            relations: vec![Relation {
                source: "Bob".to_owned(),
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
        let mut stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &mut stack,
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

        // Contract: the node writes reach the timeline under the pass's actor, copied from the outbox after the
        // commit. Nothing stays pending.
        let timeline = stack
            .existing_timeline()
            .unwrap()
            .expect("the pass created the timeline");
        let created: Vec<String> = timeline
            .query_actor(ENRICH_ACTOR, std::time::UNIX_EPOCH)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action == elastane_timeline::ChangeAction::Create)
            .map(|entry| entry.entity_id)
            .collect();
        assert_eq!(created.len(), 3, "the fact and its two entities: {created:?}");
        assert!(created.contains(&fact_cid));
        assert_eq!(elastane_engine::pending_outbox_count(layer).unwrap(), 0);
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
            let mut stack = build_stack(dir.path());
            enrich_layer(
                &rt,
                &mut stack,
                "alice",
                Some(&stub as &dyn ExtractionProvider),
                None,
                false,
                ENRICH_ACTOR,
            )
            .unwrap();
        }

        let mut stack = build_stack(dir.path());
        let second = enrich_layer(
            &rt,
            &mut stack,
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
        assert_eq!(second.derived_from_removed, 0, "unchanged text removes no anchor");

        let layer = stack.get_layer("alice").unwrap();
        assert_eq!(count_edge_type(layer, "DERIVED_FROM"), 1, "no duplicate anchor edge");
    }

    #[test]
    fn changed_text_de_anchors_the_stale_fact() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let chunk = "ingest:doc:specs:billing.md:owners";
        {
            let stack = build_stack(dir.path());
            insert_doc_node(stack.get_layer("alice").unwrap(), chunk, "Alice owns billing.");
        }

        let rt = runtime();

        // First pass: the chunk asserts the Alice claim.
        {
            let stub = StubExtraction::new(ownership_result());
            let mut stack = build_stack(dir.path());
            enrich_layer(
                &rt,
                &mut stack,
                "alice",
                Some(&stub as &dyn ExtractionProvider),
                None,
                false,
                ENRICH_ACTOR,
            )
            .unwrap();
        }

        // Second pass over the same chunk now extracts a different claim, so the
        // old anchor is stale.
        let mut stack = build_stack(dir.path());
        let stub = StubExtraction::new(bob_result());
        let counts = enrich_layer(
            &rt,
            &mut stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            None,
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.derived_from_created, 1, "the new claim is anchored");
        assert_eq!(counts.derived_from_removed, 1, "the old claim is de-anchored");

        let layer = stack.get_layer("alice").unwrap();
        let alice = serve::fact_canonical_id("alice", Some("semantic"), "Alice owns billing");
        let bob = serve::fact_canonical_id("alice", Some("semantic"), "Bob owns billing");

        // The chunk now anchors only the new fact.
        assert_eq!(
            elastane_engine::facts_derived_from(layer, chunk).unwrap(),
            vec![bob.clone()]
        );

        // The stale fact node survives the de-anchoring (retirement is the orphan
        // prune's job, not enrichment's) but has lost its only source chunk.
        assert!(node_exists(layer, &alice), "de-anchored fact node is left untouched");
        assert!(
            elastane_engine::source_chunks_of_fact(layer, &alice)
                .unwrap()
                .is_empty(),
            "the de-anchored fact is now an orphan-prune candidate"
        );
    }

    #[test]
    fn de_anchoring_one_chunk_preserves_other_sources() {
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

        // Both chunks assert the same Alice claim: one fact, two anchors.
        {
            let stub = StubExtraction::new(ownership_result());
            let mut stack = build_stack(dir.path());
            enrich_layer(
                &rt,
                &mut stack,
                "alice",
                Some(&stub as &dyn ExtractionProvider),
                None,
                false,
                ENRICH_ACTOR,
            )
            .unwrap();
        }

        // Re-enrich only chunk_a with a different claim. chunk_a's Alice anchor is
        // stale; chunk_b still asserts it.
        let mut stack = build_stack(dir.path());
        let stub = StubExtraction::new(bob_result());
        let mut only = HashSet::new();
        only.insert(chunk_a.to_owned());
        let counts = enrich_layer(
            &rt,
            &mut stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            Some(&only),
            false,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(counts.derived_from_removed, 1, "only chunk_a's anchor is dropped");

        let layer = stack.get_layer("alice").unwrap();
        let alice = serve::fact_canonical_id("alice", Some("semantic"), "Alice owns billing");
        // The surviving anchor from chunk_b keeps the fact off the orphan list.
        assert_eq!(
            elastane_engine::source_chunks_of_fact(layer, &alice).unwrap(),
            vec![chunk_b.to_owned()],
            "the still-asserting chunk keeps the fact anchored"
        );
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
        let mut stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &mut stack,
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
        let mut stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &mut stack,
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
    fn agent_written_page_sections_are_never_extracted_even_when_the_chunk_filter_names_them() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let doc_chunk = "ingest:doc:specs:a.md:owners";
        let wiki_chunk = "wiki:page:owners:owners";
        {
            let stack = build_stack(dir.path());
            let layer = stack.get_layer("alice").unwrap();
            insert_doc_node(layer, doc_chunk, "Alice owns billing.");
            insert_doc_node(layer, wiki_chunk, "Alice owns billing, says the wiki.");
        }
        let mut stack = build_stack(dir.path());

        // The scan filter is the one the inline ingest enrichment passes: it names the chunks that run wrote.
        let named: HashSet<String> = [doc_chunk, wiki_chunk].into_iter().map(str::to_owned).collect();
        let scanned: Vec<String> = scan_layer_chunks(&stack, "alice", Some(&named))
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(scanned, vec![doc_chunk.to_owned()]);
        let all: Vec<String> = scan_layer_chunks(&stack, "alice", None)
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(all, vec![doc_chunk.to_owned()]);

        // The pass itself never calls the provider for the page, so no fact is anchored to it.
        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let counts = enrich_layer(
            &rt,
            &mut stack,
            "alice",
            Some(&stub as &dyn ExtractionProvider),
            Some(&named),
            false,
            ENRICH_ACTOR,
        )
        .unwrap();
        assert_eq!(counts.chunks_scanned, 1);
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
        let layer = stack.get_layer("alice").unwrap();
        assert!(
            elastane_engine::facts_derived_from(layer, wiki_chunk)
                .unwrap()
                .is_empty()
        );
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
        let mut stack = build_stack(dir.path());
        let mut only = HashSet::new();
        only.insert(chunk_a.to_owned());
        let counts = enrich_layer(
            &rt,
            &mut stack,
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
        let mut stack = build_stack(dir.path());
        let counts = enrich_layer(
            &rt,
            &mut stack,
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

    // ── projection and run-bound caps ───────────────────────────────

    #[test]
    fn page_key_strips_section_anchor() {
        assert_eq!(
            page_key("ingest:doc:docs:guide.md:setup/configure-db"),
            "ingest:doc:docs:guide.md"
        );
        // Page-ID identity form keys on source_system + page_id.
        assert_eq!(
            page_key("ingest:doc:confluence:12345:setup"),
            "ingest:doc:confluence:12345"
        );
        // A source-provided section id may carry colons; only the anchor is dropped.
        assert_eq!(
            page_key("ingest:doc:docs:guide.md:block:abc"),
            "ingest:doc:docs:guide.md"
        );
        // The sub-chunk hash lives inside the anchor segment.
        assert_eq!(
            page_key("ingest:doc:docs:guide.md:big#deadbeef"),
            "ingest:doc:docs:guide.md"
        );
        // A repo-form or corpus-form first segment holds `/` and no colon, so the page key keeps its shape.
        assert_eq!(
            page_key("ingest:doc:@repo/github.com/org/web:docs/guide.md:setup/db:x"),
            "ingest:doc:@repo/github.com/org/web:docs/guide.md"
        );
        assert_eq!(
            page_key("ingest:doc:@corpus/wiki:a.md:intro#deadbeef"),
            "ingest:doc:@corpus/wiki:a.md"
        );
    }

    #[test]
    fn project_chunks_counts_distinct_pages_and_summed_tokens() {
        let chunks = vec![
            ("ingest:doc:docs:a.md:intro".to_owned(), "one two three".to_owned()),
            ("ingest:doc:docs:a.md:setup".to_owned(), "four five".to_owned()),
            ("ingest:doc:docs:b.md:intro".to_owned(), "six".to_owned()),
        ];
        let projection = project_chunks(&chunks);
        assert_eq!(projection.chunks, 3);
        assert_eq!(projection.pages, 2, "a.md and b.md are two pages");
        assert_eq!(projection.projected_tokens, 6, "3 + 2 + 1 whitespace words");
    }

    /// Two doc chunks on two pages, with bodies of 2 and 1 words (3 projected
    /// tokens), seeded into one layer.
    fn seed_two_page_layer(dir: &Path) {
        init_db(dir, "alice");
        let stack = build_stack(dir);
        let layer = stack.get_layer("alice").unwrap();
        insert_doc_node(layer, "ingest:doc:docs:a.md:intro", "alpha beta");
        insert_doc_node(layer, "ingest:doc:docs:b.md:intro", "gamma");
    }

    #[test]
    fn dry_run_projects_without_extracting() {
        let dir = tempfile::tempdir().unwrap();
        seed_two_page_layer(dir.path());

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let mut stack = build_stack(dir.path());
        let (projection, per_layer) = run_enrichment(
            &rt,
            &mut stack,
            &["alice".to_owned()],
            Some(&stub as &dyn ExtractionProvider),
            true,
            None,
            None,
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(projection.chunks, 2);
        assert_eq!(projection.pages, 2);
        assert_eq!(projection.projected_tokens, 3);
        assert!(per_layer.is_empty(), "dry run reports no per-layer work");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0, "dry run calls no provider");
    }

    #[test]
    fn max_pages_cap_stops_before_extraction() {
        let dir = tempfile::tempdir().unwrap();
        seed_two_page_layer(dir.path());

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let mut stack = build_stack(dir.path());
        let err = run_enrichment(
            &rt,
            &mut stack,
            &["alice".to_owned()],
            Some(&stub as &dyn ExtractionProvider),
            false,
            Some(1),
            None,
            ENRICH_ACTOR,
        )
        .unwrap_err();

        assert!(matches!(err, CliError::Validation { .. }));
        assert!(err.to_string().contains("--max-pages"), "got: {err}");
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            0,
            "the cap stops before any extraction"
        );
    }

    #[test]
    fn max_tokens_cap_stops_before_extraction() {
        let dir = tempfile::tempdir().unwrap();
        seed_two_page_layer(dir.path());

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let mut stack = build_stack(dir.path());
        // Projected tokens are 3; a cap of 2 must trip.
        let err = run_enrichment(
            &rt,
            &mut stack,
            &["alice".to_owned()],
            Some(&stub as &dyn ExtractionProvider),
            false,
            None,
            Some(2),
            ENRICH_ACTOR,
        )
        .unwrap_err();

        assert!(matches!(err, CliError::Validation { .. }));
        assert!(err.to_string().contains("--max-tokens"), "got: {err}");
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            0,
            "the cap stops before any extraction"
        );
    }

    #[test]
    fn under_caps_proceeds_and_enriches() {
        let dir = tempfile::tempdir().unwrap();
        seed_two_page_layer(dir.path());

        let rt = runtime();
        let stub = StubExtraction::new(ownership_result());
        let mut stack = build_stack(dir.path());
        let (projection, per_layer) = run_enrichment(
            &rt,
            &mut stack,
            &["alice".to_owned()],
            Some(&stub as &dyn ExtractionProvider),
            false,
            Some(5),
            Some(100),
            ENRICH_ACTOR,
        )
        .unwrap();

        assert_eq!(projection.pages, 2);
        assert_eq!(per_layer.len(), 1);
        assert_eq!(per_layer[0].1.chunks_scanned, 2);
        assert_eq!(stub.calls.load(Ordering::SeqCst), 2, "both chunks extracted");
    }
}
