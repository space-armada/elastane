//! In-process service composition for batch memory ingestion.
//!
//! Both the `/memory/add-batch` HTTP handler and the local `ingest-docs` path
//! ingest document chunks the same way: secret-scan each item, conditionally
//! embed, then upsert with `IngestionRun` provenance. That cross-cutting
//! composition lives here as transport-free service functions so the two entry
//! points cannot diverge on identity, upsert, secret scanning, or provenance;
//! the HTTP handler is a thin adapter over these. The one thing that
//! legitimately differs — the acting operator (an authenticated user versus the
//! local OS user/hostname) — is supplied by the caller as an explicit
//! [`OperatorIdentity`]. Embedding stays mode-dependent: the caller passes a
//! provider when one is available and `None` otherwise.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use elastane_core::{AllowlistRecord, LayerId, OperatorIdentity, OperatorIdentitySource};
use elastane_engine::{LayerStack, UpsertOutcome};
use elastane_inference::{EmbedKind, EmbeddingProvider};
use elastane_protocol::{
    IngestionRunException, IngestionRunMeta, IngestionRunReport, MemoryAddRejection, MemoryAddRequest,
    MemoryAddResponse,
};
use elastane_secret_scanner::SecretScanPolicy;
use grafeo_common::types::PropertyKey;

use crate::secret_scan::DocumentScanOutcome;

/// Error from the shared ingestion service. Callers map this onto their own
/// transport: the HTTP handler onto `(StatusCode, String)` via the existing
/// engine-error → status mapping, the CLI onto `CliError`. Engine and core
/// errors are preserved as-is so the handler keeps its precise status codes
/// (e.g. a missing layer stays `404`); everything authored here is a plain
/// internal-class message.
#[derive(Debug)]
pub(crate) enum IngestError {
    Engine(elastane_engine::Error),
    Message(String),
}

impl From<elastane_engine::Error> for IngestError {
    fn from(error: elastane_engine::Error) -> Self {
        IngestError::Engine(error)
    }
}

impl From<elastane_core::Error> for IngestError {
    fn from(error: elastane_core::Error) -> Self {
        IngestError::Engine(elastane_engine::Error::Core(error))
    }
}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IngestError::Engine(e) => write!(f, "{e}"),
            IngestError::Message(m) => write!(f, "{m}"),
        }
    }
}

/// Scanned, redacted, and (optionally) embedded items ready to persist.
///
/// Produced by [`prepare_batch`] without holding the database lock and consumed
/// by [`persist_batch`] under the lock. `outcomes` is index-aligned with
/// `items`; `embeddings_by_index` is keyed by item position and only populated
/// for non-rejected items when a provider was supplied.
pub(crate) struct PreparedBatch {
    pub items: Vec<MemoryAddRequest>,
    pub outcomes: Vec<DocumentScanOutcome>,
    pub embeddings_by_index: HashMap<usize, Vec<f32>>,
}

/// Step one (no database lock): scan each item against the active policy, redact
/// in place, and pre-embed the non-rejected items.
///
/// The embedding provider sees post-redaction content, and rejected items never
/// cross the provider trust boundary. Embedding is skipped in dry-run (the
/// prediction is independent of embedding values) and when no provider is
/// supplied (local mode).
pub(crate) async fn prepare_batch(
    items: Vec<MemoryAddRequest>,
    allowlist_records: &[AllowlistRecord],
    policy: SecretScanPolicy,
    context_chars: usize,
    default_layer_id: &LayerId,
    embedding_provider: Option<&Arc<dyn EmbeddingProvider>>,
    dry_run: bool,
) -> Result<PreparedBatch, IngestError> {
    // Per-item document scan: classifies each item against the active policy
    // before the pre-embed batch call. Under `reject`, only the offending item
    // ends up rejected — other items proceed, preserving the partial-success
    // contract on `MemoryAddBatchResponse.results[]`.
    //
    // The document label embedded in each rejection prefers any `source_file` /
    // `canonical_id` metadata the caller supplied (the doc/commit ingest CLI
    // sets these), and falls back to `item[N]` when neither is present.
    let mut request_items = items;
    let mut item_outcomes: Vec<DocumentScanOutcome> = Vec::with_capacity(request_items.len());
    for (i, item) in request_items.iter().enumerate() {
        let item_layer = item.layer_id.as_ref().unwrap_or(default_layer_id);
        let item_allowlist = crate::secret_scan::build_scan_allowlist(allowlist_records, Some(item_layer), None)
            .map_err(IngestError::Message)?;
        let hits = crate::secret_scan::scan_document_text(&item.content, item_allowlist)
            .await
            .map_err(IngestError::Message)?;
        let label_from_meta = crate::serve::memory_add_document_label(item);
        // The fallback in `memory_add_document_label` is a generic placeholder;
        // for batch items a per-item index is more useful, so prefer it when
        // the metadata-derived label is the generic placeholder.
        let document_label = if label_from_meta == "<memory_add request>" {
            format!("item[{i}]")
        } else {
            label_from_meta
        };
        item_outcomes.push(crate::secret_scan::enforce_document_scan(
            &item.content,
            hits,
            policy,
            &document_label,
            context_chars,
        ));
    }
    // Apply redaction in place so the (possibly redacted) content is what gets
    // embedded and persisted.
    for (i, outcome) in item_outcomes.iter_mut().enumerate() {
        if let DocumentScanOutcome::Redact { redacted_text, .. } = outcome {
            request_items[i].content = std::mem::take(redacted_text);
        }
    }

    // Pre-embed only the non-rejected items. The embedding provider sees the
    // post-redaction content, and rejected items never cross the provider trust
    // boundary at all. Skipped in dry-run because the prediction is independent
    // of embedding values (they're in non_diffable), so a provider call would
    // burn quota and produce no signal the caller can observe.
    let embed_targets: Vec<(usize, &str)> = request_items
        .iter()
        .enumerate()
        .zip(item_outcomes.iter())
        .filter_map(|((i, item), outcome)| match outcome {
            DocumentScanOutcome::Reject { .. } => None,
            _ => Some((i, item.content.as_str())),
        })
        .collect();
    let embed_inputs: Vec<&str> = embed_targets.iter().map(|(_, t)| *t).collect();
    let embedded: Vec<Vec<f32>> = if dry_run {
        Vec::new()
    } else if let Some(provider) = embedding_provider {
        provider
            .embed(&embed_inputs, EmbedKind::Document, None)
            .await
            .map_err(|e| IngestError::Message(format!("batch embedding failed: {e}")))?
    } else {
        Vec::new()
    };
    // Map embedding back to the original request index so the persist loop can
    // grab the right vector by item position.
    let mut embeddings_by_index: HashMap<usize, Vec<f32>> = HashMap::new();
    for ((orig_index, _), emb) in embed_targets.iter().zip(embedded) {
        embeddings_by_index.insert(*orig_index, emb);
    }

    Ok(PreparedBatch {
        items: request_items,
        outcomes: item_outcomes,
        embeddings_by_index,
    })
}

/// Convert a `serde_json::Value` (the wire shape carried by
/// [`MemoryAddRequest::metadata`]) into its natural `grafeo::Value`.
///
/// This is the single coercion choke point both ingestion paths share: the
/// local `ingest-docs` path and the remote `/memory/add-batch` handler both
/// funnel metadata through [`persist_batch`], so converting here keeps locally-
/// and remotely-ingested documents byte-identical instead of the remote path
/// silently dropping every non-string value.
///
/// The mapping is version-stable: JSON null/bool/string map directly; a JSON
/// number is `Int64` when it fits an `i64` and `Float64` otherwise (a `u64`
/// above `i64::MAX` widens to `Float64`, accepting the documented precision
/// loss); arrays become `List` and objects become `Map`, both recursively.
fn json_to_grafeo(value: serde_json::Value) -> grafeo::Value {
    match value {
        serde_json::Value::Null => grafeo::Value::Null,
        serde_json::Value::Bool(b) => grafeo::Value::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                grafeo::Value::Int64(i)
            } else {
                // A u64 above i64::MAX, or any non-integral number: f64 is the
                // widest target the coercion contract commits to. `as_f64`
                // yields `Some` for every finite JSON number.
                grafeo::Value::Float64(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => grafeo::Value::String(s.into()),
        serde_json::Value::Array(items) => grafeo::Value::List(items.into_iter().map(json_to_grafeo).collect()),
        serde_json::Value::Object(map) => {
            let converted: std::collections::BTreeMap<PropertyKey, grafeo::Value> = map
                .into_iter()
                .map(|(k, v)| (PropertyKey::from(k), json_to_grafeo(v)))
                .collect();
            grafeo::Value::Map(Arc::new(converted))
        }
    }
}

/// Step two (database lock held by caller, `stack` already built with its
/// timeline): persist each prepared item.
///
/// Per item: reject (no write), or build properties, preserve `created_at`,
/// `upsert_node`, touch `last_ingested_at` on a no-op upsert, and — when
/// invocation provenance is attached — ensure the layer-local `IngestionRun`
/// node exists and link the Memory to it with a `PRODUCED_BY` edge. The caller
/// owns layer resolution, write authorization, and the manager lock.
#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_batch(
    stack: &mut LayerStack,
    prepared: PreparedBatch,
    default_layer_id: &LayerId,
    ingestion_run: Option<&IngestionRunMeta>,
    operator: Option<&OperatorIdentity>,
    // Server-derived audit actor for every timeline entry this batch writes. The
    // per-item `actor` on the wire is never trusted for attribution.
    actor: &str,
    embedding_config_id: Option<i64>,
    policy: SecretScanPolicy,
    dry_run: bool,
    now_ms: i64,
    // Invoked once per committed write (real run, not rejected) with the target
    // layer, canonical id, and upsert outcome. Lets the caller fire follow-on
    // work such as automatic consensus materialization without coupling this
    // module to it. Not called for dry runs or rejected items.
    on_committed_write: &mut dyn FnMut(&LayerId, &str, UpsertOutcome),
) -> Result<Vec<MemoryAddResponse>, IngestError> {
    let PreparedBatch {
        items: request_items,
        outcomes: item_outcomes,
        embeddings_by_index,
    } = prepared;

    let mut results = Vec::with_capacity(request_items.len());
    // Tracks layers in which the IngestionRun node has already been considered
    // (created or confirmed pre-existing) within this batch, so subsequent items
    // targeting the same layer skip the existence lookup.
    let mut runs_created: HashSet<LayerId> = HashSet::new();
    // Per-layer outcome report accumulated across this batch's items, persisted
    // onto each layer's IngestionRun node after the loop. Only built when a real
    // write carries invocation provenance — a dry run writes nothing, and a batch
    // with no `ingestion_run` block has no run node to report on.
    let record_report = !dry_run && ingestion_run.is_some();
    let mut layer_reports: HashMap<LayerId, IngestionRunReport> = HashMap::new();
    // A representative actor per layer, captured so the report can create the run
    // node after the loop even for a layer whose every item was rejected (and so
    // never reached the per-item lazy-create path below).
    let mut layer_actors: HashMap<LayerId, String> = HashMap::new();
    for (i, (item, outcome)) in request_items.into_iter().zip(item_outcomes).enumerate() {
        let layer_id = item.layer_id.clone().unwrap_or_else(|| default_layer_id.clone());

        // Reject path: don't persist the item, but record a per-item rejection
        // so the rest of the batch's partial-success contract holds. Matched
        // bytes never appear in the response — the `context` field is the elided
        // window with `[...]` in place of the matched span.
        if let DocumentScanOutcome::Reject { details } = &outcome {
            if record_report {
                layer_actors
                    .entry(layer_id.clone())
                    .or_insert_with(|| actor.to_string());
                layer_reports
                    .entry(layer_id.clone())
                    .or_default()
                    .push_exception(IngestionRunException {
                        kind: "secret_rejected".to_owned(),
                        source: Some(details.document.clone()),
                        rule_id: Some(details.rule_id.clone()),
                        offset: Some(details.offset),
                        context: Some(details.context.clone()),
                        remediation: Some(details.remediation.to_owned()),
                    });
            }
            results.push(MemoryAddResponse {
                canonical_id: String::new(),
                layer_id: layer_id.clone(),
                extracted_facts: None,
                upsert_outcome: None,
                rejection: Some(MemoryAddRejection {
                    rule_id: details.rule_id.clone(),
                    item_index: Some(i),
                    action: "rejected".to_owned(),
                    offset: Some(details.offset),
                    context: Some(details.context.clone()),
                    remediation: Some(details.remediation.to_owned()),
                }),
            });
            continue;
        }

        // Build the persistable scan-property pair for this item from the
        // doc-level outcome. Empty when no hits or under reject (handled above).
        let doc_persisted_hits = crate::secret_scan::document_outcome_hits(&outcome);
        let scan_property_pair = crate::secret_scan::persisted_scan_properties(&doc_persisted_hits, policy);

        let mut canonical_id = uuid::Uuid::new_v4().to_string();

        let mut properties: HashMap<String, grafeo::Value> = HashMap::new();
        properties.insert(
            "canonical_id".to_owned(),
            grafeo::Value::String(canonical_id.clone().into()),
        );
        properties.insert("body".to_owned(), grafeo::Value::String(item.content.into()));
        if let Some(ref mt) = item.memory_type {
            properties.insert("memory_type".to_owned(), grafeo::Value::String(mt.clone().into()));
        }
        if let Some(metadata) = item.metadata {
            for (k, v) in metadata {
                properties.insert(k, json_to_grafeo(v));
            }
        }
        if let Some(vec) = embeddings_by_index.get(&i) {
            properties.insert("embedding".to_owned(), grafeo::Value::from(vec.as_slice()));
        }
        if let Some(config_id) = embedding_config_id {
            properties.insert("embedding_config_id".to_owned(), grafeo::Value::Int64(config_id));
        }
        // Scanner-authored properties land after the metadata loop so any
        // caller-supplied `secret_scan_*` keys are overwritten by the
        // authoritative scanner write.
        if let Some((action, ref hits_json)) = scan_property_pair {
            properties.insert(
                crate::secret_scan::SECRET_SCAN_ACTION_PROPERTY.to_owned(),
                grafeo::Value::String(action.to_owned().into()),
            );
            properties.insert(
                crate::secret_scan::SECRET_SCAN_HITS_PROPERTY.to_owned(),
                grafeo::Value::String(hits_json.clone().into()),
            );
        }

        // Re-read the canonical_id from properties because metadata may have
        // overridden the UUID with a client-supplied value.
        if let Some(grafeo::Value::String(s)) = properties.get("canonical_id") {
            canonical_id = s.to_string();
        }

        // Dry-run against a would-be-created layer: the layer has no contents
        // yet, so every item is a new insert. Predict without touching the stack
        // (the absent layer is not present in it).
        if dry_run && stack.get_layer(layer_id.as_str()).is_none() {
            results.push(MemoryAddResponse {
                canonical_id,
                layer_id,
                extracted_facts: None,
                upsert_outcome: Some(UpsertOutcome::Created),
                rejection: None,
            });
            continue;
        }

        let layer_ref = stack
            .get_layer(layer_id.as_str())
            .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;

        let preserved_created_at: Option<i64> =
            layer_ref
                .export_subgraph(&canonical_id)
                .ok()
                .and_then(|sg| match sg.properties.get("created_at") {
                    Some(grafeo::Value::Int64(ts)) => Some(*ts),
                    _ => None,
                });
        let created_at = preserved_created_at.unwrap_or(now_ms);
        properties.insert("created_at".to_owned(), grafeo::Value::Int64(created_at));
        properties.insert("last_ingested_at".to_owned(), grafeo::Value::Int64(now_ms));

        if dry_run {
            let (returned_cid, outcome) =
                stack.predict_upsert_outcome(layer_id.as_str(), &properties, &["embedding", "last_ingested_at"])?;

            results.push(MemoryAddResponse {
                canonical_id: returned_cid,
                layer_id,
                extracted_facts: None,
                upsert_outcome: Some(outcome),
                rejection: None,
            });
            continue;
        }

        let (returned_cid, outcome) = stack.upsert_node(
            layer_id.as_str(),
            "Memory",
            properties,
            &["embedding", "last_ingested_at"],
            actor,
        )?;

        // The primitive returns Unchanged without writing, so the bumped
        // last_ingested_at value never reaches storage. Touch the property
        // directly to satisfy the freshness contract.
        if matches!(outcome, UpsertOutcome::Unchanged) {
            let touch_layer = stack
                .get_layer(layer_id.as_str())
                .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), grafeo::Value::String(returned_cid.clone().into()));
            params.insert("now".to_owned(), grafeo::Value::Int64(now_ms));
            touch_layer
                .execute_query_with_params("MATCH (n {canonical_id: $cid}) SET n.last_ingested_at = $now", params)?;
        }

        // Tally this item's upsert outcome into the layer's run report.
        if record_report {
            layer_actors
                .entry(layer_id.clone())
                .or_insert_with(|| actor.to_string());
            let report = layer_reports.entry(layer_id.clone()).or_default();
            match outcome {
                UpsertOutcome::Created => report.created += 1,
                UpsertOutcome::Updated => report.updated += 1,
                UpsertOutcome::Unchanged => report.unchanged += 1,
            }
        }

        // Attach invocation provenance: ensure the layer-local IngestionRun node
        // exists and link the just-written Memory to it. The PRODUCED_BY edge is
        // written for every item — including no-op upserts — because the
        // question this models is "what did the run touch", not "what did it
        // change".
        if let (Some(meta), Some(op)) = (ingestion_run, operator) {
            let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);
            if !runs_created.contains(&layer_id) {
                let run_layer = stack
                    .get_layer(layer_id.as_str())
                    .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
                if run_layer.node_by_canonical_id(&run_cid)?.is_none() {
                    let run_props = build_ingestion_run_properties(meta, op, &layer_id, now_ms)?;
                    stack.insert_node(layer_id.as_str(), "IngestionRun", run_props, actor)?;
                }
                runs_created.insert(layer_id.clone());
            }

            // Bypass `stack.insert_edge` deliberately: it records a node-Update
            // timeline entry on the source Memory for every edge, which would add
            // one Update entry per item (including no-op upserts) just for edge
            // attachment and undo the timeline-collapse. The provenance signal
            // lives on the IngestionRun node and its outgoing structure; it
            // should not pollute Memory-node history.
            let edge_layer = stack
                .get_layer(layer_id.as_str())
                .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
            edge_layer.insert_edge(&returned_cid, &run_cid, "PRODUCED_BY", HashMap::new())?;
        }

        on_committed_write(&layer_id, &returned_cid, outcome);

        results.push(MemoryAddResponse {
            canonical_id: returned_cid,
            layer_id,
            extracted_facts: None,
            upsert_outcome: None,
            rejection: None,
        });
    }

    // Persist the accumulated report onto each layer's IngestionRun node. The
    // report accumulates across the multiple add-batch sub-batches of one run, so
    // the existing report (written by an earlier sub-batch) is read back and this
    // batch's tallies merged into it before the write. A layer whose every item
    // was rejected never created its run node in the loop above; create it here so
    // the rejection report has a home.
    if let (Some(meta), Some(op)) = (ingestion_run, operator) {
        for (layer_id, batch_report) in layer_reports {
            let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);
            let run_layer = stack
                .get_layer(layer_id.as_str())
                .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;

            if run_layer.node_by_canonical_id(&run_cid)?.is_none() {
                let actor = layer_actors
                    .get(&layer_id)
                    .map(String::as_str)
                    .unwrap_or(op.identity.as_str());
                let run_props = build_ingestion_run_properties(meta, op, &layer_id, now_ms)?;
                stack.insert_node(layer_id.as_str(), "IngestionRun", run_props, actor)?;
            }

            let run_layer = stack
                .get_layer(layer_id.as_str())
                .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
            let mut report = match run_layer.export_subgraph(&run_cid)?.properties.get("report") {
                Some(grafeo::Value::String(existing)) => serde_json::from_str(existing)
                    .map_err(|e| IngestError::Message(format!("corrupt ingestion-run report on {run_cid}: {e}")))?,
                _ => IngestionRunReport::default(),
            };
            report.merge(batch_report);

            let report_json = serde_json::to_string(&report)
                .map_err(|e| IngestError::Message(format!("failed to encode ingestion-run report: {e}")))?;
            let mut params = HashMap::new();
            params.insert("cid".to_owned(), grafeo::Value::String(run_cid.clone().into()));
            params.insert("report".to_owned(), grafeo::Value::String(report_json.into()));
            run_layer.execute_query_with_params("MATCH (n {canonical_id: $cid}) SET n.report = $report", params)?;
        }
    }

    Ok(results)
}

/// Deterministic canonical_id for an `IngestionRun` node, scoped to one layer.
///
/// Mirrors the `ingest:doc:` / `ingest:commit:` prefix scheme so the run nodes
/// sit alongside the rest of the ingestion-derived graph.
fn ingestion_run_canonical_id(run_uuid: &str, layer_id: &LayerId) -> String {
    format!("ingest:run:{}:{}", run_uuid, layer_id.as_str())
}

/// Builds the property map for an `IngestionRun` node.
///
/// `argv` is JSON-encoded into a single string property because the codebase's
/// `grafeo::Value` usage is restricted to scalars (`String`, `Int64`) plus the
/// embedding-vector form; encoding into JSON keeps the values machine-readable
/// without inventing a new representation.
fn build_ingestion_run_properties(
    meta: &IngestionRunMeta,
    operator: &OperatorIdentity,
    layer_id: &LayerId,
    started_at_ms: i64,
) -> Result<HashMap<String, grafeo::Value>, IngestError> {
    let mut props: HashMap<String, grafeo::Value> = HashMap::new();
    props.insert(
        "canonical_id".to_owned(),
        grafeo::Value::String(ingestion_run_canonical_id(&meta.run_uuid, layer_id).into()),
    );
    props.insert(
        "run_uuid".to_owned(),
        grafeo::Value::String(meta.run_uuid.clone().into()),
    );
    let argv_json = serde_json::to_string(&meta.argv)
        .map_err(|e| IngestError::Message(format!("failed to encode ingestion_run.argv: {e}")))?;
    props.insert("argv".to_owned(), grafeo::Value::String(argv_json.into()));
    if let Some(ref rev) = meta.source_repo_revision {
        props.insert(
            "source_repo_revision".to_owned(),
            grafeo::Value::String(rev.clone().into()),
        );
    }
    props.insert(
        "operator_identity".to_owned(),
        grafeo::Value::String(operator.identity.clone().into()),
    );
    if let Some(ref host) = operator.hostname {
        props.insert(
            "operator_hostname".to_owned(),
            grafeo::Value::String(host.clone().into()),
        );
    }
    let source = match operator.source {
        OperatorIdentitySource::Authenticated => "authenticated",
        OperatorIdentitySource::LocalOs => "local_os",
    };
    props.insert(
        "operator_identity_source".to_owned(),
        grafeo::Value::String(source.to_owned().into()),
    );
    props.insert("started_at".to_owned(), grafeo::Value::Int64(started_at_ms));
    Ok(props)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::path::Path;

    use elastane_core::{TierHierarchy, TierName};
    use elastane_engine::DatabaseManager;
    use elastane_timeline::Timeline;

    const LAYER: &str = "alice";
    const RUN_UUID: &str = "00000000-0000-0000-0000-000000000001";

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("user").unwrap()]).unwrap()
    }

    fn open_manager(dir: &Path) -> DatabaseManager {
        DatabaseManager::open_with_registry(dir, hierarchy()).unwrap()
    }

    fn create_layer(dir: &Path) -> LayerId {
        let mut manager = open_manager(dir);
        let id = LayerId::new(LAYER).unwrap();
        manager
            .create_layer(&id, LAYER, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
        id
    }

    fn build_stack(manager: &mut DatabaseManager) -> LayerStack {
        let timeline = Arc::new(Timeline::from_db(manager.open_timeline().unwrap()).unwrap());
        let mut stack = manager.build_layer_stack().unwrap();
        stack.set_timeline(timeline);
        stack
    }

    fn doc_item(canonical_id: &str, body: &str) -> MemoryAddRequest {
        let mut metadata = HashMap::new();
        metadata.insert(
            "canonical_id".to_string(),
            serde_json::Value::String(canonical_id.to_string()),
        );
        MemoryAddRequest {
            content: body.to_string(),
            layer_id: None,
            actor: "ingest-docs".to_string(),
            memory_type: Some("semantic".to_string()),
            metadata: Some(metadata),
            infer: Some(false),
            decree_strength: None,
        }
    }

    fn run_meta() -> IngestionRunMeta {
        IngestionRunMeta {
            run_uuid: RUN_UUID.to_string(),
            source_repo_revision: None,
            argv: vec!["ingest-docs".to_string()],
        }
    }

    fn local_operator() -> OperatorIdentity {
        OperatorIdentity {
            identity: "tester".to_string(),
            hostname: Some("workstation".to_string()),
            source: OperatorIdentitySource::LocalOs,
        }
    }

    /// Scan (no provider, default policy) the given items into a `PreparedBatch`,
    /// the same way the local path does.
    fn prepare(items: Vec<MemoryAddRequest>, layer: &LayerId) -> PreparedBatch {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(prepare_batch(
            items,
            &[],
            SecretScanPolicy::default(),
            64,
            layer,
            None,
            false,
        ))
        .unwrap()
    }

    fn persist(
        dir: &Path,
        layer: &LayerId,
        items: Vec<MemoryAddRequest>,
        meta: &IngestionRunMeta,
        operator: &OperatorIdentity,
        dry_run: bool,
        now_ms: i64,
    ) -> Vec<MemoryAddResponse> {
        let mut manager = open_manager(dir);
        let mut stack = build_stack(&mut manager);
        let prepared = prepare(items, layer);
        persist_batch(
            &mut stack,
            prepared,
            layer,
            Some(meta),
            Some(operator),
            &operator.identity,
            None,
            SecretScanPolicy::default(),
            dry_run,
            now_ms,
            &mut |_, _, _| {},
        )
        .unwrap_or_else(|e| panic!("persist_batch failed: {e}"))
    }

    fn live_ids(dir: &Path) -> Vec<String> {
        let manager = open_manager(dir);
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        layer.list_canonical_ids().unwrap()
    }

    // The local path must upsert (not insert-or-error), so a second ingest of the
    // same chunk updates in place and never duplicates or fails — the divergence
    // from the server path that this service removes.
    #[test]
    fn local_path_upserts_without_duplicating() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:docs:guide.md:intro";
        let meta = run_meta();
        let operator = local_operator();

        let first = persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        assert_eq!(first.len(), 1);
        assert!(first[0].rejection.is_none());
        assert_eq!(live_ids(dir.path()).iter().filter(|c| c.as_str() == cid).count(), 1);

        // Re-ingest the identical chunk: must succeed and not duplicate.
        let second = persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            false,
            2_000_000,
        );
        assert!(second[0].rejection.is_none());
        assert_eq!(live_ids(dir.path()).iter().filter(|c| c.as_str() == cid).count(), 1);

        // A dry-run over the same content now predicts Unchanged, confirming the
        // single node was upserted in place.
        let dry = persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            true,
            3_000_000,
        );
        assert_eq!(dry[0].upsert_outcome, Some(UpsertOutcome::Unchanged));
    }

    // Local ingestion records the same `IngestionRun` provenance the server does,
    // carrying the OS-resolved operator and a `PRODUCED_BY` edge from the chunk,
    // and the run node is created once regardless of how many chunks it touched.
    #[test]
    fn local_path_records_ingestion_run_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);

        let cid_a = "ingest:doc:docs:guide.md:intro";
        let cid_b = "ingest:doc:docs:guide.md:setup";
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid_a, "intro body"), doc_item(cid_b, "setup body")],
            &meta,
            &operator,
            false,
            1_000_000,
        );

        let manager = open_manager(dir.path());
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();

        // Exactly one run node, with the local-OS operator recorded.
        let run_subgraph = layer.export_subgraph(&run_cid).unwrap();
        assert_eq!(
            run_subgraph.properties.get("operator_identity_source"),
            Some(&grafeo::Value::String("local_os".into()))
        );
        assert_eq!(
            run_subgraph.properties.get("operator_identity"),
            Some(&grafeo::Value::String("tester".into()))
        );
        assert_eq!(
            layer
                .list_canonical_ids()
                .unwrap()
                .iter()
                .filter(|c| c.as_str() == run_cid)
                .count(),
            1
        );

        // Each chunk links to the run via a PRODUCED_BY edge.
        for cid in [cid_a, cid_b] {
            let sg = layer.export_subgraph(cid).unwrap();
            assert!(
                sg.edges
                    .iter()
                    .any(|e| e.edge_type == "PRODUCED_BY" && e.target_canonical_id == run_cid),
                "chunk {cid} should link to the ingestion run"
            );
        }
    }

    // ── ingestion-run report ────────────────────────────────────────

    /// Content carrying a synthetic AWS key that the scanner rejects under the
    /// default policy. Mirrors the assignment shape the secret-scan tests use.
    fn bad_doc_item(canonical_id: &str) -> MemoryAddRequest {
        doc_item(canonical_id, "config: aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"")
    }

    /// Read the persisted report off a run node, or `None` when the node (or its
    /// report property) does not exist.
    fn read_run_report(dir: &Path, run_cid: &str) -> Option<IngestionRunReport> {
        let manager = open_manager(dir);
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        let subgraph = layer.export_subgraph(run_cid).ok()?;
        match subgraph.properties.get("report") {
            Some(grafeo::Value::String(json)) => Some(serde_json::from_str(json).unwrap()),
            _ => None,
        }
    }

    // The report tallies each upsert outcome and accumulates across the multiple
    // sub-batches of one run (each `persist` here reopens the database, modeling a
    // separate add-batch call reusing the same run_uuid).
    #[test]
    fn report_tallies_created_updated_and_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);
        let cid = "ingest:doc:docs:guide.md:intro";

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        let report = read_run_report(dir.path(), &run_cid).expect("report written");
        assert_eq!((report.created, report.updated, report.unchanged), (1, 0, 0));

        // Identical content in a later sub-batch is a no-op: unchanged, cumulative.
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            false,
            2_000_000,
        );
        let report = read_run_report(dir.path(), &run_cid).unwrap();
        assert_eq!((report.created, report.updated, report.unchanged), (1, 0, 1));

        // Changed content updates in place: updated, cumulative.
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body v2")],
            &meta,
            &operator,
            false,
            3_000_000,
        );
        let report = read_run_report(dir.path(), &run_cid).unwrap();
        assert_eq!((report.created, report.updated, report.unchanged), (1, 1, 1));
        assert_eq!(report.total_exceptions, 0);
    }

    // A secret-rejected item is recorded as a bounded exception alongside the
    // counts, and the matched bytes never appear in the persisted report.
    #[test]
    fn report_captures_secret_rejection_without_leaking_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);

        let results = persist(
            dir.path(),
            &layer_id,
            vec![
                doc_item("ingest:doc:clean", "a perfectly clean body"),
                bad_doc_item("ingest:doc:secret"),
            ],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        assert!(results[0].rejection.is_none(), "clean item persists");
        assert!(results[1].rejection.is_some(), "secret item rejected");

        let report = read_run_report(dir.path(), &run_cid).unwrap();
        assert_eq!(report.created, 1);
        assert_eq!(report.total_exceptions, 1);
        assert_eq!(report.exceptions.len(), 1);
        let exc = &report.exceptions[0];
        assert_eq!(exc.kind, "secret_rejected");
        assert!(exc.rule_id.is_some(), "exception names the rule that fired");
        assert!(exc.offset.is_some());
        assert!(exc.source.is_some());
        let context = exc.context.as_deref().expect("elided context present");
        assert!(context.contains("[...]"), "context is elided: {context}");
        assert!(
            !context.contains("AKIAIOSFODNN7EXAMPLE"),
            "context leaked matched bytes: {context}"
        );
    }

    // A batch whose every item is rejected creates no Memory node, but the run
    // node — and its rejection report — must still be written, otherwise the
    // rejection would vanish.
    #[test]
    fn report_written_even_when_every_item_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);

        let results = persist(
            dir.path(),
            &layer_id,
            vec![bad_doc_item("ingest:doc:secret")],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        assert!(results[0].rejection.is_some());

        let report = read_run_report(dir.path(), &run_cid).expect("run node + report exist for all-rejected batch");
        assert_eq!((report.created, report.updated, report.unchanged), (0, 0, 0));
        assert_eq!(report.total_exceptions, 1);
    }

    // A dry run predicts outcomes without writing, so it must not persist a run
    // node or a report.
    #[test]
    fn dry_run_writes_no_report() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item("ingest:doc:intro", "intro body")],
            &meta,
            &operator,
            true,
            1_000_000,
        );
        assert!(
            read_run_report(dir.path(), &run_cid).is_none(),
            "dry run persists no report"
        );
    }

    // ── json_to_grafeo coercion ─────────────────────────────────────

    #[test]
    fn json_to_grafeo_maps_scalars() {
        assert_eq!(json_to_grafeo(serde_json::Value::Null), grafeo::Value::Null);
        assert_eq!(json_to_grafeo(serde_json::json!(true)), grafeo::Value::Bool(true));
        assert_eq!(
            json_to_grafeo(serde_json::json!("hi")),
            grafeo::Value::String("hi".into())
        );
    }

    #[test]
    fn json_to_grafeo_splits_integers_and_floats() {
        // An integral number fits i64 and stays Int64; a fractional one is Float64.
        assert_eq!(json_to_grafeo(serde_json::json!(42)), grafeo::Value::Int64(42));
        assert_eq!(json_to_grafeo(serde_json::json!(-7)), grafeo::Value::Int64(-7));
        assert_eq!(json_to_grafeo(serde_json::json!(1.5)), grafeo::Value::Float64(1.5));
    }

    #[test]
    fn json_to_grafeo_widens_oversized_unsigned_to_float() {
        // A u64 above i64::MAX cannot be Int64; the contract widens it to Float64.
        let big = serde_json::json!(u64::MAX);
        match json_to_grafeo(big) {
            grafeo::Value::Float64(_) => {}
            other => panic!("expected Float64 for oversized unsigned, got {other:?}"),
        }
    }

    #[test]
    fn json_to_grafeo_maps_arrays_to_lists() {
        let list = json_to_grafeo(serde_json::json!(["a", "b"]));
        assert_eq!(
            list,
            grafeo::Value::List(vec![grafeo::Value::String("a".into()), grafeo::Value::String("b".into())].into())
        );
    }

    #[test]
    fn json_to_grafeo_recurses_into_nested_arrays_and_objects() {
        let nested = json_to_grafeo(serde_json::json!({"tags": ["x", 1], "count": 3}));
        let grafeo::Value::Map(map) = nested else {
            panic!("expected Map for JSON object");
        };
        assert_eq!(map.get(&PropertyKey::from("count")), Some(&grafeo::Value::Int64(3)));
        assert_eq!(
            map.get(&PropertyKey::from("tags")),
            Some(&grafeo::Value::List(
                vec![grafeo::Value::String("x".into()), grafeo::Value::Int64(1)].into()
            ))
        );
    }
}
