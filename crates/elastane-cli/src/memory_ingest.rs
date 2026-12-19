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

use elastane_core::{
    AllowlistRecord, COORDINATE_KEYS, INGESTION_STAMP_KEYS, LayerId, OperatorIdentity, OperatorIdentitySource,
};
use elastane_engine::{LayerStack, UpsertOutcome};
use elastane_inference::{EmbedKind, EmbeddingProvider};
use elastane_protocol::{
    IngestionRunException, IngestionRunMeta, IngestionRunReport, MemoryAddRejection, MemoryAddRequest,
    MemoryAddResponse,
};
use elastane_secret_scanner::SecretScanPolicy;

use crate::memory_write::{
    BatchItemPlan, MemoryDraft, MetadataScan, compose_properties, plan_batch_item, scan_caller_metadata,
};
use crate::secret_scan::{DocumentScanOutcome, PersistedScanHit};

/// Error from the shared ingestion service. Callers map this onto their own
/// transport: the HTTP handler onto `(StatusCode, String)` via the existing
/// engine-error → status mapping, the CLI onto `CliError`. Engine and core
/// errors are preserved as-is so the handler keeps its precise status codes
/// (e.g. a missing layer stays `404`); everything authored here is a plain
/// internal-class message.
#[derive(Debug)]
pub(crate) enum IngestError {
    Engine(elastane_engine::Error),
    /// The request itself is wrong: a refused key, a bad ID, a secret the policy
    /// rejects. Callers map it to a client error.
    Invalid(String),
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
            IngestError::Invalid(m) | IngestError::Message(m) => write!(f, "{m}"),
        }
    }
}

/// Scanned, redacted, and (optionally) embedded items ready to persist.
///
/// Produced by [`prepare_batch`] without holding the database lock and consumed
/// by [`persist_batch`] under the lock. `outcomes`, `plans` and `metadata_hits`
/// are index-aligned with `items`; `embeddings_by_index` is keyed by item
/// position and only populated for non-rejected items when a provider was
/// supplied. Each plan holds the item's decided ID and its scanned caller keys,
/// so persisting never re-reads the ID from the metadata.
pub(crate) struct PreparedBatch {
    pub items: Vec<MemoryAddRequest>,
    pub outcomes: Vec<DocumentScanOutcome>,
    pub plans: Vec<BatchItemPlan>,
    pub metadata_hits: Vec<Vec<PersistedScanHit>>,
    pub embeddings_by_index: HashMap<usize, Vec<f32>>,
    /// Positions of items whose live node already holds this content, so they cost no embedding.
    /// [`persist_batch`] checks each again before it writes.
    pub unchanged: HashSet<usize>,
    /// Positions of items whose live node holds the same body under the active embedding config, so the node's vector
    /// is carried forward and they cost no embedding even when their metadata changed. [`persist_batch`] checks each
    /// again before it writes.
    pub carried: HashSet<usize>,
}

/// The stored vector to keep when a write replaces a node with the same body.
///
/// The vector stays only when the stored body is byte-equal to the new one and the stored embedding config is the
/// active one. A different body or config needs a new vector.
fn carried_embedding(
    existing: &HashMap<String, grafeo::Value>,
    body: &str,
    active_config_id: Option<i64>,
) -> Option<grafeo::Value> {
    let active = active_config_id?;
    let same_body = matches!(existing.get("body"), Some(grafeo::Value::String(s)) if &**s == body);
    let same_config = matches!(existing.get("embedding_config_id"), Some(grafeo::Value::Int64(c)) if *c == active);
    match existing.get("embedding") {
        Some(vector @ grafeo::Value::Vector(_)) if same_body && same_config => Some(vector.clone()),
        _ => None,
    }
}

/// Reads the live nodes a batch is about to overwrite.
///
/// [`prepare_batch`] runs without the database lock, and it embeds only the items that would change a node. The
/// implementation takes whatever lock it needs for the read and releases it before returning.
pub(crate) trait LiveNodes: Sync {
    /// The properties of the live node for each `(layer, canonical ID)`, in the order asked. `None` means the layer
    /// holds no live node under that ID.
    fn live_properties(
        &self,
        wanted: &[(LayerId, String)],
    ) -> Result<Vec<Option<HashMap<String, grafeo::Value>>>, IngestError>;
}

/// Reads live nodes from a layer stack.
pub(crate) fn read_live_nodes(
    stack: &LayerStack,
    wanted: &[(LayerId, String)],
) -> Result<Vec<Option<HashMap<String, grafeo::Value>>>, IngestError> {
    wanted
        .iter()
        .map(|(layer_id, canonical_id)| {
            // A layer the stack lacks holds no node. The write that follows reports the missing layer.
            let Some(layer) = stack.get_layer(layer_id.as_str()) else {
                return Ok(None);
            };
            if layer.node_by_canonical_id(canonical_id)?.is_none() {
                return Ok(None);
            }
            Ok(Some(layer.export_subgraph(canonical_id)?.properties))
        })
        .collect()
}

/// The keys a re-ingest of the same content leaves alone: the ingestion stamp, the source coordinates, and the vector.
///
/// The coordinates are refreshed in place on every send, so a chunk that gained them or whose file moved is unchanged
/// content. A send of it never re-embeds.
fn non_diffable_keys() -> Vec<&'static str> {
    INGESTION_STAMP_KEYS
        .iter()
        .chain(COORDINATE_KEYS)
        .copied()
        .chain(["embedding"])
        .collect()
}

/// Step one (no database lock): validate every item, scan each against the
/// active policy, redact in place, and pre-embed the non-rejected items.
///
/// Validation covers the whole batch before any scan or embedding call, so a
/// refused batch never reaches the embedding provider and writes nothing. It
/// refuses a server-written metadata key, a bad metadata `canonical_id`, `infer`
/// and `decree_strength`. The embedding provider sees post-redaction content, and
/// rejected items never cross the provider trust boundary. Embedding is skipped
/// in dry-run (the prediction is independent of embedding values) and when no
/// provider is supplied (local mode).
///
/// With a provider and a [`LiveNodes`] reader, an item whose live node already holds the same content is not embedded.
/// A re-sent unchanged commit or document then costs no embedding call. The read is a snapshot. [`persist_batch`]
/// checks again under the lock, and fails loudly when a node changed in between.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_batch(
    items: Vec<MemoryAddRequest>,
    allowlist_records: &[AllowlistRecord],
    policy: SecretScanPolicy,
    context_chars: usize,
    default_layer_id: &LayerId,
    embedding_provider: Option<&Arc<dyn EmbeddingProvider>>,
    embedding_config_id: Option<i64>,
    live_nodes: Option<&dyn LiveNodes>,
    dry_run: bool,
) -> Result<PreparedBatch, IngestError> {
    let mut plans: Vec<BatchItemPlan> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        plans.push(plan_batch_item(item).map_err(|e| match e {
            IngestError::Invalid(m) => IngestError::Invalid(format!("item[{i}]: {m}")),
            other => other,
        })?);
    }
    let mut metadata_hits: Vec<Vec<PersistedScanHit>> = vec![Vec::new(); items.len()];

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
        let hits = crate::secret_scan::scan_document_text(&item.content, item_allowlist.clone())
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
        // Redaction moves the raw content, so the chunk's `body_offset` follows the spans before it. The raw hits
        // carry the span ends, which the outcome's tuples do not.
        let redacted_spans = matches!(policy, SecretScanPolicy::Redact).then(|| hits.clone());
        let mut outcome =
            crate::secret_scan::enforce_document_scan(&item.content, hits, policy, &document_label, context_chars);
        if let (DocumentScanOutcome::Redact { .. }, Some(spans)) = (&outcome, &redacted_spans) {
            crate::secret_scan::adjust_body_offset_property(&mut plans[i].caller_keys, spans);
        }

        // Metadata values are scanned too, including strings nested in lists
        // and maps. A rejection there rejects the item like a body hit does.
        if !matches!(outcome, DocumentScanOutcome::Reject { .. }) {
            match scan_caller_metadata(&mut plans[i].caller_keys, &item_allowlist, policy, context_chars).await? {
                MetadataScan::Rejected(details) => outcome = DocumentScanOutcome::Reject { details },
                MetadataScan::Hits(found) => metadata_hits[i] = found,
            }
        }
        item_outcomes.push(outcome);
    }
    // Apply redaction in place so the (possibly redacted) content is what gets
    // embedded and persisted.
    for (i, outcome) in item_outcomes.iter_mut().enumerate() {
        if let DocumentScanOutcome::Redact { redacted_text, .. } = outcome {
            request_items[i].content = std::mem::take(redacted_text);
        }
    }

    // Find the items that would change nothing, so they are not embedded. Only a real run with a provider pays for
    // embeddings, so only that run reads the live nodes.
    let mut unchanged: HashSet<usize> = HashSet::new();
    let mut carried: HashSet<usize> = HashSet::new();
    if let (Some(live_nodes), Some(_), false) = (live_nodes, embedding_provider, dry_run) {
        let candidates: Vec<usize> = (0..request_items.len())
            .filter(|&i| !matches!(item_outcomes[i], DocumentScanOutcome::Reject { .. }))
            .collect();
        let wanted: Vec<(LayerId, String)> = candidates
            .iter()
            .map(|&i| {
                let layer = request_items[i]
                    .layer_id
                    .clone()
                    .unwrap_or_else(|| default_layer_id.clone());
                (layer, plans[i].canonical_id.clone())
            })
            .collect();
        let live = live_nodes.live_properties(&wanted)?;
        let non_diffable = non_diffable_keys();
        for (&i, existing) in candidates.iter().zip(live) {
            let Some(existing) = existing else { continue };
            let properties = item_properties(
                &request_items[i],
                &item_outcomes[i],
                &plans[i],
                &metadata_hits[i],
                policy,
                embedding_config_id,
                None,
                None,
                Some(&existing),
            );
            if elastane_engine::diff_properties_match(&existing, &properties, &non_diffable) {
                unchanged.insert(i);
            } else if properties.contains_key("embedding") {
                // The body and the embedding config match, so the write keeps the stored vector.
                carried.insert(i);
            }
        }
    }

    // Pre-embed only the non-rejected items. The embedding provider sees the
    // post-redaction content, and rejected items never cross the provider trust
    // boundary at all. Skipped in dry-run because the prediction is independent
    // of embedding values (they're in non_diffable), so a provider call would
    // burn quota and produce no signal the caller can observe. An item whose
    // live node already holds the same body under the active config is skipped too, since its vector is kept.
    let embed_targets: Vec<(usize, &str)> = request_items
        .iter()
        .enumerate()
        .zip(item_outcomes.iter())
        .filter_map(|((i, item), outcome)| match outcome {
            DocumentScanOutcome::Reject { .. } => None,
            _ if unchanged.contains(&i) || carried.contains(&i) => None,
            _ => Some((i, item.content.as_str())),
        })
        .collect();
    let embed_inputs: Vec<&str> = embed_targets.iter().map(|(_, t)| *t).collect();
    let embedded: Vec<Vec<f32>> = if dry_run || embed_inputs.is_empty() {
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
        plans,
        metadata_hits,
        embeddings_by_index,
        unchanged,
        carried,
    })
}

/// The property map a write stores for one item, before the server-written keys the live node carries forward.
///
/// [`prepare_batch`] uses it to ask whether a write would change anything, and [`persist_batch`] uses it to write. They
/// must agree, so both build it here. `plan.canonical_id` and `plan.caller_keys` are copied, not taken. `now_ms`
/// stamps `created_at` for a new node and `last_ingested_at`. The prepare step passes `None`, since a live node keeps
/// its `created_at` and the stamp is not diffed.
#[allow(clippy::too_many_arguments)]
fn item_properties(
    item: &MemoryAddRequest,
    outcome: &DocumentScanOutcome,
    plan: &BatchItemPlan,
    metadata_hits: &[PersistedScanHit],
    policy: SecretScanPolicy,
    embedding_config_id: Option<i64>,
    embedding: Option<Vec<f32>>,
    now_ms: Option<i64>,
    existing: Option<&HashMap<String, grafeo::Value>>,
) -> HashMap<String, grafeo::Value> {
    let mut hits = crate::secret_scan::document_outcome_hits(outcome);
    hits.extend(metadata_hits.iter().cloned());
    let carried = match (&embedding, existing) {
        (None, Some(existing)) => carried_embedding(existing, &item.content, embedding_config_id),
        _ => None,
    };
    let mut properties = compose_properties(
        MemoryDraft {
            canonical_id: plan.canonical_id.clone(),
            body: item.content.clone(),
            memory_type: item.memory_type.clone(),
            caller_keys: plan.caller_keys.clone(),
            embedding,
            embedding_config_id,
            scan: crate::secret_scan::persisted_scan_properties(&hits, policy),
            decree_strength: None,
            extraction_group: None,
            created_at: now_ms,
            last_ingested_at: now_ms,
        },
        existing,
    );
    if let Some(vector) = carried {
        properties.insert("embedding".to_owned(), vector);
    }
    // The item's coordinates replace the stored ones that the write carried, so a moved file takes its new path. An
    // item that names none keeps the stored ones.
    if !plan.coordinates.is_empty() {
        properties.retain(|key, _| !COORDINATE_KEYS.contains(&key.as_str()));
        properties.extend(plan.coordinates.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    properties
}

/// Step two (database lock held by caller, `stack` already built with its
/// timeline): persist each prepared item.
///
/// Per item: reject (no write), or compose properties under the prepared ID and
/// carry the existing node's server-written keys forward, `upsert_node`, touch
/// `last_ingested_at` on a no-op upsert, and — when invocation provenance is
/// attached — ensure the layer-local `IngestionRun` node exists and link the
/// Memory to it with a `PRODUCED_BY` edge. The caller owns layer resolution,
/// write authorization, and the manager lock.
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
        plans,
        metadata_hits,
        embeddings_by_index,
        unchanged,
        carried,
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
    for (i, (((item, outcome), plan), item_metadata_hits)) in request_items
        .into_iter()
        .zip(item_outcomes)
        .zip(plans)
        .zip(metadata_hits)
        .enumerate()
    {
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

        // The ID was decided once in `prepare_batch`. It is never read back from
        // the properties.
        let canonical_id = plan.canonical_id.clone();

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

        // The live node this upsert replaces, if any. Its server-written keys
        // carry forward, so a re-ingest keeps a decree, a certification and the
        // node's origin provenance.
        // A read fault must fail the batch. Treating it as "no node" would drop
        // the carried keys.
        let existing = if layer_ref.node_by_canonical_id(&canonical_id)?.is_some() {
            Some(layer_ref.export_subgraph(&canonical_id)?.properties)
        } else {
            None
        };
        // The upsert diff skips the ingestion stamp and the vector. A change to
        // `embedding_config_id` or the scan keys still counts as an update, on
        // purpose.
        let non_diffable = non_diffable_keys();
        // The scan pair combines the body's hits and the metadata's hits. It is empty when there are none.
        let properties = item_properties(
            &item,
            &outcome,
            &plan,
            &item_metadata_hits,
            policy,
            embedding_config_id,
            embeddings_by_index.get(&i).cloned(),
            Some(now_ms),
            existing.as_ref(),
        );

        // This item was found unchanged, so it was not embedded. A node that changed since then would be written
        // with no vector. Fail loudly and let the run be sent again.
        if unchanged.contains(&i) && !dry_run {
            let (_, now_outcome) = stack.predict_upsert_outcome(layer_id.as_str(), &properties, &non_diffable)?;
            if !matches!(now_outcome, UpsertOutcome::Unchanged) {
                return Err(IngestError::Message(format!(
                    "`{canonical_id}` changed after it was found unchanged and left unembedded. Run the ingest again"
                )));
            }
        }

        // This item was left unembedded because its vector was to be kept. A node that changed since then would be
        // written with no vector. Fail loudly and let the run be sent again.
        if carried.contains(&i) && !dry_run && !properties.contains_key("embedding") {
            return Err(IngestError::Message(format!(
                "`{canonical_id}` changed after it was found to keep its embedding and left unembedded. Run the ingest again"
            )));
        }

        if dry_run {
            let (returned_cid, outcome) =
                stack.predict_upsert_outcome(layer_id.as_str(), &properties, &non_diffable)?;

            results.push(MemoryAddResponse {
                canonical_id: returned_cid,
                layer_id,
                extracted_facts: None,
                upsert_outcome: Some(outcome),
                rejection: None,
            });
            continue;
        }

        let (returned_cid, outcome) =
            stack.upsert_node(layer_id.as_str(), "Memory", properties, &non_diffable, actor)?;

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
            // The coordinates are outside the content diff, so a chunk that only gained or changed them is `Unchanged`
            // and is refreshed here. A coordinate the item does not name is left as it is.
            let mut set = "SET n.last_ingested_at = $now".to_owned();
            for (n, key) in COORDINATE_KEYS.iter().enumerate() {
                if let Some(value) = plan.coordinates.get(*key) {
                    params.insert(format!("c{n}"), value.clone());
                    set.push_str(&format!(", n.{key} = $c{n}"));
                }
            }
            let cid_params = HashMap::from([("cid".to_owned(), grafeo::Value::String(returned_cid.clone().into()))]);
            touch_layer.execute_query_with_params(&format!("MATCH (n {{canonical_id: $cid}}) {set}"), params)?;
            // An item that names coordinates names the whole set, as the changed path writes it. One it leaves out is
            // dropped, so a node whose source changed form keeps no base URL of the old one.
            if !plan.coordinates.is_empty() {
                let dropped: Vec<String> = COORDINATE_KEYS
                    .iter()
                    .filter(|key| !plan.coordinates.contains_key(**key))
                    .map(|key| format!("n.{key}"))
                    .collect();
                if !dropped.is_empty() {
                    touch_layer.execute_query_with_params(
                        &format!("MATCH (n {{canonical_id: $cid}}) REMOVE {}", dropped.join(", ")),
                        cid_params,
                    )?;
                }
            }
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
pub(crate) fn ingestion_run_canonical_id(run_uuid: &str, layer_id: &LayerId) -> String {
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
            canonical_id: None,
            layer_id: None,
            actor: "ingest-docs".to_string(),
            memory_type: Some("semantic".to_string()),
            metadata: Some(metadata),
            infer: Some(false),
            decree_strength: None,
            write_revision: None,
            coordinates: None,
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
            None,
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

    // ── source coordinates ──────────────────────────────────────────

    fn doc_item_at(canonical_id: &str, body: &str, source: &str, path: &str) -> MemoryAddRequest {
        MemoryAddRequest {
            coordinates: Some(elastane_protocol::SourceCoordinates {
                source: source.to_string(),
                path: path.to_string(),
                base_url: None,
            }),
            ..doc_item(canonical_id, body)
        }
    }

    fn stored(dir: &Path, cid: &str, key: &str) -> Option<String> {
        let manager = open_manager(dir);
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        match layer.export_subgraph(cid).unwrap().properties.get(key) {
            Some(grafeo::Value::String(value)) => Some(value.to_string()),
            _ => None,
        }
    }

    // A chunk that was stored before coordinates existed is unchanged content. A send of it gains the coordinates in
    // place, and a moved file takes its new path in place, both without a rewrite or a new embedding.
    #[test]
    fn coordinates_are_refreshed_in_place_on_an_unchanged_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        // A page-ID chunk keeps its ID when its file moves, so the path is the only thing that changes.
        let cid = "ingest:doc:wiki:P-1:intro";
        let source = "@repo/github.com/o/r";

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "intro body")],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        assert_eq!(stored(dir.path(), cid, "_coord_path"), None, "an old chunk has none");

        let gained = persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "intro body", source, "docs/a.md")],
            &meta,
            &operator,
            false,
            2_000_000,
        );
        assert!(gained[0].rejection.is_none());
        assert_eq!(stored(dir.path(), cid, "_coord_source").as_deref(), Some(source));
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("docs/a.md"));

        // The file moved. The chunk is the same content under the same ID, so only the path changes.
        let report_run = IngestionRunMeta {
            run_uuid: "00000000-0000-0000-0000-000000000002".to_string(),
            ..run_meta()
        };
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "intro body", source, "guides/a.md")],
            &report_run,
            &operator,
            false,
            3_000_000,
        );
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("guides/a.md"));
        let report = read_run_report(dir.path(), &ingestion_run_canonical_id(&report_run.run_uuid, &layer_id)).unwrap();
        assert_eq!(
            (report.created, report.updated, report.unchanged),
            (0, 0, 1),
            "moving the file is not a content change"
        );

        // A dry run over the new coordinates predicts no change, so nothing is re-embedded.
        let dry = persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "intro body", source, "elsewhere/a.md")],
            &meta,
            &operator,
            true,
            4_000_000,
        );
        assert_eq!(dry[0].upsert_outcome, Some(UpsertOutcome::Unchanged));
    }

    // A changed chunk takes the item's coordinates, and a write that names none keeps the stored ones.
    #[test]
    fn a_changed_chunk_takes_the_new_coordinates_and_a_send_without_any_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let meta = run_meta();
        let operator = local_operator();
        let cid = "ingest:doc:wiki:P-2:intro";

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "v1", "@corpus/wiki", "a.md")],
            &meta,
            &operator,
            false,
            1_000_000,
        );
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "v2", "@corpus/wiki", "sub/a.md")],
            &meta,
            &operator,
            false,
            2_000_000,
        );
        assert_eq!(stored(dir.path(), cid, "body").as_deref(), Some("v2"));
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("sub/a.md"));

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "v3")],
            &meta,
            &operator,
            false,
            3_000_000,
        );
        assert_eq!(stored(dir.path(), cid, "body").as_deref(), Some("v3"));
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("sub/a.md"));
        assert_eq!(
            stored(dir.path(), cid, "_coord_source").as_deref(),
            Some("@corpus/wiki")
        );
    }

    // A connector chunk also carries the normalized base URL.
    #[test]
    fn a_connector_chunk_carries_its_base_url() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:confluence:12345:intro";
        let item = MemoryAddRequest {
            coordinates: Some(elastane_protocol::SourceCoordinates {
                source: "confluence:ENG".to_string(),
                path: "12345".to_string(),
                base_url: Some("https://wiki.example.com".to_string()),
            }),
            ..doc_item(cid, "body")
        };
        persist(
            dir.path(),
            &layer_id,
            vec![item],
            &run_meta(),
            &local_operator(),
            false,
            1_000_000,
        );
        assert_eq!(
            stored(dir.path(), cid, "_coord_source").as_deref(),
            Some("confluence:ENG")
        );
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("12345"));
        assert_eq!(
            stored(dir.path(), cid, "_coord_base_url").as_deref(),
            Some("https://wiki.example.com")
        );
    }

    // One page-ID can be written by a connector and by a document run that names the same source system. An unchanged
    // chunk takes the whole set of the item that last wrote it, so it keeps no base URL of the form it left.
    #[test]
    fn an_unchanged_chunk_takes_the_whole_coordinate_set_of_the_item() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:wiki:P-1:intro";
        let connector = MemoryAddRequest {
            coordinates: Some(elastane_protocol::SourceCoordinates {
                source: "wiki:ENG".to_string(),
                path: "P-1".to_string(),
                base_url: Some("https://wiki.example.com".to_string()),
            }),
            ..doc_item(cid, "body")
        };
        persist(
            dir.path(),
            &layer_id,
            vec![connector],
            &run_meta(),
            &local_operator(),
            false,
            1_000_000,
        );
        assert!(stored(dir.path(), cid, "_coord_base_url").is_some());

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item_at(cid, "body", "@corpus/wiki", "a.md")],
            &run_meta(),
            &local_operator(),
            false,
            2_000_000,
        );
        assert_eq!(
            stored(dir.path(), cid, "_coord_source").as_deref(),
            Some("@corpus/wiki")
        );
        assert_eq!(stored(dir.path(), cid, "_coord_path").as_deref(), Some("a.md"));
        assert_eq!(stored(dir.path(), cid, "_coord_base_url"), None);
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

    // ── validation, carry and metadata scan ─────────────────────────

    /// An embedding provider that counts its calls.
    struct CountingProvider {
        calls: std::sync::atomic::AtomicUsize,
        /// How many texts the calls embedded in all.
        texts: std::sync::atomic::AtomicUsize,
    }

    impl CountingProvider {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
                texts: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn texts(&self) -> usize {
            self.texts.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl EmbeddingProvider for CountingProvider {
        async fn embed(
            &self,
            texts: &[&str],
            _kind: EmbedKind,
            _progress: Option<&elastane_inference::ProgressCallback>,
        ) -> elastane_inference::Result<Vec<Vec<f32>>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.texts.fetch_add(texts.len(), std::sync::atomic::Ordering::SeqCst);
            Ok(texts.iter().map(|_| vec![0.5_f32, 0.5, 0.5]).collect())
        }

        fn model_id(&self) -> &str {
            "counting"
        }

        fn dimensions(&self) -> usize {
            3
        }
    }

    fn item_with(canonical_id: &str, body: &str, extra: serde_json::Value) -> MemoryAddRequest {
        let mut item = doc_item(canonical_id, body);
        if let (Some(metadata), serde_json::Value::Object(extra)) = (item.metadata.as_mut(), extra) {
            metadata.extend(extra);
        }
        item
    }

    fn prepare_with(
        items: Vec<MemoryAddRequest>,
        layer: &LayerId,
        policy: SecretScanPolicy,
    ) -> Result<PreparedBatch, IngestError> {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(prepare_batch(items, &[], policy, 64, layer, None, None, None, false))
    }

    fn persist_prepared(
        dir: &Path,
        layer: &LayerId,
        prepared: PreparedBatch,
        policy: SecretScanPolicy,
        now_ms: i64,
    ) -> Vec<MemoryAddResponse> {
        let mut manager = open_manager(dir);
        let mut stack = build_stack(&mut manager);
        let operator = local_operator();
        persist_batch(
            &mut stack,
            prepared,
            layer,
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            None,
            policy,
            false,
            now_ms,
            &mut |_, _, _| {},
        )
        .unwrap_or_else(|e| panic!("persist_batch failed: {e}"))
    }

    fn exported(dir: &Path, cid: &str) -> HashMap<String, grafeo::Value> {
        let manager = open_manager(dir);
        let stack = manager.build_layer_stack().unwrap();
        stack.get_layer(LAYER).unwrap().export_subgraph(cid).unwrap().properties
    }

    #[test]
    fn a_refused_item_stops_the_batch_before_the_embedding_provider() {
        let layer = LayerId::new(LAYER).unwrap();
        let provider = CountingProvider::new();
        let dyn_provider: Arc<dyn EmbeddingProvider> = provider.clone();
        let items = vec![
            doc_item("ingest:doc:ok", "fine"),
            item_with(
                "ingest:doc:bad",
                "also fine",
                serde_json::json!({"_decree_strength": "binding"}),
            ),
        ];
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = match rt.block_on(prepare_batch(
            items,
            &[],
            SecretScanPolicy::default(),
            64,
            &layer,
            Some(&dyn_provider),
            None,
            None,
            false,
        )) {
            Ok(_) => panic!("expected the batch to be refused"),
            Err(e) => e,
        };
        assert!(matches!(err, IngestError::Invalid(_)));
        let message = err.to_string();
        assert!(message.contains("item[1]"), "{message}");
        assert!(message.contains("_decree_strength"), "{message}");
        assert!(!message.contains("binding"), "{message}");
        assert_eq!(provider.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn batch_validation_refuses_infer_decree_and_bad_ids_before_any_write() {
        let layer = LayerId::new(LAYER).unwrap();
        let mut infer = doc_item("ingest:doc:a", "body");
        infer.infer = Some(true);
        let mut decree = doc_item("ingest:doc:b", "body");
        decree.decree_strength = Some("binding".to_owned());
        for bad in [
            infer,
            decree,
            doc_item("not-ingest-prefixed", "body"),
            item_with("ingest:doc:c", "body", serde_json::json!({"canonical_id": 7})),
        ] {
            assert!(prepare_with(vec![bad], &layer, SecretScanPolicy::default()).is_err());
        }
    }

    #[test]
    fn the_decided_id_is_the_stored_and_returned_id() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let results = persist(
            dir.path(),
            &layer_id,
            vec![doc_item("ingest:doc:decided", "body")],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        assert_eq!(results[0].canonical_id, "ingest:doc:decided");
        assert!(live_ids(dir.path()).contains(&"ingest:doc:decided".to_owned()));
    }

    #[test]
    fn an_item_without_an_id_is_stored_under_the_uuid_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let mut item = doc_item("ingest:doc:x", "body");
        item.metadata = None;
        let results = persist(
            dir.path(),
            &layer_id,
            vec![item],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        let returned = &results[0].canonical_id;
        assert!(uuid::Uuid::parse_str(returned).is_ok());
        assert!(exported(dir.path(), returned).contains_key("body"));
    }

    #[test]
    fn metadata_keeps_its_json_types() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let item = item_with(
            "ingest:doc:typed",
            "body",
            serde_json::json!({"count": 5, "tags": ["a", "b"], "nested": {"k": true}}),
        );
        persist(
            dir.path(),
            &layer_id,
            vec![item],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        let props = exported(dir.path(), "ingest:doc:typed");
        assert_eq!(props["count"], grafeo::Value::Int64(5));
        assert!(matches!(props["tags"], grafeo::Value::List(_)));
        assert!(matches!(props["nested"], grafeo::Value::Map(_)));
    }

    #[test]
    fn a_reupsert_carries_decree_certification_and_creation_time() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:carried";
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "first body")],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        {
            let manager = open_manager(dir.path());
            let stack = manager.build_layer_stack().unwrap();
            stack
                .get_layer(LAYER)
                .unwrap()
                .execute_query(&format!(
                    "MATCH (n {{canonical_id: '{cid}'}}) SET n._decree_strength = 'binding', \
                     n._certification_fingerprint = 'fp', n._provenance_origin_layer = 'alice', \
                     n._provenance_materialization_type = 'consensus', n.extraction_group = 'g1'"
                ))
                .unwrap();
        }

        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "second body")],
            &run_meta(),
            &local_operator(),
            false,
            2_000,
        );

        let props = exported(dir.path(), cid);
        assert_eq!(props["body"], grafeo::Value::String("second body".into()));
        assert_eq!(props["_decree_strength"], grafeo::Value::String("binding".into()));
        assert_eq!(props["_certification_fingerprint"], grafeo::Value::String("fp".into()));
        assert_eq!(props["_provenance_origin_layer"], grafeo::Value::String("alice".into()));
        assert_eq!(props["extraction_group"], grafeo::Value::String("g1".into()));
        assert_eq!(props["created_at"], grafeo::Value::Int64(1_000));
        assert_eq!(props["last_ingested_at"], grafeo::Value::Int64(2_000));
        // The body changed, so the agreement claim no longer holds.
        assert!(!props.contains_key("_provenance_materialization_type"));
    }

    #[test]
    fn an_identical_reupsert_keeps_agreement_and_stays_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:same";
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "stable body")],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        {
            let manager = open_manager(dir.path());
            let stack = manager.build_layer_stack().unwrap();
            stack
                .get_layer(LAYER)
                .unwrap()
                .execute_query(&format!(
                    "MATCH (n {{canonical_id: '{cid}'}}) SET n._decree_strength = 'binding', \
                     n._provenance_materialization_type = 'consensus'"
                ))
                .unwrap();
        }
        // The decree and agreement keys now differ from what a fresh item builds,
        // but carrying them makes the re-ingest a no-op.
        let dry = persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "stable body")],
            &run_meta(),
            &local_operator(),
            true,
            2_000,
        );
        assert_eq!(dry[0].upsert_outcome, Some(UpsertOutcome::Unchanged));
        persist(
            dir.path(),
            &layer_id,
            vec![doc_item(cid, "stable body")],
            &run_meta(),
            &local_operator(),
            false,
            3_000,
        );
        let props = exported(dir.path(), cid);
        assert_eq!(
            props["_provenance_materialization_type"],
            grafeo::Value::String("consensus".into())
        );
        assert_eq!(props["last_ingested_at"], grafeo::Value::Int64(3_000));
    }

    const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    #[test]
    fn a_secret_nested_in_metadata_rejects_only_that_item() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let nested = item_with(
            "ingest:doc:nested",
            "clean body",
            serde_json::json!({"tags": ["fine", format!("token {SYNTHETIC_AKIA_KEY}")]}),
        );
        let results = persist(
            dir.path(),
            &layer_id,
            vec![doc_item("ingest:doc:clean", "clean body"), nested],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        assert!(results[0].rejection.is_none());
        let rejection = results[1].rejection.as_ref().expect("nested secret rejected");
        let context = rejection.context.clone().unwrap_or_default();
        assert!(!context.contains(SYNTHETIC_AKIA_KEY), "{context}");
        assert!(!live_ids(dir.path()).contains(&"ingest:doc:nested".to_owned()));
    }

    #[test]
    fn flagged_metadata_secrets_land_in_the_combined_scan_properties() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let item = item_with(
            "ingest:doc:flagged",
            &format!("body {SYNTHETIC_AKIA_KEY}"),
            serde_json::json!({"note": format!("key {SYNTHETIC_AKIA_KEY}")}),
        );
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Flag).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Flag, 1_000);

        let props = exported(dir.path(), "ingest:doc:flagged");
        assert_eq!(props["secret_scan_action"], grafeo::Value::String("flagged".into()));
        let grafeo::Value::String(hits_json) = &props["secret_scan_hits_json"] else {
            panic!("hits json missing");
        };
        let hits: Vec<serde_json::Value> = serde_json::from_str(hits_json).unwrap();
        assert!(hits.iter().any(|h| h["source"] == "document"));
        assert!(hits.iter().any(|h| h["source"] == "metadata" && h["field"] == "note"));
    }

    #[test]
    fn redacted_metadata_is_stored_without_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let item = item_with(
            "ingest:doc:redacted",
            "clean body",
            serde_json::json!({"tags": [format!("x {SYNTHETIC_AKIA_KEY}")]}),
        );
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Redact).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Redact, 1_000);

        let props = exported(dir.path(), "ingest:doc:redacted");
        assert!(!format!("{:?}", props["tags"]).contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(props["secret_scan_action"], grafeo::Value::String("redacted".into()));
    }

    // ── link entries ─────────────────────────────────────────────────

    fn cites_item(cid: &str, raw: &str) -> MemoryAddRequest {
        item_with(
            cid,
            "clean body",
            serde_json::json!({
                "path_alias": "ingest:doc:docs:g.md",
                "cites": [
                    { "kind": "link", "syntax": "md", "target": "ingest:doc:docs:a.md", "raw": raw, "fragment": null },
                    { "kind": "cite", "syntax": "md", "target": null, "raw": "[x](elastane:bad)", "fragment": null },
                ],
            }),
        )
    }

    #[test]
    fn cites_are_stored_as_a_list_of_maps_and_a_re_ingest_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:wiki:42:s";
        persist(
            dir.path(),
            &layer_id,
            vec![cites_item(cid, "[a](a.md)")],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        let props = exported(dir.path(), cid);
        assert_eq!(
            props["path_alias"],
            grafeo::Value::String("ingest:doc:docs:g.md".into())
        );
        let grafeo::Value::List(entries) = &props["cites"] else {
            panic!("cites is not a list: {:?}", props["cites"]);
        };
        assert_eq!(entries.len(), 2);
        let grafeo::Value::Map(first) = &entries[0] else {
            panic!("an entry is not a map: {:?}", entries[0]);
        };
        let key = |name: &str| grafeo_common::types::PropertyKey::from(name);
        assert_eq!(first.get(&key("raw")), Some(&grafeo::Value::String("[a](a.md)".into())));
        assert_eq!(first.get(&key("fragment")), Some(&grafeo::Value::Null));

        // The same entries again are no change, so the nulls survive the round trip.
        let again = persist(
            dir.path(),
            &layer_id,
            vec![cites_item(cid, "[a](a.md)")],
            &run_meta(),
            &local_operator(),
            true,
            2_000,
        );
        assert_eq!(again[0].upsert_outcome, Some(UpsertOutcome::Unchanged));
    }

    #[test]
    fn a_secret_in_a_cites_entry_is_replaced_by_a_marker_under_redact() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let cid = "ingest:doc:wiki:42:s";
        let item = cites_item(cid, &format!("[key {SYNTHETIC_AKIA_KEY}](a.md)"));
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Redact).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Redact, 1_000);

        let props = exported(dir.path(), cid);
        assert!(!format!("{:?}", props["cites"]).contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(props["secret_scan_action"], grafeo::Value::String("redacted".into()));
        let grafeo::Value::List(entries) = &props["cites"] else {
            panic!("cites is not a list");
        };
        let key = |name: &str| grafeo_common::types::PropertyKey::from(name);
        let grafeo::Value::Map(marked) = &entries[0] else {
            panic!("an entry is not a map");
        };
        assert_eq!(marked.get(&key("redacted")), Some(&grafeo::Value::Bool(true)));
        assert_eq!(marked.get(&key("kind")), Some(&grafeo::Value::String("link".into())));
        assert_eq!(marked.get(&key("raw")), None);
        assert_eq!(marked.get(&key("target")), None);
        // The other entry is untouched.
        let grafeo::Value::Map(clean) = &entries[1] else {
            panic!("an entry is not a map");
        };
        assert_eq!(
            clean.get(&key("raw")),
            Some(&grafeo::Value::String("[x](elastane:bad)".into()))
        );
    }

    #[test]
    fn a_secret_in_a_cites_entry_rejects_the_item_under_reject() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let item = cites_item("ingest:doc:wiki:42:s", &format!("[key {SYNTHETIC_AKIA_KEY}](a.md)"));
        let results = persist(
            dir.path(),
            &layer_id,
            vec![item, doc_item("ingest:doc:clean", "clean body")],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        let rejection = results[0].rejection.as_ref().expect("cites secret rejected");
        assert!(
            !rejection
                .context
                .clone()
                .unwrap_or_default()
                .contains(SYNTHETIC_AKIA_KEY)
        );
        assert!(results[1].rejection.is_none());
        assert!(!live_ids(dir.path()).contains(&"ingest:doc:wiki:42:s".to_owned()));
    }

    // ── chunk keys ───────────────────────────────────────────────────

    #[test]
    fn the_heading_list_is_stored_as_a_list_of_strings() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let item = item_with(
            "ingest:doc:docs:g.md:s",
            "body",
            serde_json::json!({"heading_path_list": ["A > B", "C"], "sub_chunk_index": "0", "body_offset": "0"}),
        );
        persist(
            dir.path(),
            &layer_id,
            vec![item],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        let props = exported(dir.path(), "ingest:doc:docs:g.md:s");
        let grafeo::Value::List(items) = &props["heading_path_list"] else {
            panic!("heading_path_list is not a list: {:?}", props["heading_path_list"]);
        };
        assert_eq!(
            items.iter().collect::<Vec<_>>(),
            [
                &grafeo::Value::String("A > B".into()),
                &grafeo::Value::String("C".into())
            ]
        );
        assert_eq!(props["body_offset"], grafeo::Value::String("0".into()));
    }

    #[test]
    fn redaction_moves_the_stored_body_offset_with_the_raw_content() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        // The secret sits in the prefix, before the raw content.
        let prefix = format!("[Document: {SYNTHETIC_AKIA_KEY}.md]\n\n");
        let body = format!("{prefix}raw content");
        let item = item_with(
            "ingest:doc:docs:g.md:s",
            &body,
            serde_json::json!({"body_offset": prefix.len().to_string()}),
        );
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Redact).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Redact, 1_000);

        let props = exported(dir.path(), "ingest:doc:docs:g.md:s");
        let grafeo::Value::String(stored_body) = &props["body"] else {
            panic!("no body");
        };
        let grafeo::Value::String(offset) = &props["body_offset"] else {
            panic!("no body_offset");
        };
        assert!(!stored_body.contains(SYNTHETIC_AKIA_KEY));
        assert_ne!(offset.as_ref(), prefix.len().to_string());
        assert_eq!(&stored_body[offset.parse::<usize>().unwrap()..], "raw content");
    }

    #[test]
    fn a_redaction_across_the_offset_stores_the_sentinel() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let body = format!("head {SYNTHETIC_AKIA_KEY} tail");
        // The offset falls inside the secret.
        let item = item_with(
            "ingest:doc:docs:g.md:s",
            &body,
            serde_json::json!({"body_offset": "10"}),
        );
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Redact).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Redact, 1_000);

        let props = exported(dir.path(), "ingest:doc:docs:g.md:s");
        assert_eq!(props["body_offset"], grafeo::Value::String("-1".into()));
    }

    #[test]
    fn a_flagged_body_keeps_its_offset() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let body = format!("{SYNTHETIC_AKIA_KEY}\n\nraw");
        let item = item_with(
            "ingest:doc:docs:g.md:s",
            &body,
            serde_json::json!({"body_offset": (SYNTHETIC_AKIA_KEY.len() + 2).to_string()}),
        );
        let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::Flag).unwrap();
        persist_prepared(dir.path(), &layer_id, prepared, SecretScanPolicy::Flag, 1_000);

        let props = exported(dir.path(), "ingest:doc:docs:g.md:s");
        assert_eq!(
            props["body_offset"],
            grafeo::Value::String((SYNTHETIC_AKIA_KEY.len() + 2).to_string().into())
        );
    }

    // ── unchanged items are not embedded ─────────────────────────────

    /// Reads live nodes from the database in `dir`, as the server does under its lock.
    struct DirNodes {
        dir: std::path::PathBuf,
    }

    impl LiveNodes for DirNodes {
        fn live_properties(
            &self,
            wanted: &[(LayerId, String)],
        ) -> Result<Vec<Option<HashMap<String, grafeo::Value>>>, IngestError> {
            let manager = open_manager(&self.dir);
            let stack = manager.build_layer_stack().unwrap();
            read_live_nodes(&stack, wanted)
        }
    }

    fn prepare_embedding(
        dir: &Path,
        layer: &LayerId,
        items: Vec<MemoryAddRequest>,
        provider: &Arc<CountingProvider>,
    ) -> PreparedBatch {
        let dyn_provider: Arc<dyn EmbeddingProvider> = provider.clone();
        let nodes = DirNodes { dir: dir.to_path_buf() };
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(prepare_batch(
            items,
            &[],
            SecretScanPolicy::default(),
            64,
            layer,
            Some(&dyn_provider),
            None,
            Some(&nodes),
            false,
        ))
        .unwrap()
    }

    #[test]
    fn a_resent_unchanged_item_costs_no_embedding() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        let items = || {
            vec![
                doc_item("ingest:doc:a", "alpha body"),
                doc_item("ingest:doc:b", "beta body"),
            ]
        };

        // The first send writes two new nodes and embeds both.
        let first = prepare_embedding(dir.path(), &layer, items(), &provider);
        assert!(first.unchanged.is_empty());
        assert_eq!(provider.texts(), 2);
        persist_prepared(dir.path(), &layer, first, SecretScanPolicy::default(), 1_000);

        // Sent again, nothing changed, so the provider is not called at all.
        let again = prepare_embedding(dir.path(), &layer, items(), &provider);
        assert_eq!(again.unchanged.len(), 2);
        assert!(again.embeddings_by_index.is_empty());
        assert_eq!(provider.texts(), 2, "an unchanged re-send embeds nothing");
        assert_eq!(provider.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        persist_prepared(dir.path(), &layer, again, SecretScanPolicy::default(), 2_000);

        // One changed item is the only one embedded.
        let changed = vec![
            doc_item("ingest:doc:a", "alpha body"),
            doc_item("ingest:doc:b", "beta body, edited"),
            doc_item("ingest:doc:c", "gamma body"),
        ];
        let third = prepare_embedding(dir.path(), &layer, changed, &provider);
        assert_eq!(third.unchanged, HashSet::from([0]));
        assert_eq!(provider.texts(), 4, "the edit and the new item are embedded");
        persist_prepared(dir.path(), &layer, third, SecretScanPolicy::default(), 3_000);
        assert!(matches!(
            exported(dir.path(), "ingest:doc:b")["embedding"],
            grafeo::Value::Vector(_)
        ));
    }

    // ── a same-body rewrite keeps the vector ─────────────────────────

    const ACTIVE_CONFIG: i64 = 7;

    fn prepare_with_config(
        dir: &Path,
        layer: &LayerId,
        items: Vec<MemoryAddRequest>,
        provider: Option<&Arc<CountingProvider>>,
        config: i64,
    ) -> PreparedBatch {
        let dyn_provider: Option<Arc<dyn EmbeddingProvider>> =
            provider.map(|p| p.clone() as Arc<dyn EmbeddingProvider>);
        let nodes = DirNodes { dir: dir.to_path_buf() };
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(prepare_batch(
            items,
            &[],
            SecretScanPolicy::default(),
            64,
            layer,
            dyn_provider.as_ref(),
            Some(config),
            dyn_provider.as_ref().map(|_| &nodes as &dyn LiveNodes),
            false,
        ))
        .unwrap()
    }

    fn persist_with_config(
        dir: &Path,
        layer: &LayerId,
        prepared: PreparedBatch,
        config: i64,
        now_ms: i64,
    ) -> Vec<MemoryAddResponse> {
        let mut manager = open_manager(dir);
        let mut stack = build_stack(&mut manager);
        let operator = local_operator();
        persist_batch(
            &mut stack,
            prepared,
            layer,
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            Some(config),
            SecretScanPolicy::default(),
            false,
            now_ms,
            &mut |_, _, _| {},
        )
        .unwrap_or_else(|e| panic!("persist_batch failed: {e}"))
    }

    fn seed_embedded(dir: &Path, layer: &LayerId, provider: &Arc<CountingProvider>) -> grafeo::Value {
        let seeded = prepare_with_config(
            dir,
            layer,
            vec![doc_item("ingest:doc:a", "alpha body")],
            Some(provider),
            ACTIVE_CONFIG,
        );
        persist_with_config(dir, layer, seeded, ACTIVE_CONFIG, 1_000);
        let vector = exported(dir, "ingest:doc:a")["embedding"].clone();
        assert!(matches!(vector, grafeo::Value::Vector(_)));
        vector
    }

    #[test]
    fn a_metadata_only_rewrite_keeps_the_vector_and_costs_no_embedding() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        let vector = seed_embedded(dir.path(), &layer, &provider);
        assert_eq!(provider.texts(), 1);

        let item = item_with(
            "ingest:doc:a",
            "alpha body",
            serde_json::json!({"sub_chunk_index": "0"}),
        );
        let prepared = prepare_with_config(dir.path(), &layer, vec![item], Some(&provider), ACTIVE_CONFIG);
        assert!(prepared.unchanged.is_empty());
        assert_eq!(prepared.carried, HashSet::from([0]));
        assert_eq!(provider.texts(), 1, "the provider is not called");
        persist_with_config(dir.path(), &layer, prepared, ACTIVE_CONFIG, 2_000);

        let props = exported(dir.path(), "ingest:doc:a");
        assert_eq!(props["embedding"], vector);
        assert_eq!(props["embedding_config_id"], grafeo::Value::Int64(ACTIVE_CONFIG));
        assert_eq!(props["sub_chunk_index"], grafeo::Value::String("0".into()));
    }

    #[test]
    fn a_local_metadata_only_rewrite_keeps_the_vector() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        let vector = seed_embedded(dir.path(), &layer, &provider);

        // The local path has no provider, so it embeds nothing and must not drop the stored vector.
        let item = item_with(
            "ingest:doc:a",
            "alpha body",
            serde_json::json!({"sub_chunk_index": "0"}),
        );
        let prepared = prepare_with_config(dir.path(), &layer, vec![item], None, ACTIVE_CONFIG);
        persist_with_config(dir.path(), &layer, prepared, ACTIVE_CONFIG, 2_000);
        let props = exported(dir.path(), "ingest:doc:a");
        assert_eq!(props["embedding"], vector);
        assert_eq!(props["sub_chunk_index"], grafeo::Value::String("0".into()));
        assert_eq!(provider.texts(), 1);
    }

    #[test]
    fn a_changed_body_or_config_is_embedded_again() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        seed_embedded(dir.path(), &layer, &provider);

        let edited = item_with("ingest:doc:a", "alpha body, edited", serde_json::json!({"k": "v"}));
        let prepared = prepare_with_config(dir.path(), &layer, vec![edited], Some(&provider), ACTIVE_CONFIG);
        assert!(prepared.carried.is_empty());
        assert_eq!(provider.texts(), 2);

        // A node stored under another config needs a new vector.
        persist_with_config(dir.path(), &layer, prepared, ACTIVE_CONFIG, 2_000);
        let same_body = item_with("ingest:doc:a", "alpha body, edited", serde_json::json!({"k": "w"}));
        let prepared = prepare_with_config(dir.path(), &layer, vec![same_body], Some(&provider), ACTIVE_CONFIG + 1);
        assert!(prepared.carried.is_empty());
        assert_eq!(provider.texts(), 3);
    }

    #[test]
    fn a_node_that_changed_after_the_carry_check_fails_the_write_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        seed_embedded(dir.path(), &layer, &provider);

        let item = item_with("ingest:doc:a", "alpha body", serde_json::json!({"k": "v"}));
        let prepared = prepare_with_config(dir.path(), &layer, vec![item], Some(&provider), ACTIVE_CONFIG);
        assert_eq!(prepared.carried.len(), 1);
        // Another writer edits the body between the check and the write.
        persist(
            dir.path(),
            &layer,
            vec![doc_item("ingest:doc:a", "alpha, edited elsewhere")],
            &run_meta(),
            &local_operator(),
            false,
            1_500,
        );

        let mut manager = open_manager(dir.path());
        let mut stack = build_stack(&mut manager);
        let operator = local_operator();
        let err = persist_batch(
            &mut stack,
            prepared,
            &layer,
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            Some(ACTIVE_CONFIG),
            SecretScanPolicy::default(),
            false,
            3_000,
            &mut |_, _, _| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("Run the ingest again"), "{err}");
    }

    #[test]
    fn a_node_that_changed_after_the_check_fails_the_write_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer(dir.path());
        let provider = CountingProvider::new();
        let seeded = prepare_embedding(dir.path(), &layer, vec![doc_item("ingest:doc:a", "alpha")], &provider);
        persist_prepared(dir.path(), &layer, seeded, SecretScanPolicy::default(), 1_000);

        let checked = prepare_embedding(dir.path(), &layer, vec![doc_item("ingest:doc:a", "alpha")], &provider);
        assert_eq!(checked.unchanged.len(), 1);
        // Another writer edits the node between the check and the write.
        persist(
            dir.path(),
            &layer,
            vec![doc_item("ingest:doc:a", "alpha, edited elsewhere")],
            &run_meta(),
            &local_operator(),
            false,
            2_000,
        );

        let mut manager = open_manager(dir.path());
        let mut stack = build_stack(&mut manager);
        let operator = local_operator();
        let err = persist_batch(
            &mut stack,
            checked,
            &layer,
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            None,
            SecretScanPolicy::default(),
            false,
            3_000,
            &mut |_, _, _| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("Run the ingest again"), "{err}");
    }
}
