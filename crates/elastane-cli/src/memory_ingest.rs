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
use elastane_engine::{LayerStack, UpsertOutcome, WRITE_CHUNK_SIZE};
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

impl From<elastane_engine::PendingAudit> for IngestError {
    fn from(pending: elastane_engine::PendingAudit) -> Self {
        IngestError::Engine(pending.into())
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

    // Refuse a commit whose full-SHA values do not rebuild its ID, before any embedding call.
    //
    // The check runs after redaction, on the values the stack will see. The stack runs the same rule at write time,
    // which comes too late to save the embedding.
    //
    // An item the scan rejected is skipped, so the reject policy still lets the other items through.
    for (i, outcome) in item_outcomes.iter().enumerate() {
        if matches!(outcome, DocumentScanOutcome::Reject { .. }) {
            continue;
        }
        check_commit_source(&plans[i], &metadata_hits[i])
            .map_err(|reason| IngestError::Invalid(format!("item[{i}]: {reason}")))?;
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

/// Applies the stack's commit-source rule to one item's stored values, and returns the refusal when it fails.
///
/// The values are the ones the write stores, after redaction. When the metadata scan found a secret in the item, the
/// item's own `canonical_id` is left out of the refusal. The scan never rewrites an ID, so the ID may hold the bytes
/// that redaction took out of `repository`, and an error must not repeat them.
fn check_commit_source(plan: &BatchItemPlan, metadata_hits: &[PersistedScanHit]) -> Result<(), String> {
    let mut stored: HashMap<String, grafeo::Value> = HashMap::new();
    stored.insert(
        "canonical_id".to_owned(),
        grafeo::Value::String(plan.canonical_id.clone().into()),
    );
    for key in ["repository", "commit_sha"] {
        if let Some(value) = plan.caller_keys.get(key) {
            stored.insert(key.to_owned(), value.clone());
        }
    }

    match elastane_core::derive_commit_source(&stored) {
        Ok(_) => Ok(()),
        Err(mismatch) => {
            let canonical_id = metadata_hits.is_empty().then_some(plan.canonical_id.as_str());
            Err(mismatch.describe(canonical_id))
        }
    }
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

/// What every item of a batch needs to build its property map.
struct BatchInputs<'a> {
    items: &'a [MemoryAddRequest],
    outcomes: &'a [DocumentScanOutcome],
    plans: &'a [BatchItemPlan],
    metadata_hits: &'a [Vec<PersistedScanHit>],
    embeddings_by_index: &'a HashMap<usize, Vec<f32>>,
    policy: SecretScanPolicy,
    embedding_config_id: Option<i64>,
    now_ms: i64,
}

impl BatchInputs<'_> {
    /// The property map item `i` writes to `layer_id`, read against `stack`.
    ///
    /// The live node the upsert replaces carries its server-written keys forward, so a re-ingest keeps a decree, a
    /// certification and the node's origin provenance. A read fault must fail the batch, since treating it as no node
    /// would drop the carried keys. A write passes its transaction's stack, so an earlier item of the same batch is
    /// the node this one replaces.
    fn properties(
        &self,
        stack: &LayerStack,
        i: usize,
        layer_id: &LayerId,
    ) -> Result<HashMap<String, grafeo::Value>, IngestError> {
        let layer = stack
            .get_layer(layer_id.as_str())
            .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
        let canonical_id = &self.plans[i].canonical_id;
        let existing = if layer.node_by_canonical_id(canonical_id)?.is_some() {
            Some(layer.export_subgraph(canonical_id)?.properties)
        } else {
            None
        };

        Ok(item_properties(
            &self.items[i],
            &self.outcomes[i],
            &self.plans[i],
            &self.metadata_hits[i],
            self.policy,
            self.embedding_config_id,
            self.embeddings_by_index.get(&i).cloned(),
            Some(self.now_ms),
            existing.as_ref(),
        ))
    }
}

/// The layer an item writes: its own override or the batch's default.
fn item_layer(item: &MemoryAddRequest, default_layer_id: &LayerId) -> LayerId {
    item.layer_id.clone().unwrap_or_else(|| default_layer_id.clone())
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
///
/// Items are grouped by layer. Each layer's group commits in turn, in transactions of at most
/// [`WRITE_CHUNK_SIZE`] items, and the entries of a transaction go to its layer's outbox. The run node and the run
/// report belong to the layer they describe. The layer's first transaction creates the node, and its last transaction
/// records the report as an update of it.
///
/// A failure rolls its transaction back and stops the batch. Earlier transactions stay committed. A copy of the audit
/// entries that fails after a commit stops the batch with [`elastane_engine::Error::AuditEntriesPending`].
///
/// The results are in item order, whatever the grouping.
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
    // Invoked once per committed write (real run, not rejected) with the target layer, canonical id, and
    // upsert outcome. Lets the caller fire follow-on work such as automatic consensus materialization
    // without coupling this module to it. Not called for dry runs or rejected items. It runs after the
    // item's transaction has committed.
    on_committed_write: &mut dyn FnMut(&LayerId, &str, UpsertOutcome),
) -> Result<Vec<MemoryAddResponse>, IngestError> {
    persist_batch_in_chunks(
        WRITE_CHUNK_SIZE,
        stack,
        prepared,
        default_layer_id,
        ingestion_run,
        operator,
        actor,
        embedding_config_id,
        policy,
        dry_run,
        now_ms,
        on_committed_write,
    )
}

/// As [`persist_batch`], with the chunk size given. A test passes a small one to cross chunk boundaries.
#[allow(clippy::too_many_arguments)]
fn persist_batch_in_chunks(
    chunk_size: usize,
    stack: &mut LayerStack,
    prepared: PreparedBatch,
    default_layer_id: &LayerId,
    ingestion_run: Option<&IngestionRunMeta>,
    operator: Option<&OperatorIdentity>,
    actor: &str,
    embedding_config_id: Option<i64>,
    policy: SecretScanPolicy,
    dry_run: bool,
    now_ms: i64,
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

    let inputs = BatchInputs {
        items: &request_items,
        outcomes: &item_outcomes,
        plans: &plans,
        metadata_hits: &metadata_hits,
        embeddings_by_index: &embeddings_by_index,
        policy,
        embedding_config_id,
        now_ms,
    };

    let mut results: Vec<Option<MemoryAddResponse>> =
        std::iter::repeat_with(|| None).take(request_items.len()).collect();

    // Per-layer outcome report accumulated across this batch's items, persisted onto each layer's
    // IngestionRun node. Only built when a real write carries invocation provenance — a dry run writes
    // nothing, and a batch with no `ingestion_run` block has no run node to report on.
    let record_report = !dry_run && ingestion_run.is_some();
    let mut layer_reports: HashMap<LayerId, IngestionRunReport> = HashMap::new();

    // The layers with something to write, in the order the batch first names them, and the items each one writes.
    let mut layers: Vec<LayerId> = Vec::new();
    let mut writes: HashMap<LayerId, Vec<usize>> = HashMap::new();

    for i in 0..request_items.len() {
        let layer_id = item_layer(&request_items[i], default_layer_id);

        // Reject path: don't persist the item, but record a per-item rejection
        // so the rest of the batch's partial-success contract holds. Matched
        // bytes never appear in the response — the `context` field is the elided
        // window with `[...]` in place of the matched span.
        if let DocumentScanOutcome::Reject { details } = &item_outcomes[i] {
            if record_report {
                if !layers.contains(&layer_id) {
                    layers.push(layer_id.clone());
                }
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
            results[i] = Some(MemoryAddResponse {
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

        if !dry_run {
            if !layers.contains(&layer_id) {
                layers.push(layer_id.clone());
            }
            writes.entry(layer_id).or_default().push(i);
            continue;
        }

        // Dry-run against a would-be-created layer: the layer has no contents
        // yet, so every item is a new insert. Predict without touching the stack
        // (the absent layer is not present in it).
        if stack.get_layer(layer_id.as_str()).is_none() {
            // The ID was decided once in `prepare_batch`. It is never read back from
            // the properties.
            results[i] = Some(MemoryAddResponse {
                canonical_id: plans[i].canonical_id.clone(),
                layer_id,
                extracted_facts: None,
                upsert_outcome: Some(UpsertOutcome::Created),
                rejection: None,
            });
            continue;
        }

        let properties = inputs.properties(stack, i, &layer_id)?;
        let (returned_cid, outcome) =
            stack.predict_upsert_outcome(layer_id.as_str(), &properties, &non_diffable_keys())?;

        results[i] = Some(MemoryAddResponse {
            canonical_id: returned_cid,
            layer_id,
            extracted_facts: None,
            upsert_outcome: Some(outcome),
            rejection: None,
        });
    }

    for layer_id in layers {
        let write_items = writes.remove(&layer_id).unwrap_or_default();
        let mut batch_report = record_report.then(|| layer_reports.remove(&layer_id).unwrap_or_default());
        let run = ingestion_run.zip(operator);

        // A layer whose every item was rejected has nothing to write but its report.
        if write_items.is_empty() && (run.is_none() || batch_report.is_none()) {
            continue;
        }

        if stack.get_layer(layer_id.as_str()).is_none() {
            return Err(IngestError::Message(format!("layer missing from stack: {layer_id}")));
        }

        let chunks: Vec<&[usize]> = if write_items.is_empty() {
            vec![&[]]
        } else {
            write_items.chunks(chunk_size).collect()
        };
        let last_chunk = chunks.len() - 1;
        for (position, chunk) in chunks.into_iter().enumerate() {
            let transaction = stack.begin_write(layer_id.as_str())?;
            let mut committed: Vec<(String, UpsertOutcome)> = Vec::new();

            for &i in chunk {
                let canonical_id = &plans[i].canonical_id;
                let properties = inputs.properties(&transaction, i, &layer_id)?;
                // The upsert diff skips the ingestion stamp and the vector. A change to
                // `embedding_config_id` or the scan keys still counts as an update, on
                // purpose.
                let non_diffable = non_diffable_keys();

                // This item was found unchanged, so it was not embedded. A node that changed since then would be
                // written with no vector. Fail loudly and let the run be sent again.
                if unchanged.contains(&i) {
                    let (_, now_outcome) =
                        transaction.predict_upsert_outcome(layer_id.as_str(), &properties, &non_diffable)?;
                    if !matches!(now_outcome, UpsertOutcome::Unchanged) {
                        return Err(IngestError::Message(format!(
                            "`{canonical_id}` changed after it was found unchanged and left unembedded. Run the ingest again"
                        )));
                    }
                }

                // This item was left unembedded because its vector was to be kept. A node that changed since then
                // would be written with no vector. Fail loudly and let the run be sent again.
                if carried.contains(&i) && !properties.contains_key("embedding") {
                    return Err(IngestError::Message(format!(
                        "`{canonical_id}` changed after it was found to keep its embedding and left unembedded. Run the ingest again"
                    )));
                }

                let (returned_cid, outcome) =
                    transaction.upsert_node(layer_id.as_str(), "Memory", properties, &non_diffable, actor)?;

                if matches!(outcome, UpsertOutcome::Unchanged) {
                    touch_unchanged(&transaction, &layer_id, &returned_cid, &plans[i], now_ms, actor)?;
                }

                if let Some(report) = batch_report.as_mut() {
                    match outcome {
                        UpsertOutcome::Created => report.created += 1,
                        UpsertOutcome::Updated => report.updated += 1,
                        UpsertOutcome::Unchanged => report.unchanged += 1,
                    }
                }

                results[i] = Some(MemoryAddResponse {
                    canonical_id: returned_cid.clone(),
                    layer_id: layer_id.clone(),
                    extracted_facts: None,
                    upsert_outcome: None,
                    rejection: None,
                });
                committed.push((returned_cid, outcome));
            }

            // Attach invocation provenance: ensure the layer-local IngestionRun node exists and link each
            // written Memory to it. The PRODUCED_BY edge is written for every item — including no-op
            // upserts — because the question this models is "what did the run touch", not "what did it
            // change".
            //
            // The report accumulates across the multiple add-batch sub-batches of one run, so the existing
            // report (written by an earlier sub-batch) is read back and this batch's tallies are merged
            // into it. A layer whose every item was rejected creates its run node here, so the rejection
            // report has a home. The report is a recorded update, so it never draws a recovery entry.
            if let Some((meta, op)) = run {
                let report = if position == last_chunk {
                    batch_report.take()
                } else {
                    None
                };
                write_run_node(&transaction, meta, op, &layer_id, report, actor, now_ms)?;

                // One audit-only entry per item, whatever the upsert outcome. A fed entry on an unchanged item
                // would re-feed it to every sync target on every run.
                let run_cid = ingestion_run_canonical_id(&meta.run_uuid, &layer_id);
                for (canonical_id, _) in &committed {
                    transaction.insert_produced_by_edge(
                        layer_id.as_str(),
                        canonical_id,
                        &run_cid,
                        "PRODUCED_BY",
                        actor,
                    )?;
                }
            }

            transaction.commit()?;
            let synced = stack.sync_layer(layer_id.as_str());

            // The data is committed whether or not the sync succeeded, so the follow-on work runs first.
            for (canonical_id, outcome) in committed {
                on_committed_write(&layer_id, &canonical_id, outcome);
            }

            synced?;
            stack.drain_after_write(layer_id.as_str())?;
        }
    }

    results
        .into_iter()
        .map(|result| result.ok_or_else(|| IngestError::Message("a batch item produced no result".to_owned())))
        .collect()
}

/// Refreshes the stamps of an item whose upsert wrote nothing.
///
/// The upsert returns `Unchanged` without writing, so the bumped `last_ingested_at` never reaches storage. The touch
/// goes through the transaction's layer session, so it commits with the rest of the item's chunk.
fn touch_unchanged(
    transaction: &LayerStack,
    layer_id: &LayerId,
    canonical_id: &str,
    plan: &BatchItemPlan,
    now_ms: i64,
    actor: &str,
) -> Result<(), IngestError> {
    // The ingestion stamp is a recomputed key, so refreshing it is the one write here that records nothing.
    transaction.touch_recomputed_keys(
        layer_id.as_str(),
        canonical_id,
        &[("last_ingested_at", grafeo::Value::Int64(now_ms))],
    )?;

    // The coordinates are outside the content diff, so a chunk that only gained or changed them is `Unchanged`
    // and is refreshed here. A coordinate the item does not name is left as it is. A change to one is a fact a
    // sync target would see, so it records an Update.
    let set: Vec<(&str, grafeo::Value)> = COORDINATE_KEYS
        .iter()
        .filter_map(|key| plan.coordinates.get(*key).map(|value| (*key, value.clone())))
        .collect();

    // An item that names coordinates names the whole set, as the changed path writes it. One it leaves out is
    // dropped, so a node whose source changed form keeps no base URL of the old one.
    let dropped: Vec<&str> = if plan.coordinates.is_empty() {
        Vec::new()
    } else {
        COORDINATE_KEYS
            .iter()
            .copied()
            .filter(|key| !plan.coordinates.contains_key(*key))
            .collect()
    };
    transaction.set_server_keys(layer_id.as_str(), canonical_id, &set, &dropped, actor)?;

    // A commit names no coordinates. Its source comes from its own stored properties, so a resend of a commit that
    // predates the stamp gains it without a rewrite.
    transaction.stamp_commit_source(layer_id.as_str(), canonical_id, actor)?;
    Ok(())
}

/// Creates the layer's `IngestionRun` node inside the transaction when the layer has none, and merges `batch_report`
/// into the node's stored report.
///
/// The report is a recorded update on the run node, whether the node was just created or already existed. The update's
/// after-image is the node as the transaction leaves it, so the copier finds nothing late.
fn write_run_node(
    transaction: &LayerStack,
    meta: &IngestionRunMeta,
    operator: &OperatorIdentity,
    layer_id: &LayerId,
    batch_report: Option<IngestionRunReport>,
    actor: &str,
    now_ms: i64,
) -> Result<(), IngestError> {
    let run_cid = ingestion_run_canonical_id(&meta.run_uuid, layer_id);
    let run_layer = transaction
        .get_layer(layer_id.as_str())
        .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
    let exists = run_layer.node_by_canonical_id(&run_cid)?.is_some();

    let merged = match batch_report {
        Some(batch_report) => {
            let stored = if exists {
                run_layer.export_subgraph(&run_cid)?.properties.get("report").cloned()
            } else {
                None
            };
            let mut report = match stored {
                Some(grafeo::Value::String(existing)) => serde_json::from_str(&existing)
                    .map_err(|e| IngestError::Message(format!("corrupt ingestion-run report on {run_cid}: {e}")))?,
                _ => IngestionRunReport::default(),
            };
            report.merge(batch_report);
            let json = serde_json::to_string(&report)
                .map_err(|e| IngestError::Message(format!("failed to encode ingestion-run report: {e}")))?;
            Some(json)
        }
        None => None,
    };

    if !exists {
        let run_props = build_ingestion_run_properties(meta, operator, layer_id, now_ms)?;
        transaction.insert_node(layer_id.as_str(), "IngestionRun", run_props, actor)?;
    }

    if let Some(json) = merged {
        transaction.set_caller_properties(
            layer_id.as_str(),
            &run_cid,
            &[("report", grafeo::Value::String(json.into()))],
            actor,
        )?;
    }
    Ok(())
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
        manager.build_layer_stack().unwrap()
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

    // ── audit entries commit with the batch ─────────────────────────

    fn layer_named(name: &str) -> LayerId {
        LayerId::new(name).unwrap()
    }

    /// An audited stack over two in-memory layers, `alice` and `bob`, with its own in-memory timeline.
    fn two_layer_stack() -> LayerStack {
        let mut stack = LayerStack::in_memory_audited();
        for (name, priority) in [("alice", 1), ("bob", 2)] {
            stack.add_layer(Box::new(elastane_layer::SeparateDbLayer::new_in_memory(
                layer_named(name),
                elastane_core::Priority::new(priority),
            )));
        }
        stack
    }

    fn doc_item_in(canonical_id: &str, body: &str, layer: &str) -> MemoryAddRequest {
        MemoryAddRequest {
            layer_id: Some(layer_named(layer)),
            ..doc_item(canonical_id, body)
        }
    }

    fn persist_into(
        stack: &mut LayerStack,
        prepared: PreparedBatch,
        on_committed_write: &mut dyn FnMut(&LayerId, &str, UpsertOutcome),
    ) -> Result<Vec<MemoryAddResponse>, IngestError> {
        let operator = local_operator();
        persist_batch(
            stack,
            prepared,
            &layer_named("alice"),
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            None,
            SecretScanPolicy::default(),
            false,
            1_000_000,
            on_committed_write,
        )
    }

    fn outbox_row_count(stack: &LayerStack, layer: &str) -> u64 {
        elastane_engine::pending_outbox_count(stack.get_layer(layer).unwrap()).unwrap()
    }

    /// The entries of one entity that the change feed serves.
    fn fed_entries(timeline: &Timeline, cid: &str) -> Vec<elastane_timeline::ChangelogEntry> {
        let mut entries = timeline.query_entity(cid).unwrap();
        entries.retain(|entry| !entry.audit_only);
        entries
    }

    /// The entries of one entity that the change feed never serves.
    fn audit_only_entries(timeline: &Timeline, cid: &str) -> Vec<elastane_timeline::ChangelogEntry> {
        let mut entries = timeline.query_entity(cid).unwrap();
        entries.retain(|entry| entry.audit_only);
        entries
    }

    /// Catches a batch that opens one transaction for all its items, which files the second layer's entries under the
    /// first layer's outbox, and an item order that follows the grouping instead of the request. It cannot show the
    /// outbox rows themselves, since the batch copies them before it returns. The outbox key names the layer a row
    /// was filed under.
    #[test]
    fn a_batch_naming_two_layers_files_each_layers_entries_in_that_layers_outbox_and_keeps_item_order() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let (a1, b1, a2) = (
            "ingest:doc:docs:a.md:one",
            "ingest:doc:docs:b.md:one",
            "ingest:doc:docs:a.md:two",
        );
        let prepared = prepare(
            vec![
                doc_item(a1, "a one"),
                doc_item_in(b1, "b one", "bob"),
                doc_item(a2, "a two"),
            ],
            &layer_named("alice"),
        );

        let results = persist_into(&mut stack, prepared, &mut |_, _, _| {}).unwrap();

        let answered: Vec<_> = results
            .iter()
            .map(|r| (r.canonical_id.as_str(), r.layer_id.as_str()))
            .collect();
        assert_eq!(answered, [(a1, "alice"), (b1, "bob"), (a2, "alice")]);

        for (cid, layer) in [(a1, "alice"), (b1, "bob"), (a2, "alice")] {
            let entries = timeline.query_entity(cid).unwrap();
            assert_eq!(
                entries.len(),
                2,
                "a create and the audit-only run link: {cid}: {entries:?}"
            );
            for entry in &entries {
                assert_eq!(entry.layer.as_str(), layer, "{cid}");
                let key = entry.outbox_key.as_deref().expect("an outbox entry carries its key");
                assert!(key.starts_with(&format!("[\"{layer}\",")), "{cid}: {key}");
            }
            assert_eq!(fed_entries(&timeline, cid).len(), 1, "{cid}");
            assert_eq!(audit_only_entries(&timeline, cid).len(), 1, "{cid}");
        }
        for layer in ["alice", "bob"] {
            let run_cid = ingestion_run_canonical_id(RUN_UUID, &layer_named(layer));
            let entries = timeline.query_entity(&run_cid).unwrap();
            assert_eq!(
                entries.len(),
                2,
                "a create and the report's update: {run_cid}: {entries:?}"
            );
            assert!(
                entries.iter().all(|entry| entry.layer.as_str() == layer),
                "the run node belongs to its layer"
            );
            assert_eq!(outbox_row_count(&stack, layer), 0);
        }
    }

    /// Catches an item that fails mid-batch and leaves its earlier items' data or entries behind. A rollback must
    /// remove both together.
    #[test]
    fn a_refused_item_rolls_back_the_transaction_with_its_data_and_entries() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let (first, second) = ("ingest:doc:docs:a.md:one", "ingest:doc:docs:a.md:two");
        let mut prepared = prepare(
            vec![doc_item(first, "one"), doc_item(second, "two")],
            &layer_named("alice"),
        );
        // The second item claims it was found unchanged and left unembedded. It is new, so the write is refused.
        prepared.unchanged.insert(1);

        let error = persist_into(&mut stack, prepared, &mut |_, _, _| {}).unwrap_err();

        assert!(
            matches!(&error, IngestError::Message(message) if message.contains("changed after it was found unchanged")),
            "{error}"
        );
        let alice = stack.get_layer("alice").unwrap();
        assert!(alice.node_by_canonical_id(first).unwrap().is_none());
        assert!(
            alice
                .node_by_canonical_id(&ingestion_run_canonical_id(RUN_UUID, &layer_named("alice")))
                .unwrap()
                .is_none()
        );
        assert_eq!(outbox_row_count(&stack, "alice"), 0);
        assert!(timeline.query_entity(first).unwrap().is_empty());
    }

    /// Catches a copy failure after the commit that is reported as a failed write, or that loses the entries. The data
    /// is durable, so the error says so and the entries wait in the outbox. A later batch to the layer is refused
    /// with nothing written.
    #[test]
    fn a_copy_failure_after_the_commit_reports_written_with_audit_entries_pending() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        timeline.db().fence("timeline unavailable");
        let cid = "ingest:doc:docs:a.md:one";
        let mut hooked = Vec::new();

        let error = persist_into(
            &mut stack,
            prepare(vec![doc_item(cid, "one")], &layer_named("alice")),
            &mut |layer, cid, _| hooked.push((layer.as_str().to_owned(), cid.to_owned())),
        )
        .unwrap_err();

        let IngestError::Engine(engine) = &error else {
            panic!("{error:?}");
        };
        assert!(
            matches!(
                engine,
                elastane_engine::Error::AuditEntriesPending {
                    before_write: false,
                    ..
                }
            ),
            "{engine:?}"
        );
        assert!(error.to_string().contains("durable"), "{error}");
        assert!(
            stack
                .get_layer("alice")
                .unwrap()
                .node_by_canonical_id(cid)
                .unwrap()
                .is_some()
        );
        assert!(outbox_row_count(&stack, "alice") > 0);
        assert_eq!(
            hooked,
            [("alice".to_owned(), cid.to_owned())],
            "follow-on work still runs"
        );

        let refused = persist_into(
            &mut stack,
            prepare(vec![doc_item("ingest:doc:docs:a.md:two", "two")], &layer_named("alice")),
            &mut |_, _, _| {},
        )
        .unwrap_err();
        assert!(
            matches!(
                &refused,
                IngestError::Engine(elastane_engine::Error::AuditEntriesPending { before_write: true, .. })
            ),
            "{refused:?}"
        );
        assert!(
            stack
                .get_layer("alice")
                .unwrap()
                .node_by_canonical_id("ingest:doc:docs:a.md:two")
                .unwrap()
                .is_none()
        );
    }

    fn persist_in_chunks_of(
        chunk_size: usize,
        stack: &mut LayerStack,
        prepared: PreparedBatch,
    ) -> Result<Vec<MemoryAddResponse>, IngestError> {
        let operator = local_operator();
        persist_batch_in_chunks(
            chunk_size,
            stack,
            prepared,
            &layer_named("alice"),
            Some(&run_meta()),
            Some(&operator),
            &operator.identity,
            None,
            SecretScanPolicy::default(),
            false,
            1_000_000,
            &mut |_, _, _| {},
        )
    }

    fn five_items() -> Vec<(String, MemoryAddRequest)> {
        (0..5)
            .map(|n| {
                let cid = format!("ingest:doc:docs:a.md:s{n}");
                let item = doc_item(&cid, &format!("body {n}"));
                (cid, item)
            })
            .collect()
    }

    fn stored_report(stack: &LayerStack) -> Option<String> {
        let run_cid = ingestion_run_canonical_id(RUN_UUID, &layer_named("alice"));
        match stack
            .get_layer("alice")
            .unwrap()
            .export_subgraph(&run_cid)
            .unwrap()
            .properties
            .get("report")
        {
            Some(grafeo::Value::String(report)) => Some(report.to_string()),
            _ => None,
        }
    }

    const SOURCE: &str = "@repo/github.com/org/docs";

    fn recovery_entries(timeline: &Timeline) -> Vec<elastane_timeline::ChangelogEntry> {
        timeline.query_actor("outbox-recovery", std::time::UNIX_EPOCH).unwrap()
    }

    /// Catches an unchanged item whose stamp or coordinate touch is a raw write the copier reads as a late write, and
    /// a changed coordinate that no entry records. The first run creates the chunks, and the second run sends them
    /// again with new coordinates for one of them.
    #[test]
    fn an_ingest_run_over_unchanged_items_records_no_recovery_entry() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let items = vec![
            doc_item_at("ingest:doc:docs:a.md:s0", "zero", SOURCE, "a.md"),
            doc_item_at("ingest:doc:docs:a.md:s1", "one", SOURCE, "a.md"),
        ];

        let prepared = prepare(items.clone(), &layer_named("alice"));
        persist_in_chunks_of(WRITE_CHUNK_SIZE, &mut stack, prepared).unwrap();

        let mut resent = items;
        resent[1] = doc_item_at("ingest:doc:docs:a.md:s1", "one", SOURCE, "moved.md");
        let prepared = prepare(resent, &layer_named("alice"));
        persist_in_chunks_of(WRITE_CHUNK_SIZE, &mut stack, prepared).unwrap();

        assert!(
            recovery_entries(&timeline).is_empty(),
            "{:?}",
            recovery_entries(&timeline)
        );
        assert_eq!(
            fed_entries(&timeline, "ingest:doc:docs:a.md:s0").len(),
            1,
            "an unchanged chunk with unchanged coordinates feeds nothing after its create"
        );
        let moved = fed_entries(&timeline, "ingest:doc:docs:a.md:s1");
        assert_eq!(moved.len(), 2, "{moved:?}");
        assert!(moved[1].after.as_ref().unwrap().to_string().contains("moved.md"));
        assert_eq!(outbox_row_count(&stack, "alice"), 0);
    }

    /// Catches a run link filed in the fed form, which would re-feed every item of a re-ingest to every sync target.
    /// The links go to the run node of each run, so the same items gain one link per run. The change feed must serve
    /// none of them. It cannot show how a rule's conflict strategy treats a fed link.
    #[test]
    fn a_re_ingest_of_unchanged_items_feeds_nothing() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let alice = layer_named("alice");
        let cids = ["ingest:doc:docs:a.md:s0", "ingest:doc:docs:a.md:s1"];
        let items: Vec<_> = cids.iter().map(|cid| doc_item(cid, "same body")).collect();

        persist_in_chunks_of(WRITE_CHUNK_SIZE, &mut stack, prepare(items.clone(), &alice)).unwrap();
        let fed_after_first_run = timeline.latest_layer_entry_id(&alice).unwrap().unwrap();

        persist_in_chunks_of(WRITE_CHUNK_SIZE, &mut stack, prepare(items, &alice)).unwrap();

        assert!(
            timeline
                .query_layer_after_entry_id(&alice, fed_after_first_run)
                .unwrap()
                .iter()
                .all(|entry| entry.entity_id == ingestion_run_canonical_id(RUN_UUID, &alice)),
            "only the run node's own report may follow, and the items feed nothing"
        );
        for cid in cids {
            assert_eq!(fed_entries(&timeline, cid).len(), 1, "{cid}: the create only");
            assert_eq!(audit_only_entries(&timeline, cid).len(), 2, "{cid}: one link per run");
        }
        assert!(recovery_entries(&timeline).is_empty());
    }

    /// Catches a batch that names one canonical ID twice, first created and then unchanged with other coordinates.
    /// The create is still pending when the coordinate write lands, so a raw write would draw a recovery entry.
    #[test]
    fn a_batch_naming_one_id_twice_with_other_coordinates_records_an_update_and_no_recovery_entry() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let cid = "ingest:doc:docs:a.md:s0";
        let prepared = prepare(
            vec![
                doc_item_at(cid, "zero", SOURCE, "a.md"),
                doc_item_at(cid, "zero", SOURCE, "moved.md"),
            ],
            &layer_named("alice"),
        );

        persist_in_chunks_of(WRITE_CHUNK_SIZE, &mut stack, prepared).unwrap();

        assert!(
            recovery_entries(&timeline).is_empty(),
            "{:?}",
            recovery_entries(&timeline)
        );
        let history = fed_entries(&timeline, cid);
        assert_eq!(history.len(), 2, "{history:?}");
        assert_eq!(history[0].action, elastane_timeline::ChangeAction::Create);
        assert_eq!(history[1].action, elastane_timeline::ChangeAction::Update);
        assert!(history[1].after.as_ref().unwrap().to_string().contains("moved.md"));
    }

    /// Catches a chunked batch that writes the report in a chunk before the last, or that draws a recovery entry for
    /// the run node whose create and report sit in different transactions.
    #[test]
    fn a_batch_over_several_chunks_writes_the_report_in_the_last_one_and_draws_no_recovery_entry() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let items = five_items();
        let prepared = prepare(
            items.iter().map(|(_, item)| item.clone()).collect(),
            &layer_named("alice"),
        );

        persist_in_chunks_of(2, &mut stack, prepared).unwrap();

        for (cid, _) in &items {
            assert_eq!(fed_entries(&timeline, cid).len(), 1, "{cid}");
        }
        let run_cid = ingestion_run_canonical_id(RUN_UUID, &layer_named("alice"));
        let history = timeline.query_entity(&run_cid).unwrap();
        assert_eq!(history.len(), 2, "{history:?}");
        assert!(
            !history[0].after.as_ref().unwrap().to_string().contains("report"),
            "the first chunk creates the node before the report is known"
        );
        assert_eq!(history[1].action, elastane_timeline::ChangeAction::Update);
        assert!(
            history[1].after.as_ref().unwrap().to_string().contains("report"),
            "the last chunk records the report as an update"
        );
        assert!(
            recovery_entries(&timeline).is_empty(),
            "{:?}",
            recovery_entries(&timeline)
        );
        let report = stored_report(&stack).expect("the last chunk writes the report");
        assert!(report.contains("\"created\":5"), "{report}");
        assert_eq!(outbox_row_count(&stack, "alice"), 0);
    }

    /// Catches a failed chunk that takes earlier chunks down with it, or that leaves its own items behind. The failing
    /// chunk is the last, so the report is never written.
    #[test]
    fn a_failed_chunk_rolls_back_and_earlier_chunks_stay_committed() {
        let mut stack = two_layer_stack();
        let timeline = stack.timeline().unwrap().unwrap();
        let items = five_items();
        let mut prepared = prepare(
            items.iter().map(|(_, item)| item.clone()).collect(),
            &layer_named("alice"),
        );
        prepared.unchanged.insert(4);

        let error = persist_in_chunks_of(2, &mut stack, prepared).unwrap_err();

        assert!(
            matches!(&error, IngestError::Message(message) if message.contains("changed after it was found unchanged")),
            "{error}"
        );
        let alice = stack.get_layer("alice").unwrap();
        for (n, (cid, _)) in items.iter().enumerate() {
            let live = alice.node_by_canonical_id(cid).unwrap().is_some();
            assert_eq!(live, n < 4, "{cid}");
            assert_eq!(fed_entries(&timeline, cid).len(), usize::from(n < 4), "{cid}");
            assert_eq!(audit_only_entries(&timeline, cid).len(), usize::from(n < 4), "{cid}");
        }
        assert!(stored_report(&stack).is_none(), "the report belongs to the last chunk");
        assert_eq!(outbox_row_count(&stack, "alice"), 0);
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

    // ── commit source ────────────────────────────────────────────────

    const COMMIT_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn commit_item(canonical_id: &str, repository: &str, sha: &str) -> MemoryAddRequest {
        item_with(
            canonical_id,
            "a commit",
            serde_json::json!({"repository": repository, "commit_sha": sha}),
        )
    }

    fn prepare_err(
        items: Vec<MemoryAddRequest>,
        policy: SecretScanPolicy,
        provider: &Arc<dyn EmbeddingProvider>,
        dry_run: bool,
    ) -> IngestError {
        let layer = LayerId::new(LAYER).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        match rt.block_on(prepare_batch(
            items,
            &[],
            policy,
            64,
            &layer,
            Some(provider),
            None,
            None,
            dry_run,
        )) {
            Ok(_) => panic!("expected the batch to be refused"),
            Err(e) => e,
        }
    }

    /// Catches an add-batch that embeds, or writes, a commit the stack would refuse. The refusal names the item and
    /// both IDs, a dry run predicts it, and the provider is never called.
    #[test]
    fn a_batch_with_a_commit_that_does_not_rebuild_its_id_is_refused_before_embedding() {
        let provider = CountingProvider::new();
        let dyn_provider: Arc<dyn EmbeddingProvider> = provider.clone();
        let id = format!("ingest:commit:web:{COMMIT_SHA}");
        for dry_run in [false, true] {
            let items = vec![doc_item("ingest:doc:ok", "fine"), commit_item(&id, "api", COMMIT_SHA)];
            let error = prepare_err(items, SecretScanPolicy::default(), &dyn_provider, dry_run);
            assert!(matches!(error, IngestError::Invalid(_)), "{error}");
            let message = error.to_string();
            assert!(message.starts_with("item[1]: "), "{message}");
            assert!(message.contains(&id), "{message}");
            assert!(
                message.contains(&format!("ingest:commit:api:{COMMIT_SHA}")),
                "{message}"
            );
        }
        assert_eq!(provider.texts(), 0);
    }

    /// Catches a refusal that repeats the bytes a redaction took out. The fixture's ID holds the same secret as its
    /// `repository`, which the scan rewrites. The ID is not scanned, so the stored values no longer rebuild it.
    #[test]
    fn a_commit_whose_repository_is_redacted_is_refused_without_repeating_the_secret() {
        let provider = CountingProvider::new();
        let dyn_provider: Arc<dyn EmbeddingProvider> = provider.clone();
        let repository = format!("build {SYNTHETIC_AKIA_KEY}");
        let id = format!("ingest:commit:{repository}:{COMMIT_SHA}");

        let error = prepare_err(
            vec![commit_item(&id, &repository, COMMIT_SHA)],
            SecretScanPolicy::Redact,
            &dyn_provider,
            false,
        );

        let message = error.to_string();
        assert!(message.starts_with("item[0]: "), "{message}");
        assert!(message.contains("rebuild"), "{message}");
        assert!(message.contains("REDACTED"), "{message}");
        assert!(!message.contains(SYNTHETIC_AKIA_KEY), "{message}");
        assert_eq!(provider.texts(), 0);
    }

    /// Catches a commit check that fails the batch for an item the scan already rejected. Under the reject policy, the
    /// other items still land.
    #[test]
    fn a_scan_rejected_commit_is_skipped_by_the_check_and_the_rest_of_the_batch_proceeds() {
        let layer = LayerId::new(LAYER).unwrap();
        let repository = format!("build {SYNTHETIC_AKIA_KEY}");
        let rejected = commit_item(&format!("ingest:commit:other:{COMMIT_SHA}"), &repository, COMMIT_SHA);
        let good_sha = "f".repeat(40);
        let good = commit_item(&format!("ingest:commit:web:{good_sha}"), "web", &good_sha);

        let prepared = prepare_with(vec![rejected, good], &layer, SecretScanPolicy::Reject).unwrap();

        assert!(matches!(prepared.outcomes[0], DocumentScanOutcome::Reject { .. }));
        assert!(!matches!(prepared.outcomes[1], DocumentScanOutcome::Reject { .. }));
    }

    /// Catches an add-batch that writes a commit without its source, or a caller key that sets the source itself.
    #[test]
    fn an_added_commit_is_stamped_and_caller_metadata_cannot_set_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let id = format!("ingest:commit:github.com/org/web:{COMMIT_SHA}");

        persist(
            dir.path(),
            &layer_id,
            vec![commit_item(&id, "github.com/org/web", COMMIT_SHA)],
            &run_meta(),
            &local_operator(),
            false,
            1_000,
        );
        assert_eq!(
            exported(dir.path(), &id)["_coord_source"],
            grafeo::Value::String("@repo/github.com/org/web".into())
        );

        let mut forged = commit_item(&id, "github.com/org/web", COMMIT_SHA);
        forged
            .metadata
            .as_mut()
            .unwrap()
            .insert("_coord_source".to_owned(), serde_json::json!("@repo/other"));
        let error = prepare_with(vec![forged], &layer_id, SecretScanPolicy::default())
            .err()
            .expect("a caller key may not set the source");
        assert!(error.to_string().contains("_coord_source"), "{error}");
    }

    /// Catches a single add that lets a caller name a commit ID, which the batch path alone may do.
    #[test]
    fn a_single_add_refuses_a_commit_canonical_id() {
        let request = MemoryAddRequest {
            content: "a commit".to_owned(),
            canonical_id: Some(format!("ingest:commit:web:{COMMIT_SHA}")),
            layer_id: None,
            actor: "tester".to_owned(),
            memory_type: None,
            metadata: None,
            infer: Some(false),
            decree_strength: None,
            write_revision: None,
            coordinates: None,
        };
        let error = crate::memory_write::validate_single_add(&request).unwrap_err();
        assert!(matches!(error, IngestError::Invalid(_)), "{error}");
    }

    /// Catches a resend that rewrites a commit stored before the stamp, which would drop its vector, or one that
    /// never gains the key. The resend is Unchanged and the stored vector stays.
    #[test]
    fn a_resent_unstamped_commit_gains_its_source_and_keeps_its_vector() {
        let dir = tempfile::tempdir().unwrap();
        let layer_id = create_layer(dir.path());
        let id = format!("ingest:commit:web:{COMMIT_SHA}");
        let vector = grafeo::Value::from(&[0.5_f32, 0.5, 0.5][..]);
        {
            let mut manager = open_manager(dir.path());
            let stack = build_stack(&mut manager);
            let item = commit_item(&id, "web", COMMIT_SHA);
            let prepared = prepare_with(vec![item], &layer_id, SecretScanPolicy::default()).unwrap();
            let mut properties = item_properties(
                &prepared.items[0],
                &prepared.outcomes[0],
                &prepared.plans[0],
                &prepared.metadata_hits[0],
                SecretScanPolicy::default(),
                None,
                None,
                Some(1_000),
                None,
            );
            properties.insert("embedding".to_owned(), vector.clone());
            stack
                .get_layer(LAYER)
                .unwrap()
                .insert_node("Memory", properties)
                .unwrap();
        }
        assert!(!exported(dir.path(), &id).contains_key("_coord_source"));

        let results = persist(
            dir.path(),
            &layer_id,
            vec![commit_item(&id, "web", COMMIT_SHA)],
            &run_meta(),
            &local_operator(),
            false,
            2_000,
        );

        assert_eq!(results.len(), 1);
        let stored = exported(dir.path(), &id);
        assert_eq!(stored["_coord_source"], grafeo::Value::String("@repo/web".into()));
        assert_eq!(stored["embedding"], vector);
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
