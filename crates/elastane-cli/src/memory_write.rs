//! Shared write service for single add, update and batch persistence.
//!
//! The HTTP handlers for `/memory/add` and `/memory/update` are thin adapters over this module,
//! and `memory_ingest` builds its batch items with the same functions. Each rule lives once here:
//! which metadata keys a caller may set, how an ID is decided, how metadata becomes typed values,
//! which server-written keys a write carries forward, and how the secret scan covers the body and
//! the metadata together.

use std::collections::HashMap;

use elastane_core::{
    DecreeStrength, RESERVED_CANONICAL_ID_PREFIXES, ServerKeyClass, has_reserved_id_prefix, json_to_grafeo,
    server_key_class,
};
use elastane_engine::UpsertOutcome;
use elastane_layer::AGREEMENT_PROVENANCE_KEYS;
use elastane_protocol::{MemoryAddRequest, MemoryUpdateRequest};
use elastane_secret_scanner::{Allowlist, Hit, SecretScanPolicy};
use grafeo::Value;

use crate::memory_ingest::IngestError;
use crate::secret_scan::{self, PersistedScanHit, RejectionDetails};

/// The longest metadata `canonical_id`, in bytes. Matches the cap on ingestion's deterministic IDs.
pub(crate) const MAX_METADATA_CANONICAL_ID_BYTES: usize = 2048;

/// The prefixes a metadata `canonical_id` may carry. Ingestion sends its
/// `ingest:doc:` and `ingest:commit:` IDs this way.
pub(crate) const METADATA_CANONICAL_ID_PREFIXES: &[&str] = &["ingest:"];

/// The longest caller-chosen `canonical_id` field, in bytes.
pub(crate) const MAX_CALLER_CANONICAL_ID_BYTES: usize = 256;

const CANONICAL_ID_KEY: &str = "canonical_id";

fn reserved_prefix_list() -> String {
    RESERVED_CANONICAL_ID_PREFIXES
        .iter()
        .map(|p| format!("`{p}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuses a change to a node that a pipeline owns, through a memory tool.
///
/// Ingest, the page tools and the page-unit path each write their nodes themselves. A memory tool that changed one
/// would be undone by the pipeline's next run. For a page it would also leave a text that no write produced, because
/// a page is a set of sections that change together. The error names the path that owns removal.
///
/// `memory_clear_decree` is not a memory change in this sense, and does not call this.
pub(crate) fn refuse_pipeline_owned_id(canonical_id: &str, tool: &str) -> Result<(), IngestError> {
    match elastane_core::memory_tool_refusal(canonical_id) {
        Some(refusal) => Err(IngestError::Invalid(format!(
            "`{canonical_id}` is {}, and `{tool}` does not change it. {}",
            refusal.owner, refusal.remedy
        ))),
        None => Ok(()),
    }
}

/// Refuses a `write_revision` newer than this build speaks.
///
/// An absent revision is accepted, since older clients omit it.
pub(crate) fn check_write_revision(revision: Option<u32>) -> Result<(), IngestError> {
    match revision {
        Some(r) if r > elastane_protocol::WRITE_REVISION => Err(IngestError::Invalid(format!(
            "`write_revision` {r} is newer than this server supports ({}): upgrade the server",
            elastane_protocol::WRITE_REVISION
        ))),
        _ => Ok(()),
    }
}

/// Refuses a metadata key the server writes itself.
///
/// The check runs before any write. It refuses every key starting with `_`, every key starting
/// with `secret_scan_`, and the bare server-written keys. `canonical_id` is among them. Add-batch
/// checks its own `canonical_id` separately and passes the rest of its keys through here.
///
/// The error names the key and never a value. Several bad keys report the first in sorted order,
/// so a repeat request gets the same answer.
pub(crate) fn gate_metadata_keys<'a>(keys: impl IntoIterator<Item = &'a String>) -> Result<(), IngestError> {
    let mut refused: Vec<&String> = keys.into_iter().filter(|k| server_key_class(k).is_some()).collect();
    refused.sort();
    match refused.first() {
        None => Ok(()),
        Some(key) if key.as_str() == CANONICAL_ID_KEY => Err(IngestError::Invalid(
            "metadata key `canonical_id` is only accepted on add-batch, as a string starting with `ingest:`".to_owned(),
        )),
        Some(key) => Err(IngestError::Invalid(format!(
            "metadata key `{key}` is reserved: the server writes it, so a caller cannot set it"
        ))),
    }
}

/// Gates a caller's metadata and converts it to typed values.
///
/// Used by single add (including its `infer` branch) and update. A metadata
/// `canonical_id` is refused here.
pub(crate) fn caller_metadata_to_properties(
    metadata: Option<HashMap<String, serde_json::Value>>,
) -> Result<HashMap<String, Value>, IngestError> {
    let metadata = metadata.unwrap_or_default();
    gate_metadata_keys(metadata.keys())?;
    Ok(metadata.into_iter().map(|(k, v)| (k, json_to_grafeo(v))).collect())
}

/// Checks the shape rules every caller-supplied ID shares.
///
/// The ID must not be empty, padded with whitespace, or hold control characters, and it must fit
/// within `cap` bytes. The error names `what` and never repeats the ID.
fn check_id_text(id: &str, what: &str, cap: usize) -> Result<(), IngestError> {
    if id.is_empty() {
        return Err(IngestError::Invalid(format!("{what} must not be empty")));
    }
    if id.trim() != id {
        return Err(IngestError::Invalid(format!(
            "{what} must not have leading or trailing whitespace"
        )));
    }
    if id.chars().any(char::is_control) {
        return Err(IngestError::Invalid(format!(
            "{what} must not contain control characters"
        )));
    }
    if id.len() > cap {
        return Err(IngestError::Invalid(format!(
            "{what} is {} bytes, over the {cap} byte cap",
            id.len()
        )));
    }
    Ok(())
}

/// Checks the `canonical_id` request field and returns it.
///
/// The field is capped at [`MAX_CALLER_CANONICAL_ID_BYTES`] bytes and refuses every reserved
/// prefix. The error never repeats the ID.
pub(crate) fn validate_caller_canonical_id(id: &str) -> Result<String, IngestError> {
    check_id_text(id, "`canonical_id`", MAX_CALLER_CANONICAL_ID_BYTES)?;
    if has_reserved_id_prefix(id) {
        return Err(IngestError::Invalid(format!(
            "`canonical_id` must not start with a reserved prefix: {}",
            reserved_prefix_list()
        )));
    }
    Ok(id.to_owned())
}

/// Refuses a request that sets `canonical_id` both as a field and in metadata.
fn check_one_id_source(item: &MemoryAddRequest) -> Result<(), IngestError> {
    let in_metadata = item.metadata.as_ref().is_some_and(|m| m.contains_key(CANONICAL_ID_KEY));
    if item.canonical_id.is_some() && in_metadata {
        return Err(IngestError::Invalid(
            "`canonical_id` is set both as a field and in `metadata`: use the field and drop the metadata key"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Checks a single add and returns the ID the caller chose, if any.
///
/// `infer` names its facts by content, so it refuses a caller `canonical_id` and any `metadata`,
/// even an empty map. Both checks run before the secret scan and the extraction call, so a refused
/// request never reaches the LLM.
pub(crate) fn validate_single_add(request: &MemoryAddRequest) -> Result<Option<String>, IngestError> {
    check_write_revision(request.write_revision)?;
    if request.coordinates.is_some() {
        return Err(IngestError::Invalid(
            "`coordinates` belongs on an add-batch item, not on a single add".to_owned(),
        ));
    }
    if request.infer.unwrap_or(false) {
        if request.canonical_id.is_some() {
            return Err(IngestError::Invalid(
                "`canonical_id` cannot be combined with `infer`: infer names its facts by content. Drop one of the two"
                    .to_owned(),
            ));
        }
        if request.metadata.is_some() {
            return Err(IngestError::Invalid(
                "`metadata` cannot be combined with `infer`: infer stores new facts and skips existing ones, so the keys would apply only sometimes. Drop one of the two"
                    .to_owned(),
            ));
        }
    }
    check_one_id_source(request)?;
    request
        .canonical_id
        .as_deref()
        .map(validate_caller_canonical_id)
        .transpose()
}

/// Checks a batch item's metadata `canonical_id` and returns it.
///
/// It must be a string with an accepted prefix, at most [`MAX_METADATA_CANONICAL_ID_BYTES`] bytes,
/// and neither empty, padded with whitespace, nor holding control characters. The error never
/// repeats the ID.
fn validate_metadata_canonical_id(value: &serde_json::Value) -> Result<String, IngestError> {
    let Some(id) = value.as_str() else {
        return Err(IngestError::Invalid(
            "metadata `canonical_id` must be a string".to_owned(),
        ));
    };
    check_id_text(id, "metadata `canonical_id`", MAX_METADATA_CANONICAL_ID_BYTES)?;
    if !METADATA_CANONICAL_ID_PREFIXES.iter().any(|p| id.starts_with(p)) {
        return Err(IngestError::Invalid(format!(
            "metadata `canonical_id` must start with one of: {}",
            METADATA_CANONICAL_ID_PREFIXES
                .iter()
                .map(|p| format!("`{p}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(id.to_owned())
}

/// What validation decided for one batch item.
#[derive(Debug)]
pub(crate) struct BatchItemPlan {
    /// The ID the item is written under. Decided once, here.
    pub canonical_id: String,
    /// The item's caller keys as typed values, without `canonical_id`.
    pub caller_keys: HashMap<String, Value>,
    /// The item's source coordinates as the server-written keys they become, checked against the item's ID. Empty when
    /// the item names none.
    pub coordinates: HashMap<String, Value>,
}

/// The most bytes a coordinate may take. A path is bounded by a doc ID, which caps at 2048 bytes.
const MAX_COORDINATE_BYTES: usize = 2048;

/// Checks an item's source coordinates against its ID and returns the server keys they become.
///
/// Coordinates belong on a document chunk, whose ID starts with `ingest:doc:`. A doc source must be a repo or corpus
/// first segment. A path-form ID starts `ingest:doc:{source}:{path}:`, and the coordinates must name the same source
/// and path. That keeps a client from filing a page under another source or path than its ID names. A page-ID chunk's
/// ID holds neither, so they cannot be checked for it. A connector source is `{source_system}:{source_collection}`
/// with a base URL, and its ID must be `ingest:doc:{source_system}:{page ID}:` with a system that is no repo or corpus.
/// The error never repeats a value in full.
fn plan_coordinates(
    coordinates: Option<&elastane_protocol::SourceCoordinates>,
    canonical_id: &str,
) -> Result<HashMap<String, Value>, IngestError> {
    let Some(c) = coordinates else {
        return Ok(HashMap::new());
    };
    let bad = |reason: &str| IngestError::Invalid(format!("`coordinates` {reason}"));
    for (name, value) in [("source", c.source.as_str()), ("path", c.path.as_str())] {
        if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
            return Err(bad(&format!(
                "`{name}` must not be empty, padded with whitespace, or hold control characters"
            )));
        }
        if value.len() > MAX_COORDINATE_BYTES {
            return Err(bad(&format!("`{name}` is over the {MAX_COORDINATE_BYTES} byte cap")));
        }
    }
    let Some(rest) = canonical_id.strip_prefix(elastane_core::DOC_CANONICAL_ID_PREFIX) else {
        return Err(bad("belongs on a document chunk, whose ID starts with `ingest:doc:`"));
    };
    let first_segment = rest.split(':').next().unwrap_or_default();
    if let Some(url) = &c.base_url {
        if url.is_empty() || url.len() > MAX_COORDINATE_BYTES || url.chars().any(char::is_control) {
            return Err(bad(
                "`base_url` must be non-empty, without control characters, and within the byte cap",
            ));
        }
        // A connector's page ID is the path, and its system is the source's first part.
        let Some((system, _collection)) = c.source.split_once(':') else {
            return Err(bad(
                "`source` for a connector must be `{source_system}:{source_collection}`",
            ));
        };
        // A connector page's ID starts with its system and page ID. A repo or corpus first segment would put a
        // connector's coordinates on a doc chunk.
        if elastane_core::is_scoped_first_segment(system) || elastane_core::is_scoped_first_segment(first_segment) {
            return Err(bad("for a connector cannot name a repo or corpus"));
        }
        let expected = format!("{}{system}:{}:", elastane_core::DOC_CANONICAL_ID_PREFIX, c.path);
        if !canonical_id.starts_with(&expected) {
            return Err(bad("names a connector page that is not the page the item's ID names"));
        }
    } else {
        if !elastane_core::is_scoped_first_segment(&c.source) {
            return Err(bad("`source` for a doc must start with `@repo/` or `@corpus/`"));
        }
        // A path-form ID is `ingest:doc:{source}:{path}:{anchor}`, so it names both. A page-ID chunk's ID starts with
        // its source system and page ID, so neither the repo nor the path is in it and there is nothing to compare.
        // The server cannot check those. A writer to the layer can already write any item to it.
        if elastane_core::is_scoped_first_segment(first_segment) {
            let expected = format!("{}{}:{}:", elastane_core::DOC_CANONICAL_ID_PREFIX, c.source, c.path);
            if !canonical_id.starts_with(&expected) {
                return Err(bad(
                    "`source` and `path` are not the repo or corpus and path the item's ID names",
                ));
            }
        }
    }
    let mut keys = HashMap::from([
        (
            elastane_core::COORDINATE_SOURCE_KEY.to_owned(),
            Value::String(c.source.as_str().into()),
        ),
        (
            elastane_core::COORDINATE_PATH_KEY.to_owned(),
            Value::String(c.path.as_str().into()),
        ),
    ]);
    if let Some(url) = &c.base_url {
        keys.insert(
            elastane_core::COORDINATE_BASE_URL_KEY.to_owned(),
            Value::String(url.as_str().into()),
        );
    }
    Ok(keys)
}

/// Validates one add-batch item and decides its ID.
///
/// The item's ID is its validated `canonical_id` field, else its validated metadata `canonical_id`,
/// else a fresh UUID. Batch refuses `infer: true`, `decree_strength` and a per-item
/// `write_revision`. It ignored the first two before, silently. Nothing is written, so a caller
/// can validate every item first.
pub(crate) fn plan_batch_item(item: &MemoryAddRequest) -> Result<BatchItemPlan, IngestError> {
    if item.write_revision.is_some() {
        return Err(IngestError::Invalid(
            "`write_revision` belongs on the batch request, not on an item".to_owned(),
        ));
    }
    check_one_id_source(item)?;
    if item.infer.unwrap_or(false) {
        return Err(IngestError::Invalid("`infer` is not supported on add-batch".to_owned()));
    }
    if item.decree_strength.is_some() {
        return Err(IngestError::Invalid(
            "`decree_strength` is not supported on add-batch".to_owned(),
        ));
    }

    let mut canonical_id = item
        .canonical_id
        .as_deref()
        .map(validate_caller_canonical_id)
        .transpose()?;
    let mut caller_keys = HashMap::new();
    if let Some(metadata) = &item.metadata {
        gate_metadata_keys(metadata.keys().filter(|k| k.as_str() != CANONICAL_ID_KEY))?;
        if let Some(value) = metadata.get(CANONICAL_ID_KEY) {
            canonical_id = Some(validate_metadata_canonical_id(value)?);
        }
        for (k, v) in metadata {
            if k != CANONICAL_ID_KEY {
                caller_keys.insert(k.clone(), json_to_grafeo(v.clone()));
            }
        }
    }
    let canonical_id = canonical_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let coordinates = plan_coordinates(item.coordinates.as_ref(), &canonical_id)?;
    Ok(BatchItemPlan {
        canonical_id,
        caller_keys,
        coordinates,
    })
}

/// The body and metadata of one write after the secret scan.
pub(crate) struct ScannedWrite {
    /// The body, redacted when the policy says so.
    pub content: String,
    /// The caller keys, with nested strings redacted when the policy says so.
    pub metadata: HashMap<String, Value>,
    /// The body's hits and the metadata's hits, in one list.
    pub hits: Vec<PersistedScanHit>,
}

/// The result of scanning metadata alone.
pub(crate) enum MetadataScan {
    /// The scan passed, or redacted and flagged. The hits are for persisting.
    Hits(Vec<PersistedScanHit>),
    /// The policy rejects the write.
    Rejected(RejectionDetails),
}

/// Scans every string in the metadata values, including strings nested in lists and maps.
/// Redaction rewrites `metadata` in place.
pub(crate) async fn scan_caller_metadata(
    metadata: &mut HashMap<String, Value>,
    allowlist: &Allowlist,
    policy: SecretScanPolicy,
    context_chars: usize,
) -> Result<MetadataScan, IngestError> {
    if metadata.is_empty() {
        return Ok(MetadataScan::Hits(Vec::new()));
    }
    let hits = secret_scan::scan_metadata_values(metadata, allowlist)
        .await
        .map_err(IngestError::Message)?;
    let outcome = secret_scan::enforce_metadata_scan(metadata, hits, policy, context_chars);
    match outcome {
        secret_scan::SubgraphScanOutcome::Reject { details } => Ok(MetadataScan::Rejected(details)),
        other => Ok(MetadataScan::Hits(secret_scan::metadata_outcome_hits(&other))),
    }
}

/// Scans a single write's body and metadata, and applies the policy to both.
///
/// A rejection in either is a 400-class [`IngestError::Invalid`] that names the hit's location and
/// never the matched bytes. Redaction rewrites the returned body and metadata. The body's hits and
/// the metadata's hits come back as one list, so the stored action reflects both.
pub(crate) async fn scan_write(
    content: String,
    mut metadata: HashMap<String, Value>,
    allowlist: &Allowlist,
    policy: SecretScanPolicy,
    context_chars: usize,
    document: &str,
) -> Result<ScannedWrite, IngestError> {
    let (content, mut hits, redacted_spans) = scan_body(content, allowlist, policy, context_chars, document).await?;

    match scan_caller_metadata(&mut metadata, allowlist, policy, context_chars).await? {
        MetadataScan::Rejected(details) => return Err(IngestError::Invalid(details.render_message())),
        MetadataScan::Hits(metadata_hits) => hits.extend(metadata_hits),
    }
    secret_scan::adjust_body_offset_property(&mut metadata, &redacted_spans);
    Ok(ScannedWrite {
        content,
        metadata,
        hits,
    })
}

/// Scans a body and applies the policy. Returns the body, redacted when the policy says so, its
/// hits, and the raw spans a redaction removed. The spans are empty unless the body changed. A
/// `body_offset` on the same write is adjusted by them.
async fn scan_body(
    content: String,
    allowlist: &Allowlist,
    policy: SecretScanPolicy,
    context_chars: usize,
    document: &str,
) -> Result<(String, Vec<PersistedScanHit>, Vec<Hit>), IngestError> {
    let doc_hits = secret_scan::scan_document_text(&content, allowlist.clone())
        .await
        .map_err(IngestError::Message)?;
    let redacted_spans = if matches!(policy, SecretScanPolicy::Redact) {
        doc_hits.clone()
    } else {
        Vec::new()
    };
    let doc_outcome = secret_scan::enforce_document_scan(&content, doc_hits, policy, document, context_chars);
    let hits = secret_scan::document_outcome_hits(&doc_outcome);
    let content = match doc_outcome {
        secret_scan::DocumentScanOutcome::Reject { details } => {
            return Err(IngestError::Invalid(details.render_message()));
        }
        secret_scan::DocumentScanOutcome::Redact { redacted_text, .. } => redacted_text,
        _ => content,
    };
    Ok((content, hits, redacted_spans))
}

/// What an update changes in a node's caller metadata.
#[derive(Debug)]
pub(crate) struct UpdatePlan {
    /// Keys to set or overwrite, gated and typed.
    pub set_keys: HashMap<String, Value>,
    /// Keys to drop, gated.
    pub remove_keys: Vec<String>,
}

/// Validates the shape of an update request, before any lookup or scan.
///
/// It refuses a revision this server does not know, an ID that a pipeline owns (`ingest:`, `wiki:page:` and
/// `page:`), a request that changes nothing, a server-written key in `metadata` or `remove_metadata`, a key named in
/// both, and metadata changes on an ID with any other reserved prefix. An empty `metadata` map or
/// `remove_metadata` list counts as absent.
pub(crate) fn plan_update(request: &MemoryUpdateRequest) -> Result<UpdatePlan, IngestError> {
    check_write_revision(Some(request.write_revision))?;
    refuse_pipeline_owned_id(&request.canonical_id, "memory_update")?;

    let set_keys: HashMap<String, serde_json::Value> = request.metadata.clone().unwrap_or_default();
    let remove_keys: Vec<String> = request.remove_metadata.clone().unwrap_or_default();

    if request.content.is_none()
        && request.memory_type.is_none()
        && request.decree_strength.is_none()
        && set_keys.is_empty()
        && remove_keys.is_empty()
    {
        return Err(IngestError::Invalid(
            "the update changes nothing: pass `content`, `memory_type`, `decree_strength`, or keys in `metadata` or `remove_metadata`"
                .to_owned(),
        ));
    }

    gate_metadata_keys(set_keys.keys())?;
    gate_metadata_keys(remove_keys.iter())?;

    let mut both: Vec<&String> = remove_keys.iter().filter(|k| set_keys.contains_key(*k)).collect();
    both.sort();
    if let Some(key) = both.first() {
        return Err(IngestError::Invalid(format!(
            "metadata key `{key}` is in both `metadata` and `remove_metadata`: name it in one"
        )));
    }

    if (!set_keys.is_empty() || !remove_keys.is_empty()) && has_reserved_id_prefix(&request.canonical_id) {
        return Err(IngestError::Invalid(format!(
            "`metadata` and `remove_metadata` are not accepted on an ID with a reserved prefix ({}): the pipeline that owns those nodes writes their metadata",
            reserved_prefix_list()
        )));
    }

    // New content replaces the text a stored `body_offset` points into, so the stored offset is dropped. Reads then
    // fall back to the legacy strip. A request that sets its own offset keeps it.
    let mut remove_keys = remove_keys;
    if request.content.is_some() && !set_keys.contains_key(secret_scan::BODY_OFFSET_KEY) {
        remove_keys.push(secret_scan::BODY_OFFSET_KEY.to_owned());
    }

    Ok(UpdatePlan {
        set_keys: set_keys.into_iter().map(|(k, v)| (k, json_to_grafeo(v))).collect(),
        remove_keys,
    })
}

/// The caller metadata an update leaves on the node.
///
/// The merge base is every stored key outside the server-written set. Removals drop keys from it.
/// Then the request's keys overwrite, each value replaced whole.
pub(crate) fn merge_caller_metadata(existing: &HashMap<String, Value>, plan: &UpdatePlan) -> HashMap<String, Value> {
    let mut merged: HashMap<String, Value> = existing
        .iter()
        .filter(|(k, _)| server_key_class(k).is_none())
        .filter(|(k, _)| !plan.remove_keys.iter().any(|r| r == *k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in &plan.set_keys {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

/// What an update does with the body.
pub(crate) enum UpdateBody<'a> {
    /// The request supplies new content.
    New(String),
    /// The request keeps the stored body, with what the node stored about its last scan.
    Kept {
        body: &'a str,
        stored_action: Option<&'a str>,
        stored_hits_json: Option<&'a str>,
    },
}

/// The body and metadata of an update after the secret scan.
pub(crate) struct ScannedUpdate {
    /// The body to store, redacted when the policy says so.
    pub content: String,
    /// Whether the stored body changed. A changed body must be re-embedded.
    pub body_changed: bool,
    pub metadata: HashMap<String, Value>,
    pub hits: Vec<PersistedScanHit>,
}

const REMOVE_HINT: &str = "if a stored metadata key is the cause, name it in `remove_metadata` to drop it";

/// Scans an update's body and the final merged metadata.
///
/// New content is scanned in full. A kept body keeps its stored hits only when the stored action
/// matches the current policy's action. Otherwise the stored body is rescanned under the current
/// policy. A redaction there changes the body. A rejection refuses the write and asks for corrected
/// content. Every value in `metadata`, carried ones included, is rescanned.
pub(crate) async fn scan_update(
    body: UpdateBody<'_>,
    mut metadata: HashMap<String, Value>,
    allowlist: &Allowlist,
    policy: SecretScanPolicy,
    context_chars: usize,
    document: &str,
) -> Result<ScannedUpdate, IngestError> {
    // The spans a redaction of this update's body removed. Empty when the body was not redacted.
    let mut redacted_spans: Vec<Hit> = Vec::new();
    let (content, body_changed, mut hits) = match body {
        UpdateBody::New(content) => {
            let (content, hits, spans) = scan_body(content, allowlist, policy, context_chars, document).await?;
            redacted_spans = spans;
            (content, true, hits)
        }
        UpdateBody::Kept {
            body,
            stored_action,
            stored_hits_json,
        } => {
            let kept_hits = (stored_action == secret_scan::policy_action_name(policy))
                .then(|| match stored_hits_json {
                    Some(json) => secret_scan::parse_persisted_hits(json),
                    None => Some(Vec::new()),
                })
                .flatten();
            match kept_hits {
                Some(stored) => {
                    let body_hits: Vec<PersistedScanHit> =
                        stored.into_iter().filter(|h| h.source != "metadata").collect();
                    (body.to_owned(), false, body_hits)
                }
                None => {
                    let (rescanned, hits, spans) = scan_body(
                        body.to_owned(),
                        allowlist,
                        policy,
                        context_chars,
                        document,
                    )
                    .await
                    .map_err(|e| match e {
                        IngestError::Invalid(m) => IngestError::Invalid(format!(
                            "{m}. The stored content now matches the secret-scan policy: resend corrected `content`"
                        )),
                        other => other,
                    })?;
                    redacted_spans = spans;
                    let changed = rescanned != body;
                    (rescanned, changed, hits)
                }
            }
        }
    };

    match scan_caller_metadata(&mut metadata, allowlist, policy, context_chars).await? {
        MetadataScan::Rejected(details) => {
            return Err(IngestError::Invalid(format!(
                "{}. Re-check the value, or {REMOVE_HINT}",
                details.render_message()
            )));
        }
        MetadataScan::Hits(metadata_hits) => hits.extend(metadata_hits),
    }
    secret_scan::adjust_body_offset_property(&mut metadata, &redacted_spans);
    Ok(ScannedUpdate {
        content,
        body_changed,
        metadata,
        hits,
    })
}

/// What an update read from the stored node before it scanned.
///
/// The scan and the embedding run without the manager lock. The write rechecks this basis under the
/// lock and refuses when it moved.
pub(crate) struct UpdateBasis {
    pub body: String,
    pub scan_action: Option<String>,
    pub scan_hits: Option<String>,
    /// The caller metadata the update leaves, before the scan rewrites it.
    pub merged: HashMap<String, Value>,
}

fn stored_string(props: &HashMap<String, Value>, key: &str) -> Option<String> {
    match props.get(key) {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

impl UpdateBasis {
    /// Reads the basis from the node's stored properties.
    pub(crate) fn from_stored(existing: &HashMap<String, Value>, plan: &UpdatePlan) -> Self {
        Self {
            body: stored_string(existing, "body").unwrap_or_default(),
            scan_action: stored_string(existing, secret_scan::SECRET_SCAN_ACTION_PROPERTY),
            scan_hits: stored_string(existing, secret_scan::SECRET_SCAN_HITS_PROPERTY),
            merged: merge_caller_metadata(existing, plan),
        }
    }

    /// Whether the node still holds what the scan was built from.
    pub(crate) fn matches(&self, existing: &HashMap<String, Value>, plan: &UpdatePlan) -> bool {
        stored_string(existing, "body").unwrap_or_default() == self.body
            && stored_string(existing, secret_scan::SECRET_SCAN_ACTION_PROPERTY) == self.scan_action
            && stored_string(existing, secret_scan::SECRET_SCAN_HITS_PROPERTY) == self.scan_hits
            && merge_caller_metadata(existing, plan) == self.merged
    }
}

/// The decree strength an update writes.
///
/// A supplied strength (advisory to binding, or promoting an ordinary fact) wins. Without one, an
/// existing decree is kept, so a plain revise never demotes it. Clearing a decree is the separate
/// clear-decree operation.
pub(crate) fn resolve_update_decree(
    requested: Option<&str>,
    existing: &HashMap<String, Value>,
) -> Result<Option<DecreeStrength>, IngestError> {
    match requested {
        Some(s) => DecreeStrength::parse(s)
            .map(Some)
            .map_err(|e| IngestError::Invalid(e.to_string())),
        None => Ok(elastane_core::decree_strength_from(existing)?),
    }
}

/// What an update supplies for the node it rewrites, after the scan and the embedding.
pub(crate) struct UpdateDraft {
    pub canonical_id: String,
    pub memory_type: Option<String>,
    pub scanned: ScannedUpdate,
    /// The new body's vector. `None` when the body is kept or no embedder runs.
    pub embedding: Option<Vec<f32>>,
    pub embedding_config_id: Option<i64>,
    pub scan: Option<(&'static str, String)>,
    pub decree_strength: Option<DecreeStrength>,
}

/// Builds the property map an update stores.
///
/// A changed body takes the new vector and the current embedding config. A kept body keeps the
/// stored vector and the config that made it. Stamping the current config onto it would hide a
/// vector from another model.
pub(crate) fn compose_update_properties(
    draft: UpdateDraft,
    existing: &HashMap<String, Value>,
) -> HashMap<String, Value> {
    let body_changed = draft.scanned.body_changed;
    let mut properties = compose_properties(
        MemoryDraft {
            canonical_id: draft.canonical_id,
            body: draft.scanned.content,
            memory_type: draft.memory_type,
            caller_keys: draft.scanned.metadata,
            embedding: draft.embedding,
            embedding_config_id: if body_changed { draft.embedding_config_id } else { None },
            scan: draft.scan,
            decree_strength: draft.decree_strength,
            extraction_group: None,
            created_at: None,
            last_ingested_at: None,
        },
        Some(existing),
    );
    if !body_changed {
        for key in ["embedding", "embedding_config_id"] {
            if let Some(value) = existing.get(key) {
                properties.insert(key.to_owned(), value.clone());
            }
        }
    }
    properties
}

/// Refuses an update whose upsert created a node.
///
/// The handler checks that the node exists, and the manager lock stops a concurrent delete. A
/// `Created` outcome would mean one of those broke.
pub(crate) fn check_update_outcome(outcome: UpsertOutcome, canonical_id: &str) -> Result<(), IngestError> {
    if matches!(outcome, UpsertOutcome::Created) {
        return Err(IngestError::Message(format!(
            "strict-update violated: upsert created a new node for canonical_id {canonical_id}"
        )));
    }
    Ok(())
}

/// Everything a write supplies for one Memory node.
///
/// [`compose_properties`] turns it into the stored property map. The fields split by key class:
/// identity, body and what derives from it, the ingestion stamp, and caller keys. A `None` means
/// the request names no value, so the existing node's value, if any, is carried.
pub(crate) struct MemoryDraft {
    pub canonical_id: String,
    pub body: String,
    pub memory_type: Option<String>,
    /// Typed, gated and scanned caller keys.
    pub caller_keys: HashMap<String, Value>,
    pub embedding: Option<Vec<f32>>,
    pub embedding_config_id: Option<i64>,
    /// The scanner's `(action, hits_json)` pair, already combined over body and metadata.
    pub scan: Option<(&'static str, String)>,
    pub decree_strength: Option<DecreeStrength>,
    pub extraction_group: Option<String>,
    /// Used only when the existing node has no `created_at`.
    pub created_at: Option<i64>,
    /// Set by upsert. Update leaves it `None` and carries the stored stamp.
    pub last_ingested_at: Option<i64>,
}

/// Builds the property map to store for a write.
///
/// `existing` is the live node the write replaces, if any. The result holds the draft's values and
/// then the server-written keys the write carries forward:
///
/// - Identity, body-derived keys and the scanner's keys follow the draft and are never carried.
/// - `retired_at` and `inserted_at` are never carried.
/// - `last_ingested_at`, `memory_type`, `created_at`, `extraction_group`, `summarized`, the source
///   coordinates, `_decree_*`, `_certification_*`, unknown `_` keys and origin `_provenance_*` keys are carried.
///   A value the draft names wins.
/// - Agreement keys are carried too, unless the write changes a property consensus compares. Then
///   they would claim agreement on content no layer agreed on, so they are dropped.
/// - Caller keys are replaced whole. A key the draft does not restate is dropped.
pub(crate) fn compose_properties(
    draft: MemoryDraft,
    existing: Option<&HashMap<String, Value>>,
) -> HashMap<String, Value> {
    let mut properties: HashMap<String, Value> = draft.caller_keys;
    properties.insert(CANONICAL_ID_KEY.to_owned(), Value::String(draft.canonical_id.into()));
    properties.insert("body".to_owned(), Value::String(draft.body.into()));
    if let Some(memory_type) = draft.memory_type {
        properties.insert("memory_type".to_owned(), Value::String(memory_type.into()));
    }
    if let Some(vector) = draft.embedding {
        properties.insert("embedding".to_owned(), Value::from(vector.as_slice()));
    }
    if let Some(config_id) = draft.embedding_config_id {
        properties.insert("embedding_config_id".to_owned(), Value::Int64(config_id));
    }
    if let Some(strength) = draft.decree_strength {
        properties.insert("_decree_strength".to_owned(), Value::String(strength.as_str().into()));
    }
    if let Some(group) = draft.extraction_group {
        properties.insert("extraction_group".to_owned(), Value::String(group.into()));
    }
    let stored_created_at = existing.and_then(|e| match e.get("created_at") {
        Some(Value::Int64(ts)) => Some(*ts),
        _ => None,
    });
    if let Some(created_at) = stored_created_at.or(draft.created_at) {
        properties.insert("created_at".to_owned(), Value::Int64(created_at));
    }
    if let Some(stamp) = draft.last_ingested_at {
        properties.insert("last_ingested_at".to_owned(), Value::Int64(stamp));
    }
    // The scanner's keys land after the caller keys, so a caller cannot forge
    // them even if a gate were skipped.
    if let Some((action, hits_json)) = draft.scan {
        properties.insert(
            secret_scan::SECRET_SCAN_ACTION_PROPERTY.to_owned(),
            Value::String(action.into()),
        );
        properties.insert(
            secret_scan::SECRET_SCAN_HITS_PROPERTY.to_owned(),
            Value::String(hits_json.into()),
        );
    }

    let Some(existing) = existing else {
        return properties;
    };
    for (key, value) in existing {
        if AGREEMENT_PROVENANCE_KEYS.contains(&key.as_str()) {
            continue;
        }
        // Caller keys are replaced. The other classes follow the draft or are
        // never carried.
        if let Some(ServerKeyClass::IngestionStamp | ServerKeyClass::Coordinates | ServerKeyClass::Other) =
            server_key_class(key)
        {
            properties.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    if !elastane_engine::changes_consensus_compared_property(existing, &properties) {
        for key in AGREEMENT_PROVENANCE_KEYS {
            if let Some(value) = existing.get(*key) {
                properties.insert((*key).to_owned(), value.clone());
            }
        }
    }
    properties
}

#[cfg(test)]
mod tests {
    use grafeo_common::types::PropertyKey;

    use super::*;

    fn s(v: &str) -> Value {
        Value::String(v.into())
    }

    fn draft(id: &str, body: &str) -> MemoryDraft {
        MemoryDraft {
            canonical_id: id.to_owned(),
            body: body.to_owned(),
            memory_type: None,
            caller_keys: HashMap::new(),
            embedding: None,
            embedding_config_id: None,
            scan: None,
            decree_strength: None,
            extraction_group: None,
            created_at: None,
            last_ingested_at: None,
        }
    }

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    // ── key gate ────────────────────────────────────────────────────

    #[test]
    fn gate_refuses_underscore_scanner_and_bare_server_keys() {
        for key in [
            "_decree_strength",
            "_provenance_origin_layer",
            "_certification_fingerprint",
            "_anything",
            "secret_scan_action",
            "secret_scan_whatever",
            "body",
            "memory_type",
            "embedding",
            "embedding_config_id",
            "created_at",
            "updated_at",
            "last_ingested_at",
            "retired_at",
            "inserted_at",
            "extraction_group",
            "summarized",
            "canonical_id",
            "_coord_source",
            "_coord_path",
            "_coord_base_url",
        ] {
            let list = keys(&[key]);
            let err = gate_metadata_keys(&list).unwrap_err().to_string();
            assert!(err.contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn gate_accepts_ingestion_and_agent_keys() {
        let list = keys(&[
            "source_file",
            "section_anchor",
            "ordinal",
            "title",
            "heading_path",
            "commit_sha",
            "frontmatter.author",
            "meta.priority",
        ]);
        gate_metadata_keys(&list).unwrap();
    }

    // ── source coordinates ──────────────────────────────────────────

    fn with_coordinates(canonical_id: &str, source: &str, path: &str, base_url: Option<&str>) -> MemoryAddRequest {
        MemoryAddRequest {
            coordinates: Some(elastane_protocol::SourceCoordinates {
                source: source.to_owned(),
                path: path.to_owned(),
                base_url: base_url.map(str::to_owned),
            }),
            // An ingest ID rides in the metadata of an add-batch item.
            ..batch_item(serde_json::json!({ "canonical_id": canonical_id }))
        }
    }

    fn coordinate_refusal(item: &MemoryAddRequest) -> String {
        match plan_batch_item(item) {
            Ok(_) => panic!("expected the coordinates to be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_doc_item_names_the_repo_or_corpus_its_id_names() {
        let item = with_coordinates(
            "ingest:doc:@repo/github.com/o/r:docs/a.md:intro",
            "@repo/github.com/o/r",
            "docs/a.md",
            None,
        );
        let plan = plan_batch_item(&item).unwrap();
        assert_eq!(
            plan.coordinates.get("_coord_source"),
            Some(&Value::String("@repo/github.com/o/r".into()))
        );
        assert_eq!(
            plan.coordinates.get("_coord_path"),
            Some(&Value::String("docs/a.md".into()))
        );
        assert!(!plan.coordinates.contains_key("_coord_base_url"));

        // A page-ID chunk's ID names its source system, so the coordinates are the only place the repo appears.
        let page_id = with_coordinates("ingest:doc:wiki:P-1:intro", "@repo/github.com/o/r", "docs/a.md", None);
        assert_eq!(plan_batch_item(&page_id).unwrap().coordinates.len(), 2);

        let other_repo = with_coordinates(
            "ingest:doc:@repo/github.com/o/other:docs/a.md:intro",
            "@repo/github.com/o/r",
            "docs/a.md",
            None,
        );
        assert!(coordinate_refusal(&other_repo).contains("not the repo or corpus"));
        let legacy = with_coordinates("ingest:doc:docs:a.md:intro", "docs", "a.md", None);
        assert!(coordinate_refusal(&legacy).contains("@repo/"));
    }

    #[test]
    fn a_connector_item_names_the_page_its_id_names_and_a_base_url() {
        let item = with_coordinates(
            "ingest:doc:confluence:12345:intro",
            "confluence:ENG",
            "12345",
            Some("https://wiki.example.com"),
        );
        let plan = plan_batch_item(&item).unwrap();
        assert_eq!(
            plan.coordinates.get("_coord_base_url"),
            Some(&Value::String("https://wiki.example.com".into()))
        );

        let wrong_page = with_coordinates(
            "ingest:doc:confluence:99:intro",
            "confluence:ENG",
            "12345",
            Some("https://wiki.example.com"),
        );
        assert!(coordinate_refusal(&wrong_page).contains("not the page"));
        let no_collection = with_coordinates(
            "ingest:doc:confluence:12345:intro",
            "confluence",
            "12345",
            Some("https://wiki.example.com"),
        );
        assert!(coordinate_refusal(&no_collection).contains("source_collection"));
    }

    #[test]
    fn coordinates_are_bound_to_the_item_they_ride_on() {
        // A path-form ID names both the source and the path, so the path must match too.
        let wrong_path = with_coordinates("ingest:doc:@corpus/wiki:a.md:intro", "@corpus/wiki", "b.md", None);
        assert!(coordinate_refusal(&wrong_path).contains("path"));
        let right = with_coordinates(
            "ingest:doc:@corpus/wiki:sub/a.md:intro",
            "@corpus/wiki",
            "sub/a.md",
            None,
        );
        assert!(plan_batch_item(&right).is_ok());
        // A path that only starts like the ID's path is a different path.
        let prefix_only = with_coordinates("ingest:doc:@corpus/wiki:sub/a.md:intro", "@corpus/wiki", "sub", None);
        assert!(plan_batch_item(&prefix_only).is_err());

        // An item that is no document chunk takes no coordinates, for a doc source and a connector alike.
        for id in ["ingest:commit:abc123", "ingest:run:x:alice"] {
            let doc = with_coordinates(id, "@corpus/wiki", "a.md", None);
            assert!(coordinate_refusal(&doc).contains("ingest:doc:"), "{id}");
            let connector = with_coordinates(id, "confluence:ENG", "1", Some("https://wiki.example.com"));
            assert!(coordinate_refusal(&connector).contains("ingest:doc:"), "{id}");
        }

        // A connector's coordinates cannot land on a doc chunk, whether the source or the ID names a repo or corpus.
        let on_doc_chunk = with_coordinates(
            "ingest:doc:@corpus/wiki:a.md:intro",
            "confluence:ENG",
            "a.md",
            Some("https://wiki.example.com"),
        );
        assert!(coordinate_refusal(&on_doc_chunk).contains("cannot name a repo or corpus"));
        let scoped_system = with_coordinates(
            "ingest:doc:@corpus/wiki:a.md:intro",
            "@corpus/wiki:ENG",
            "a.md",
            Some("https://wiki.example.com"),
        );
        assert!(coordinate_refusal(&scoped_system).contains("cannot name a repo or corpus"));
        // The ID's first segment must be the source's system.
        let other_system = with_coordinates(
            "ingest:doc:mediawiki:12345:intro",
            "confluence:ENG",
            "12345",
            Some("https://wiki.example.com"),
        );
        assert!(coordinate_refusal(&other_system).contains("not the page"));
    }

    #[test]
    fn coordinates_are_checked_for_shape() {
        let id = "ingest:doc:@corpus/wiki:a.md:intro";
        for (source, path) in [
            ("", "a.md"),
            ("@corpus/wiki", ""),
            ("@corpus/wiki", " a.md"),
            ("@corpus/wiki", "a\nb"),
        ] {
            let item = with_coordinates(id, source, path, None);
            assert!(plan_batch_item(&item).is_err(), "{source:?} {path:?}");
        }
        let long = "a".repeat(MAX_COORDINATE_BYTES + 1);
        assert!(coordinate_refusal(&with_coordinates(id, "@corpus/wiki", &long, None)).contains("byte cap"));
        // An item with no coordinates plans none.
        assert!(
            plan_batch_item(&batch_item(serde_json::json!({})))
                .unwrap()
                .coordinates
                .is_empty()
        );
    }

    #[test]
    fn a_single_add_refuses_coordinates() {
        // The coordinates check runs before the metadata `canonical_id`, which a single add refuses on its own.
        let request = with_coordinates("ingest:doc:@corpus/wiki:a.md:intro", "@corpus/wiki", "a.md", None);
        let err = validate_single_add(&request).unwrap_err().to_string();
        assert!(err.contains("add-batch"), "{err}");
    }

    #[test]
    fn gate_error_is_deterministic_and_names_only_the_key() {
        let list = keys(&["zeta_ok", "_b", "_a"]);
        let err = gate_metadata_keys(&list).unwrap_err().to_string();
        assert!(err.contains("`_a`"), "{err}");
        assert!(!err.contains("`_b`"), "{err}");
    }

    #[test]
    fn caller_metadata_never_echoes_the_value() {
        let mut metadata = HashMap::new();
        metadata.insert(
            "_decree_strength".to_owned(),
            serde_json::json!("binding-secret-value-xyz"),
        );
        let err = caller_metadata_to_properties(Some(metadata)).unwrap_err().to_string();
        assert!(err.contains("_decree_strength"));
        assert!(!err.contains("binding-secret-value-xyz"), "{err}");
    }

    #[test]
    fn caller_metadata_keeps_json_types() {
        let mut metadata = HashMap::new();
        metadata.insert("count".to_owned(), serde_json::json!(5));
        metadata.insert("ratio".to_owned(), serde_json::json!(1.5));
        metadata.insert("flag".to_owned(), serde_json::json!(true));
        metadata.insert("tags".to_owned(), serde_json::json!(["a", "b"]));
        metadata.insert("nested".to_owned(), serde_json::json!({"k": 1}));
        metadata.insert("nothing".to_owned(), serde_json::Value::Null);
        let props = caller_metadata_to_properties(Some(metadata)).unwrap();
        assert_eq!(props["count"], Value::Int64(5));
        assert_eq!(props["ratio"], Value::Float64(1.5));
        assert_eq!(props["flag"], Value::Bool(true));
        assert!(matches!(props["tags"], Value::List(_)));
        assert!(matches!(props["nested"], Value::Map(_)));
        assert_eq!(props["nothing"], Value::Null);
    }

    #[test]
    fn caller_metadata_absent_is_empty() {
        assert!(caller_metadata_to_properties(None).unwrap().is_empty());
    }

    // ── batch ids ───────────────────────────────────────────────────

    fn batch_item(metadata: serde_json::Value) -> MemoryAddRequest {
        let metadata = match metadata {
            serde_json::Value::Object(map) => Some(map.into_iter().collect()),
            _ => None,
        };
        MemoryAddRequest {
            content: "body".to_owned(),
            canonical_id: None,
            layer_id: None,
            actor: "tester".to_owned(),
            memory_type: None,
            metadata,
            infer: None,
            decree_strength: None,
            write_revision: None,
            coordinates: None,
        }
    }

    fn plan_err(metadata: serde_json::Value) -> String {
        match plan_batch_item(&batch_item(metadata)) {
            Ok(_) => panic!("expected the plan to be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn batch_id_is_the_validated_metadata_id_else_a_uuid() {
        let plan = plan_batch_item(&batch_item(serde_json::json!({
            "canonical_id": "ingest:doc:a:b",
            "title": "T",
        })))
        .unwrap();
        assert_eq!(plan.canonical_id, "ingest:doc:a:b");
        assert!(!plan.caller_keys.contains_key("canonical_id"));
        assert_eq!(plan.caller_keys["title"], s("T"));

        let minted = plan_batch_item(&batch_item(serde_json::json!({"title": "T"}))).unwrap();
        assert!(uuid::Uuid::parse_str(&minted.canonical_id).is_ok());
        let bare = plan_batch_item(&batch_item(serde_json::Value::Null)).unwrap();
        assert!(uuid::Uuid::parse_str(&bare.canonical_id).is_ok());
    }

    #[test]
    fn batch_id_refuses_bad_ids_without_echoing_them() {
        for (bad, why) in [
            (serde_json::json!(5), "must be a string"),
            (serde_json::json!(null), "must be a string"),
            (serde_json::json!(["ingest:a"]), "must be a string"),
            (serde_json::json!(""), "must not be empty"),
            (serde_json::json!(" ingest:a"), "whitespace"),
            (serde_json::json!("ingest:a "), "whitespace"),
            (serde_json::json!("ingest:a\nb"), "control characters"),
            (serde_json::json!("ingest:a\u{0}b"), "control characters"),
            (serde_json::json!("fact:layer:abc"), "must start with"),
            (serde_json::json!("plain-id"), "must start with"),
        ] {
            let err = plan_err(serde_json::json!({ "canonical_id": bad }));
            assert!(err.contains(why), "{bad}: {err}");
            if let Some(text) = bad.as_str().filter(|t| t.len() > 3) {
                assert!(!err.contains(text.trim()), "{bad}: {err}");
            }
        }
    }

    #[test]
    fn batch_id_cap_is_2048_bytes() {
        let at_cap = format!(
            "ingest:{}",
            "a".repeat(MAX_METADATA_CANONICAL_ID_BYTES - "ingest:".len())
        );
        assert_eq!(at_cap.len(), MAX_METADATA_CANONICAL_ID_BYTES);
        plan_batch_item(&batch_item(serde_json::json!({ "canonical_id": at_cap }))).unwrap();

        let over = format!("{at_cap}a");
        let err = plan_err(serde_json::json!({ "canonical_id": over }));
        assert!(err.contains("2048"), "{err}");
    }

    #[test]
    fn batch_refuses_infer_and_decree_strength() {
        let mut item = batch_item(serde_json::Value::Null);
        item.infer = Some(true);
        assert!(plan_batch_item(&item).unwrap_err().to_string().contains("infer"));

        let mut item = batch_item(serde_json::Value::Null);
        item.decree_strength = Some("binding".to_owned());
        assert!(
            plan_batch_item(&item)
                .unwrap_err()
                .to_string()
                .contains("decree_strength")
        );

        // `infer: false` is the CLI's default and stays accepted.
        let mut item = batch_item(serde_json::Value::Null);
        item.infer = Some(false);
        plan_batch_item(&item).unwrap();
    }

    #[test]
    fn batch_refuses_server_keys_in_metadata() {
        let err = plan_err(serde_json::json!({ "canonical_id": "ingest:a", "_decree_strength": "binding" }));
        assert!(err.contains("_decree_strength"), "{err}");
        let err = plan_err(serde_json::json!({ "retired_at": 1 }));
        assert!(err.contains("retired_at"), "{err}");
    }

    // ── compose and carry ───────────────────────────────────────────

    fn existing_node() -> HashMap<String, Value> {
        let mut m = HashMap::new();
        m.insert("canonical_id".into(), s("n"));
        m.insert("body".into(), s("old body"));
        m.insert("memory_type".into(), s("semantic"));
        m.insert("created_at".into(), Value::Int64(100));
        m.insert("last_ingested_at".into(), Value::Int64(200));
        m.insert("extraction_group".into(), s("group-1"));
        m.insert("summarized".into(), s("true"));
        m.insert("_decree_strength".into(), s("binding"));
        m.insert("_decree_note".into(), s("kept"));
        m.insert("_certification_fingerprint".into(), s("fp"));
        m.insert("_provenance_origin_layer".into(), s("alice"));
        m.insert("_provenance_sync_source_instance".into(), s("local://x"));
        m.insert("_future_system_key".into(), s("kept"));
        m.insert("_provenance_materialization_type".into(), s("consensus"));
        m.insert("_provenance_agreeing_layers".into(), s("a,b"));
        m.insert("embedding_config_id".into(), Value::Int64(1));
        m.insert("secret_scan_action".into(), s("flagged"));
        m.insert("secret_scan_hits_json".into(), s("[]"));
        m.insert("source_file".into(), s("old.md"));
        m.insert("retired_at".into(), Value::Int64(9));
        m.insert("inserted_at".into(), Value::Int64(4));
        m
    }

    #[test]
    fn compose_without_a_node_sets_only_the_draft() {
        let mut d = draft("n", "hello");
        d.memory_type = Some("episodic".into());
        d.created_at = Some(5);
        d.embedding_config_id = Some(3);
        d.caller_keys.insert("title".into(), s("T"));
        let p = compose_properties(d, None);
        assert_eq!(p["canonical_id"], s("n"));
        assert_eq!(p["body"], s("hello"));
        assert_eq!(p["memory_type"], s("episodic"));
        assert_eq!(p["created_at"], Value::Int64(5));
        assert_eq!(p["embedding_config_id"], Value::Int64(3));
        assert_eq!(p["title"], s("T"));
        assert!(!p.contains_key("last_ingested_at"));
        assert!(!p.contains_key("_decree_strength"));
    }

    #[test]
    fn compose_carries_every_server_class_and_drops_caller_keys() {
        let existing = existing_node();
        let p = compose_properties(draft("n", "new body"), Some(&existing));

        assert_eq!(p["body"], s("new body"));
        // Carried.
        for key in [
            "memory_type",
            "created_at",
            "last_ingested_at",
            "extraction_group",
            "summarized",
            "_decree_strength",
            "_decree_note",
            "_certification_fingerprint",
            "_provenance_origin_layer",
            "_provenance_sync_source_instance",
            "_future_system_key",
        ] {
            assert_eq!(p.get(key), existing.get(key), "{key} should be carried");
        }
        // Never carried, or recomputed from the draft.
        for key in [
            "retired_at",
            "inserted_at",
            "embedding_config_id",
            "secret_scan_action",
            "secret_scan_hits_json",
        ] {
            assert!(!p.contains_key(key), "{key} should not be carried");
        }
        // The old caller key is replaced whole.
        assert!(!p.contains_key("source_file"));
    }

    #[test]
    fn compose_prefers_the_value_the_request_names() {
        let existing = existing_node();
        let mut d = draft("n", "new body");
        d.memory_type = Some("procedural".into());
        d.decree_strength = Some(DecreeStrength::Advisory);
        d.last_ingested_at = Some(999);
        d.created_at = Some(1);
        let p = compose_properties(d, Some(&existing));
        assert_eq!(p["memory_type"], s("procedural"));
        assert_eq!(p["_decree_strength"], s("advisory"));
        assert_eq!(p["last_ingested_at"], Value::Int64(999));
        // The stored creation time still wins over the draft's fallback.
        assert_eq!(p["created_at"], Value::Int64(100));
    }

    #[test]
    fn compose_drops_agreement_keys_when_a_compared_property_changes() {
        let existing = existing_node();
        let p = compose_properties(draft("n", "different body"), Some(&existing));
        assert!(!p.contains_key("_provenance_materialization_type"));
        assert!(!p.contains_key("_provenance_agreeing_layers"));
        // Origin keys stay.
        assert_eq!(p["_provenance_origin_layer"], s("alice"));
    }

    #[test]
    fn compose_keeps_agreement_keys_when_only_recomputed_keys_change() {
        let mut existing = existing_node();
        // The request restates the caller key, so the only differences are the
        // recomputed keys.
        let mut d = draft("n", "old body");
        d.caller_keys.insert("source_file".into(), s("old.md"));
        existing.remove("retired_at");
        let p = compose_properties(d, Some(&existing));
        assert_eq!(p["_provenance_materialization_type"], s("consensus"));
        assert_eq!(p["_provenance_agreeing_layers"], s("a,b"));
    }

    #[test]
    fn compose_recomputed_keys_alone_never_drop_agreement() {
        let mut existing = existing_node();
        existing.remove("source_file");
        let mut d = draft("n", "old body");
        d.last_ingested_at = Some(777);
        d.embedding_config_id = Some(2);
        d.scan = Some(("flagged", "[{\"rule_id\":\"x\"}]".to_owned()));
        let p = compose_properties(d, Some(&existing));
        assert_eq!(p["_provenance_materialization_type"], s("consensus"));
        assert_eq!(p["_provenance_agreeing_layers"], s("a,b"));
    }

    #[test]
    fn compose_drops_agreement_keys_when_a_caller_key_changes() {
        let existing = existing_node();
        let mut d = draft("n", "old body");
        d.caller_keys.insert("meta.priority".into(), Value::Int64(1));
        let p = compose_properties(d, Some(&existing));
        assert!(!p.contains_key("_provenance_materialization_type"));
    }

    #[test]
    fn compose_scanner_keys_follow_the_draft_not_the_caller() {
        let mut d = draft("n", "b");
        d.caller_keys.insert("secret_scan_action".into(), s("forged"));
        d.scan = Some(("redacted", "[1]".to_owned()));
        let p = compose_properties(d, None);
        assert_eq!(p["secret_scan_action"], s("redacted"));
        assert_eq!(p["secret_scan_hits_json"], s("[1]"));
    }

    // ── json_to_grafeo coercion ─────────────────────────────────────

    #[test]
    fn json_to_grafeo_maps_scalars() {
        assert_eq!(json_to_grafeo(serde_json::Value::Null), Value::Null);
        assert_eq!(json_to_grafeo(serde_json::json!(true)), Value::Bool(true));
        assert_eq!(json_to_grafeo(serde_json::json!("hi")), s("hi"));
    }

    #[test]
    fn json_to_grafeo_splits_integers_and_floats() {
        // An integral number fits i64 and stays Int64; a fractional one is Float64.
        assert_eq!(json_to_grafeo(serde_json::json!(42)), Value::Int64(42));
        assert_eq!(json_to_grafeo(serde_json::json!(-7)), Value::Int64(-7));
        assert_eq!(json_to_grafeo(serde_json::json!(1.5)), Value::Float64(1.5));
    }

    #[test]
    fn json_to_grafeo_widens_oversized_unsigned_to_float() {
        // A u64 above i64::MAX cannot be Int64; the contract widens it to Float64.
        let big = serde_json::json!(u64::MAX);
        match json_to_grafeo(big) {
            Value::Float64(_) => {}
            other => panic!("expected Float64 for oversized unsigned, got {other:?}"),
        }
    }

    #[test]
    fn json_to_grafeo_maps_arrays_to_lists() {
        let list = json_to_grafeo(serde_json::json!(["a", "b"]));
        assert_eq!(list, Value::List(vec![s("a"), s("b")].into()));
    }

    #[test]
    fn json_to_grafeo_recurses_into_nested_arrays_and_objects() {
        let nested = json_to_grafeo(serde_json::json!({"tags": ["x", 1], "count": 3}));
        let Value::Map(map) = nested else {
            panic!("expected Map for JSON object");
        };
        assert_eq!(map.get(&PropertyKey::from("count")), Some(&Value::Int64(3)));
        assert_eq!(
            map.get(&PropertyKey::from("tags")),
            Some(&Value::List(vec![s("x"), Value::Int64(1)].into()))
        );
    }

    // ── scanning ────────────────────────────────────────────────────

    const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    fn typed(pairs: &[(&str, Value)]) -> HashMap<String, Value> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
    }

    #[tokio::test]
    async fn scan_write_combines_body_and_metadata_hits() {
        let metadata = typed(&[("note", s(&format!("key {SYNTHETIC_AKIA_KEY}")))]);
        let scanned = scan_write(
            format!("body {SYNTHETIC_AKIA_KEY}"),
            metadata,
            &Allowlist::empty(),
            SecretScanPolicy::Flag,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert_eq!(scanned.hits.len(), 2);
        assert!(scanned.hits.iter().any(|h| h.source == "document"));
        assert!(scanned.hits.iter().any(|h| h.source == "metadata"));
        // Flag keeps the text.
        assert!(scanned.content.contains(SYNTHETIC_AKIA_KEY));
    }

    #[tokio::test]
    async fn scan_write_redacts_body_and_nested_metadata() {
        let nested = Value::List(vec![s(&format!("x {SYNTHETIC_AKIA_KEY}"))].into());
        let scanned = scan_write(
            format!("body {SYNTHETIC_AKIA_KEY}"),
            typed(&[("tags", nested)]),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(!scanned.content.contains(SYNTHETIC_AKIA_KEY));
        assert!(!format!("{:?}", scanned.metadata).contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(scanned.hits.len(), 2);
    }

    #[tokio::test]
    async fn scan_write_rejects_a_metadata_secret_without_echoing_it() {
        let nested = Value::List(vec![s(&format!("x {SYNTHETIC_AKIA_KEY}"))].into());
        let err = match scan_write(
            "clean body".to_owned(),
            typed(&[("tags", nested)]),
            &Allowlist::empty(),
            SecretScanPolicy::Reject,
            32,
            "doc",
        )
        .await
        {
            Ok(_) => panic!("expected the scan to reject"),
            Err(e) => e,
        };
        assert!(matches!(err, IngestError::Invalid(_)));
        let message = err.to_string();
        assert!(message.contains("metadata:tags[0]"), "{message}");
        assert!(!message.contains(SYNTHETIC_AKIA_KEY), "{message}");
    }

    #[tokio::test]
    async fn scan_write_rejects_a_body_secret() {
        let err = match scan_write(
            format!("body {SYNTHETIC_AKIA_KEY}"),
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Reject,
            32,
            "note-1",
        )
        .await
        {
            Ok(_) => panic!("expected the scan to reject"),
            Err(e) => e,
        };
        assert!(matches!(err, IngestError::Invalid(_)));
        assert!(err.to_string().contains("doc=note-1"));
    }

    // ── caller ids and write revision ───────────────────────────────

    #[test]
    fn caller_id_refuses_every_reserved_prefix() {
        for prefix in RESERVED_CANONICAL_ID_PREFIXES {
            let err = validate_caller_canonical_id(&format!("{prefix}x"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("reserved prefix"), "{prefix}: {err}");
        }
        for prefix in ["ingest:", "fact:", "entity:", "ref:", "wiki:page:", "page:"] {
            assert!(has_reserved_id_prefix(&format!("{prefix}x")), "{prefix}");
        }
        assert!(!has_reserved_id_prefix("notes:page:x"));
        assert!(!has_reserved_id_prefix("wiki:other"));
    }

    #[test]
    fn caller_id_applies_the_shape_rules_and_a_256_byte_cap() {
        assert_eq!(validate_caller_canonical_id("notes:a").unwrap(), "notes:a");
        let at_cap = "a".repeat(MAX_CALLER_CANONICAL_ID_BYTES);
        assert_eq!(validate_caller_canonical_id(&at_cap).unwrap(), at_cap);
        for (bad, why) in [
            (String::new(), "must not be empty"),
            (" a".to_owned(), "whitespace"),
            ("a ".to_owned(), "whitespace"),
            ("a\nb".to_owned(), "control characters"),
            ("a".repeat(MAX_CALLER_CANONICAL_ID_BYTES + 1), "256 byte cap"),
        ] {
            let err = validate_caller_canonical_id(&bad).unwrap_err().to_string();
            assert!(err.contains(why), "{why}: {err}");
        }
        // A multi-byte ID is capped in bytes, not characters.
        let wide = "é".repeat(MAX_CALLER_CANONICAL_ID_BYTES / 2 + 1);
        assert!(validate_caller_canonical_id(&wide).is_err());
    }

    #[test]
    fn write_revision_accepts_absent_and_known_and_refuses_newer() {
        check_write_revision(None).unwrap();
        check_write_revision(Some(0)).unwrap();
        check_write_revision(Some(elastane_protocol::WRITE_REVISION)).unwrap();
        let err = check_write_revision(Some(elastane_protocol::WRITE_REVISION + 1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("write_revision"), "{err}");
    }

    fn single_add(canonical_id: Option<&str>, metadata: Option<serde_json::Value>, infer: bool) -> MemoryAddRequest {
        let mut request = batch_item(serde_json::Value::Null);
        request.canonical_id = canonical_id.map(str::to_owned);
        request.metadata = metadata.map(|m| match m {
            serde_json::Value::Object(map) => map.into_iter().collect(),
            _ => panic!("metadata must be an object"),
        });
        request.infer = infer.then_some(true);
        request
    }

    #[test]
    fn single_add_returns_the_validated_caller_id() {
        assert_eq!(validate_single_add(&single_add(None, None, false)).unwrap(), None);
        assert_eq!(
            validate_single_add(&single_add(Some("notes:a"), None, false)).unwrap(),
            Some("notes:a".to_owned())
        );
        assert!(validate_single_add(&single_add(Some("fact:a:b"), None, false)).is_err());
    }

    #[test]
    fn single_add_refuses_the_field_and_a_metadata_id_together() {
        let request = single_add(
            Some("notes:a"),
            Some(serde_json::json!({ "canonical_id": "ingest:doc:a" })),
            false,
        );
        let err = validate_single_add(&request).unwrap_err().to_string();
        assert!(err.contains("both"), "{err}");
    }

    #[test]
    fn infer_refuses_an_id_and_any_metadata_naming_both_fields() {
        let err = validate_single_add(&single_add(Some("notes:a"), None, true))
            .unwrap_err()
            .to_string();
        assert!(err.contains("`canonical_id`") && err.contains("`infer`"), "{err}");
        assert!(err.contains("Drop one"), "{err}");

        // An empty metadata map is a present field and is refused too.
        for metadata in [serde_json::json!({}), serde_json::json!({ "k": "v" })] {
            let err = validate_single_add(&single_add(None, Some(metadata), true))
                .unwrap_err()
                .to_string();
            assert!(err.contains("`metadata`") && err.contains("`infer`"), "{err}");
        }
        // Infer alone is fine, and so is a non-infer add with both.
        validate_single_add(&single_add(None, None, true)).unwrap();
        validate_single_add(&single_add(
            Some("notes:a"),
            Some(serde_json::json!({ "k": "v" })),
            false,
        ))
        .unwrap();
    }

    #[test]
    fn batch_item_id_prefers_the_field_over_a_uuid() {
        let mut item = batch_item(serde_json::json!({ "title": "T" }));
        item.canonical_id = Some("notes:batch".to_owned());
        let plan = plan_batch_item(&item).unwrap();
        assert_eq!(plan.canonical_id, "notes:batch");
        assert_eq!(plan.caller_keys["title"], s("T"));

        item.canonical_id = Some("page:home".to_owned());
        assert!(
            plan_batch_item(&item)
                .unwrap_err()
                .to_string()
                .contains("reserved prefix")
        );
    }

    #[test]
    fn batch_item_refuses_the_field_with_a_metadata_id_and_a_per_item_revision() {
        let mut item = batch_item(serde_json::json!({ "canonical_id": "ingest:doc:a" }));
        item.canonical_id = Some("notes:batch".to_owned());
        assert!(plan_batch_item(&item).unwrap_err().to_string().contains("both"));

        let mut item = batch_item(serde_json::Value::Null);
        item.write_revision = Some(1);
        assert!(
            plan_batch_item(&item)
                .unwrap_err()
                .to_string()
                .contains("write_revision")
        );
    }

    // ── update planning and merge ───────────────────────────────────

    fn update_request(id: &str) -> MemoryUpdateRequest {
        MemoryUpdateRequest::new(id, "tester")
    }

    fn update_err(request: &MemoryUpdateRequest) -> String {
        match plan_update(request) {
            Ok(_) => panic!("expected the update to be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn update_that_changes_nothing_is_refused_and_empty_collections_count_as_absent() {
        let mut request = update_request("notes:a");
        assert!(update_err(&request).contains("changes nothing"));
        request.metadata = Some(HashMap::new());
        request.remove_metadata = Some(Vec::new());
        assert!(update_err(&request).contains("changes nothing"));

        for change in [
            |r: &mut MemoryUpdateRequest| r.content = Some(String::new()),
            |r: &mut MemoryUpdateRequest| r.memory_type = Some("episodic".to_owned()),
            |r: &mut MemoryUpdateRequest| r.decree_strength = Some("advisory".to_owned()),
            |r: &mut MemoryUpdateRequest| r.metadata = Some([("k".to_owned(), serde_json::json!(1))].into()),
            |r: &mut MemoryUpdateRequest| r.remove_metadata = Some(vec!["k".to_owned()]),
        ] {
            let mut request = update_request("notes:a");
            change(&mut request);
            plan_update(&request).unwrap();
        }
    }

    #[test]
    fn update_gates_remove_keys_and_refuses_a_key_in_both_lists() {
        let mut request = update_request("notes:a");
        request.remove_metadata = Some(vec!["_decree_strength".to_owned()]);
        assert!(update_err(&request).contains("_decree_strength"));

        let mut request = update_request("notes:a");
        request.metadata = Some([("k".to_owned(), serde_json::json!(1))].into());
        request.remove_metadata = Some(vec!["k".to_owned()]);
        let err = update_err(&request);
        assert!(err.contains("`k`") && err.contains("both"), "{err}");
    }

    #[test]
    fn update_refuses_metadata_changes_on_reserved_ids_but_not_content() {
        // A pipeline-owned ID is refused whatever the update changes. The next tests cover it.
        for prefix in RESERVED_CANONICAL_ID_PREFIXES
            .iter()
            .filter(|p| !elastane_core::is_memory_tool_refused_id(p))
        {
            let id = format!("{prefix}x");
            let mut request = update_request(&id);
            request.metadata = Some([("k".to_owned(), serde_json::json!(1))].into());
            assert!(update_err(&request).contains("reserved prefix"), "{id}");

            let mut request = update_request(&id);
            request.remove_metadata = Some(vec!["k".to_owned()]);
            assert!(update_err(&request).contains("reserved prefix"), "{id}");

            let mut request = update_request(&id);
            request.content = Some("edit".to_owned());
            plan_update(&request).unwrap();
        }
    }

    #[test]
    fn update_refuses_every_change_to_a_wiki_page_section_and_names_the_page_tools() {
        for change in [
            |r: &mut MemoryUpdateRequest| r.content = Some("edit".to_owned()),
            |r: &mut MemoryUpdateRequest| r.memory_type = Some("episodic".to_owned()),
            |r: &mut MemoryUpdateRequest| r.decree_strength = Some("binding".to_owned()),
            |r: &mut MemoryUpdateRequest| r.metadata = Some([("k".to_owned(), serde_json::json!(1))].into()),
            |r: &mut MemoryUpdateRequest| r.remove_metadata = Some(vec!["k".to_owned()]),
        ] {
            let mut request = update_request("wiki:page:notes:intro");
            change(&mut request);
            let err = update_err(&request);
            assert!(
                err.contains("wiki:page:notes:intro") && err.contains("page_put") && err.contains("page_delete"),
                "{err}"
            );
        }
        assert!(refuse_pipeline_owned_id("wiki:page:x:y", "memory_delete").is_err());
        assert!(refuse_pipeline_owned_id("wiki:other", "memory_delete").is_ok());
        assert!(refuse_pipeline_owned_id("notes:wiki:page:x", "memory_delete").is_ok());
    }

    #[test]
    fn update_refuses_every_change_to_an_ingested_or_page_node_and_names_the_owning_path() {
        for (id, owning_path) in [
            ("ingest:doc:docs:g.md:s", "elastane retire page"),
            ("ingest:doc:docs:g.md:s#a1b2c3d4", "elastane retire ids"),
            ("ingest:commit:repo:abc123", "elastane retire ids"),
            ("page:x", "nothing writes"),
        ] {
            for change in [
                |r: &mut MemoryUpdateRequest| r.content = Some("edit".to_owned()),
                |r: &mut MemoryUpdateRequest| r.memory_type = Some("episodic".to_owned()),
                |r: &mut MemoryUpdateRequest| r.decree_strength = Some("binding".to_owned()),
                |r: &mut MemoryUpdateRequest| r.metadata = Some([("k".to_owned(), serde_json::json!(1))].into()),
                |r: &mut MemoryUpdateRequest| r.remove_metadata = Some(vec!["k".to_owned()]),
            ] {
                let mut request = update_request(id);
                change(&mut request);
                let err = update_err(&request);
                assert!(
                    err.contains(id) && err.contains("memory_update") && err.contains(owning_path),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn update_still_changes_facts_entities_and_refs() {
        for id in ["fact:layer:abc", "entity:abc", "ref:abc"] {
            let mut request = update_request(id);
            request.content = Some("edit".to_owned());
            request.decree_strength = Some("advisory".to_owned());
            plan_update(&request).unwrap();
        }
    }

    #[test]
    fn new_content_drops_the_stored_body_offset_but_a_metadata_only_update_keeps_it() {
        let mut existing = existing_node();
        existing.insert("body_offset".into(), s("12"));

        // The offset points into the replaced text, so it goes.
        let mut request = update_request("notes:a");
        request.content = Some("replacement".to_owned());
        let merged = merge_caller_metadata(&existing, &plan_update(&request).unwrap());
        assert!(!merged.contains_key("body_offset"));
        assert_eq!(merged["source_file"], s("old.md"));

        // A request that sets its own offset keeps it.
        let mut request = update_request("notes:a");
        request.content = Some("replacement".to_owned());
        request.metadata = Some([("body_offset".to_owned(), serde_json::json!("3"))].into());
        let merged = merge_caller_metadata(&existing, &plan_update(&request).unwrap());
        assert_eq!(merged["body_offset"], s("3"));

        // Without new content the body stands, and so does its offset.
        let mut request = update_request("notes:a");
        request.metadata = Some([("k".to_owned(), serde_json::json!(1))].into());
        let merged = merge_caller_metadata(&existing, &plan_update(&request).unwrap());
        assert_eq!(merged["body_offset"], s("12"));
    }

    #[test]
    fn update_refuses_a_newer_revision() {
        let mut request = update_request("notes:a");
        request.content = Some("x".to_owned());
        request.write_revision = elastane_protocol::WRITE_REVISION + 1;
        assert!(update_err(&request).contains("write_revision"));
        // An old client sends none, which reads as 0.
        request.write_revision = 0;
        plan_update(&request).unwrap();
    }

    #[test]
    fn merge_keeps_unrestated_caller_keys_and_never_the_server_keys() {
        let existing = existing_node();
        let mut request = update_request("n");
        request.metadata = Some(
            [
                ("added".to_owned(), serde_json::json!(1)),
                ("source_file".to_owned(), serde_json::json!("new.md")),
            ]
            .into(),
        );
        let plan = plan_update(&request).unwrap();
        let merged = merge_caller_metadata(&existing, &plan);
        assert_eq!(merged["source_file"], s("new.md"));
        assert_eq!(merged["added"], Value::Int64(1));
        // Server-written keys are not part of the caller metadata.
        for key in [
            "body",
            "created_at",
            "_decree_strength",
            "retired_at",
            "inserted_at",
            "secret_scan_action",
        ] {
            assert!(!merged.contains_key(key), "{key}");
        }
    }

    #[test]
    fn merge_replaces_a_map_value_whole_and_removes_named_keys() {
        let mut existing = existing_node();
        existing.insert("nested".into(), json_to_grafeo(serde_json::json!({ "x": 1, "y": 2 })));
        existing.insert("gone".into(), s("bye"));
        let mut request = update_request("n");
        request.metadata = Some([("nested".to_owned(), serde_json::json!({ "z": 3 }))].into());
        request.remove_metadata = Some(vec!["gone".to_owned(), "never-set".to_owned()]);
        let plan = plan_update(&request).unwrap();
        let merged = merge_caller_metadata(&existing, &plan);
        assert_eq!(merged["nested"], json_to_grafeo(serde_json::json!({ "z": 3 })));
        assert!(!merged.contains_key("gone"));
        assert_eq!(merged["source_file"], s("old.md"));
    }

    // ── update scanning ─────────────────────────────────────────────

    #[tokio::test]
    async fn kept_body_with_a_matching_action_keeps_its_hits_without_rescanning() {
        // The stored body holds a secret and is flagged. Under flag it stays.
        let stored = format!("body {SYNTHETIC_AKIA_KEY}");
        let hits = r#"[{"source":"document","rule_id":"aws","offset":5},{"source":"metadata","field":"old","rule_id":"aws","offset":0}]"#;
        let scanned = scan_update(
            UpdateBody::Kept {
                body: &stored,
                stored_action: Some("flagged"),
                stored_hits_json: Some(hits),
            },
            typed(&[("plain", s("ok"))]),
            &Allowlist::empty(),
            SecretScanPolicy::Flag,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(!scanned.body_changed);
        assert_eq!(scanned.content, stored);
        // The stored body hit stands. The stored metadata hit is dropped, since the final metadata
        // is rescanned and holds no secret.
        assert_eq!(scanned.hits.len(), 1);
        assert_eq!(scanned.hits[0].source, "document");
    }

    #[tokio::test]
    async fn kept_body_with_another_action_is_rescanned_under_the_policy() {
        let stored = format!("body {SYNTHETIC_AKIA_KEY}");
        let kept = |action| UpdateBody::Kept {
            body: &stored,
            stored_action: action,
            stored_hits_json: Some("[]"),
        };

        // Flagged earlier, reject now: the write is refused with a hint.
        let err = match scan_update(
            kept(Some("flagged")),
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Reject,
            32,
            "doc",
        )
        .await
        {
            Ok(_) => panic!("expected the rescan to reject"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("resend corrected `content`"), "{err}");
        assert!(!err.contains(SYNTHETIC_AKIA_KEY), "{err}");

        // Flagged earlier, redact now: the body changes, so it must re-embed.
        let scanned = scan_update(
            kept(Some("flagged")),
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(scanned.body_changed);
        assert!(!scanned.content.contains(SYNTHETIC_AKIA_KEY));

        // No stored action while a flag policy runs counts as a mismatch, so a body stored before
        // scans existed is checked.
        let scanned = scan_update(
            kept(None),
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Flag,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(!scanned.body_changed);
        assert_eq!(scanned.hits.len(), 1);
    }

    #[tokio::test]
    async fn kept_clean_body_under_reject_is_not_rescanned() {
        let scanned = scan_update(
            UpdateBody::Kept {
                body: "clean",
                stored_action: None,
                stored_hits_json: None,
            },
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Reject,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(!scanned.body_changed);
        assert!(scanned.hits.is_empty());
    }

    #[tokio::test]
    async fn carried_metadata_is_rescanned_and_a_rejection_points_at_remove_metadata() {
        let nested = Value::List(vec![s(&format!("x {SYNTHETIC_AKIA_KEY}"))].into());
        let err = match scan_update(
            UpdateBody::Kept {
                body: "clean",
                stored_action: None,
                stored_hits_json: None,
            },
            typed(&[("tags", nested)]),
            &Allowlist::empty(),
            SecretScanPolicy::Reject,
            32,
            "doc",
        )
        .await
        {
            Ok(_) => panic!("expected the metadata to be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("metadata:tags[0]"), "{err}");
        assert!(err.contains("remove_metadata"), "{err}");
        assert!(!err.contains(SYNTHETIC_AKIA_KEY), "{err}");
    }

    #[tokio::test]
    async fn new_content_is_scanned_in_full_and_marks_the_body_changed() {
        let scanned = scan_update(
            UpdateBody::New(format!("new {SYNTHETIC_AKIA_KEY}")),
            HashMap::new(),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(scanned.body_changed);
        assert!(!scanned.content.contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(scanned.hits.len(), 1);
    }

    // ── body_offset follows redaction ───────────────────────────────

    /// A body whose prefix holds a secret, and the offset of the raw content after it.
    fn secret_prefixed_body() -> (String, usize) {
        let prefix = format!("[Document: {SYNTHETIC_AKIA_KEY}.md]\n\n");
        (format!("{prefix}raw"), prefix.len())
    }

    #[tokio::test]
    async fn scan_write_moves_body_offset_with_the_redaction() {
        let (body, offset) = secret_prefixed_body();
        let scanned = scan_write(
            body,
            typed(&[("body_offset", s(&offset.to_string()))]),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        let Value::String(stored) = &scanned.metadata["body_offset"] else {
            panic!("body_offset is not a string");
        };
        assert_eq!(&scanned.content[stored.parse::<usize>().unwrap()..], "raw");
    }

    #[tokio::test]
    async fn scan_write_leaves_body_offset_alone_when_the_policy_flags() {
        let (body, offset) = secret_prefixed_body();
        let scanned = scan_write(
            body,
            typed(&[("body_offset", s(&offset.to_string()))]),
            &Allowlist::empty(),
            SecretScanPolicy::Flag,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert_eq!(scanned.metadata["body_offset"], s(&offset.to_string()));
    }

    #[tokio::test]
    async fn scan_update_moves_body_offset_for_new_content() {
        let (body, offset) = secret_prefixed_body();
        let scanned = scan_update(
            UpdateBody::New(body),
            typed(&[("body_offset", s(&offset.to_string()))]),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        let Value::String(stored) = &scanned.metadata["body_offset"] else {
            panic!("body_offset is not a string");
        };
        assert_eq!(&scanned.content[stored.parse::<usize>().unwrap()..], "raw");
    }

    #[tokio::test]
    async fn scan_update_moves_body_offset_when_a_kept_body_is_rescanned() {
        let (body, offset) = secret_prefixed_body();
        let scanned = scan_update(
            UpdateBody::Kept {
                body: &body,
                stored_action: Some("flagged"),
                stored_hits_json: Some("[]"),
            },
            typed(&[("body_offset", s(&offset.to_string()))]),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(scanned.body_changed);
        let Value::String(stored) = &scanned.metadata["body_offset"] else {
            panic!("body_offset is not a string");
        };
        assert_eq!(&scanned.content[stored.parse::<usize>().unwrap()..], "raw");
    }

    #[tokio::test]
    async fn scan_update_keeps_body_offset_for_a_kept_body_with_stored_hits() {
        let (body, offset) = secret_prefixed_body();
        let scanned = scan_update(
            UpdateBody::Kept {
                body: &body,
                stored_action: Some("redacted"),
                stored_hits_json: Some("[]"),
            },
            typed(&[("body_offset", s(&offset.to_string()))]),
            &Allowlist::empty(),
            SecretScanPolicy::Redact,
            32,
            "doc",
        )
        .await
        .unwrap();
        assert!(!scanned.body_changed);
        assert_eq!(scanned.metadata["body_offset"], s(&offset.to_string()));
    }

    #[test]
    fn the_chunk_keys_are_caller_keys() {
        let keys: Vec<String> = [
            "heading_path_list",
            "sub_chunk_index",
            "body_offset",
            "heading_path",
            "ordinal",
        ]
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
        gate_metadata_keys(keys.iter()).unwrap();
    }
}
