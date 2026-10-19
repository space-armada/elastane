//! Shared write service for single add, update and batch persistence.
//!
//! The HTTP handlers for `/memory/add` and `/memory/update` are thin adapters
//! over this module, and `memory_ingest` builds its batch items with the same
//! functions. Each rule lives once here: which metadata keys a caller may set,
//! how an ID is decided, how metadata becomes typed values, which
//! server-written keys a write carries forward, and how the secret scan covers
//! the body and the metadata together.

use std::collections::HashMap;
use std::sync::Arc;

use elastane_core::{DecreeStrength, ServerKeyClass, server_key_class};
use elastane_layer::AGREEMENT_PROVENANCE_KEYS;
use elastane_protocol::MemoryAddRequest;
use elastane_secret_scanner::{Allowlist, SecretScanPolicy};
use grafeo::Value;
use grafeo_common::types::PropertyKey;

use crate::memory_ingest::IngestError;
use crate::secret_scan::{self, PersistedScanHit, RejectionDetails};

/// The longest metadata `canonical_id`, in bytes. Matches the cap on ingestion's
/// deterministic IDs.
pub(crate) const MAX_METADATA_CANONICAL_ID_BYTES: usize = 2048;

/// The prefixes a metadata `canonical_id` may carry. Ingestion sends its
/// `ingest:doc:` and `ingest:commit:` IDs this way.
pub(crate) const METADATA_CANONICAL_ID_PREFIXES: &[&str] = &["ingest:"];

const CANONICAL_ID_KEY: &str = "canonical_id";

/// Convert a `serde_json::Value` (the wire shape carried by
/// [`MemoryAddRequest::metadata`]) into its natural `grafeo::Value`.
///
/// This is the single coercion choke point every write path shares: single add,
/// its `infer` branch, update, and batch. Converting here keeps a note written
/// over any route byte-identical instead of one route silently dropping every
/// non-string value.
///
/// The mapping is version-stable: JSON null/bool/string map directly; a JSON
/// number is `Int64` when it fits an `i64` and `Float64` otherwise (a `u64`
/// above `i64::MAX` widens to `Float64`, accepting the documented precision
/// loss); arrays become `List` and objects become `Map`, both recursively.
pub(crate) fn json_to_grafeo(value: serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int64(i)
            } else {
                // A u64 above i64::MAX, or any non-integral number: f64 is the
                // widest target the coercion contract commits to. `as_f64`
                // yields `Some` for every finite JSON number.
                Value::Float64(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::String(s.into()),
        serde_json::Value::Array(items) => Value::List(items.into_iter().map(json_to_grafeo).collect()),
        serde_json::Value::Object(map) => {
            let converted: std::collections::BTreeMap<PropertyKey, Value> = map
                .into_iter()
                .map(|(k, v)| (PropertyKey::from(k), json_to_grafeo(v)))
                .collect();
            Value::Map(Arc::new(converted))
        }
    }
}

/// Refuses a metadata key the server writes itself.
///
/// The check runs before any write. It refuses every key starting with `_`,
/// every key starting with `secret_scan_`, and the bare server-written keys.
/// `canonical_id` is among them. Add-batch checks its own `canonical_id`
/// separately and passes the rest of its keys through here.
///
/// The error names the key and never a value. Several bad keys report the
/// first in sorted order, so a repeat request gets the same answer.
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

/// Checks a batch item's metadata `canonical_id` and returns it.
///
/// It must be a string with an accepted prefix, at most
/// [`MAX_METADATA_CANONICAL_ID_BYTES`] bytes, and neither empty, padded with
/// whitespace, nor holding control characters. The error never repeats the ID.
fn validate_metadata_canonical_id(value: &serde_json::Value) -> Result<String, IngestError> {
    let Some(id) = value.as_str() else {
        return Err(IngestError::Invalid(
            "metadata `canonical_id` must be a string".to_owned(),
        ));
    };
    if id.is_empty() {
        return Err(IngestError::Invalid(
            "metadata `canonical_id` must not be empty".to_owned(),
        ));
    }
    if id.trim() != id {
        return Err(IngestError::Invalid(
            "metadata `canonical_id` must not have leading or trailing whitespace".to_owned(),
        ));
    }
    if id.chars().any(char::is_control) {
        return Err(IngestError::Invalid(
            "metadata `canonical_id` must not contain control characters".to_owned(),
        ));
    }
    if id.len() > MAX_METADATA_CANONICAL_ID_BYTES {
        return Err(IngestError::Invalid(format!(
            "metadata `canonical_id` is {} bytes, over the {MAX_METADATA_CANONICAL_ID_BYTES} byte cap",
            id.len()
        )));
    }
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
}

/// Validates one add-batch item and decides its ID.
///
/// The item's ID is its validated metadata `canonical_id`, else a fresh UUID.
/// Batch refuses `infer: true` and `decree_strength`. It ignored both before,
/// silently. Nothing is written, so a caller can validate every item first.
pub(crate) fn plan_batch_item(item: &MemoryAddRequest) -> Result<BatchItemPlan, IngestError> {
    if item.infer.unwrap_or(false) {
        return Err(IngestError::Invalid("`infer` is not supported on add-batch".to_owned()));
    }
    if item.decree_strength.is_some() {
        return Err(IngestError::Invalid(
            "`decree_strength` is not supported on add-batch".to_owned(),
        ));
    }

    let mut canonical_id = None;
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
    Ok(BatchItemPlan {
        canonical_id: canonical_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        caller_keys,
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

/// Scans every string in the metadata values, including strings nested in
/// lists and maps. Redaction rewrites `metadata` in place.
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
/// A rejection in either is a 400-class [`IngestError::Invalid`] that names the
/// hit's location and never the matched bytes. Redaction rewrites the returned
/// body and metadata. The body's hits and the metadata's hits come back as one
/// list, so the stored action reflects both.
pub(crate) async fn scan_write(
    content: String,
    mut metadata: HashMap<String, Value>,
    allowlist: &Allowlist,
    policy: SecretScanPolicy,
    context_chars: usize,
    document: &str,
) -> Result<ScannedWrite, IngestError> {
    let doc_hits = secret_scan::scan_document_text(&content, allowlist.clone())
        .await
        .map_err(IngestError::Message)?;
    let doc_outcome = secret_scan::enforce_document_scan(&content, doc_hits, policy, document, context_chars);
    let mut hits = secret_scan::document_outcome_hits(&doc_outcome);
    let content = match doc_outcome {
        secret_scan::DocumentScanOutcome::Reject { details } => {
            return Err(IngestError::Invalid(details.render_message()));
        }
        secret_scan::DocumentScanOutcome::Redact { redacted_text, .. } => redacted_text,
        _ => content,
    };

    match scan_caller_metadata(&mut metadata, allowlist, policy, context_chars).await? {
        MetadataScan::Rejected(details) => return Err(IngestError::Invalid(details.render_message())),
        MetadataScan::Hits(metadata_hits) => hits.extend(metadata_hits),
    }
    Ok(ScannedWrite {
        content,
        metadata,
        hits,
    })
}

/// Everything a write supplies for one Memory node.
///
/// [`compose_properties`] turns it into the stored property map. The fields
/// split by key class: identity, body and what derives from it, the
/// ingestion stamp, and caller keys. A `None` means the request names no value,
/// so the existing node's value, if any, is carried.
pub(crate) struct MemoryDraft {
    pub canonical_id: String,
    pub body: String,
    pub memory_type: Option<String>,
    /// Typed, gated and scanned caller keys.
    pub caller_keys: HashMap<String, Value>,
    pub embedding: Option<Vec<f32>>,
    pub embedding_config_id: Option<i64>,
    /// The scanner's `(action, hits_json)` pair, already combined over body and
    /// metadata.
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
/// `existing` is the live node the write replaces, if any. The result holds the
/// draft's values and then the server-written keys the write carries forward:
///
/// - Identity, body-derived keys and the scanner's keys follow the draft and are
///   never carried.
/// - `retired_at` is never carried.
/// - `last_ingested_at`, `memory_type`, `created_at`, `extraction_group`,
///   `summarized`, `_decree_*`, `_certification_*`, unknown `_` keys and origin
///   `_provenance_*` keys are carried. A value the draft names wins.
/// - Agreement keys are carried too, unless the write changes a property
///   consensus compares. Then they would claim agreement on content no layer
///   agreed on, so they are dropped.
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
        if let Some(ServerKeyClass::IngestionStamp | ServerKeyClass::Other) = server_key_class(key) {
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
            "extraction_group",
            "summarized",
            "canonical_id",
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
            layer_id: None,
            actor: "tester".to_owned(),
            memory_type: None,
            metadata,
            infer: None,
            decree_strength: None,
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
}
