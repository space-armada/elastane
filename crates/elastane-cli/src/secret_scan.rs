//! Document-level and memory-level secret scanning for the ingest path.
//!
//! Wraps `elastane-secret-scanner` with a hybrid threading policy for the
//! document-level pass: scan synchronously on the request thread for inputs
//! at or below `LARGE_DOC_THRESHOLD_BYTES`, and run on
//! `tokio::task::spawn_blocking` above it. Inputs are never bypassed on
//! size — large logs are exactly the shape of input most likely to contain
//! a credential.
//!
//! The memory-level pass runs synchronously on the request thread regardless
//! of size: extracted memory text is small, and an `ExtractionResult` is the
//! sum of a handful of LLM-produced strings.
//!
//! Both passes feed the same policy-aware enforcement helpers
//! ([`enforce_document_scan`] and [`enforce_memory_scan`]), which apply the
//! per-instance [`SecretScanPolicy`] uniformly: under `Reject` either pass
//! reports a rejection; under `Redact` matched bytes are replaced with
//! markers and tuples are recorded; under `Flag` text is preserved and the
//! hit list rides on document metadata.

use std::collections::HashMap;
use std::fmt;

use elastane_core::{AllowlistRecord, LayerId, allowlist_scope_applies, compile_in_scope_allowlist};
use elastane_inference::ExtractionResult;
use elastane_secret_scanner::{
    Allowlist, Hit, RedactionTuple, Ruleset, SecretScanPolicy, elide_context, redact_text, scan_with_allowlist,
};
use grafeo::Value;

/// Filters a slice of registry-loaded allowlist records to those that apply
/// to a scan with the given layer and canonical-id context, then compiles
/// them into an [`Allowlist`].
///
/// The filtering step lives at the scan-site (rather than inside the scanner
/// crate) because scope is a registry-layer concept — the scanner stays
/// scope-agnostic and just runs a `(rule_id, matched_text)` check against
/// already-in-scope entries.
pub(crate) fn build_scan_allowlist(
    records: &[AllowlistRecord],
    layer_id: Option<&LayerId>,
    canonical_id: Option<&str>,
) -> Result<Allowlist, String> {
    let in_scope: Vec<AllowlistRecord> = records
        .iter()
        .filter(|r| allowlist_scope_applies(&r.scope, layer_id, canonical_id))
        .cloned()
        .collect();
    compile_in_scope_allowlist(&in_scope).map_err(|e| format!("failed to compile allowlist: {e}"))
}

/// Documents at or below this size scan synchronously on the request thread;
/// larger inputs run via `tokio::task::spawn_blocking`.
///
/// The vendored gitleaks ruleset scans at ~5 MiB/s roughly flat across input
/// sizes, so at 256 KiB the sync scan blocks the request thread for ~49 ms,
/// and at 1 MiB it blocks for ~200 ms. 256 KiB keeps small-document latency
/// within the sync path while moving anything that would visibly stall the
/// runtime off-thread; revisit on deployment-class hardware or after a
/// gitleaks bump shifts the per-byte rate.
pub(crate) const LARGE_DOC_THRESHOLD_BYTES: usize = 256 * 1024;

/// Property name for the scanner-authored action stamp on persisted Memory
/// nodes. Values: `"redacted"`, `"flagged"`. The property is absent when
/// neither pass found a hit.
pub(crate) const SECRET_SCAN_ACTION_PROPERTY: &str = "secret_scan_action";

/// Property name for the JSON-encoded list of [`PersistedScanHit`] entries on
/// persisted Memory nodes. Absent when no hits were recorded.
pub(crate) const SECRET_SCAN_HITS_PROPERTY: &str = "secret_scan_hits_json";

/// One-line remediation pointer included with every rejection. Generic
/// guidance — once an `elastane secret-allowlist` subcommand ships for
/// false-positive suppression, this pointer can name it directly.
pub(crate) const REMEDIATION_POINTER: &str =
    "verify the source: rotate the credential if it is real, or allowlist this rule if a false positive";

/// Operator-facing details of a single rejection.
///
/// The matched bytes never appear in any field of this struct; `context`
/// carries the elided form (matched span replaced by `[...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RejectionDetails {
    /// The scanner rule that fired.
    pub rule_id: String,
    /// Caller-supplied locator for the offending content (path, canonical id,
    /// `item[N]`, extracted-memory field name, etc.).
    pub document: String,
    /// Byte offset of the matched span's first byte in the source text.
    pub offset: usize,
    /// Already-elided context window; safe to emit on any diagnostic surface.
    pub context: String,
    /// Static one-line remediation hint.
    pub remediation: &'static str,
}

impl RejectionDetails {
    /// Build a [`RejectionDetails`] from the scanned text, the offending hit,
    /// the caller's `document` locator, and the configured context size.
    ///
    /// `context_chars` is measured in characters; see
    /// [`elide_context`] for boundary semantics.
    pub fn from_hit(text: &str, hit: &Hit, document: impl Into<String>, context_chars: usize) -> Self {
        Self {
            rule_id: hit.rule_id.clone(),
            document: document.into(),
            offset: hit.start,
            context: elide_context(text, hit.start, hit.end, context_chars),
            remediation: REMEDIATION_POINTER,
        }
    }

    /// Render an HTTP-error-friendly string. The format keeps each field on
    /// `key=value` for log-grep ergonomics and quotes the context window so
    /// inner spaces are unambiguous.
    pub fn render_message(&self) -> String {
        format!(
            "secret detected: rule_id={rule_id} doc={document} offset={offset} context=\"{context}\" remediation={remediation}",
            rule_id = self.rule_id,
            document = self.document,
            offset = self.offset,
            context = self.context,
            remediation = self.remediation,
        )
    }
}

/// On-node serialization shape for a single secret-scan hit.
///
/// Combines document-level and memory-level hits behind a discriminated
/// `source` field so a single JSON array can carry the full audit trail
/// without an extra layer of nesting. Fields:
/// - `source`: `"document"` or `"memory"`.
/// - `field`: only set for memory-level hits; the legacy field-path string.
/// - `rule_id`: the scanner rule that fired.
/// - `offset`: byte offset of the matched span in the *original* text
///   (document body for `document`, the named field's text for `memory`).
/// - `redacted_offset`: only set under [`SecretScanPolicy::Redact`]; the
///   marker's first-byte position in the redacted text. Absent under
///   `Flag`, since flag policy preserves the original text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedScanHit {
    pub source: &'static str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub rule_id: String,
    pub offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_offset: Option<usize>,
}

/// Converts a [`DocumentScanOutcome`] into the persistable hit list, when
/// the outcome carries hits. Returns `None` for `Pass` and `Reject`.
pub(crate) fn document_outcome_hits(outcome: &DocumentScanOutcome) -> Vec<PersistedScanHit> {
    match outcome {
        DocumentScanOutcome::Pass | DocumentScanOutcome::Reject { .. } => Vec::new(),
        DocumentScanOutcome::Redact { tuples, .. } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "document",
                field: None,
                rule_id: t.rule_id.clone(),
                offset: t.original_offset,
                redacted_offset: Some(t.redacted_offset),
            })
            .collect(),
        DocumentScanOutcome::Flag { tuples } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "document",
                field: None,
                rule_id: t.rule_id.clone(),
                offset: t.offset,
                redacted_offset: None,
            })
            .collect(),
    }
}

/// Converts a [`MemoryScanOutcome`] into the persistable hit list, when the
/// outcome carries hits. Returns `[]` for `Pass` and `Reject`.
pub(crate) fn memory_outcome_hits(outcome: &MemoryScanOutcome) -> Vec<PersistedScanHit> {
    match outcome {
        MemoryScanOutcome::Pass | MemoryScanOutcome::Reject { .. } => Vec::new(),
        MemoryScanOutcome::Redact { tuples } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "memory",
                field: Some(t.field.clone()),
                rule_id: t.rule_id.clone(),
                offset: t.original_offset,
                redacted_offset: Some(t.redacted_offset),
            })
            .collect(),
        MemoryScanOutcome::Flag { tuples } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "memory",
                field: Some(t.field.clone()),
                rule_id: t.rule_id.clone(),
                offset: t.offset,
                redacted_offset: None,
            })
            .collect(),
    }
}

/// Returns `(action_string, hits_json)` for persisting on a Memory node,
/// given the combined hit list and the policy that produced them.
///
/// Returns `None` when `hits` is empty so the caller can elide the property
/// writes entirely. Reject is excluded too because rejected items are never
/// persisted. Callers MUST insert the returned values *after* the
/// caller-supplied metadata loop in their persist function so that any
/// caller attempt to set `secret_scan_*` keys via metadata is overwritten.
pub(crate) fn persisted_scan_properties(
    hits: &[PersistedScanHit],
    policy: SecretScanPolicy,
) -> Option<(&'static str, String)> {
    if hits.is_empty() {
        return None;
    }
    let action = policy_action_name(policy)?;
    let json = serde_json::to_string(hits).expect("PersistedScanHit serializes infallibly");
    Some((action, json))
}

/// The `secret_scan_action` value a policy stores, or `None` for reject, which never persists a
/// node.
pub(crate) fn policy_action_name(policy: SecretScanPolicy) -> Option<&'static str> {
    match policy {
        SecretScanPolicy::Reject => None,
        SecretScanPolicy::Redact => Some("redacted"),
        SecretScanPolicy::Flag => Some("flagged"),
    }
}

/// Reads back a stored `secret_scan_hits_json` value.
///
/// Returns `None` when the text is not a list of hits in the shape this build writes, so a caller
/// can rescan instead of trusting it.
pub(crate) fn parse_persisted_hits(json: &str) -> Option<Vec<PersistedScanHit>> {
    #[derive(serde::Deserialize)]
    struct Stored {
        source: String,
        #[serde(default)]
        field: Option<String>,
        rule_id: String,
        offset: usize,
        #[serde(default)]
        redacted_offset: Option<usize>,
    }
    let stored: Vec<Stored> = serde_json::from_str(json).ok()?;
    stored
        .into_iter()
        .map(|s| {
            let source = match s.source.as_str() {
                "document" => "document",
                "memory" => "memory",
                "metadata" => "metadata",
                _ => return None,
            };
            Some(PersistedScanHit {
                source,
                field: s.field,
                rule_id: s.rule_id,
                offset: s.offset,
                redacted_offset: s.redacted_offset,
            })
        })
        .collect()
}

/// The chunk key holding the byte offset where a chunk's raw content starts in its stored body.
pub(crate) const BODY_OFFSET_KEY: &str = "body_offset";

/// The `body_offset` a redaction writes when one of its spans straddles the offset.
///
/// No offset is right then, since the raw start now lies inside a marker. Readers treat a negative
/// offset as out of range and return the body whole, flagged as unstripped.
pub(crate) const BODY_OFFSET_STRADDLED: i64 = -1;

/// The `body_offset` after `hits` are redacted out of the body.
///
/// The spans are merged and given markers the way [`redact_text`] does it. Each merged span that ends at or
/// before `offset` moves the offset by its marker length minus its own length. A span that starts before the
/// offset and ends after it returns [`BODY_OFFSET_STRADDLED`]. A span at or past the offset leaves it alone.
pub(crate) fn adjust_body_offset(hits: &[Hit], offset: usize) -> i64 {
    let mut sorted: Vec<&Hit> = hits.iter().collect();
    sorted.sort_by_key(|h| (h.start, h.end));

    let mut shift: i64 = 0;
    let mut i = 0;
    while i < sorted.len() {
        let start = sorted[i].start;
        let mut end = sorted[i].end;
        // The marker carries the leftmost rule, as in `redact_text`.
        let marker_len = "[REDACTED:".len() + sorted[i].rule_id.len() + "]".len();
        let mut j = i + 1;
        while j < sorted.len() && sorted[j].start <= end {
            end = end.max(sorted[j].end);
            j += 1;
        }
        if start < offset && end > offset {
            return BODY_OFFSET_STRADDLED;
        }
        if end > offset {
            // Merged spans only move right, so none of the rest is before the offset.
            break;
        }
        shift += marker_len as i64 - (end - start) as i64;
        i = j;
    }
    offset as i64 + shift
}

/// Adjusts the `body_offset` among `properties` for the redaction of `hits` from the body.
///
/// A property that is absent, or holds no non-negative integer, is left alone. The adjusted offset
/// keeps the type the property had: a string stays a string, and a number stays a number.
pub(crate) fn adjust_body_offset_property(properties: &mut HashMap<String, Value>, hits: &[Hit]) {
    if hits.is_empty() {
        return;
    }
    let Some(current) = properties.get(BODY_OFFSET_KEY) else {
        return;
    };
    let (offset, as_string) = match current {
        Value::String(s) => (s.parse::<i64>().ok(), true),
        Value::Int64(n) => (Some(*n), false),
        _ => (None, false),
    };
    let Some(offset) = offset.and_then(|o| usize::try_from(o).ok()) else {
        return;
    };
    let adjusted = adjust_body_offset(hits, offset);
    let value = if as_string {
        Value::String(adjusted.to_string().into())
    } else {
        Value::Int64(adjusted)
    };
    properties.insert(BODY_OFFSET_KEY.to_owned(), value);
}

#[cfg(test)]
mod body_offset_tests {
    use super::*;

    fn hit(rule_id: &str, start: usize, end: usize) -> Hit {
        Hit {
            rule_id: rule_id.to_owned(),
            start,
            end,
        }
    }

    /// Redacts `text` and checks that the adjusted offset still points at `raw`.
    fn assert_offset_follows(text: &str, hits: &[Hit], offset: usize, raw: &str) {
        let (redacted, _) = redact_text(text, hits);
        let adjusted = adjust_body_offset(hits, offset);
        assert!(adjusted >= 0, "straddled: {adjusted}");
        assert_eq!(&redacted[adjusted as usize..], raw);
    }

    #[test]
    fn no_hits_leave_the_offset() {
        assert_eq!(adjust_body_offset(&[], 42), 42);
    }

    #[test]
    fn a_span_before_the_offset_shifts_it_by_the_marker_difference() {
        // The secret sits in the prefix, and the marker is longer than the span.
        let text = "[Document: sk-1]\n\nbody";
        let hits = [hit("k", 11, 15)];
        assert_offset_follows(text, &hits, text.find("body").unwrap(), "body");
        // A marker shorter than its span shifts the offset down.
        let long = "[Document: AAAAAAAAAAAAAAAAAAAAAAAAAAAA]\n\nbody";
        let hits = [hit("k", 11, 39)];
        assert_offset_follows(long, &hits, long.find("body").unwrap(), "body");
    }

    #[test]
    fn spans_after_the_offset_leave_it_alone() {
        let text = "prefix\n\nbody AKIAIOSFODNN7EXAMPLE";
        let offset = text.find("body").unwrap();
        let start = text.find("AKIA").unwrap();
        let hits = [hit("aws-access-token", start, start + 20)];
        assert_eq!(adjust_body_offset(&hits, offset), offset as i64);
    }

    #[test]
    fn a_span_starting_at_the_offset_leaves_it_alone() {
        let text = "prefix\n\nAKIAIOSFODNN7EXAMPLE tail";
        let offset = text.find("AKIA").unwrap();
        let hits = [hit("aws-access-token", offset, offset + 20)];
        assert_offset_follows(text, &hits, offset, "[REDACTED:aws-access-token] tail");
    }

    #[test]
    fn a_span_ending_at_the_offset_shifts_it() {
        let text = "secret1234\nbody";
        let hits = [hit("r", 0, 10)];
        assert_offset_follows(text, &hits, 10, "\nbody");
    }

    #[test]
    fn overlapping_and_touching_spans_merge_with_the_leftmost_rule() {
        let text = "0123456789abcdefghij\n\nbody";
        let offset = text.find("body").unwrap();
        // Two overlapping spans and one touching: a single marker named for the leftmost rule.
        let hits = [hit("beta", 3, 9), hit("alpha", 0, 6), hit("gamma", 9, 12)];
        assert_offset_follows(text, &hits, offset, "body");
        let (redacted, _) = redact_text(text, &hits);
        assert!(redacted.starts_with("[REDACTED:alpha]"));
    }

    #[test]
    fn several_spans_before_the_offset_each_shift_it() {
        let text = "aaaa bbbb cccc\n\nbody";
        let offset = text.find("body").unwrap();
        let hits = [hit("x", 0, 4), hit("yy", 5, 9), hit("zzz", 10, 14)];
        assert_offset_follows(text, &hits, offset, "body");
    }

    #[test]
    fn a_span_that_straddles_the_offset_returns_the_sentinel() {
        let text = "prefix\n\nbody";
        assert_eq!(adjust_body_offset(&[hit("r", 3, 10)], 8), BODY_OFFSET_STRADDLED);
        // A merged span straddles even when no single hit does.
        let hits = [hit("r", 3, 7), hit("s", 7, 10)];
        assert_eq!(adjust_body_offset(&hits, 8), BODY_OFFSET_STRADDLED);
        assert_eq!(text.len(), 12);
    }

    #[test]
    fn the_property_keeps_its_type() {
        let hits = [hit("k", 0, 4)];
        let marker = "[REDACTED:k]".len() as i64;
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert(BODY_OFFSET_KEY.to_owned(), Value::String("10".into()));
        adjust_body_offset_property(&mut props, &hits);
        assert_eq!(
            props[BODY_OFFSET_KEY],
            Value::String((10 + marker - 4).to_string().into())
        );

        props.insert(BODY_OFFSET_KEY.to_owned(), Value::Int64(10));
        adjust_body_offset_property(&mut props, &hits);
        assert_eq!(props[BODY_OFFSET_KEY], Value::Int64(10 + marker - 4));
    }

    #[test]
    fn the_property_helper_leaves_odd_values_alone() {
        let hits = [hit("k", 0, 4)];
        let mut props: HashMap<String, Value> = HashMap::new();
        adjust_body_offset_property(&mut props, &hits);
        assert!(props.is_empty());
        for odd in [
            Value::String("junk".into()),
            Value::String("-1".into()),
            Value::Int64(-1),
        ] {
            props.insert(BODY_OFFSET_KEY.to_owned(), odd.clone());
            adjust_body_offset_property(&mut props, &hits);
            assert_eq!(props[BODY_OFFSET_KEY], odd);
        }
    }

    #[test]
    fn the_property_helper_writes_the_sentinel_in_the_property_type() {
        let hits = [hit("k", 2, 9)];
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert(BODY_OFFSET_KEY.to_owned(), Value::String("5".into()));
        adjust_body_offset_property(&mut props, &hits);
        assert_eq!(props[BODY_OFFSET_KEY], Value::String("-1".into()));
    }
}

/// Scan `text` against the vendored ruleset with an in-scope allowlist,
/// choosing sync vs. `spawn_blocking` based on `LARGE_DOC_THRESHOLD_BYTES`.
///
/// The off-thread path takes an owned copy so the spawned closure can outlive
/// the borrow; for inputs in the multi-hundred-KiB range the allocation is
/// ~five orders of magnitude cheaper than the scan itself, so the round-trip
/// is acceptable. The allowlist is moved into the closure rather than cloned
/// — `Allowlist` carries compiled regexes that are not cheap to duplicate.
pub(crate) async fn scan_document_text(text: &str, allowlist: Allowlist) -> Result<Vec<Hit>, String> {
    if text.len() <= LARGE_DOC_THRESHOLD_BYTES {
        Ok(scan_with_allowlist(text, Ruleset::vendored(), &allowlist))
    } else {
        let owned = text.to_owned();
        tokio::task::spawn_blocking(move || scan_with_allowlist(&owned, Ruleset::vendored(), &allowlist))
            .await
            .map_err(|e| format!("secret scan task failed: {e}"))
    }
}

/// Identifies which string field of an [`ExtractionResult`] a memory-level
/// hit lives in.
///
/// The `Display` impl produces the legacy string label
/// (`"fact[0].text"`, `"entity[1].name"`, `"relation[3].source"`, etc.) so
/// callers that only need a human-facing field name still work; the typed
/// form is used by [`apply_extraction_redaction`] to mutate the right slot
/// without re-walking the structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldRef {
    FactText(usize),
    EntityName(usize),
    EntityType(usize),
    RelationSource(usize),
    RelationTarget(usize),
    RelationType(usize),
}

impl fmt::Display for FieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FactText(i) => write!(f, "fact[{i}].text"),
            Self::EntityName(i) => write!(f, "entity[{i}].name"),
            Self::EntityType(i) => write!(f, "entity[{i}].entity_type"),
            Self::RelationSource(i) => write!(f, "relation[{i}].source"),
            Self::RelationTarget(i) => write!(f, "relation[{i}].target"),
            Self::RelationType(i) => write!(f, "relation[{i}].relation_type"),
        }
    }
}

/// A secret-scan hit produced by the memory-level pass over an
/// [`ExtractionResult`].
///
/// Carries the scanner `Hit` (rule id and byte offsets *within the field*)
/// alongside a typed [`FieldRef`] identifying which extracted string tripped
/// the rule. Like `Hit`, this never carries the matched bytes themselves;
/// callers that need to surface elided context must derive it from the
/// offsets.
#[derive(Debug, Clone)]
pub(crate) struct MemoryHit {
    pub field: FieldRef,
    pub hit: Hit,
}

/// Scan every string field of an `ExtractionResult` against the vendored
/// ruleset with an in-scope allowlist, returning all hits in field order.
///
/// Always synchronous: an `ExtractionResult` is a small bag of LLM-produced
/// strings (facts, entity names, relation endpoints), and the cost of
/// scanning the whole structure is comparable to scanning a single small
/// document.
pub(crate) fn scan_extraction_result(result: &ExtractionResult, allowlist: &Allowlist) -> Vec<MemoryHit> {
    let ruleset = Ruleset::vendored();
    let mut out = Vec::new();
    for (i, fact) in result.facts.iter().enumerate() {
        push_hits(
            &mut out,
            FieldRef::FactText(i),
            scan_with_allowlist(&fact.text, ruleset, allowlist),
        );
    }
    for (i, entity) in result.entities.iter().enumerate() {
        push_hits(
            &mut out,
            FieldRef::EntityName(i),
            scan_with_allowlist(&entity.name, ruleset, allowlist),
        );
        push_hits(
            &mut out,
            FieldRef::EntityType(i),
            scan_with_allowlist(&entity.entity_type, ruleset, allowlist),
        );
    }
    for (i, relation) in result.relations.iter().enumerate() {
        push_hits(
            &mut out,
            FieldRef::RelationSource(i),
            scan_with_allowlist(&relation.source, ruleset, allowlist),
        );
        push_hits(
            &mut out,
            FieldRef::RelationTarget(i),
            scan_with_allowlist(&relation.target, ruleset, allowlist),
        );
        push_hits(
            &mut out,
            FieldRef::RelationType(i),
            scan_with_allowlist(&relation.relation_type, ruleset, allowlist),
        );
    }
    out
}

fn push_hits(out: &mut Vec<MemoryHit>, field: FieldRef, hits: Vec<Hit>) {
    out.extend(hits.into_iter().map(|hit| MemoryHit {
        field: field.clone(),
        hit,
    }));
}

/// Replace the string slot named by `field` in `result` with `redacted`.
///
/// Uses the typed [`FieldRef`] so the lockstep risk between
/// [`scan_extraction_result`] and a redaction walker disappears: every field
/// the scanner can identify is one this function knows how to mutate.
pub(crate) fn apply_extraction_redaction(result: &mut ExtractionResult, field: &FieldRef, redacted: String) {
    match field {
        FieldRef::FactText(i) => {
            if let Some(fact) = result.facts.get_mut(*i) {
                fact.text = redacted;
            }
        }
        FieldRef::EntityName(i) => {
            if let Some(entity) = result.entities.get_mut(*i) {
                entity.name = redacted;
            }
        }
        FieldRef::EntityType(i) => {
            if let Some(entity) = result.entities.get_mut(*i) {
                entity.entity_type = redacted;
            }
        }
        FieldRef::RelationSource(i) => {
            if let Some(relation) = result.relations.get_mut(*i) {
                relation.source = redacted;
            }
        }
        FieldRef::RelationTarget(i) => {
            if let Some(relation) = result.relations.get_mut(*i) {
                relation.target = redacted;
            }
        }
        FieldRef::RelationType(i) => {
            if let Some(relation) = result.relations.get_mut(*i) {
                relation.relation_type = redacted;
            }
        }
    }
}

/// Return the value of the field named by `field` in `result`.
fn extract_field<'a>(result: &'a ExtractionResult, field: &FieldRef) -> Option<&'a str> {
    match field {
        FieldRef::FactText(i) => result.facts.get(*i).map(|f| f.text.as_str()),
        FieldRef::EntityName(i) => result.entities.get(*i).map(|e| e.name.as_str()),
        FieldRef::EntityType(i) => result.entities.get(*i).map(|e| e.entity_type.as_str()),
        FieldRef::RelationSource(i) => result.relations.get(*i).map(|r| r.source.as_str()),
        FieldRef::RelationTarget(i) => result.relations.get(*i).map(|r| r.target.as_str()),
        FieldRef::RelationType(i) => result.relations.get(*i).map(|r| r.relation_type.as_str()),
    }
}

/// A `{rule_id, offset}` tuple recorded under the `Flag` policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FlagTuple {
    pub rule_id: String,
    /// Byte offset of the matched span's first byte in the persisted text.
    pub offset: usize,
}

/// Outcome of applying [`SecretScanPolicy`] to a document-level hit list.
#[derive(Debug, Clone)]
pub(crate) enum DocumentScanOutcome {
    /// No hits, or `Flag` policy with no hits — the original text is safe to
    /// persist as-is and no scanner-authored properties are needed.
    Pass,
    /// `Reject` policy fired. `details` carries the operator-facing payload
    /// (rule id, locator, offset, elided context, remediation pointer).
    Reject { details: RejectionDetails },
    /// `Redact` policy fired; persist `redacted_text` instead of the original
    /// and ride `tuples` on document metadata.
    Redact {
        redacted_text: String,
        tuples: Vec<RedactionTuple>,
    },
    /// `Flag` policy fired; persist the original text unchanged and ride the
    /// `tuples` on document metadata so downstream queries can react.
    Flag { tuples: Vec<FlagTuple> },
}

/// Apply `policy` to a document's `text` + scanner `hits`, producing the
/// outcome the persist layer should act on.
///
/// Pass is returned for the no-hits fast path; in that case the caller's
/// existing `text` is unchanged. Under `Redact` the function allocates a
/// fresh redacted string; the caller decides whether to swap the original
/// out. Under `Flag` no allocation is needed beyond the tuple list. Under
/// `Reject` the helper builds a [`RejectionDetails`] from the first hit so
/// the caller can surface the operator-facing diagnostic without a second
/// pass over `text`.
pub(crate) fn enforce_document_scan(
    text: &str,
    hits: Vec<Hit>,
    policy: SecretScanPolicy,
    document: &str,
    context_chars: usize,
) -> DocumentScanOutcome {
    if hits.is_empty() {
        return DocumentScanOutcome::Pass;
    }
    match policy {
        SecretScanPolicy::Reject => DocumentScanOutcome::Reject {
            details: RejectionDetails::from_hit(text, &hits[0], document, context_chars),
        },
        SecretScanPolicy::Redact => {
            let (redacted_text, tuples) = redact_text(text, &hits);
            DocumentScanOutcome::Redact { redacted_text, tuples }
        }
        SecretScanPolicy::Flag => DocumentScanOutcome::Flag {
            tuples: hits
                .into_iter()
                .map(|h| FlagTuple {
                    rule_id: h.rule_id,
                    offset: h.start,
                })
                .collect(),
        },
    }
}

/// Converts a [`SubgraphScanOutcome`] into the persistable hit list, when
/// the outcome carries hits. Returns `[]` for `Pass` and `Reject`.
pub(crate) fn subgraph_outcome_hits(outcome: &SubgraphScanOutcome) -> Vec<PersistedScanHit> {
    match outcome {
        SubgraphScanOutcome::Pass | SubgraphScanOutcome::Reject { .. } => Vec::new(),
        SubgraphScanOutcome::Redact { tuples } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "subgraph",
                field: Some(t.field.clone()),
                rule_id: t.rule_id.clone(),
                offset: t.original_offset,
                redacted_offset: Some(t.redacted_offset),
            })
            .collect(),
        SubgraphScanOutcome::Flag { tuples } => tuples
            .iter()
            .map(|t| PersistedScanHit {
                source: "subgraph",
                field: Some(t.field.clone()),
                rule_id: t.rule_id.clone(),
                offset: t.offset,
                redacted_offset: None,
            })
            .collect(),
    }
}

/// Outcome of applying [`SecretScanPolicy`] to a memory-level hit list.
#[derive(Debug, Clone)]
pub(crate) enum MemoryScanOutcome {
    /// No hits across any extracted field.
    Pass,
    /// `Reject` policy fired. `details.document` is set to the offending
    /// field's display label (e.g., `"fact[0].text"`), so callers no longer
    /// need a separate field reference to surface a meaningful diagnostic.
    Reject { details: RejectionDetails },
    /// `Redact` policy fired; the supplied `ExtractionResult` has been
    /// mutated in place with markers, and `tuples` lists every redaction in
    /// hit order. `tuples[i].original_offset` is *within the field* named by
    /// `fields[i]` — not within a flat document — because the memory-level
    /// pass scans field-at-a-time.
    Redact { tuples: Vec<MemoryRedactionTuple> },
    /// `Flag` policy fired; the supplied `ExtractionResult` is unchanged,
    /// and `tuples` lists the per-field hits.
    Flag { tuples: Vec<MemoryFlagTuple> },
}

/// A redaction tuple produced by the memory-level pass.
///
/// Distinguished from [`RedactionTuple`] by the per-field qualifier: a
/// memory-level redacted_offset is *within the field's own redacted string*,
/// not within a flat document. The `field` label travels with the tuple so
/// downstream JSON metadata can identify the slot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MemoryRedactionTuple {
    pub field: String,
    pub rule_id: String,
    pub original_offset: usize,
    pub redacted_offset: usize,
}

/// A flag tuple produced by the memory-level pass.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MemoryFlagTuple {
    pub field: String,
    pub rule_id: String,
    pub offset: usize,
}

/// Apply `policy` to an [`ExtractionResult`] and its `hits`, producing the
/// outcome the persist layer should act on.
///
/// Mutates `result` in place under `Redact`; callers who need to roll back
/// should clone before calling. (No real handler needs rollback today — by
/// the time we reach this helper, the only branch that returns the
/// extraction result to the wire is the single-fact embedding loop in
/// `memory_add`, which redacts before embedding.)
pub(crate) fn enforce_memory_scan(
    result: &mut ExtractionResult,
    hits: Vec<MemoryHit>,
    policy: SecretScanPolicy,
    context_chars: usize,
) -> MemoryScanOutcome {
    if hits.is_empty() {
        return MemoryScanOutcome::Pass;
    }
    match policy {
        SecretScanPolicy::Reject => {
            let first = &hits[0];
            // The field's own text is the source for the elided context: a
            // memory-level hit's offsets are within-field, not across the
            // whole extraction result. If the field text has gone missing
            // (shouldn't happen — the hit was just produced from it), fall
            // back to an empty string so elide_context returns just `[...]`.
            let field_text = extract_field(result, &first.field).unwrap_or("");
            let details = RejectionDetails::from_hit(field_text, &first.hit, first.field.to_string(), context_chars);
            MemoryScanOutcome::Reject { details }
        }
        SecretScanPolicy::Redact => {
            // Group hits by field so we redact each field's text in one pass.
            // BTreeMap keys on the FieldRef's string form to keep emission
            // order deterministic and aligned with the `Display` order.
            use std::collections::BTreeMap;
            let mut by_field: BTreeMap<String, (FieldRef, Vec<Hit>)> = BTreeMap::new();
            for mh in &hits {
                by_field
                    .entry(mh.field.to_string())
                    .or_insert_with(|| (mh.field.clone(), Vec::new()))
                    .1
                    .push(mh.hit.clone());
            }

            let mut tuples = Vec::new();
            for (field_label, (field_ref, field_hits)) in by_field {
                let original = match extract_field(result, &field_ref) {
                    Some(s) => s.to_owned(),
                    None => continue,
                };
                let (redacted, redaction_tuples) = redact_text(&original, &field_hits);
                apply_extraction_redaction(result, &field_ref, redacted);
                for t in redaction_tuples {
                    tuples.push(MemoryRedactionTuple {
                        field: field_label.clone(),
                        rule_id: t.rule_id,
                        original_offset: t.original_offset,
                        redacted_offset: t.redacted_offset,
                    });
                }
            }
            MemoryScanOutcome::Redact { tuples }
        }
        SecretScanPolicy::Flag => MemoryScanOutcome::Flag {
            tuples: hits
                .into_iter()
                .map(|mh| MemoryFlagTuple {
                    field: mh.field.to_string(),
                    rule_id: mh.hit.rule_id,
                    offset: mh.hit.start,
                })
                .collect(),
        },
    }
}

/// A secret-scan hit produced by the subgraph-level pass over an
/// imported [`Subgraph`]'s string-typed properties.
///
/// `property_key` identifies which property tripped the rule (e.g.,
/// `body`, `title`); the inner `Hit` carries the rule id and byte offsets
/// *within that property's string*. Like [`MemoryHit`], this never carries
/// the matched bytes themselves.
#[derive(Debug, Clone)]
pub(crate) struct SubgraphHit {
    pub property_key: String,
    pub hit: Hit,
}

/// Property-name prefixes that the subgraph-level scan deliberately
/// skips. Provenance keys are stamped by the layer's `import_subgraph`
/// implementation (or by an upstream sync); scanner keys are written by
/// the redact/flag paths themselves. Neither carries user content from
/// the peer instance, so scanning them would only produce noise.
const SKIP_PROPERTY_PREFIXES: &[&str] = &["_provenance_", "secret_scan_"];

fn property_should_be_scanned(key: &str) -> bool {
    !SKIP_PROPERTY_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Scan every string-typed property of a subgraph node against the vendored
/// ruleset with an in-scope allowlist, returning all hits in property-key
/// order.
///
/// Each property is routed through the same size-threshold logic as
/// [`scan_document_text`]: properties at or below
/// [`LARGE_DOC_THRESHOLD_BYTES`] scan synchronously on the request thread;
/// larger ones move to `tokio::task::spawn_blocking` so the runtime is not
/// stalled on a multi-MB property body. The same threading model used for
/// the ingest pipeline applies here.
///
/// Properties keyed by [`SKIP_PROPERTY_PREFIXES`] are not user content
/// from the peer (they are scanner- or sync-set), so they are excluded
/// from the scan to keep noise out of the diagnostic surface.
pub(crate) async fn scan_subgraph_properties(
    properties: &HashMap<String, Value>,
    allowlist: &Allowlist,
) -> Result<Vec<SubgraphHit>, String> {
    // Collect (key, &str) pairs in deterministic order so the first hit
    // (the one used for Reject diagnostics) is stable across runs and is
    // easier to reason about in tests.
    let mut entries: Vec<(&str, &str)> = properties
        .iter()
        .filter_map(|(k, v)| match v {
            Value::String(s) if property_should_be_scanned(k) => Some((k.as_str(), s.as_ref())),
            _ => None,
        })
        .collect();
    entries.sort_by_key(|(k, _)| *k);

    let mut hits = Vec::new();
    for (key, text) in entries {
        let property_hits = if text.len() <= LARGE_DOC_THRESHOLD_BYTES {
            scan_with_allowlist(text, Ruleset::vendored(), allowlist)
        } else {
            let owned = text.to_owned();
            let allowlist = allowlist.clone();
            tokio::task::spawn_blocking(move || scan_with_allowlist(&owned, Ruleset::vendored(), &allowlist))
                .await
                .map_err(|e| format!("secret scan task failed: {e}"))?
        };
        for hit in property_hits {
            hits.push(SubgraphHit {
                property_key: key.to_owned(),
                hit,
            });
        }
    }
    Ok(hits)
}

/// Outcome of applying [`SecretScanPolicy`] to a subgraph-level hit list.
#[derive(Debug, Clone)]
pub(crate) enum SubgraphScanOutcome {
    /// No hits across any scanned property.
    Pass,
    /// `Reject` policy fired. `details.document` is set to
    /// `"<canonical_id>.<property_key>"` so the operator-facing diagnostic
    /// pinpoints both the offending node and the offending property.
    Reject { details: RejectionDetails },
    /// `Redact` policy fired; the supplied `properties` map has been
    /// mutated in place with redacted strings, and `tuples` lists every
    /// redaction in deterministic property-key order. Each tuple's
    /// `original_offset` / `redacted_offset` are *within the property's
    /// own text*, mirroring [`MemoryScanOutcome::Redact`].
    Redact { tuples: Vec<MemoryRedactionTuple> },
    /// `Flag` policy fired; the supplied `properties` map is unchanged,
    /// and `tuples` lists the per-property hits.
    Flag { tuples: Vec<MemoryFlagTuple> },
}

/// Apply `policy` to a subgraph node's `properties` and its `hits`,
/// producing the outcome the persist layer should act on.
///
/// Mutates `properties` in place under `Redact`. `canonical_id` is used
/// only as part of the document locator on a `Reject` outcome — the
/// persist layer's own canonical-id stamping is unaffected.
pub(crate) fn enforce_subgraph_scan(
    properties: &mut HashMap<String, Value>,
    hits: Vec<SubgraphHit>,
    policy: SecretScanPolicy,
    canonical_id: &str,
    context_chars: usize,
) -> SubgraphScanOutcome {
    if hits.is_empty() {
        return SubgraphScanOutcome::Pass;
    }
    match policy {
        SecretScanPolicy::Reject => {
            let first = &hits[0];
            // The property's own text is the source for the elided context,
            // since hit offsets are within-property. If the property has gone
            // missing (shouldn't happen — the hit was produced from it), fall
            // back to an empty string so elide_context returns just `[...]`.
            let property_text = match properties.get(&first.property_key) {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            };
            let document = format!("{canonical_id}.{}", first.property_key);
            let details = RejectionDetails::from_hit(&property_text, &first.hit, document, context_chars);
            SubgraphScanOutcome::Reject { details }
        }
        SecretScanPolicy::Redact => {
            // Group hits by property so we redact each property's text in one
            // pass. BTreeMap keys on the property name to keep emission order
            // deterministic.
            use std::collections::BTreeMap;
            let mut by_property: BTreeMap<String, Vec<Hit>> = BTreeMap::new();
            for sh in hits {
                by_property.entry(sh.property_key).or_default().push(sh.hit);
            }

            let mut tuples = Vec::new();
            for (property_key, property_hits) in by_property {
                let original = match properties.get(&property_key) {
                    Some(Value::String(s)) => s.to_string(),
                    _ => continue,
                };
                let (redacted, redaction_tuples) = redact_text(&original, &property_hits);
                properties.insert(property_key.clone(), Value::String(redacted.into()));
                for t in redaction_tuples {
                    tuples.push(MemoryRedactionTuple {
                        field: property_key.clone(),
                        rule_id: t.rule_id,
                        original_offset: t.original_offset,
                        redacted_offset: t.redacted_offset,
                    });
                }
            }
            SubgraphScanOutcome::Redact { tuples }
        }
        SecretScanPolicy::Flag => SubgraphScanOutcome::Flag {
            tuples: hits
                .into_iter()
                .map(|sh| MemoryFlagTuple {
                    field: sh.property_key,
                    rule_id: sh.hit.rule_id,
                    offset: sh.hit.start,
                })
                .collect(),
        },
    }
}

// ---------------------------------------------------------------------------
// Metadata values
// ---------------------------------------------------------------------------

/// One step on the way from a metadata key to a string inside its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathSeg {
    Key(String),
    Index(usize),
}

/// Renders a path such as `tags[1]` or `outer.inner`. Used in diagnostics and
/// in the persisted hit's `field`.
pub(crate) fn render_path(path: &[PathSeg]) -> String {
    let mut out = String::new();
    for (i, seg) in path.iter().enumerate() {
        match seg {
            PathSeg::Key(k) if i == 0 => out.push_str(k),
            PathSeg::Key(k) => {
                out.push('.');
                out.push_str(k);
            }
            PathSeg::Index(n) => out.push_str(&format!("[{n}]")),
        }
    }
    out
}

/// A scanner hit inside a metadata value.
#[derive(Debug, Clone)]
pub(crate) struct MetadataHit {
    pub path: Vec<PathSeg>,
    pub hit: Hit,
}

/// Collects every string inside `value`, recursing into lists and maps.
fn collect_strings<'a>(value: &'a Value, path: &mut Vec<PathSeg>, out: &mut Vec<(Vec<PathSeg>, &'a str)>) {
    match value {
        Value::String(s) => out.push((path.clone(), s.as_ref())),
        Value::List(items) => {
            for (i, item) in items.iter().enumerate() {
                path.push(PathSeg::Index(i));
                collect_strings(item, path, out);
                path.pop();
            }
        }
        Value::Map(map) => {
            for (k, v) in map.iter() {
                path.push(PathSeg::Key(k.as_str().to_owned()));
                collect_strings(v, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

/// Scans every string inside the metadata values, including strings nested in
/// lists and maps. Hits come back in key order, then in value order.
///
/// Keys are never scanned. The server-written keys are refused before this
/// runs, so nothing here is scanner or provenance output.
pub(crate) async fn scan_metadata_values(
    metadata: &HashMap<String, Value>,
    allowlist: &Allowlist,
) -> Result<Vec<MetadataHit>, String> {
    let mut keys: Vec<&String> = metadata.keys().collect();
    keys.sort();

    let mut hits = Vec::new();
    for key in keys {
        let mut strings = Vec::new();
        collect_strings(&metadata[key], &mut vec![PathSeg::Key(key.clone())], &mut strings);
        for (path, text) in strings {
            for hit in scan_document_text(text, allowlist.clone()).await? {
                hits.push(MetadataHit {
                    path: path.clone(),
                    hit,
                });
            }
        }
    }
    Ok(hits)
}

/// Returns the string at `path`, or `None` when the path no longer leads to one.
fn string_at<'a>(value: &'a Value, path: &[PathSeg]) -> Option<&'a str> {
    match (path.split_first(), value) {
        (None, Value::String(s)) => Some(s.as_ref()),
        (Some((PathSeg::Index(i), rest)), Value::List(items)) => string_at(items.get(*i)?, rest),
        (Some((PathSeg::Key(k), rest)), Value::Map(map)) => {
            string_at(map.get(&grafeo_common::types::PropertyKey::from(k.as_str()))?, rest)
        }
        _ => None,
    }
}

/// Returns a copy of `value` with the string at `path` replaced.
fn with_string_at(value: &Value, path: &[PathSeg], replacement: &str) -> Value {
    match (path.split_first(), value) {
        (None, Value::String(_)) => Value::String(replacement.into()),
        (Some((PathSeg::Index(i), rest)), Value::List(items)) => {
            let rebuilt: Vec<Value> = items
                .iter()
                .enumerate()
                .map(|(n, item)| {
                    if n == *i {
                        with_string_at(item, rest, replacement)
                    } else {
                        item.clone()
                    }
                })
                .collect();
            Value::List(rebuilt.into())
        }
        (Some((PathSeg::Key(k), rest)), Value::Map(map)) => {
            let rebuilt: std::collections::BTreeMap<_, _> = map
                .iter()
                .map(|(key, item)| {
                    if key.as_str() == k {
                        (key.clone(), with_string_at(item, rest, replacement))
                    } else {
                        (key.clone(), item.clone())
                    }
                })
                .collect();
            Value::Map(std::sync::Arc::new(rebuilt))
        }
        _ => value.clone(),
    }
}

/// Apply `policy` to the metadata hits, producing the outcome the persist layer
/// should act on.
///
/// Mutates `metadata` in place under `Redact`. Each tuple's `field` is the
/// rendered path, such as `title` or `tags[1]`. A `Reject` outcome names the key
/// path and carries an elided window, never the matched bytes.
pub(crate) fn enforce_metadata_scan(
    metadata: &mut HashMap<String, Value>,
    hits: Vec<MetadataHit>,
    policy: SecretScanPolicy,
    context_chars: usize,
) -> SubgraphScanOutcome {
    if hits.is_empty() {
        return SubgraphScanOutcome::Pass;
    }
    let text_of = |metadata: &HashMap<String, Value>, path: &[PathSeg]| -> String {
        let PathSeg::Key(key) = &path[0] else {
            return String::new();
        };
        metadata
            .get(key)
            .and_then(|v| string_at(v, &path[1..]))
            .unwrap_or("")
            .to_owned()
    };
    match policy {
        SecretScanPolicy::Reject => {
            let first = &hits[0];
            let text = text_of(metadata, &first.path);
            let document = format!("metadata:{}", render_path(&first.path));
            SubgraphScanOutcome::Reject {
                details: RejectionDetails::from_hit(&text, &first.hit, document, context_chars),
            }
        }
        SecretScanPolicy::Redact => {
            use std::collections::BTreeMap;
            let mut by_path: BTreeMap<String, (Vec<PathSeg>, Vec<Hit>)> = BTreeMap::new();
            // A link entry with a hit is replaced whole, not edited in place, so it is kept apart.
            let mut cites_hits: BTreeMap<usize, Vec<MetadataHit>> = BTreeMap::new();
            for mh in hits {
                if let Some(index) = cites_entry_index(&mh.path) {
                    cites_hits.entry(index).or_default().push(mh);
                    continue;
                }
                by_path
                    .entry(render_path(&mh.path))
                    .or_insert_with(|| (mh.path.clone(), Vec::new()))
                    .1
                    .push(mh.hit);
            }
            let mut tuples = Vec::new();
            for (label, (path, path_hits)) in by_path {
                let original = text_of(metadata, &path);
                let (redacted, redaction_tuples) = redact_text(&original, &path_hits);
                if let PathSeg::Key(key) = &path[0] {
                    if let Some(current) = metadata.get(key) {
                        let rebuilt = with_string_at(current, &path[1..], &redacted);
                        metadata.insert(key.clone(), rebuilt);
                    }
                }
                for t in redaction_tuples {
                    tuples.push(MemoryRedactionTuple {
                        field: label.clone(),
                        rule_id: t.rule_id,
                        original_offset: t.original_offset,
                        redacted_offset: t.redacted_offset,
                    });
                }
            }
            tuples.extend(redact_cites_entries(metadata, cites_hits));
            SubgraphScanOutcome::Redact { tuples }
        }
        SecretScanPolicy::Flag => SubgraphScanOutcome::Flag {
            tuples: hits
                .into_iter()
                .map(|mh| MemoryFlagTuple {
                    field: render_path(&mh.path),
                    rule_id: mh.hit.rule_id,
                    offset: mh.hit.start,
                })
                .collect(),
        },
    }
}

/// The caller key holding a section's link entries.
const CITES_KEY: &str = crate::page_links::CITES_KEY;

/// The index of the `cites` entry a hit's path lies in, or `None` for a hit anywhere else.
fn cites_entry_index(path: &[PathSeg]) -> Option<usize> {
    match path {
        [PathSeg::Key(key), PathSeg::Index(index), ..] if key == CITES_KEY => Some(*index),
        _ => None,
    }
}

/// Replaces each `cites` entry that has a hit with a marker, and returns one redaction tuple per hit.
///
/// An entry's `raw`, `target` and `fragment` come from document text, so a hit means the entry holds a secret. Cutting
/// the secret out of `raw` would still leave a half link, so the entry keeps only its `kind` and `syntax` and is
/// marked `redacted`. Those two are copied only when they are the values the extractor writes, so they cannot carry
/// text of their own. A hit's offsets are those of the original string, and the string is gone, so both offsets of its
/// tuple are the hit's start.
fn redact_cites_entries(
    metadata: &mut HashMap<String, Value>,
    cites_hits: std::collections::BTreeMap<usize, Vec<MetadataHit>>,
) -> Vec<MemoryRedactionTuple> {
    let mut tuples = Vec::new();
    if cites_hits.is_empty() {
        return tuples;
    }
    if let Some(Value::List(entries)) = metadata.get(CITES_KEY) {
        let rebuilt: Vec<Value> = entries
            .iter()
            .enumerate()
            .map(|(n, entry)| {
                if cites_hits.contains_key(&n) {
                    redacted_cites_entry(entry)
                } else {
                    entry.clone()
                }
            })
            .collect();
        metadata.insert(CITES_KEY.to_owned(), Value::List(rebuilt.into()));
    }
    for hits in cites_hits.into_values() {
        for mh in hits {
            tuples.push(MemoryRedactionTuple {
                field: render_path(&mh.path),
                rule_id: mh.hit.rule_id,
                original_offset: mh.hit.start,
                redacted_offset: mh.hit.start,
            });
        }
    }
    tuples
}

/// A `cites` entry reduced to `{kind, syntax, redacted: true}`.
fn redacted_cites_entry(entry: &Value) -> Value {
    let keep = |key: &str, allowed: &[&str]| -> Option<(grafeo_common::types::PropertyKey, Value)> {
        let Value::Map(map) = entry else { return None };
        let value = map.get(&grafeo_common::types::PropertyKey::from(key))?;
        let Value::String(text) = value else { return None };
        allowed
            .contains(&text.as_ref())
            .then(|| (grafeo_common::types::PropertyKey::from(key), value.clone()))
    };
    let mut marker: std::collections::BTreeMap<_, _> = std::collections::BTreeMap::new();
    marker.extend(keep("kind", &["cite", "link"]));
    marker.extend(keep("syntax", &["md", "wiki"]));
    marker.insert(grafeo_common::types::PropertyKey::from("redacted"), Value::Bool(true));
    Value::Map(std::sync::Arc::new(marker))
}

/// Converts a metadata scan outcome into the persistable hit list. Each hit
/// names its field, so a reader can tell it from a body hit.
pub(crate) fn metadata_outcome_hits(outcome: &SubgraphScanOutcome) -> Vec<PersistedScanHit> {
    subgraph_outcome_hits(outcome)
        .into_iter()
        .map(|h| PersistedScanHit {
            source: "metadata",
            ..h
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use elastane_core::AllowlistScope;
    use elastane_inference::{Entity, Fact, Relation};

    #[tokio::test]
    async fn clean_text_returns_no_hits() {
        let hits = scan_document_text("just a normal note about the weather", Allowlist::empty())
            .await
            .unwrap();
        assert!(hits.is_empty());
    }

    #[tokio::test]
    async fn synthetic_aws_key_is_detected_under_threshold() {
        // AKIA-prefixed access-key-id with the right shape; gitleaks'
        // `aws-access-token` rule picks this up.
        let text = "config: aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"";
        assert!(text.len() <= LARGE_DOC_THRESHOLD_BYTES);
        let hits = scan_document_text(text, Allowlist::empty()).await.unwrap();
        assert!(!hits.is_empty(), "expected scanner to detect synthetic AWS key");
    }

    #[tokio::test]
    async fn synthetic_aws_key_is_detected_over_threshold() {
        // Pad the document well beyond LARGE_DOC_THRESHOLD_BYTES so the
        // `spawn_blocking` branch runs; embed an AKIA token at the end so
        // we exercise the same scan path without truncation surprises.
        let mut text = "lorem ipsum ".repeat(LARGE_DOC_THRESHOLD_BYTES / 12 + 1);
        assert!(text.len() > LARGE_DOC_THRESHOLD_BYTES);
        text.push_str(" aws_access_key_id=\"AKIAIOSFODNN7EXAMPLE\"");
        let hits = scan_document_text(&text, Allowlist::empty()).await.unwrap();
        assert!(
            !hits.is_empty(),
            "expected off-thread scanner to detect synthetic AWS key"
        );
    }

    #[tokio::test]
    async fn allowlist_suppresses_synthetic_aws_hit() {
        let record = AllowlistRecord {
            entry_id: "e1".to_owned(),
            rule_id: "aws-access-token".to_owned(),
            pattern: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
            scope: AllowlistScope::Instance,
            reason: "documented test fixture".to_owned(),
            created_at_ms: 0,
            expires_at_ms: None,
        };
        let allowlist = build_scan_allowlist(std::slice::from_ref(&record), None, None).unwrap();
        // Use a text with only the AKIA token — the assignment-shape phrasing
        // can additionally trip a `generic-api-key` rule that this allowlist
        // (scoped to aws-access-token) doesn't suppress.
        let text = "AKIAIOSFODNN7EXAMPLE";
        let hits = scan_document_text(text, allowlist).await.unwrap();
        assert!(
            !hits.iter().any(|h| h.rule_id == "aws-access-token"),
            "expected allowlist to suppress aws-access-token hit; got {hits:?}"
        );
    }

    #[tokio::test]
    async fn allowlist_with_non_matching_pattern_leaves_hit_visible() {
        let record = AllowlistRecord {
            entry_id: "e1".to_owned(),
            rule_id: "aws-access-token".to_owned(),
            pattern: "AKIA0000NOTTHEKEY000".to_owned(),
            pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
            scope: AllowlistScope::Instance,
            reason: "different fixture".to_owned(),
            created_at_ms: 0,
            expires_at_ms: None,
        };
        let allowlist = build_scan_allowlist(std::slice::from_ref(&record), None, None).unwrap();
        let text = "config: aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"";
        let hits = scan_document_text(text, allowlist).await.unwrap();
        assert!(!hits.is_empty(), "expected hit when allowlist pattern doesn't match");
    }

    #[test]
    fn build_scan_allowlist_filters_out_of_scope_layer_entries() {
        let alice = LayerId::new("alice").unwrap();
        let bob = LayerId::new("bob").unwrap();
        let record = AllowlistRecord {
            entry_id: "e1".to_owned(),
            rule_id: "aws-access-token".to_owned(),
            pattern: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
            scope: AllowlistScope::Layer(alice.clone()),
            reason: "alice-only fixture".to_owned(),
            created_at_ms: 0,
            expires_at_ms: None,
        };
        // In-scope: layer=alice → entry compiles into the allowlist.
        let in_scope = build_scan_allowlist(std::slice::from_ref(&record), Some(&alice), None).unwrap();
        assert_eq!(in_scope.len(), 1);
        // Out-of-scope: layer=bob → entry filtered out.
        let out_of_scope = build_scan_allowlist(std::slice::from_ref(&record), Some(&bob), None).unwrap();
        assert!(out_of_scope.is_empty());
        // Out-of-scope: no layer context → entry filtered out.
        let no_context = build_scan_allowlist(std::slice::from_ref(&record), None, None).unwrap();
        assert!(no_context.is_empty());
    }

    /// Synthetic AWS access key id from AWS's own documentation; gitleaks'
    /// `aws-access-token` rule detects it. Used in the memory-level scan
    /// tests below as a stable hit-producing value.
    const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    #[test]
    fn scan_extraction_result_empty_returns_no_hits() {
        let result = ExtractionResult::default();
        assert!(scan_extraction_result(&result, &Allowlist::empty()).is_empty());
    }

    #[test]
    fn scan_extraction_result_clean_extraction_returns_no_hits() {
        let result = ExtractionResult {
            facts: vec![Fact {
                text: "rust is great for systems programming".to_owned(),
            }],
            entities: vec![Entity {
                name: "Rust".to_owned(),
                entity_type: "Language".to_owned(),
            }],
            relations: vec![Relation {
                source: "Rust".to_owned(),
                target: "systems programming".to_owned(),
                relation_type: "is_used_for".to_owned(),
            }],
        };
        assert!(scan_extraction_result(&result, &Allowlist::empty()).is_empty());
    }

    #[test]
    fn scan_extraction_result_detects_secret_in_fact_text() {
        let result = ExtractionResult {
            facts: vec![Fact {
                text: format!("the API key is {SYNTHETIC_AKIA_KEY}"),
            }],
            ..ExtractionResult::default()
        };
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        assert_eq!(hits.len(), 1, "expected one hit, got {hits:?}");
        assert_eq!(hits[0].field, FieldRef::FactText(0));
        assert_eq!(hits[0].field.to_string(), "fact[0].text");
        assert!(!hits[0].hit.rule_id.is_empty());
    }

    #[test]
    fn scan_extraction_result_detects_secret_in_entity_name() {
        // Pad to entity index 2 so the field path's index marker is meaningful.
        let result = ExtractionResult {
            entities: vec![
                Entity {
                    name: "Alice".to_owned(),
                    entity_type: "Person".to_owned(),
                },
                Entity {
                    name: "Bob".to_owned(),
                    entity_type: "Person".to_owned(),
                },
                Entity {
                    name: format!("token-{SYNTHETIC_AKIA_KEY}"),
                    entity_type: "Credential".to_owned(),
                },
            ],
            ..ExtractionResult::default()
        };
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        assert_eq!(hits.len(), 1, "expected one hit, got {hits:?}");
        assert_eq!(hits[0].field, FieldRef::EntityName(2));
    }

    #[test]
    fn scan_extraction_result_detects_secret_in_relation_target() {
        let result = ExtractionResult {
            relations: vec![Relation {
                source: "Alice".to_owned(),
                target: format!("uses-{SYNTHETIC_AKIA_KEY}"),
                relation_type: "uses".to_owned(),
            }],
            ..ExtractionResult::default()
        };
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        assert_eq!(hits.len(), 1, "expected one hit, got {hits:?}");
        assert_eq!(hits[0].field, FieldRef::RelationTarget(0));
    }

    #[test]
    fn field_ref_display_matches_legacy_labels() {
        assert_eq!(FieldRef::FactText(0).to_string(), "fact[0].text");
        assert_eq!(FieldRef::EntityName(1).to_string(), "entity[1].name");
        assert_eq!(FieldRef::EntityType(2).to_string(), "entity[2].entity_type");
        assert_eq!(FieldRef::RelationSource(3).to_string(), "relation[3].source");
        assert_eq!(FieldRef::RelationTarget(4).to_string(), "relation[4].target");
        assert_eq!(FieldRef::RelationType(5).to_string(), "relation[5].relation_type");
    }

    #[test]
    fn apply_extraction_redaction_mutates_only_named_slot() {
        let mut result = ExtractionResult {
            facts: vec![
                Fact {
                    text: "first".to_owned(),
                },
                Fact {
                    text: "second".to_owned(),
                },
            ],
            entities: vec![Entity {
                name: "untouched".to_owned(),
                entity_type: "Type".to_owned(),
            }],
            relations: vec![],
        };
        apply_extraction_redaction(&mut result, &FieldRef::FactText(1), "REPLACED".to_owned());
        assert_eq!(result.facts[0].text, "first");
        assert_eq!(result.facts[1].text, "REPLACED");
        assert_eq!(result.entities[0].name, "untouched");
        assert_eq!(result.entities[0].entity_type, "Type");
    }

    #[test]
    fn apply_extraction_redaction_for_each_variant() {
        let mut result = ExtractionResult {
            facts: vec![Fact { text: "f0".into() }],
            entities: vec![Entity {
                name: "e0n".into(),
                entity_type: "e0t".into(),
            }],
            relations: vec![Relation {
                source: "r0s".into(),
                target: "r0t".into(),
                relation_type: "r0rt".into(),
            }],
        };
        apply_extraction_redaction(&mut result, &FieldRef::FactText(0), "F".into());
        apply_extraction_redaction(&mut result, &FieldRef::EntityName(0), "EN".into());
        apply_extraction_redaction(&mut result, &FieldRef::EntityType(0), "ET".into());
        apply_extraction_redaction(&mut result, &FieldRef::RelationSource(0), "RS".into());
        apply_extraction_redaction(&mut result, &FieldRef::RelationTarget(0), "RT".into());
        apply_extraction_redaction(&mut result, &FieldRef::RelationType(0), "RRT".into());
        assert_eq!(result.facts[0].text, "F");
        assert_eq!(result.entities[0].name, "EN");
        assert_eq!(result.entities[0].entity_type, "ET");
        assert_eq!(result.relations[0].source, "RS");
        assert_eq!(result.relations[0].target, "RT");
        assert_eq!(result.relations[0].relation_type, "RRT");
    }

    // ── Policy-aware enforcement helper tests ────────────────────────

    fn aws_hit(start: usize, end: usize) -> Hit {
        Hit {
            rule_id: "aws-access-token".to_owned(),
            start,
            end,
        }
    }

    /// Default context size used in this module's enforcement-helper tests.
    /// Mirrors `elastane_secret_scanner::DEFAULT_CONTEXT_CHARS` but is local
    /// so test churn doesn't depend on the upstream constant.
    const TEST_CONTEXT_CHARS: usize = 20;

    #[test]
    fn enforce_document_scan_pass_when_no_hits() {
        let outcome = enforce_document_scan(
            "nothing to see here",
            Vec::new(),
            SecretScanPolicy::Reject,
            "<doc>",
            TEST_CONTEXT_CHARS,
        );
        assert!(matches!(outcome, DocumentScanOutcome::Pass));
    }

    #[test]
    fn enforce_document_scan_reject_returns_details_with_elided_context() {
        let text = format!("key={SYNTHETIC_AKIA_KEY}");
        let start = text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let outcome = enforce_document_scan(
            &text,
            vec![aws_hit(start, end)],
            SecretScanPolicy::Reject,
            "<doc>",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            DocumentScanOutcome::Reject { details } => {
                assert_eq!(details.rule_id, "aws-access-token");
                assert_eq!(details.offset, start);
                assert_eq!(details.document, "<doc>");
                assert!(details.context.contains("[...]"));
                assert!(!details.context.contains(SYNTHETIC_AKIA_KEY));
            }
            other => panic!("expected Reject, got {other:?}"),
        }
    }

    #[test]
    fn enforce_document_scan_redact_strips_bytes_and_records_tuples() {
        let text = format!("config: {SYNTHETIC_AKIA_KEY}");
        let start = text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let outcome = enforce_document_scan(
            &text,
            vec![aws_hit(start, end)],
            SecretScanPolicy::Redact,
            "<doc>",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            DocumentScanOutcome::Redact { redacted_text, tuples } => {
                assert!(!redacted_text.contains(SYNTHETIC_AKIA_KEY));
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].rule_id, "aws-access-token");
                assert_eq!(tuples[0].original_offset, start);
            }
            other => panic!("expected Redact, got {other:?}"),
        }
    }

    #[test]
    fn enforce_document_scan_flag_keeps_text_and_records_tuples() {
        let text = format!("config: {SYNTHETIC_AKIA_KEY}");
        let start = text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let outcome = enforce_document_scan(
            &text,
            vec![aws_hit(start, end)],
            SecretScanPolicy::Flag,
            "<doc>",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            DocumentScanOutcome::Flag { tuples } => {
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].rule_id, "aws-access-token");
                assert_eq!(tuples[0].offset, start);
            }
            other => panic!("expected Flag, got {other:?}"),
        }
    }

    #[test]
    fn enforce_memory_scan_pass_when_no_hits() {
        let mut result = ExtractionResult::default();
        let outcome = enforce_memory_scan(&mut result, Vec::new(), SecretScanPolicy::Reject, TEST_CONTEXT_CHARS);
        assert!(matches!(outcome, MemoryScanOutcome::Pass));
    }

    #[test]
    fn enforce_memory_scan_reject_returns_details_with_field_label() {
        let mut result = ExtractionResult {
            facts: vec![Fact {
                text: format!("see {SYNTHETIC_AKIA_KEY}"),
            }],
            ..ExtractionResult::default()
        };
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        let outcome = enforce_memory_scan(&mut result, hits, SecretScanPolicy::Reject, TEST_CONTEXT_CHARS);
        match outcome {
            MemoryScanOutcome::Reject { details } => {
                assert_eq!(details.rule_id, "aws-access-token");
                assert_eq!(details.document, "fact[0].text");
                assert!(details.context.contains("[...]"));
                assert!(!details.context.contains(SYNTHETIC_AKIA_KEY));
            }
            other => panic!("expected Reject, got {other:?}"),
        }
        // Reject does not mutate the result.
        assert!(result.facts[0].text.contains(SYNTHETIC_AKIA_KEY));
    }

    #[test]
    fn enforce_memory_scan_redact_mutates_extraction_result_and_records_tuples() {
        let mut result = ExtractionResult {
            facts: vec![Fact {
                text: format!("see {SYNTHETIC_AKIA_KEY}"),
            }],
            ..ExtractionResult::default()
        };
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        let outcome = enforce_memory_scan(&mut result, hits, SecretScanPolicy::Redact, TEST_CONTEXT_CHARS);
        match outcome {
            MemoryScanOutcome::Redact { tuples } => {
                assert!(!result.facts[0].text.contains(SYNTHETIC_AKIA_KEY));
                assert!(result.facts[0].text.contains("[REDACTED:aws-access-token]"));
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].field, "fact[0].text");
            }
            other => panic!("expected Redact, got {other:?}"),
        }
    }

    #[test]
    fn enforce_memory_scan_flag_keeps_extraction_result_and_records_tuples() {
        let mut result = ExtractionResult {
            entities: vec![Entity {
                name: format!("token-{SYNTHETIC_AKIA_KEY}"),
                entity_type: "Credential".to_owned(),
            }],
            ..ExtractionResult::default()
        };
        let original_name = result.entities[0].name.clone();
        let hits = scan_extraction_result(&result, &Allowlist::empty());
        let outcome = enforce_memory_scan(&mut result, hits, SecretScanPolicy::Flag, TEST_CONTEXT_CHARS);
        match outcome {
            MemoryScanOutcome::Flag { tuples } => {
                assert_eq!(result.entities[0].name, original_name);
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].field, "entity[0].name");
                assert_eq!(tuples[0].rule_id, "aws-access-token");
            }
            other => panic!("expected Flag, got {other:?}"),
        }
    }

    // ── Subgraph-level scan tests ───────────────────────────────────

    fn subgraph_props() -> HashMap<String, Value> {
        let mut p = HashMap::new();
        p.insert(
            "canonical_id".to_owned(),
            Value::String("imported-node".to_owned().into()),
        );
        p
    }

    #[tokio::test]
    async fn scan_subgraph_properties_returns_no_hits_on_clean_node() {
        let mut p = subgraph_props();
        p.insert("body".to_owned(), Value::String("just a normal note".to_owned().into()));
        let hits = scan_subgraph_properties(&p, &Allowlist::empty()).await.unwrap();
        assert!(hits.is_empty());
    }

    #[tokio::test]
    async fn scan_subgraph_properties_detects_hit_in_string_property() {
        let mut p = subgraph_props();
        p.insert(
            "body".to_owned(),
            Value::String(format!("config: {SYNTHETIC_AKIA_KEY}").into()),
        );
        let hits = scan_subgraph_properties(&p, &Allowlist::empty()).await.unwrap();
        assert_eq!(hits.len(), 1, "expected one hit, got {hits:?}");
        assert_eq!(hits[0].property_key, "body");
        assert_eq!(hits[0].hit.rule_id, "aws-access-token");
    }

    #[tokio::test]
    async fn scan_subgraph_properties_skips_provenance_and_scanner_keys() {
        let mut p = subgraph_props();
        // A `_provenance_*` key carrying a synthetic key must not produce a
        // hit — it is sync-set metadata, not user content from the peer.
        p.insert(
            "_provenance_sync_source_layer".to_owned(),
            Value::String(format!("payload-{SYNTHETIC_AKIA_KEY}").into()),
        );
        // Likewise for scanner-set audit keys.
        p.insert(
            "secret_scan_hits_json".to_owned(),
            Value::String(format!("[{SYNTHETIC_AKIA_KEY}]").into()),
        );
        let hits = scan_subgraph_properties(&p, &Allowlist::empty()).await.unwrap();
        assert!(
            hits.is_empty(),
            "expected provenance and scanner keys to be skipped; got {hits:?}"
        );
    }

    #[tokio::test]
    async fn scan_subgraph_properties_ignores_non_string_values() {
        let mut p = subgraph_props();
        p.insert("count".to_owned(), Value::Int64(42));
        p.insert("body".to_owned(), Value::String("clean".to_owned().into()));
        let hits = scan_subgraph_properties(&p, &Allowlist::empty()).await.unwrap();
        assert!(hits.is_empty());
    }

    fn aws_subgraph_hit(property_key: &str, start: usize, end: usize) -> SubgraphHit {
        SubgraphHit {
            property_key: property_key.to_owned(),
            hit: aws_hit(start, end),
        }
    }

    #[test]
    fn enforce_subgraph_scan_pass_when_no_hits() {
        let mut p = subgraph_props();
        let outcome = enforce_subgraph_scan(
            &mut p,
            Vec::new(),
            SecretScanPolicy::Reject,
            "imported-node",
            TEST_CONTEXT_CHARS,
        );
        assert!(matches!(outcome, SubgraphScanOutcome::Pass));
    }

    #[test]
    fn enforce_subgraph_scan_reject_uses_canonical_id_and_property_in_document_label() {
        let body_text = format!("config: {SYNTHETIC_AKIA_KEY}");
        let start = body_text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let mut p = subgraph_props();
        p.insert("body".to_owned(), Value::String(body_text.clone().into()));

        let outcome = enforce_subgraph_scan(
            &mut p,
            vec![aws_subgraph_hit("body", start, end)],
            SecretScanPolicy::Reject,
            "imported-node",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            SubgraphScanOutcome::Reject { details } => {
                assert_eq!(details.rule_id, "aws-access-token");
                assert_eq!(details.document, "imported-node.body");
                assert_eq!(details.offset, start);
                assert!(details.context.contains("[...]"));
                assert!(!details.context.contains(SYNTHETIC_AKIA_KEY));
            }
            other => panic!("expected Reject, got {other:?}"),
        }
        // Reject does not mutate the property.
        match p.get("body") {
            Some(Value::String(s)) => assert_eq!(s.to_string(), body_text),
            _ => panic!("body property missing"),
        }
    }

    #[test]
    fn enforce_subgraph_scan_redact_mutates_property_and_records_tuples() {
        let body_text = format!("config: {SYNTHETIC_AKIA_KEY}");
        let start = body_text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let mut p = subgraph_props();
        p.insert("body".to_owned(), Value::String(body_text.into()));

        let outcome = enforce_subgraph_scan(
            &mut p,
            vec![aws_subgraph_hit("body", start, end)],
            SecretScanPolicy::Redact,
            "imported-node",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            SubgraphScanOutcome::Redact { tuples } => {
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].field, "body");
                assert_eq!(tuples[0].rule_id, "aws-access-token");
                let body = match p.get("body") {
                    Some(Value::String(s)) => s.to_string(),
                    _ => panic!("body property missing"),
                };
                assert!(!body.contains(SYNTHETIC_AKIA_KEY));
                assert!(body.contains("[REDACTED:aws-access-token]"));
            }
            other => panic!("expected Redact, got {other:?}"),
        }
    }

    #[test]
    fn enforce_subgraph_scan_flag_keeps_property_and_records_tuples() {
        let body_text = format!("config: {SYNTHETIC_AKIA_KEY}");
        let start = body_text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let original = body_text.clone();
        let mut p = subgraph_props();
        p.insert("body".to_owned(), Value::String(body_text.into()));

        let outcome = enforce_subgraph_scan(
            &mut p,
            vec![aws_subgraph_hit("body", start, end)],
            SecretScanPolicy::Flag,
            "imported-node",
            TEST_CONTEXT_CHARS,
        );
        match outcome {
            SubgraphScanOutcome::Flag { tuples } => {
                assert_eq!(tuples.len(), 1);
                assert_eq!(tuples[0].field, "body");
                assert_eq!(tuples[0].rule_id, "aws-access-token");
                assert_eq!(tuples[0].offset, start);
                match p.get("body") {
                    Some(Value::String(s)) => assert_eq!(s.to_string(), original),
                    _ => panic!("body property missing"),
                }
            }
            other => panic!("expected Flag, got {other:?}"),
        }
    }

    #[test]
    fn subgraph_outcome_hits_tags_source_subgraph() {
        let outcome = SubgraphScanOutcome::Flag {
            tuples: vec![MemoryFlagTuple {
                field: "body".to_owned(),
                rule_id: "aws-access-token".to_owned(),
                offset: 7,
            }],
        };
        let hits = subgraph_outcome_hits(&outcome);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "subgraph");
        assert_eq!(hits[0].field.as_deref(), Some("body"));
        assert_eq!(hits[0].rule_id, "aws-access-token");
        assert!(hits[0].redacted_offset.is_none());
    }

    // ── RejectionDetails tests ──────────────────────────────────────

    #[test]
    fn rejection_details_render_message_excludes_matched_bytes() {
        let text = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let start = text.find(SYNTHETIC_AKIA_KEY).unwrap();
        let end = start + SYNTHETIC_AKIA_KEY.len();
        let details = RejectionDetails::from_hit(&text, &aws_hit(start, end), "src/example.toml", 20);
        let message = details.render_message();
        assert!(message.contains("rule_id=aws-access-token"));
        assert!(message.contains("doc=src/example.toml"));
        assert!(message.contains(&format!("offset={start}")));
        assert!(message.contains("[...]"));
        assert!(
            !message.contains(SYNTHETIC_AKIA_KEY),
            "render_message leaked: {message}"
        );
        assert!(message.contains(REMEDIATION_POINTER));
    }

    #[test]
    fn rejection_details_from_hit_uses_field_text_for_memory_level() {
        // The memory-level path passes the *field's* text — not a flat
        // document — so we test that the offsets map correctly: a hit at
        // offset 4 in a field text produces an elided context with the
        // marker in the right spot, regardless of any outer document.
        let field_text = "see AKIAIOSFODNN7EXAMPLE";
        let hit = aws_hit(4, 4 + SYNTHETIC_AKIA_KEY.len());
        let details = RejectionDetails::from_hit(field_text, &hit, "fact[0].text", 20);
        assert_eq!(details.offset, 4);
        assert!(details.context.contains("see "));
        assert!(details.context.contains("[...]"));
        assert!(!details.context.contains(SYNTHETIC_AKIA_KEY));
    }

    // ── metadata values ─────────────────────────────────────────────

    fn nested_metadata() -> HashMap<String, Value> {
        let mut inner = std::collections::BTreeMap::new();
        inner.insert(
            grafeo_common::types::PropertyKey::from("token"),
            Value::String(format!("see {SYNTHETIC_AKIA_KEY}").into()),
        );
        let mut m = HashMap::new();
        m.insert("title".to_owned(), Value::String("clean".into()));
        m.insert("count".to_owned(), Value::Int64(3));
        m.insert(
            "tags".to_owned(),
            Value::List(
                vec![
                    Value::String("fine".into()),
                    Value::String(format!("see {SYNTHETIC_AKIA_KEY}").into()),
                ]
                .into(),
            ),
        );
        m.insert("outer".to_owned(), Value::Map(std::sync::Arc::new(inner)));
        m
    }

    #[test]
    fn render_path_marks_keys_and_indexes() {
        let path = vec![
            PathSeg::Key("outer".into()),
            PathSeg::Key("tags".into()),
            PathSeg::Index(2),
        ];
        assert_eq!(render_path(&path), "outer.tags[2]");
        assert_eq!(render_path(&[PathSeg::Key("title".into())]), "title");
    }

    #[tokio::test]
    async fn scan_metadata_values_reaches_strings_nested_in_lists_and_maps() {
        let m = nested_metadata();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let paths: Vec<String> = hits.iter().map(|h| render_path(&h.path)).collect();
        assert_eq!(paths, vec!["outer.token".to_owned(), "tags[1]".to_owned()]);
    }

    #[tokio::test]
    async fn scan_metadata_values_passes_clean_values() {
        let mut m = HashMap::new();
        m.insert("title".to_owned(), Value::String("clean".into()));
        m.insert("count".to_owned(), Value::Int64(3));
        assert!(scan_metadata_values(&m, &Allowlist::empty()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn enforce_metadata_scan_redacts_nested_strings_in_place() {
        let mut m = nested_metadata();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Redact, TEST_CONTEXT_CHARS);
        let persisted = metadata_outcome_hits(&outcome);
        assert_eq!(persisted.len(), 2);
        assert!(persisted.iter().all(|h| h.source == "metadata"));
        let fields: Vec<&str> = persisted.iter().filter_map(|h| h.field.as_deref()).collect();
        assert!(fields.contains(&"tags[1]") && fields.contains(&"outer.token"));

        let rendered = format!("{m:?}");
        assert!(
            !rendered.contains(SYNTHETIC_AKIA_KEY),
            "redaction left bytes: {rendered}"
        );
        // Clean strings and non-strings are untouched.
        assert_eq!(m["title"], Value::String("clean".into()));
        assert_eq!(m["count"], Value::Int64(3));
    }

    #[tokio::test]
    async fn enforce_metadata_scan_reject_names_the_path_without_the_bytes() {
        let mut m = nested_metadata();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Reject, TEST_CONTEXT_CHARS);
        let SubgraphScanOutcome::Reject { details } = outcome else {
            panic!("expected reject");
        };
        let message = details.render_message();
        assert!(message.contains("metadata:outer.token"), "{message}");
        assert!(!message.contains(SYNTHETIC_AKIA_KEY), "{message}");
    }

    #[tokio::test]
    async fn enforce_metadata_scan_flag_keeps_values_and_records_fields() {
        let mut m = nested_metadata();
        let before = format!("{m:?}").len();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Flag, TEST_CONTEXT_CHARS);
        assert_eq!(format!("{m:?}").len(), before);
        let persisted = metadata_outcome_hits(&outcome);
        assert_eq!(persisted.len(), 2);
        assert!(persisted.iter().all(|h| h.redacted_offset.is_none()));
    }

    /// A `cites` list: a clean entry, one whose `raw` holds a secret, and one whose `target` and `kind` do.
    fn cites_metadata() -> HashMap<String, Value> {
        let leak = format!("see {SYNTHETIC_AKIA_KEY}");
        let entries = serde_json::json!([
            { "kind": "link", "syntax": "md", "target": "ingest:doc:docs:a.md", "raw": "[a](a.md)", "fragment": null },
            { "kind": "link", "syntax": "md", "target": "ingest:doc:docs:b.md", "raw": format!("[{leak}](b.md)"), "fragment": null },
            { "kind": format!("x {SYNTHETIC_AKIA_KEY}"), "syntax": "wiki", "target": leak, "raw": "[[x]]", "fragment": "f" },
        ]);
        let mut m = HashMap::new();
        m.insert("cites".to_owned(), elastane_core::json_to_grafeo(entries));
        m
    }

    #[tokio::test]
    async fn redacting_a_cites_entry_with_a_hit_leaves_only_a_marker() {
        let mut m = cites_metadata();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Redact, TEST_CONTEXT_CHARS);
        let persisted = metadata_outcome_hits(&outcome);
        let fields: Vec<&str> = persisted.iter().filter_map(|h| h.field.as_deref()).collect();
        assert!(
            fields.contains(&"cites[1].raw") && fields.contains(&"cites[2].target"),
            "{fields:?}"
        );

        let stored = format!("{m:?}");
        assert!(!stored.contains(SYNTHETIC_AKIA_KEY), "redaction left bytes: {stored}");
        let Value::List(entries) = &m["cites"] else {
            panic!("cites stays a list");
        };
        let key = |name: &str| grafeo_common::types::PropertyKey::from(name);
        let map_of = |n: usize| match &entries[n] {
            Value::Map(map) => map.clone(),
            other => panic!("entry {n} is {other:?}"),
        };
        // A clean entry is untouched.
        assert_eq!(map_of(0).get(&key("raw")), Some(&Value::String("[a](a.md)".into())));
        // An entry with a hit keeps its kind and syntax, and is marked.
        let marked = map_of(1);
        assert_eq!(marked.len(), 3);
        assert_eq!(marked.get(&key("kind")), Some(&Value::String("link".into())));
        assert_eq!(marked.get(&key("syntax")), Some(&Value::String("md".into())));
        assert_eq!(marked.get(&key("redacted")), Some(&Value::Bool(true)));
        // A `kind` that is not one the extractor writes is dropped, so a marker cannot carry text.
        let hostile = map_of(2);
        assert_eq!(hostile.get(&key("kind")), None);
        assert_eq!(hostile.get(&key("syntax")), Some(&Value::String("wiki".into())));
        assert_eq!(hostile.get(&key("redacted")), Some(&Value::Bool(true)));
        assert_eq!(hostile.get(&key("target")), None);
    }

    #[tokio::test]
    async fn a_cites_hit_under_reject_names_the_entry_without_the_bytes() {
        let mut m = cites_metadata();
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Reject, TEST_CONTEXT_CHARS);
        let SubgraphScanOutcome::Reject { details } = outcome else {
            panic!("expected reject");
        };
        let message = details.render_message();
        assert!(message.contains("metadata:cites[1].raw"), "{message}");
        assert!(!message.contains(SYNTHETIC_AKIA_KEY), "{message}");
    }

    #[tokio::test]
    async fn a_cites_hit_under_flag_keeps_the_entry_and_records_the_field() {
        let mut m = cites_metadata();
        let before = format!("{m:?}");
        let hits = scan_metadata_values(&m, &Allowlist::empty()).await.unwrap();
        let outcome = enforce_metadata_scan(&mut m, hits, SecretScanPolicy::Flag, TEST_CONTEXT_CHARS);
        assert_eq!(format!("{m:?}"), before);
        let fields: Vec<String> = metadata_outcome_hits(&outcome)
            .into_iter()
            .filter_map(|h| h.field)
            .collect();
        assert!(fields.iter().any(|f| f == "cites[1].raw"), "{fields:?}");
    }

    #[test]
    fn scanner_property_keys_sit_under_the_reserved_prefix() {
        assert!(SECRET_SCAN_ACTION_PROPERTY.starts_with(elastane_core::SECRET_SCAN_KEY_PREFIX));
        assert!(SECRET_SCAN_HITS_PROPERTY.starts_with(elastane_core::SECRET_SCAN_KEY_PREFIX));
    }
}
