//! The `--from-json` escape hatch: a versioned, schema-validated boundary for
//! out-of-tree or other-language connectors.
//!
//! A connector that cannot be an in-tree module renders pages on its own and
//! feeds them in as a JSON envelope on stdin. Accepting arbitrary JSON would let
//! that contract drift silently, so the boundary is explicit: the envelope
//! carries a `schema_version`, the payload is validated against a published JSON
//! Schema, and an unknown or unsupported version is rejected loudly *before* any
//! document is processed. The published schema is derived from the input types
//! below (so it cannot drift from them) and committed under `schemas/`.
//!
//! The contract takes each page as a single Markdown `body`; the shared chunker
//! sections it by headings and the ingestion core assigns identities. A document
//! must carry a stable `source_page_id` — the whole reason a connector exists is
//! that its source system exposes one — so the page-ID identity form always
//! applies, the same way the in-tree connectors construct identity.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::source_document::{SourceDocument, assign_canonical_ids};
use crate::{CliError, CliResult, ingest_docs};

/// Highest `schema_version` this build understands. Bumped only when the input
/// shape changes incompatibly; additive changes ride the same version.
pub(crate) const WIKI_INGEST_SCHEMA_VERSION: u32 = 1;

/// The committed, published JSON Schema. Generated from the types below (see the
/// `schema_matches_committed` test) so the artifact external authors validate
/// against is exactly what this build enforces.
const COMMITTED_SCHEMA: &str = include_str!("../schemas/wiki-ingest.v1.schema.json");

/// The stdin envelope: a version stamp plus the documents to ingest.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FromJsonEnvelope {
    /// Contract version. Validated directly from the raw JSON before
    /// deserialization (so an unsupported version gives a clear error rather than
    /// a confusing field mismatch), and kept here so the field is accepted under
    /// `deny_unknown_fields` and appears as a required property in the published
    /// schema.
    #[allow(dead_code)]
    pub schema_version: u32,
    pub documents: Vec<FromJsonDocument>,
}

/// One normalized page from an out-of-tree connector.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FromJsonDocument {
    /// Origin system tag; the first keying field of the page-ID identity form.
    pub source_system: String,
    /// Logical grouping within the system (a space, namespace, or notebook).
    pub source_collection: String,
    /// Stable source page ID; the second keying field of the page-ID identity
    /// form. Required: a connector exists because its source exposes a stable ID.
    pub source_page_id: String,
    /// Human-facing URL for provenance. Metadata only.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Page title. Metadata only.
    #[serde(default)]
    pub title: Option<String>,
    /// Source-reported last-modified marker, for staleness.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Source-reported revision/version marker, for staleness.
    #[serde(default)]
    pub revision_id: Option<String>,
    /// Non-identity metadata to carry through as queryable properties. Raw keys;
    /// they are namespaced on the way in.
    #[serde(default)]
    pub frontmatter: BTreeMap<String, Value>,
    /// The page rendered to Markdown. The shared chunker sections it by headings
    /// and splits oversized sections.
    pub body: String,
}

/// Parse, version-check, schema-validate, and normalize a `--from-json` payload
/// into [`SourceDocument`]s with canonical IDs assigned.
///
/// The order is deliberate: malformed JSON, then an unsupported version, then a
/// schema violation are each rejected before any document is normalized, so a
/// bad batch never half-processes.
pub(crate) fn parse_from_json(raw: &str) -> CliResult<Vec<SourceDocument>> {
    let value: Value = serde_json::from_str(raw).map_err(|e| CliError::IngestWiki {
        reason: format!("payload is not valid JSON: {e}"),
    })?;

    validate_schema_version(&value)?;
    validate_against_schema(&value)?;

    let envelope: FromJsonEnvelope = serde_json::from_value(value).map_err(|e| CliError::IngestWiki {
        reason: format!("payload did not match the ingest contract: {e}"),
    })?;

    envelope.documents.into_iter().map(document_to_source).collect()
}

/// Reject an absent, non-integer, or unsupported `schema_version` loudly, before
/// the payload is validated or any document is touched.
fn validate_schema_version(value: &Value) -> CliResult<()> {
    let Some(version_field) = value.get("schema_version") else {
        return Err(CliError::IngestWiki {
            reason: format!(
                "payload is missing `schema_version`; this build accepts version {WIKI_INGEST_SCHEMA_VERSION}"
            ),
        });
    };
    let Some(version) = version_field.as_u64() else {
        return Err(CliError::IngestWiki {
            reason: format!(
                "`schema_version` must be a non-negative integer, got `{version_field}`; \
                this build accepts version {WIKI_INGEST_SCHEMA_VERSION}"
            ),
        });
    };
    if version < 1 || version > u64::from(WIKI_INGEST_SCHEMA_VERSION) {
        return Err(CliError::IngestWiki {
            reason: format!(
                "unsupported `schema_version` {version}; this build accepts version \
                {WIKI_INGEST_SCHEMA_VERSION}. Upgrade elastane or emit the supported version"
            ),
        });
    }
    Ok(())
}

/// Validate the payload against the published JSON Schema, collecting every
/// violation with its JSON path so the author can fix the whole batch at once.
fn validate_against_schema(value: &Value) -> CliResult<()> {
    let schema: Value = serde_json::from_str(COMMITTED_SCHEMA).map_err(|e| CliError::IngestWiki {
        reason: format!("internal error: published ingest schema is not valid JSON: {e}"),
    })?;
    let validator = jsonschema::validator_for(&schema).map_err(|e| CliError::IngestWiki {
        reason: format!("internal error: published ingest schema is not a valid JSON Schema: {e}"),
    })?;

    let problems: Vec<String> = validator
        .iter_errors(value)
        .map(|err| {
            let path = err.instance_path().to_string();
            if path.is_empty() {
                err.to_string()
            } else {
                format!("at `{path}`: {err}")
            }
        })
        .collect();

    if problems.is_empty() {
        Ok(())
    } else {
        Err(CliError::IngestWiki {
            reason: format!("payload failed schema validation: {}", problems.join("; ")),
        })
    }
}

/// Normalize one validated document into a [`SourceDocument`] with canonical IDs.
///
/// The connector already rendered the body it wants stored, so chunk enrichment
/// is an identity pass — the shared chunker still owns sectioning, oversize
/// splitting, token estimation, and content hashing.
fn document_to_source(doc: FromJsonDocument) -> CliResult<SourceDocument> {
    let content_hash = ingest_docs::hash_content(&doc.body);
    let sections = ingest_docs::chunk_markdown_body(&doc.body, ingest_docs::DEFAULT_CHUNK_MAX_TOKENS, |_, sub| {
        sub.to_string()
    });

    let frontmatter = doc
        .frontmatter
        .into_iter()
        .map(|(key, value)| (format!("frontmatter.{}", key.to_lowercase()), value))
        .collect();

    let mut source = SourceDocument {
        source_system: doc.source_system,
        source_collection: doc.source_collection,
        source_page_id: Some(doc.source_page_id),
        source_url: nonempty(doc.source_url),
        title: nonempty(doc.title),
        // The page-ID identity form is always taken here, so the path-form fields
        // are unused; they stay empty rather than carrying a misleading value.
        source_dir: String::new(),
        relative_path: String::new(),
        updated_at: nonempty(doc.updated_at),
        revision_id: nonempty(doc.revision_id),
        content_hash,
        frontmatter,
        sections,
        // The hatch names no connector base URL, so its chunks carry no coordinates.
        coordinates: None,
    };
    assign_canonical_ids(&mut source)?;
    Ok(source)
}

/// Treat a present-but-blank optional string as absent, matching how identity and
/// metadata fields are resolved elsewhere.
fn nonempty(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The JSON Schema generated from the input types, as a value. This is the source
/// of truth the committed artifact is checked against.
#[cfg(test)]
fn generated_schema() -> Value {
    schemars::schema_for!(FromJsonEnvelope).as_value().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_envelope() -> String {
        serde_json::json!({
            "schema_version": 1,
            "documents": [
                {
                    "source_system": "mediawiki",
                    "source_collection": "Main",
                    "source_page_id": "42",
                    "source_url": "https://wiki.example.com/wiki/Setup",
                    "title": "Setup",
                    "body": "# Setup\n\nInstall the thing.\n\n## Config\n\nSet the flag."
                }
            ]
        })
        .to_string()
    }

    #[test]
    fn parses_valid_envelope_into_documents_with_ids() {
        let docs = parse_from_json(&valid_envelope()).unwrap();
        assert_eq!(docs.len(), 1);
        let doc = &docs[0];
        assert_eq!(doc.source_system, "mediawiki");
        assert_eq!(doc.source_page_id.as_deref(), Some("42"));
        // Heading-based sectioning ran and identities were assigned via the
        // page-ID form (source_system:source_page_id:anchor).
        assert!(!doc.sections.is_empty());
        for section in &doc.sections {
            for chunk in &section.chunks {
                assert!(
                    chunk.canonical_id.starts_with("ingest:doc:mediawiki:42:"),
                    "unexpected id: {}",
                    chunk.canonical_id
                );
            }
        }
    }

    #[test]
    fn every_chunk_carries_the_order_and_text_keys() {
        let docs = parse_from_json(&valid_envelope()).unwrap();
        let doc = &docs[0];
        for section in &doc.sections {
            for chunk in &section.chunks {
                let meta = crate::source_document::chunk_metadata(doc, section, chunk);
                assert_eq!(meta["sub_chunk_index"], serde_json::json!(0));
                // Connector bodies carry no prefix, so the raw content starts at zero.
                assert_eq!(meta["body_offset"], serde_json::json!(0));
                assert_eq!(
                    meta["heading_path_list"],
                    serde_json::json!(section.heading_path),
                    "{}",
                    chunk.canonical_id
                );
            }
        }
    }

    #[test]
    fn parses_multiple_documents() {
        let payload = serde_json::json!({
            "schema_version": 1,
            "documents": [
                {"source_system": "mediawiki", "source_collection": "Main", "source_page_id": "1", "body": "# A\n\nx"},
                {"source_system": "mediawiki", "source_collection": "Main", "source_page_id": "2", "body": "# B\n\ny"}
            ]
        })
        .to_string();
        let docs = parse_from_json(&payload).unwrap();
        assert_eq!(docs.len(), 2);
    }

    #[test]
    fn namespaces_frontmatter_passthrough() {
        let payload = serde_json::json!({
            "schema_version": 1,
            "documents": [{
                "source_system": "mediawiki", "source_collection": "Main", "source_page_id": "1",
                "frontmatter": {"Author": "Ada", "tags": ["a", "b"]},
                "body": "# A\n\nx"
            }]
        })
        .to_string();
        let docs = parse_from_json(&payload).unwrap();
        assert_eq!(docs[0].frontmatter["frontmatter.author"], serde_json::json!("Ada"));
        assert_eq!(docs[0].frontmatter["frontmatter.tags"], serde_json::json!(["a", "b"]));
    }

    #[test]
    fn rejects_missing_schema_version_before_processing() {
        let payload = serde_json::json!({
            "documents": [{"source_system": "mediawiki", "source_collection": "Main", "source_page_id": "1", "body": "x"}]
        })
        .to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("schema_version"), "got: {err}");
    }

    #[test]
    fn rejects_zero_version() {
        let payload = serde_json::json!({"schema_version": 0, "documents": []}).to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("unsupported") && err.contains('0'), "got: {err}");
    }

    #[test]
    fn rejects_future_version_loudly() {
        let payload = serde_json::json!({
            "schema_version": 99,
            "documents": [{"source_system": "mediawiki", "source_collection": "Main", "source_page_id": "1", "body": "x"}]
        })
        .to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("unsupported") && err.contains("99"), "got: {err}");
    }

    #[test]
    fn rejects_non_integer_version() {
        let payload = serde_json::json!({"schema_version": "1", "documents": []}).to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("integer"), "got: {err}");
    }

    #[test]
    fn rejects_unknown_field() {
        let payload = serde_json::json!({
            "schema_version": 1,
            "documents": [{
                "source_system": "mediawiki", "source_collection": "Main", "source_page_id": "1",
                "body": "x", "surprise": true
            }]
        })
        .to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("schema validation"), "got: {err}");
    }

    #[test]
    fn rejects_missing_required_field_with_path() {
        let payload = serde_json::json!({
            "schema_version": 1,
            "documents": [{"source_system": "mediawiki", "source_collection": "Main", "body": "x"}]
        })
        .to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("schema validation"), "got: {err}");
        assert!(err.contains("source_page_id"), "got: {err}");
    }

    #[test]
    fn surfaces_unsafe_keying_field_error() {
        // A colon in source_page_id would fork the canonical-ID namespace; the
        // identity construction rejects it loudly through this path too.
        let payload = serde_json::json!({
            "schema_version": 1,
            "documents": [{
                "source_system": "mediawiki", "source_collection": "Main",
                "source_page_id": "ns:42", "body": "# A\n\nx"
            }]
        })
        .to_string();
        let err = parse_from_json(&payload).unwrap_err().to_string();
        assert!(err.contains("source_page_id"), "got: {err}");
    }

    #[test]
    fn schema_matches_committed() {
        let generated = generated_schema();
        if std::env::var("UPDATE_WIKI_SCHEMA").as_deref() == Ok("overwrite") {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schemas/wiki-ingest.v1.schema.json");
            let body = serde_json::to_string_pretty(&generated).unwrap();
            std::fs::write(path, format!("{body}\n")).unwrap();
            return;
        }
        let committed: Value = serde_json::from_str(COMMITTED_SCHEMA).unwrap();
        assert_eq!(
            generated, committed,
            "published schema is stale; regenerate with `make update-wiki-schema`"
        );
    }
}
