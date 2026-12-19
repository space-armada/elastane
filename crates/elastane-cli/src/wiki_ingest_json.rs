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
/// shape changes incompatibly; additive changes ride the same version. Version 1
/// still parses, and reads as an incomplete listing with no source coordinates.
pub(crate) const WIKI_INGEST_SCHEMA_VERSION: u32 = 2;

/// The committed, published JSON Schemas, one per version. Generated from the types
/// below (see the `schema_matches_committed` tests) so the artifact external authors
/// validate against is exactly what this build enforces.
const COMMITTED_SCHEMA_V1: &str = include_str!("../schemas/wiki-ingest.v1.schema.json");
const COMMITTED_SCHEMA_V2: &str = include_str!("../schemas/wiki-ingest.v2.schema.json");

/// The version 1 stdin envelope: a version stamp plus the documents to ingest.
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

/// The version 2 stdin envelope: the documents, the source they came from, and whether they are all of it.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FromJsonEnvelopeV2 {
    /// Contract version. Validated from the raw JSON before deserialization, as in version 1.
    #[allow(dead_code)]
    pub schema_version: u32,
    /// Whether `documents` is every page of the source. The default is `false`. When it is `true` the run records what
    /// it saw, and a page that is missing from it later reads as deleted at the source. Declare it only when the
    /// export covers the whole source. It requires `source_system`, `source_collection` and `source_base_url`.
    #[serde(default)]
    pub listing_complete: bool,
    /// The origin system the listing speaks for. Every document must carry the same one. Required with
    /// `listing_complete`.
    #[serde(default)]
    pub source_system: Option<String>,
    /// The collection the listing speaks for. Every document must carry the same one. Required with
    /// `listing_complete`. It may be the empty string.
    #[serde(default)]
    pub source_collection: Option<String>,
    /// The base URL of the source, such as the wiki's address. It names the source for every page, so two wikis whose
    /// page IDs collide stay apart. With it the pages carry source coordinates. Required with `listing_complete`.
    #[serde(default)]
    pub source_base_url: Option<String>,
    pub documents: Vec<FromJsonDocument>,
}

/// What a `--from-json` payload says about the source its documents came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclaredListing {
    pub source_system: String,
    pub source_collection: String,
    pub base_url: String,
}

/// The documents of a payload, and the whole-source listing it declares, if any.
#[derive(Debug)]
pub(crate) struct FromJsonInput {
    pub documents: Vec<SourceDocument>,
    /// Set only by a version 2 payload that declares `listing_complete`.
    pub listing: Option<DeclaredListing>,
}

impl FromJsonInput {
    /// The page IDs the payload lists, for the listing it declares.
    pub(crate) fn page_ids(&self) -> Vec<String> {
        self.documents
            .iter()
            .filter_map(|doc| doc.source_page_id.clone())
            .collect()
    }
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
pub(crate) fn parse_from_json(raw: &str) -> CliResult<FromJsonInput> {
    let value: Value = serde_json::from_str(raw).map_err(|e| CliError::IngestWiki {
        reason: format!("payload is not valid JSON: {e}"),
    })?;

    let version = validate_schema_version(&value)?;
    validate_against_schema(&value, version)?;

    let mismatch = |e: serde_json::Error| CliError::IngestWiki {
        reason: format!("payload did not match the ingest contract: {e}"),
    };
    if version == 1 {
        // Version 1 declares no source, so it never claims a whole-source listing and its pages carry no coordinates.
        let envelope: FromJsonEnvelope = serde_json::from_value(value).map_err(mismatch)?;
        let documents = envelope
            .documents
            .into_iter()
            .map(|doc| document_to_source(doc, None))
            .collect::<CliResult<_>>()?;
        return Ok(FromJsonInput {
            documents,
            listing: None,
        });
    }

    let envelope: FromJsonEnvelopeV2 = serde_json::from_value(value).map_err(mismatch)?;
    let listing = declared_listing(&envelope)?;
    let base_url = envelope
        .source_base_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty());
    let documents = envelope
        .documents
        .into_iter()
        .map(|doc| document_to_source(doc, base_url))
        .collect::<CliResult<_>>()?;
    Ok(FromJsonInput { documents, listing })
}

/// Checks what a version 2 payload declares about its source, and returns the listing it claims, if any.
///
/// A complete listing is one source. It needs the system, the collection and the base URL named, and every document
/// must belong to that source, since a listing of one source cannot vouch for pages of another. A payload that names a
/// source without claiming a complete listing still has its documents checked against it.
fn declared_listing(envelope: &FromJsonEnvelopeV2) -> CliResult<Option<DeclaredListing>> {
    let fail = |reason: String| CliError::IngestWiki { reason };
    for doc in &envelope.documents {
        let system_matches = envelope
            .source_system
            .as_ref()
            .is_none_or(|system| *system == doc.source_system);
        let collection_matches = envelope
            .source_collection
            .as_ref()
            .is_none_or(|collection| *collection == doc.source_collection);
        if !system_matches || !collection_matches {
            return Err(fail(format!(
                "document `{}` ({}/{}) is not in the source the payload declares ({}/{})",
                doc.source_page_id,
                doc.source_system,
                doc.source_collection,
                envelope.source_system.as_deref().unwrap_or("any"),
                envelope.source_collection.as_deref().unwrap_or("any"),
            )));
        }
    }
    if !envelope.listing_complete {
        return Ok(None);
    }
    let missing = |field: &str| {
        fail(format!(
            "`listing_complete` needs `{field}`, which names the source it lists"
        ))
    };
    let source_system = envelope
        .source_system
        .clone()
        .filter(|system| !system.trim().is_empty())
        .ok_or_else(|| missing("source_system"))?;
    let source_collection = envelope
        .source_collection
        .clone()
        .ok_or_else(|| missing("source_collection"))?;
    let base_url = envelope
        .source_base_url
        .clone()
        .filter(|url| !url.trim().is_empty())
        .ok_or_else(|| missing("source_base_url"))?;
    Ok(Some(DeclaredListing {
        source_system,
        source_collection,
        base_url,
    }))
}

/// Reject an absent, non-integer, or unsupported `schema_version` loudly, before
/// the payload is validated or any document is touched. Returns the version.
fn validate_schema_version(value: &Value) -> CliResult<u32> {
    let Some(version_field) = value.get("schema_version") else {
        return Err(CliError::IngestWiki {
            reason: format!(
                "payload is missing `schema_version`; this build accepts versions 1 to {WIKI_INGEST_SCHEMA_VERSION}"
            ),
        });
    };
    let Some(version) = version_field.as_u64() else {
        return Err(CliError::IngestWiki {
            reason: format!(
                "`schema_version` must be a non-negative integer, got `{version_field}`; \
                this build accepts versions 1 to {WIKI_INGEST_SCHEMA_VERSION}"
            ),
        });
    };
    if version < 1 || version > u64::from(WIKI_INGEST_SCHEMA_VERSION) {
        return Err(CliError::IngestWiki {
            reason: format!(
                "unsupported `schema_version` {version}; this build accepts versions 1 to \
                {WIKI_INGEST_SCHEMA_VERSION}. Upgrade elastane or emit the supported version"
            ),
        });
    }
    // The range check above leaves 1 or 2.
    Ok(version as u32)
}

/// Validate the payload against the published JSON Schema of its version, collecting every
/// violation with its JSON path so the author can fix the whole batch at once.
fn validate_against_schema(value: &Value, version: u32) -> CliResult<()> {
    let committed = if version == 1 {
        COMMITTED_SCHEMA_V1
    } else {
        COMMITTED_SCHEMA_V2
    };
    let schema: Value = serde_json::from_str(committed).map_err(|e| CliError::IngestWiki {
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
fn document_to_source(doc: FromJsonDocument, base_url: Option<&str>) -> CliResult<SourceDocument> {
    let content_hash = ingest_docs::hash_content(&doc.body);
    let sections = ingest_docs::chunk_markdown_body(&doc.body, ingest_docs::DEFAULT_CHUNK_MAX_TOKENS, |_, sub| {
        sub.to_string()
    });

    let frontmatter = doc
        .frontmatter
        .into_iter()
        .map(|(key, value)| (format!("frontmatter.{}", key.to_lowercase()), value))
        .collect();

    // A payload that names the source's base URL gives its pages coordinates. One that does not, as version 1 never
    // does, leaves them without, and such pages join no listing.
    let coordinates = base_url.map(|base_url| {
        crate::source_document::connector_coordinates(
            &doc.source_system,
            &doc.source_collection,
            &doc.source_page_id,
            base_url,
        )
    });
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
        coordinates,
    };
    assign_canonical_ids(&mut source)?;
    Ok(source)
}

/// Treat a present-but-blank optional string as absent, matching how identity and
/// metadata fields are resolved elsewhere.
fn nonempty(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The version 1 JSON Schema generated from the input types, as a value. This is the
/// source of truth the committed artifact is checked against.
#[cfg(test)]
fn generated_schema() -> Value {
    schemars::schema_for!(FromJsonEnvelope).as_value().clone()
}

/// The version 2 JSON Schema generated from the input types, as a value.
#[cfg(test)]
fn generated_schema_v2() -> Value {
    schemars::schema_for!(FromJsonEnvelopeV2).as_value().clone()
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
        let docs = parse_from_json(&valid_envelope()).unwrap().documents;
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
        let docs = parse_from_json(&valid_envelope()).unwrap().documents;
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
        let docs = parse_from_json(&payload).unwrap().documents;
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
        let docs = parse_from_json(&payload).unwrap().documents;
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
        let committed: Value = serde_json::from_str(COMMITTED_SCHEMA_V1).unwrap();
        assert_eq!(
            generated, committed,
            "published schema is stale; regenerate with `make update-wiki-schema`"
        );
    }

    #[test]
    fn schema_matches_committed_v2() {
        let generated = generated_schema_v2();
        if std::env::var("UPDATE_WIKI_SCHEMA").as_deref() == Ok("overwrite") {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schemas/wiki-ingest.v2.schema.json");
            let body = serde_json::to_string_pretty(&generated).unwrap();
            std::fs::write(path, format!("{body}\n")).unwrap();
            return;
        }
        let committed: Value = serde_json::from_str(COMMITTED_SCHEMA_V2).unwrap();
        assert_eq!(
            generated, committed,
            "published schema is stale; regenerate with `make update-wiki-schema`"
        );
    }

    fn v2(extra: serde_json::Value, documents: serde_json::Value) -> String {
        let mut payload = serde_json::json!({ "schema_version": 2, "documents": documents });
        for (key, value) in extra.as_object().unwrap() {
            payload[key] = value.clone();
        }
        payload.to_string()
    }

    fn doc(system: &str, collection: &str, id: &str) -> serde_json::Value {
        serde_json::json!({
            "source_system": system, "source_collection": collection, "source_page_id": id, "body": "# A\n\nx"
        })
    }

    #[test]
    fn a_version_1_payload_still_parses_and_reads_as_an_incomplete_listing_with_no_coordinates() {
        let input = parse_from_json(&valid_envelope()).unwrap();
        assert_eq!(input.documents.len(), 1);
        assert_eq!(input.listing, None);
        assert!(input.documents[0].coordinates.is_none());
        // Version 1 has no field to declare a listing, and refuses one.
        let payload = serde_json::json!({
            "schema_version": 1, "listing_complete": true,
            "documents": [doc("notion", "handbook", "1")]
        })
        .to_string();
        assert!(parse_from_json(&payload).is_err());
    }

    #[test]
    fn a_version_2_payload_defaults_to_an_incomplete_listing() {
        let input = parse_from_json(&v2(serde_json::json!({}), serde_json::json!([doc("notion", "h", "1")]))).unwrap();
        assert_eq!(input.listing, None);
        assert!(input.documents[0].coordinates.is_none(), "no base URL, no coordinates");

        // A base URL gives the pages coordinates without claiming a listing.
        let named = v2(
            serde_json::json!({"source_base_url": "https://Notion.Test:443/"}),
            serde_json::json!([doc("notion", "h", "1")]),
        );
        let input = parse_from_json(&named).unwrap();
        assert_eq!(input.listing, None);
        let coordinates = input.documents[0].coordinates.as_ref().unwrap();
        assert_eq!(coordinates.source, "notion:h");
        assert_eq!(coordinates.path, "1");
        assert_eq!(coordinates.base_url.as_deref(), Some("https://notion.test"));
    }

    #[test]
    fn a_complete_listing_names_one_source_and_every_document_belongs_to_it() {
        let complete = serde_json::json!({
            "listing_complete": true,
            "source_system": "notion",
            "source_collection": "h",
            "source_base_url": "https://notion.test",
        });
        let docs = serde_json::json!([doc("notion", "h", "1"), doc("notion", "h", "2")]);
        let input = parse_from_json(&v2(complete.clone(), docs)).unwrap();
        assert_eq!(
            input.listing,
            Some(DeclaredListing {
                source_system: "notion".to_string(),
                source_collection: "h".to_string(),
                base_url: "https://notion.test".to_string(),
            })
        );
        assert_eq!(input.page_ids(), ["1", "2"]);

        // A document of another source cannot be vouched for by this listing.
        let stray = serde_json::json!([doc("notion", "h", "1"), doc("notion", "other", "2")]);
        let err = parse_from_json(&v2(complete.clone(), stray)).unwrap_err().to_string();
        assert!(err.contains("not in the source"), "{err}");

        // An empty export that declares itself complete is a valid empty listing.
        let input = parse_from_json(&v2(complete, serde_json::json!([]))).unwrap();
        assert!(input.listing.is_some());
        assert!(input.documents.is_empty());
    }

    #[test]
    fn a_complete_listing_without_a_named_source_is_refused() {
        for missing in ["source_system", "source_collection", "source_base_url"] {
            let mut complete = serde_json::json!({
                "listing_complete": true,
                "source_system": "notion",
                "source_collection": "h",
                "source_base_url": "https://notion.test",
            });
            complete.as_object_mut().unwrap().remove(missing);
            let err = parse_from_json(&v2(complete, serde_json::json!([doc("notion", "h", "1")])))
                .unwrap_err()
                .to_string();
            assert!(err.contains(missing), "{missing}: {err}");
        }
    }

    #[test]
    fn a_version_beyond_this_build_is_refused_and_names_the_range() {
        let err = parse_from_json(&serde_json::json!({"schema_version": 3, "documents": []}).to_string())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported") && err.contains("1 to 2"), "{err}");
    }
}
