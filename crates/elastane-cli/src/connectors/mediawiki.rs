//! MediaWiki connector.
//!
//! Compiled only when the `connector-mediawiki` feature is enabled. It is the
//! first concrete [`Connector`](super::Connector): it lists pages through the
//! MediaWiki Action API, fetches each page's rendered HTML, converts that to
//! Markdown, and normalizes the result into the shared [`SourceDocument`] shape so
//! the ingestion core owns identity, chunking, and persistence.
//!
//! Two design choices are worth stating up front:
//!
//! - **Rendered HTML, not wikitext.** Each page is fetched via `action=parse`
//!   (`prop=text`) and converted to Markdown with `htmd`. Rendered HTML carries
//!   tables, lists, and code uniformly and exposes native per-heading anchors
//!   (`prop=sections`), which ride into `section_anchor` so a section's identity
//!   survives a heading rename. A wikitext converter would be MediaWiki-only and
//!   reimplement a parser; HTML→Markdown is the step the next connector reuses.
//! - **The HTTP call sits behind a trait.** [`WikiApi`] is the seam the production
//!   reqwest client and the in-memory test double both implement, so the
//!   normalization logic is exercised without a live wiki — the same injection
//!   style the credential and `FakeConnector` tests use.
//!
//! The connector is not yet driven by a CLI runner (that wiring, catch-up, and
//! the in-process ingestion hand-off land in later work), so the module keeps the
//! crate's staged-scaffold `#[allow(dead_code)]`.
#![allow(dead_code)]

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::Value;

use super::{Connector, Cursor, PageListing, PageSummary};
use crate::connector_config::ConnectorConfig;
use crate::credential::resolve_connector_credential;
use crate::source_document::{SourceDocument, SourceSection, assign_canonical_ids};
use crate::{CliError, CliResult, ingest_docs};

/// Origin-system tag for MediaWiki pages and the first keying field of the
/// page-ID identity form (`ingest:doc:mediawiki:{pageid}:{anchor}`).
const SOURCE_SYSTEM: &str = "mediawiki";

/// How many pages to request per `list_pages` round trip. The API continuation
/// token drives further pages, so this only bounds one response.
const GAP_LIMIT: &str = "50";

// ---------------------------------------------------------------------------
// HTTP seam
// ---------------------------------------------------------------------------

/// The MediaWiki Action API call, behind a trait so tests can inject canned
/// responses without a live server. Params are owned key/value pairs because the
/// continuation cursor expands into a dynamic set of them.
#[async_trait]
pub(crate) trait WikiApi: Send + Sync {
    async fn get(&self, params: Vec<(String, String)>) -> CliResult<Value>;
}

/// The production [`WikiApi`]: a reqwest client targeting one `api.php` endpoint,
/// carrying a bearer token when the source wiki needs one.
pub(crate) struct HttpWikiApi {
    client: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

#[async_trait]
impl WikiApi for HttpWikiApi {
    async fn get(&self, params: Vec<(String, String)>) -> CliResult<Value> {
        let mut req = self.client.get(&self.base_url).query(&params);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await.map_err(|e| CliError::IngestWiki {
            reason: format!("MediaWiki request failed: {e}"),
        })?;
        let resp = resp.error_for_status().map_err(|e| CliError::IngestWiki {
            reason: format!("MediaWiki returned an error status: {e}"),
        })?;
        resp.json::<Value>().await.map_err(|e| CliError::IngestWiki {
            reason: format!("MediaWiki response was not valid JSON: {e}"),
        })
    }
}

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

/// The MediaWiki connector, generic over the [`WikiApi`] seam so the live client
/// and the test double share one normalization path.
pub(crate) struct MediaWikiConnector<A: WikiApi = HttpWikiApi> {
    api: A,
    /// The `api.php` endpoint, kept to derive a page's human-facing article URL.
    base_url: String,
    /// Logical grouping recorded on every document; a MediaWiki run targets one
    /// collection (e.g. a namespace label) chosen by the operator.
    source_collection: String,
}

impl MediaWikiConnector<HttpWikiApi> {
    /// Build the live connector from resolved connector configuration. The source
    /// token flows through the one audited path (named env var, then keychain by
    /// URL); its absence is fine — an open wiki needs no credential.
    pub(crate) fn from_config(cfg: &ConnectorConfig) -> CliResult<Self> {
        let base_url = cfg.source_base_url.clone().ok_or_else(|| CliError::IngestWiki {
            reason: "MediaWiki connector requires a source base URL (the `api.php` endpoint); \
                set --source-base-url or [connector].source_base_url"
                .to_string(),
        })?;
        let token = resolve_connector_credential(&base_url, &cfg.credential_env)
            .map(|elastane_core::Credential::BearerToken(token)| token);
        let api = HttpWikiApi {
            client: reqwest::Client::new(),
            base_url: base_url.clone(),
            token,
        };
        Ok(Self {
            api,
            base_url,
            source_collection: cfg.source_collection.clone().unwrap_or_default(),
        })
    }
}

impl<A: WikiApi> MediaWikiConnector<A> {
    /// The `api.php` URL the connector reads. Listings and coordinates are keyed by it.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The collection every page of the run belongs to.
    pub(crate) fn source_collection(&self) -> &str {
        &self.source_collection
    }

    /// Issue one Action API call and reject an API-level `error` object loudly so a
    /// source failure never masquerades as an empty result.
    async fn call(&self, params: Vec<(String, String)>) -> CliResult<Value> {
        let value = self.api.get(params).await?;
        check_api_error(&value)?;
        Ok(value)
    }

    /// Normalize one `action=parse` response into a [`SourceDocument`] with
    /// canonical IDs assigned. The connector stores the rendered Markdown directly,
    /// so chunk enrichment is an identity pass — the shared chunker still owns
    /// sectioning, splitting, token estimation, and hashing.
    fn normalize(&self, page_id: &str, value: &Value) -> CliResult<SourceDocument> {
        let parse = value.get("parse").ok_or_else(|| CliError::IngestWiki {
            reason: "MediaWiki parse response is missing the `parse` object".to_string(),
        })?;

        let html = extract_html(parse)?;
        let markdown = html_to_markdown(&html)?;
        let content_hash = ingest_docs::hash_content(&markdown);
        let mut sections =
            ingest_docs::chunk_markdown_body(&markdown, ingest_docs::DEFAULT_CHUNK_MAX_TOKENS, |_, sub| {
                sub.to_string()
            });
        assign_native_anchors(&mut sections, &section_anchors(parse));

        let mut doc = SourceDocument {
            source_system: SOURCE_SYSTEM.to_string(),
            source_collection: self.source_collection.clone(),
            source_page_id: Some(page_id.to_string()),
            source_url: Some(article_url(&self.base_url, page_id)),
            title: parse.get("title").and_then(|v| v.as_str()).map(str::to_string),
            // Page-ID identity form: the path-form fields stay empty.
            source_dir: String::new(),
            relative_path: String::new(),
            // The parse endpoint reports the revision but not the touched
            // timestamp; the revision id is the staleness marker, and the listing
            // carries `touched` for catch-up decisions.
            updated_at: None,
            revision_id: id_string(parse.get("revid")),
            content_hash,
            frontmatter: BTreeMap::new(),
            sections,
            coordinates: Some(crate::source_document::connector_coordinates(
                SOURCE_SYSTEM,
                &self.source_collection,
                page_id,
                &self.base_url,
            )),
        };
        assign_canonical_ids(&mut doc)?;
        Ok(doc)
    }
}

#[async_trait]
impl<A: WikiApi> Connector for MediaWikiConnector<A> {
    fn source_system(&self) -> &str {
        SOURCE_SYSTEM
    }

    async fn list_pages(&self, cursor: Option<Cursor>) -> CliResult<PageListing> {
        let value = self.call(list_params(cursor)?).await?;
        parse_listing(&value)
    }

    async fn fetch_page(&self, page_id: &str) -> CliResult<SourceDocument> {
        let value = self.call(parse_params(page_id)).await?;
        self.normalize(page_id, &value)
    }
}

// ---------------------------------------------------------------------------
// Request shaping (pure)
// ---------------------------------------------------------------------------

/// Build the `list_pages` query: an `allpages` generator over the main namespace
/// enriched with `info` so each entry carries its revision and touched marker.
fn list_params(cursor: Option<Cursor>) -> CliResult<Vec<(String, String)>> {
    let mut params = vec![
        ("action".to_string(), "query".to_string()),
        ("format".to_string(), "json".to_string()),
        ("formatversion".to_string(), "2".to_string()),
        ("generator".to_string(), "allpages".to_string()),
        ("gapnamespace".to_string(), "0".to_string()),
        ("gaplimit".to_string(), GAP_LIMIT.to_string()),
        ("prop".to_string(), "info".to_string()),
    ];
    if let Some(cursor) = cursor {
        params.extend(cursor_to_params(&cursor)?);
    }
    Ok(params)
}

/// Build the `fetch_page` query: parse one page to rendered HTML plus its section
/// table and revision, with section edit links suppressed so headings stay clean.
fn parse_params(page_id: &str) -> Vec<(String, String)> {
    vec![
        ("action".to_string(), "parse".to_string()),
        ("format".to_string(), "json".to_string()),
        ("formatversion".to_string(), "2".to_string()),
        ("pageid".to_string(), page_id.to_string()),
        ("prop".to_string(), "text|sections|revid|displaytitle".to_string()),
        ("disableeditsection".to_string(), "true".to_string()),
    ]
}

/// Expand a cursor back into query params. The cursor is MediaWiki's whole
/// `continue` object serialized as JSON, so every key (there can be more than
/// one) is replayed verbatim — the API's own continuation contract.
fn cursor_to_params(cursor: &Cursor) -> CliResult<Vec<(String, String)>> {
    let obj: serde_json::Map<String, Value> = serde_json::from_str(&cursor.0).map_err(|e| CliError::IngestWiki {
        reason: format!("connector cursor is not valid JSON: {e}"),
    })?;
    Ok(obj
        .iter()
        .map(|(key, value)| (key.clone(), value_to_param(value)))
        .collect())
}

/// Render a continuation value as a query-string scalar. MediaWiki continuation
/// values are strings; anything else degrades to its JSON form rather than failing.
fn value_to_param(value: &Value) -> String {
    value.as_str().map(str::to_string).unwrap_or_else(|| value.to_string())
}

// ---------------------------------------------------------------------------
// Response shaping (pure)
// ---------------------------------------------------------------------------

/// Reject an Action API `error` object loudly. A failed call returns HTTP 200 with
/// an `error` body, so the connector inspects the payload rather than the status.
fn check_api_error(value: &Value) -> CliResult<()> {
    let Some(error) = value.get("error") else {
        return Ok(());
    };
    let code = error.get("code").and_then(|v| v.as_str()).unwrap_or("unknown");
    let info = error
        .get("info")
        .and_then(|v| v.as_str())
        .unwrap_or("no detail provided");
    Err(CliError::IngestWiki {
        reason: format!("MediaWiki API error `{code}`: {info}"),
    })
}

/// Turn a `query` response into a [`PageListing`], carrying the continuation
/// cursor when more pages remain.
///
/// The listing ends only when the response carries no `continue` and does carry `batchcomplete`. That pair is how the
/// API says it has returned every page, so a response with neither is ambiguous and fails the run. Taking it for the
/// end would record a truncated listing as complete. An empty result that ends cleanly is a valid empty listing.
fn parse_listing(value: &Value) -> CliResult<PageListing> {
    let pages = match value.pointer("/query/pages") {
        Some(Value::Array(arr)) => arr.iter().map(page_summary).collect::<CliResult<Vec<_>>>()?,
        // A batch with no pages carries no `query` at all. Whether that ends the listing is decided below.
        None => Vec::new(),
        Some(_) => {
            return Err(CliError::IngestWiki {
                reason: "MediaWiki listing has a `query.pages` that is not a list".to_string(),
            });
        }
    };
    let next_cursor = parse_continue(value)?;
    if next_cursor.is_none() && value.get("batchcomplete").is_none() {
        return Err(CliError::IngestWiki {
            reason: "MediaWiki listing ended without `batchcomplete` and without `continue`, so it cannot be told \
                     from a truncated one. The run fails rather than record a partial listing as complete"
                .to_string(),
        });
    }
    Ok(PageListing { pages, next_cursor })
}

/// Read one listing entry into a [`PageSummary`]. The numeric `pageid` is the
/// keying field; its absence is a malformed response.
fn page_summary(page: &Value) -> CliResult<PageSummary> {
    let source_page_id = id_string(page.get("pageid")).ok_or_else(|| CliError::IngestWiki {
        reason: "MediaWiki listing entry is missing a numeric `pageid`".to_string(),
    })?;
    Ok(PageSummary {
        source_page_id,
        title: page.get("title").and_then(|v| v.as_str()).map(str::to_string),
        updated_at: page.get("touched").and_then(|v| v.as_str()).map(str::to_string),
        revision_id: id_string(page.get("lastrevid")),
    })
}

/// Capture the whole `continue` object as the next cursor, or `None` when the
/// response carries none. A `continue` that is not a non-empty object is malformed,
/// and ending the listing on it would drop every page after it.
fn parse_continue(value: &Value) -> CliResult<Option<Cursor>> {
    match value.get("continue") {
        None => Ok(None),
        Some(Value::Object(cont)) if !cont.is_empty() => serde_json::to_string(cont)
            .map(|text| Some(Cursor(text)))
            .map_err(|e| CliError::IngestWiki {
                reason: format!("MediaWiki `continue` could not be kept as a cursor: {e}"),
            }),
        Some(other) => Err(CliError::IngestWiki {
            reason: format!("MediaWiki listing has a malformed `continue` ({other}), so the listing cannot be resumed"),
        }),
    }
}

/// A page or revision id as a string, from either the numeric form MediaWiki
/// returns or a non-empty string. Empty or other types read as absent.
fn id_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Pull the rendered HTML out of a parse response, tolerating both the
/// `formatversion=2` string form and the legacy `{ "*": "<html>" }` form.
fn extract_html(parse: &Value) -> CliResult<String> {
    match parse.get("text") {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Object(obj)) => obj
            .get("*")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| CliError::IngestWiki {
                reason: "MediaWiki parse `text` object has no `*` field".to_string(),
            }),
        _ => Err(CliError::IngestWiki {
            reason: "MediaWiki parse response is missing rendered `text`".to_string(),
        }),
    }
}

/// The native HTML anchor of each heading, in document order. These ride into
/// `section_anchor` so a section keeps its identity across heading renames.
fn section_anchors(parse: &Value) -> Vec<String> {
    parse
        .get("sections")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("anchor").and_then(|a| a.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Attach native section anchors to the chunker's heading-bearing sections by
/// document order. The lead section above the first heading (empty
/// `heading_path`) has no native anchor and keeps the `_root` fallback; matching
/// by position rather than heading text is robust to duplicate headings, which
/// MediaWiki disambiguates (`Foo`, `Foo_2`).
fn assign_native_anchors(sections: &mut [SourceSection], anchors: &[String]) {
    let mut anchors = anchors.iter();
    for section in sections.iter_mut().filter(|s| !s.heading_path.is_empty()) {
        match anchors.next() {
            Some(anchor) => section.source_section_id = Some(anchor.clone()),
            None => break,
        }
    }
}

/// Convert rendered MediaWiki HTML to Markdown for the shared chunker.
fn html_to_markdown(html: &str) -> CliResult<String> {
    htmd::convert(html).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to convert MediaWiki HTML to Markdown: {e}"),
    })
}

/// Derive a stable human-facing article URL from the `api.php` endpoint. The
/// `index.php?curid=<pageid>` permalink lives beside `api.php` and resolves
/// regardless of the page's current title, so no title encoding or extra API call
/// is needed.
fn article_url(base_url: &str, page_id: &str) -> String {
    if let Some(prefix) = base_url.strip_suffix("api.php") {
        format!("{prefix}index.php?curid={page_id}")
    } else {
        let sep = if base_url.contains('?') { '&' } else { '?' };
        format!("{base_url}{sep}curid={page_id}")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    /// An in-memory [`WikiApi`]: returns queued responses in order (the last one
    /// repeats once the queue drains, so an idempotency test can call twice) and
    /// records every request's params for assertions. Cloning shares the state, so
    /// a test can keep one handle after moving another into the connector.
    #[derive(Clone)]
    struct FakeWikiApi {
        responses: Arc<Mutex<VecDeque<Value>>>,
        last: Arc<Mutex<Option<Value>>>,
        captured: Arc<Mutex<Vec<RequestParams>>>,
    }

    /// One request's query parameters, as name and value pairs.
    type RequestParams = Vec<(String, String)>;

    impl FakeWikiApi {
        fn new(responses: Vec<Value>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into())),
                last: Arc::new(Mutex::new(None)),
                captured: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn captured(&self) -> Vec<RequestParams> {
            self.captured.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl WikiApi for FakeWikiApi {
        async fn get(&self, params: Vec<(String, String)>) -> CliResult<Value> {
            self.captured.lock().unwrap().push(params);
            if let Some(next) = self.responses.lock().unwrap().pop_front() {
                *self.last.lock().unwrap() = Some(next.clone());
                return Ok(next);
            }
            self.last.lock().unwrap().clone().ok_or_else(|| CliError::IngestWiki {
                reason: "fake API has no response queued".to_string(),
            })
        }
    }

    fn connector(responses: Vec<Value>) -> (MediaWikiConnector<FakeWikiApi>, FakeWikiApi) {
        let api = FakeWikiApi::new(responses);
        let connector = MediaWikiConnector {
            api: api.clone(),
            base_url: "https://wiki.test/w/api.php".to_string(),
            source_collection: "Main".to_string(),
        };
        (connector, api)
    }

    fn parse_response(html: &str, sections: Value, revid: u64, title: &str) -> Value {
        json!({
            "parse": {
                "title": title,
                "pageid": 42,
                "revid": revid,
                "text": html,
                "sections": sections,
            }
        })
    }

    fn all_ids(doc: &SourceDocument) -> Vec<String> {
        doc.sections
            .iter()
            .flat_map(|s| s.chunks.iter().map(|c| c.canonical_id.clone()))
            .collect()
    }

    #[tokio::test]
    async fn list_pages_walks_every_page_via_continuation() {
        let (connector, api) = connector(vec![
            json!({
                "continue": {"gapcontinue": "Cherry", "continue": "gapcontinue||"},
                "query": {"pages": [
                    {"pageid": 1, "title": "Apple", "lastrevid": 11, "touched": "2026-01-01T00:00:00Z"},
                    {"pageid": 2, "title": "Banana", "lastrevid": 22, "touched": "2026-01-02T00:00:00Z"},
                ]},
            }),
            json!({
                "batchcomplete": true,
                "query": {"pages": [
                    {"pageid": 3, "title": "Cherry", "lastrevid": 33, "touched": "2026-01-03T00:00:00Z"},
                ]},
            }),
        ]);

        let connector: Box<dyn Connector> = Box::new(connector);
        let mut seen: Vec<String> = Vec::new();
        let mut summaries: Vec<PageSummary> = Vec::new();
        let mut cursor: Option<Cursor> = None;
        loop {
            let listing = connector.list_pages(cursor).await.unwrap();
            for page in listing.pages {
                seen.push(page.source_page_id.clone());
                summaries.push(page);
            }
            match listing.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        assert_eq!(seen, ["1", "2", "3"]);
        // Summary metadata is carried through for staleness decisions.
        assert_eq!(summaries[0].title.as_deref(), Some("Apple"));
        assert_eq!(summaries[0].revision_id.as_deref(), Some("11"));
        assert_eq!(summaries[0].updated_at.as_deref(), Some("2026-01-01T00:00:00Z"));

        // The second request replays the whole `continue` object as params.
        let second = &api.captured()[1];
        assert!(
            second.contains(&("gapcontinue".to_string(), "Cherry".to_string())),
            "{second:?}"
        );
        assert!(
            second.contains(&("continue".to_string(), "gapcontinue||".to_string())),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn a_listing_that_ends_with_batchcomplete_and_no_continue_is_complete() {
        let (first, _) = connector(vec![json!({
            "batchcomplete": true,
            "query": {"pages": [{"pageid": 1, "title": "Apple", "lastrevid": 11}]},
        })]);
        let listing = first.list_pages(None).await.unwrap();
        assert_eq!(listing.pages.len(), 1);
        assert!(listing.next_cursor.is_none());
        // The legacy format sends an empty string, and the key is what counts.
        let (legacy, _) = connector(vec![json!({"batchcomplete": "", "query": {"pages": []}})]);
        assert!(legacy.list_pages(None).await.unwrap().next_cursor.is_none());
    }

    #[tokio::test]
    async fn an_empty_namespace_that_the_api_reports_complete_is_a_valid_empty_listing() {
        let (connector, _) = connector(vec![json!({"batchcomplete": true})]);
        let listing = connector.list_pages(None).await.unwrap();
        assert!(listing.pages.is_empty());
        assert!(listing.next_cursor.is_none());
    }

    #[tokio::test]
    async fn a_listing_with_no_continue_and_no_batchcomplete_is_an_error() {
        // The pages look fine, but nothing says the API had no more. It could be a truncated listing.
        let (with_pages, _) = connector(vec![json!({
            "query": {"pages": [{"pageid": 1, "title": "Apple", "lastrevid": 11}]},
        })]);
        let error = with_pages.list_pages(None).await.unwrap_err().to_string();
        assert!(error.contains("batchcomplete"), "{error}");
        // A response with no pages and no end marker is ambiguous too.
        let (bare, _) = connector(vec![json!({})]);
        assert!(bare.list_pages(None).await.is_err());
    }

    #[tokio::test]
    async fn a_malformed_continue_or_page_set_is_an_error() {
        for bad in [
            json!({"batchcomplete": true, "continue": "gapcontinue||", "query": {"pages": []}}),
            json!({"batchcomplete": true, "continue": {}, "query": {"pages": []}}),
            json!({"batchcomplete": true, "query": {"pages": {"1": {"pageid": 1}}}}),
        ] {
            let (connector, _) = connector(vec![bad.clone()]);
            assert!(connector.list_pages(None).await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn fetch_page_normalizes_into_source_document() {
        let sections =
            json!([{ "toclevel": 1, "level": "2", "line": "Configuration", "anchor": "Configuration", "index": "1" }]);
        let (connector, _) = connector(vec![parse_response(
            "<p>Intro text.</p>\n<h2>Configuration</h2>\n<p>Set the flag.</p>",
            sections,
            7,
            "Setup",
        )]);

        let doc = connector.fetch_page("42").await.unwrap();

        assert_eq!(doc.source_system, "mediawiki");
        assert_eq!(doc.source_collection, "Main");
        assert_eq!(doc.source_page_id.as_deref(), Some("42"));
        assert_eq!(doc.revision_id.as_deref(), Some("7"));
        assert_eq!(doc.title.as_deref(), Some("Setup"));
        assert_eq!(
            doc.source_url.as_deref(),
            Some("https://wiki.test/w/index.php?curid=42")
        );
        assert!(!doc.sections.is_empty());
        // Every chunk takes the page-ID identity form.
        for id in all_ids(&doc) {
            assert!(id.starts_with("ingest:doc:mediawiki:42:"), "unexpected id: {id}");
        }
        // Every chunk carries the order and text keys. Connector bodies have no prefix.
        for section in &doc.sections {
            for chunk in &section.chunks {
                let meta = crate::source_document::chunk_metadata(&doc, section, chunk);
                assert_eq!(meta["sub_chunk_index"], json!(0));
                assert_eq!(meta["body_offset"], json!(0));
                if !section.heading_path.is_empty() {
                    assert_eq!(meta["heading_path_list"], json!(section.heading_path));
                }
            }
        }
    }

    #[tokio::test]
    async fn native_section_anchor_overrides_heading_slug() {
        // Heading "Set the flag" would slug to `set-the-flag`; the source anchor
        // `Set_the_flag` must win, proving the native id rides into the identity.
        let sections =
            json!([{ "toclevel": 1, "level": "2", "line": "Set the flag", "anchor": "Set_the_flag", "index": "1" }]);
        let (connector, _) = connector(vec![parse_response(
            "<p>Lead.</p>\n<h2>Set the flag</h2>\n<p>Body.</p>",
            sections,
            1,
            "Flags",
        )]);

        let doc = connector.fetch_page("42").await.unwrap();

        // The lead section above the first heading keeps the `_root` fallback and
        // consumes no anchor.
        let lead = doc.sections.iter().find(|s| s.heading_path.is_empty()).unwrap();
        assert_eq!(lead.source_section_id, None);
        let heading = doc
            .sections
            .iter()
            .find(|s| s.heading_path == ["Set the flag"])
            .unwrap();
        assert_eq!(heading.source_section_id.as_deref(), Some("Set_the_flag"));

        let ids = all_ids(&doc);
        assert!(
            ids.iter().any(|id| id == "ingest:doc:mediawiki:42:Set_the_flag"),
            "native anchor missing from ids: {ids:?}"
        );
        assert!(
            !ids.iter().any(|id| id.ends_with(":set-the-flag")),
            "heading slug leaked into ids: {ids:?}"
        );
    }

    #[tokio::test]
    async fn renders_html_structure_into_markdown_sections() {
        let sections = json!([
            { "toclevel": 1, "level": "2", "line": "First", "anchor": "First", "index": "1" },
            { "toclevel": 1, "level": "2", "line": "Second", "anchor": "Second", "index": "2" },
        ]);
        let (connector, _) = connector(vec![parse_response(
            "<h2>First</h2>\n<ul><li>one</li><li>two</li></ul>\n<h2>Second</h2>\n<p>tail</p>",
            sections,
            1,
            "Doc",
        )]);

        let doc = connector.fetch_page("42").await.unwrap();

        let headings: Vec<&str> = doc
            .sections
            .iter()
            .filter_map(|s| s.heading_path.last().map(String::as_str))
            .collect();
        assert_eq!(headings, ["First", "Second"]);
        // The list rendered into the first section's Markdown body.
        let first = doc.sections.iter().find(|s| s.heading_path == ["First"]).unwrap();
        assert!(
            first.content.contains("one") && first.content.contains("two"),
            "{:?}",
            first.content
        );
    }

    #[tokio::test]
    async fn api_error_object_is_surfaced_loudly() {
        let (connector, _) = connector(vec![json!({
            "error": {"code": "badvalue", "info": "Unrecognized value for parameter."}
        })]);

        let err = connector.list_pages(None).await.unwrap_err().to_string();
        assert!(err.contains("badvalue"), "got: {err}");
        assert!(err.contains("Unrecognized value"), "got: {err}");
    }

    #[tokio::test]
    async fn repeat_fetch_yields_identical_canonical_ids() {
        let sections =
            json!([{ "toclevel": 1, "level": "2", "line": "Configuration", "anchor": "Configuration", "index": "1" }]);
        let (connector, _) = connector(vec![parse_response(
            "<h2>Configuration</h2>\n<p>Set the flag.</p>",
            sections,
            7,
            "Setup",
        )]);

        // The fake repeats its last response, standing in for the same page fetched
        // on a later run — identical input must yield identical identities.
        let first = connector.fetch_page("42").await.unwrap();
        let second = connector.fetch_page("42").await.unwrap();
        assert_eq!(all_ids(&first), all_ids(&second));
        assert!(!all_ids(&first).is_empty());
    }

    #[test]
    fn article_url_replaces_api_endpoint_with_permalink() {
        assert_eq!(
            article_url("https://wiki.example.com/w/api.php", "42"),
            "https://wiki.example.com/w/index.php?curid=42"
        );
    }

    #[test]
    fn article_url_falls_back_when_endpoint_is_unusual() {
        assert_eq!(
            article_url("https://wiki.example.com/wiki", "42"),
            "https://wiki.example.com/wiki?curid=42"
        );
        assert_eq!(
            article_url("https://wiki.example.com/?x=1", "42"),
            "https://wiki.example.com/?x=1&curid=42"
        );
    }
}
