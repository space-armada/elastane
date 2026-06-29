//! Confluence connector.
//!
//! Compiled only when the `connector-confluence` feature is enabled. This module
//! is the connector's auth and REST-client foundation: it resolves the Atlassian
//! credential, builds an authenticated client over the Confluence Cloud REST
//! surface, and exposes the request primitives the listing, normalization, and
//! mapping layers build on. The `Connector` trait impl — which lists, fetches, and
//! normalizes pages — lands in later work, so the module keeps the crate's
//! staged-scaffold `#[allow(dead_code)]`.
//!
//! Three design choices are worth stating up front:
//!
//! - **API token + basic auth.** Requests carry
//!   `Authorization: Basic base64(email:api_token)`. The token is the secret and
//!   flows through the one audited credential path (a named env var, then the OS
//!   keychain by URL); the account email is non-secret config the connector pairs
//!   with the token at request time.
//! - **Operator-chosen base URL.** The wiki base selects the token style with no
//!   extra lookup: a classic token uses `https://{site}.atlassian.net/wiki`, a
//!   scoped token uses `https://api.atlassian.com/ex/confluence/{cloudId}/wiki`.
//!   Endpoint paths are appended to whichever base the operator supplies.
//! - **Hybrid v2 + v1 surface.** Page and space fetches use REST API v2; CQL
//!   search uses the v1 `/rest/api/search` endpoint, because v2 has no search
//!   equivalent. Both ride the same host and auth, so the HTTP seam takes a path.
//!
//! The HTTP call sits behind a trait ([`ConfluenceApi`]) so the production reqwest
//! client and an in-memory test double share one request-shaping path — the same
//! injection style the other connector uses.
#![allow(dead_code)]

use async_trait::async_trait;
use base64::Engine;
use serde_json::Value;

use super::{Cursor, PageListing, PageSummary};
use crate::connector_config::ConnectorConfig;
use crate::credential::resolve_connector_credential;
use crate::{CliError, CliResult};

/// Origin-system tag for Confluence pages and the first keying field of the
/// page-ID identity form (`ingest:doc:confluence:{contentId}:{anchor}`).
const SOURCE_SYSTEM: &str = "confluence";

/// How many results to request per CQL search round trip. The endpoint's cursor
/// drives further pages, so this only bounds one response.
const DEFAULT_SEARCH_LIMIT: &str = "50";

/// Search `expand` fields requested when listing a space. The version number is
/// the per-page staleness marker the runner compares to skip unchanged bodies.
const EXPAND_FIELDS: &str = "content.version";

/// One day in seconds — the catch-up window's overlap. CQL `lastmodified` is
/// date-granular and timezone-sensitive, so the window starts a full day before
/// the last sync to avoid missing edits near the boundary.
const ONE_DAY_SECS: u64 = 86_400;

// ---------------------------------------------------------------------------
// HTTP seam
// ---------------------------------------------------------------------------

/// One authenticated GET against the Confluence REST surface, behind a trait so
/// tests can inject canned responses without a live site. `path` is relative to
/// the wiki base (e.g. `/api/v2/pages/{id}` or `/rest/api/search`); `query`
/// carries the endpoint's parameters.
#[async_trait]
pub(crate) trait ConfluenceApi: Send + Sync {
    async fn get(&self, path: &str, query: Vec<(String, String)>) -> CliResult<Value>;
}

/// The production [`ConfluenceApi`]: a reqwest client targeting one wiki base,
/// carrying the basic-auth header assembled from the account email and token.
pub(crate) struct HttpConfluenceApi {
    client: reqwest::Client,
    base_url: String,
    email: String,
    token: String,
}

#[async_trait]
impl ConfluenceApi for HttpConfluenceApi {
    async fn get(&self, path: &str, query: Vec<(String, String)>) -> CliResult<Value> {
        let url = join_url(&self.base_url, path);
        let resp = self
            .client
            .get(&url)
            .header(
                reqwest::header::AUTHORIZATION,
                basic_auth_value(&self.email, &self.token),
            )
            .query(&query)
            .send()
            .await
            .map_err(|e| CliError::IngestWiki {
                reason: format!("Confluence request to {path} failed: {e}"),
            })?;
        let status = resp.status();
        if !status.is_success() {
            // Confluence reports failures with proper status codes; surface the
            // body so the cause (bad CQL, auth, missing page) is visible.
            let body = resp.text().await.unwrap_or_default();
            return Err(CliError::IngestWiki {
                reason: format!(
                    "Confluence request to {path} returned HTTP {status}: {}",
                    snippet(&body)
                ),
            });
        }
        resp.json::<Value>().await.map_err(|e| CliError::IngestWiki {
            reason: format!("Confluence response from {path} was not valid JSON: {e}"),
        })
    }
}

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

/// The Confluence connector, generic over the [`ConfluenceApi`] seam so the live
/// client and the test double share one request-shaping path.
pub(crate) struct ConfluenceConnector<A: ConfluenceApi = HttpConfluenceApi> {
    api: A,
    /// The wiki base (classic or scoped), kept to derive human-facing page URLs.
    base_url: String,
    /// Logical grouping recorded on every document; a Confluence run targets one
    /// collection (a space key) chosen by the operator.
    source_collection: String,
}

impl ConfluenceConnector<HttpConfluenceApi> {
    /// Build the live connector from resolved connector configuration.
    ///
    /// Confluence always authenticates, so each coordinate is required and missing
    /// ones fail loudly: the wiki base URL, the non-secret account email, and the
    /// API token (resolved through the one audited path — the named env var, then
    /// the keychain by URL).
    pub(crate) fn from_config(cfg: &ConnectorConfig) -> CliResult<Self> {
        let base_url = cfg.source_base_url.clone().ok_or_else(|| CliError::IngestWiki {
            reason: "Confluence connector requires a source base URL (the wiki base, e.g. \
                https://your-site.atlassian.net/wiki); set --source-base-url or \
                [connector].source_base_url"
                .to_string(),
        })?;
        let email = cfg
            .email
            .clone()
            .filter(|e| !e.trim().is_empty())
            .ok_or_else(|| CliError::IngestWiki {
                reason: "Confluence connector requires an Atlassian account email (non-secret); \
                    set --email or [connector].email"
                    .to_string(),
            })?;
        let token = resolve_connector_credential(&base_url, &cfg.credential_env)
            .map(|elastane_core::Credential::BearerToken(token)| token)
            .ok_or_else(|| CliError::IngestWiki {
                reason: format!(
                    "Confluence connector requires an API token; set the ${} environment \
                     variable or store the token in the OS keychain for {base_url}",
                    cfg.credential_env
                ),
            })?;
        let api = HttpConfluenceApi {
            client: reqwest::Client::new(),
            base_url: base_url.clone(),
            email,
            token,
        };
        Ok(Self {
            api,
            base_url,
            source_collection: cfg.source_collection.clone().unwrap_or_default(),
        })
    }
}

impl<A: ConfluenceApi> ConfluenceConnector<A> {
    /// The origin-system tag this connector stamps on every page.
    fn source_system(&self) -> &str {
        SOURCE_SYSTEM
    }

    /// Issue one authenticated GET and reject a Confluence error envelope loudly so
    /// a source failure never masquerades as an empty result.
    async fn call(&self, path: &str, query: Vec<(String, String)>) -> CliResult<Value> {
        let value = self.api.get(path, query).await?;
        check_api_error(&value)?;
        Ok(value)
    }

    /// Run a CQL query via the v1 search endpoint, resuming from `cursor` when
    /// supplied. v2 has no search equivalent, so listing leans on this surface.
    async fn search(&self, cql: &str, cursor: Option<&str>) -> CliResult<Value> {
        self.call(SEARCH_PATH, search_params(cql, cursor)).await
    }

    /// Fetch one page's storage-format body and version via the v2 page endpoint.
    async fn fetch_page_raw(&self, page_id: &str) -> CliResult<Value> {
        self.call(&page_path(page_id), page_params()).await
    }

    /// List one page of the connector's space via CQL search, resuming from
    /// `cursor` when supplied. With `since` unset the listing is the full space
    /// (the disposable-cache fallback and orphan-prune sweep); with `since` set it
    /// is the routine catch-up window (`lastmodified >= since`), which touches only
    /// recently-changed pages. Either way each summary carries the page's version
    /// number so the runner can skip unchanged bodies. The returned cursor drives
    /// the next call; it is `None` once the result set is exhausted.
    async fn list_space_pages(&self, since: Option<&str>, cursor: Option<&str>) -> CliResult<PageListing> {
        let cql = cql_for_space(&self.source_collection, since);
        let value = self.call(SEARCH_PATH, list_search_params(&cql, cursor)).await?;
        parse_search_listing(&value)
    }
}

// ---------------------------------------------------------------------------
// Request shaping (pure)
// ---------------------------------------------------------------------------

/// The v1 CQL search endpoint, relative to the wiki base.
const SEARCH_PATH: &str = "/rest/api/search";

/// The v2 page path for one content ID, relative to the wiki base.
fn page_path(page_id: &str) -> String {
    format!("/api/v2/pages/{page_id}")
}

/// Build the v2 page-fetch query: request the storage-format body so macros stay
/// as references (idempotent, unlike rendered `view`) for later normalization.
fn page_params() -> Vec<(String, String)> {
    vec![("body-format".to_string(), "storage".to_string())]
}

/// Build the v1 search query: a CQL expression, a page-size limit, and the cursor
/// when resuming. The endpoint returns the next cursor in its response.
fn search_params(cql: &str, cursor: Option<&str>) -> Vec<(String, String)> {
    let mut params = vec![
        ("cql".to_string(), cql.to_string()),
        ("limit".to_string(), DEFAULT_SEARCH_LIMIT.to_string()),
    ];
    if let Some(cursor) = cursor {
        params.push(("cursor".to_string(), cursor.to_string()));
    }
    params
}

/// The CQL listing a space's pages. Without `since` it matches every page in the
/// space; with `since` it narrows to pages modified on or after that date for the
/// routine catch-up window. The space key is quoted so a personal-space key
/// (e.g. `~user`) or one with spaces still parses.
fn cql_for_space(space_key: &str, since: Option<&str>) -> String {
    let mut cql = format!("space = \"{space_key}\" AND type = page");
    if let Some(since) = since {
        cql.push_str(&format!(" AND lastmodified >= \"{since}\""));
    }
    cql
}

/// Build the space-listing search query: the base search params plus the `expand`
/// that carries each result's version number (the staleness marker). Layered over
/// [`search_params`] so the limit/cursor shaping stays in one place.
fn list_search_params(cql: &str, cursor: Option<&str>) -> Vec<(String, String)> {
    let mut params = search_params(cql, cursor);
    params.push(("expand".to_string(), EXPAND_FIELDS.to_string()));
    params
}

/// Assemble the basic-auth header value: `Basic base64(email:api_token)`. Kept a
/// pure function so the exact wire format is unit-tested rather than trusted.
fn basic_auth_value(email: &str, token: &str) -> String {
    let raw = format!("{email}:{token}");
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    format!("Basic {encoded}")
}

/// Join a wiki base and a leading-slash path into one URL, tolerating a base that
/// carries a trailing slash so both `.../wiki` and `.../wiki/` resolve the same.
fn join_url(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

// ---------------------------------------------------------------------------
// Response shaping (pure)
// ---------------------------------------------------------------------------

/// Reject a Confluence error envelope loudly. The REST surface usually signals
/// failure with an HTTP status (handled at the transport), but some endpoints and
/// proxies return a 200 with an error body, so the payload is inspected too.
fn check_api_error(value: &Value) -> CliResult<()> {
    // The v2/v1 array form: `{ "errors": [ { "title": "...", "status": 400 } ] }`.
    if let Some(errors) = value.get("errors").and_then(|v| v.as_array()) {
        if let Some(first) = errors.first() {
            let title = first
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("no detail provided");
            let status = first.get("status").and_then(Value::as_i64);
            return Err(CliError::IngestWiki {
                reason: match status {
                    Some(code) => format!("Confluence API error {code}: {title}"),
                    None => format!("Confluence API error: {title}"),
                },
            });
        }
    }
    // The legacy scalar form: `{ "statusCode": 401, "message": "..." }`.
    if let Some(message) = value.get("message").and_then(|v| v.as_str()) {
        let status = value.get("statusCode").and_then(Value::as_i64);
        return Err(CliError::IngestWiki {
            reason: match status {
                Some(code) => format!("Confluence API error {code}: {message}"),
                None => format!("Confluence API error: {message}"),
            },
        });
    }
    Ok(())
}

/// Turn a v1 search response into a [`PageListing`]: each `results` entry becomes
/// a [`PageSummary`], and the `_links.next` cursor (when present) drives the next
/// page. An absent or empty result set is a valid (exhausted) listing.
fn parse_search_listing(value: &Value) -> CliResult<PageListing> {
    let pages = match value.get("results") {
        Some(Value::Array(arr)) => arr
            .iter()
            .map(search_result_to_summary)
            .collect::<CliResult<Vec<_>>>()?,
        _ => Vec::new(),
    };
    Ok(PageListing {
        pages,
        next_cursor: next_cursor_from_links(value),
    })
}

/// Read one search result into a [`PageSummary`]. The content id is the keying
/// field; its absence is a malformed response. The version number is the staleness
/// marker, and the result's `lastModified` rides along as the fallback marker. The
/// title prefers the content's own title, falling back to the result's.
fn search_result_to_summary(result: &Value) -> CliResult<PageSummary> {
    let content = result.get("content");
    let source_page_id = content
        .and_then(|c| id_string(c.get("id")))
        .ok_or_else(|| CliError::IngestWiki {
            reason: "Confluence search result is missing a content id".to_string(),
        })?;
    let title = content
        .and_then(|c| c.get("title"))
        .or_else(|| result.get("title"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let revision_id = content.and_then(|c| id_string(c.pointer("/version/number")));
    let updated_at = result.get("lastModified").and_then(|v| v.as_str()).map(str::to_string);
    Ok(PageSummary {
        source_page_id,
        title,
        updated_at,
        revision_id,
    })
}

/// Extract the next-page cursor from the response's `_links.next` URL. Confluence
/// returns the resume point as a relative URL carrying a `cursor` query parameter;
/// `None` once the link is absent (listing exhausted). The decoded token is stored
/// raw so the next request re-encodes it once rather than double-encoding.
fn next_cursor_from_links(value: &Value) -> Option<Cursor> {
    let next = value.pointer("/_links/next")?.as_str()?;
    query_param(next, "cursor").map(Cursor)
}

/// A page or revision id as a string, from either the numeric form Confluence
/// returns for a version number or the string form it returns for a content id.
/// Empty or other types read as absent.
fn id_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Pull one query parameter's value out of a URL (or bare query string),
/// percent-decoding it. Returns the first match, or `None` when the key is absent.
fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or(url);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

/// Decode an `application/x-www-form-urlencoded` value: `%XX` byte escapes and
/// `+` for space. A malformed `%` escape is passed through verbatim. Kept local so
/// the connector pulls in no URL-decoding dependency.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi * 16 + lo) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Catch-up window (pure)
// ---------------------------------------------------------------------------

/// The CQL `lastmodified` window start for a catch-up run: the civil (UTC) date a
/// full day before the last successful sync, so the date-granular, timezone-
/// sensitive filter never skips an edit made near the boundary. The connector is
/// handed the result; it never reads the clock itself.
fn catch_up_window_start(last_sync_epoch_secs: u64) -> String {
    civil_date_utc(last_sync_epoch_secs.saturating_sub(ONE_DAY_SECS))
}

/// Format a Unix timestamp as a `YYYY-MM-DD` UTC date for use in a CQL
/// `lastmodified` comparison.
fn civil_date_utc(epoch_secs: u64) -> String {
    let (y, m, d) = civil_from_days((epoch_secs / ONE_DAY_SECS) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Convert days since the Unix epoch into a `(year, month, day)` civil date.
/// Howard Hinnant's well-known constant-time algorithm; avoids a date-library
/// dependency for the single conversion the catch-up window needs.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A short, single-line slice of a response body for error messages, so a large
/// HTML/JSON error page never floods the terminal.
fn snippet(body: &str) -> String {
    const MAX: usize = 300;
    let one_line = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > MAX {
        let truncated: String = one_line.chars().take(MAX).collect();
        format!("{truncated}…")
    } else {
        one_line
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    /// An in-memory [`ConfluenceApi`]: returns queued responses in order and
    /// records every request's `(path, query)` for assertions. Cloning shares the
    /// state, so a test keeps one handle after moving another into the connector.
    #[derive(Clone)]
    struct FakeConfluenceApi {
        responses: Arc<Mutex<VecDeque<Value>>>,
        captured: Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>,
    }

    impl FakeConfluenceApi {
        fn new(responses: Vec<Value>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into())),
                captured: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn captured(&self) -> Vec<(String, Vec<(String, String)>)> {
            self.captured.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ConfluenceApi for FakeConfluenceApi {
        async fn get(&self, path: &str, query: Vec<(String, String)>) -> CliResult<Value> {
            self.captured.lock().unwrap().push((path.to_string(), query));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| CliError::IngestWiki {
                    reason: "fake API has no response queued".to_string(),
                })
        }
    }

    fn connector(responses: Vec<Value>) -> (ConfluenceConnector<FakeConfluenceApi>, FakeConfluenceApi) {
        let api = FakeConfluenceApi::new(responses);
        let connector = ConfluenceConnector {
            api: api.clone(),
            base_url: "https://acme.atlassian.net/wiki".to_string(),
            source_collection: "ENG".to_string(),
        };
        (connector, api)
    }

    #[test]
    fn basic_auth_value_is_base64_of_email_colon_token() {
        let value = basic_auth_value("ingest@example.com", "tok123");
        let encoded = value.strip_prefix("Basic ").expect("Basic prefix");
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "ingest@example.com:tok123");
    }

    #[test]
    fn join_url_handles_classic_and_scoped_bases() {
        // Classic base.
        assert_eq!(
            join_url("https://acme.atlassian.net/wiki", "/api/v2/pages/42"),
            "https://acme.atlassian.net/wiki/api/v2/pages/42"
        );
        // Scoped base (carries the cloudId the operator supplied).
        assert_eq!(
            join_url(
                "https://api.atlassian.com/ex/confluence/abc-123/wiki",
                "/rest/api/search"
            ),
            "https://api.atlassian.com/ex/confluence/abc-123/wiki/rest/api/search"
        );
        // A trailing slash on the base does not double up.
        assert_eq!(
            join_url("https://acme.atlassian.net/wiki/", "/api/v2/pages/42"),
            "https://acme.atlassian.net/wiki/api/v2/pages/42"
        );
    }

    #[tokio::test]
    async fn search_targets_v1_endpoint_with_cql_and_cursor() {
        let (connector, api) = connector(vec![json!({"results": []}), json!({"results": []})]);

        connector.search("space = ENG AND type = page", None).await.unwrap();
        connector
            .search("space = ENG AND type = page", Some("cursor-2"))
            .await
            .unwrap();

        let captured = api.captured();
        // First call: the v1 search path with cql + limit, no cursor.
        let (path, query) = &captured[0];
        assert_eq!(path, "/rest/api/search");
        assert!(query.contains(&("cql".to_string(), "space = ENG AND type = page".to_string())));
        assert!(query.contains(&("limit".to_string(), DEFAULT_SEARCH_LIMIT.to_string())));
        assert!(!query.iter().any(|(k, _)| k == "cursor"));
        // Second call: the cursor rides along when resuming.
        let (_, query) = &captured[1];
        assert!(query.contains(&("cursor".to_string(), "cursor-2".to_string())));
    }

    #[tokio::test]
    async fn fetch_page_targets_v2_endpoint_with_storage_body() {
        let (connector, api) = connector(vec![json!({"id": "42", "title": "Setup"})]);

        connector.fetch_page_raw("42").await.unwrap();

        let (path, query) = &api.captured()[0];
        assert_eq!(path, "/api/v2/pages/42");
        assert!(query.contains(&("body-format".to_string(), "storage".to_string())));
    }

    #[tokio::test]
    async fn array_error_envelope_is_surfaced_loudly() {
        let (connector, _) = connector(vec![json!({
            "errors": [{"status": 400, "title": "Invalid CQL"}]
        })]);

        let err = connector.search("bogus", None).await.unwrap_err().to_string();
        assert!(err.contains("400"), "got: {err}");
        assert!(err.contains("Invalid CQL"), "got: {err}");
    }

    #[tokio::test]
    async fn scalar_error_envelope_is_surfaced_loudly() {
        let (connector, _) = connector(vec![json!({
            "statusCode": 401, "message": "Unauthorized"
        })]);

        let err = connector.fetch_page_raw("42").await.unwrap_err().to_string();
        assert!(err.contains("401"), "got: {err}");
        assert!(err.contains("Unauthorized"), "got: {err}");
    }

    #[test]
    fn from_config_requires_a_base_url() {
        let cfg = ConnectorConfig {
            source_base_url: None,
            source_collection: Some("ENG".to_string()),
            instance: None,
            credential_env: "ELASTANE_CONNECTOR_TOKEN".to_string(),
            email: Some("ingest@example.com".to_string()),
        };
        let Err(err) = ConfluenceConnector::from_config(&cfg) else {
            panic!("missing base URL must be an error");
        };
        let err = err.to_string();
        assert!(err.contains("base URL"), "got: {err}");
    }

    #[test]
    fn from_config_requires_an_email() {
        let cfg = ConnectorConfig {
            source_base_url: Some("https://acme.atlassian.net/wiki".to_string()),
            source_collection: Some("ENG".to_string()),
            instance: None,
            credential_env: "ELASTANE_CONNECTOR_TOKEN".to_string(),
            email: None,
        };
        let Err(err) = ConfluenceConnector::from_config(&cfg) else {
            panic!("missing email must be an error");
        };
        let err = err.to_string();
        assert!(err.contains("email"), "got: {err}");
    }

    #[test]
    fn cql_lists_a_space_without_a_window() {
        assert_eq!(cql_for_space("ENG", None), r#"space = "ENG" AND type = page"#);
    }

    #[test]
    fn cql_adds_the_lastmodified_window() {
        assert_eq!(
            cql_for_space("ENG", Some("2026-06-13")),
            r#"space = "ENG" AND type = page AND lastmodified >= "2026-06-13""#
        );
    }

    #[test]
    fn list_params_carry_cql_limit_expand_and_cursor() {
        let params = list_search_params(r#"space = "ENG" AND type = page"#, Some("cur-2"));
        assert!(params.contains(&("cql".to_string(), r#"space = "ENG" AND type = page"#.to_string())));
        assert!(params.contains(&("limit".to_string(), DEFAULT_SEARCH_LIMIT.to_string())));
        assert!(params.contains(&("expand".to_string(), EXPAND_FIELDS.to_string())));
        assert!(params.contains(&("cursor".to_string(), "cur-2".to_string())));

        // No cursor on the first request.
        let first = list_search_params("cql", None);
        assert!(!first.iter().any(|(k, _)| k == "cursor"));
    }

    fn search_result(id: &str, title: &str, version: u64, last_modified: &str) -> Value {
        json!({
            "content": {"id": id, "type": "page", "title": title, "version": {"number": version}},
            "title": title,
            "lastModified": last_modified,
        })
    }

    #[tokio::test]
    async fn list_space_pages_walks_every_page_via_cursor() {
        let (connector, api) = connector(vec![
            json!({
                "results": [
                    search_result("101", "Apple", 3, "2026-01-01T00:00:00.000Z"),
                    search_result("102", "Banana", 5, "2026-01-02T00:00:00.000Z"),
                ],
                "_links": {"next": "/rest/api/search?cql=space&cursor=page-2&limit=50"},
            }),
            json!({
                "results": [search_result("103", "Cherry", 1, "2026-01-03T00:00:00.000Z")],
                "_links": {},
            }),
        ]);

        let mut seen: Vec<String> = Vec::new();
        let mut summaries: Vec<PageSummary> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let listing = connector.list_space_pages(None, cursor.as_deref()).await.unwrap();
            for page in listing.pages {
                seen.push(page.source_page_id.clone());
                summaries.push(page);
            }
            match listing.next_cursor {
                Some(Cursor(next)) => cursor = Some(next),
                None => break,
            }
        }

        assert_eq!(seen, ["101", "102", "103"]);
        // Listing metadata rides through for the runner's staleness decisions.
        assert_eq!(summaries[0].title.as_deref(), Some("Apple"));
        assert_eq!(summaries[0].revision_id.as_deref(), Some("3"));
        assert_eq!(summaries[0].updated_at.as_deref(), Some("2026-01-01T00:00:00.000Z"));

        // First request targets the space-listing CQL with no cursor; the second
        // replays the cursor parsed from `_links.next`.
        let captured = api.captured();
        let (path, first) = &captured[0];
        assert_eq!(path, "/rest/api/search");
        assert!(first.contains(&("cql".to_string(), r#"space = "ENG" AND type = page"#.to_string())));
        assert!(!first.iter().any(|(k, _)| k == "cursor"));
        let (_, second) = &captured[1];
        assert!(second.contains(&("cursor".to_string(), "page-2".to_string())));
    }

    #[tokio::test]
    async fn list_space_pages_windows_catch_up_with_since() {
        let (connector, api) = connector(vec![json!({"results": [], "_links": {}})]);

        connector.list_space_pages(Some("2026-06-13"), None).await.unwrap();

        let (_, query) = &api.captured()[0];
        assert!(query.contains(&(
            "cql".to_string(),
            r#"space = "ENG" AND type = page AND lastmodified >= "2026-06-13""#.to_string()
        )));
    }

    #[test]
    fn summary_falls_back_to_result_title_and_reports_markers() {
        // The content carries no title of its own; the result's title is used.
        let result = json!({
            "content": {"id": "55", "version": {"number": 9}},
            "title": "Outer Title",
            "lastModified": "2026-02-02T00:00:00.000Z",
        });
        let summary = search_result_to_summary(&result).unwrap();
        assert_eq!(summary.source_page_id, "55");
        assert_eq!(summary.title.as_deref(), Some("Outer Title"));
        assert_eq!(summary.revision_id.as_deref(), Some("9"));
        assert_eq!(summary.updated_at.as_deref(), Some("2026-02-02T00:00:00.000Z"));
    }

    #[test]
    fn summary_without_a_content_id_is_an_error() {
        let result = json!({"content": {"title": "No id"}, "title": "No id"});
        assert!(search_result_to_summary(&result).is_err());
    }

    #[test]
    fn next_cursor_extracted_from_links_else_none() {
        let with_next = json!({"_links": {"next": "/rest/api/search?cql=x&cursor=abc123&limit=50"}});
        assert_eq!(next_cursor_from_links(&with_next), Some(Cursor("abc123".to_string())));

        // Exhausted listing: no `next` link.
        let exhausted = json!({"_links": {}});
        assert_eq!(next_cursor_from_links(&exhausted), None);
    }

    #[test]
    fn cursor_is_percent_decoded_so_it_round_trips() {
        // A cursor carrying reserved characters comes back percent-encoded in the
        // URL; decoding it keeps the next request from double-encoding.
        let links = json!({"_links": {"next": "/rest/api/search?cursor=a%2Bb%2Fc%3D&limit=50"}});
        assert_eq!(next_cursor_from_links(&links), Some(Cursor("a+b/c=".to_string())));
    }

    #[test]
    fn civil_date_formats_known_epochs() {
        assert_eq!(civil_date_utc(0), "1970-01-01");
        // 1700000000 = 2023-11-14T22:13:20Z.
        assert_eq!(civil_date_utc(1_700_000_000), "2023-11-14");
    }

    #[test]
    fn window_start_backs_off_a_full_day() {
        // One day before 2023-11-14.
        assert_eq!(catch_up_window_start(1_700_000_000), "2023-11-13");
        // A near-zero last sync saturates rather than underflowing.
        assert_eq!(catch_up_window_start(0), "1970-01-01");
    }
}
