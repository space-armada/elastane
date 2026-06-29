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

use crate::connector_config::ConnectorConfig;
use crate::credential::resolve_connector_credential;
use crate::{CliError, CliResult};

/// Origin-system tag for Confluence pages and the first keying field of the
/// page-ID identity form (`ingest:doc:confluence:{contentId}:{anchor}`).
const SOURCE_SYSTEM: &str = "confluence";

/// How many results to request per CQL search round trip. The endpoint's cursor
/// drives further pages, so this only bounds one response.
const DEFAULT_SEARCH_LIMIT: &str = "50";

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
}
