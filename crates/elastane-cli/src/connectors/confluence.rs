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
//! - **Hybrid v2 + v1 surface.** Listing, page fetches and space reads use REST
//!   API v2. Direct page restrictions use the v1 content restriction endpoint,
//!   because v2 has none. Both ride the same host and auth, so the HTTP seam
//!   takes a path.
//! - **The listing is the space's page list.** Every run lists the space through
//!   `/api/v2/spaces/{id}/pages`, not through the CQL search index. The search
//!   index lags behind edits and deletions, and a lagging listing would read a
//!   page that is still in the space as gone. The list ends when the response
//!   carries no `_links.next`.
//!
//! The HTTP call sits behind a trait ([`ConfluenceApi`]) so the production reqwest
//! client and an in-memory test double share one request-shaping path — the same
//! injection style the other connector uses.
#![allow(dead_code)]

use async_trait::async_trait;
use base64::Engine;
use htmd::element_handler::Handlers;
use htmd::{Element, HtmlToMarkdown};
use quick_xml::events::{BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use serde_json::Value;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::{Connector, Cursor, PageListing, PageSummary};
use crate::connector_config::ConnectorConfig;
use crate::credential::resolve_connector_credential;
use crate::ingest_docs;
use crate::source_document::{SourceDocument, assign_canonical_ids};
use crate::{CliError, CliResult};

/// Origin-system tag for Confluence pages and the first keying field of the
/// page-ID identity form (`ingest:doc:confluence:{contentId}:{anchor}`).
const SOURCE_SYSTEM: &str = "confluence";

/// How many pages to request per space-listing round trip. 250 is the most the v2
/// endpoint returns. Its cursor drives further requests, so this only bounds one
/// response.
const LIST_LIMIT: &str = "250";

// ---------------------------------------------------------------------------
// HTTP seam
// ---------------------------------------------------------------------------

/// A failed Confluence HTTP request. `status` is the response's status code when
/// the request completed — so a caller can tell a permission denial (401/403/404)
/// from a transient server error (5xx/429) — or `None` for a transport/network
/// failure that never reached a response (always retryable).
pub(crate) struct ConfluenceHttpError {
    pub status: Option<u16>,
    pub reason: String,
}

/// One authenticated GET against the Confluence REST surface, behind a trait so
/// tests can inject canned responses without a live site. `path` is relative to
/// the wiki base (e.g. `/api/v2/pages/{id}` or `/api/v2/spaces/{id}/pages`); `query`
/// carries the endpoint's parameters. The error carries the HTTP status so the
/// connector can classify and (where transient) retry.
#[async_trait]
pub(crate) trait ConfluenceApi: Send + Sync {
    async fn get(&self, path: &str, query: Vec<(String, String)>) -> Result<Value, ConfluenceHttpError>;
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
    async fn get(&self, path: &str, query: Vec<(String, String)>) -> Result<Value, ConfluenceHttpError> {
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
            // A transport failure never reached a response: no status, retryable.
            .map_err(|e| ConfluenceHttpError {
                status: None,
                reason: format!("Confluence request to {path} failed: {e}"),
            })?;
        let status = resp.status();
        if !status.is_success() {
            // Confluence reports failures with proper status codes; surface the
            // body so the cause (bad CQL, auth, missing page) is visible.
            let body = resp.text().await.unwrap_or_default();
            return Err(ConfluenceHttpError {
                status: Some(status.as_u16()),
                reason: format!(
                    "Confluence request to {path} returned HTTP {status}: {}",
                    snippet(&body)
                ),
            });
        }
        resp.json::<Value>().await.map_err(|e| ConfluenceHttpError {
            status: Some(status.as_u16()),
            reason: format!("Confluence response from {path} was not valid JSON: {e}"),
        })
    }
}

// ---------------------------------------------------------------------------
// Retry policy
// ---------------------------------------------------------------------------

/// Bounded retry-with-backoff for transient request failures. A rate-limited
/// source API blips with 5xx/429 and momentary network errors; retrying those a
/// few times with exponential backoff turns a flaky moment into a slow success
/// rather than a failed run. Permission and other 4xx failures are never retried.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetryPolicy {
    /// Total attempts (the first try plus retries). `1` disables retrying.
    max_attempts: u32,
    /// Delay before the first retry; each subsequent retry doubles it.
    base_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(500),
        }
    }
}

/// Whether an HTTP status (or its absence) is worth retrying: a transport failure
/// (`None`), a 5xx server error, or a 429 rate-limit. Permission and other 4xx
/// failures are deterministic and never retried.
fn is_transient(status: Option<u16>) -> bool {
    match status {
        None | Some(429) => true,
        Some(code) => (500..600).contains(&code),
    }
}

/// Whether an HTTP status denies access to a page the listing surfaced (401, 403,
/// or 404). The runner skips and records such a page rather than aborting the run.
fn is_permission(status: Option<u16>) -> bool {
    matches!(status, Some(401 | 403 | 404))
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
    /// How transient request failures are retried before the call gives up.
    retry: RetryPolicy,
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
            retry: RetryPolicy::default(),
        })
    }
}

impl<A: ConfluenceApi> ConfluenceConnector<A> {
    /// The wiki base the connector reads. Listings and coordinates are keyed by it.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The space key every page of the run belongs to.
    pub(crate) fn source_collection(&self) -> &str {
        &self.source_collection
    }

    /// Issue one authenticated GET, retrying transient failures, and reject a
    /// Confluence error envelope loudly so a source failure never masquerades as
    /// an empty result. Every failure maps to a plain [`CliError::IngestWiki`];
    /// the per-page body fetch ([`fetch_page_raw`]) uses its own classifying path.
    async fn call(&self, path: &str, query: Vec<(String, String)>) -> CliResult<Value> {
        let value = self
            .get_with_retry(path, query)
            .await
            .map_err(|e| CliError::IngestWiki { reason: e.reason })?;
        check_api_error(&value)?;
        Ok(value)
    }

    /// Issue one GET through the seam, retrying transient failures (transport
    /// errors, 5xx, 429) up to the configured attempt budget with exponential
    /// backoff. A permission or other deterministic failure returns immediately.
    async fn get_with_retry(&self, path: &str, query: Vec<(String, String)>) -> Result<Value, ConfluenceHttpError> {
        let mut attempt: u32 = 1;
        loop {
            match self.api.get(path, query.clone()).await {
                Ok(value) => return Ok(value),
                Err(err) => {
                    if attempt >= self.retry.max_attempts || !is_transient(err.status) {
                        return Err(err);
                    }
                    let delay = self.retry.base_delay * 2u32.saturating_pow(attempt - 1);
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Fetch one page's storage-format body and version via the v2 page endpoint,
    /// classifying a permission denial — a transport 401/403/404 or a 200 carrying
    /// an error envelope with one of those statuses — as
    /// [`CliError::IngestWikiInaccessible`]. v2 listings are visibility-filtered,
    /// so a listed page that 401s on its body is the edge case (a mid-run
    /// restriction change, eventual consistency); the runner skips and records it
    /// rather than aborting the whole-space sync.
    async fn fetch_page_raw(&self, page_id: &str) -> CliResult<Value> {
        let value = self
            .get_with_retry(&page_path(page_id), page_params())
            .await
            .map_err(|e| page_fetch_error(page_id, e.status, e.reason))?;
        // A 200-with-error-envelope can still carry a permission status.
        if let Some((status, message)) = classify_api_error(&value) {
            return Err(page_fetch_error(page_id, status, message));
        }
        Ok(value)
    }

    /// Read one page's direct access restrictions, best-effort: the body already
    /// fetched, so restrictions are supplementary metadata. A permission or other
    /// error reading them yields the unrestricted default rather than failing the
    /// page (transient errors still retry inside [`call`]). This is the one extra
    /// v1 call per page the restriction capture costs.
    async fn fetch_restrictions(&self, page_id: &str) -> RestrictionMeta {
        match self.call(&restriction_path(page_id), Vec::new()).await {
            Ok(value) => parse_restrictions(&value),
            Err(_) => RestrictionMeta::default(),
        }
    }

    /// Read whether the connector's space carries its own restrictions. Reading
    /// space restrictions requires space-admin, so a non-admin ingestion token is
    /// denied — recorded as [`SpaceRestrictionStatus::NotAvailable`] rather than
    /// failing the run. The operator-facing surface for this lands with the CLI
    /// subcommand; the capability is exercised in unit tests today.
    pub(crate) async fn fetch_space_restriction_status(&self, space_id: &str) -> SpaceRestrictionStatus {
        match self.get_with_retry(&space_restriction_path(space_id), Vec::new()).await {
            Ok(value) => SpaceRestrictionStatus::Available {
                restricted: space_is_restricted(&value),
            },
            // Best-effort: a denied (or otherwise failed) read is unavailable, never fatal.
            Err(_) => SpaceRestrictionStatus::NotAvailable,
        }
    }

    /// Fetch a page's ancestor chain via the v2 ancestors endpoint. The endpoint
    /// returns only ids (no titles), which is exactly the move/rename-stable signal
    /// the hierarchy breadcrumb needs; a human-readable breadcrumb is recoverable
    /// downstream by joining these ids against each ancestor's own ingested title.
    async fn fetch_ancestors_raw(&self, page_id: &str) -> CliResult<Value> {
        self.call(&ancestors_path(page_id), Vec::new()).await
    }

    /// Look up the numeric ID of the connector's space from its key. The v2 listing
    /// is addressed by ID. The key must match exactly one visible space, and a space
    /// the token cannot see reads as no space, so the run fails instead of listing
    /// an empty space.
    async fn resolve_space_id(&self) -> CliResult<String> {
        let value = self
            .call(SPACES_PATH, space_lookup_params(&self.source_collection))
            .await?;
        parse_space_id(&value, &self.source_collection)
    }

    /// List one page of the connector's space through the v2 space page listing,
    /// resuming from `cursor` when supplied. Each summary carries the page's version
    /// number so the runner can skip unchanged bodies. The returned cursor drives
    /// the next call; it is `None` only when the response says the list is over.
    ///
    /// The first call looks up the space ID. The cursor carries it from then on, so
    /// one listing costs one lookup.
    async fn list_space_pages(&self, cursor: Option<&Cursor>) -> CliResult<PageListing> {
        let (space_id, token) = match cursor {
            Some(cursor) => split_space_cursor(cursor)?,
            None => (self.resolve_space_id().await?, None),
        };
        let value = self
            .call(&space_pages_path(&space_id), list_pages_params(token.as_deref()))
            .await?;
        let mut listing = parse_space_listing(&value)?;
        // The cursor must name the space it belongs to, since the next call has no other way to know it.
        listing.next_cursor = listing.next_cursor.map(|next| join_space_cursor(&space_id, &next.0));
        Ok(listing)
    }

    /// Map one fetched v2 page (plus its ancestor-id chain) into the normalized
    /// [`SourceDocument`] shape, with canonical IDs assigned.
    ///
    /// Identity is the move/rename-stable content id (the page-ID identity form), so
    /// the path-form fields stay empty. The space key, numeric space id, parent id,
    /// ancestor breadcrumb, and direct-restriction signal ride as `frontmatter.*`
    /// metadata — queryable on every chunk, never part of identity. The storage body
    /// is converted to Markdown first, then the shared chunker owns sectioning,
    /// splitting, and hashing.
    fn normalize(
        &self,
        page_id: &str,
        page: &Value,
        ancestor_ids: Vec<String>,
        restrictions: &RestrictionMeta,
    ) -> CliResult<SourceDocument> {
        let xhtml = page
            .pointer("/body/storage/value")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let markdown = storage_to_markdown(xhtml, &self.base_url, &self.source_collection)?;
        let content_hash = ingest_docs::hash_content(&markdown);
        let sections = ingest_docs::chunk_markdown_body(&markdown, ingest_docs::DEFAULT_CHUNK_MAX_TOKENS, |_, sub| {
            sub.to_string()
        });

        let mut frontmatter: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(space_id) = id_string(page.get("spaceId")) {
            frontmatter.insert("frontmatter.space_id".to_string(), Value::String(space_id));
        }
        if let Some(parent_id) = id_string(page.get("parentId")) {
            frontmatter.insert("frontmatter.parent_id".to_string(), Value::String(parent_id));
        }
        if !ancestor_ids.is_empty() {
            frontmatter.insert(
                "frontmatter.ancestor_ids".to_string(),
                Value::Array(ancestor_ids.into_iter().map(Value::String).collect()),
            );
        }
        // Direct restrictions ride as metadata only when in force, so unrestricted
        // pages stay clean. Group names are the coarse signal a future ACL proposal
        // needs; individual user identities are deliberately never captured.
        if restrictions.restricted {
            frontmatter.insert("frontmatter.restricted".to_string(), Value::Bool(true));
            frontmatter.insert(
                "frontmatter.restriction_operations".to_string(),
                Value::Array(
                    restrictions
                        .operations
                        .iter()
                        .map(|op| Value::String((*op).to_string()))
                        .collect(),
                ),
            );
            if !restrictions.groups.is_empty() {
                frontmatter.insert(
                    "frontmatter.restriction_groups".to_string(),
                    Value::Array(restrictions.groups.iter().cloned().map(Value::String).collect()),
                );
            }
        }

        let mut doc = SourceDocument {
            source_system: SOURCE_SYSTEM.to_string(),
            source_collection: self.source_collection.clone(),
            source_page_id: Some(page_id.to_string()),
            source_url: page_url(page, &self.base_url, &self.source_collection),
            title: page.get("title").and_then(|v| v.as_str()).map(str::to_string),
            // Page-ID identity form: the path-form fields stay empty.
            source_dir: String::new(),
            relative_path: String::new(),
            updated_at: page
                .pointer("/version/createdAt")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            revision_id: id_string(page.pointer("/version/number")),
            content_hash,
            frontmatter,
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
impl<A: ConfluenceApi> Connector for ConfluenceConnector<A> {
    fn source_system(&self) -> &str {
        SOURCE_SYSTEM
    }

    async fn list_pages(&self, cursor: Option<Cursor>) -> CliResult<PageListing> {
        // The whole space on every run, whatever the mode: the always-correct, idempotent re-list. The mode only
        // decides which bodies the runner fetches.
        self.list_space_pages(cursor.as_ref()).await
    }

    async fn fetch_page(&self, page_id: &str) -> CliResult<SourceDocument> {
        let page = self.fetch_page_raw(page_id).await?;
        let ancestors = self.fetch_ancestors_raw(page_id).await?;
        let ancestor_ids = parse_ancestor_ids(&ancestors);
        let restrictions = self.fetch_restrictions(page_id).await;
        self.normalize(page_id, &page, ancestor_ids, &restrictions)
    }
}

// ---------------------------------------------------------------------------
// Request shaping (pure)
// ---------------------------------------------------------------------------

/// The v2 space lookup path, relative to the wiki base. It finds a space by key.
const SPACES_PATH: &str = "/api/v2/spaces";

/// The v2 page listing path for one numeric space ID, relative to the wiki base.
fn space_pages_path(space_id: &str) -> String {
    format!("/api/v2/spaces/{space_id}/pages")
}

/// Build the space lookup query: the space key. A second result would make the key ambiguous, so ask for two and fail
/// on the second.
fn space_lookup_params(space_key: &str) -> Vec<(String, String)> {
    vec![
        ("keys".to_string(), space_key.to_string()),
        ("limit".to_string(), "2".to_string()),
    ]
}

/// Build the space page listing query. `status=current` keeps the listing to the pages the CQL listing returned: the
/// endpoint's default also returns archived pages, which would arrive as new content. `depth=all` is explicit, since
/// the listing must cover pages at every level.
fn list_pages_params(cursor: Option<&str>) -> Vec<(String, String)> {
    let mut params = vec![
        ("limit".to_string(), LIST_LIMIT.to_string()),
        ("status".to_string(), "current".to_string()),
        ("depth".to_string(), "all".to_string()),
    ];
    if let Some(cursor) = cursor {
        params.push(("cursor".to_string(), cursor.to_string()));
    }
    params
}

/// The v2 page path for one content ID, relative to the wiki base.
fn page_path(page_id: &str) -> String {
    format!("/api/v2/pages/{page_id}")
}

/// Build the v2 page-fetch query: request the storage-format body so macros stay
/// as references (idempotent, unlike rendered `view`) for later normalization.
fn page_params() -> Vec<(String, String)> {
    vec![("body-format".to_string(), "storage".to_string())]
}

/// The v2 ancestors path for one content ID, relative to the wiki base. The
/// endpoint returns the ancestor chain as ids only.
fn ancestors_path(page_id: &str) -> String {
    format!("/api/v2/pages/{page_id}/ancestors")
}

/// The v1 per-page restriction path for one content ID, relative to the wiki base.
/// v2 has no restriction surface, so direct restrictions cost this one extra v1
/// call per page.
fn restriction_path(page_id: &str) -> String {
    format!("/rest/api/content/{page_id}/restriction")
}

/// The v2 space-restrictions path for one numeric space ID, relative to the wiki
/// base. Reading it requires space-admin, so the call is best-effort.
fn space_restriction_path(space_id: &str) -> String {
    format!("/api/v2/spaces/{space_id}/restrictions")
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

/// Inspect a Confluence response for an error envelope, returning the status code
/// it carries (when present) and a human-readable message — or `None` for a normal
/// (non-error) response. The REST surface usually signals failure with an HTTP
/// status (handled at the transport), but some endpoints and proxies return a 200
/// with an error body, so the payload is inspected too; exposing the status lets
/// the body-fetch path classify a permission denial the same way either arrives.
fn classify_api_error(value: &Value) -> Option<(Option<u16>, String)> {
    // The v2/v1 array form: `{ "errors": [ { "title": "...", "status": 400 } ] }`.
    if let Some(errors) = value.get("errors").and_then(|v| v.as_array())
        && let Some(first) = errors.first()
    {
        let title = first
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("no detail provided");
        let status = first.get("status").and_then(Value::as_i64);
        let message = match status {
            Some(code) => format!("Confluence API error {code}: {title}"),
            None => format!("Confluence API error: {title}"),
        };
        return Some((status.and_then(|c| u16::try_from(c).ok()), message));
    }
    // The legacy scalar form: `{ "statusCode": 401, "message": "..." }`.
    if let Some(message) = value.get("message").and_then(|v| v.as_str()) {
        let status = value.get("statusCode").and_then(Value::as_i64);
        let message = match status {
            Some(code) => format!("Confluence API error {code}: {message}"),
            None => format!("Confluence API error: {message}"),
        };
        return Some((status.and_then(|c| u16::try_from(c).ok()), message));
    }
    None
}

/// Reject a Confluence error envelope loudly, mapping any to [`CliError::IngestWiki`].
fn check_api_error(value: &Value) -> CliResult<()> {
    match classify_api_error(value) {
        Some((_, message)) => Err(CliError::IngestWiki { reason: message }),
        None => Ok(()),
    }
}

/// Map a body-fetch failure to a CLI error: a permission denial (401/403/404)
/// becomes the skippable [`CliError::IngestWikiInaccessible`]; anything else stays
/// a plain [`CliError::IngestWiki`] that aborts the run.
fn page_fetch_error(page_id: &str, status: Option<u16>, reason: String) -> CliError {
    if is_permission(status) {
        CliError::IngestWikiInaccessible {
            page_id: page_id.to_string(),
            reason,
        }
    } else {
        CliError::IngestWiki { reason }
    }
}

/// Read the numeric ID of the space `space_key` from a v2 space lookup. Exactly one result must carry that key. None
/// means the space does not exist or the token cannot see it, and more than one means the key is ambiguous. Either
/// way the run fails, since listing the wrong space, or none, would read every page as gone.
fn parse_space_id(value: &Value, space_key: &str) -> CliResult<String> {
    let Some(Value::Array(results)) = value.get("results") else {
        return Err(CliError::IngestWiki {
            reason: format!("Confluence space lookup for `{space_key}` has no `results` list"),
        });
    };
    let matching: Vec<&Value> = results
        .iter()
        .filter(|space| space.get("key").and_then(Value::as_str) == Some(space_key))
        .collect();
    match matching.as_slice() {
        [space] => id_string(space.get("id")).ok_or_else(|| CliError::IngestWiki {
            reason: format!("Confluence space `{space_key}` has no `id`"),
        }),
        [] => Err(CliError::IngestWiki {
            reason: format!(
                "Confluence space `{space_key}` was not found, or the token cannot see it. The listing needs the \
                 `read:space:confluence` scope on a scoped token"
            ),
        }),
        _ => Err(CliError::IngestWiki {
            reason: format!("Confluence space key `{space_key}` matches more than one space"),
        }),
    }
}

/// Turn a v2 space page listing into a [`PageListing`]: each `results` entry
/// becomes a [`PageSummary`], and the `_links.next` cursor drives the next page.
///
/// The list ends when `_links.next` is absent. A response with no `results` list,
/// or a `next` link that carries no cursor, cannot be told from a truncated
/// listing, so it is an error. An empty `results` with no `next` is an empty space.
fn parse_space_listing(value: &Value) -> CliResult<PageListing> {
    let Some(Value::Array(results)) = value.get("results") else {
        return Err(CliError::IngestWiki {
            reason: "Confluence space listing has no `results` list, so it cannot be told from a truncated one"
                .to_string(),
        });
    };
    let pages = results
        .iter()
        .map(space_page_to_summary)
        .collect::<CliResult<Vec<_>>>()?;
    Ok(PageListing {
        pages,
        next_cursor: next_cursor_from_links(value)?,
    })
}

/// Read one entry of a space page listing into a [`PageSummary`]. The page id is
/// the keying field; its absence is a malformed response. The version number is
/// the staleness marker, and the version's `createdAt` rides along as the fallback
/// marker.
fn space_page_to_summary(page: &Value) -> CliResult<PageSummary> {
    let source_page_id = id_string(page.get("id")).ok_or_else(|| CliError::IngestWiki {
        reason: "Confluence space listing entry is missing a page id".to_string(),
    })?;
    Ok(PageSummary {
        source_page_id,
        title: page.get("title").and_then(|v| v.as_str()).map(str::to_string),
        updated_at: page
            .pointer("/version/createdAt")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        revision_id: id_string(page.pointer("/version/number")),
    })
}

/// A cursor that names its space: `{space id}|{token}`. The space ID is numeric, so the first `|` splits it.
fn join_space_cursor(space_id: &str, token: &str) -> Cursor {
    Cursor(format!("{space_id}|{token}"))
}

/// Split a cursor made by [`join_space_cursor`] into the space ID and the token to resume from.
fn split_space_cursor(cursor: &Cursor) -> CliResult<(String, Option<String>)> {
    match cursor.0.split_once('|') {
        Some((space_id, token)) if !space_id.is_empty() && !token.is_empty() => {
            Ok((space_id.to_string(), Some(token.to_string())))
        }
        _ => Err(CliError::IngestWiki {
            reason: "Confluence listing cursor is malformed".to_string(),
        }),
    }
}

/// Read the ancestor-id chain from a v2 ancestors response (`results[].id`),
/// preserving the endpoint's order so the breadcrumb runs root-to-parent. An
/// absent or empty result set is a valid (root-page) empty chain.
fn parse_ancestor_ids(value: &Value) -> Vec<String> {
    match value.get("results") {
        Some(Value::Array(arr)) => arr.iter().filter_map(|a| id_string(a.get("id"))).collect(),
        _ => Vec::new(),
    }
}

/// Direct (not inherited) access restrictions captured for one page. Group names
/// are the coarse signal a future ACL-mapping proposal needs; individual user
/// identities are deliberately never captured, so no per-user PII is stored.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct RestrictionMeta {
    /// Whether any view/edit restriction (user or group) is in force.
    restricted: bool,
    /// The restricted operations as `"view"`/`"edit"`, in canonical order.
    operations: Vec<&'static str>,
    /// The restricted-to group names, sorted and deduplicated.
    groups: Vec<String>,
}

/// Whether a Confluence space's own restrictions could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SpaceRestrictionStatus {
    /// The read succeeded; `restricted` reports whether the space carries any.
    Available { restricted: bool },
    /// The read was denied or failed — reading space restrictions needs
    /// space-admin, so a routine ingestion token records this rather than failing.
    NotAvailable,
}

/// Parse a v1 `content/{id}/restriction` response into the direct-restriction
/// signal. Each `results[]` entry is one operation (`read`/`update`) with its
/// `restrictions.user`/`restrictions.group` sets; an operation counts as
/// restricting when it names any user or group. Group names are collected (sorted,
/// deduplicated) and **user identities are ignored** so no PII is stored. The
/// operation maps to the human verb (`read` → `view`, `update` → `edit`).
fn parse_restrictions(value: &Value) -> RestrictionMeta {
    let mut restricted_ops: BTreeSet<&'static str> = BTreeSet::new();
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for entry in value.get("results").and_then(|v| v.as_array()).into_iter().flatten() {
        let op = match entry.get("operation").and_then(|v| v.as_str()) {
            Some("read") => "view",
            Some("update") => "edit",
            _ => continue,
        };
        let restrictions = entry.get("restrictions");
        let group_names: Vec<String> = restrictions
            .and_then(|r| r.pointer("/group/results"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|g| g.get("name").and_then(|n| n.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let user_count = restrictions
            .and_then(|r| r.pointer("/user/results"))
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if !group_names.is_empty() || user_count > 0 {
            restricted_ops.insert(op);
            groups.extend(group_names);
        }
    }
    // Canonical operation order regardless of the source's result order.
    let operations: Vec<&'static str> = ["view", "edit"]
        .into_iter()
        .filter(|op| restricted_ops.contains(op))
        .collect();
    RestrictionMeta {
        restricted: !operations.is_empty(),
        operations,
        groups: groups.into_iter().collect(),
    }
}

/// Whether a v2 space-restrictions response reports any restriction in force: a
/// non-empty `results` set. Defensive — an absent or non-array body reads as
/// unrestricted.
fn space_is_restricted(value: &Value) -> bool {
    value
        .get("results")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| !arr.is_empty())
}

/// Build the page's human-facing URL. The v2 response carries the site base and a
/// `webui` permalink in `_links`; the site base matters because a scoped token's
/// configured base is the non-human `api.atlassian.com` host. Falls back to joining
/// the configured base with `webui`, then to the title-based display URL.
fn page_url(page: &Value, base_url: &str, space_key: &str) -> Option<String> {
    let links = page.get("_links");
    let webui = links.and_then(|l| l.get("webui")).and_then(|v| v.as_str());
    if let Some(webui) = webui {
        let site = links
            .and_then(|l| l.get("base"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        return Some(match site {
            Some(site) => join_url(site, webui),
            None => join_url(base_url, webui),
        });
    }
    let title = page.get("title").and_then(|v| v.as_str())?;
    Some(display_url(base_url, space_key, title))
}

/// Extract the next-page cursor from the response's `_links.next` URL. Confluence
/// returns the resume point as a relative URL carrying a `cursor` query parameter;
/// `None` once the link is absent (listing exhausted). The decoded token is stored
/// raw so the next request re-encodes it once rather than double-encoding.
///
/// A `next` link that is not a string, or that carries no cursor, is an error. The
/// list does not end there, and treating it as the end would drop every later page.
fn next_cursor_from_links(value: &Value) -> CliResult<Option<Cursor>> {
    let Some(next) = value.pointer("/_links/next") else {
        return Ok(None);
    };
    let cursor = next
        .as_str()
        .and_then(|link| query_param(link, "cursor"))
        .filter(|token| !token.is_empty());
    cursor
        .map(|token| Some(Cursor(token)))
        .ok_or_else(|| CliError::IngestWiki {
            reason: format!("Confluence listing has a `next` link ({next}) with no cursor, so it cannot be resumed"),
        })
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

// ---------------------------------------------------------------------------
// Storage-format normalization (pure)
// ---------------------------------------------------------------------------
//
// Confluence stores a page as storage-format XHTML: standard tags plus a
// Confluence vocabulary in the `ac:`/`ri:` namespaces (macros, links, page
// references), `<![CDATA[…]]>` code bodies, and undeclared HTML entities. The
// `html5ever`-based `htmd` converter handles the generic XHTML well — GFM tables,
// fenced code with a language from a `language-*` class — but it parses *HTML*, so
// on raw storage it turns CDATA into a bogus comment and is blind to the macro
// vocabulary. Normalization is therefore two passes: first an XML-aware rewrite
// that maps known macros to plain HTML and degrades unknown macros to a visible
// placeholder, then `htmd` over the cleaned HTML.

/// The synthetic element an unrecognized macro is rewritten to. A dedicated
/// [`HtmlToMarkdown`] handler turns it into the visible, unescaped placeholder, so
/// the macro name survives into the body and search rather than being silently
/// dropped.
const PLACEHOLDER_TAG: &str = "macro-placeholder";

/// Macro names rendered as a fenced code block. `noformat` has no language.
const CODE_MACROS: &[&str] = &["code", "noformat"];

/// Normalize a storage-format XHTML body into the Markdown string the shared
/// chunker consumes. `base_url` and `space_key` are the context internal page and
/// Jira links need to build URLs.
pub(crate) fn storage_to_markdown(xhtml: &str, base_url: &str, space_key: &str) -> CliResult<String> {
    let html = rewrite_storage_to_html(xhtml, base_url, space_key)?;
    run_htmd(&html)
}

/// Rewrite storage-format XHTML to clean HTML: the Confluence macro vocabulary is
/// transformed (handlers below) and everything else passes through. A malformed
/// body fails loudly rather than producing a half-converted page; skipping one bad
/// page over a whole-space sync is the runner's concern.
fn rewrite_storage_to_html(xhtml: &str, base_url: &str, space_key: &str) -> CliResult<String> {
    let mut reader = Reader::from_str(xhtml);
    let mut writer = Writer::new(Vec::new());
    rewrite_until(&mut reader, &mut writer, None, base_url, space_key)?;
    String::from_utf8(writer.into_inner()).map_err(|e| CliError::IngestWiki {
        reason: format!("rewritten Confluence storage HTML was not valid UTF-8: {e}"),
    })
}

/// Stream events, transforming the Confluence vocabulary and passing standard
/// XHTML through, until EOF or — when `stop` is set — the matching end tag (which
/// is consumed). Nested same-name wrappers never reach `stop` prematurely because
/// every macro is entered through a handler that consumes its own subtree.
fn rewrite_until(
    reader: &mut Reader<&[u8]>,
    writer: &mut Writer<Vec<u8>>,
    stop: Option<&[u8]>,
    base_url: &str,
    space_key: &str,
) -> CliResult<()> {
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Eof => {
                if stop.is_some() {
                    return Err(malformed("unexpected end of body inside a Confluence element"));
                }
                return Ok(());
            }
            Event::End(e) => {
                if stop == Some(e.name().as_ref()) {
                    return Ok(());
                }
                writer.write_event(Event::End(e)).map_err(xml_err)?;
            }
            Event::Start(e) => handle_element(reader, writer, e, false, base_url, space_key)?,
            Event::Empty(e) => handle_element(reader, writer, e, true, base_url, space_key)?,
            Event::Text(t) => writer.write_event(Event::Text(t)).map_err(xml_err)?,
            Event::CData(c) => {
                // Outside a code body, CDATA is just text; emit it html-escaped so
                // html5ever reads character data rather than markup.
                let raw = String::from_utf8_lossy(&c.into_inner()).into_owned();
                write_raw(writer, &escape_text(&raw));
            }
            // Pass entity/character references (`&nbsp;`, `&amp;`) through verbatim;
            // html5ever resolves the HTML-named ones in the generic pass.
            Event::GeneralRef(r) => writer.write_event(Event::GeneralRef(r)).map_err(xml_err)?,
            // Comments, declarations, PIs, and doctypes carry no page content.
            _ => {}
        }
    }
}

/// Transform one element. Known macros are rewritten; any other `ac:`/`ri:`
/// wrapper is unwrapped (kept content, dropped tag); standard XHTML passes through.
fn handle_element<'i>(
    reader: &mut Reader<&'i [u8]>,
    writer: &mut Writer<Vec<u8>>,
    e: BytesStart<'i>,
    empty: bool,
    base_url: &str,
    space_key: &str,
) -> CliResult<()> {
    let name = e.name().as_ref().to_vec();
    match name.as_slice() {
        b"ac:structured-macro" => {
            let macro_name = attr(&e, b"ac:name").unwrap_or_default();
            if empty {
                // A bodyless structured macro (toc, children, …) carries nothing to
                // convert; name it so the loss stays visible.
                write_placeholder(writer, &macro_name);
            } else if CODE_MACROS.contains(&macro_name.as_str()) {
                let (lang, body) = read_code_macro(reader)?;
                write_code_block(writer, lang.as_deref(), &body);
            } else if let Some(label) = panel_label(&macro_name) {
                write_panel(reader, writer, label, base_url, space_key)?;
            } else if macro_name == "jira" {
                let key = read_named_param(reader, "key")?;
                write_jira(writer, base_url, key.as_deref());
            } else {
                write_placeholder(writer, &macro_name);
                reader.read_to_end(e.name()).map_err(xml_err)?;
            }
        }
        b"ac:link" => {
            if !empty {
                write_link(reader, writer, base_url, space_key)?;
            }
        }
        n if n.starts_with(b"ac:") || n.starts_with(b"ri:") => {
            // Any other Confluence wrapper (ac:image, stray ri:*): drop the tag but
            // keep its inner content so no visible prose is lost.
            if !empty {
                rewrite_until(reader, writer, Some(name.as_slice()), base_url, space_key)?;
            }
        }
        _ => {
            // Standard XHTML: pass through. Children stream on as their own events
            // (a macro nested in a table cell is still transformed) and the matching
            // end tag passes through in the End arm.
            let event = if empty { Event::Empty(e) } else { Event::Start(e) };
            writer.write_event(event).map_err(xml_err)?;
        }
    }
    Ok(())
}

/// Read a `code`/`noformat` macro's subtree, returning its language parameter (when
/// present and non-empty) and its plain-text body. The body is CDATA in practice;
/// text is accepted too for resilience.
fn read_code_macro(reader: &mut Reader<&[u8]>) -> CliResult<(Option<String>, String)> {
    #[derive(PartialEq)]
    enum Cap {
        None,
        Lang,
        Body,
    }
    let mut cap = Cap::None;
    let mut lang: Option<String> = None;
    let mut body = String::new();
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => match e.name().as_ref() {
                b"ac:parameter" => {
                    cap = if attr(&e, b"ac:name").as_deref() == Some("language") {
                        Cap::Lang
                    } else {
                        Cap::None
                    };
                }
                b"ac:plain-text-body" => cap = Cap::Body,
                _ => {}
            },
            Event::End(e) => match e.name().as_ref() {
                b"ac:structured-macro" => break,
                b"ac:parameter" | b"ac:plain-text-body" => cap = Cap::None,
                _ => {}
            },
            Event::Text(t) => match cap {
                Cap::Lang => lang = Some(text_value(&t).trim().to_string()),
                Cap::Body => body.push_str(&text_value(&t)),
                Cap::None => {}
            },
            Event::CData(c) if cap == Cap::Body => {
                body.push_str(&String::from_utf8_lossy(&c.into_inner()));
            }
            // A non-CDATA code body splits entities into their own events.
            Event::GeneralRef(r) if cap == Cap::Body => body.push_str(&general_ref_text(&r)),
            Event::Eof => return Err(malformed("unterminated code macro")),
            _ => {}
        }
    }
    Ok((lang.filter(|l| !l.is_empty()), body))
}

/// Read a structured macro's subtree and return the value of the named
/// `ac:parameter` (e.g. a Jira macro's `key`), if present.
fn read_named_param(reader: &mut Reader<&[u8]>, param: &str) -> CliResult<Option<String>> {
    let mut capturing = false;
    let mut value: Option<String> = None;
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) if e.name().as_ref() == b"ac:parameter" => {
                capturing = attr(&e, b"ac:name").as_deref() == Some(param);
            }
            Event::End(e) => match e.name().as_ref() {
                b"ac:structured-macro" => break,
                b"ac:parameter" => capturing = false,
                _ => {}
            },
            Event::Text(t) if capturing => value = Some(text_value(&t).trim().to_string()),
            Event::CData(c) if capturing => {
                value = Some(String::from_utf8_lossy(&c.into_inner()).trim().to_string());
            }
            Event::Eof => return Err(malformed("unterminated macro")),
            _ => {}
        }
    }
    Ok(value.filter(|v| !v.is_empty()))
}

/// Emit a panel macro as a blockquote led by a bold type label, then transform the
/// `ac:rich-text-body` inner content recursively so a code block or table inside
/// the panel still converts. Parameter children (e.g. a panel title) are skipped.
fn write_panel(
    reader: &mut Reader<&[u8]>,
    writer: &mut Writer<Vec<u8>>,
    label: &str,
    base_url: &str,
    space_key: &str,
) -> CliResult<()> {
    write_raw(writer, "<blockquote><strong>");
    write_raw(writer, &escape_text(label));
    write_raw(writer, ":</strong> ");
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => match e.name().as_ref() {
                b"ac:rich-text-body" => {
                    rewrite_until(reader, writer, Some(b"ac:rich-text-body"), base_url, space_key)?;
                }
                // A parameter or any other child carries no body prose for the quote.
                _ => {
                    reader.read_to_end(e.name()).map_err(xml_err)?;
                }
            },
            Event::End(e) if e.name().as_ref() == b"ac:structured-macro" => break,
            Event::Eof => return Err(malformed("unterminated panel macro")),
            _ => {}
        }
    }
    write_raw(writer, "</blockquote>");
    Ok(())
}

/// Emit an `ac:link` to another page as an `<a>` to a best-effort display URL. The
/// link text is the explicit link body, falling back to the target title; the
/// space is the link's own `ri:space-key` when set, else the run's space.
fn write_link(
    reader: &mut Reader<&[u8]>,
    writer: &mut Writer<Vec<u8>>,
    base_url: &str,
    space_key: &str,
) -> CliResult<()> {
    let mut title: Option<String> = None;
    let mut space_override: Option<String> = None;
    let mut body = String::new();
    let mut capturing = false;
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) | Event::Empty(e) => match e.name().as_ref() {
                b"ri:page" => {
                    title = attr(&e, b"ri:content-title");
                    space_override = attr(&e, b"ri:space-key");
                }
                b"ac:link-body" | b"ac:plain-text-link-body" => capturing = true,
                _ => {}
            },
            Event::End(e) => match e.name().as_ref() {
                b"ac:link" => break,
                b"ac:link-body" | b"ac:plain-text-link-body" => capturing = false,
                _ => {}
            },
            Event::Text(t) if capturing => body.push_str(&text_value(&t)),
            Event::CData(c) if capturing => body.push_str(&String::from_utf8_lossy(&c.into_inner())),
            Event::GeneralRef(r) if capturing => body.push_str(&general_ref_text(&r)),
            Event::Eof => return Err(malformed("unterminated link")),
            _ => {}
        }
    }
    let text = if body.trim().is_empty() {
        title.clone().unwrap_or_default()
    } else {
        body
    };
    match title {
        Some(t) if !t.is_empty() => {
            let space = space_override.unwrap_or_else(|| space_key.to_string());
            let url = display_url(base_url, &space, &t);
            write_raw(
                writer,
                &format!("<a href=\"{}\">{}</a>", escape_attr(&url), escape_text(&text)),
            );
        }
        // No resolvable page reference: keep the visible text rather than drop it.
        _ => write_raw(writer, &escape_text(&text)),
    }
    Ok(())
}

/// Emit a Jira-issue macro as a link to the issue when the wiki base is the classic
/// `{site}.atlassian.net` form (Jira shares the host), else as inline code carrying
/// the key so the reference is never lost.
fn write_jira(writer: &mut Writer<Vec<u8>>, base_url: &str, key: Option<&str>) {
    let Some(key) = key.filter(|k| !k.is_empty()) else {
        return;
    };
    match classic_site(base_url) {
        Some(site) => write_raw(
            writer,
            &format!(
                "<a href=\"https://{}.atlassian.net/browse/{}\">{}</a>",
                site,
                escape_attr(key),
                escape_text(key)
            ),
        ),
        None => write_raw(writer, &format!("<code>{}</code>", escape_text(key))),
    }
}

/// Emit the placeholder element an unrecognized macro degrades to.
fn write_placeholder(writer: &mut Writer<Vec<u8>>, macro_name: &str) {
    let name = if macro_name.is_empty() { "unknown" } else { macro_name };
    write_raw(
        writer,
        &format!("<{PLACEHOLDER_TAG} name=\"{}\"></{PLACEHOLDER_TAG}>", escape_attr(name)),
    );
}

/// Emit a fenced-code-ready `<pre><code>`; the language rides as a `language-*`
/// class so `htmd` carries it onto the fence.
fn write_code_block(writer: &mut Writer<Vec<u8>>, lang: Option<&str>, body: &str) {
    write_raw(writer, "<pre><code");
    if let Some(lang) = lang {
        write_raw(writer, &format!(" class=\"language-{}\"", escape_attr(lang)));
    }
    write_raw(writer, ">");
    write_raw(writer, &escape_text(body));
    write_raw(writer, "</code></pre>");
}

/// Run the generic HTML→Markdown pass, with the placeholder handler that renders an
/// unknown macro as a visible, unescaped blockquote line.
fn run_htmd(html: &str) -> CliResult<String> {
    let converter = HtmlToMarkdown::builder()
        .add_handler(vec![PLACEHOLDER_TAG], |_: &dyn Handlers, el: Element| {
            let name = el
                .attrs
                .iter()
                .find(|a| a.name.local.as_ref() == "name")
                .map(|a| a.value.to_string())
                .unwrap_or_default();
            Some(format!("\n\n> [Confluence macro: {name}]\n\n").into())
        })
        .build();
    converter.convert(html).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to convert Confluence storage to Markdown: {e}"),
    })
}

/// The human label for a panel macro, or `None` when the macro is not a panel.
fn panel_label(macro_name: &str) -> Option<&'static str> {
    match macro_name {
        "info" => Some("Info"),
        "note" => Some("Note"),
        "warning" => Some("Warning"),
        "tip" => Some("Tip"),
        "panel" => Some("Panel"),
        _ => None,
    }
}

/// The `{site}` of a classic `https://{site}.atlassian.net/wiki…` base, or `None`
/// for a scoped base (`api.atlassian.com`) where the Jira host is not derivable.
fn classic_site(base_url: &str) -> Option<String> {
    let after = base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))?;
    let host = after.split('/').next()?;
    let site = host.strip_suffix(".atlassian.net")?;
    if site.is_empty() || site.contains('.') {
        return None;
    }
    Some(site.to_string())
}

/// Build a best-effort Confluence display URL for a page referenced by title.
/// Title-based (the `/display/` permalink), so it resolves the current page but
/// would break on a later rename — a connector-context cost the macro form imposes.
fn display_url(base_url: &str, space: &str, title: &str) -> String {
    format!(
        "{}/display/{}/{}",
        base_url.trim_end_matches('/'),
        encode_path_segment(space),
        encode_path_segment(title)
    )
}

/// Encode a string for a Confluence `/display/` path segment: spaces become `+`
/// and other non-unreserved bytes are percent-encoded.
fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == ' ' {
            out.push('+');
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Decode a text event's character data. Entity references arrive as their own
/// [`Event::GeneralRef`] events (see [`general_ref_text`]), so a text event never
/// carries an entity to expand here.
fn text_value(t: &BytesText) -> String {
    t.decode()
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| String::from_utf8_lossy(t.as_ref()).into_owned())
}

/// Resolve a general/character reference event to its text: a numeric reference to
/// its character, a predefined entity to its character, and any other named entity
/// (e.g. `&nbsp;`) to a sensible literal so nothing is lost.
fn general_ref_text(r: &BytesRef) -> String {
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        return ch.to_string();
    }
    let name = r.decode().map(|c| c.into_owned()).unwrap_or_default();
    match name.as_str() {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        "nbsp" => "\u{00A0}".to_string(),
        other => format!("&{other};"),
    }
}

/// Read one attribute's value off a start tag by its full (namespaced) key, e.g.
/// `ac:name` or `ri:content-title`. Falls back to the raw bytes when value
/// normalization hits an undeclared entity rather than dropping the attribute.
fn attr(e: &BytesStart, key: &[u8]) -> Option<String> {
    e.attributes().with_checks(false).flatten().find_map(|a| {
        if a.key.as_ref() != key {
            return None;
        }
        let value = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map(|v| v.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(&a.value).into_owned());
        Some(value)
    })
}

/// Append raw bytes to the rewrite buffer (already-formed HTML fragments).
fn write_raw(writer: &mut Writer<Vec<u8>>, html: &str) {
    writer.get_mut().extend_from_slice(html.as_bytes());
}

/// Escape text content for HTML so the generic pass reads it as character data.
fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Escape an attribute value (text escapes plus the double quote).
fn escape_attr(s: &str) -> String {
    escape_text(s).replace('"', "&quot;")
}

/// A parse/serialize failure in the storage rewrite.
fn xml_err<E: std::fmt::Display>(e: E) -> CliError {
    CliError::IngestWiki {
        reason: format!("failed to parse Confluence storage format: {e}"),
    }
}

/// A structurally-malformed storage body (e.g. an unterminated macro).
fn malformed(detail: &str) -> CliError {
    CliError::IngestWiki {
        reason: format!("malformed Confluence storage format: {detail}"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    /// An in-memory [`ConfluenceApi`]: returns queued results in order and records
    /// every request's `(path, query)` for assertions. Cloning shares the state,
    /// so a test keeps one handle after moving another into the connector. A
    /// queued `Err` models a transport-level failure (status + reason), which the
    /// success-only [`FakeConfluenceApi::new`] never produces.
    #[derive(Clone)]
    struct FakeConfluenceApi {
        responses: Arc<Mutex<VecDeque<Result<Value, ConfluenceHttpError>>>>,
        captured: Arc<Mutex<Vec<CapturedRequest>>>,
    }

    /// One request's `(path, query)`, with the query as name and value pairs.
    type CapturedRequest = (String, Vec<(String, String)>);

    impl FakeConfluenceApi {
        fn new(responses: Vec<Value>) -> Self {
            Self::from_results(responses.into_iter().map(Ok).collect())
        }

        fn from_results(results: Vec<Result<Value, ConfluenceHttpError>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(results.into())),
                captured: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn captured(&self) -> Vec<CapturedRequest> {
            self.captured.lock().unwrap().clone()
        }
    }

    /// A queued transport-level failure carrying an HTTP status.
    fn http_err(status: u16) -> Result<Value, ConfluenceHttpError> {
        Err(ConfluenceHttpError {
            status: Some(status),
            reason: format!("HTTP {status}"),
        })
    }

    #[async_trait]
    impl ConfluenceApi for FakeConfluenceApi {
        async fn get(&self, path: &str, query: Vec<(String, String)>) -> Result<Value, ConfluenceHttpError> {
            self.captured.lock().unwrap().push((path.to_string(), query));
            self.responses.lock().unwrap().pop_front().unwrap_or_else(|| {
                Err(ConfluenceHttpError {
                    status: None,
                    reason: "fake API has no response queued".to_string(),
                })
            })
        }
    }

    fn connector(responses: Vec<Value>) -> (ConfluenceConnector<FakeConfluenceApi>, FakeConfluenceApi) {
        connector_from(FakeConfluenceApi::new(responses))
    }

    fn connector_from(api: FakeConfluenceApi) -> (ConfluenceConnector<FakeConfluenceApi>, FakeConfluenceApi) {
        let connector = ConfluenceConnector {
            api: api.clone(),
            base_url: "https://acme.atlassian.net/wiki".to_string(),
            source_collection: "ENG".to_string(),
            // Zero backoff so retry tests do not actually sleep.
            retry: RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::ZERO,
            },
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
                "/api/v2/spaces/7/pages"
            ),
            "https://api.atlassian.com/ex/confluence/abc-123/wiki/api/v2/spaces/7/pages"
        );
        // A trailing slash on the base does not double up.
        assert_eq!(
            join_url("https://acme.atlassian.net/wiki/", "/api/v2/pages/42"),
            "https://acme.atlassian.net/wiki/api/v2/pages/42"
        );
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
            "errors": [{"status": 400, "title": "Invalid cursor"}]
        })]);

        let err = connector.list_space_pages(None).await.unwrap_err().to_string();
        assert!(err.contains("400"), "got: {err}");
        assert!(err.contains("Invalid cursor"), "got: {err}");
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
    fn transient_statuses_are_5xx_429_and_transport() {
        assert!(is_transient(None), "a transport failure is retryable");
        assert!(is_transient(Some(429)), "rate-limit is retryable");
        assert!(is_transient(Some(500)));
        assert!(is_transient(Some(503)));
        assert!(!is_transient(Some(404)), "a 404 is not retryable");
        assert!(!is_transient(Some(401)));
        assert!(!is_transient(Some(200)));
    }

    #[test]
    fn permission_statuses_are_401_403_404() {
        assert!(is_permission(Some(401)));
        assert!(is_permission(Some(403)));
        assert!(is_permission(Some(404)));
        assert!(!is_permission(Some(500)));
        assert!(!is_permission(Some(429)));
        assert!(!is_permission(None));
    }

    #[tokio::test]
    async fn get_with_retry_recovers_from_a_transient_blip() {
        // Two 503s then a success: within the 3-attempt budget, so the call wins.
        let api = FakeConfluenceApi::from_results(vec![http_err(503), http_err(503), Ok(json!({"id": "1"}))]);
        let (connector, api) = connector_from(api);

        let value = connector.fetch_page_raw("1").await.unwrap();
        assert_eq!(value["id"], json!("1"));
        // Three round trips: the page path was requested each attempt.
        assert_eq!(api.captured().len(), 3);
    }

    #[tokio::test]
    async fn get_with_retry_gives_up_after_the_attempt_budget() {
        // Three 500s exhausts the 3-attempt budget; the last error surfaces.
        let api = FakeConfluenceApi::from_results(vec![http_err(500), http_err(500), http_err(500)]);
        let (connector, api) = connector_from(api);

        let err = connector.fetch_page_raw("1").await.unwrap_err();
        assert!(matches!(err, CliError::IngestWiki { .. }), "got: {err}");
        assert_eq!(api.captured().len(), 3, "must stop at the attempt budget");
    }

    #[tokio::test]
    async fn body_fetch_permission_error_is_inaccessible_not_retried() {
        // A 403 is deterministic: classified as inaccessible and never retried.
        let api = FakeConfluenceApi::from_results(vec![http_err(403)]);
        let (connector, api) = connector_from(api);

        let err = connector.fetch_page_raw("77").await.unwrap_err();
        match err {
            CliError::IngestWikiInaccessible { page_id, .. } => assert_eq!(page_id, "77"),
            other => panic!("expected inaccessible, got: {other}"),
        }
        assert_eq!(api.captured().len(), 1, "a permission error must not retry");
    }

    #[tokio::test]
    async fn body_fetch_error_envelope_404_is_inaccessible() {
        // A 200 carrying a 404 error envelope classifies the same as a transport 404.
        let (connector, _) = connector(vec![json!({"errors": [{"status": 404, "title": "Not Found"}]})]);

        let err = connector.fetch_page_raw("88").await.unwrap_err();
        assert!(
            matches!(err, CliError::IngestWikiInaccessible { ref page_id, .. } if page_id == "88"),
            "got: {err}"
        );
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
    fn list_params_carry_limit_status_depth_and_cursor() {
        let params = list_pages_params(Some("cur-2"));
        assert!(params.contains(&("limit".to_string(), LIST_LIMIT.to_string())));
        // The endpoint's default also returns archived pages, which the listing must not.
        assert!(params.contains(&("status".to_string(), "current".to_string())));
        assert!(params.contains(&("depth".to_string(), "all".to_string())));
        assert!(params.contains(&("cursor".to_string(), "cur-2".to_string())));

        // No cursor on the first request.
        let first = list_pages_params(None);
        assert!(!first.iter().any(|(k, _)| k == "cursor"));
    }

    /// One entry of a v2 space page listing.
    fn listed_page(id: &str, title: &str, version: u64, created_at: &str) -> Value {
        json!({
            "id": id,
            "status": "current",
            "title": title,
            "spaceId": "777",
            "version": {"number": version, "createdAt": created_at},
        })
    }

    /// The v2 space lookup answer for `ENG`.
    fn space_lookup() -> Value {
        json!({"results": [{"id": "777", "key": "ENG", "name": "Engineering"}]})
    }

    /// Lists the whole space, as the runner does, and returns the page IDs.
    async fn list_all_ids(connector: &ConfluenceConnector<FakeConfluenceApi>) -> CliResult<Vec<PageSummary>> {
        crate::connectors::runner::list_all_summaries(connector).await
    }

    #[tokio::test]
    async fn list_space_pages_walks_every_page_via_cursor() {
        let (connector, api) = connector(vec![
            space_lookup(),
            json!({
                "results": [
                    listed_page("101", "Apple", 3, "2026-01-01T00:00:00.000Z"),
                    listed_page("102", "Banana", 5, "2026-01-02T00:00:00.000Z"),
                ],
                "_links": {"next": "/wiki/api/v2/spaces/777/pages?cursor=page-2&limit=250"},
            }),
            json!({
                "results": [listed_page("103", "Cherry", 1, "2026-01-03T00:00:00.000Z")],
                "_links": {},
            }),
        ]);

        let summaries = list_all_ids(&connector).await.unwrap();
        let seen: Vec<&str> = summaries.iter().map(|s| s.source_page_id.as_str()).collect();
        assert_eq!(seen, ["101", "102", "103"]);
        // Listing metadata rides through for the runner's staleness decisions.
        assert_eq!(summaries[0].title.as_deref(), Some("Apple"));
        assert_eq!(summaries[0].revision_id.as_deref(), Some("3"));
        assert_eq!(summaries[0].updated_at.as_deref(), Some("2026-01-01T00:00:00.000Z"));

        // The space is looked up by key once, then listed by ID. The second request replays the cursor parsed from
        // `_links.next` and still names the space.
        let captured = api.captured();
        assert_eq!(captured.len(), 3, "one lookup and two pages");
        let (path, lookup) = &captured[0];
        assert_eq!(path, "/api/v2/spaces");
        assert!(lookup.contains(&("keys".to_string(), "ENG".to_string())));
        let (path, first) = &captured[1];
        assert_eq!(path, "/api/v2/spaces/777/pages");
        assert!(first.contains(&("status".to_string(), "current".to_string())));
        assert!(!first.iter().any(|(k, _)| k == "cursor"));
        let (path, second) = &captured[2];
        assert_eq!(path, "/api/v2/spaces/777/pages");
        assert!(second.contains(&("cursor".to_string(), "page-2".to_string())));
    }

    #[tokio::test]
    async fn an_empty_space_whose_listing_ends_cleanly_is_a_valid_empty_listing() {
        let (connector, _) = connector(vec![space_lookup(), json!({"results": [], "_links": {}})]);
        assert!(list_all_ids(&connector).await.unwrap().is_empty());
        // The end marker is the missing link, so a response with no `_links` at all ends it too.
        let (connector, _) = connector_from(FakeConfluenceApi::new(vec![space_lookup(), json!({"results": []})]));
        assert!(list_all_ids(&connector).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_next_link_without_a_cursor_or_a_missing_results_list_is_an_error() {
        for bad in [
            json!({"results": [], "_links": {"next": "/wiki/api/v2/spaces/777/pages?limit=250"}}),
            json!({"results": [], "_links": {"next": "/wiki/api/v2/spaces/777/pages?cursor=&limit=250"}}),
            json!({"results": [], "_links": {"next": 7}}),
            json!({"_links": {}}),
            json!({"results": {"0": {"id": "1"}}, "_links": {}}),
        ] {
            let (connector, _) = connector(vec![space_lookup(), bad.clone()]);
            assert!(list_all_ids(&connector).await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_space_the_lookup_cannot_find_or_cannot_pin_down_fails_the_run() {
        let (none, _) = connector(vec![json!({"results": []})]);
        let error = list_all_ids(&none).await.unwrap_err().to_string();
        assert!(
            error.contains("not found") && error.contains("read:space:confluence"),
            "{error}"
        );

        let two = json!({"results": [{"id": "1", "key": "ENG"}, {"id": "2", "key": "ENG"}]});
        let (ambiguous, _) = connector(vec![two]);
        assert!(list_all_ids(&ambiguous).await.is_err());

        // A near-miss of the key is not the space.
        let (near, _) = connector(vec![json!({"results": [{"id": "1", "key": "ENGINEERING"}]})]);
        assert!(list_all_ids(&near).await.is_err());
        let (bare, _) = connector(vec![json!({})]);
        assert!(list_all_ids(&bare).await.is_err());
    }

    #[test]
    fn a_listed_page_reports_its_markers_and_needs_an_id() {
        let summary = space_page_to_summary(&listed_page("55", "Page", 9, "2026-02-02T00:00:00.000Z")).unwrap();
        assert_eq!(summary.source_page_id, "55");
        assert_eq!(summary.title.as_deref(), Some("Page"));
        assert_eq!(summary.revision_id.as_deref(), Some("9"));
        assert_eq!(summary.updated_at.as_deref(), Some("2026-02-02T00:00:00.000Z"));

        assert!(space_page_to_summary(&json!({"title": "No id"})).is_err());
    }

    #[test]
    fn next_cursor_extracted_from_links_else_none() {
        let with_next = json!({"_links": {"next": "/wiki/api/v2/spaces/1/pages?limit=250&cursor=abc123"}});
        assert_eq!(
            next_cursor_from_links(&with_next).unwrap(),
            Some(Cursor("abc123".to_string()))
        );

        // Exhausted listing: no `next` link.
        let exhausted = json!({"_links": {}});
        assert_eq!(next_cursor_from_links(&exhausted).unwrap(), None);
    }

    #[test]
    fn cursor_is_percent_decoded_so_it_round_trips() {
        // A cursor carrying reserved characters comes back percent-encoded in the
        // URL; decoding it keeps the next request from double-encoding.
        let links = json!({"_links": {"next": "/wiki/api/v2/spaces/1/pages?cursor=a%2Bb%2Fc%3D&limit=250"}});
        assert_eq!(
            next_cursor_from_links(&links).unwrap(),
            Some(Cursor("a+b/c=".to_string()))
        );
    }

    #[test]
    fn a_listing_cursor_names_its_space_and_survives_a_pipe_in_the_token() {
        let cursor = join_space_cursor("777", "tok|with|pipes");
        assert_eq!(
            split_space_cursor(&cursor).unwrap(),
            ("777".to_string(), Some("tok|with|pipes".to_string()))
        );
        assert!(split_space_cursor(&Cursor("no-space".to_string())).is_err());
        assert!(split_space_cursor(&Cursor("777|".to_string())).is_err());
    }

    // ── page → SourceDocument mapping ───────────────────────────────

    /// A v2 page-fetch response. `spaceId`/`parentId` are numeric like the live
    /// API; `id_string` coerces them. A `None` parent omits the field (a root page).
    fn page_response(id: &str, title: &str, parent_id: Option<u64>, body: &str) -> Value {
        let mut page = json!({
            "id": id,
            "title": title,
            "spaceId": 789,
            "version": {"number": 4, "createdAt": "2026-03-03T10:00:00.000Z"},
            "body": {"storage": {"value": body}},
            "_links": {
                "base": "https://acme.atlassian.net/wiki",
                "webui": format!("/spaces/ENG/pages/{id}/{title}"),
            },
        });
        if let Some(pid) = parent_id {
            page["parentId"] = json!(pid);
        }
        page
    }

    /// A v2 ancestors response: ids only, root-to-parent order.
    fn ancestors_response(ids: &[u64]) -> Value {
        json!({"results": ids.iter().map(|id| json!({"id": id, "type": "page"})).collect::<Vec<_>>()})
    }

    /// A v1 restriction response carrying no restrictions (the unrestricted page).
    fn no_restrictions() -> Value {
        json!({"results": []})
    }

    /// A v1 restriction response restricting `operation` (`read`/`update`) to the
    /// given groups plus one user (to prove the user is counted but never stored).
    fn group_restriction(operation: &str, groups: &[&str]) -> Value {
        json!({
            "results": [{
                "operation": operation,
                "restrictions": {
                    "user": {"results": [{"accountId": "557058:abc", "displayName": "Ada"}]},
                    "group": {"results": groups.iter().map(|g| json!({"name": g})).collect::<Vec<_>>()},
                },
            }],
        })
    }

    fn canonical_ids(doc: &SourceDocument) -> Vec<String> {
        doc.sections
            .iter()
            .flat_map(|s| s.chunks.iter().map(|c| c.canonical_id.clone()))
            .collect()
    }

    #[tokio::test]
    async fn fetch_page_normalizes_into_source_document() {
        let (connector, _) = connector(vec![
            page_response("101", "Setup", Some(456), "<h1>Setup</h1><p>Install the agent.</p>"),
            ancestors_response(&[12, 456]),
            no_restrictions(),
        ]);

        let doc = connector.fetch_page("101").await.unwrap();

        assert_eq!(doc.source_system, "confluence");
        assert_eq!(doc.source_collection, "ENG");
        assert_eq!(doc.source_page_id.as_deref(), Some("101"));
        assert_eq!(doc.title.as_deref(), Some("Setup"));
        // The human URL is built from the response site base + webui permalink.
        assert_eq!(
            doc.source_url.as_deref(),
            Some("https://acme.atlassian.net/wiki/spaces/ENG/pages/101/Setup")
        );
        assert_eq!(doc.updated_at.as_deref(), Some("2026-03-03T10:00:00.000Z"));
        assert_eq!(doc.revision_id.as_deref(), Some("4"));
        // Hierarchy and space ride as metadata, never identity.
        assert_eq!(doc.frontmatter["frontmatter.space_id"], json!("789"));
        assert_eq!(doc.frontmatter["frontmatter.parent_id"], json!("456"));
        assert_eq!(doc.frontmatter["frontmatter.ancestor_ids"], json!(["12", "456"]));
        // Identity is the content-id page form.
        for id in canonical_ids(&doc) {
            assert!(id.starts_with("ingest:doc:confluence:101:"), "unexpected id: {id}");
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
    async fn fetch_page_targets_v2_page_then_ancestors() {
        let (connector, api) = connector(vec![
            page_response("101", "Setup", Some(456), "<p>Body.</p>"),
            ancestors_response(&[456]),
            no_restrictions(),
        ]);

        connector.fetch_page("101").await.unwrap();

        let captured = api.captured();
        assert_eq!(captured[0].0, "/api/v2/pages/101");
        assert!(
            captured[0]
                .1
                .contains(&("body-format".to_string(), "storage".to_string()))
        );
        assert_eq!(captured[1].0, "/api/v2/pages/101/ancestors");
        // The one extra v1 call per page captures direct restrictions.
        assert_eq!(captured[2].0, "/rest/api/content/101/restriction");
    }

    #[tokio::test]
    async fn fetch_page_normalizes_storage_macros_in_body() {
        let body = "<ac:structured-macro ac:name=\"code\">\
            <ac:parameter ac:name=\"language\">rust</ac:parameter>\
            <ac:plain-text-body><![CDATA[fn main() {}]]></ac:plain-text-body>\
            </ac:structured-macro>";
        let (connector, _) = connector(vec![
            page_response("101", "Setup", None, body),
            ancestors_response(&[]),
            no_restrictions(),
        ]);

        let doc = connector.fetch_page("101").await.unwrap();
        let rendered: String = doc
            .sections
            .iter()
            .flat_map(|s| s.chunks.iter().map(|c| c.body.clone()))
            .collect();
        assert!(rendered.contains("```rust"), "code macro not fenced: {rendered}");
        assert!(rendered.contains("fn main()"), "code body lost: {rendered}");
    }

    #[tokio::test]
    async fn root_page_omits_parent_and_ancestor_metadata() {
        let (connector, _) = connector(vec![
            page_response("101", "Home", None, "<p>Top of the space.</p>"),
            ancestors_response(&[]),
            no_restrictions(),
        ]);

        let doc = connector.fetch_page("101").await.unwrap();
        assert!(!doc.frontmatter.contains_key("frontmatter.parent_id"));
        assert!(!doc.frontmatter.contains_key("frontmatter.ancestor_ids"));
        // The space id is always present.
        assert_eq!(doc.frontmatter["frontmatter.space_id"], json!("789"));
    }

    #[tokio::test]
    async fn repeat_fetch_yields_identical_canonical_ids() {
        let (connector, _) = connector(vec![
            page_response("101", "Setup", Some(456), "<h1>Setup</h1><p>Install.</p>"),
            ancestors_response(&[456]),
            no_restrictions(),
            page_response("101", "Setup", Some(456), "<h1>Setup</h1><p>Install.</p>"),
            ancestors_response(&[456]),
            no_restrictions(),
        ]);

        let first = connector.fetch_page("101").await.unwrap();
        let second = connector.fetch_page("101").await.unwrap();
        assert_eq!(canonical_ids(&first), canonical_ids(&second));
    }

    #[tokio::test]
    async fn list_pages_lists_the_whole_space_through_the_v2_page_listing() {
        let (connector, api) = connector(vec![
            space_lookup(),
            json!({
                "results": [listed_page("101", "Apple", 3, "2026-01-01T00:00:00.000Z")],
                "_links": {},
            }),
        ]);

        let listing = connector.list_pages(None).await.unwrap();
        assert_eq!(listing.pages.len(), 1);
        assert_eq!(listing.pages[0].source_page_id, "101");
        assert!(listing.next_cursor.is_none(), "no `next` link ends the list");
        let captured = api.captured();
        assert_eq!(captured[1].0, "/api/v2/spaces/777/pages");
        assert!(
            !captured.iter().any(|(path, _)| path.contains("/rest/api/search")),
            "the listing no longer reads the search index"
        );
    }

    // ── restriction capture ─────────────────────────────────────────

    #[test]
    fn parse_restrictions_captures_groups_and_operation_not_users() {
        let value = group_restriction("read", &["confluence-users", "eng-leads"]);
        let meta = parse_restrictions(&value);
        assert!(meta.restricted);
        assert_eq!(meta.operations, ["view"]);
        // Groups are sorted/deduped; the restricting user is counted but never stored.
        assert_eq!(meta.groups, ["confluence-users", "eng-leads"]);
    }

    #[test]
    fn parse_restrictions_maps_update_to_edit() {
        let meta = parse_restrictions(&group_restriction("update", &["admins"]));
        assert_eq!(meta.operations, ["edit"]);
    }

    #[test]
    fn parse_restrictions_user_only_is_restricted_with_no_groups() {
        // A read restriction naming only a user (no group) is still a restriction;
        // the flag and operation are set, and no group name is invented.
        let value = json!({
            "results": [{
                "operation": "read",
                "restrictions": {"user": {"results": [{"accountId": "x"}]}, "group": {"results": []}},
            }],
        });
        let meta = parse_restrictions(&value);
        assert!(meta.restricted);
        assert_eq!(meta.operations, ["view"]);
        assert!(meta.groups.is_empty());
    }

    #[test]
    fn parse_restrictions_empty_is_unrestricted() {
        assert_eq!(parse_restrictions(&no_restrictions()), RestrictionMeta::default());
        // An operation entry with empty user and group sets restricts nothing.
        let empty_sets = json!({
            "results": [{"operation": "read", "restrictions": {"user": {"results": []}, "group": {"results": []}}}],
        });
        assert!(!parse_restrictions(&empty_sets).restricted);
    }

    #[tokio::test]
    async fn fetch_page_writes_restriction_metadata_when_restricted() {
        let (connector, _) = connector(vec![
            page_response("101", "Secret", None, "<p>Confidential.</p>"),
            ancestors_response(&[]),
            group_restriction("read", &["eng-leads"]),
        ]);

        let doc = connector.fetch_page("101").await.unwrap();
        assert_eq!(doc.frontmatter["frontmatter.restricted"], json!(true));
        assert_eq!(doc.frontmatter["frontmatter.restriction_operations"], json!(["view"]));
        assert_eq!(doc.frontmatter["frontmatter.restriction_groups"], json!(["eng-leads"]));
    }

    #[tokio::test]
    async fn fetch_page_omits_restriction_metadata_when_unrestricted() {
        let (connector, _) = connector(vec![
            page_response("101", "Open", None, "<p>Public.</p>"),
            ancestors_response(&[]),
            no_restrictions(),
        ]);

        let doc = connector.fetch_page("101").await.unwrap();
        assert!(!doc.frontmatter.contains_key("frontmatter.restricted"));
        assert!(!doc.frontmatter.contains_key("frontmatter.restriction_operations"));
        assert!(!doc.frontmatter.contains_key("frontmatter.restriction_groups"));
    }

    #[tokio::test]
    async fn restriction_read_is_best_effort_on_permission_error() {
        // The body fetched fine; a 403 reading restrictions yields no metadata
        // rather than failing the page.
        let api = FakeConfluenceApi::from_results(vec![
            Ok(page_response("101", "Open", None, "<p>Body.</p>")),
            Ok(ancestors_response(&[])),
            http_err(403),
        ]);
        let (connector, _) = connector_from(api);

        let doc = connector.fetch_page("101").await.unwrap();
        assert!(!doc.frontmatter.contains_key("frontmatter.restricted"));
    }

    #[tokio::test]
    async fn space_restriction_status_reads_or_reports_unavailable() {
        // A space-admin token reads the restrictions.
        let (connector, _) = connector(vec![json!({"results": [{"operation": "read"}]})]);
        assert_eq!(
            connector.fetch_space_restriction_status("789").await,
            SpaceRestrictionStatus::Available { restricted: true }
        );

        // A non-admin token is denied; the run records it as unavailable, not fatal.
        let api = FakeConfluenceApi::from_results(vec![http_err(401)]);
        let (connector, _) = connector_from(api);
        assert_eq!(
            connector.fetch_space_restriction_status("789").await,
            SpaceRestrictionStatus::NotAvailable
        );
    }

    // ── storage-format normalization ────────────────────────────────

    /// A classic wiki base; Jira shares its host, so Jira macros link to it.
    const BASE: &str = "https://acme.atlassian.net/wiki";

    /// Normalize against the classic base and the `ENG` space.
    fn md(xhtml: &str) -> String {
        storage_to_markdown(xhtml, BASE, "ENG").unwrap()
    }

    #[test]
    fn code_macro_becomes_a_language_fence() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="code">"#,
            r#"<ac:parameter ac:name="language">python</ac:parameter>"#,
            r#"<ac:plain-text-body><![CDATA[print("hi")]]></ac:plain-text-body>"#,
            "</ac:structured-macro>"
        ));
        assert!(out.contains("```python"), "no language fence: {out}");
        assert!(out.contains(r#"print("hi")"#), "lost code body: {out}");
    }

    #[test]
    fn noformat_macro_becomes_a_plain_fence() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="noformat">"#,
            r#"<ac:plain-text-body><![CDATA[just text]]></ac:plain-text-body>"#,
            "</ac:structured-macro>"
        ));
        assert!(out.contains("```"), "no fence: {out}");
        assert!(out.contains("just text"), "lost body: {out}");
        assert!(!out.contains("language-"), "unexpected language class: {out}");
    }

    #[test]
    fn cdata_code_body_survives_with_special_chars() {
        // The CDATA carries markup-looking text; it must round-trip verbatim, proving
        // CDATA is neither dropped nor re-interpreted as HTML.
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="code">"#,
            r#"<ac:parameter ac:name="language">html</ac:parameter>"#,
            r#"<ac:plain-text-body><![CDATA[<div>&amp;</div>]]></ac:plain-text-body>"#,
            "</ac:structured-macro>"
        ));
        assert!(out.contains("<div>&amp;</div>"), "CDATA body corrupted: {out}");
    }

    #[test]
    fn panel_becomes_a_labeled_blockquote() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="warning">"#,
            r#"<ac:rich-text-body><p>Back up first.</p></ac:rich-text-body>"#,
            "</ac:structured-macro>"
        ));
        assert!(out.contains("**Warning:**"), "missing panel label: {out}");
        assert!(out.contains("Back up first."), "lost panel body: {out}");
        assert!(out.trim_start().starts_with('>'), "not a blockquote: {out}");
    }

    #[test]
    fn code_nested_in_a_panel_still_fences() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="info"><ac:rich-text-body>"#,
            r#"<ac:structured-macro ac:name="code">"#,
            r#"<ac:parameter ac:name="language">rust</ac:parameter>"#,
            r#"<ac:plain-text-body><![CDATA[let x = 1;]]></ac:plain-text-body>"#,
            "</ac:structured-macro>",
            "</ac:rich-text-body></ac:structured-macro>"
        ));
        assert!(out.contains("**Info:**"), "missing panel label: {out}");
        assert!(out.contains("```rust"), "nested fence lost its language: {out}");
        assert!(out.contains("let x = 1;"), "nested code body lost: {out}");
    }

    #[test]
    fn internal_page_link_becomes_a_display_url() {
        let out = md(concat!(
            r#"<ac:link><ri:page ri:content-title="Setup Guide" />"#,
            r#"<ac:plain-text-link-body><![CDATA[See here]]></ac:plain-text-link-body></ac:link>"#
        ));
        assert!(
            out.contains("[See here](https://acme.atlassian.net/wiki/display/ENG/Setup+Guide)"),
            "unexpected link: {out}"
        );
    }

    #[test]
    fn link_space_key_overrides_the_run_space() {
        let out = md(concat!(
            r#"<ac:link><ri:page ri:space-key="OTHER" ri:content-title="Other Page" />"#,
            r#"<ac:link-body>elsewhere</ac:link-body></ac:link>"#
        ));
        assert!(
            out.contains("display/OTHER/Other+Page"),
            "space override ignored: {out}"
        );
        assert!(out.contains("[elsewhere]("), "lost link text: {out}");
    }

    #[test]
    fn link_without_a_body_falls_back_to_the_title() {
        let out = md(r#"<ac:link><ri:page ri:content-title="Just Title" /></ac:link>"#);
        assert!(
            out.contains("[Just Title](https://acme.atlassian.net/wiki/display/ENG/Just+Title)"),
            "title fallback missing: {out}"
        );
    }

    #[test]
    fn jira_macro_links_on_a_classic_base() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="jira">"#,
            r#"<ac:parameter ac:name="key">PROJ-123</ac:parameter></ac:structured-macro>"#
        ));
        assert!(
            out.contains("[PROJ-123](https://acme.atlassian.net/browse/PROJ-123)"),
            "jira issue did not link: {out}"
        );
    }

    #[test]
    fn jira_macro_degrades_to_code_on_a_scoped_base() {
        // A scoped base hides the site, so the Jira host is not derivable; the key is
        // kept as inline code rather than guessed at.
        let scoped = "https://api.atlassian.com/ex/confluence/abc-123/wiki";
        let out = storage_to_markdown(
            concat!(
                r#"<ac:structured-macro ac:name="jira">"#,
                r#"<ac:parameter ac:name="key">PROJ-9</ac:parameter></ac:structured-macro>"#
            ),
            scoped,
            "ENG",
        )
        .unwrap();
        assert!(out.contains("`PROJ-9`"), "key not preserved as code: {out}");
        assert!(!out.contains("browse"), "guessed a Jira URL: {out}");
    }

    #[test]
    fn unknown_macro_becomes_a_named_placeholder() {
        let out = md(concat!(
            r#"<ac:structured-macro ac:name="chart">"#,
            r#"<ac:parameter ac:name="type">pie</ac:parameter></ac:structured-macro>"#
        ));
        assert!(
            out.contains("> [Confluence macro: chart]"),
            "missing/garbled placeholder: {out}"
        );
    }

    #[test]
    fn table_becomes_a_gfm_table() {
        let out = md(concat!(
            "<table><tbody>",
            "<tr><th>Name</th><th>Role</th></tr>",
            "<tr><td>Ada</td><td>Eng</td></tr>",
            "</tbody></table>"
        ));
        // htmd pads cells for alignment, so match on content rather than spacing.
        assert!(out.contains("| Name") && out.contains("| Role"), "no header row: {out}");
        assert!(out.contains("---"), "no separator row: {out}");
        assert!(out.contains("| Ada") && out.contains("| Eng"), "no data row: {out}");
    }

    #[test]
    fn entities_survive_the_rewrite() {
        let out = md("<p>Tom &amp; Jerry&nbsp;run</p>");
        assert!(out.contains("Tom & Jerry"), "entity lost: {out:?}");
        assert!(out.contains("run"), "text after nbsp lost: {out:?}");
    }

    #[test]
    fn malformed_storage_fails_loudly() {
        // Mismatched end tag: a genuine structural error, not a recoverable one.
        let err = storage_to_markdown("<p><strong>hi</p>", BASE, "ENG").unwrap_err();
        assert!(
            err.to_string().contains("Confluence storage format"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn normalization_is_byte_stable() {
        // A mixed document must convert identically on a later run so the content
        // hash and canonical IDs the chunker derives stay deterministic.
        let doc = concat!(
            "<h2>Setup</h2><p>Intro &amp; notes.</p>",
            r#"<ac:structured-macro ac:name="info"><ac:rich-text-body><p>Heads up.</p></ac:rich-text-body></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="code"><ac:parameter ac:name="language">bash</ac:parameter><ac:plain-text-body><![CDATA[ls -la]]></ac:plain-text-body></ac:structured-macro>"#,
            "<table><tbody><tr><th>A</th></tr><tr><td>1</td></tr></tbody></table>",
            r#"<ac:structured-macro ac:name="chart"></ac:structured-macro>"#
        );
        let first = md(doc);
        let second = md(doc);
        assert_eq!(first, second);
    }

    // ── end-to-end ingestion flow against a test space ──────────────

    /// One full run's worth of fake responses for a three-page test space: the CQL
    /// listing, then per-page `(page, ancestors, restrictions)` triples in listing
    /// order. Page 101 is open, 102 is group-restricted, and 103's body 403s (it is
    /// listed but no longer readable), so only its single error response is queued —
    /// the resilient fetch never reaches its ancestors or restrictions.
    fn test_space_responses() -> Vec<Result<Value, ConfluenceHttpError>> {
        vec![
            Ok(space_lookup()),
            Ok(json!({
                "results": [
                    listed_page("101", "Setup", 1, "2026-01-01T00:00:00.000Z"),
                    listed_page("102", "Secret", 1, "2026-01-02T00:00:00.000Z"),
                    listed_page("103", "Gone", 1, "2026-01-03T00:00:00.000Z"),
                ],
                "_links": {},
            })),
            Ok(page_response("101", "Setup", None, "<p>Install the agent.</p>")),
            Ok(ancestors_response(&[])),
            Ok(no_restrictions()),
            Ok(page_response("102", "Secret", None, "<p>Confidential.</p>")),
            Ok(ancestors_response(&[])),
            Ok(group_restriction("read", &["eng-leads"])),
            http_err(403),
        ]
    }

    /// The full Confluence pipeline against a fake test space: list → plan → resilient
    /// fetch → reconcile → local persist. Asserts the observable behavior end to end —
    /// an inaccessible page is skipped and recorded (not pruned), restriction metadata
    /// rides through, search links back to the source page, and a repeat run is a no-op
    /// upsert rather than a duplicate. A plain (non-tokio) test: the persistence core
    /// makes its own runtime, so it must not run inside another.
    #[test]
    fn end_to_end_ingests_a_test_space_with_restriction_and_skip() {
        use elastane_protocol::IngestionRunMeta;

        use crate::connectors::runner::{
            SyncMode, fetch_planned_resilient, list_all_summaries, plan_fetches, reconcile_skipped,
        };
        use crate::connectors::state::ConnectorState;

        let tmp = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(tmp.path()).unwrap();

        // Page 103 was ingested by a prior run, so prior state carries its marker.
        let mut prev = ConnectorState::default();
        prev.pages.insert("103".to_string(), "rev-old".to_string());

        let (connector, _) = connector_from(FakeConfluenceApi::from_results(test_space_responses()));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (report, next_state) = rt
            .block_on(async {
                let summaries = list_all_summaries(&connector).await?;
                let (planned, mut next) = plan_fetches(&summaries, SyncMode::Bulk, &prev, true);
                let report = fetch_planned_resilient(&connector, &planned).await?;
                reconcile_skipped(&prev, &mut next, &report.skipped);
                Ok::<_, CliError>((report, next))
            })
            .unwrap();
        drop(rt);

        // The 403 page is skipped, the other two ingested; one carries a restriction.
        let ids: Vec<&str> = report
            .documents
            .iter()
            .map(|d| d.source_page_id.as_deref().unwrap())
            .collect();
        assert_eq!(ids, ["101", "102"]);
        assert_eq!(report.skipped, ["103"]);
        assert_eq!(report.restricted_pages, 1);

        // The skipped, previously-ingested page is rolled back to its prior marker —
        // recorded (so a later full-sweep prune does not read it as a deletion), never
        // advanced as if its new body had been ingested.
        assert_eq!(next_state.pages.get("103").map(String::as_str), Some("rev-old"));
        assert_eq!(next_state.pages.get("101").map(String::as_str), Some("1"));

        // Restriction metadata rides on the restricted page; the open page links back.
        let restricted = report
            .documents
            .iter()
            .find(|d| d.source_page_id.as_deref() == Some("102"))
            .unwrap();
        assert_eq!(restricted.frontmatter["frontmatter.restricted"], json!(true));
        assert_eq!(
            restricted.frontmatter["frontmatter.restriction_groups"],
            json!(["eng-leads"])
        );
        let open = report
            .documents
            .iter()
            .find(|d| d.source_page_id.as_deref() == Some("101"))
            .unwrap();
        assert_eq!(
            open.source_url.as_deref(),
            Some("https://acme.atlassian.net/wiki/spaces/ENG/pages/101/Setup")
        );

        let run = IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: None,
            argv: vec!["ingest-wiki".to_string(), "confluence".to_string()],
        };

        // First run writes one Memory per ingested page.
        let first = ingest_docs::persist_documents_local(tmp.path(), &report.documents, &run, None, true).unwrap();
        assert_eq!(first.processed, 2);
        let layer_id = first.layer_id.clone();
        // Release the open manager (and its lock) before the second run.
        drop(first);

        // A repeat run re-derives the same deterministic IDs, so each page upserts in
        // place rather than inserting a duplicate.
        let replay = connector_from(FakeConfluenceApi::from_results(test_space_responses())).0;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let docs = rt
            .block_on(async {
                let summaries = list_all_summaries(&replay).await?;
                let (planned, _next) = plan_fetches(&summaries, SyncMode::Bulk, &prev, true);
                Ok::<_, CliError>(fetch_planned_resilient(&replay, &planned).await?.documents)
            })
            .unwrap();
        drop(rt);
        let second = ingest_docs::persist_documents_local(tmp.path(), &docs, &run, None, true).unwrap();
        assert_eq!(second.processed, 2);
        drop(second);

        // Exactly one Memory node per ingested page survives both runs.
        let manager = crate::transport::open_existing(tmp.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(layer_id.as_str()).unwrap();
        let page_nodes = layer
            .list_canonical_ids()
            .unwrap()
            .into_iter()
            .filter(|c| c.starts_with("ingest:doc:confluence:"))
            .count();
        assert_eq!(page_nodes, 2, "re-running must not duplicate page memories");
    }
}
