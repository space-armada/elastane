//! Server-rendered operator inspection pages.
//!
//! Compiled only under the off-by-default `ui` feature. Each page is a thin GET
//! handler that builds the session-aware read stack and calls the same
//! in-process services the JSON endpoints and the CLI call, then renders the
//! result with a compile-time, auto-escaping template. A rendered read therefore
//! cannot diverge from the equivalent JSON/CLI read: the same `read_scope` and
//! `retired_at` filtering applies structurally, and no matched secret bytes reach
//! a body because secret material is neutralized when it is written.
//!
//! The pages ride the same auth layer as the JSON read endpoints (bearer, or the
//! `--insecure` posture). A browser-friendly cookie carrier is not yet wired;
//! until then a browser reaches these pages under `--insecure` or behind a proxy
//! that injects the header.

use askama::Template;
use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;

use crate::serve::{AppState, build_session_stack, collect_ingestion_runs, lock_manager, map_error, run_search};

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// The GET HTML routes. Merged into the UI read router in `serve`, which applies
/// the shared auth layer and state. Where a path already carries a JSON POST, the
/// GET method coexists with it after the merge.
pub(crate) fn html_routes() -> Router<AppState> {
    let router = Router::new()
        .route("/ui", get(index))
        .route("/ui/", get(index))
        .route("/ui/runs", get(runs))
        .route("/ui/search", get(search))
        .route("/ui/provenance/fact", get(provenance_fact))
        .route("/ui/provenance/entity", get(provenance_entity))
        .route("/ui/provenance/relation", get(provenance_relation))
        .route("/ui/duplicates/entities", get(duplicates_entities))
        .route("/ui/duplicates/facts", get(duplicates_facts));

    #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
    let router = router.route("/ui/stale", get(stale));

    router
}

// ---------------------------------------------------------------------------
// Embedded static assets
// ---------------------------------------------------------------------------

/// The operator UI stylesheet, embedded at compile time. Only the `ui` build
/// carries it because this module compiles only under the feature.
const STYLESHEET: &str = include_str!("../assets/ui/app.css");

/// Serves the embedded stylesheet.
///
/// Registered on the public UI sub-router without session middleware: the login
/// page is unauthenticated and links this sheet, so it must load before a session
/// exists. The bytes are pure styling with no operator data, so an unauthenticated
/// read matches the content.
///
/// The response carries a content-hash `ETag` and `Cache-Control: no-cache`, so a
/// browser revalidates each navigation and gets a cheap `304` while the sheet is
/// unchanged, yet never serves a stale sheet after it changes.
pub(crate) async fn stylesheet(headers: HeaderMap) -> Response {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    STYLESHEET.hash(&mut hasher);
    let etag = format!("\"{:x}\"", hasher.finish());

    if headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == etag)
    {
        return StatusCode::NOT_MODIFIED.into_response();
    }

    (
        [
            (axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
            (axum::http::header::ETAG, etag.as_str()),
        ],
        STYLESHEET,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Error handling and rendering
// ---------------------------------------------------------------------------

/// An error rendered as an HTML page carrying the same status the JSON endpoint
/// would return. A `(StatusCode, String)` from a shared service converts in via
/// `?`, so the two surfaces stay consistent.
pub(crate) struct UiError {
    status: StatusCode,
    message: String,
}

impl From<(StatusCode, String)> for UiError {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self { status, message }
    }
}

#[derive(Template)]
#[template(path = "ui/error.html")]
struct ErrorPage {
    status: u16,
    message: String,
}

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        let page = ErrorPage {
            status: self.status.as_u16(),
            message: self.message,
        };
        let body = page.render().unwrap_or_else(|_| "internal error".to_string());
        (self.status, Html(body)).into_response()
    }
}

type PageResult = Result<Html<String>, UiError>;

/// Renders a template, mapping a template failure to a 500 page.
fn render<T: Template>(template: T) -> PageResult {
    template.render().map(Html).map_err(|e| UiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: format!("template render failed: {e}"),
    })
}

fn not_found(message: impl Into<String>) -> UiError {
    UiError {
        status: StatusCode::NOT_FOUND,
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// Small formatting helpers. View models carry display-ready strings so the
// templates only interpolate and loop.
// ---------------------------------------------------------------------------

const EMPTY: &str = "—";

fn or_dash(value: Option<String>) -> String {
    value.filter(|s| !s.is_empty()).unwrap_or_else(|| EMPTY.to_string())
}

fn ts_or_dash(value: Option<i64>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| EMPTY.to_string())
}

fn score(value: f64) -> String {
    format!("{value:.4}")
}

fn opt_score(value: Option<f64>) -> String {
    value.map(score).unwrap_or_else(|| EMPTY.to_string())
}

/// Percent-encodes a value for use in a cross-link query string. Canonical ids
/// are slugged, so this is belt-and-suspenders against a stray reserved byte.
fn enc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

/// One configured IdP button on the login page, display-ready.
struct LoginIdpView {
    issuer: String,
    href: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
struct LoginPage {
    idps: Vec<LoginIdpView>,
    error: Option<String>,
}

/// Renders the login page: a token-paste form plus one button per issuer that has
/// browser (Authorization Code) login configured. Callable from the server's
/// login handlers, so it returns a ready response and maps a template failure to a
/// 500 page.
pub(crate) fn render_login(issuers: Vec<String>, error: Option<String>) -> Response {
    let idps = issuers
        .into_iter()
        .map(|issuer| LoginIdpView {
            href: format!("/ui/login/oidc?issuer={}", enc(&issuer)),
            issuer,
        })
        .collect();
    match render(LoginPage { idps, error }) {
        Ok(html) => html.into_response(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "ui/index.html")]
struct IndexPage;

async fn index() -> PageResult {
    render(IndexPage)
}

// ---------------------------------------------------------------------------
// Ingestion runs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RunsParams {
    layer_id: Option<String>,
    run_uuid: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/runs.html")]
struct RunsPage {
    filter_layer: String,
    filter_run: String,
    runs: Vec<RunView>,
    has_more: bool,
}

struct RunView {
    run_uuid: String,
    canonical_id: String,
    layer_id: String,
    started_at: i64,
    operator: String,
    operator_source: String,
    argv: String,
    created: u64,
    updated: u64,
    unchanged: u64,
    total_exceptions: u64,
    exceptions_truncated: bool,
    exceptions: Vec<ExceptionView>,
}

struct ExceptionView {
    kind: String,
    source: String,
    rule_id: String,
    offset: String,
    context: String,
    remediation: String,
}

impl RunView {
    fn from_summary(summary: elastane_protocol::IngestionRunSummary) -> Self {
        let report = summary.report;
        Self {
            run_uuid: summary.run_uuid,
            canonical_id: summary.canonical_id,
            layer_id: summary.layer_id.as_str().to_string(),
            started_at: summary.started_at,
            operator: summary.operator_identity,
            operator_source: summary.operator_identity_source,
            argv: summary.argv.join(" "),
            created: report.created,
            updated: report.updated,
            unchanged: report.unchanged,
            total_exceptions: report.total_exceptions,
            exceptions_truncated: report.exceptions_truncated,
            exceptions: report
                .exceptions
                .into_iter()
                .map(|e| ExceptionView {
                    kind: e.kind,
                    source: or_dash(e.source),
                    rule_id: or_dash(e.rule_id),
                    offset: e.offset.map(|o| o.to_string()).unwrap_or_else(|| EMPTY.to_string()),
                    context: or_dash(e.context),
                    remediation: or_dash(e.remediation),
                })
                .collect(),
        }
    }
}

async fn runs(State(state): State<AppState>, headers: HeaderMap, Query(params): Query<RunsParams>) -> PageResult {
    let layer_id = match params.layer_id.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(elastane_core::LayerId::new(s).map_err(|e| UiError {
            status: StatusCode::BAD_REQUEST,
            message: e.to_string(),
        })?),
        None => None,
    };
    let request = elastane_protocol::IngestionRunListRequest {
        layer_id,
        run_uuid: params.run_uuid.clone().filter(|s| !s.is_empty()),
        limit: None,
        after: None,
    };
    let response = collect_ingestion_runs(&state, &headers, &request)?;
    render(RunsPage {
        filter_layer: params.layer_id.unwrap_or_default(),
        filter_run: params.run_uuid.unwrap_or_default(),
        runs: response.runs.into_iter().map(RunView::from_summary).collect(),
        has_more: response.has_more,
    })
}

// ---------------------------------------------------------------------------
// Search explain
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    k: Option<usize>,
    explain: Option<bool>,
}

#[derive(Template)]
#[template(path = "ui/search.html")]
struct SearchPage {
    query: String,
    k: usize,
    explain: bool,
    searched: bool,
    hits: Vec<HitView>,
}

struct HitView {
    rank: usize,
    canonical_id: String,
    provenance_href: String,
    label: String,
    score: String,
    source_layer: String,
    source_priority: i32,
    certification: String,
    classification: String,
    text_score: String,
    vector_score: String,
    per_layer: String,
    cross_layer: String,
    expansion: String,
}

fn classification(kind: elastane_protocol::HitClassificationDto) -> String {
    use elastane_protocol::HitClassificationDto as C;
    match kind {
        C::Direct => "direct",
        C::Derived => "derived",
        C::Expanded => "expanded",
    }
    .to_string()
}

fn certification(status: Option<elastane_protocol::CertificationStatusDto>) -> String {
    use elastane_protocol::CertificationStatusDto as S;
    match status {
        Some(S::Current) => "current",
        Some(S::Stale) => "stale",
        None => EMPTY,
    }
    .to_string()
}

fn per_layer_desc(explain: &elastane_protocol::PerLayerFusionExplainDto) -> String {
    use elastane_protocol::PerLayerFusionExplainDto as P;
    match explain {
        P::Rrf {
            k,
            text_contribution,
            vector_contribution,
        } => format!(
            "RRF(k={k}) · text {} · vector {}",
            opt_score(*text_contribution),
            opt_score(*vector_contribution)
        ),
        P::Weighted {
            text_weight,
            vector_weight,
            text_contribution,
            vector_contribution,
        } => format!(
            "weighted(text {text_weight}, vector {vector_weight}) · text {} · vector {}",
            opt_score(*text_contribution),
            opt_score(*vector_contribution)
        ),
    }
}

fn contributions_desc(contributions: &[elastane_protocol::LayerContributionDto]) -> String {
    contributions
        .iter()
        .map(|c| format!("{} {}", c.layer_id.as_str(), score(c.contribution)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn cross_layer_desc(explain: &elastane_protocol::CrossLayerFusionExplainDto) -> String {
    use elastane_protocol::CrossLayerFusionExplainDto as C;
    match explain {
        C::Rrf { k, layer_contributions } => {
            format!("RRF(k={k}) · {}", contributions_desc(layer_contributions))
        }
        C::PriorityWeighted {
            base_weight,
            layer_contributions,
        } => format!(
            "priority-weighted(base {base_weight}) · {}",
            contributions_desc(layer_contributions)
        ),
        C::RelevanceOnly { layer_contributions } => {
            format!("relevance-only · {}", contributions_desc(layer_contributions))
        }
        C::ConflictPolicy { contribution } => format!("conflict-policy · {}", score(*contribution)),
    }
}

impl HitView {
    fn from_dto(rank: usize, hit: elastane_protocol::RankedHitDto) -> Self {
        let source_layer = hit.source_layer.as_str().to_string();
        let provenance_href = hit
            .canonical_id
            .as_deref()
            .map(|cid| format!("/ui/provenance/fact?layer={}&id={}", enc(&source_layer), enc(cid)))
            .unwrap_or_default();

        let (classification_s, text_s, vector_s, per_layer_s, cross_layer_s, expansion_s) = match hit.explain {
            Some(explain) => (
                classification(explain.classification),
                opt_score(explain.text_score),
                opt_score(explain.vector_score),
                explain
                    .per_layer_fusion
                    .as_ref()
                    .map(per_layer_desc)
                    .unwrap_or_default(),
                explain
                    .cross_layer_fusion
                    .as_ref()
                    .map(cross_layer_desc)
                    .unwrap_or_default(),
                explain
                    .expansion
                    .map(|e| {
                        format!(
                            "anchor {} · decay {} · discount {}",
                            e.anchor_canonical_id,
                            score(e.decay),
                            score(e.discount)
                        )
                    })
                    .unwrap_or_default(),
            ),
            None => (
                EMPTY.to_string(),
                EMPTY.to_string(),
                EMPTY.to_string(),
                String::new(),
                String::new(),
                String::new(),
            ),
        };

        Self {
            rank,
            canonical_id: or_dash(hit.canonical_id),
            provenance_href,
            label: hit.label,
            score: score(hit.score),
            source_layer,
            source_priority: hit.source_priority,
            certification: certification(hit.certification),
            classification: classification_s,
            text_score: text_s,
            vector_score: vector_s,
            per_layer: per_layer_s,
            cross_layer: cross_layer_s,
            expansion: expansion_s,
        }
    }
}

async fn search(State(state): State<AppState>, headers: HeaderMap, Query(params): Query<SearchParams>) -> PageResult {
    let query = params.q.unwrap_or_default();
    let k = params.k.unwrap_or(10);
    let explain = params.explain.unwrap_or(true);
    let searched = !query.trim().is_empty();

    let hits = if searched {
        let request = elastane_protocol::MemorySearchRequest {
            label: "Memory".to_string(),
            vector: None,
            text: Some(elastane_protocol::TextQueryDto {
                property: "body".to_string(),
                query_text: query.clone(),
            }),
            k,
            ranking: elastane_protocol::RankingPolicyDto::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
            tier_names: None,
            min_score: None,
            explain,
            certified_only: false,
        };
        run_search(&state, &headers, request)
            .await?
            .into_iter()
            .enumerate()
            .map(|(i, hit)| HitView::from_dto(i + 1, hit))
            .collect()
    } else {
        Vec::new()
    };

    render(SearchPage {
        query,
        k,
        explain,
        searched,
        hits,
    })
}

// ---------------------------------------------------------------------------
// Provenance
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct NodeParams {
    layer: String,
    id: String,
}

#[derive(Deserialize)]
struct RelationParams {
    layer: String,
    source: String,
    relation_type: String,
    target: String,
}

/// One source chunk, display-ready.
struct ChunkView {
    canonical_id: String,
    retired: String,
    source_system: String,
    source_collection: String,
    source_directory: String,
    source_file: String,
    source_page_id: String,
    source_url: String,
    title: String,
    section_anchor: String,
    heading_path: String,
}

impl ChunkView {
    fn from_dto(chunk: elastane_engine::ChunkCoordinate) -> Self {
        Self {
            canonical_id: chunk.canonical_id,
            retired: ts_or_dash(chunk.retired_at),
            source_system: or_dash(chunk.source_system),
            source_collection: or_dash(chunk.source_collection),
            source_directory: or_dash(chunk.source_directory),
            source_file: or_dash(chunk.source_file),
            source_page_id: or_dash(chunk.source_page_id),
            source_url: chunk.source_url.unwrap_or_default(),
            title: or_dash(chunk.title),
            section_anchor: or_dash(chunk.section_anchor),
            heading_path: or_dash(chunk.heading_path),
        }
    }
}

/// One fact with its chunks, plus a self-link used when listed under an entity or
/// relation so an operator can open the fact on its own page.
struct FactView {
    canonical_id: String,
    href: String,
    retired: String,
    body: String,
    chunks: Vec<ChunkView>,
}

impl FactView {
    fn from_dto(layer: &str, fact: elastane_engine::FactProvenance) -> Self {
        Self {
            href: format!(
                "/ui/provenance/fact?layer={}&id={}",
                enc(layer),
                enc(&fact.fact_canonical_id)
            ),
            canonical_id: fact.fact_canonical_id,
            retired: ts_or_dash(fact.retired_at),
            body: or_dash(fact.body),
            chunks: fact.chunks.into_iter().map(ChunkView::from_dto).collect(),
        }
    }
}

#[derive(Template)]
#[template(path = "ui/provenance_fact.html")]
struct FactPage {
    layer: String,
    fact: FactView,
}

async fn provenance_fact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<NodeParams>,
) -> PageResult {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_fact(&stack, &params.layer, &params.id)
        .map_err(map_error)?
        .ok_or_else(|| not_found(format!("no node with canonical id `{}`", params.id)))?;
    render(FactPage {
        fact: FactView::from_dto(&params.layer, trace),
        layer: params.layer,
    })
}

#[derive(Template)]
#[template(path = "ui/provenance_entity.html")]
struct EntityPage {
    layer: String,
    canonical_id: String,
    retired: String,
    name: String,
    entity_type: String,
    facts: Vec<FactView>,
}

async fn provenance_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<NodeParams>,
) -> PageResult {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_entity(&stack, &params.layer, &params.id)
        .map_err(map_error)?
        .ok_or_else(|| not_found(format!("no node with canonical id `{}`", params.id)))?;
    render(EntityPage {
        canonical_id: trace.entity_canonical_id,
        retired: ts_or_dash(trace.retired_at),
        name: or_dash(trace.name),
        entity_type: or_dash(trace.entity_type),
        facts: trace
            .facts
            .into_iter()
            .map(|f| FactView::from_dto(&params.layer, f))
            .collect(),
        layer: params.layer,
    })
}

#[derive(Template)]
#[template(path = "ui/provenance_relation.html")]
struct RelationPage {
    layer: String,
    source: String,
    target: String,
    relation_type: String,
    edge_found: bool,
    candidate_facts: Vec<FactView>,
}

async fn provenance_relation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<RelationParams>,
) -> PageResult {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_relation(
        &stack,
        &params.layer,
        &params.source,
        &params.relation_type,
        &params.target,
    )
    .map_err(map_error)?
    .ok_or_else(|| {
        not_found(format!(
            "no relation endpoint `{}` or `{}`",
            params.source, params.target
        ))
    })?;
    render(RelationPage {
        source: trace.source_canonical_id,
        target: trace.target_canonical_id,
        relation_type: trace.relation_type,
        edge_found: trace.edge_found,
        candidate_facts: trace
            .candidate_facts
            .into_iter()
            .map(|f| FactView::from_dto(&params.layer, f))
            .collect(),
        layer: params.layer,
    })
}

// ---------------------------------------------------------------------------
// Duplicate candidates
// ---------------------------------------------------------------------------
//
// These pages list candidate pairs read-only. Resolving a pair (accept/reject)
// is a mutating, local-only maintenance action and is deliberately absent from
// the browser; operators resolve pairs through the CLI. The pages point them
// there. A localhost-only in-process review path — where the running server
// performs the merge in-process when the browser is talking to a local instance
// — is a possible follow-up, not part of this read-only surface.

#[derive(Deserialize)]
struct DuplicatesParams {
    layer: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/duplicates.html")]
struct DuplicatesPage {
    kind: &'static str,
    list_path: &'static str,
    layer: String,
    queried: bool,
    pairs: Vec<DuplicatePairView>,
}

struct DuplicatePairView {
    high_id: String,
    low_id: String,
    high_href: String,
    low_href: String,
    high_label: String,
    low_label: String,
    score: String,
    method: String,
    detected_at: i64,
}

async fn duplicates_entities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<DuplicatesParams>,
) -> PageResult {
    let layer = params.layer.unwrap_or_default();
    let queried = !layer.trim().is_empty();
    let pairs = if queried {
        let manager = lock_manager(&state)?;
        let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
        elastane_engine::list_possible_duplicates(&stack, &layer)
            .map_err(map_error)?
            .into_iter()
            .map(|p| DuplicatePairView {
                high_href: format!(
                    "/ui/provenance/entity?layer={}&id={}",
                    enc(&layer),
                    enc(&p.high_canonical_id)
                ),
                low_href: format!(
                    "/ui/provenance/entity?layer={}&id={}",
                    enc(&layer),
                    enc(&p.low_canonical_id)
                ),
                high_id: p.high_canonical_id,
                low_id: p.low_canonical_id,
                high_label: p.high_name,
                low_label: p.low_name,
                score: score(p.score),
                method: p.method,
                detected_at: p.detected_at,
            })
            .collect()
    } else {
        Vec::new()
    };
    render(DuplicatesPage {
        kind: "entity",
        list_path: "/ui/duplicates/entities",
        layer,
        queried,
        pairs,
    })
}

async fn duplicates_facts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<DuplicatesParams>,
) -> PageResult {
    let layer = params.layer.unwrap_or_default();
    let queried = !layer.trim().is_empty();
    let pairs = if queried {
        let manager = lock_manager(&state)?;
        let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
        elastane_engine::list_fact_duplicates(&stack, &layer)
            .map_err(map_error)?
            .into_iter()
            .map(|p| DuplicatePairView {
                high_href: format!(
                    "/ui/provenance/fact?layer={}&id={}",
                    enc(&layer),
                    enc(&p.high_canonical_id)
                ),
                low_href: format!(
                    "/ui/provenance/fact?layer={}&id={}",
                    enc(&layer),
                    enc(&p.low_canonical_id)
                ),
                high_id: p.high_canonical_id,
                low_id: p.low_canonical_id,
                high_label: p.high_body,
                low_label: p.low_body,
                score: score(p.score),
                method: p.method,
                detected_at: p.detected_at,
            })
            .collect()
    } else {
        Vec::new()
    };
    render(DuplicatesPage {
        kind: "fact",
        list_path: "/ui/duplicates/facts",
        layer,
        queried,
        pairs,
    })
}

// ---------------------------------------------------------------------------
// Stale sources (connector-fetch, so only present when a connector is built in)
// ---------------------------------------------------------------------------

#[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
#[derive(Deserialize)]
struct StaleParams {
    connector: Option<String>,
    instance: Option<String>,
    source_base_url: Option<String>,
    source_collection: Option<String>,
    credential_env: Option<String>,
    email: Option<String>,
}

#[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
#[derive(Template)]
#[template(path = "ui/stale.html")]
struct StalePage {
    connector: String,
    instance: String,
    source_base_url: String,
    source_collection: String,
    credential_env: String,
    email: String,
    reported: bool,
    cached_pages: usize,
    stale_pages: Vec<String>,
}

#[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
async fn stale(Query(params): Query<StaleParams>) -> PageResult {
    let connector = params.connector.unwrap_or_default();
    let instance = params.instance.unwrap_or_default();
    let source_base_url = params.source_base_url.unwrap_or_default();
    let source_collection = params.source_collection.unwrap_or_default();
    let credential_env = params.credential_env.unwrap_or_default();
    let email = params.email.unwrap_or_default();

    // The report needs both a connector and an instance to diff a cursor against.
    // Absent either, render the empty form.
    let reported = !connector.trim().is_empty() && !instance.trim().is_empty();
    let (cached_pages, stale_pages) = if reported {
        let request = crate::serve::UiStaleRequest {
            connector: connector.clone(),
            instance: instance.clone(),
            source_base_url: (!source_base_url.is_empty()).then(|| source_base_url.clone()),
            source_collection: (!source_collection.is_empty()).then(|| source_collection.clone()),
            credential_env: (!credential_env.is_empty()).then(|| credential_env.clone()),
            email: (!email.is_empty()).then(|| email.clone()),
        };
        let report = crate::serve::collect_stale(request).await?;
        (report.cached_pages, report.stale_pages)
    } else {
        (0, Vec::new())
    };

    render(StalePage {
        connector,
        instance,
        source_base_url,
        source_collection,
        credential_env,
        email,
        reported,
        cached_pages,
        stale_pages,
    })
}
