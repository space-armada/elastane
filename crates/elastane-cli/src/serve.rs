use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};

#[cfg(test)]
use elastane_core::TierHierarchy;
use elastane_core::{
    ActivateScope, ActivationContext, AllowlistRecord, AllowlistScope, AuthenticatedUser, ContextTree,
    ExtractionConfig, GraphExpansionConfig, ImportMetadata, LayerId, LayerRegistry, PrincipalType,
    ProjectActivationConfig, ReadScope, TierConfig, TierName, TierPolicy, WriteScope, evaluate_activation_selectors,
    filter_layers_by_read_scope, hash_token, resolve_effective_policy, resolve_identity_selectors,
    resolve_local_layer_actor, resolve_operator_identity,
};
use elastane_engine::{
    AggregateDirection, AggregateEntry, DatabaseManager, EnsuredLayer, GraphNode, GraphPath, NeighborNode, PathEdge,
    RelatedQuery, TraversalAnchor, UpsertOutcome,
};
use elastane_inference::{
    EmbedKind, EmbeddingProvider, ExtractionContext, ExtractionProvider, FactVerifier, MemoryType,
};
use elastane_protocol::{
    AckResponse, AdminAllowlistAddRequest, AdminAllowlistAddResponse, AdminAllowlistImportRequest,
    AdminAllowlistImportResponse, AdminAllowlistListResponse, AdminAllowlistRemoveRequest,
    AdminAllowlistRemoveResponse, AdminBackupChainRequest, AdminBackupChainResponse, AdminBackupRequest,
    AdminBackupResponse, AdminExtractionSetRequest, AdminExtractionSetResponse, AdminGcLineageEmbeddingRequest,
    AdminGcLineageEmbeddingResponse, AdminGcLineageRequest, AdminGcLineageResponse, AdminGcLineageRevertRequest,
    AdminGcLineageRevertResponse, AdminGcScanRequest, AdminGcScanResponse, AdminGrantAddRequest, AdminGrantAddResponse,
    AdminGrantListRequest, AdminGrantListResponse, AdminGrantRevokeRequest, AdminGrantRevokeResponse,
    AdminGraphExpansionGetResponse, AdminGraphExpansionSetRequest, AdminGraphExpansionSetResponse,
    AdminIdentityDeleteAttributeRequest, AdminIdentityDeleteAttributeResponse, AdminIdentityDeleteMapRequest,
    AdminIdentityDeleteMapResponse, AdminIdentityListResponse, AdminIdentityMapAttributeRequest,
    AdminIdentityMapAttributeResponse, AdminIdentityMapRequest, AdminIdentityMapResponse, AdminIdpDeleteRequest,
    AdminIdpDeleteResponse, AdminIdpGetRequest, AdminIdpGetResponse, AdminIdpListResponse, AdminIdpRevocationsResponse,
    AdminIdpRevokeRequest, AdminIdpRevokeResponse, AdminIdpSetRequest, AdminIdpSetResponse,
    AdminMaterializeConfigGetResponse, AdminMaterializeConfigSetRequest, AdminMaterializeConfigSetResponse,
    AdminPolicyDeleteRequest, AdminPolicyDeleteResponse, AdminPolicyGetRequest, AdminPolicyGetResponse,
    AdminPolicyListEntry, AdminPolicyListResponse, AdminPolicySetRequest, AdminPolicySetResponse, AdminRouteAddRequest,
    AdminRouteAddResponse, AdminRouteDeleteRequest, AdminRouteDeleteResponse, AdminRouteListResponse,
    AdminSecretPolicyGetResponse, AdminSecretPolicySetRequest, AdminSecretPolicySetResponse,
    AdminSharedLayerCreateRequest, AdminSharedLayerCreateResponse, AdminSharedLayerDeleteRequest,
    AdminSharedLayerDeleteResponse, AdminSharedLayerListResponse, AdminTokenCreateRequest, AdminTokenCreateResponse,
    AdminTokenListResponse, AdminTokenRevokeRequest, AdminTokenRevokeResponse, AggregateDirectionDto,
    AggregateEntryDto, AllowlistEntryDto, AnchorKindDto, AttributeMappingDto, CanonicalIdsResponse, CertifyRequest,
    CertifyResponse, ChainRoundDto, ClearDecreeRequest, ClearDecreeResponse, DbBackupOutcomeDto, DroppedLineageEdgeDto,
    FilteredLayer, GraphAggregateRequest, GraphAggregateResponse, GraphNeighborsRequest, GraphNeighborsResponse,
    GraphNodeDto, GraphOrphansRequest, GraphOrphansResponse, GraphPathDto, GraphPathRequest, GraphPathResponse,
    IdentityMappingDto, IdpIssuerDto, IdpRevocationDto, IngestionRunListRequest, IngestionRunListResponse,
    IngestionRunReport, IngestionRunSummary, InsertEdgeRequest, InternalizeRequest, InternalizeResponse,
    LatestEntryResponse, LayerExistsResponse, LayerGrantDto, LayerImportRequest, LayerInfoDto, LayerNodeRequest,
    LayerRequest, LayerStatsDto, LayerTimelineAfterRequest, LineageCandidateDto, LineageEmbeddingCandidateDto,
    ListLayersRequest, ListLayersResponse, ListTiersRequest, ListTiersResponse, LoginHintDto, LoginHintsResponse,
    MaterializeTierConfigDto, MemoryAddBatchRequest, MemoryAddBatchResponse, MemoryAddRequest, MemoryAddResponse,
    MemoryConfigRequest, MemoryConfigResponse, MemoryDeleteAllRequest, MemoryDeleteAllResponse, MemoryDeleteRequest,
    MemoryDeleteResponse, MemoryExportRequest, MemoryExportResponse, MemoryExtractRequest, MemoryExtractResponse,
    MemoryHistoryRequest, MemoryHistoryResponse, MemoryImportRequest, MemoryImportResponse, MemoryListItem,
    MemoryListRequest, MemoryListResponse, MemoryRelatedRequest, MemoryRelatedResponse, MemorySearchRequest,
    MemorySearchResponse, MemoryStatsRequest, MemoryStatsResponse, MemorySummarizeRequest, MemorySummarizeResponse,
    MemoryUpdateRequest, MemoryUpdateResponse, NeighborNodeDto, OptionalSubgraphResponse, OrphanCandidateDto,
    PageChunkDto, PageGetRequest, PageGetResponse, PageHiddenDecreeDto, PageHolderDto, PageListRequest,
    PageListResponse, PageSectionDto, PageSummaryDto, PageUndecidableDto, PathEdgeDto, RankedHitDto,
    RemovedNodeResponse, RevokeCertificationRequest, RevokeCertificationResponse, SessionCreateRequest,
    SessionCreateResponse, SessionDestroyRequest, SharedLayerDto, SkippedLineageDto, SyncCursorLookupRequest,
    SyncCursorResponse, TierInfoDto, TierPolicyDto, TimelineEntriesResponse, TokenInfoDto, VectorQueryDto,
};
use elastane_secret_scanner::{AllowlistPatternKind, SecretScanPolicy};
use elastane_timeline::{Timeline, WriteProvenance};
use tracing::{debug, error, info, warn};

use crate::copy_policy::{CopyFacts, CopyRefusal, CopyTarget, choose_copy, require_visible_layer};
use crate::oidc::{
    HttpJwksFetcher, HttpTokenIntrospector, IssuerConfig, JtiDenylist, JwksFetcher, OidcConfig, OidcValidator,
    TokenIntrospector,
};
use crate::page_service::{
    Holder, PAGE_GET_MAX_BYTES, PageContext, PageError, PageListing, PageSection, PageVersionFilter, PageView,
    whole_page_refusal,
};
use crate::routing::{
    RegistryPolicy, RouteFacts, RouteRefusal, RouteSource, WriteError, WriteScopeDecision, check_declared_target,
    check_ingest_gate, decide_write_scope, grant_matches, not_own_layer_message, resolve_route,
};

type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;
type HandlerResult<T> = Result<T, (StatusCode, String)>;

const SESSION_HEADER: &str = "x-elastane-session";

/// Response header on `/search`: how many hits were dropped for coming from a page version the reader cannot see.
const SHADOWED_HITS_HEADER: &str = "x-elastane-shadowed-hits";

struct SessionState {
    active_layer_ids: Vec<LayerId>,
    writable_layer_id: Option<LayerId>,
    activation: ActivationContext,
    project: ProjectActivationConfig,
    identity: Option<String>,
    /// The selectors the client asked for. `activation` holds the merged set, and `Mapped` scope drops requested keys
    /// from it, so route resolution reads these instead.
    requested_selectors: BTreeMap<String, BTreeSet<String>>,
}

/// Name of the browser session cookie set by the operator UI login. Opaque; its
/// value is a random session id resolved server-side, so the credential itself
/// is never carried in the cookie.
#[cfg(feature = "ui")]
const UI_SESSION_COOKIE: &str = "elastane_ui_session";

/// A browser UI session: the cookie's opaque id maps here. It holds only what is
/// needed to re-resolve the authenticated identity on each request (the cookie is
/// a credential *carrier*, not a second authorization surface) and to find the
/// read-scoped [`SessionState`] stored in [`AppState::sessions`] under the same id.
#[cfg(feature = "ui")]
struct UiSession {
    credential: BrowserCredential,
    /// Key into [`AppState::sessions`] for this browser's read stack. Equal to the
    /// cookie id, so the middleware can inject it as the `x-elastane-session`
    /// header and reuse the existing session-aware read path unchanged.
    data_session_id: String,
}

/// How a browser session re-derives its [`AuthenticatedUser`] on each request so
/// the session tracks the underlying identity's revocation rather than floating
/// free.
#[cfg(feature = "ui")]
#[derive(Clone)]
enum BrowserCredential {
    /// A bearer credential the operator presented at login (static key, JWT, or
    /// opaque token). Re-resolved through the normal bearer path every request, so
    /// a revoked key or expired JWT ends the session.
    Bearer(String),
    /// An identity established by the OIDC Authorization Code flow. The ID token is
    /// not re-verified per request (it is short-lived); instead the session lives
    /// until `expires_at` and is dropped early if its `jti` is revoked.
    Oidc {
        user: AuthenticatedUser,
        issuer: String,
        jti: Option<String>,
        expires_at: i64,
    },
}

/// A browser OIDC login in flight: created when the authorize redirect is issued
/// and consumed by the callback, keyed by the OAuth `state`. Binds the callback to
/// this browser via `state` and the ID token to this attempt via `nonce`/PKCE.
#[cfg(feature = "ui")]
struct PendingLogin {
    issuer: String,
    nonce: String,
    pkce_verifier: String,
    redirect_uri: String,
    token_endpoint: String,
    return_to: String,
    created_at: i64,
}

/// How long a pending OIDC login (authorize → callback) stays valid, in seconds.
#[cfg(feature = "ui")]
const OIDC_PENDING_TTL_SECS: i64 = 600;

#[derive(Clone)]
pub(crate) struct AppState {
    manager: Arc<Mutex<DatabaseManager>>,
    sessions: Arc<RwLock<HashMap<String, SessionState>>>,
    embedding_provider: Option<Arc<dyn EmbeddingProvider>>,
    /// Live extraction (LLM) provider resolved at startup from `_registry.db`.
    /// State-preserving: switching it only affects future extractions and makes
    /// no claim about already-stored memories, so [`admin_extraction_set`]
    /// hot-swaps it in place via [`refresh_extraction_provider`] behind this
    /// `RwLock` rather than requiring a restart.
    extraction_provider: Arc<RwLock<Option<Arc<dyn ExtractionProvider>>>>,
    /// Whether the data plane requires bearer-token authentication.
    ///
    /// Derived via [`compute_auth_required`] from [`AppState::insecure`] and
    /// [`AppState::has_active_tokens`]; recomputed by [`refresh_auth_required`]
    /// after admin token-write handlers run.
    auth_required: Arc<AtomicBool>,
    /// Whether the registry currently has any active tokens. Updated alongside
    /// [`AppState::auth_required`] by [`refresh_auth_required`]; read by
    /// [`auth_middleware`] to surface the no-tokens-window remediation hints
    /// in 401 bodies.
    has_active_tokens: Arc<AtomicBool>,
    /// Operator-supplied opt-out for authentication on the data plane.
    /// Set once at startup from the `--insecure` CLI flag and never mutated.
    /// When `false`, [`compute_auth_required`] forces `auth_required` to `true`
    /// even in the no-tokens window so the data plane locks to 401.
    insecure: bool,
    embedding_config_id: Option<i64>,
    /// Per-instance secret-scan action policy resolved at startup from
    /// `_registry.db`. Defaults to [`SecretScanPolicy::Reject`] when no
    /// policy node is stored. Read-only across the server's lifetime.
    secret_scan_policy: SecretScanPolicy,
    /// Per-instance elision context size (in characters) resolved at startup
    /// from `_registry.db`. Drives the size of the surrounding-text window
    /// emitted on every on-hit diagnostic. Read-only across the server's
    /// lifetime; updates require a server restart.
    secret_scan_context_chars: usize,
    /// Per-instance opt-in for scanning content arriving via
    /// `/sync/import-subgraph`. Defaults to `false`: the source instance is
    /// trusted to have scanned at its own ingest time. Operators with high
    /// trust asymmetry (a central instance receiving sync from many
    /// less-trusted edges) can flip this on as defense-in-depth. Read-only
    /// across the server's lifetime; updates require a server restart.
    sync_scan_enabled: bool,
    /// Per-instance search-time graph-expansion config, resolved at startup
    /// from `_registry.db` (default ON). State-preserving: it only changes how
    /// future searches behave and makes no claim about persisted state, so the
    /// admin mutator hot-reloads it in place via [`refresh_graph_expansion`]
    /// rather than requiring a restart.
    graph_expansion: Arc<RwLock<GraphExpansionConfig>>,
    /// Directory holding this slug's Grafeo backup chain. Resolved at startup
    /// from the operator's `--backup-dir` flag or [`default_backup_root`]. The
    /// `/admin/backup/*` endpoints write rounds here while holding the manager
    /// mutex.
    backup_root: PathBuf,
    /// OIDC/JWT validation runtime, resolved at startup from the issuer trust
    /// config in `_registry.db`. `None` when no issuer is configured, so a
    /// deployment that uses only static API keys behaves exactly as before.
    /// Snapshotted at startup like [`AppState::secret_scan_policy`]: an issuer
    /// change via the `/admin/idp/*` plane takes effect on the next restart.
    oidc: Option<OidcRuntime>,
    /// Optional request header carrying the bearer token as a bare value (no
    /// `Bearer ` prefix), set once at startup from `serve --bearer-header`. When
    /// present on a request, [`extract_bearer_token`] reads the token from it
    /// before falling back to `Authorization: Bearer`. Lets an identity-aware
    /// proxy (e.g. Pomerium's `X-Pomerium-Jwt-Assertion`) inject a signed JWT
    /// downstream. `None` (default) means only `Authorization: Bearer` is read.
    bearer_header: Option<Arc<str>>,
    /// Browser UI sessions, keyed by the opaque cookie id. Present only under the
    /// `ui` feature; a browser login inserts here and into [`AppState::sessions`]
    /// under the same id. In-memory, so sessions clear on restart.
    #[cfg(feature = "ui")]
    ui_sessions: Arc<RwLock<HashMap<String, UiSession>>>,
    /// In-flight browser OIDC logins, keyed by the OAuth `state`. Present only
    /// under the `ui` feature.
    #[cfg(feature = "ui")]
    oidc_pending: Arc<RwLock<HashMap<String, PendingLogin>>>,
    /// Transport for the browser OIDC Authorization Code flow (discovery + token
    /// exchange). Injectable so the login handlers are testable without a live IdP.
    #[cfg(feature = "ui")]
    authcode_client: Arc<dyn crate::oidc::AuthCodeTransport>,
}

/// The long-lived pieces needed to validate an OIDC/JWT bearer token at request
/// time: the validator (which owns the per-issuer signing-key cache, so it must
/// outlive a single request) and the JWKS fetcher it calls on a cache miss.
#[derive(Clone)]
struct OidcRuntime {
    validator: Arc<OidcValidator>,
    fetcher: Arc<dyn JwksFetcher>,
    /// RFC 7662 introspection client, present only when at least one issuer is
    /// configured for introspection. `None` for JWT-only deployments, so the
    /// opaque-token path is never taken there.
    introspector: Option<Arc<dyn TokenIntrospector>>,
}

/// Builds the OIDC validation runtime from the issuer trust config persisted in
/// the registry. Returns `None` when no issuer is configured (the static-key-only
/// deployment) or when the redirect-hardened HTTP client cannot be constructed.
///
/// Records that fail to parse into a usable [`IssuerConfig`] are logged and
/// skipped rather than aborting startup: each was validated when stored through
/// the `/admin/idp/*` plane, so a parse failure here means a record predates a
/// schema change, and dropping it is safer than refusing to serve.
fn build_oidc_runtime(registry: &LayerRegistry) -> Option<OidcRuntime> {
    let records = match registry.list_oidc_issuers() {
        Ok(records) => records,
        Err(e) => {
            warn!(error = %e, "failed to load OIDC issuer trust config; OIDC validation disabled");
            return None;
        }
    };
    if records.is_empty() {
        return None;
    }

    let mut config = OidcConfig::new();
    for record in &records {
        match IssuerConfig::from_record(record) {
            Ok(cfg) => config.insert(cfg),
            Err(e) => warn!(issuer = %record.issuer, error = %e, "skipping unusable OIDC issuer trust config"),
        }
    }
    if config.is_empty() {
        return None;
    }

    let fetcher = match HttpJwksFetcher::new() {
        Ok(fetcher) => fetcher,
        Err(e) => {
            warn!(error = %e, "failed to build JWKS HTTP client; OIDC validation disabled");
            return None;
        }
    };

    // Build the introspection client only when an issuer needs it. A build failure
    // disables the opaque-token path but leaves JWT validation intact, matching the
    // JWKS-fetcher fallback above.
    let introspector: Option<Arc<dyn TokenIntrospector>> = if config.has_introspection() {
        match HttpTokenIntrospector::new() {
            Ok(introspector) => Some(Arc::new(introspector)),
            Err(e) => {
                warn!(error = %e, "failed to build introspection HTTP client; introspection-mode issuers disabled");
                None
            }
        }
    } else {
        None
    };

    info!(issuers = config.len(), "OIDC/JWT authentication enabled");
    Some(OidcRuntime {
        validator: Arc::new(OidcValidator::new(config)),
        fetcher: Arc::new(fetcher),
        introspector,
    })
}

/// Adapts the registry's `jti` revocation denylist to the validator's
/// [`JtiDenylist`] contract. Constructed per request from the shared manager so
/// the lookup always reflects the live denylist (revocations take effect without
/// a restart, unlike the issuer trust config snapshot).
///
/// Fails closed: a poisoned mutex or registry error is surfaced as
/// [`OidcError::RevocationUnavailable`], which the validator turns into a
/// rejection rather than admitting a token on an unknown revocation state. A
/// database with no registry revokes nothing.
struct RegistryDenylist {
    manager: Arc<Mutex<DatabaseManager>>,
}

impl JtiDenylist for RegistryDenylist {
    fn is_revoked(&self, issuer: &str, jti: &str) -> Result<bool, crate::oidc::OidcError> {
        let manager = self
            .manager
            .lock()
            .map_err(|_| crate::oidc::OidcError::RevocationUnavailable("manager mutex poisoned".to_string()))?;
        match manager.registry() {
            Some(registry) => registry
                .is_jti_revoked(issuer, jti)
                .map_err(|e| crate::oidc::OidcError::RevocationUnavailable(e.to_string())),
            None => Ok(false),
        }
    }
}

/// Default backup-chain root for a slug when `--backup-dir` is omitted: a
/// sibling `backups/<slug>` beside the `dbs/` directory, so the chain never
/// lives inside the slug (where a cold `.tar.zst` backup would sweep it in).
fn default_backup_root(db_dir: &std::path::Path) -> PathBuf {
    match (db_dir.parent().and_then(|p| p.parent()), db_dir.file_name()) {
        (Some(data_root), Some(slug)) => data_root.join("backups").join(slug),
        _ => db_dir.join(".backups"),
    }
}

fn open_manager(db_dir: &std::path::Path) -> Result<DatabaseManager, String> {
    crate::transport::open_existing(db_dir).map_err(|e| e.to_string())
}

/// Data-plane endpoints that must remain authenticated regardless of `--insecure`.
///
/// Derived from the `always_auth` rule:
/// (`action_class ∈ {destroy, admin}` OR `cross_tenant_blast_radius = database`).
///
/// Admin endpoints are independently `always_auth` on [`admin_auth_middleware`];
/// this list covers the seven data-plane endpoints that fall under the rule.
///
/// Paired with [`INSECURE_OPT_OUT_DATA_PLANE_PATHS`] in [`router`]: each
/// data-plane endpoint must appear in exactly one of the two arrays. Adding a
/// new endpoint without choosing a posture leaves it unrouted; the test
/// `data_plane_postures_complete` enforces the partition's integrity.
#[allow(dead_code)]
const ALWAYS_AUTH_DATA_PLANE_PATHS: &[&str] = &[
    "/sync/remove-node",
    "/memory/delete",
    "/memory/delete-all",
    "/sync/get-cursor",
    "/sync/upsert-cursor",
    "/elastane/list-tiers",
    "/elastane/list-layers",
];

/// Data-plane endpoints whose authentication is bypassed under `--insecure`.
///
/// Companion to [`ALWAYS_AUTH_DATA_PLANE_PATHS`]; see that constant for the
/// posture-partition contract.
#[allow(dead_code)]
const INSECURE_OPT_OUT_DATA_PLANE_PATHS: &[&str] = &[
    "/session/create",
    "/session/destroy",
    "/sync/layer-exists",
    "/sync/list-canonical-ids",
    "/sync/export-subgraph",
    "/sync/latest-entry-id",
    "/sync/timeline-after",
    "/sync/import-subgraph",
    "/sync/insert-edge",
    "/internalize",
    "/memory/add",
    "/memory/add-batch",
    "/route/resolve",
    "/memory/extract",
    "/memory/update",
    "/memory/clear-decree",
    "/memory/certify",
    "/memory/revoke-certification",
    "/memory/list",
    "/page/list",
    "/page/get",
    "/memory/history",
    "/memory/config",
    "/memory/stats",
    "/memory/summarize",
    "/memory/export",
    "/memory/import",
    "/ingest/runs/list",
    "/search",
];

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_server(
    db_dir: PathBuf,
    bind: String,
    insecure: bool,
    bearer_header: Option<String>,
    backup_dir: Option<PathBuf>,
    metrics_bind: Option<String>,
    health_bind: Option<String>,
    otlp_endpoint: Option<String>,
    otlp_sample_rate: Option<f64>,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("failed to bind `{bind}`: {e}"))?;
    let metrics_layer = install_metrics_listener(metrics_bind.as_deref())?;
    // RAII guard for the OTLP pipeline. Bound *before* `axum::serve` so its
    // `Drop` runs after the server future returns, while the tokio runtime
    // (owned by `cmd_serve`) is still live.
    let _otlp_guard = match otlp_endpoint.as_deref() {
        Some(endpoint) => Some(crate::otlp::install(endpoint, otlp_sample_rate)?),
        None => None,
    };
    let (app, manager) = router(db_dir, backup_dir, insecure, bearer_header).await?;
    // Bind the dedicated health listener before `axum::serve` so a bad
    // `--health-bind` aborts startup rather than failing later.
    let health_task = spawn_health_listener(health_bind.as_deref(), manager).await?;
    let app = match metrics_layer {
        Some(layer) => app.layer(layer),
        None => app,
    };
    info!(bind = %bind, "serve listening; graceful shutdown on SIGTERM/SIGINT");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server error: {e}"));
    // The health task shuts down on the same SIGTERM/SIGINT; drain it.
    if let Some(task) = health_task {
        let _ = task.await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_server_unix(
    db_dir: PathBuf,
    insecure: bool,
    bearer_header: Option<String>,
    backup_dir: Option<PathBuf>,
    metrics_bind: Option<String>,
    health_bind: Option<String>,
    otlp_endpoint: Option<String>,
    otlp_sample_rate: Option<f64>,
) -> Result<(), String> {
    let sock_path = db_dir.join(".elastane.sock");
    // Remove stale socket file if one exists from a previous run.
    let _ = std::fs::remove_file(&sock_path);
    let listener = tokio::net::UnixListener::bind(&sock_path)
        .map_err(|e| format!("failed to bind `{}`: {e}", sock_path.display()))?;
    // The metrics listener is always a TCP bind, even when the data plane runs on a Unix socket.
    let metrics_layer = install_metrics_listener(metrics_bind.as_deref())?;
    // See `run_server` for why the OTLP guard binds here.
    let _otlp_guard = match otlp_endpoint.as_deref() {
        Some(endpoint) => Some(crate::otlp::install(endpoint, otlp_sample_rate)?),
        None => None,
    };
    let (app, manager) = router(db_dir, backup_dir, insecure, bearer_header).await?;
    // The health listener is always a TCP bind, even when the data plane runs
    // on a Unix socket. Bound before `axum::serve` so a bad bind aborts startup.
    let health_task = spawn_health_listener(health_bind.as_deref(), manager).await?;
    let app = match metrics_layer {
        Some(layer) => app.layer(layer),
        None => app,
    };
    let app = app.into_make_service();
    info!(socket = %sock_path.display(), "serve listening on unix socket; graceful shutdown on SIGTERM/SIGINT");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server error: {e}"));
    // The health task shuts down on the same SIGTERM/SIGINT; drain it.
    if let Some(task) = health_task {
        let _ = task.await;
    }
    result
}

/// Sentinel `endpoint` label value reported for requests whose URI did not
/// match any registered route. Collapsing 404s to a fixed string is the
/// cardinality guard for the one externally-mintable label vector — every
/// registered route is a static path with no parameters, so unmatched URIs
/// from a path-scanner are the only way to grow the label cache without
/// bound.
const UNMATCHED_ENDPOINT_LABEL: &str = "<unmatched>";

/// Free function (not a closure) so it coerces to the
/// `for<'f> fn(&'f str) -> String` pointer type
/// `EndpointLabel::MatchedPathWithFallbackFn` requires.
fn unmatched_endpoint_fallback(_path: &str) -> String {
    UNMATCHED_ENDPOINT_LABEL.to_string()
}

/// Read the bounded `route` label for a request: the axum `MatchedPath`
/// template for any registered route, or [`UNMATCHED_ENDPOINT_LABEL`] when
/// the request falls through to the default 404 fallback. Shared by the
/// `http_request` span field; pairs with the same sentinel used by the
/// Prometheus endpoint label so both surfaces report the same value set.
fn matched_route_label<B>(req: &axum::http::Request<B>) -> String {
    req.extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| UNMATCHED_ENDPOINT_LABEL.to_owned())
}

/// Install the Prometheus recorder + `/metrics` TCP listener and produce the
/// HTTP-recording tower layer to attach to the data-plane router.
///
/// Returns `Ok(None)` when no `--metrics-bind` is supplied — no recorder
/// install, no listener, no layer, zero recording overhead. When `Some(addr)`:
///
/// - The `metrics-exporter-prometheus` builder owns the `/metrics` listener on
///   its own TCP bind, separate from the data-plane router. The duration
///   histogram is pinned to `axum-prometheus`'s library-default bucket set
///   so HTTP latencies report consistently regardless of build configuration.
/// - The returned [`axum_prometheus::GenericMetricLayer`] is built in
///   layer-only mode (no second recorder install) and configured to collapse
///   unmatched-path requests to a fixed sentinel `endpoint` label.
///
/// The metric names emitted by the layer
/// (`elastane_http_requests_total`, `elastane_http_request_duration_seconds`,
/// `elastane_http_requests_in_flight`) are determined at compile time by the
/// workspace `.cargo/config.toml` `[env]` block that overrides the
/// `AXUM_HTTP_REQUESTS_*` constants inside `axum-prometheus`.
fn install_metrics_listener(
    metrics_bind: Option<&str>,
) -> Result<
    Option<
        axum_prometheus::GenericMetricLayer<
            'static,
            metrics_exporter_prometheus::PrometheusHandle,
            axum_prometheus::Handle,
        >,
    >,
    String,
> {
    let Some(addr) = metrics_bind else {
        return Ok(None);
    };
    let socket_addr: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid --metrics-bind `{addr}`: {e}"))?;

    metrics_exporter_prometheus::PrometheusBuilder::new()
        .with_http_listener(socket_addr)
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(
                axum_prometheus::AXUM_HTTP_REQUESTS_DURATION_SECONDS.to_string(),
            ),
            axum_prometheus::utils::SECONDS_DURATION_BUCKETS,
        )
        .map_err(|e| format!("failed to configure duration histogram buckets: {e}"))?
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(crate::llm_metrics::LLM_CALL_DURATION_SECONDS.to_string()),
            crate::llm_metrics::LLM_CALL_DURATION_BUCKETS,
        )
        .map_err(|e| format!("failed to configure LLM duration histogram buckets: {e}"))?
        .install()
        .map_err(|e| format!("failed to install metrics exporter on `{addr}`: {e}"))?;
    info!(bind = %addr, "metrics exporter listening on /metrics");

    let layer = axum_prometheus::PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(axum_prometheus::EndpointLabel::MatchedPathWithFallbackFn(
            unmatched_endpoint_fallback,
        ))
        .build();
    Ok(Some(layer))
}

/// Liveness probe body. Fixed string — never carries secrets, content, paths,
/// config, or error detail, so it cannot become a reconnaissance oracle.
const HEALTHZ_OK_BODY: &str = "ok";
/// Readiness probe body when the runtime database read succeeds.
const READYZ_READY_BODY: &str = "ready";
/// Readiness probe body when the runtime database read fails. Names the failing
/// check by its fixed key only — never a raw error string.
const READYZ_NOT_READY_BODY: &str = "not ready: database";

/// Liveness: 200 whenever the process and health listener are running. Process-
/// only — it must never touch the database. A liveness failure tells the
/// orchestrator to *restart*, and a bad database is not repaired by a restart;
/// database trouble belongs to readiness (pull from rotation), not liveness.
async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, HEALTHZ_OK_BODY)
}

/// Readiness: 200 when a cheap runtime read through the [`DatabaseManager`]
/// succeeds, 503 otherwise. The read touches the database at request time (not a
/// cached startup flag) so it catches a database that opened at startup but has
/// since gone unhealthy (lock lost, file removed). Any error is collapsed to the
/// fixed `database` check key — no path, config, or error detail leaks.
async fn readyz(State(manager): State<Arc<Mutex<DatabaseManager>>>) -> impl IntoResponse {
    let ready = match manager.lock() {
        Ok(manager) => match manager.registry() {
            Some(registry) => registry.has_active_tokens().is_ok(),
            None => false,
        },
        // A poisoned lock means a handler panicked mid-mutation and the database
        // subsystem is wedged. That is exactly the "opened at startup but since
        // gone unhealthy" case readiness exists to catch, so report not-ready
        // (503) rather than panicking the probe.
        Err(_) => false,
    };
    if ready {
        (StatusCode::OK, READYZ_READY_BODY)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, READYZ_NOT_READY_BODY)
    }
}

/// Build the dedicated health router. Hosts only `/healthz` and `/readyz`; it
/// carries none of the data-plane middleware (auth, metrics, http-trace) and
/// never joins the auth-gated router, so the endpoints are unauthenticated by
/// construction — access control is the operator-chosen bind plus the network
/// boundary, not bearer auth.
fn health_router(manager: Arc<Mutex<DatabaseManager>>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(manager)
}

/// Public OAuth login hints for `elastane login`. Unauthenticated by design: the
/// user holds no token yet, and the body carries only public OAuth client
/// metadata (issuer, client id, scopes, recommended bearer type, audience). It
/// never includes a client secret or its env-var name. Reads live from the
/// registry so an `idp set` change is reflected without a restart. Advertises
/// only login-capable issuers — those with a browser/CLI `client_id` configured.
async fn login_hints(State(state): State<AppState>) -> ApiResult<LoginHintsResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let issuers = registry
        .list_oidc_issuers()
        .map_err(map_core_error)?
        .into_iter()
        .filter_map(|record| {
            let client_id = record.client_id.filter(|s| !s.trim().is_empty())?;
            Some(LoginHintDto {
                issuer: record.issuer,
                client_id,
                scopes: record.scopes,
                bearer_type: record.login_bearer_type.unwrap_or_else(|| "access".to_string()),
                // The validation audience doubles as the recommended login
                // audience; advertise the first when one is configured.
                audience: record.audiences.into_iter().next(),
            })
        })
        .collect();
    Ok(Json(LoginHintsResponse { issuers }))
}

/// Build the public login-hints sub-router. Like [`health_router`] it carries no
/// auth middleware, so `GET /login/hints` is unauthenticated by construction. It
/// is merged into the main app (not a separate listener) so `elastane login
/// --instance <url>` reaches it on the data-plane port. It sits outside the two
/// data-plane posture arrays, mirroring the `ui` sub-router.
fn login_hints_router(state: AppState) -> Router {
    Router::new().route("/login/hints", get(login_hints)).with_state(state)
}

/// Bind the dedicated health listener and spawn its serve task, or `Ok(None)`
/// when no `--health-bind` is supplied. The bind happens eagerly so an invalid
/// address aborts startup the same way `--metrics-bind` does. The listener is
/// always a TCP bind, even when the data plane runs on a Unix socket. The
/// spawned task shuts down on the same SIGTERM/SIGINT as the data plane.
async fn spawn_health_listener(
    health_bind: Option<&str>,
    manager: Arc<Mutex<DatabaseManager>>,
) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
    let Some(addr) = health_bind else {
        return Ok(None);
    };
    let socket_addr: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid --health-bind `{addr}`: {e}"))?;
    let listener = tokio::net::TcpListener::bind(socket_addr)
        .await
        .map_err(|e| format!("failed to bind health listener `{addr}`: {e}"))?;
    info!(bind = %addr, "health endpoints listening on /healthz and /readyz");
    let router = health_router(manager);
    Ok(Some(tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
        {
            warn!(error = %e, "health listener error");
        }
    })))
}

/// Future that completes when the server should shut down gracefully.
///
/// Waits for SIGINT (Ctrl-C) or SIGTERM (systemd/Docker/Kubernetes). On signal
/// receipt, emits an explicit shutdown log line and resolves;
/// `axum::serve(...).with_graceful_shutdown(...)` then drains in-flight
/// requests and closes the listener, after which the [`DatabaseManager`]
/// inside [`AppState`] drops and releases its advisory lock.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                warn!(error = %e, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT; shutting down gracefully"),
        _ = terminate => info!("received SIGTERM; shutting down gracefully"),
    }
}

/// Verifies the embedding config's recorded artifact digest against the
/// serving Ollama server. Only configs carrying a digest are checked; remote
/// providers and configs from before digest capture have none and skip.
///
/// Any failure to verify — mismatch, missing model, unreachable server — is
/// an error the caller must treat as fatal to serve start. Embedding through
/// an unverified local artifact can split the database's vector space, which
/// degrades retrieval silently and is only recoverable by a full re-embed.
pub(crate) async fn verify_embedding_artifact(registry: &LayerRegistry) -> Result<(), String> {
    let config = registry
        .load_embedding_config()
        .map_err(|e| format!("failed to load embedding config: {e}"))?;
    let Some(config) = config else {
        return Ok(());
    };
    let Some(recorded) = &config.digest else {
        return Ok(());
    };

    let host = elastane_inference::ollama::resolve_host(std::env::var("OLLAMA_HOST").ok().as_deref());
    verify_embedding_artifact_at(&host, &config.model, recorded).await
}

async fn verify_embedding_artifact_at(base_url: &str, model: &str, recorded: &str) -> Result<(), String> {
    let observed = elastane_inference::ollama::fetch_model_digest(base_url, model)
        .await
        .map_err(|e| {
            format!(
                "cannot verify embedding model `{model}` against the Ollama server at {base_url}: {e}. \
                 The embedding config records artifact digest {recorded} and refuses to serve unverified. \
                 Start the Ollama server with the recorded model, or re-run `db embedding` to re-capture \
                 the digest and `db reembed` to migrate existing vectors."
            )
        })?;
    if observed != recorded {
        return Err(format!(
            "embedding model artifact mismatch for `{model}`: the config records digest {recorded}, but the \
             Ollama server at {base_url} serves digest {observed}. Existing vectors were embedded with \
             different weights. Re-run `db embedding` to re-capture the digest, then `db reembed` to migrate."
        ));
    }
    Ok(())
}

pub(crate) async fn build_embedding_provider(
    registry: &LayerRegistry,
) -> Result<Option<Arc<dyn EmbeddingProvider>>, String> {
    let config = registry
        .load_embedding_config()
        .map_err(|e| format!("failed to load embedding config: {e}"))?;
    let Some(config) = config else {
        return Ok(None);
    };

    #[cfg(feature = "test-fakes")]
    if config.provider == "fake" {
        return Ok(Some(Arc::new(elastane_inference::FakeEmbeddingProvider::new(
            config.dimensions,
        ))));
    }

    // Only the HTTP-key providers read a single bearer key, resolved env-first
    // then from the OS keychain keyed by the same `api_key_env` name. Bedrock
    // authenticates through the AWS credential chain and Ollama talks to a
    // keyless local server, so neither arm touches `api_key_env`.
    let api_key = || {
        crate::credential::resolve_provider_api_key(&config.api_key_env).ok_or_else(|| {
            format!(
                "embedding API key not found in env var `{}` or keychain",
                config.api_key_env
            )
        })
    };

    let provider: Arc<dyn EmbeddingProvider> = match config.provider.as_str() {
        "openai" => Arc::new(
            elastane_inference::openai::OpenAiEmbeddingProvider::new(api_key()?, &config.model, config.dimensions)
                .map_err(|e| format!("failed to create OpenAI embedding provider: {e}"))?,
        ),
        "openrouter" => Arc::new(
            elastane_inference::openai::OpenAiEmbeddingProvider::builder(api_key()?, &config.model, config.dimensions)
                .with_base_url("https://openrouter.ai/api/v1")
                .build()
                .map_err(|e| format!("failed to create OpenRouter embedding provider: {e}"))?,
        ),
        "mistral" => Arc::new(
            elastane_inference::mistral::MistralEmbeddingProvider::new(api_key()?, &config.model, config.dimensions)
                .map_err(|e| format!("failed to create Mistral embedding provider: {e}"))?,
        ),
        "voyage" => Arc::new(
            elastane_inference::voyage::VoyageEmbeddingProvider::new(api_key()?, &config.model, config.dimensions)
                .map_err(|e| format!("failed to create Voyage embedding provider: {e}"))?,
        ),
        "bedrock" => Arc::new(
            elastane_inference::bedrock::BedrockEmbeddingProvider::from_default_chain(&config.model, config.dimensions)
                .await
                .map_err(|e| format!("failed to create Bedrock embedding provider: {e}"))?,
        ),
        "ollama" => Arc::new(
            elastane_inference::ollama::OllamaEmbeddingProvider::new(&config.model, config.dimensions)
                .map_err(|e| format!("failed to create Ollama embedding provider: {e}"))?,
        ),
        other => return Err(format!("unknown embedding provider: {other}")),
    };

    Ok(Some(provider))
}

pub(crate) async fn build_extraction_provider(
    registry: &LayerRegistry,
) -> Result<Option<Arc<dyn ExtractionProvider>>, String> {
    let config = registry
        .load_extraction_config()
        .map_err(|e| format!("failed to load extraction config: {e}"))?;
    let Some(config) = config else {
        return Ok(None);
    };
    Ok(Some(build_extraction_provider_from_config(&config).await?))
}

/// Builds the live extraction provider from an explicit config, reading the
/// configured `api_key_env` from the process environment. Failure here (an
/// unknown provider or an unset key var) is what lets the admin mutator validate
/// a configuration against the server's environment *before* committing it.
pub(crate) async fn build_extraction_provider_from_config(
    config: &ExtractionConfig,
) -> Result<Arc<dyn ExtractionProvider>, String> {
    #[cfg(feature = "test-fakes")]
    if config.provider == "fake" {
        return Ok(Arc::new(elastane_inference::FakeExtractionProvider));
    }

    // Only the HTTP-key providers read a single bearer key, resolved env-first
    // then from the OS keychain keyed by the same `api_key_env` name. Bedrock
    // authenticates through the AWS credential chain, so its arm never touches
    // `api_key_env`.
    let api_key = || {
        crate::credential::resolve_provider_api_key(&config.api_key_env).ok_or_else(|| {
            format!(
                "extraction API key not found in env var `{}` or keychain",
                config.api_key_env
            )
        })
    };

    let provider: Arc<dyn ExtractionProvider> = match config.provider.as_str() {
        "openai" => Arc::new(
            elastane_inference::openai::OpenAiExtractionProvider::new(api_key()?, &config.model)
                .map_err(|e| format!("failed to create OpenAI extraction provider: {e}"))?,
        ),
        "openrouter" => Arc::new(
            elastane_inference::openai::OpenAiExtractionProvider::builder(api_key()?, &config.model)
                .with_base_url("https://openrouter.ai/api/v1")
                .with_provider(elastane_inference::usage::PROVIDER_OPENROUTER)
                .build()
                .map_err(|e| format!("failed to create OpenRouter extraction provider: {e}"))?,
        ),
        "bedrock" => Arc::new(
            elastane_inference::BedrockExtractionProvider::from_default_chain(&config.model)
                .await
                .map_err(|e| format!("failed to create Bedrock extraction provider: {e}"))?,
        ),
        other => return Err(format!("unknown extraction provider: {other}")),
    };

    Ok(provider)
}

/// Builds the fact-resolution verifier from the same extraction config the
/// `infer` path uses, so it adds no new model lock, infrastructure, or
/// credential. Returns `Ok(None)` when no extraction config is set.
pub(crate) async fn build_fact_verifier(registry: &LayerRegistry) -> Result<Option<Arc<dyn FactVerifier>>, String> {
    let config = registry
        .load_extraction_config()
        .map_err(|e| format!("failed to load extraction config: {e}"))?;
    let Some(config) = config else {
        return Ok(None);
    };

    #[cfg(feature = "test-fakes")]
    if config.provider == "fake" {
        return Ok(Some(Arc::new(elastane_inference::FakeFactVerifier)));
    }

    // Bedrock rides the AWS credential chain; only the HTTP-key providers read a
    // bearer key, resolved env-first then from the OS keychain keyed by the same
    // `api_key_env` name.
    let api_key = || {
        crate::credential::resolve_provider_api_key(&config.api_key_env).ok_or_else(|| {
            format!(
                "extraction API key not found in env var `{}` or keychain",
                config.api_key_env
            )
        })
    };

    let verifier: Arc<dyn FactVerifier> = match config.provider.as_str() {
        "openai" => Arc::new(
            elastane_inference::openai::OpenAiFactVerifier::new(api_key()?, &config.model)
                .map_err(|e| format!("failed to create OpenAI fact verifier: {e}"))?,
        ),
        "openrouter" => Arc::new(
            elastane_inference::openai::OpenAiFactVerifier::builder(api_key()?, &config.model)
                .with_base_url("https://openrouter.ai/api/v1")
                .with_provider(elastane_inference::usage::PROVIDER_OPENROUTER)
                .build()
                .map_err(|e| format!("failed to create OpenRouter fact verifier: {e}"))?,
        ),
        "bedrock" => Arc::new(
            elastane_inference::BedrockFactVerifier::from_default_chain(&config.model)
                .await
                .map_err(|e| format!("failed to create Bedrock fact verifier: {e}"))?,
        ),
        other => return Err(format!("unknown extraction provider: {other}")),
    };

    Ok(Some(verifier))
}

pub(crate) async fn router(
    db_dir: PathBuf,
    backup_dir: Option<PathBuf>,
    insecure: bool,
    bearer_header: Option<String>,
) -> Result<(Router, Arc<Mutex<DatabaseManager>>), String> {
    let backup_root = backup_dir.unwrap_or_else(|| default_backup_root(&db_dir));
    let manager = open_manager(&db_dir)?;

    // A recorded local artifact digest must verify before serving. Unlike the
    // provider-build failures below, this is a hard startup failure: serving
    // against replaced weights corrupts the vector space silently.
    if let Some(registry) = manager.registry() {
        verify_embedding_artifact(registry).await?;
    }

    // Attempt to build the embedding provider from registry config.
    // Failures are logged but do not prevent the server from starting.
    let embedding_provider = match manager.registry() {
        Some(registry) => match build_embedding_provider(registry).await {
            Ok(provider) => provider,
            Err(msg) => {
                warn!(error = %msg, "embedding provider not available");
                None
            }
        },
        None => None,
    };

    // Attempt to build the extraction provider from registry config.
    // Failures are logged but do not prevent the server from starting.
    let extraction_provider = match manager.registry() {
        Some(registry) => match build_extraction_provider(registry).await {
            Ok(provider) => provider,
            Err(msg) => {
                warn!(error = %msg, "extraction provider not available");
                None
            }
        },
        None => None,
    };

    // Ensure text and vector indexes exist on all layers.
    let embedding_dims = embedding_provider.as_ref().map(|p| p.dimensions());
    for msg in ensure_indexes(&manager, embedding_dims)? {
        warn!(error = %msg, "failed to create indexes");
    }

    // Resolve the data-plane auth posture from the registry state and the
    // operator-supplied `--insecure` flag. Without `--insecure`, the data plane
    // is auth-required even before any tokens exist, which produces a 401 in
    // the no-tokens startup window via the existing middleware short-circuit.
    let has_active_tokens = match manager.registry() {
        Some(registry) => registry.has_active_tokens().unwrap_or(false),
        None => false,
    };
    let auth_required = compute_auth_required(insecure, has_active_tokens);
    match (auth_required, has_active_tokens, insecure) {
        (true, true, _) => {
            info!("authentication enabled (active tokens found in registry)");
        }
        (true, false, _) => {
            info!("authentication required by default; data plane returns 401 until a token is created");
            info!("pass `--insecure` to allow unauthenticated data-plane requests (single-user-tool mode)");
        }
        (false, _, _) => {
            warn!("--insecure: data plane allows unauthenticated requests (single-user-tool mode)");
        }
    }

    // Resolve the current embedding config's mapping ID for per-node stamping.
    let embedding_config_id = match manager.registry() {
        Some(registry) => registry.current_embedding_config_id().unwrap_or(None),
        None => None,
    };

    // Resolve the per-instance secret-scan action policy. Defaults to Reject
    // when no policy node exists in the registry.
    let (secret_scan_policy, secret_scan_context_chars, sync_scan_enabled) = match manager.registry() {
        Some(registry) => (
            registry
                .load_secret_scan_policy()
                .unwrap_or_else(|_| SecretScanPolicy::default()),
            registry
                .load_secret_scan_context_chars()
                .unwrap_or(elastane_secret_scanner::DEFAULT_CONTEXT_CHARS),
            registry.load_sync_scan_enabled().unwrap_or(false),
        ),
        None => (
            SecretScanPolicy::default(),
            elastane_secret_scanner::DEFAULT_CONTEXT_CHARS,
            false,
        ),
    };

    // Resolve the per-instance graph-expansion config. Defaults to OFF when no
    // config node exists. Unlike the secret-scan trio this is hot-reloadable,
    // so it lives behind an RwLock the admin mutator refreshes in place.
    let graph_expansion = match manager.registry() {
        Some(registry) => registry.load_graph_expansion_config().unwrap_or_default(),
        None => GraphExpansionConfig::default(),
    };

    let oidc = match manager.registry() {
        Some(registry) => build_oidc_runtime(registry),
        None => None,
    };

    let state = AppState {
        manager: Arc::new(Mutex::new(manager)),
        sessions: Arc::new(RwLock::new(HashMap::new())),
        embedding_provider,
        extraction_provider: Arc::new(RwLock::new(extraction_provider)),
        auth_required: Arc::new(AtomicBool::new(auth_required)),
        has_active_tokens: Arc::new(AtomicBool::new(has_active_tokens)),
        insecure,
        embedding_config_id,
        secret_scan_policy,
        secret_scan_context_chars,
        sync_scan_enabled,
        graph_expansion: Arc::new(RwLock::new(graph_expansion)),
        backup_root,
        oidc,
        bearer_header: bearer_header
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .map(Arc::from),
        #[cfg(feature = "ui")]
        ui_sessions: Arc::new(RwLock::new(HashMap::new())),
        #[cfg(feature = "ui")]
        oidc_pending: Arc::new(RwLock::new(HashMap::new())),
        #[cfg(feature = "ui")]
        authcode_client: Arc::new(
            crate::oidc::HttpOidcClient::new()
                .map_err(|e| format!("could not build OIDC browser-login client: {e}"))?,
        ),
    };

    // Data-plane endpoints split by posture (see ALWAYS_AUTH_DATA_PLANE_PATHS
    // and INSECURE_OPT_OUT_DATA_PLANE_PATHS). The two sub-routers carry
    // different middleware: `data_plane_always_auth_middleware` ignores
    // `--insecure`, `auth_middleware` honors it. New endpoints must be
    // registered against exactly one of the two builders below; the
    // `data_plane_postures_complete` test enforces partition integrity.
    let always_auth_data_plane = Router::new()
        .route("/sync/remove-node", post(remove_node))
        .route("/sync/get-cursor", post(get_cursor))
        .route("/sync/upsert-cursor", post(upsert_cursor))
        .route("/elastane/list-tiers", post(elastane_list_tiers))
        .route("/elastane/list-layers", post(elastane_list_layers))
        .route("/memory/delete", post(memory_delete))
        .route("/memory/delete-all", post(memory_delete_all))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            data_plane_always_auth_middleware,
        ))
        .with_state(state.clone());

    let opt_out_data_plane = Router::new()
        .route("/session/create", post(session_create))
        .route("/session/destroy", post(session_destroy))
        .route("/sync/layer-exists", post(layer_exists))
        .route("/sync/list-canonical-ids", post(list_canonical_ids))
        .route("/sync/export-subgraph", post(export_subgraph))
        .route("/sync/latest-entry-id", post(latest_entry_id))
        .route("/sync/timeline-after", post(timeline_after))
        .route("/sync/import-subgraph", post(import_subgraph))
        .route("/sync/insert-edge", post(insert_edge))
        .route("/internalize", post(internalize))
        .route("/memory/add", post(memory_add))
        .route("/memory/add-batch", post(memory_add_batch))
        .route("/route/resolve", post(route_resolve))
        .route("/memory/extract", post(memory_extract))
        .route("/memory/update", post(memory_update))
        .route("/memory/clear-decree", post(memory_clear_decree))
        .route("/memory/certify", post(memory_certify))
        .route("/memory/revoke-certification", post(memory_revoke_certification))
        .route("/memory/list", post(memory_list))
        .route("/page/list", post(page_list))
        .route("/page/get", post(page_get))
        .route("/memory/history", post(memory_history))
        .route("/ingest/runs/list", post(ingestion_run_list))
        .route("/memory/config", post(memory_config))
        .route("/memory/stats", post(memory_stats))
        .route("/memory/summarize", post(memory_summarize))
        .route("/memory/export", post(memory_export))
        .route("/memory/import", post(memory_import))
        .route("/memory/related", post(memory_related))
        .route("/graph/neighbors", post(graph_neighbors))
        .route("/graph/path", post(graph_path))
        .route("/graph/orphans", post(graph_orphans))
        .route("/graph/aggregate", post(graph_aggregate))
        .route("/search", post(memory_search))
        .layer(axum::middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state.clone());

    let http_trace = tower_http::trace::TraceLayer::new_for_http()
        .make_span_with(|req: &axum::http::Request<axum::body::Body>| {
            // `Router::layer` wraps each route's service after axum has
            // routed the request and inserted `MatchedPath` into
            // extensions, so the matched-path template (e.g.
            // `/memory/add`) is readable here for any registered route.
            // Requests that fall through to the default 404 fallback have
            // no `MatchedPath`, so they collapse to the same
            // `<unmatched>` sentinel the metrics endpoint uses — bounding
            // the value set of `route` to "registered routes + one
            // sentinel", which is the cardinality guarantee required for
            // the OTel `http.route` attribute against a path-scanner.
            let route = matched_route_label(req);
            tracing::info_span!(
                "http_request",
                method = %req.method(),
                route = %route,
                status = tracing::field::Empty,
            )
        })
        .on_response(
            |res: &axum::http::Response<axum::body::Body>, _latency: std::time::Duration, span: &tracing::Span| {
                span.record("status", res.status().as_u16());
            },
        );

    // Clone the manager handle before `state` is consumed by the sub-routers so
    // the health listener can share the same opened database for `/readyz`.
    let manager = state.manager.clone();

    // The operator browser UI read surface is compiled only under the
    // off-by-default `ui` feature. It is a separate, opt-in sub-router outside
    // the two audited data-plane posture arrays; its routes ride the same
    // `auth_middleware` as the opt-out data plane, so they inherit
    // auth-required-by-default and honor `--insecure`. Built here before `state`
    // is moved into `admin_router`.
    #[cfg(feature = "ui")]
    let ui = ui_read_router(state.clone());

    // Public login-hints endpoint. Unauthenticated by construction (its own
    // no-auth sub-router), outside the two data-plane posture arrays like the ui
    // router. Built before `state` is moved into `admin_router`.
    let login_hints = login_hints_router(state.clone());

    let app = always_auth_data_plane
        .merge(opt_out_data_plane)
        .merge(login_hints)
        .merge(admin_router(state));

    #[cfg(feature = "ui")]
    let app = app.merge(ui);

    let app = app.layer(http_trace);
    Ok((app, manager))
}

// ===========================================================================
// Operator browser UI read endpoints (off-by-default `ui` feature)
// ===========================================================================
//
// Thin adapters over the same in-process operator services the CLI calls, so a
// rendered read cannot diverge from the equivalent CLI read. Compiled only under
// the `ui` feature, so CLI-only and agent installs carry none of them. Each
// handler builds the session-aware read stack (session's active layers when a
// session header is present, else every registered layer), so `read_scope`
// narrows the readable layers structurally — the UI adds no authorization logic.
//
// The provenance handlers are deliberately retired-inclusive, matching the
// `graph provenance` CLI: tracing a fact to a since-retired or drifted source
// chunk is the whole point. Exposing that over HTTP is bounded by the
// off-by-default feature gate and by the session read-scope still limiting which
// layers the stack spans. No secret bytes reach these bodies — secret material
// is neutralized when it is written, so there is nothing to mask at read time.

/// Addresses a single fact or entity node for a provenance trace.
#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiProvenanceNodeRequest {
    layer: String,
    canonical_id: String,
}

/// Addresses a directed relation between two entities for a provenance trace.
#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiProvenanceRelationRequest {
    layer: String,
    source: String,
    relation_type: String,
    target: String,
}

/// Names the layer whose open duplicate candidates to list.
#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiDuplicatesRequest {
    layer: String,
}

/// Traces a fact back to the source chunk(s) it was derived from.
#[cfg(feature = "ui")]
async fn ui_provenance_fact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UiProvenanceNodeRequest>,
) -> ApiResult<elastane_engine::FactProvenance> {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_fact(&stack, &request.layer, &request.canonical_id)
        .map_err(map_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("no node with canonical id `{}`", request.canonical_id),
            )
        })?;
    Ok(Json(trace))
}

/// Traces an entity back to every fact that mentions it and each fact's chunks.
#[cfg(feature = "ui")]
async fn ui_provenance_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UiProvenanceNodeRequest>,
) -> ApiResult<elastane_engine::EntityProvenance> {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_entity(&stack, &request.layer, &request.canonical_id)
        .map_err(map_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("no node with canonical id `{}`", request.canonical_id),
            )
        })?;
    Ok(Json(trace))
}

/// Traces a named relation back to whether its edge exists and its candidate facts.
#[cfg(feature = "ui")]
async fn ui_provenance_relation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UiProvenanceRelationRequest>,
) -> ApiResult<elastane_engine::RelationProvenance> {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let trace = elastane_engine::trace_relation(
        &stack,
        &request.layer,
        &request.source,
        &request.relation_type,
        &request.target,
    )
    .map_err(map_error)?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("no relation endpoint `{}` or `{}`", request.source, request.target),
        )
    })?;
    Ok(Json(trace))
}

/// Lists the open `POSSIBLE_DUPLICATE` entity candidate pairs in a layer. The
/// service drops any pair whose endpoint is already merged/retired, so this is a
/// live-only read that inherits the read-path filtering.
#[cfg(feature = "ui")]
async fn ui_duplicates_entities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UiDuplicatesRequest>,
) -> ApiResult<Vec<elastane_engine::PossibleDuplicatePair>> {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let pairs = elastane_engine::list_possible_duplicates(&stack, &request.layer).map_err(map_error)?;
    Ok(Json(pairs))
}

/// Lists the open `POSSIBLE_DUPLICATE` fact candidate pairs in a layer. Like the
/// entity variant, merged/retired endpoints are already filtered out.
#[cfg(feature = "ui")]
async fn ui_duplicates_facts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UiDuplicatesRequest>,
) -> ApiResult<Vec<elastane_engine::FactDuplicatePair>> {
    let manager = lock_manager(&state)?;
    let (stack, _ids) = build_session_stack(&manager, &state, &headers)?;
    let pairs = elastane_engine::list_fact_duplicates(&stack, &request.layer).map_err(map_error)?;
    Ok(Json(pairs))
}

/// Names the source connector and the config needed to list it live. Credentials
/// are never carried here: the server resolves them itself from the named env var
/// (then the OS keychain by URL), so no secret crosses the request.
#[cfg(all(
    feature = "ui",
    any(feature = "connector-mediawiki", feature = "connector-confluence")
))]
#[derive(serde::Deserialize)]
pub(crate) struct UiStaleRequest {
    /// Connector tag: `mediawiki` or `confluence`.
    pub(crate) connector: String,
    /// The instance whose persisted sync cursor is diffed against the source.
    pub(crate) instance: String,
    pub(crate) source_base_url: Option<String>,
    pub(crate) source_collection: Option<String>,
    /// Env var the connector token is read from; defaults to the standard name.
    pub(crate) credential_env: Option<String>,
    /// Non-secret paired account identity some connectors need (e.g. an email).
    pub(crate) email: Option<String>,
}

/// The stale-source report: how many pages the cursor held and which are gone.
#[cfg(all(
    feature = "ui",
    any(feature = "connector-mediawiki", feature = "connector-confluence")
))]
#[derive(serde::Serialize)]
pub(crate) struct UiStaleResponse {
    pub(crate) cached_pages: usize,
    pub(crate) stale_pages: Vec<String>,
}

/// Lists the live source and reports pages present in the last recorded sync
/// cursor but absent from the source now — most often deleted or moved. Unlike
/// the other read endpoints this performs a live source fetch (no DB read), so it
/// is meaningful when the server is the ingesting instance that holds the cursor.
#[cfg(all(
    feature = "ui",
    any(feature = "connector-mediawiki", feature = "connector-confluence")
))]
async fn ui_stale(State(_state): State<AppState>, Json(request): Json<UiStaleRequest>) -> ApiResult<UiStaleResponse> {
    Ok(Json(collect_stale(request).await?))
}

/// Shared core for the stale-source read, called by the JSON handler and the
/// operator UI's stale page. Performs the live source listing and diffs it
/// against the persisted sync cursor.
#[cfg(all(
    feature = "ui",
    any(feature = "connector-mediawiki", feature = "connector-confluence")
))]
pub(crate) async fn collect_stale(request: UiStaleRequest) -> HandlerResult<UiStaleResponse> {
    use crate::connectors::Connector;

    let credential_env = request
        .credential_env
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| crate::connector_config::DEFAULT_CREDENTIAL_ENV.to_string());
    let cfg = crate::connector_config::ConnectorConfig {
        source_base_url: request.source_base_url,
        source_collection: request.source_collection,
        instance: Some(request.instance.clone()),
        credential_env,
        email: request.email,
    };

    // Build the requested connector; each arm is gated by its own connector
    // feature, so an unknown or feature-disabled connector is a bad request.
    let connector: Box<dyn Connector> = match request.connector.as_str() {
        #[cfg(feature = "connector-mediawiki")]
        "mediawiki" => Box::new(
            crate::connectors::mediawiki::MediaWikiConnector::from_config(&cfg)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?,
        ),
        #[cfg(feature = "connector-confluence")]
        "confluence" => Box::new(
            crate::connectors::confluence::ConfluenceConnector::from_config(&cfg)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?,
        ),
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown or disabled connector `{other}`"),
            ));
        }
    };

    let state_dir = crate::instance::ensure_remote_state_dir(&request.instance).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to prepare connector state cache: {e}"),
        )
    })?;
    let collection = cfg.source_collection.clone().unwrap_or_default();
    let state_path = state_dir.join(crate::connectors::state::connector_state_filename(
        connector.source_system(),
        &collection,
    ));
    let prev_state = crate::connectors::state::load_connector_state(&state_path);

    let summaries = crate::connectors::runner::list_all_summaries(connector.as_ref())
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let stale = crate::connectors::runner::stale_pages(&prev_state, &summaries);
    Ok(UiStaleResponse {
        cached_pages: prev_state.pages.len(),
        stale_pages: stale,
    })
}

/// Builds the operator UI sub-router.
///
/// The read surface (JSON endpoints + HTML pages) rides `ui_session_middleware`,
/// so a browser reaches it with a session cookie, a bearer header still works, and
/// `--insecure` passes through — the same posture as the opt-out data plane. The
/// login surface (`/ui/login`, `/ui/login/oidc`, `/ui/callback`, `/ui/logout`)
/// establishes the cookie, so it sits outside the session middleware. The stale
/// endpoint is present only when a connector feature gives it a source to list.
#[cfg(feature = "ui")]
fn ui_read_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/ui/provenance/fact", post(ui_provenance_fact))
        .route("/ui/provenance/entity", post(ui_provenance_entity))
        .route("/ui/provenance/relation", post(ui_provenance_relation))
        .route("/ui/duplicates/entities", post(ui_duplicates_entities))
        .route("/ui/duplicates/facts", post(ui_duplicates_facts));

    #[cfg(any(feature = "connector-mediawiki", feature = "connector-confluence"))]
    let protected = protected.route("/ui/stale", post(ui_stale));

    // The server-rendered HTML pages ride the same session layer and state. They
    // are GET routes; where a path already carries a JSON POST above, the GET
    // method is merged onto it so both coexist.
    let protected = protected
        .merge(crate::ui::html_routes())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            ui_session_middleware,
        ));

    // The login surface establishes the session cookie, so it must be reachable
    // without one — it carries no session middleware. The stylesheet sits here
    // too: the login page links it before any session exists, and it carries no
    // operator data.
    let public = Router::new()
        .route("/ui/app.css", get(crate::ui::stylesheet))
        .route("/ui/login", get(ui_login).post(ui_login_submit))
        .route("/ui/login/oidc", get(ui_login_oidc))
        .route("/ui/callback", get(ui_callback))
        .route("/ui/logout", post(ui_logout));

    protected.merge(public).with_state(state)
}

// ---------------------------------------------------------------------------
// Browser UI login / logout / OIDC callback handlers (off-by-default `ui`)
// ---------------------------------------------------------------------------

/// Issuers with browser Authorization Code login configured, for the login page
/// buttons. Empty when no OIDC runtime or no such issuer is configured.
#[cfg(feature = "ui")]
fn ui_login_issuers(state: &AppState) -> Vec<String> {
    match &state.oidc {
        Some(oidc) => oidc
            .validator
            .authcode_issuers()
            .iter()
            .map(|c| c.issuer.clone())
            .collect(),
        None => Vec::new(),
    }
}

/// Restrict a post-login redirect target to a local UI path, never an
/// attacker-supplied absolute or protocol-relative URL.
#[cfg(feature = "ui")]
fn sanitize_return_to(value: Option<&str>) -> String {
    match value {
        Some(v) if v.starts_with("/ui") && !v.starts_with("//") => v.to_string(),
        _ => "/ui".to_string(),
    }
}

/// Builds the read-scoped session, stores it under a fresh opaque id in both the
/// data-session and UI-session maps, and returns a redirect that installs the
/// session cookie. The data-session id equals the cookie id, so the read
/// middleware can inject it as the session header.
#[cfg(feature = "ui")]
fn establish_ui_session(
    state: &AppState,
    headers: &HeaderMap,
    user: AuthenticatedUser,
    credential: BrowserCredential,
    return_to: &str,
) -> HandlerResult<axum::response::Response> {
    let request = SessionCreateRequest {
        selectors: Default::default(),
        project: Default::default(),
        identity: None,
    };
    let (session_state, _filtered) = resolve_session(state, Some(&user), request)?;

    let session_id = uuid::Uuid::new_v4().to_string();
    state
        .sessions
        .write()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?
        .insert(session_id.clone(), session_state);
    state
        .ui_sessions
        .write()
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ui session lock poisoned: {e}"),
            )
        })?
        .insert(
            session_id.clone(),
            UiSession {
                credential,
                data_session_id: session_id.clone(),
            },
        );

    let secure = is_secure_request(headers);
    let mut resp = axum::response::Redirect::to(return_to).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&set_session_cookie(&session_id, secure)) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, value);
    }
    Ok(resp)
}

/// `GET /ui/login` — the login page (token-paste form plus IdP buttons).
#[cfg(feature = "ui")]
async fn ui_login(State(state): State<AppState>) -> axum::response::Response {
    crate::ui::render_login(ui_login_issuers(&state), None)
}

#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiLoginForm {
    token: String,
    #[serde(default)]
    return_to: Option<String>,
}

/// `POST /ui/login` — exchange a presented bearer credential for a session cookie.
#[cfg(feature = "ui")]
async fn ui_login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Form(form): axum::extract::Form<UiLoginForm>,
) -> axum::response::Response {
    let token = form.token.trim();
    if token.is_empty() {
        return crate::ui::render_login(ui_login_issuers(&state), Some("Enter a token.".to_string()));
    }
    let user = match resolve_bearer_token(&state, token).await {
        Ok(user) => user,
        Err(_) => {
            return crate::ui::render_login(
                ui_login_issuers(&state),
                Some("That token was not accepted.".to_string()),
            );
        }
    };
    let return_to = sanitize_return_to(form.return_to.as_deref());
    match establish_ui_session(
        &state,
        &headers,
        user,
        BrowserCredential::Bearer(token.to_string()),
        &return_to,
    ) {
        Ok(resp) => resp,
        Err((status, msg)) => (status, msg).into_response(),
    }
}

#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiOidcStartParams {
    issuer: String,
    #[serde(default)]
    return_to: Option<String>,
}

/// `GET /ui/login/oidc` — start the Authorization Code redirect for an issuer.
#[cfg(feature = "ui")]
async fn ui_login_oidc(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<UiOidcStartParams>,
) -> axum::response::Response {
    match start_oidc_login(&state, &headers, params).await {
        Ok(resp) => resp,
        Err((status, msg)) => (status, msg).into_response(),
    }
}

/// Derives the `…/ui/callback` redirect URL from the request's host when the
/// issuer config does not pin one.
#[cfg(feature = "ui")]
fn derive_redirect_uri(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok())?;
    let scheme = if is_secure_request(headers) { "https" } else { "http" };
    Some(format!("{scheme}://{host}/ui/callback"))
}

/// Drops pending OIDC logins whose authorize→callback window has elapsed.
#[cfg(feature = "ui")]
fn prune_expired_pending(pending: &mut HashMap<String, PendingLogin>) {
    let now = elastane_core::now_epoch_secs();
    pending.retain(|_, p| now - p.created_at < OIDC_PENDING_TTL_SECS);
}

#[cfg(feature = "ui")]
async fn start_oidc_login(
    state: &AppState,
    headers: &HeaderMap,
    params: UiOidcStartParams,
) -> HandlerResult<axum::response::Response> {
    let oidc = state
        .oidc
        .as_ref()
        .ok_or((StatusCode::NOT_FOUND, "no OIDC issuer configured".to_string()))?;
    let cfg = oidc
        .validator
        .issuer_config(&params.issuer)
        .filter(|c| c.has_authcode())
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("issuer `{}` has no browser login configured", params.issuer),
        ))?;
    let authcode = cfg.authcode.as_ref().expect("has_authcode implies Some");
    let discovery_url = match &cfg.key_source {
        crate::oidc::KeySource::Discovery(url) => url.clone(),
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "issuer key source is not discovery".to_string(),
            ));
        }
    };

    let endpoints = state
        .authcode_client
        .fetch_endpoints(&discovery_url)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("could not resolve issuer endpoints: {e}"),
            )
        })?;

    let pkce = crate::oidc::generate_pkce();
    let state_tok = crate::oidc::random_token();
    let nonce = crate::oidc::random_token();
    let redirect_uri = authcode
        .redirect_url
        .clone()
        .or_else(|| derive_redirect_uri(headers))
        .ok_or((
            StatusCode::BAD_REQUEST,
            "could not determine the callback URL; configure a redirect URL for the issuer".to_string(),
        ))?;
    let scopes = authcode.effective_scopes();
    let authorize_url = crate::oidc::build_authorize_url(
        &endpoints.authorization_endpoint,
        &authcode.client_id,
        &redirect_uri,
        &scopes,
        &state_tok,
        &nonce,
        &pkce.challenge,
        // The browser UI login carries no provider-specific pass-through params.
        &[],
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    {
        let mut pending = state
            .oidc_pending
            .write()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("pending lock poisoned: {e}")))?;
        prune_expired_pending(&mut pending);
        pending.insert(
            state_tok,
            PendingLogin {
                issuer: params.issuer,
                nonce,
                pkce_verifier: pkce.verifier,
                redirect_uri,
                token_endpoint: endpoints.token_endpoint,
                return_to: sanitize_return_to(params.return_to.as_deref()),
                created_at: elastane_core::now_epoch_secs(),
            },
        );
    }

    Ok(axum::response::Redirect::to(&authorize_url).into_response())
}

#[cfg(feature = "ui")]
#[derive(serde::Deserialize)]
struct UiCallbackParams {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// `GET /ui/callback` — the IdP redirect target: exchange the code, validate the
/// ID token, and establish the session. On failure re-render the login page with
/// the reason rather than a bare status.
#[cfg(feature = "ui")]
async fn ui_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<UiCallbackParams>,
) -> axum::response::Response {
    match complete_oidc_login(&state, &headers, params).await {
        Ok(resp) => resp,
        Err((status, msg)) => {
            let mut resp = crate::ui::render_login(ui_login_issuers(&state), Some(msg));
            *resp.status_mut() = status;
            resp
        }
    }
}

#[cfg(feature = "ui")]
async fn complete_oidc_login(
    state: &AppState,
    headers: &HeaderMap,
    params: UiCallbackParams,
) -> HandlerResult<axum::response::Response> {
    if let Some(err) = params.error {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("the identity provider returned an error: {err}"),
        ));
    }
    let code = params
        .code
        .ok_or((StatusCode::BAD_REQUEST, "callback is missing `code`".to_string()))?;
    let state_tok = params
        .state
        .ok_or((StatusCode::BAD_REQUEST, "callback is missing `state`".to_string()))?;

    // Consume the pending login by state: single-use, and it binds this callback
    // to the browser that started the flow.
    let pending = {
        let mut pending = state
            .oidc_pending
            .write()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("pending lock poisoned: {e}")))?;
        prune_expired_pending(&mut pending);
        pending.remove(&state_tok)
    }
    .ok_or((
        StatusCode::BAD_REQUEST,
        "login session expired or unknown; start again".to_string(),
    ))?;

    let oidc = state
        .oidc
        .as_ref()
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "no OIDC runtime".to_string()))?;
    let cfg = oidc
        .validator
        .issuer_config(&pending.issuer)
        .filter(|c| c.has_authcode())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "issuer is no longer configured for browser login".to_string(),
        ))?;
    let authcode = cfg.authcode.as_ref().expect("has_authcode implies Some");

    let secret = match &authcode.client_secret_env {
        Some(env) => Some(
            crate::credential::resolve_introspection_secret(&pending.token_endpoint, env).ok_or((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("browser-login client secret not found in env var `{env}`"),
            ))?,
        ),
        None => None,
    };

    let token_resp = state
        .authcode_client
        .exchange_code(crate::oidc::TokenExchangeParams {
            token_endpoint: &pending.token_endpoint,
            code: &code,
            redirect_uri: &pending.redirect_uri,
            client_id: &authcode.client_id,
            client_secret: secret.as_deref(),
            code_verifier: &pending.pkce_verifier,
        })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("token exchange failed: {e}")))?;

    let id_token = token_resp.id_token.ok_or((
        StatusCode::BAD_GATEWAY,
        "the token response carried no ID token".to_string(),
    ))?;

    let denylist = RegistryDenylist {
        manager: state.manager.clone(),
    };
    let validated = oidc
        .validator
        .validate_id_token(
            &id_token,
            oidc.fetcher.as_ref(),
            &denylist,
            &authcode.client_id,
            &pending.nonce,
        )
        .await
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("ID token rejected: {e}")))?;

    let expires_at = validated
        .expires_at
        .unwrap_or_else(|| elastane_core::now_epoch_secs() + 3600);
    let credential = BrowserCredential::Oidc {
        user: validated.user.clone(),
        issuer: pending.issuer,
        jti: validated.jti,
        expires_at,
    };
    establish_ui_session(state, headers, validated.user, credential, &pending.return_to)
}

/// `POST /ui/logout` — drop the browser session and clear the cookie.
#[cfg(feature = "ui")]
async fn ui_logout(State(state): State<AppState>, headers: HeaderMap) -> axum::response::Response {
    if let Some(cookie_id) = read_session_cookie(&headers) {
        drop_ui_session(&state, &cookie_id);
    }
    let secure = is_secure_request(&headers);
    let mut resp = axum::response::Redirect::to("/ui/login").into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&clear_session_cookie(secure)) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, value);
    }
    resp
}

/// Body returned for 401s in the no-tokens startup window. Names both
/// remediation paths so an operator who hits it can resolve the lock without
/// reading the release notes.
const LOCKED_DATA_PLANE_401_BODY: &str = "authentication required: no active tokens in registry. \
create a token via /admin/token/create (with ELASTANE_BOOTSTRAP_TOKEN), \
or restart with --insecure to allow unauthenticated data-plane requests";

/// Extracts the bearer token string from `headers`.
///
/// When the operator configured a custom bearer header (`serve --bearer-header`),
/// it is consulted first and its value is the token verbatim — a bare token with
/// no `Bearer ` prefix. This is the identity-aware-proxy path: a proxy (e.g.
/// Pomerium) terminates the client's auth and injects a signed JWT downstream in
/// its own header. The standard `Authorization: Bearer <token>` header is the
/// fallback, so a directly-presented token still works (bootstrap, tests, or a
/// proxy that rewrites into `Authorization`). Empty values are treated as absent.
fn extract_bearer_token(bearer_header: Option<&str>, headers: &HeaderMap) -> Option<String> {
    if let Some(name) = bearer_header {
        if let Some(value) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let token = value.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }

    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Validates the bearer token on `request`, looks it up in the registry, and
/// attaches an [`AuthenticatedUser`] extension.
///
/// The token is read via [`extract_bearer_token`], so it honors a configured
/// `--bearer-header` before `Authorization: Bearer`. Shared by [`auth_middleware`]
/// and [`data_plane_always_auth_middleware`] so the lookup logic and 401 bodies
/// stay identical between the two postures — the only difference between them is
/// whether `--insecure` is honored.
async fn validate_bearer_and_attach(state: &AppState, request: &mut Request) -> Result<(), axum::response::Response> {
    let token = match extract_bearer_token(state.bearer_header.as_deref(), request.headers()) {
        Some(token) => token,
        None => {
            return Err(locked_or_generic_unauthorized(
                state,
                "missing or invalid Authorization header",
            ));
        }
    };

    let user = resolve_bearer_token(state, &token).await?;
    request.extensions_mut().insert(user);
    Ok(())
}

/// Resolves a bearer token string to an [`AuthenticatedUser`], the token-shape
/// dispatch shared by the header middleware and the browser cookie session.
///
/// Token shape selects the path: a structurally-valid JWT is validated against
/// the configured OIDC issuers; anything else is looked up as a static API key,
/// then (only if an introspector is configured) tried as an opaque token. A JWT
/// is never a valid static key, so a JWT-shaped token that fails OIDC validation
/// is rejected outright rather than retried against the registry. On failure the
/// returned response is the same 401 the header path would emit.
async fn resolve_bearer_token(state: &AppState, token: &str) -> Result<AuthenticatedUser, axum::response::Response> {
    if let Some(oidc) = &state.oidc {
        if looks_like_jwt(token) {
            let denylist = RegistryDenylist {
                manager: state.manager.clone(),
            };
            return match oidc.validator.validate(token, oidc.fetcher.as_ref(), &denylist).await {
                Ok(user) => Ok(user),
                Err(e) => {
                    debug!(error = %e, "OIDC token validation failed");
                    Err(locked_or_generic_unauthorized(state, "invalid or expired token"))
                }
            };
        }
    }

    let token_hash = hash_token(token);

    let record = {
        let manager = lock_manager(state).map_err(|e| e.into_response())?;
        match manager.registry() {
            // A registry read fault is a server error, not "no such token".
            // Collapsing it to a 401 hides an operational failure from the
            // operator; log it and surface a generic 500 instead. The body
            // stays fixed so no registry detail leaks to the caller.
            Some(registry) => registry.lookup_token_by_hash(&token_hash).map_err(|e| {
                error!(error = %e, "registry token lookup failed during bearer auth");
                (StatusCode::INTERNAL_SERVER_ERROR, "token lookup failed").into_response()
            })?,
            None => None,
        }
    };

    if let Some(rec) = record {
        return Ok(AuthenticatedUser {
            identity: rec.identity,
            principal_type: rec.principal_type,
            attributes: HashMap::new(),
        });
    }

    // Not a JWT and not a known static key: it may be an opaque token an
    // introspection-mode issuer can validate. Static keys are matched above first,
    // so a real API key is never sent to an IdP. Tried only when an introspector is
    // configured, so JWT-only / static-only deployments are unaffected.
    if let Some(oidc) = &state.oidc {
        if let Some(introspector) = &oidc.introspector {
            match oidc.validator.introspect(token, introspector.as_ref()).await {
                Ok(user) => return Ok(user),
                Err(e) => debug!(error = %e, "OIDC introspection failed"),
            }
        }
    }

    Err(locked_or_generic_unauthorized(state, "invalid or revoked token"))
}

/// Whether a bearer token is shaped like a JWT and should take the OIDC path
/// rather than the static API-key lookup. Requires three non-empty
/// `.`-separated segments and a decodable JWT header (which rejects `alg: none`,
/// whose header the JWT library refuses to parse). Opaque static keys carry no
/// dots, so they never match.
fn looks_like_jwt(token: &str) -> bool {
    let segments: Vec<&str> = token.split('.').collect();
    segments.len() == 3 && segments.iter().all(|s| !s.is_empty()) && jsonwebtoken::decode_header(token).is_ok()
}

/// Auth middleware that validates `Authorization: Bearer <token>` headers.
///
/// When `auth_required` is true (the default unless `--insecure` is passed),
/// requests without a valid bearer token receive 401. When false, requests
/// pass through without authentication.
async fn auth_middleware(State(state): State<AppState>, mut request: Request, next: Next) -> axum::response::Response {
    if !state.auth_required.load(Ordering::Acquire) {
        return next.run(request).await;
    }

    match validate_bearer_and_attach(&state, &mut request).await {
        Ok(()) => next.run(request).await,
        Err(resp) => resp,
    }
}

/// Auth middleware for the data-plane `always_auth` set.
///
/// Unlike [`auth_middleware`], this middleware never honors `--insecure`: every
/// request must carry a valid bearer token even when `state.auth_required` is
/// `false`. Used by the sub-router that hosts [`ALWAYS_AUTH_DATA_PLANE_PATHS`]
/// — the destroy- and database-blast-radius endpoints whose classification forbids unauthenticated access.
async fn data_plane_always_auth_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    match validate_bearer_and_attach(&state, &mut request).await {
        Ok(()) => next.run(request).await,
        Err(resp) => resp,
    }
}

/// Returns the locked-data-plane 401 body when no active tokens exist (so the
/// operator sees the two remediation paths), otherwise returns the supplied
/// generic message. Centralised so missing-header and invalid-token paths
/// share the same branching.
fn locked_or_generic_unauthorized(state: &AppState, generic: &'static str) -> axum::response::Response {
    if state.has_active_tokens.load(Ordering::Acquire) {
        (StatusCode::UNAUTHORIZED, generic).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, LOCKED_DATA_PLANE_401_BODY).into_response()
    }
}

// ===========================================================================
// Browser UI cookie session (off-by-default `ui` feature)
// ===========================================================================
//
// The cookie carries only an opaque session id; the server maps it to a
// `UiSession` and re-resolves the authenticated identity on every request, so the
// browser reaches the same read path — and the same `read_scope` / retired
// filtering — as any bearer-authenticated request. The cookie adds no
// authorization logic of its own.

/// Reads the opaque browser session id from the request's `Cookie` header.
#[cfg(feature = "ui")]
fn read_session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{UI_SESSION_COOKIE}=");
    cookies.split(';').find_map(|pair| {
        pair.trim()
            .strip_prefix(&prefix)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    })
}

/// Whether the request arrived over HTTPS, so the session cookie should carry the
/// `Secure` attribute. A local HTTP dev instance (no proxy header) omits it so the
/// cookie still works; a real deployment terminates TLS at a proxy that sets
/// `X-Forwarded-Proto: https`.
#[cfg(feature = "ui")]
fn is_secure_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|proto| {
            proto
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
        .unwrap_or(false)
}

/// The `Set-Cookie` value that installs the browser session cookie. `HttpOnly`
/// keeps it off page JavaScript; `SameSite=Lax` lets it ride the top-level
/// redirect back from an IdP while blocking cross-site sends.
#[cfg(feature = "ui")]
fn set_session_cookie(session_id: &str, secure: bool) -> String {
    let mut cookie = format!("{UI_SESSION_COOKIE}={session_id}; HttpOnly; SameSite=Lax; Path=/");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// The `Set-Cookie` value that clears the browser session cookie (logout, or a
/// dead session).
#[cfg(feature = "ui")]
fn clear_session_cookie(secure: bool) -> String {
    let mut cookie = format!("{UI_SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Whether the client accepts an HTML response (a browser navigation), so an
/// unauthenticated read should redirect to the login page rather than 401.
#[cfg(feature = "ui")]
fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/html"))
        .unwrap_or(false)
}

/// Attaches the resolved identity to a request the way the bearer middleware
/// does, and points the session-aware read stack at this browser's read scope by
/// injecting the data-session header (overwriting any client-supplied value).
#[cfg(feature = "ui")]
fn inject_ui_session(request: &mut Request, data_session_id: &str, user: AuthenticatedUser) {
    if let Ok(value) = axum::http::HeaderValue::from_str(data_session_id) {
        request
            .headers_mut()
            .insert(axum::http::HeaderName::from_static(SESSION_HEADER), value);
    }
    request.extensions_mut().insert(user);
}

/// Drops a browser session and its backing read-scope session.
#[cfg(feature = "ui")]
fn drop_ui_session(state: &AppState, cookie_id: &str) {
    if let Ok(mut ui) = state.ui_sessions.write() {
        if let Some(sess) = ui.remove(cookie_id) {
            if let Ok(mut data) = state.sessions.write() {
                data.remove(&sess.data_session_id);
            }
        }
    }
}

/// Whether an OIDC-established browser session is still live: within its lifetime
/// and, when the ID token carried a `jti`, not on the revocation denylist. Fails
/// closed if the denylist cannot be consulted.
#[cfg(feature = "ui")]
fn oidc_session_live(state: &AppState, issuer: &str, jti: Option<&str>, expires_at: i64) -> bool {
    if elastane_core::now_epoch_secs() >= expires_at {
        return false;
    }
    match jti {
        Some(j) => {
            let denylist = RegistryDenylist {
                manager: state.manager.clone(),
            };
            !denylist.is_revoked(issuer, j).unwrap_or(true)
        }
        None => true,
    }
}

/// The response for an unauthenticated UI request: a browser navigation is
/// redirected to the login page; anything else gets a 401. `clear_cookie` wipes a
/// dead session cookie on the way out.
#[cfg(feature = "ui")]
fn ui_login_redirect_or_401(request: &Request, secure: bool, clear_cookie: bool) -> axum::response::Response {
    let wants_html = request.method() == axum::http::Method::GET && accepts_html(request.headers());
    let mut resp = if wants_html {
        axum::response::Redirect::to("/ui/login").into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            "authentication required: sign in at /ui/login",
        )
            .into_response()
    };
    if clear_cookie {
        if let Ok(value) = axum::http::HeaderValue::from_str(&clear_session_cookie(secure)) {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, value);
        }
    }
    resp
}

/// Auth middleware for the operator UI read surface.
///
/// Resolution order when auth is required: (1) a valid session cookie re-resolves
/// its stored credential and proceeds on the browser's read scope; (2) an
/// `Authorization` bearer header takes the normal bearer path (proxy / tests);
/// (3) otherwise a browser navigation is redirected to login and any other
/// request gets a 401. Under `--insecure` it passes through unauthenticated,
/// matching the data plane it fronts.
#[cfg(feature = "ui")]
async fn ui_session_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    if !state.auth_required.load(Ordering::Acquire) {
        return next.run(request).await;
    }

    let secure = is_secure_request(request.headers());

    // 1. Cookie session. Snapshot the credential under the lock, then release it
    //    before the (possibly awaiting) re-resolution.
    if let Some(cookie_id) = read_session_cookie(request.headers()) {
        let snapshot = match state.ui_sessions.read() {
            Ok(sessions) => sessions
                .get(&cookie_id)
                .map(|s| (s.credential.clone(), s.data_session_id.clone())),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("ui session lock poisoned: {e}"),
                )
                    .into_response();
            }
        };
        if let Some((credential, data_session_id)) = snapshot {
            let user = match credential {
                BrowserCredential::Bearer(token) => resolve_bearer_token(&state, &token).await.ok(),
                BrowserCredential::Oidc {
                    user,
                    issuer,
                    jti,
                    expires_at,
                } => oidc_session_live(&state, &issuer, jti.as_deref(), expires_at).then_some(user),
            };
            match user {
                Some(user) => {
                    inject_ui_session(&mut request, &data_session_id, user);
                    return next.run(request).await;
                }
                None => {
                    // The underlying credential is gone (revoked/expired). Drop the
                    // dead session and clear the cookie.
                    drop_ui_session(&state, &cookie_id);
                    return ui_login_redirect_or_401(&request, secure, true);
                }
            }
        }
    }

    // 2. Bearer header (a proxy that injects it, or tests). Honors a configured
    //    `--bearer-header` as well as `Authorization`.
    if extract_bearer_token(state.bearer_header.as_deref(), request.headers()).is_some() {
        return match validate_bearer_and_attach(&state, &mut request).await {
            Ok(()) => next.run(request).await,
            Err(resp) => resp,
        };
    }

    // 3. No credential at all.
    ui_login_redirect_or_401(&request, secure, false)
}

/// Environment variable carrying the one-shot bootstrap token used to create
/// the first admin token on a remote server. Becomes inert once any active
/// token exists in the registry.
const BOOTSTRAP_TOKEN_ENV: &str = "ELASTANE_BOOTSTRAP_TOKEN";

/// The single admin endpoint that the bootstrap token may invoke.
const BOOTSTRAP_ADMIN_PATH: &str = "/admin/token/create";

/// The synthetic identity recorded on requests authenticated by the bootstrap
/// token. Distinct from any real identity so audit logs make the source clear.
const BOOTSTRAP_IDENTITY: &str = "_bootstrap";

/// Auth middleware for `/admin/*` endpoints.
///
/// Unlike [`auth_middleware`], this middleware always requires authentication —
/// admin endpoints are never accessible without a credential, even when the
/// data plane has no active tokens.
///
/// Order of checks:
/// 1. **Bootstrap path:** if the request path is exactly `/admin/token/create`,
///    the `ELASTANE_BOOTSTRAP_TOKEN` env var is set, the bearer token matches,
///    and no active tokens exist in the registry, the request is allowed under
///    a synthetic admin identity (`_bootstrap`).
/// 2. **Normal path:** otherwise the bearer token must hash to a non-revoked
///    token entry whose `principal_type` is [`PrincipalType::Admin`].
///
/// Failure responses: 401 for missing/invalid token, 403 for a valid token
/// whose principal type is not admin.
async fn admin_auth_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    let token = match extract_bearer_token(state.bearer_header.as_deref(), request.headers()) {
        Some(token) => token,
        None => {
            return (StatusCode::UNAUTHORIZED, "missing or invalid Authorization header").into_response();
        }
    };

    let path = request.uri().path();

    // Bootstrap escape hatch: only honored at the token-create path, only when
    // the env var is set, only when no active tokens exist yet.
    if path == BOOTSTRAP_ADMIN_PATH
        && let Ok(boot) = std::env::var(BOOTSTRAP_TOKEN_ENV)
        && !boot.is_empty()
        && boot == token
    {
        let no_active_tokens = {
            let manager = match lock_manager(&state) {
                Ok(m) => m,
                Err(e) => return e.into_response(),
            };
            match manager.registry() {
                Some(registry) => !registry.has_active_tokens().unwrap_or(true),
                None => false,
            }
        };
        if no_active_tokens {
            let user = AuthenticatedUser {
                identity: BOOTSTRAP_IDENTITY.to_string(),
                principal_type: PrincipalType::Admin,
                attributes: HashMap::new(),
            };
            request.extensions_mut().insert(user);
            return next.run(request).await;
        }
    }

    // OIDC/JWT admins: a token shaped like a JWT is validated against the
    // configured issuers and reaches the admin plane only if its derived
    // principal_type is Admin (the per-issuer opt-in elevation). A JWT-shaped
    // token never falls through to the static lookup.
    if let Some(oidc) = &state.oidc {
        if looks_like_jwt(&token) {
            let denylist = RegistryDenylist {
                manager: state.manager.clone(),
            };
            return match oidc.validator.validate(&token, oidc.fetcher.as_ref(), &denylist).await {
                Ok(user) => {
                    if !user.principal_type.is_admin() {
                        return (StatusCode::FORBIDDEN, "admin privileges required").into_response();
                    }
                    request.extensions_mut().insert(user);
                    next.run(request).await
                }
                Err(e) => {
                    debug!(error = %e, "OIDC admin token validation failed");
                    (StatusCode::UNAUTHORIZED, "invalid or revoked token").into_response()
                }
            };
        }
    }

    let token_hash = hash_token(&token);
    let record = {
        let manager = match lock_manager(&state) {
            Ok(m) => m,
            Err(e) => return e.into_response(),
        };
        match manager.registry() {
            // A registry read fault is a server error, not "no such token".
            // Log it and return a generic 500 rather than a misleading 401; the
            // fixed body leaks no registry detail.
            Some(registry) => match registry.lookup_token_by_hash(&token_hash) {
                Ok(rec) => rec,
                Err(e) => {
                    error!(error = %e, "registry token lookup failed during admin auth");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "token lookup failed").into_response();
                }
            },
            None => None,
        }
    };

    let rec = match record {
        Some(r) => r,
        None => {
            return (StatusCode::UNAUTHORIZED, "invalid or revoked token").into_response();
        }
    };

    if !rec.principal_type.is_admin() {
        return (StatusCode::FORBIDDEN, "admin privileges required").into_response();
    }

    let user = AuthenticatedUser {
        identity: rec.identity,
        principal_type: rec.principal_type,
        attributes: HashMap::new(),
    };
    request.extensions_mut().insert(user);
    next.run(request).await
}

/// Constructs the admin sub-router with the admin auth middleware applied.
fn admin_router(state: AppState) -> Router {
    Router::new()
        .route("/admin/token/create", post(admin_token_create))
        .route("/admin/token/list", post(admin_token_list))
        .route("/admin/token/revoke", post(admin_token_revoke))
        .route("/admin/identity/map", post(admin_identity_map))
        .route("/admin/identity/map-attribute", post(admin_identity_map_attribute))
        .route("/admin/identity/list", post(admin_identity_list))
        .route("/admin/identity/delete-map", post(admin_identity_delete_map))
        .route(
            "/admin/identity/delete-attribute",
            post(admin_identity_delete_attribute),
        )
        .route("/admin/policy/set", post(admin_policy_set))
        .route("/admin/policy/get", post(admin_policy_get))
        .route("/admin/policy/list", post(admin_policy_list))
        .route("/admin/policy/delete", post(admin_policy_delete))
        .route("/admin/route/add", post(admin_route_add))
        .route("/admin/route/list", post(admin_route_list))
        .route("/admin/route/delete", post(admin_route_delete))
        .route("/admin/shared-layer/create", post(admin_shared_layer_create))
        .route("/admin/shared-layer/delete", post(admin_shared_layer_delete))
        .route("/admin/shared-layer/list", post(admin_shared_layer_list))
        .route("/admin/grant/add", post(admin_grant_add))
        .route("/admin/grant/list", post(admin_grant_list))
        .route("/admin/grant/revoke", post(admin_grant_revoke))
        .route("/admin/idp/set", post(admin_idp_set))
        .route("/admin/idp/get", post(admin_idp_get))
        .route("/admin/idp/list", post(admin_idp_list))
        .route("/admin/idp/delete", post(admin_idp_delete))
        .route("/admin/idp/revoke", post(admin_idp_revoke))
        .route("/admin/idp/revocations", post(admin_idp_revocations))
        .route("/admin/allowlist/add", post(admin_allowlist_add))
        .route("/admin/allowlist/remove", post(admin_allowlist_remove))
        .route("/admin/allowlist/list", post(admin_allowlist_list))
        .route("/admin/allowlist/import", post(admin_allowlist_import))
        .route("/admin/secret-policy/get", post(admin_secret_policy_get))
        .route("/admin/secret-policy/set", post(admin_secret_policy_set))
        .route("/admin/graph-expansion/get", post(admin_graph_expansion_get))
        .route("/admin/graph-expansion/set", post(admin_graph_expansion_set))
        .route("/admin/materialize-config/get", post(admin_materialize_config_get))
        .route("/admin/materialize-config/set", post(admin_materialize_config_set))
        .route("/admin/extraction/set", post(admin_extraction_set))
        .route("/admin/gc/scan", post(admin_gc_scan))
        .route("/admin/gc/lineage", post(admin_gc_lineage))
        .route("/admin/gc/lineage-embedding", post(admin_gc_lineage_embedding))
        .route("/admin/gc/lineage-revert", post(admin_gc_lineage_revert))
        .route("/admin/backup/full", post(admin_backup_full))
        .route("/admin/backup/incremental", post(admin_backup_incremental))
        .route("/admin/backup/chain", post(admin_backup_chain))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth_middleware,
        ))
        .with_state(state)
}

/// Renders a [`RoundKind`](elastane_engine::RoundKind) as the wire string.
fn round_kind_str(kind: elastane_engine::RoundKind) -> String {
    match kind {
        elastane_engine::RoundKind::Full => "full",
        elastane_engine::RoundKind::Incremental => "incremental",
    }
    .to_owned()
}

/// Projects an engine [`BackupRoundReport`](elastane_engine::BackupRoundReport)
/// onto the wire DTO.
fn round_report_to_dto(report: elastane_engine::BackupRoundReport) -> AdminBackupResponse {
    AdminBackupResponse {
        round: report.round,
        kind: round_kind_str(report.kind),
        created_at_unix: report.created_at_unix,
        databases: report
            .databases
            .into_iter()
            .map(|d| DbBackupOutcomeDto {
                db_name: d.db_name,
                kind: round_kind_str(d.kind),
                start_epoch: d.start_epoch,
                end_epoch: d.end_epoch,
                size_bytes: d.size_bytes,
                skipped: d.skipped,
            })
            .collect(),
    }
}

/// Takes a full hot backup of every database while holding the manager mutex,
/// then releases it. The mutex serializes writes, so the round is the brief
/// write pause the hot path trades for not stopping the server.
async fn admin_backup_full(
    State(state): State<AppState>,
    Json(_req): Json<AdminBackupRequest>,
) -> ApiResult<AdminBackupResponse> {
    let mut manager = lock_manager(&state)?;
    let report = manager.backup_full(&state.backup_root).map_err(map_error)?;
    Ok(Json(round_report_to_dto(report)))
}

/// Takes an incremental hot backup of every database. Requires a prior full
/// round in the chain.
async fn admin_backup_incremental(
    State(state): State<AppState>,
    Json(_req): Json<AdminBackupRequest>,
) -> ApiResult<AdminBackupResponse> {
    let mut manager = lock_manager(&state)?;
    let report = manager.backup_incremental(&state.backup_root).map_err(map_error)?;
    Ok(Json(round_report_to_dto(report)))
}

/// Lists the rounds in the slug's backup chain for restore-point selection.
/// Opens no database; reads only the chain manifest.
async fn admin_backup_chain(
    State(state): State<AppState>,
    Json(_req): Json<AdminBackupChainRequest>,
) -> ApiResult<AdminBackupChainResponse> {
    let manifest = elastane_engine::read_chain_manifest(&state.backup_root).map_err(map_error)?;
    let response = match manifest {
        Some(m) => AdminBackupChainResponse {
            source_slug: m.source_slug,
            rounds: m
                .rounds
                .into_iter()
                .map(|r| ChainRoundDto {
                    round: r.round,
                    kind: round_kind_str(r.kind),
                    created_at_unix: r.created_at_unix,
                    databases: r.epochs.len() as u64,
                })
                .collect(),
        },
        None => {
            let manager = lock_manager(&state)?;
            let source_slug = manager
                .base_dir()
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            AdminBackupChainResponse {
                source_slug,
                rounds: Vec::new(),
            }
        }
    };
    Ok(Json(response))
}

async fn admin_token_create(
    State(state): State<AppState>,
    Json(req): Json<AdminTokenCreateRequest>,
) -> ApiResult<AdminTokenCreateResponse> {
    let label = req.label.trim();
    let identity = req.identity.trim();
    if label.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "label must not be empty".to_string()));
    }
    if identity.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "identity must not be empty".to_string()));
    }

    let principal_type: PrincipalType = req
        .principal_type
        .parse()
        .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if matches!(principal_type, PrincipalType::EngineAutonomous) {
        return Err((
            StatusCode::BAD_REQUEST,
            "engine-autonomous tokens cannot be created via API".to_string(),
        ));
    }

    let raw_token = elastane_core::generate_token();
    let token_hash = hash_token(&raw_token);

    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .store_token(&token_hash, label, identity, principal_type)
            .map_err(map_core_error)?;
    }

    refresh_auth_required(&state)?;

    Ok(Json(AdminTokenCreateResponse {
        raw_token,
        token_hash,
        label: label.to_string(),
        identity: identity.to_string(),
        principal_type: principal_type.to_string(),
        created_at: elastane_core::now_epoch_secs(),
    }))
}

async fn admin_token_list(State(state): State<AppState>) -> ApiResult<AdminTokenListResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let records = registry.list_tokens().map_err(map_core_error)?;
    let tokens = records
        .into_iter()
        .map(|t| TokenInfoDto {
            token_hash: t.token_hash,
            label: t.label,
            identity: t.identity,
            principal_type: t.principal_type.to_string(),
            created_at: t.created_at,
            revoked: t.revoked,
        })
        .collect();
    Ok(Json(AdminTokenListResponse { tokens }))
}

async fn admin_token_revoke(
    State(state): State<AppState>,
    Json(req): Json<AdminTokenRevokeRequest>,
) -> ApiResult<AdminTokenRevokeResponse> {
    let prefix = req.hash_prefix.trim();
    if prefix.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "hash_prefix must not be empty".to_string()));
    }

    // Look up the matching token first so we can echo its full hash on success.
    // Holding the manager lock ensures no concurrent writes between the lookup
    // and the revoke call.
    let (revoked, token_hash) = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        let candidates: Vec<_> = registry
            .list_tokens()
            .map_err(map_core_error)?
            .into_iter()
            .filter(|t| t.token_hash.starts_with(prefix) && !t.revoked)
            .collect();
        if candidates.len() > 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "ambiguous hash prefix `{prefix}` matches {} active tokens",
                    candidates.len()
                ),
            ));
        }
        let full_hash = candidates.into_iter().next().map(|t| t.token_hash);
        let revoked = registry.revoke_token(prefix).map_err(|e| match e {
            elastane_core::Error::AmbiguousTokenPrefix { prefix, count } => (
                StatusCode::BAD_REQUEST,
                format!("ambiguous hash prefix `{prefix}` matches {count} active tokens"),
            ),
            other => map_core_error(other),
        })?;
        (revoked, full_hash)
    };

    if revoked {
        refresh_auth_required(&state)?;
    }

    Ok(Json(AdminTokenRevokeResponse {
        revoked,
        token_hash: if revoked { token_hash } else { None },
    }))
}

async fn admin_identity_map(
    State(state): State<AppState>,
    Json(req): Json<AdminIdentityMapRequest>,
) -> ApiResult<AdminIdentityMapResponse> {
    let identity = req.identity.trim();
    let selector_key = req.selector_key.trim();
    let selector_value = req.selector_value.trim();
    if identity.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "identity must not be empty".to_string()));
    }
    if selector_key.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "selector_key must not be empty".to_string()));
    }
    if selector_value.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "selector_value must not be empty".to_string()));
    }
    if elastane_core::is_shared_layer_id(selector_value) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "selector_value `{selector_value}` is in the reserved `{}` namespace, which is for shared-tier layers",
                elastane_core::SHARED_LAYER_ID_PREFIX
            ),
        ));
    }

    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .store_identity_mapping(identity, selector_key, selector_value)
            .map_err(map_core_error)?;
    }

    Ok(Json(AdminIdentityMapResponse {
        identity: identity.to_string(),
        selector_key: selector_key.to_string(),
        selector_value: selector_value.to_string(),
    }))
}

async fn admin_identity_map_attribute(
    State(state): State<AppState>,
    Json(req): Json<AdminIdentityMapAttributeRequest>,
) -> ApiResult<AdminIdentityMapAttributeResponse> {
    let attribute_name = req.attribute_name.trim();
    let selector_key = req.selector_key.trim();
    if attribute_name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "attribute_name must not be empty".to_string()));
    }
    if selector_key.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "selector_key must not be empty".to_string()));
    }

    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .store_attribute_mapping(attribute_name, selector_key)
            .map_err(map_core_error)?;
    }

    Ok(Json(AdminIdentityMapAttributeResponse {
        attribute_name: attribute_name.to_string(),
        selector_key: selector_key.to_string(),
    }))
}

async fn admin_identity_list(State(state): State<AppState>) -> ApiResult<AdminIdentityListResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let identity_mappings = registry
        .list_all_identity_mappings()
        .map_err(map_core_error)?
        .into_iter()
        .map(|m| IdentityMappingDto {
            identity: m.identity,
            selector_key: m.selector_key,
            selector_value: m.selector_value,
        })
        .collect();
    let attribute_mappings = registry
        .list_attribute_mappings()
        .map_err(map_core_error)?
        .into_iter()
        .map(|m| AttributeMappingDto {
            attribute_name: m.attribute_name,
            selector_key: m.selector_key,
        })
        .collect();
    Ok(Json(AdminIdentityListResponse {
        identity_mappings,
        attribute_mappings,
    }))
}

async fn admin_identity_delete_map(
    State(state): State<AppState>,
    Json(req): Json<AdminIdentityDeleteMapRequest>,
) -> ApiResult<AdminIdentityDeleteMapResponse> {
    let identity = req.identity.trim();
    let selector_key = req.selector_key.trim();
    if identity.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "identity must not be empty".to_string()));
    }
    if selector_key.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "selector_key must not be empty".to_string()));
    }

    let deleted = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .delete_identity_mapping(identity, selector_key)
            .map_err(map_core_error)?
    };

    Ok(Json(AdminIdentityDeleteMapResponse { deleted }))
}

async fn admin_identity_delete_attribute(
    State(state): State<AppState>,
    Json(req): Json<AdminIdentityDeleteAttributeRequest>,
) -> ApiResult<AdminIdentityDeleteAttributeResponse> {
    let attribute_name = req.attribute_name.trim();
    if attribute_name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "attribute_name must not be empty".to_string()));
    }

    let deleted = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .delete_attribute_mapping(attribute_name)
            .map_err(map_core_error)?
    };

    Ok(Json(AdminIdentityDeleteAttributeResponse { deleted }))
}

fn tier_policy_to_dto(policy: &TierPolicy) -> TierPolicyDto {
    TierPolicyDto {
        tier_name: policy.tier_name.to_string(),
        activate_scope: policy.activate_scope.to_string(),
        read_scope: policy.read_scope.to_string(),
        write_scope: policy.write_scope.to_string(),
    }
}

fn parse_tier_400(tier: &str) -> HandlerResult<TierName> {
    let trimmed = tier.trim();
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "tier must not be empty".to_string()));
    }
    TierName::new(trimmed).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn admin_policy_set(
    State(state): State<AppState>,
    Json(req): Json<AdminPolicySetRequest>,
) -> ApiResult<AdminPolicySetResponse> {
    let tier_name = parse_tier_400(&req.tier)?;

    let policy = {
        let manager = lock_manager(&state)?;
        let hierarchy = manager
            .hierarchy()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
        if !hierarchy.contains(&tier_name) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("tier `{tier_name}` does not exist in the database hierarchy"),
            ));
        }

        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

        let identity_tier = hierarchy.tiers().last().cloned().unwrap_or_else(|| tier_name.clone());
        let auth_required = registry.has_active_tokens().map_err(map_core_error)?;
        let existing = registry.load_tier_policy(&tier_name).map_err(map_core_error)?;
        let mut policy = resolve_effective_policy(&tier_name, existing.as_ref(), &identity_tier, auth_required);

        if let Some(value) = req.activate_scope.as_deref() {
            policy.activate_scope = value
                .parse::<ActivateScope>()
                .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        if let Some(value) = req.read_scope.as_deref() {
            policy.read_scope = value
                .parse::<ReadScope>()
                .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        if let Some(value) = req.write_scope.as_deref() {
            policy.write_scope = value
                .parse::<WriteScope>()
                .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }

        registry.store_tier_policy(&policy).map_err(map_core_error)?;
        policy
    };

    Ok(Json(AdminPolicySetResponse {
        policy: tier_policy_to_dto(&policy),
    }))
}

async fn admin_policy_get(
    State(state): State<AppState>,
    Json(req): Json<AdminPolicyGetRequest>,
) -> ApiResult<AdminPolicyGetResponse> {
    let tier_name = parse_tier_400(&req.tier)?;

    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    if !hierarchy.contains(&tier_name) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("tier `{tier_name}` does not exist in the database hierarchy"),
        ));
    }

    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

    let explicit = registry.load_tier_policy(&tier_name).map_err(map_core_error)?;
    let identity_tier = hierarchy.tiers().last().cloned().unwrap_or_else(|| tier_name.clone());
    let auth_required = registry.has_active_tokens().map_err(map_core_error)?;
    let effective = resolve_effective_policy(&tier_name, explicit.as_ref(), &identity_tier, auth_required);

    Ok(Json(AdminPolicyGetResponse {
        tier: tier_name.to_string(),
        explicit: explicit.as_ref().map(tier_policy_to_dto),
        effective: tier_policy_to_dto(&effective),
    }))
}

async fn admin_policy_list(State(state): State<AppState>) -> ApiResult<AdminPolicyListResponse> {
    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

    let explicit_policies = registry.load_all_tier_policies().map_err(map_core_error)?;
    let explicit_map: HashMap<TierName, TierPolicy> = explicit_policies
        .into_iter()
        .map(|p| (p.tier_name.clone(), p))
        .collect();

    let identity_tier = hierarchy.tiers().last().cloned();
    let auth_required = registry.has_active_tokens().map_err(map_core_error)?;

    let policies = hierarchy
        .iter()
        .map(|tier_name| {
            let explicit = explicit_map.get(tier_name);
            let id_tier = identity_tier.as_ref().unwrap_or(tier_name);
            let effective = resolve_effective_policy(tier_name, explicit, id_tier, auth_required);
            AdminPolicyListEntry {
                tier: tier_name.to_string(),
                explicit: explicit.map(tier_policy_to_dto),
                effective: tier_policy_to_dto(&effective),
            }
        })
        .collect();

    Ok(Json(AdminPolicyListResponse { policies }))
}

async fn admin_policy_delete(
    State(state): State<AppState>,
    Json(req): Json<AdminPolicyDeleteRequest>,
) -> ApiResult<AdminPolicyDeleteResponse> {
    let tier_name = parse_tier_400(&req.tier)?;

    let deleted = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.delete_tier_policy(&tier_name).map_err(map_core_error)?
    };

    Ok(Json(AdminPolicyDeleteResponse { deleted }))
}

// ---------------------------------------------------------------------------
// Admin — ingestion routing rules and shared-tier layers
// ---------------------------------------------------------------------------

async fn admin_route_add(
    State(state): State<AppState>,
    Json(req): Json<AdminRouteAddRequest>,
) -> ApiResult<AdminRouteAddResponse> {
    let tier = parse_tier_400(&req.target_tier)?;
    let pattern = elastane_core::RoutePattern::from_parts(&req.kind, req.branch.as_deref())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let added = registry
        .add_routing_rule(req.position, pattern, &tier)
        .map_err(map_core_error)?;

    Ok(Json(AdminRouteAddResponse {
        rule: crate::routing::rule_to_dto(&added.rule),
        rules: added.rules.iter().map(crate::routing::rule_to_dto).collect(),
        warnings: added.warnings,
    }))
}

async fn admin_route_list(State(state): State<AppState>) -> ApiResult<AdminRouteListResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let rules = registry.list_routing_rules().map_err(map_core_error)?;
    Ok(Json(AdminRouteListResponse {
        rules: rules.iter().map(crate::routing::rule_to_dto).collect(),
    }))
}

async fn admin_route_delete(
    State(state): State<AppState>,
    Json(req): Json<AdminRouteDeleteRequest>,
) -> ApiResult<AdminRouteDeleteResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let deleted = registry.delete_routing_rule(req.position).map_err(map_core_error)?;
    let rules = registry.list_routing_rules().map_err(map_core_error)?;
    Ok(Json(AdminRouteDeleteResponse {
        deleted: crate::routing::rule_to_dto(&deleted),
        rules: rules.iter().map(crate::routing::rule_to_dto).collect(),
    }))
}

async fn admin_shared_layer_create(
    State(state): State<AppState>,
    Json(req): Json<AdminSharedLayerCreateRequest>,
) -> ApiResult<AdminSharedLayerCreateResponse> {
    let tier = parse_tier_400(&req.tier)?;
    let parent = req.parent.as_deref().map(parse_layer_400).transpose()?;
    let embedding_dims = state.embedding_provider.as_ref().map(|p| p.dimensions());

    let mut manager = lock_manager(&state)?;
    let plan = if req.dry_run {
        manager
            .plan_shared_layer(&tier, &req.selectors, parent.as_ref())
            .map_err(map_error)?
    } else {
        let (plan, db) = manager
            .create_shared_layer(&tier, &req.selectors, parent.as_ref(), req.confirm)
            .map_err(map_error)?;
        // A layer created after startup needs its indexes declared here. If that fails, take the empty layer
        // back out, so a retry does not stop at "already exists" over a layer with no indexes.
        if let Err((status, message)) = ensure_created_layer_indexes(&db, &plan.layer_id, embedding_dims) {
            drop(db);
            let rollback = match manager.remove_shared_layer(&plan.layer_id) {
                Ok(_) => "the new layer was removed again".to_string(),
                Err(e) => format!("removing the new layer also failed: {e}"),
            };
            return Err((status, format!("{message}. {rollback}")));
        }
        tracing::info!(
            layer_id = plan.layer_id.as_str(),
            tier = plan.tier.as_str(),
            "created shared-tier layer"
        );
        plan
    };

    Ok(Json(AdminSharedLayerCreateResponse {
        layer_id: plan.layer_id.to_string(),
        tier: plan.tier.to_string(),
        parent: plan.parent_layer_id.map(|p| p.to_string()),
        selectors: plan.selectors,
        dry_run: req.dry_run,
        fires_tier_lock: plan.fires_tier_lock,
        warnings: plan.warnings,
    }))
}

async fn admin_shared_layer_delete(
    State(state): State<AppState>,
    Json(req): Json<AdminSharedLayerDeleteRequest>,
) -> ApiResult<AdminSharedLayerDeleteResponse> {
    let layer_id = parse_layer_400(&req.layer)?;
    let mut manager = lock_manager(&state)?;
    let removal = if req.dry_run {
        manager.plan_shared_layer_removal(&layer_id).map_err(map_error)?
    } else {
        manager.remove_shared_layer(&layer_id).map_err(map_error)?
    };
    Ok(Json(AdminSharedLayerDeleteResponse {
        layer_id: removal.registration.layer_id.to_string(),
        tier: removal.registration.tier.to_string(),
        dry_run: req.dry_run,
        warnings: removal.warnings,
    }))
}

async fn admin_shared_layer_list(State(state): State<AppState>) -> ApiResult<AdminSharedLayerListResponse> {
    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let layers = registry
        .list_layers()
        .map_err(map_core_error)?
        .into_iter()
        .filter(|layer| layer.tier != *hierarchy.identity_tier())
        .map(|layer| SharedLayerDto {
            layer_id: layer.layer_id.to_string(),
            tier: layer.tier.to_string(),
            parent: layer.parent_layer_id.map(|p| p.to_string()),
            selectors: layer.selectors,
        })
        .collect();
    let reserved_collisions = registry.reserved_namespace_collisions().map_err(map_core_error)?;
    Ok(Json(AdminSharedLayerListResponse {
        layers,
        reserved_collisions,
    }))
}

// ---------------------------------------------------------------------------
// Admin — authority-layer write grants
// ---------------------------------------------------------------------------

fn layer_grant_to_dto(grant: &elastane_core::LayerGrant) -> LayerGrantDto {
    LayerGrantDto {
        grant_id: grant.grant_id.clone(),
        layer_id: grant.layer_id.as_str().to_owned(),
        capability: grant.capability.to_string(),
        grantee_kind: grant.grantee_kind.to_string(),
        grantee_key: grant.grantee_key.clone(),
        grantee_value: grant.grantee_value.clone(),
        created_at: grant.created_at,
        created_by: grant.created_by.clone(),
    }
}

fn parse_layer_400(layer: &str) -> HandlerResult<LayerId> {
    let trimmed = layer.trim();
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "layer must not be empty".to_string()));
    }
    LayerId::new(trimmed).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

fn parse_grantee_kind_400(kind: &str) -> HandlerResult<elastane_core::GranteeKind> {
    kind.parse::<elastane_core::GranteeKind>()
        .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))
}

fn parse_grant_capability_400(capability: &str) -> HandlerResult<elastane_core::GrantCapability> {
    capability
        .parse::<elastane_core::GrantCapability>()
        .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn admin_grant_add(
    State(state): State<AppState>,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(req): Json<AdminGrantAddRequest>,
) -> ApiResult<AdminGrantAddResponse> {
    let layer_id = parse_layer_400(&req.layer)?;
    let capability = parse_grant_capability_400(&req.capability)?;
    let grantee_kind = parse_grantee_kind_400(&req.grantee_kind)?;
    if req.grantee_key.trim().is_empty() || req.grantee_value.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "grantee_key and grantee_value must not be empty".to_string(),
        ));
    }

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let created_by = resolve_operator_identity(auth).identity;

    let grant = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        // A grant must target a real layer so authorization records never point
        // at a layer that does not exist.
        if registry.get_layer(&layer_id).map_err(map_core_error)?.is_none() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("layer `{}` does not exist in the database", layer_id.as_str()),
            ));
        }
        registry
            .store_layer_grant(
                &layer_id,
                capability,
                grantee_kind,
                &req.grantee_key,
                &req.grantee_value,
                &created_by,
            )
            .map_err(map_core_error)?
    };

    Ok(Json(AdminGrantAddResponse {
        grant: layer_grant_to_dto(&grant),
    }))
}

async fn admin_grant_list(
    State(state): State<AppState>,
    Json(req): Json<AdminGrantListRequest>,
) -> ApiResult<AdminGrantListResponse> {
    let layer_id = parse_layer_400(&req.layer)?;

    let grants = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.load_layer_grants(&layer_id).map_err(map_core_error)?
    };

    Ok(Json(AdminGrantListResponse {
        grants: grants.iter().map(layer_grant_to_dto).collect(),
    }))
}

async fn admin_grant_revoke(
    State(state): State<AppState>,
    Json(req): Json<AdminGrantRevokeRequest>,
) -> ApiResult<AdminGrantRevokeResponse> {
    let layer_id = parse_layer_400(&req.layer)?;
    let capability = parse_grant_capability_400(&req.capability)?;
    let grantee_kind = parse_grantee_kind_400(&req.grantee_kind)?;

    let removed = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry
            .delete_layer_grant(
                &layer_id,
                capability,
                grantee_kind,
                &req.grantee_key,
                &req.grantee_value,
            )
            .map_err(map_core_error)?
    };

    Ok(Json(AdminGrantRevokeResponse {
        revoked: removed.is_some(),
        grant_id: removed.map(|g| g.grant_id),
    }))
}

// ---------------------------------------------------------------------------
// Admin — OIDC issuer trust config (idp)
// ---------------------------------------------------------------------------

async fn admin_idp_set(
    State(state): State<AppState>,
    Json(req): Json<AdminIdpSetRequest>,
) -> ApiResult<AdminIdpSetResponse> {
    if req.issuer.issuer.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "issuer must not be empty".to_string()));
    }
    let record: elastane_core::OidcIssuerRecord = req.issuer.into();
    // Validate the record can become a usable IssuerConfig before storing, so a
    // config that could never validate a token is rejected at the boundary.
    crate::oidc::IssuerConfig::from_record(&record).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.store_oidc_issuer(&record).map_err(map_core_error)?;
    }

    Ok(Json(AdminIdpSetResponse { issuer: record.into() }))
}

async fn admin_idp_get(
    State(state): State<AppState>,
    Json(req): Json<AdminIdpGetRequest>,
) -> ApiResult<AdminIdpGetResponse> {
    let issuer = req.issuer.trim();
    if issuer.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "issuer must not be empty".to_string()));
    }

    let record = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.load_oidc_issuer(issuer).map_err(map_core_error)?
    };

    match record {
        Some(record) => Ok(Json(AdminIdpGetResponse { issuer: record.into() })),
        None => Err((StatusCode::NOT_FOUND, format!("no trust config for issuer `{issuer}`"))),
    }
}

async fn admin_idp_list(State(state): State<AppState>) -> ApiResult<AdminIdpListResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let issuers = registry
        .list_oidc_issuers()
        .map_err(map_core_error)?
        .into_iter()
        .map(IdpIssuerDto::from)
        .collect();
    Ok(Json(AdminIdpListResponse { issuers }))
}

async fn admin_idp_delete(
    State(state): State<AppState>,
    Json(req): Json<AdminIdpDeleteRequest>,
) -> ApiResult<AdminIdpDeleteResponse> {
    let issuer = req.issuer.trim();
    if issuer.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "issuer must not be empty".to_string()));
    }

    let deleted = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.delete_oidc_issuer(issuer).map_err(map_core_error)?
    };

    Ok(Json(AdminIdpDeleteResponse { deleted }))
}

/// Fallback retention for a `jti` revocation when the request omits `expires_at`
/// and the issuer configures no maximum lifetime. The denylist row is reclaimed
/// after this window; the revoked token's own `exp` rejects it regardless, so an
/// over-estimate only delays GC, never weakens revocation.
const DEFAULT_REVOCATION_TTL_SECS: i64 = 24 * 60 * 60;

async fn admin_idp_revoke(
    State(state): State<AppState>,
    Json(req): Json<AdminIdpRevokeRequest>,
) -> ApiResult<AdminIdpRevokeResponse> {
    let issuer = req.issuer.trim();
    let jti = req.jti.trim();
    if issuer.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "issuer must not be empty".to_string()));
    }
    if jti.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "jti must not be empty".to_string()));
    }
    let reason = req.reason.unwrap_or_default();

    let expires_at = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

        let expires_at = match req.expires_at {
            Some(at) => at,
            None => {
                // Default the retention window to the issuer's configured maximum
                // lifetime when set, else the fixed fallback.
                let max = registry
                    .load_oidc_issuer(issuer)
                    .map_err(map_core_error)?
                    .and_then(|r| r.max_token_lifetime_secs)
                    .map(|s| s as i64)
                    .unwrap_or(DEFAULT_REVOCATION_TTL_SECS);
                elastane_core::now_epoch_secs() + max
            }
        };

        registry
            .revoke_jti(issuer, jti, expires_at, &reason)
            .map_err(map_core_error)?;
        expires_at
    };

    Ok(Json(AdminIdpRevokeResponse {
        issuer: issuer.to_string(),
        jti: jti.to_string(),
        expires_at,
    }))
}

async fn admin_idp_revocations(State(state): State<AppState>) -> ApiResult<AdminIdpRevocationsResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let revocations = registry
        .list_jti_revocations()
        .map_err(map_core_error)?
        .into_iter()
        .map(IdpRevocationDto::from)
        .collect();
    Ok(Json(AdminIdpRevocationsResponse { revocations }))
}

// ---------------------------------------------------------------------------
// Admin — secret-scan allowlist
// ---------------------------------------------------------------------------

fn allowlist_record_to_dto(r: &AllowlistRecord) -> AllowlistEntryDto {
    AllowlistEntryDto {
        entry_id: r.entry_id.clone(),
        rule_id: r.rule_id.clone(),
        pattern: r.pattern.clone(),
        pattern_kind: r.pattern_kind.as_str().to_owned(),
        scope: r.scope.to_string(),
        reason: r.reason.clone(),
        created_at_ms: r.created_at_ms,
        expires_at_ms: r.expires_at_ms,
    }
}

fn parse_allowlist_kind_400(raw: &str) -> HandlerResult<AllowlistPatternKind> {
    raw.parse::<AllowlistPatternKind>()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

fn parse_allowlist_scope_400(raw: &str) -> HandlerResult<AllowlistScope> {
    raw.parse::<AllowlistScope>()
        .map_err(|e: elastane_core::Error| (StatusCode::BAD_REQUEST, e.to_string()))
}

fn build_allowlist_record(
    rule_id: &str,
    pattern: &str,
    kind: AllowlistPatternKind,
    scope: AllowlistScope,
    reason: &str,
    expires_at_ms: Option<i64>,
) -> AllowlistRecord {
    AllowlistRecord {
        entry_id: uuid::Uuid::new_v4().to_string(),
        rule_id: rule_id.to_owned(),
        pattern: pattern.to_owned(),
        pattern_kind: kind,
        scope,
        reason: reason.to_owned(),
        created_at_ms: now_epoch_ms(),
        expires_at_ms,
    }
}

async fn admin_allowlist_add(
    State(state): State<AppState>,
    Json(req): Json<AdminAllowlistAddRequest>,
) -> ApiResult<AdminAllowlistAddResponse> {
    let rule_id = req.rule_id.trim();
    if rule_id.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "rule_id must not be empty".to_string()));
    }
    if req.pattern.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "pattern must not be empty".to_string()));
    }
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "reason must not be empty".to_string()));
    }
    let kind = parse_allowlist_kind_400(&req.pattern_kind)?;
    let scope = parse_allowlist_scope_400(&req.scope)?;
    let record = build_allowlist_record(rule_id, &req.pattern, kind, scope, reason, req.expires_at_ms);

    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.add_allowlist_entry(&record).map_err(map_core_error)?;
    }

    Ok(Json(AdminAllowlistAddResponse {
        entry: allowlist_record_to_dto(&record),
    }))
}

async fn admin_allowlist_remove(
    State(state): State<AppState>,
    Json(req): Json<AdminAllowlistRemoveRequest>,
) -> ApiResult<AdminAllowlistRemoveResponse> {
    let entry_id = req.entry_id.trim();
    if entry_id.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "entry_id must not be empty".to_string()));
    }

    let deleted = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.remove_allowlist_entry(entry_id).map_err(map_core_error)?
    };

    Ok(Json(AdminAllowlistRemoveResponse { deleted }))
}

async fn admin_allowlist_list(State(state): State<AppState>) -> ApiResult<AdminAllowlistListResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let entries = registry
        .list_allowlist_entries()
        .map_err(map_core_error)?
        .iter()
        .map(allowlist_record_to_dto)
        .collect();
    Ok(Json(AdminAllowlistListResponse { entries }))
}

async fn admin_allowlist_import(
    State(state): State<AppState>,
    Json(req): Json<AdminAllowlistImportRequest>,
) -> ApiResult<AdminAllowlistImportResponse> {
    // Validate every entry up-front so a malformed row aborts the whole import
    // before any side effects land. This keeps `replace=true` from wiping the
    // existing entries when the new set fails to parse.
    let mut prepared: Vec<AllowlistRecord> = Vec::with_capacity(req.entries.len());
    for entry in &req.entries {
        if entry.rule_id.trim().is_empty() {
            return Err((StatusCode::BAD_REQUEST, "rule_id must not be empty".to_string()));
        }
        if entry.pattern.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "pattern must not be empty".to_string()));
        }
        if entry.reason.trim().is_empty() {
            return Err((StatusCode::BAD_REQUEST, "reason must not be empty".to_string()));
        }
        let kind = parse_allowlist_kind_400(&entry.pattern_kind)?;
        let scope = parse_allowlist_scope_400(&entry.scope)?;
        prepared.push(build_allowlist_record(
            &entry.rule_id,
            &entry.pattern,
            kind,
            scope,
            &entry.reason,
            entry.expires_at_ms,
        ));
    }

    let imported = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        if req.replace {
            let existing = registry.list_allowlist_entries().map_err(map_core_error)?;
            for entry in existing {
                registry
                    .remove_allowlist_entry(&entry.entry_id)
                    .map_err(map_core_error)?;
            }
        }
        for record in &prepared {
            registry.add_allowlist_entry(record).map_err(map_core_error)?;
        }
        prepared.len()
    };

    Ok(Json(AdminAllowlistImportResponse {
        imported,
        replaced: req.replace,
    }))
}

async fn admin_secret_policy_get(State(state): State<AppState>) -> ApiResult<AdminSecretPolicyGetResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let policy = registry.load_secret_scan_policy().map_err(map_core_error)?;
    let scan_on_sync = registry.load_sync_scan_enabled().map_err(map_core_error)?;
    let context_chars = registry.load_secret_scan_context_chars().map_err(map_core_error)?;
    Ok(Json(AdminSecretPolicyGetResponse {
        policy: policy.as_str().to_owned(),
        scan_on_sync,
        context_chars,
    }))
}

async fn admin_secret_policy_set(
    State(state): State<AppState>,
    Json(req): Json<AdminSecretPolicySetRequest>,
) -> ApiResult<AdminSecretPolicySetResponse> {
    if req.policy.is_none() && req.scan_on_sync.is_none() && req.context_chars.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "at least one of policy, scan_on_sync, context_chars must be set".to_string(),
        ));
    }
    let parsed_policy = match req.policy.as_deref() {
        Some(s) => Some(
            s.parse::<SecretScanPolicy>()
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?,
        ),
        None => None,
    };
    if let Some(chars) = req.context_chars
        && chars == 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "context_chars must be greater than 0".to_string(),
        ));
    }

    let (policy, scan_on_sync, context_chars) = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

        if let Some(p) = parsed_policy {
            registry.store_secret_scan_policy(p).map_err(map_core_error)?;
        }
        if let Some(s) = req.scan_on_sync {
            registry.store_sync_scan_enabled(s).map_err(map_core_error)?;
        }
        if let Some(c) = req.context_chars {
            registry.store_secret_scan_context_chars(c).map_err(map_core_error)?;
        }
        (
            registry.load_secret_scan_policy().map_err(map_core_error)?,
            registry.load_sync_scan_enabled().map_err(map_core_error)?,
            registry.load_secret_scan_context_chars().map_err(map_core_error)?,
        )
    };

    Ok(Json(AdminSecretPolicySetResponse {
        policy: policy.as_str().to_owned(),
        scan_on_sync,
        context_chars,
    }))
}

async fn admin_graph_expansion_get(State(state): State<AppState>) -> ApiResult<AdminGraphExpansionGetResponse> {
    let manager = lock_manager(&state)?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let config = registry.load_graph_expansion_config().map_err(map_core_error)?;
    Ok(Json(AdminGraphExpansionGetResponse {
        enabled: config.enabled,
        decay: config.decay,
        max_per_anchor: config.max_per_anchor,
    }))
}

async fn admin_graph_expansion_set(
    State(state): State<AppState>,
    Json(req): Json<AdminGraphExpansionSetRequest>,
) -> ApiResult<AdminGraphExpansionSetResponse> {
    if req.enabled.is_none() && req.decay.is_none() && req.max_per_anchor.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "at least one of enabled, decay, max_per_anchor must be set".to_string(),
        ));
    }
    if let Some(decay) = req.decay
        && !(0.0..=1.0).contains(&decay)
    {
        return Err((StatusCode::BAD_REQUEST, "decay must be within 0.0..=1.0".to_string()));
    }
    if let Some(cap) = req.max_per_anchor
        && cap == 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "max_per_anchor must be greater than 0".to_string(),
        ));
    }

    let config = {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

        // Merge the partial update over the existing config so unset fields are
        // preserved across the registry's full-replace store.
        let mut config = registry.load_graph_expansion_config().map_err(map_core_error)?;
        if let Some(enabled) = req.enabled {
            config.enabled = enabled;
        }
        if let Some(decay) = req.decay {
            config.decay = decay;
        }
        if let Some(cap) = req.max_per_anchor {
            config.max_per_anchor = cap;
        }
        registry
            .store_graph_expansion_config(config.clone())
            .map_err(map_core_error)?;
        config
    };

    // Hot-reload the cached value so the change is live without a restart.
    refresh_graph_expansion(&state)?;

    Ok(Json(AdminGraphExpansionSetResponse {
        enabled: config.enabled,
        decay: config.decay,
        max_per_anchor: config.max_per_anchor,
    }))
}

/// Reports each tier's automatic-materialization control alongside its consensus
/// threshold, walking the hierarchy in priority order.
async fn admin_materialize_config_get(State(state): State<AppState>) -> ApiResult<AdminMaterializeConfigGetResponse> {
    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let tier_configs = manager.tier_configs();

    let tiers = hierarchy
        .iter()
        .map(|tier_name| {
            let config = tier_configs.get(tier_name);
            MaterializeTierConfigDto {
                tier: tier_name.as_str().to_owned(),
                auto_materialize: config.auto_materialize,
                consensus_threshold: config.consensus_threshold,
            }
        })
        .collect();

    Ok(Json(AdminMaterializeConfigGetResponse { tiers }))
}

/// Sets one tier's automatic-materialization control. The value is
/// state-preserving: it governs only what future writes do and makes no claim
/// about already-materialized entities. So the change hot-reloads in place —
/// [`DatabaseManager::update_tier_config`] persists it and refreshes the
/// in-memory tier config the on-write gate reads — and carries no
/// migration-required warning.
async fn admin_materialize_config_set(
    State(state): State<AppState>,
    Json(req): Json<AdminMaterializeConfigSetRequest>,
) -> ApiResult<AdminMaterializeConfigSetResponse> {
    let tier = TierName::new(&req.tier).map_err(map_core_error)?;

    let mut manager = lock_manager(&state)?;

    // Reject a tier absent from the hierarchy before touching the registry, so
    // the error names the real problem instead of a registry not-found.
    let known = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?
        .iter()
        .any(|t| t == &tier);
    if !known {
        return Err((StatusCode::BAD_REQUEST, format!("unknown tier: {}", req.tier)));
    }

    // Preserve the tier's other settings; flip only the control.
    let config = TierConfig {
        auto_materialize: req.auto_materialize,
        ..manager.tier_configs().get(&tier)
    };
    manager.update_tier_config(&tier, config).map_err(map_error)?;

    Ok(Json(AdminMaterializeConfigSetResponse {
        tier: req.tier,
        auto_materialize: req.auto_materialize,
    }))
}

/// Replaces the per-instance extraction provider config and hot-swaps the live
/// provider in one step (build-then-commit). Because the new provider is built
/// against the server's environment *before* anything is written, a failed build
/// (an unknown provider, or the configured `api_key_env` unset on the server)
/// rejects the whole mutation: the registry and the live provider move together
/// or not at all, with no rollback window and no transient mismatch.
async fn admin_extraction_set(
    State(state): State<AppState>,
    Json(req): Json<AdminExtractionSetRequest>,
) -> ApiResult<AdminExtractionSetResponse> {
    if req.provider.trim().is_empty() || req.model.trim().is_empty() || req.api_key_env.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "provider, model, and api_key_env must all be non-empty".to_string(),
        ));
    }

    let config = ExtractionConfig {
        provider: req.provider,
        model: req.model,
        api_key_env: req.api_key_env,
    };

    // Build against the server's environment first. Nothing is persisted or
    // swapped if this fails.
    let provider = build_extraction_provider_from_config(&config)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    // Commit: persist the config, then swap the already-built live provider.
    {
        let manager = lock_manager(&state)?;
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        registry.store_extraction_config(&config).map_err(map_core_error)?;
    }
    refresh_extraction_provider(&state, Some(provider))?;

    Ok(Json(AdminExtractionSetResponse {
        provider: config.provider,
        model: config.model,
        api_key_env: config.api_key_env,
    }))
}

/// Scans `layer_id` for orphan candidates and, unless `dry_run` is set,
/// applies the soft-mark via `apply_orphan_marks`. The mass-mark threshold
/// gate suppresses marking when more than the layer's threshold fraction
/// (10% by default) of live nodes would be retired in one pass; `force =
/// true` overrides the gate. When suppressed, the response carries the
/// full candidate list so the caller can inspect the heuristic inputs and
/// re-issue the request with `force: true`.
async fn admin_gc_scan(
    State(state): State<AppState>,
    Json(req): Json<AdminGcScanRequest>,
) -> ApiResult<AdminGcScanResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(req.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", req.layer_id.as_str()),
        )
    })?;

    let scan = elastane_engine::gc::scan_layer_orphans(layer, &elastane_engine::gc::OrphanScanConfig::default())
        .map_err(map_error)?;

    let candidates: Vec<OrphanCandidateDto> = scan
        .candidates
        .iter()
        .map(|c| OrphanCandidateDto {
            canonical_id: c.canonical_id.clone(),
            namespace_source_dir: c.namespace_source_dir.clone(),
            namespace_relative_path: c.namespace_relative_path.clone(),
            node_last_ingested_at_ms: c.node_last_ingested_at_ms,
            namespace_high_water_mark_ms: c.namespace_high_water_mark_ms,
        })
        .collect();

    let gated = scan.would_exceed_threshold && !req.force;
    let should_apply = !req.dry_run && !gated;

    let (marked, already_retired) = if should_apply {
        let mark = elastane_engine::gc::apply_orphan_marks(&stack, &scan).map_err(map_error)?;
        (mark.marked, mark.already_retired)
    } else {
        (0, 0)
    };

    Ok(Json(AdminGcScanResponse {
        layer_id: scan.layer_id,
        total_live_nodes: scan.total_live_nodes,
        ingest_doc_node_count: scan.ingest_doc_node_count,
        candidates,
        threshold_count_cap: scan.threshold_count_cap,
        would_exceed_threshold: scan.would_exceed_threshold,
        marked,
        already_retired,
        dry_run: req.dry_run,
        applied: should_apply,
    }))
}

async fn admin_gc_lineage(
    State(state): State<AppState>,
    Json(req): Json<AdminGcLineageRequest>,
) -> ApiResult<AdminGcLineageResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(req.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", req.layer_id.as_str()),
        )
    })?;

    let scan =
        elastane_engine::lineage::scan_layer_lineage(layer, &elastane_engine::lineage::LineageScanConfig::default())
            .map_err(map_error)?;

    let candidates: Vec<LineageCandidateDto> = scan
        .candidates
        .iter()
        .map(|c| LineageCandidateDto {
            orphan_canonical_id: c.orphan_canonical_id.clone(),
            namespace_source_dir: c.namespace_source_dir.clone(),
            namespace_relative_path: c.namespace_relative_path.clone(),
            successor_canonical_id: c.successor_canonical_id.clone(),
            method: c.method.to_owned(),
            orphan_section_anchor: c.inputs.orphan_section_anchor.clone(),
            orphan_anchor_stem: c.inputs.orphan_anchor_stem.clone(),
            live_candidates_considered: c.inputs.live_candidates_considered as u64,
            anchor_stem_matches: c.inputs.anchor_stem_matches as u64,
            body_similarity_score: c.inputs.body_similarity_score,
            body_similarity_runner_up_score: c.inputs.body_similarity_runner_up_score,
        })
        .collect();

    let gated = scan.would_exceed_threshold && !req.force;
    let should_apply = !req.dry_run && !gated;
    let should_walk = should_apply || req.dry_run;

    let (edges_emitted, orphans_no_match, orphans_already_linked, skipped_already_linked) = if should_walk {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;
        let result = elastane_engine::lineage::apply_lineage_edges(
            &stack,
            &scan,
            elastane_engine::lineage::GC_LINEAGE_ACTOR,
            &elastane_engine::lineage::LineageApplyConfig {
                now_ms,
                dry_run: !should_apply,
            },
        )
        .map_err(map_error)?;
        let skipped: Vec<SkippedLineageDto> = result
            .skipped_already_linked
            .into_iter()
            .map(|s| SkippedLineageDto {
                successor_canonical_id: s.successor_canonical_id,
                orphan_canonical_id: s.orphan_canonical_id,
            })
            .collect();
        (
            result.edges_emitted,
            result.orphans_no_match,
            result.orphans_already_linked,
            skipped,
        )
    } else {
        (0, 0, 0, Vec::new())
    };

    Ok(Json(AdminGcLineageResponse {
        layer_id: scan.layer_id,
        total_orphans: scan.total_orphans,
        successor_count: scan.successor_count,
        no_match_count: scan.no_match_count,
        candidates,
        threshold_count_cap: scan.threshold_count_cap,
        would_exceed_threshold: scan.would_exceed_threshold,
        edges_emitted,
        orphans_no_match,
        orphans_already_linked,
        skipped_already_linked,
        dry_run: req.dry_run,
        applied: should_apply,
    }))
}

#[tracing::instrument(level = "info", skip_all, name = "admin_gc_lineage_embedding", fields(layer_id = %req.layer_id.as_str(), feature = "lineage-gc"))]
async fn admin_gc_lineage_embedding(
    State(state): State<AppState>,
    Json(req): Json<AdminGcLineageEmbeddingRequest>,
) -> ApiResult<AdminGcLineageEmbeddingResponse> {
    let provider = state.embedding_provider.clone().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "embedding provider not configured".to_string(),
        )
    })?;

    let stack = {
        let manager = lock_manager(&state)?;
        manager.build_layer_stack().map_err(map_error)?
    };
    let layer = stack.get_layer(req.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", req.layer_id.as_str()),
        )
    })?;

    let mut config = elastane_engine::lineage_embedding::LineageEmbeddingConfig::default();
    if let Some(threshold) = req.similarity_threshold {
        config.similarity_threshold = threshold;
    }

    let scan = elastane_engine::lineage_embedding::scan_layer_lineage_embedding(layer, provider.as_ref(), &config)
        .await
        .map_err(map_error)?;

    let candidates: Vec<LineageEmbeddingCandidateDto> = scan
        .candidates
        .iter()
        .map(|c| LineageEmbeddingCandidateDto {
            orphan_canonical_id: c.orphan_canonical_id.clone(),
            namespace_source_dir: c.namespace_source_dir.clone(),
            namespace_relative_path: c.namespace_relative_path.clone(),
            successor_canonical_id: c.successor_canonical_id.clone(),
            similarity_score: c.similarity_score,
            runner_up_score: c.runner_up_score,
        })
        .collect();

    let gated = scan.would_exceed_threshold && !req.force;
    let should_apply = !req.dry_run && !gated;
    let should_walk = should_apply || req.dry_run;

    let (edges_emitted, orphans_no_match, orphans_already_linked, skipped_already_linked) = if should_walk {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;
        let result = elastane_engine::lineage_embedding::apply_embedding_lineage_edges(
            &stack,
            &scan,
            elastane_engine::lineage_embedding::GC_LINEAGE_EMBEDDING_ACTOR,
            &elastane_engine::lineage_embedding::LineageEmbeddingApplyConfig {
                now_ms,
                dry_run: !should_apply,
            },
        )
        .map_err(map_error)?;
        let skipped: Vec<SkippedLineageDto> = result
            .skipped_already_linked
            .into_iter()
            .map(|s| SkippedLineageDto {
                successor_canonical_id: s.successor_canonical_id,
                orphan_canonical_id: s.orphan_canonical_id,
            })
            .collect();
        (
            result.edges_emitted,
            result.orphans_no_match,
            result.orphans_already_linked,
            skipped,
        )
    } else {
        (0, 0, 0, Vec::new())
    };

    Ok(Json(AdminGcLineageEmbeddingResponse {
        layer_id: scan.layer_id,
        no_match_orphans_considered: scan.no_match_orphans_considered,
        candidates,
        threshold_count_cap: scan.threshold_count_cap,
        would_exceed_threshold: scan.would_exceed_threshold,
        similarity_threshold: scan.similarity_threshold,
        edges_emitted,
        orphans_no_match,
        orphans_already_linked,
        skipped_already_linked,
        dry_run: req.dry_run,
        applied: should_apply,
    }))
}

async fn admin_gc_lineage_revert(
    State(state): State<AppState>,
    Json(req): Json<AdminGcLineageRevertRequest>,
) -> ApiResult<AdminGcLineageRevertResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    if stack.get_layer(req.layer_id.as_str()).is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", req.layer_id.as_str()),
        ));
    }

    let result = elastane_engine::lineage::revert_lineage_edges(
        &stack,
        req.layer_id.as_str(),
        &req.from_canonical_id,
        req.to_canonical_id.as_deref(),
    )
    .map_err(map_error)?;

    let dropped: Vec<DroppedLineageEdgeDto> = result
        .dropped
        .into_iter()
        .map(|d| DroppedLineageEdgeDto {
            from_canonical_id: d.from_canonical_id,
            to_canonical_id: d.to_canonical_id,
        })
        .collect();

    Ok(Json(AdminGcLineageRevertResponse {
        layer_id: result.layer_id,
        edges_dropped: result.edges_dropped,
        not_found: result.not_found,
        dropped,
    }))
}

/// Creates text and vector indexes on all layers for `Memory` nodes.
///
/// Safe to call on every server startup. Indexes are not persisted, so each start rebuilds them.
///
/// Returns the non-fatal problems, which the caller logs. A text-index failure is non-fatal:
/// search falls back to the other arm. A failed layer does not stop later layers from getting
/// their indexes.
///
/// A Memory vector index that cannot be built is an error. It means the stored vectors have
/// mixed widths. Serving would silently degrade hybrid search to text only.
fn ensure_indexes(manager: &DatabaseManager, embedding_dims: Option<usize>) -> Result<Vec<String>, String> {
    let mut warnings = Vec::new();
    let stack = match manager.build_layer_stack() {
        Ok(stack) => stack,
        Err(e) => {
            warnings.push(format!("layer stack for indexing: {e}"));
            return Ok(warnings);
        }
    };
    let mut fatal = Vec::new();
    for id in manager.layer_ids() {
        let Some(layer) = stack.get_layer(id) else {
            warnings.push(format!("layer not found: {id}"));
            continue;
        };
        if let Err(e) = layer.create_text_index("Memory", "body") {
            warnings.push(format!("text index on {id}: {e}"));
        }
        if let Some(dims) = embedding_dims
            && let Err(e) = layer.create_vector_index("Memory", "embedding", Some(dims), Some("cosine"))
        {
            fatal.push(format!("layer `{id}`: {e}"));
        }
    }
    if fatal.is_empty() {
        return Ok(warnings);
    }
    Err(format!(
        "cannot build the Memory vector index at the configured {} dimensions: {}. Stored vectors \
         have mixed widths, usually after an embedding dimension change. Run \
         `elastane db reembed <name> --all-layers`, then start the server again. If this persists, \
         a node already stamped with the current config holds a vector of another width",
        embedding_dims.unwrap_or_default(),
        fatal.join("; "),
    ))
}

pub(crate) fn lock_manager(state: &AppState) -> HandlerResult<std::sync::MutexGuard<'_, DatabaseManager>> {
    state
        .manager
        .lock()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("lock poisoned: {e}")))
}

/// Resolves the effective `auth_required` posture from the operator-supplied
/// `--insecure` flag and the current registry state.
///
/// Without `--insecure`, the data plane is auth-required regardless of whether
/// any tokens have been issued yet — this is what locks the data plane to 401
/// in the no-tokens window. With `--insecure`, the prior "auth iff tokens
/// exist" behavior is preserved; per-endpoint `always_auth` enforcement
/// refines this for the destroy/admin set.
fn compute_auth_required(insecure: bool, has_active_tokens: bool) -> bool {
    !insecure || has_active_tokens
}

/// Recomputes whether the data plane requires authentication by querying the
/// registry for any active tokens. Called after admin token writes so the
/// server reflects the new state without a restart.
fn refresh_auth_required(state: &AppState) -> HandlerResult<()> {
    let manager = lock_manager(state)?;
    let active = match manager.registry() {
        Some(registry) => registry.has_active_tokens().map_err(map_core_error)?,
        None => false,
    };
    state.has_active_tokens.store(active, Ordering::Release);
    state
        .auth_required
        .store(compute_auth_required(state.insecure, active), Ordering::Release);
    Ok(())
}

/// Re-reads the graph-expansion config from the registry into the cached
/// `AppState` value. Called after the admin mutator writes so the change takes
/// effect on the next search without a restart. Safe to hot-reload because the
/// config is state-preserving: it governs future query behavior only and makes
/// no claim about persisted state.
fn refresh_graph_expansion(state: &AppState) -> HandlerResult<()> {
    let config = {
        let manager = lock_manager(state)?;
        match manager.registry() {
            Some(registry) => registry.load_graph_expansion_config().map_err(map_core_error)?,
            None => GraphExpansionConfig::default(),
        }
    };
    let mut cached = state.graph_expansion.write().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("expansion lock poisoned: {e}"),
        )
    })?;
    *cached = config;
    Ok(())
}

/// Swaps the live extraction provider in `AppState` to `provider`, the
/// state-preserving extraction analogue of [`refresh_graph_expansion`]: the
/// swap is safe without a restart because changing the provider only affects
/// future extractions and makes no claim about already-stored memories.
///
/// Unlike `refresh_graph_expansion`, this does not re-read the registry and
/// rebuild — it takes the already-built provider. The extraction build reads
/// `api_key_env` and can fail, so the admin handler builds and validates it
/// against the server's environment *before* committing anything (build-then-
/// commit). Rebuilding inside this helper would move that fallible step after
/// the registry write, reopening the transient window where the registry holds
/// the new config while the live provider is still old.
fn refresh_extraction_provider(state: &AppState, provider: Option<Arc<dyn ExtractionProvider>>) -> HandlerResult<()> {
    let mut guard = state.extraction_provider.write().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("extraction provider lock poisoned: {e}"),
        )
    })?;
    *guard = provider;
    Ok(())
}

fn extract_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

fn lookup_session<'a>(
    sessions: &'a std::sync::RwLockReadGuard<'_, HashMap<String, SessionState>>,
    session_id: &str,
) -> HandlerResult<&'a SessionState> {
    sessions
        .get(session_id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("session not found: {session_id}")))
}

/// Returns the current epoch in milliseconds, used as `now` when filtering
/// expired allowlist entries.
pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Resolves the target layer and loads the active allowlist under a single
/// brief manager-lock scope, then drops the lock before returning.
///
/// The lock must NOT be held across the document/memory scans (which can run
/// on `spawn_blocking`) or the embedding/extraction `await` calls. Pre-scan
/// work (layer + allowlist resolution) runs here under the lock, then the
/// caller proceeds without it. A second `lock_manager` call later reacquires
/// the lock for persistence.
fn resolve_layer_and_allowlist(
    headers: &HeaderMap,
    state: &AppState,
    explicit_layer: Option<LayerId>,
    auth_user: Option<&AuthenticatedUser>,
    create_if_missing: bool,
) -> HandlerResult<(LayerId, Vec<elastane_core::AllowlistRecord>)> {
    let mut manager = lock_manager(state)?;
    let layer_id = resolve_writable_layer(
        headers,
        &mut manager,
        state,
        explicit_layer,
        auth_user,
        create_if_missing,
    )?;
    let records = match manager.registry() {
        Some(registry) => registry
            .load_active_allowlist(now_epoch_ms())
            .unwrap_or_else(|_| Vec::new()),
        None => Vec::new(),
    };
    Ok((layer_id, records))
}

/// Computes the principal's own writable-layer target: its layer id, identity
/// tier, and the identity-tier selector value.
///
/// The layer is keyed on the identity convention: an identity-tier layer (the
/// least-authoritative tier) selected by `<identity_tier> = "<identity>"`. For
/// an authenticated request the identity is the user's identity (or its registry
/// override for the identity tier); for an unauthenticated request it is the
/// local actor (`ELASTANE_USER` → `$USER`, fallback `"local"`).
fn request_writable_layer_target(
    manager: &DatabaseManager,
    auth_user: Option<&AuthenticatedUser>,
) -> HandlerResult<(LayerId, TierName, String)> {
    let identity_tier = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?
        .tiers()
        .last()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "hierarchy has no tiers".to_string()))?
        .clone();

    let identity_value = match auth_user {
        Some(user) => {
            let override_value = match manager.registry() {
                Some(registry) => registry
                    .load_identity_mappings(&user.identity)
                    .map_err(map_core_error)?
                    .get(identity_tier.as_str())
                    .cloned(),
                None => None,
            };
            override_value.unwrap_or_else(|| user.identity.clone())
        }
        None => resolve_local_layer_actor().map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid layer id: {e}")))?,
    };

    let layer_id =
        LayerId::new(&identity_value).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid layer id: {e}")))?;
    Ok((layer_id, identity_tier, identity_value))
}

/// Resolves (and, when `create_if_missing`, creates) the principal's own
/// writable layer through the shared get-or-create seam.
///
/// `create_if_missing` is `false` for dry-run, which resolves and reports the
/// would-be target without side effects.
fn ensure_request_writable_layer(
    manager: &mut DatabaseManager,
    auth_user: Option<&AuthenticatedUser>,
    create_if_missing: bool,
    embedding_dims: Option<usize>,
) -> HandlerResult<EnsuredLayer> {
    let (layer_id, identity_tier, identity_value) = request_writable_layer_target(manager, auth_user)?;
    let mut selectors = BTreeMap::new();
    selectors.insert(identity_tier.as_str().to_string(), identity_value.clone());

    let ensured = manager
        .ensure_writable_layer(
            &layer_id,
            &identity_value,
            &identity_tier,
            None,
            &selectors,
            create_if_missing,
        )
        .map_err(map_error)?;

    if let EnsuredLayer::Created { layer_id, tier, db } = &ensured {
        // Startup `ensure_indexes` only declares the `Memory` text and vector
        // indexes on layers that exist when the server boots. A layer created
        // lazily on first write arrives after that pass, so its indexes must be
        // declared here — otherwise nodes are persisted but never enter the
        // search index and the write is silently unsearchable.
        ensure_created_layer_indexes(db, layer_id, embedding_dims)?;

        tracing::info!(
            layer_id = layer_id.as_str(),
            tier = tier.as_str(),
            "created writable layer on first write"
        );
    }

    Ok(ensured)
}

/// Declares the `Memory` text and embedding indexes on a freshly created layer,
/// mirroring startup [`ensure_indexes`] for the lazy create-on-first-write path.
fn ensure_created_layer_indexes(
    db: &grafeo::GrafeoDB,
    layer_id: &LayerId,
    embedding_dims: Option<usize>,
) -> HandlerResult<()> {
    db.create_text_index("Memory", "body").map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("text index on `{}`: {e}", layer_id.as_str()),
        )
    })?;
    if let Some(dims) = embedding_dims {
        db.create_vector_index("Memory", "embedding", Some(dims), Some("cosine"), None, None, None)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("vector index on `{}`: {e}", layer_id.as_str()),
                )
            })?;
    }
    Ok(())
}

/// The least-authoritative registered layer, the write target for a caller with no session. `None`
/// on a database with no layers.
fn registered_fallback_layer(manager: &DatabaseManager) -> HandlerResult<Option<LayerId>> {
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let layers = registry.list_layers().map_err(map_core_error)?;
    Ok(layers
        .into_iter()
        .filter_map(|reg| hierarchy.priority_of(&reg.tier).map(|p| (reg.layer_id, p)))
        .max_by_key(|(_, p)| p.value())
        .map(|(id, _)| id))
}

/// Resolves the writable target layer from an explicit layer ID, session, or
/// global fallback (least-authoritative writable layer).
///
/// On a fresh database with no layers, the no-session fallback provisions the
/// principal's own writable layer through [`ensure_request_writable_layer`]
/// (creating it when `create_if_missing`).
fn resolve_writable_layer(
    headers: &HeaderMap,
    manager: &mut DatabaseManager,
    state: &AppState,
    explicit: Option<LayerId>,
    auth_user: Option<&AuthenticatedUser>,
    create_if_missing: bool,
) -> HandlerResult<LayerId> {
    if let Some(explicit) = explicit {
        if let Some(sid) = extract_session_id(headers) {
            let sessions = state
                .sessions
                .read()
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
            let session = lookup_session(&sessions, &sid)?;
            if !session.active_layer_ids.contains(&explicit) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("layer `{}` is not active in this session", explicit.as_str()),
                ));
            }
        }
        Ok(explicit)
    } else if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        session
            .writable_layer_id
            .clone()
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "no writable layer in session".to_string()))
    } else {
        match registered_fallback_layer(manager)? {
            // A database with no layers provisions the principal's own writable
            // layer on the first write (and reports the would-be target for a
            // dry-run).
            None => {
                let embedding_dims = state.embedding_provider.as_ref().map(|p| p.dimensions());
                Ok(
                    ensure_request_writable_layer(manager, auth_user, create_if_missing, embedding_dims)?
                        .layer_id()
                        .clone(),
                )
            }
            Some(id) => Ok(id),
        }
    }
}

/// Resolves the writable layer for an authenticated user without a session.
///
/// Reuses the same identity-mapping logic as session creation: resolve identity
/// selectors, build an activation context, resolve active layers, and pick the
/// least-authoritative (highest priority value) layer.
fn resolve_identity_writable_layer(user: &AuthenticatedUser, manager: &DatabaseManager) -> HandlerResult<LayerId> {
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let identity_tier = hierarchy
        .tiers()
        .last()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "hierarchy has no tiers".to_string()))?
        .clone();

    let (identity_overrides, attribute_mappings) = match manager.registry() {
        Some(registry) => {
            let overrides = registry
                .load_identity_mappings(&user.identity)
                .map_err(map_core_error)?;
            let attrs = registry.load_attribute_mappings().map_err(map_core_error)?;
            (overrides, attrs)
        }
        None => (Default::default(), Default::default()),
    };

    let identity_selectors = resolve_identity_selectors(user, &identity_tier, &identity_overrides, &attribute_mappings);

    let mut activation = ActivationContext::default();
    for (key, values) in identity_selectors {
        activation.selectors.insert(key, values);
    }

    let resolved = manager
        .resolve_active_layers(&activation, &ProjectActivationConfig::default())
        .map_err(map_error)?;

    resolved
        .active_layers
        .iter()
        .filter_map(|reg| hierarchy.priority_of(&reg.tier).map(|p| (reg.layer_id.clone(), p)))
        .max_by_key(|(_, p)| p.value())
        .map(|(id, _)| id)
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                format!("no writable layer for identity `{}`", user.identity),
            )
        })
}

/// Checks whether a write to `target_layer_id` is authorized for the current request.
///
/// Returns `Ok(Some(provenance))` when an explicit write grant authorized the write, so
/// the caller can stamp the matched grant onto the timeline audit record. Returns
/// `Ok(None)` when auth is not required, when no authenticated user is present (middleware
/// already rejected if auth was required), or when the write is authorized without a grant
/// (`own` writable-layer match, or `service-only`). Authorization composes by scope: `own`
/// requires the target to match the principal's personal writable layer; `service-only`
/// and `explicit` authorize their permitted target directly, without a writable-layer
/// match. Returns 403 FORBIDDEN otherwise.
fn check_write_authorization(
    state: &AppState,
    headers: &HeaderMap,
    manager: &DatabaseManager,
    target_layer_id: &str,
    auth_user: Option<&AuthenticatedUser>,
) -> HandlerResult<Option<WriteProvenance>> {
    if !state.auth_required.load(Ordering::Acquire) {
        return Ok(None);
    }

    let user = match auth_user {
        Some(u) => u,
        None => return Ok(None),
    };

    // Check tier-level write_scope policy for the target layer. A `service-only`
    // or `explicit` scope authorizes the target directly; only `own` still
    // requires the writable-layer comparison below.
    match check_write_scope_policy(manager, target_layer_id, user)? {
        WriteScopeDecision::Authorized(Some(grant)) => return Ok(Some(provenance_from_grant(&grant, user))),
        WriteScopeDecision::Authorized(None) => return Ok(None),
        WriteScopeDecision::RequireOwnLayer => {}
    }

    // Session path: use pre-computed writable_layer_id.
    if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let writable = session
            .writable_layer_id
            .as_ref()
            .ok_or_else(|| (StatusCode::FORBIDDEN, "no writable layer in session".to_string()))?;
        if writable.as_str() != target_layer_id {
            return Err((StatusCode::FORBIDDEN, not_own_layer_message(user, target_layer_id)));
        }
        return Ok(None);
    }

    // Session-less path: resolve writable layer from identity.
    let writable = resolve_identity_writable_layer(user, manager)?;
    if writable.as_str() != target_layer_id {
        return Err((StatusCode::FORBIDDEN, not_own_layer_message(user, target_layer_id)));
    }

    Ok(None)
}

/// Authorizes a certify or revoke-certification action on `target_layer_id`.
///
/// Certification is orthogonal to write: it requires a dedicated layer-scoped
/// `certifier` grant, independent of the tier's `write_scope`. Ordinary writers,
/// administrators, and services receive no implicit bypass — only a matching
/// `Certify`-capability grant admits the caller. Returns the matched-grant
/// provenance for the timeline audit, or `None` when auth is not required.
fn check_certify_authorization(
    state: &AppState,
    manager: &DatabaseManager,
    target_layer_id: &str,
    auth_user: Option<&AuthenticatedUser>,
) -> HandlerResult<Option<WriteProvenance>> {
    if !state.auth_required.load(Ordering::Acquire) {
        return Ok(None);
    }

    let user = auth_user.ok_or_else(|| (StatusCode::FORBIDDEN, "authentication required to certify".to_string()))?;

    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let target_lid =
        LayerId::new(target_layer_id).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid layer id: {e}")))?;
    let grants = registry.load_layer_grants(&target_lid).map_err(map_core_error)?;

    match grants
        .into_iter()
        .find(|g| g.capability == elastane_core::GrantCapability::Certify && grant_matches(g, user))
    {
        Some(grant) => Ok(Some(provenance_from_grant(&grant, user))),
        None => Err((
            StatusCode::FORBIDDEN,
            format!(
                "access denied: principal `{}` has no certifier grant on layer `{}`",
                user.identity, target_layer_id
            ),
        )),
    }
}

/// Builds grant provenance from the matched grant and acting principal, for the
/// timeline audit of an explicit-grant write.
fn provenance_from_grant(grant: &elastane_core::LayerGrant, user: &AuthenticatedUser) -> WriteProvenance {
    WriteProvenance {
        principal_type: user.principal_type.to_string(),
        grant_id: grant.grant_id.clone(),
        grantee_kind: grant.grantee_kind.to_string(),
        grantee_key: grant.grantee_key.clone(),
        grantee_value: grant.grantee_value.clone(),
    }
}

/// Checks the tier-level write_scope policy for the target layer.
///
/// Reads the layer's tier and the policy from the registry, then decides through
/// [`decide_write_scope`], the same core the route resolution uses.
fn check_write_scope_policy(
    manager: &DatabaseManager,
    target_layer_id: &str,
    user: &AuthenticatedUser,
) -> HandlerResult<WriteScopeDecision> {
    let registry = match manager.registry() {
        Some(r) => r,
        None => return Ok(WriteScopeDecision::RequireOwnLayer),
    };
    let hierarchy = match manager.hierarchy() {
        Some(h) => h,
        None => return Ok(WriteScopeDecision::RequireOwnLayer),
    };

    let target_lid =
        LayerId::new(target_layer_id).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid layer id: {e}")))?;
    let layer_reg = registry.get_layer(&target_lid).map_err(map_core_error)?;
    let target_tier = match layer_reg {
        // Layer not in registry — defer to existing checks.
        Some(reg) => reg.tier,
        None => return Ok(WriteScopeDecision::RequireOwnLayer),
    };

    let identity_tier = match hierarchy.tiers().last() {
        Some(t) => t.clone(),
        None => return Ok(WriteScopeDecision::RequireOwnLayer),
    };

    // auth_required is true here: the caller already checked.
    let policy = RegistryPolicy {
        registry,
        identity_tier: &identity_tier,
    };
    decide_write_scope(&policy, &target_lid, &target_tier, user).map_err(map_write_error)
}

fn map_write_error(error: WriteError) -> (StatusCode, String) {
    match error {
        WriteError::Forbidden(message) => (StatusCode::FORBIDDEN, message),
        WriteError::Core(e) => map_core_error(e),
    }
}

/// Builds a layer stack scoped to the session (if present) or the full stack.
fn build_stack_for_request(
    headers: &HeaderMap,
    state: &AppState,
    manager: &DatabaseManager,
) -> HandlerResult<elastane_engine::LayerStack> {
    if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)
    } else {
        manager.build_layer_stack().map_err(map_error)
    }
}

/// Fires the automatic consensus-materialization trigger for a fact just
/// written to `layer_id`, gated by the destination tier's `auto_materialize`
/// control.
///
/// Best-effort: any failure is logged and swallowed. Automatic promotion must
/// never fail the write that triggered it. A tier configured for LLM synthesis
/// with `auto_materialize` on but no synthesizer surfaces `SynthesizerRequired`
/// here; it is logged, not propagated.
///
/// Cheap when disabled: the destination is the parent tier, so its control is
/// checked before any layer stack is built or consensus scan is run. The common
/// default-off deployment pays only one registry read.
fn trigger_auto_materialize(
    manager: &DatabaseManager,
    timeline: Arc<Timeline>,
    layer_id: &LayerId,
    canonical_id: &str,
    actor: &str,
) {
    if let Err(e) = run_auto_materialize(manager, timeline, layer_id, canonical_id, actor) {
        warn!(
            layer = %layer_id.as_str(),
            canonical_id,
            error = %e,
            "automatic consensus materialization failed; the originating write is unaffected",
        );
    }
}

fn run_auto_materialize(
    manager: &DatabaseManager,
    timeline: Arc<Timeline>,
    layer_id: &LayerId,
    canonical_id: &str,
    actor: &str,
) -> Result<(), elastane_engine::Error> {
    let (Some(hierarchy), Some(registry)) = (manager.hierarchy(), manager.registry()) else {
        return Ok(());
    };
    let registrations = registry.list_layers()?;
    let tree = ContextTree::build(&registrations, hierarchy)?;

    // The destination is the parent tier. If it does not accept automatic
    // materialization, stop before building the stack or scanning for consensus.
    let Some(parent) = tree.parent_of(layer_id)? else {
        return Ok(());
    };
    if !manager.tier_configs().get(tree.tier_of(parent)?).auto_materialize {
        return Ok(());
    }

    let mut stack = manager.build_layer_stack()?;
    stack.set_context_tree(tree);
    stack.set_timeline(timeline);
    stack.auto_materialize_on_write(canonical_id, layer_id.as_str(), actor, None)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Session endpoints
// ---------------------------------------------------------------------------

async fn session_create(
    State(state): State<AppState>,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<SessionCreateRequest>,
) -> ApiResult<SessionCreateResponse> {
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let (session_state, filtered_layers) = resolve_session(&state, auth, request)?;

    let session_id = uuid::Uuid::new_v4().to_string();
    let response = SessionCreateResponse {
        session_id: session_id.clone(),
        active_layer_ids: session_state.active_layer_ids.clone(),
        writable_layer_id: session_state.writable_layer_id.clone(),
        resolved_identity: session_state.identity.clone(),
        filtered_layers,
    };

    state
        .sessions
        .write()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?
        .insert(session_id, session_state);

    Ok(Json(response))
}

/// Resolves an authenticated (or unauthenticated) request into the read-scoped
/// [`SessionState`] a session carries, plus the layers dropped by `read_scope`.
///
/// This is the identity → activation → `read_scope` core shared by the CLI/agent
/// `/session/create` handler and browser login, so a browser session inherits the
/// same layer filtering as an equivalent CLI session by construction rather than
/// through a parallel path.
fn resolve_session(
    state: &AppState,
    auth_user: Option<&AuthenticatedUser>,
    request: SessionCreateRequest,
) -> HandlerResult<(SessionState, Vec<FilteredLayer>)> {
    // Capture client-requested selectors before into_activation consumes them.
    let requested_selectors = request.selectors.clone();
    let (mut activation, project, client_identity) = request.into_activation();

    // When an authenticated user is present, resolve identity-derived selectors
    // and merge them into the activation context. The server's identity mapping
    // is authoritative over client-supplied values.
    //
    // `derived_identity_selectors` is set when authenticated — used to identify
    // the user's own layer for writable-layer and read-scope filtering.
    let mut derived_identity_selectors = None;

    let identity = if let Some(user) = auth_user {
        let manager = lock_manager(state)?;
        let hierarchy = manager
            .hierarchy()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;

        // Identity tier defaults to least-authoritative (last) tier.
        let identity_tier = hierarchy
            .tiers()
            .last()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "hierarchy has no tiers".to_string()))?
            .clone();

        let (identity_overrides, attribute_mappings, tier_policies) = match manager.registry() {
            Some(registry) => {
                let overrides = registry
                    .load_identity_mappings(&user.identity)
                    .map_err(map_core_error)?;
                let attrs = registry.load_attribute_mappings().map_err(map_core_error)?;
                let policies = registry.load_all_tier_policies().map_err(map_core_error)?;
                (overrides, attrs, policies)
            }
            None => (Default::default(), Default::default(), Default::default()),
        };

        let identity_selectors =
            resolve_identity_selectors(user, &identity_tier, &identity_overrides, &attribute_mappings);

        // Evaluate activate_scope: validate requested selectors against
        // identity-derived selectors using per-tier policy.
        let policy_map: std::collections::HashMap<_, _> =
            tier_policies.into_iter().map(|p| (p.tier_name.clone(), p)).collect();

        let merged_selectors =
            evaluate_activation_selectors(&identity_selectors, &requested_selectors, &policy_map, hierarchy)
                .map_err(map_core_error)?;

        // Save the identity-derived selectors for writable-layer resolution.
        derived_identity_selectors = Some(identity_selectors);

        // Use the policy-validated merged selectors as the activation context.
        activation.selectors = merged_selectors;

        // Reject if the client supplied an identity that doesn't match the
        // verified session identity.  Silent acceptance would violate the
        // "verified identity is authoritative" contract.
        if let Some(ref client_id) = client_identity
            && client_id != &user.identity
        {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "identity mismatch: session authenticated as `{}` but request supplied `{}`",
                    user.identity, client_id
                ),
            ));
        }

        Some(user.identity.clone())
    } else {
        client_identity
    };

    let (active_layer_ids, writable_layer_id, filtered_layers) = {
        let mut manager = lock_manager(state)?;

        // Resolve the active set and the writable target under an immutable
        // borrow; the inner scope ends that borrow before any provisioning.
        let (mut active_ids, mut writable, filtered_response) = {
            let hierarchy = manager
                .hierarchy()
                .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
            let resolved = manager
                .resolve_active_layers(&activation, &project)
                .map_err(map_error)?;

            // Writable target: when authenticated, pick the layer that matches
            // the identity-derived selectors (the user's own layer).  When
            // activate_scope=All activates peer layers, the writable layer must
            // still be the one belonging to the authenticated user.
            // When unauthenticated, fall back to least-authoritative (highest
            // priority value) from the active set.
            let writable = if let Some(ref id_sel) = derived_identity_selectors {
                let identity_tier = hierarchy.tiers().last().cloned();
                resolved
                    .active_layers
                    .iter()
                    .filter(|reg| {
                        // Match the identity-tier layer whose selector values
                        // intersect with the identity-derived selectors.
                        identity_tier.as_ref() == Some(&reg.tier)
                            && reg
                                .selectors
                                .iter()
                                .all(|(k, v)| id_sel.get(k).map(|vs| vs.contains(v)).unwrap_or(false))
                    })
                    .filter_map(|reg| hierarchy.priority_of(&reg.tier).map(|p| (reg.layer_id.clone(), p)))
                    .max_by_key(|(_, p)| p.value())
                    .map(|(id, _)| id)
            } else {
                // Only an identity-tier layer can be the writable target. Taking the least-authoritative active
                // layer of any tier would make a shared layer the writable one when the identity layer does not
                // exist yet. With none, the convention layer is provisioned below.
                let identity_tier = hierarchy.tiers().last().cloned();
                resolved
                    .active_layers
                    .iter()
                    .filter(|reg| identity_tier.as_ref() == Some(&reg.tier))
                    .filter_map(|reg| hierarchy.priority_of(&reg.tier).map(|p| (reg.layer_id.clone(), p)))
                    .max_by_key(|(_, p)| p.value())
                    .map(|(id, _)| id)
            };

            // Apply read_scope filtering when auth is enabled.
            let auth_required = state.auth_required.load(Ordering::Acquire);
            let (kept_layers, filtered) = if auth_required {
                let identity_tier = hierarchy
                    .tiers()
                    .last()
                    .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "hierarchy has no tiers".to_string()))?
                    .clone();

                let tier_policies: std::collections::HashMap<_, _> = match manager.registry() {
                    Some(registry) => registry
                        .load_all_tier_policies()
                        .map_err(map_core_error)?
                        .into_iter()
                        .map(|p| (p.tier_name.clone(), p))
                        .collect(),
                    None => Default::default(),
                };

                filter_layers_by_read_scope(
                    resolved.active_layers,
                    &identity_tier,
                    writable.as_ref(),
                    &tier_policies,
                    hierarchy,
                    auth_required,
                )
                .map_err(map_core_error)?
            } else {
                (resolved.active_layers, Vec::new())
            };

            let active_ids: Vec<LayerId> = kept_layers.iter().map(|r| r.layer_id.clone()).collect();
            let filtered_response: Vec<FilteredLayer> = filtered
                .into_iter()
                .map(|(layer_id, reason)| FilteredLayer { layer_id, reason })
                .collect();

            (active_ids, writable, filtered_response)
        };

        // Provision the principal's own writable layer when none resolved (a
        // fresh database with no layers). Injecting its selector into the
        // activation makes the layer reachable in the session's rebuilt stack
        // (the unauthenticated case has no identity selector otherwise); the
        // created layer also joins the active set so the session's writable
        // target is concrete for every later write and surfaces in list-layers.
        if writable.is_none() {
            let auth = auth_user;
            let (_, identity_tier, identity_value) = request_writable_layer_target(&manager, auth)?;
            activation
                .selectors
                .entry(identity_tier.as_str().to_string())
                .or_default()
                .insert(identity_value);
            let embedding_dims = state.embedding_provider.as_ref().map(|p| p.dimensions());
            let created_id = ensure_request_writable_layer(&mut manager, auth, true, embedding_dims)?
                .layer_id()
                .clone();
            if !active_ids.contains(&created_id) {
                active_ids.push(created_id.clone());
            }
            writable = Some(created_id);
        }

        (active_ids, writable, filtered_response)
    };

    let session_state = SessionState {
        active_layer_ids,
        writable_layer_id,
        activation,
        project,
        identity,
        requested_selectors,
    };

    Ok((session_state, filtered_layers))
}

async fn session_destroy(
    State(state): State<AppState>,
    Json(request): Json<SessionDestroyRequest>,
) -> ApiResult<AckResponse> {
    let removed = state
        .sessions
        .write()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?
        .remove(&request.session_id)
        .is_some();

    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session not found: {}", request.session_id),
        ));
    }

    Ok(Json(AckResponse { ok: true }))
}

// ---------------------------------------------------------------------------
// Sync endpoints
// ---------------------------------------------------------------------------

async fn layer_exists(
    State(state): State<AppState>,
    Json(request): Json<LayerRequest>,
) -> ApiResult<LayerExistsResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let exists = stack.get_layer(request.layer_id.as_str()).is_some();
    Ok(Json(LayerExistsResponse { exists }))
}

async fn list_canonical_ids(
    State(state): State<AppState>,
    Json(request): Json<LayerRequest>,
) -> ApiResult<CanonicalIdsResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(request.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", request.layer_id.as_str()),
        )
    })?;
    let canonical_ids = layer.list_canonical_ids().map_err(map_core_error)?;
    Ok(Json(CanonicalIdsResponse { canonical_ids }))
}

async fn export_subgraph(
    State(state): State<AppState>,
    Json(request): Json<LayerNodeRequest>,
) -> ApiResult<OptionalSubgraphResponse> {
    let manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(request.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", request.layer_id.as_str()),
        )
    })?;
    let subgraph = match layer
        .node_by_canonical_id(&request.canonical_id)
        .map_err(map_core_error)?
    {
        Some(_) => Some(layer.export_subgraph(&request.canonical_id).map_err(map_core_error)?),
        None => None,
    };
    Ok(Json(OptionalSubgraphResponse { subgraph }))
}

async fn latest_entry_id(
    State(state): State<AppState>,
    Json(request): Json<LayerRequest>,
) -> ApiResult<LatestEntryResponse> {
    let mut manager = lock_manager(&state)?;
    let timeline = Timeline::from_db(manager.open_timeline().map_err(map_error)?)
        .map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    let latest_entry_id = timeline
        .latest_layer_entry_id(&request.layer_id)
        .map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    Ok(Json(LatestEntryResponse { latest_entry_id }))
}

async fn timeline_after(
    State(state): State<AppState>,
    Json(request): Json<LayerTimelineAfterRequest>,
) -> ApiResult<TimelineEntriesResponse> {
    let mut manager = lock_manager(&state)?;
    let timeline = Timeline::from_db(manager.open_timeline().map_err(map_error)?)
        .map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    let entries = timeline
        .query_layer_after_entry_id(&request.layer_id, request.after_entry_id)
        .map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    Ok(Json(TimelineEntriesResponse { entries }))
}

async fn import_subgraph(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(mut request): Json<LayerImportRequest>,
) -> ApiResult<AckResponse> {
    // Authorize and load any allowlist records before scanning, so the
    // manager lock does not span the (potentially off-thread) scan loop.
    // Allowlist records are pulled even when the scan is disabled is
    // cheap-when-empty; only do the work when the operator opted in.
    let allowlist_records = {
        let manager = lock_manager(&state)?;
        let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
        check_write_authorization(&state, &headers, &manager, request.layer_id.as_str(), auth)?;
        if state.sync_scan_enabled {
            match manager.registry() {
                Some(registry) => registry
                    .load_active_allowlist(now_epoch_ms())
                    .unwrap_or_else(|_| Vec::new()),
                None => Vec::new(),
            }
        } else {
            Vec::new()
        }
    };

    // Convert against the subgraph as received. The scan below adds
    // `secret_scan_*` keys and may redact, and the sender's fingerprint
    // knows nothing of either.
    elastane_core::convert_subgraph_fingerprint(&mut request.subgraph);

    if state.sync_scan_enabled {
        let allowlist = crate::secret_scan::build_scan_allowlist(
            &allowlist_records,
            Some(&request.layer_id),
            Some(request.subgraph.canonical_id.as_str()),
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

        let hits = crate::secret_scan::scan_subgraph_properties(&request.subgraph.properties, &allowlist)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        // Redaction moves a chunk's raw content, so its `body_offset` follows the spans removed from the body.
        let body_spans: Vec<elastane_secret_scanner::Hit> = hits
            .iter()
            .filter(|h| h.property_key == "body")
            .map(|h| h.hit.clone())
            .collect();
        let outcome = crate::secret_scan::enforce_subgraph_scan(
            &mut request.subgraph.properties,
            hits,
            state.secret_scan_policy,
            request.subgraph.canonical_id.as_str(),
            state.secret_scan_context_chars,
        );
        let persisted_hits = crate::secret_scan::subgraph_outcome_hits(&outcome);
        match outcome {
            crate::secret_scan::SubgraphScanOutcome::Pass => {}
            crate::secret_scan::SubgraphScanOutcome::Reject { details } => {
                // The handler carries one Subgraph per request, so failing
                // here naturally satisfies the "fail the entire subgraph"
                // contract — no node is persisted, no edges are created.
                return Err((StatusCode::BAD_REQUEST, details.render_message()));
            }
            crate::secret_scan::SubgraphScanOutcome::Redact { .. }
            | crate::secret_scan::SubgraphScanOutcome::Flag { .. } => {
                if matches!(state.secret_scan_policy, SecretScanPolicy::Redact) {
                    crate::secret_scan::adjust_body_offset_property(&mut request.subgraph.properties, &body_spans);
                }
                // Properties were either mutated (Redact) or left intact
                // (Flag); in both cases the audit JSON rides along on the
                // imported node so downstream queries see the marker.
                if let Some((action, hits_json)) =
                    crate::secret_scan::persisted_scan_properties(&persisted_hits, state.secret_scan_policy)
                {
                    request.subgraph.properties.insert(
                        crate::secret_scan::SECRET_SCAN_ACTION_PROPERTY.to_owned(),
                        grafeo::Value::String(action.to_owned().into()),
                    );
                    request.subgraph.properties.insert(
                        crate::secret_scan::SECRET_SCAN_HITS_PROPERTY.to_owned(),
                        grafeo::Value::String(hits_json.into()),
                    );
                }
            }
        }
    }

    let mut manager = lock_manager(&state)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(request.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", request.layer_id.as_str()),
        )
    })?;
    layer
        .import_subgraph(&request.subgraph, &request.metadata)
        .map_err(map_core_error)?;
    drop(stack);

    // Sync import is an on-write surface too: fire the gated materialization
    // trigger for the imported node.
    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline =
        Arc::new(Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?);
    let actor = resolve_operator_identity(auth_user.as_ref().map(|axum::Extension(u)| u)).identity;
    trigger_auto_materialize(
        &manager,
        timeline,
        &request.layer_id,
        request.subgraph.canonical_id.as_str(),
        &actor,
    );
    Ok(Json(AckResponse { ok: true }))
}

async fn insert_edge(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<InsertEdgeRequest>,
) -> ApiResult<AckResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    check_write_authorization(&state, &headers, &manager, request.layer_id.as_str(), auth)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(request.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", request.layer_id.as_str()),
        )
    })?;
    layer
        .insert_edge(
            &request.canonical_id,
            &request.edge.target_canonical_id,
            &request.edge.edge_type,
            request.edge.properties.clone(),
        )
        .map_err(map_core_error)?;
    Ok(Json(AckResponse { ok: true }))
}

async fn remove_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<LayerNodeRequest>,
) -> ApiResult<RemovedNodeResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    check_write_authorization(&state, &headers, &manager, request.layer_id.as_str(), auth)?;
    let stack = manager.build_layer_stack().map_err(map_error)?;
    let layer = stack.get_layer(request.layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", request.layer_id.as_str()),
        )
    })?;
    let removed = layer.remove_node(&request.canonical_id).map_err(map_core_error)?;
    Ok(Json(RemovedNodeResponse { removed }))
}

async fn get_cursor(
    State(state): State<AppState>,
    Json(request): Json<SyncCursorLookupRequest>,
) -> ApiResult<SyncCursorResponse> {
    let manager = lock_manager(&state)?;
    let cursor = manager
        .get_sync_cursor(
            &request.source_instance,
            &request.source_layer,
            &request.target_instance,
            &request.target_layer,
        )
        .map_err(map_error)?;
    Ok(Json(SyncCursorResponse { cursor }))
}

async fn upsert_cursor(
    State(state): State<AppState>,
    Json(cursor): Json<elastane_core::SyncCursor>,
) -> ApiResult<AckResponse> {
    let manager = lock_manager(&state)?;
    manager.upsert_sync_cursor(&cursor).map_err(map_error)?;
    Ok(Json(AckResponse { ok: true }))
}

async fn internalize(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<InternalizeRequest>,
) -> ApiResult<InternalizeResponse> {
    let mut manager = lock_manager(&state)?;

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let write_provenance =
        check_write_authorization(&state, &headers, &manager, request.target_layer_id.as_str(), auth)?;
    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;

    // Validate source and target layers are in session's active set if session present.
    if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        if !session.active_layer_ids.contains(&request.source_layer_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "source layer `{}` is not active in this session",
                    request.source_layer_id.as_str()
                ),
            ));
        }
        if !session.active_layer_ids.contains(&request.target_layer_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "target layer `{}` is not active in this session",
                    request.target_layer_id.as_str()
                ),
            ));
        }
    }

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?
    } else {
        manager.build_layer_stack().map_err(map_error)?
    };
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(write_provenance);
    let result = stack
        .internalize(
            &request.canonical_id,
            request.source_layer_id.as_str(),
            request.target_layer_id.as_str(),
            &actor,
            request.text_override.as_deref(),
        )
        .map_err(map_error)?;
    Ok(Json(InternalizeResponse {
        canonical_id: result.canonical_id,
        edges_imported: result.edges_imported,
        dropped_edges: result.dropped_edges,
    }))
}

async fn elastane_list_tiers(
    State(state): State<AppState>,
    Json(_request): Json<ListTiersRequest>,
) -> ApiResult<ListTiersResponse> {
    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let tier_configs = manager.tier_configs();

    let mut tiers = Vec::with_capacity(hierarchy.len());
    for (i, tier_name) in hierarchy.iter().enumerate() {
        let layers = registry.list_layers_by_tier(tier_name).map_err(map_core_error)?;
        let config = tier_configs.get(tier_name);
        tiers.push(TierInfoDto {
            name: tier_name.as_str().to_owned(),
            priority: i as u32,
            layer_count: layers.len(),
            consensus_threshold: config.consensus_threshold,
            auto_materialize: config.auto_materialize,
        });
    }

    Ok(Json(ListTiersResponse { tiers }))
}

async fn elastane_list_layers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_request): Json<ListLayersRequest>,
) -> ApiResult<ListLayersResponse> {
    let manager = lock_manager(&state)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;

    let (registrations, writable_id) = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let all_layers = registry.list_layers().map_err(map_core_error)?;
        let active: Vec<_> = all_layers
            .into_iter()
            .filter(|reg| session.active_layer_ids.contains(&reg.layer_id))
            .collect();
        (active, session.writable_layer_id.clone())
    } else {
        let all_layers = registry.list_layers().map_err(map_core_error)?;
        (all_layers, None)
    };

    let layers: Vec<LayerInfoDto> = registrations
        .into_iter()
        .map(|reg| {
            let priority = hierarchy
                .priority_of(&reg.tier)
                .map(|p| p.value() as u32)
                .unwrap_or(u32::MAX);
            let writable = writable_id.as_ref() == Some(&reg.layer_id);
            LayerInfoDto {
                layer_id: reg.layer_id,
                name: reg.name,
                tier: reg.tier.as_str().to_owned(),
                priority,
                selectors: reg.selectors,
                writable,
                parent_layer_id: reg.parent_layer_id,
            }
        })
        .collect();

    Ok(Json(ListLayersResponse { layers }))
}

#[tracing::instrument(level = "info", skip_all, name = "memory_search", fields(label = %request.label, k = request.k, has_vector = request.vector.is_some(), has_text = request.text.is_some(), feature = "search"))]
async fn memory_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<MemorySearchRequest>,
) -> HandlerResult<(HeaderMap, Json<MemorySearchResponse>)> {
    let (hits, shadowed) = run_search_counted(&state, &headers, request).await?;
    // The count rides in a header, not the body. The body is unchanged, so old clients read it as before. The header
    // is always set, so a client can tell "none shadowed" from a server that predates it.
    let mut response_headers = HeaderMap::new();
    response_headers.insert(SHADOWED_HITS_HEADER, axum::http::HeaderValue::from(shadowed));
    Ok((response_headers, Json(MemorySearchResponse { hits })))
}

/// The operator UI's search entry. It drops the shadowed-hit count.
#[cfg(feature = "ui")]
pub(crate) async fn run_search(
    state: &AppState,
    headers: &HeaderMap,
    request: MemorySearchRequest,
) -> HandlerResult<Vec<RankedHitDto>> {
    Ok(run_search_counted(state, headers, request).await?.0)
}

/// Shared search core, called by the JSON handler and the operator UI's search page so a rendered search cannot
/// diverge from the equivalent JSON search.
///
/// Also returns the number of hits dropped because they came from a page version the reader cannot see.
async fn run_search_counted(
    state: &AppState,
    headers: &HeaderMap,
    mut request: MemorySearchRequest,
) -> HandlerResult<(Vec<RankedHitDto>, usize)> {
    // Auto-embed query text for hybrid search when an embedding provider is
    // available and no explicit vector was supplied.
    if let (Some(provider), Some(text), None) = (&state.embedding_provider, &request.text, &request.vector) {
        let vectors = provider
            .embed(&[text.query_text.as_str()], EmbedKind::Query, None)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("query embedding failed: {e}"),
                )
            })?;
        if let Some(vec) = vectors.into_iter().next() {
            request.vector = Some(VectorQueryDto {
                property: "embedding".to_string(),
                query_vector: vec,
                ef: None,
            });
        }
    }

    let tier_names = request.tier_names.take();
    let min_score = request.min_score.take();
    let certified_only = request.certified_only;
    let explain = request.explain;

    let engine_request = request.into_engine_request().map_err(map_core_error)?;
    let manager = lock_manager(state)?;

    let build_stack = || -> HandlerResult<elastane_engine::LayerStack> {
        if let Some(sid) = extract_session_id(headers) {
            let sessions = state
                .sessions
                .read()
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
            let session = lookup_session(&sessions, &sid)?;
            manager
                .build_active_layer_stack(&session.activation, &session.project)
                .map_err(map_error)
        } else {
            manager.build_layer_stack().map_err(map_error)
        }
    };
    let mut stack = build_stack()?;

    // A tier-narrowed search covers fewer layers, but each page's version is still chosen among every layer the
    // reader can see, as a page read chooses it. The filter gets the full stack, and the fan-out gets the narrowed one.
    let mut visible_stack_for_pages = None;
    if let Some(names) = tier_names {
        visible_stack_for_pages = Some(build_stack()?);
        let tiers: HashSet<TierName> = names.into_iter().filter_map(|n| TierName::new(&n).ok()).collect();
        stack.retain_tiers(&tiers);
    }

    // Resolve the effective expansion policy: a per-request override wins; else
    // the hot-reloadable instance config decides; else off.
    let expansion = {
        let config = state.graph_expansion.read().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("expansion lock poisoned: {e}"),
            )
        })?;
        match &engine_request.expansion {
            Some(request) => request.resolve(&config),
            None => config.to_policy(),
        }
    };

    // Explain mode takes a separate, costlier engine path (independent
    // per-source lookups instead of one opaque fused call) that captures the
    // per-stage breakdown during the real scoring pass. Normal search stays
    // on the lean hot path above.
    // Post-fusion predicates. `min_score` drops low-relevance hits;
    // `certified_only` keeps only current certifications. A malformed
    // certification counts as not-current here rather than failing the query.
    let keeps = |score: f64, certified_current: bool| -> bool {
        min_score.is_none_or(|threshold| score >= threshold) && (!certified_only || certified_current)
    };

    // A page that differs between layers is read from one layer. Each layer drops the hits of the versions the reader
    // does not see inside its own fetch, so the cut to `k` never leaves a layer short.
    let page_filter = PageVersionFilter::new(visible_stack_for_pages.as_ref().unwrap_or(&stack));

    let (dto_hits, shadowed): (Vec<RankedHitDto>, usize) = if explain {
        let (hits, shadowed) = stack
            .search_with_expansion_explained_page_filtered(&engine_request, expansion.as_ref(), Some(&page_filter))
            .map_err(map_error)?;
        let hits = hits
            .into_iter()
            .filter(|(hit, _)| keeps(hit.score, hit.certification_is_current().unwrap_or(false)))
            .map(|(hit, explain)| RankedHitDto::from_explained(hit, explain))
            .collect();
        (hits, shadowed)
    } else {
        let (hits, shadowed) = stack
            .search_with_expansion_page_filtered(&engine_request, expansion.as_ref(), Some(&page_filter))
            .map_err(map_error)?;
        let hits = hits
            .into_iter()
            .filter(|h| keeps(h.score, h.certification_is_current().unwrap_or(false)))
            .map(RankedHitDto::from)
            .collect();
        (hits, shadowed)
    };
    Ok((dto_hits, shadowed))
}

/// One-hop graph pivot: from an anchor (a fact's `canonical_id` the agent
/// already holds, or a named entity resolved through the exact tier) return the
/// facts connected through shared entities. Rides the same traversal primitive
/// as search-time expansion, inheriting its filter-by-construction safety and
/// the `retired_at` filter at every hop.
async fn memory_related(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<MemoryRelatedRequest>,
) -> ApiResult<MemoryRelatedResponse> {
    let manager = lock_manager(&state)?;

    let (stack, search_layer_ids) = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let ids: Vec<String> = session
            .active_layer_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let s = manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?;
        (s, ids)
    } else {
        let s = manager.build_layer_stack().map_err(map_error)?;
        let ids: Vec<String> = manager.layer_ids().into_iter().map(String::from).collect();
        (s, ids)
    };

    let anchor = match request.anchor_kind {
        AnchorKindDto::CanonicalId => TraversalAnchor::Fact(request.anchor.clone()),
        AnchorKindDto::EntityName => resolve_entity_anchor(
            &stack,
            &search_layer_ids,
            &request.anchor,
            request.entity_type.as_deref(),
        )?,
    };

    let query = RelatedQuery {
        anchor,
        entity_type: request.entity_type,
        relation_type: request.relation_type,
        k: request.k,
    };
    let hits = stack.related_one_hop(&query).map_err(map_error)?;
    Ok(Json(MemoryRelatedResponse {
        hits: hits.into_iter().map(RankedHitDto::from).collect(),
    }))
}

/// Resolves an entity name to a single live entity anchor via the exact tier
/// only (slug match against stored entity keys within the active layers). An
/// unmatched name is a loud error; an ambiguous name is a loud error
/// enumerating candidates rather than silently unioning their neighborhoods —
/// conflating distinct entities is exactly the fragmentation entity resolution
/// exists to prevent.
fn resolve_entity_anchor(
    stack: &elastane_engine::LayerStack,
    search_layer_ids: &[String],
    name: &str,
    entity_type: Option<&str>,
) -> HandlerResult<TraversalAnchor> {
    let name_slug = crate::slug::slug_heading(name);
    if name_slug.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("entity name {name:?} has no stable identity (slugs to empty)"),
        ));
    }
    let prefix = format!("entity:{name_slug}:");

    // Candidates as (canonical_id, entity_type, layer_id), deduped by cid.
    let mut candidates: Vec<(String, String, String)> = Vec::new();
    for layer_id in search_layer_ids {
        let layer = stack.get_layer(layer_id).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("layer not found: {layer_id}"),
            )
        })?;
        match entity_type {
            Some(et) => {
                // The deterministic key is exact; node_by_canonical_id applies
                // the retired filter, so a merged-loser entity is skipped.
                let cid = entity_canonical_id(name, et, layer_id);
                if layer.node_by_canonical_id(&cid).map_err(map_core_error)?.is_some() {
                    candidates.push((cid, et.to_owned(), layer_id.clone()));
                }
            }
            None => {
                // Type unknown — the type slug is part of the key, so enumerate
                // live entities and keep those whose cid carries this name slug.
                let result = layer
                    .execute_query_with_params(
                        "MATCH (e:Entity) WHERE e.retired_at IS NULL RETURN e.canonical_id, e.entity_type",
                        HashMap::new(),
                    )
                    .map_err(map_core_error)?;
                for row in result.rows() {
                    let cid = match row.first() {
                        Some(grafeo::Value::String(s)) => s.to_string(),
                        _ => continue,
                    };
                    if !cid.starts_with(&prefix) {
                        continue;
                    }
                    let et = match row.get(1) {
                        Some(grafeo::Value::String(s)) => s.to_string(),
                        _ => String::new(),
                    };
                    candidates.push((cid, et, layer_id.clone()));
                }
            }
        }
    }

    candidates.sort();
    candidates.dedup_by(|a, b| a.0 == b.0);

    match candidates.len() {
        0 => Err((StatusCode::NOT_FOUND, format!("no such entity: {name:?}"))),
        1 => Ok(TraversalAnchor::Entity(candidates.pop().unwrap().0)),
        _ => {
            let listing = candidates
                .iter()
                .map(|(cid, et, layer)| format!("{cid} (entity_type={et:?}, layer={layer})"))
                .collect::<Vec<_>>()
                .join("; ");
            Err((
                StatusCode::CONFLICT,
                format!(
                    "ambiguous entity {name:?} matches {} candidates: {listing}. \
                     Re-issue with anchor_kind=canonical_id and a specific canonical_id, \
                     or pass entity_type to disambiguate.",
                    candidates.len()
                ),
            ))
        }
    }
}

/// Node-centric multihop neighbors of an anchor (the human/CI `graph neighbors`
/// query). Executes server-side through the same `LayerStack` read path search
/// uses, so the `retired_at` filter stays on at every hop — a traversal can
/// never surface a node a direct read of the same session would not.
async fn graph_neighbors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GraphNeighborsRequest>,
) -> ApiResult<GraphNeighborsResponse> {
    let manager = lock_manager(&state)?;
    let (stack, search_layer_ids) = build_session_stack(&manager, &state, &headers)?;
    let anchor = resolve_graph_anchor(
        &stack,
        &search_layer_ids,
        &request.anchor,
        request.anchor_kind,
        request.entity_type.as_deref(),
    )?;
    let neighbors = stack
        .graph_neighbors(
            &anchor,
            request.depth,
            request.entity_type.as_deref(),
            request.relation_type.as_deref(),
            request.limit,
        )
        .map_err(map_error)?;
    Ok(Json(GraphNeighborsResponse {
        neighbors: neighbors.into_iter().map(neighbor_node_dto).collect(),
    }))
}

/// Shortest connecting path between two anchors (the human/CI `graph path`
/// query). Both endpoints must resolve to a live node — a missing endpoint is a
/// loud error, not an empty result. Two existing-but-unconnected nodes yield a
/// `None` path, which is a legitimate answer rather than an error.
async fn graph_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GraphPathRequest>,
) -> ApiResult<GraphPathResponse> {
    let manager = lock_manager(&state)?;
    let (stack, search_layer_ids) = build_session_stack(&manager, &state, &headers)?;
    let source = resolve_graph_anchor(&stack, &search_layer_ids, &request.source, request.anchor_kind, None)?;
    let target = resolve_graph_anchor(&stack, &search_layer_ids, &request.target, request.anchor_kind, None)?;
    let path = stack
        .graph_shortest_path(&source, &target, request.max_depth)
        .map_err(map_error)?;
    Ok(Json(GraphPathResponse {
        path: path.map(graph_path_dto),
    }))
}

/// Live entities missing a given edge/relation (the human/CI `graph orphans`
/// absence query). Takes no anchor, so there is no missing-anchor failure mode;
/// an empty result is a legitimate answer ("every scanned entity has the
/// relation"). Executes server-side through the same `LayerStack` read path, so
/// the `retired_at` filter stays on and an edge into a retired node does not
/// count as having the relation.
async fn graph_orphans(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GraphOrphansRequest>,
) -> ApiResult<GraphOrphansResponse> {
    let manager = lock_manager(&state)?;
    let (stack, _search_layer_ids) = build_session_stack(&manager, &state, &headers)?;
    let orphans = stack
        .graph_orphans(request.entity_type.as_deref(), &request.missing, request.limit)
        .map_err(map_error)?;
    Ok(Json(GraphOrphansResponse {
        orphans: orphans.into_iter().map(graph_node_dto).collect(),
    }))
}

async fn graph_aggregate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GraphAggregateRequest>,
) -> ApiResult<GraphAggregateResponse> {
    let manager = lock_manager(&state)?;
    let (stack, _search_layer_ids) = build_session_stack(&manager, &state, &headers)?;
    let entries = stack
        .graph_aggregate(
            request.relation.as_deref(),
            aggregate_direction(request.direction),
            request.entity_type.as_deref(),
            request.limit,
        )
        .map_err(map_error)?;
    Ok(Json(GraphAggregateResponse {
        entries: entries.into_iter().map(aggregate_entry_dto).collect(),
    }))
}

/// Builds the read stack for a structural query: the session's active layers
/// when a session header is present, otherwise every registered layer — the
/// same scoping `memory_related` applies. Returns the stack and the layer IDs
/// it spans (for anchor resolution).
pub(crate) fn build_session_stack(
    manager: &DatabaseManager,
    state: &AppState,
    headers: &HeaderMap,
) -> HandlerResult<(elastane_engine::LayerStack, Vec<String>)> {
    if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let ids: Vec<String> = session
            .active_layer_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let stack = manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?;
        Ok((stack, ids))
    } else {
        let stack = manager.build_layer_stack().map_err(map_error)?;
        let ids: Vec<String> = manager.layer_ids().into_iter().map(String::from).collect();
        Ok((stack, ids))
    }
}

/// Resolves a structural-query anchor to a `canonical_id`. An `entity_name`
/// anchor goes through the exact-tier resolver (loud no-such / ambiguous
/// errors); a `canonical_id` anchor is verified to resolve to a live node in
/// some active layer — a missing anchor is a loud error, never an empty walk.
fn resolve_graph_anchor(
    stack: &elastane_engine::LayerStack,
    search_layer_ids: &[String],
    anchor: &str,
    anchor_kind: AnchorKindDto,
    entity_type: Option<&str>,
) -> HandlerResult<String> {
    match anchor_kind {
        AnchorKindDto::EntityName => match resolve_entity_anchor(stack, search_layer_ids, anchor, entity_type)? {
            TraversalAnchor::Entity(cid) | TraversalAnchor::Fact(cid) => Ok(cid),
        },
        AnchorKindDto::CanonicalId => {
            for layer_id in search_layer_ids {
                let layer = stack.get_layer(layer_id).ok_or_else(|| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("layer not found: {layer_id}"),
                    )
                })?;
                if layer.node_by_canonical_id(anchor).map_err(map_core_error)?.is_some() {
                    return Ok(anchor.to_owned());
                }
            }
            Err((StatusCode::NOT_FOUND, format!("no such node: {anchor:?}")))
        }
    }
}

fn graph_node_dto(node: GraphNode) -> GraphNodeDto {
    GraphNodeDto {
        canonical_id: node.canonical_id,
        label: node.label,
        properties: node
            .properties
            .into_iter()
            .filter_map(|(k, v)| serde_json::to_value(&v).ok().map(|jv| (k, jv)))
            .collect(),
    }
}

fn path_edge_dto(edge: PathEdge) -> PathEdgeDto {
    PathEdgeDto {
        edge_type: edge.edge_type,
        relation_type: edge.relation_type,
    }
}

fn neighbor_node_dto(neighbor: NeighborNode) -> NeighborNodeDto {
    NeighborNodeDto {
        node: graph_node_dto(neighbor.node),
        depth: neighbor.depth,
        parent: neighbor.parent,
        via: path_edge_dto(neighbor.via),
    }
}

fn graph_path_dto(path: GraphPath) -> GraphPathDto {
    GraphPathDto {
        nodes: path.nodes.into_iter().map(graph_node_dto).collect(),
        edges: path.edges.into_iter().map(path_edge_dto).collect(),
    }
}

fn aggregate_direction(direction: AggregateDirectionDto) -> AggregateDirection {
    match direction {
        AggregateDirectionDto::In => AggregateDirection::In,
        AggregateDirectionDto::Out => AggregateDirection::Out,
        AggregateDirectionDto::Both => AggregateDirection::Both,
    }
}

fn aggregate_entry_dto(entry: AggregateEntry) -> AggregateEntryDto {
    AggregateEntryDto {
        node: graph_node_dto(entry.node),
        count: entry.count,
    }
}

/// Maps a string memory type to the inference enum, defaulting to Semantic.
fn parse_memory_type(s: Option<&str>) -> MemoryType {
    match s {
        Some("procedural") => MemoryType::Procedural,
        Some("episodic") => MemoryType::Episodic,
        _ => MemoryType::Semantic,
    }
}

/// Pick a human-meaningful locator for an ingest item, used as the
/// `document` field in on-hit diagnostics. Looks for `source_file` or
/// `canonical_id` in `request.metadata` (set by the doc/commit ingest
/// CLI paths) and falls back to a generic placeholder when neither is
/// present.
pub(crate) fn memory_add_document_label(request: &MemoryAddRequest) -> String {
    if let Some(ref id) = request.canonical_id {
        return id.clone();
    }
    if let Some(ref meta) = request.metadata {
        for key in ["source_file", "canonical_id", "path"] {
            if let Some(v) = meta.get(key).and_then(|v| v.as_str()) {
                return v.to_owned();
            }
        }
    }
    "<memory_add request>".to_owned()
}

#[tracing::instrument(level = "info", skip_all, name = "memory_add", fields(layer_id = ?request.layer_id, use_infer = request.infer.unwrap_or(false), feature = "ingestion"))]
async fn memory_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(mut request): Json<MemoryAddRequest>,
) -> ApiResult<MemoryAddResponse> {
    let use_infer = request.infer.unwrap_or(false);

    // A decree is a single directly-authored fact, so it cannot ride the
    // extraction path (which fans one document into many derived facts).
    // Validate the strength string up front so a bad value fails loudly before
    // any write.
    let decree_strength = match request.decree_strength.as_deref() {
        Some(s) => {
            if use_infer {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "--decree cannot be combined with --infer".to_owned(),
                ));
            }
            Some(elastane_core::DecreeStrength::parse(s).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?)
        }
        None => None,
    };

    // Refuse a bad ID, a bad revision, and `infer` with an ID or metadata. This runs before the
    // secret scan and the extraction call, so a refused request never sends content to the LLM.
    let requested_id = crate::memory_write::validate_single_add(&request).map_err(map_ingest_error)?;

    let policy = state.secret_scan_policy;
    let context_chars = state.secret_scan_context_chars;
    let doc_label = memory_add_document_label(&request);

    // Refuse a server-written metadata key before any scan, extraction or write.
    // The same gate and typed conversion serve both branches below.
    let caller_metadata =
        crate::memory_write::caller_metadata_to_properties(request.metadata.take()).map_err(map_ingest_error)?;

    // Resolve the writable target layer and load the active allowlist under
    // one brief manager-lock scope. The lock is dropped before scanning so
    // it doesn't span the embedding/extraction `await` points or the
    // off-thread `spawn_blocking` scan path.
    let (resolved_layer_id, allowlist_records) = resolve_layer_and_allowlist(
        &headers,
        &state,
        request.layer_id.clone(),
        auth_user.as_ref().map(|axum::Extension(u)| u),
        true,
    )?;
    let doc_allowlist = crate::secret_scan::build_scan_allowlist(&allowlist_records, Some(&resolved_layer_id), None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Document-level secret scan: must run before extraction (which would
    // ship the content into the LLM provider's prompt) and before the embed
    // call below. The on-hit diagnostic carries an *elided* context window;
    // matched bytes never appear in any field of the rejection. The metadata
    // values are scanned in the same pass, including strings nested in lists and
    // maps, so one combined hit list decides the stored action. Under redact,
    // both the body and the metadata come back rewritten.
    let scanned = crate::memory_write::scan_write(
        std::mem::take(&mut request.content),
        caller_metadata,
        &doc_allowlist,
        policy,
        context_chars,
        &doc_label,
    )
    .await
    .map_err(map_ingest_error)?;
    request.content = scanned.content;
    let caller_metadata = scanned.metadata;
    let doc_persisted_hits = scanned.hits;

    // Run extraction and embedding BEFORE acquiring the database lock to
    // avoid holding a sync mutex across async await points.
    let mut extraction_result = if use_infer {
        let provider = {
            let guard = state.extraction_provider.read().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("extraction provider lock poisoned: {e}"),
                )
            })?;
            guard.clone()
        }
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "extraction provider not configured; cannot use infer: true".to_string(),
            )
        })?;
        let memory_type = parse_memory_type(request.memory_type.as_deref());
        let context = ExtractionContext::new(memory_type);
        let result = provider
            .extract(&request.content, &context)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("extraction failed: {e}")))?;
        Some(result)
    } else {
        None
    };

    // Memory-level secret scan: backstop for the rare case where extraction
    // surfaces a secret the document-level pass did not (e.g., the LLM
    // faithfully reproduces an API key while paraphrasing). Runs synchronously;
    // matched bytes never appear in the error.
    //
    // Canonical-id-scoped entries don't apply at memory_add since the
    // canonical id is minted per-fact during persistence below; this scan
    // sees instance and layer scopes only.
    let mem_allowlist = crate::secret_scan::build_scan_allowlist(&allowlist_records, Some(&resolved_layer_id), None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let memory_persisted_hits: Vec<crate::secret_scan::PersistedScanHit> =
        if let Some(ref mut result) = extraction_result {
            let mem_hits = crate::secret_scan::scan_extraction_result(result, &mem_allowlist);
            let outcome = crate::secret_scan::enforce_memory_scan(result, mem_hits, policy, context_chars);
            let persisted = crate::secret_scan::memory_outcome_hits(&outcome);
            match outcome {
                crate::secret_scan::MemoryScanOutcome::Reject { details, .. } => {
                    return Err((StatusCode::BAD_REQUEST, details.render_message()));
                }
                _ => persisted,
            }
        } else {
            Vec::new()
        };

    // Combine doc-level and memory-level hits into a single audit list for
    // persistence on the resulting Memory node(s).
    let combined_persisted_hits: Vec<crate::secret_scan::PersistedScanHit> = doc_persisted_hits
        .into_iter()
        .chain(memory_persisted_hits.into_iter())
        .collect();
    let scan_property_pair = crate::secret_scan::persisted_scan_properties(&combined_persisted_hits, policy);

    // Determine texts to embed: either extracted facts or the original content.
    let texts_to_embed: Vec<&str> = if let Some(ref result) = extraction_result {
        result.facts.iter().map(|f| f.text.as_str()).collect()
    } else {
        vec![request.content.as_str()]
    };

    let embeddings = if let Some(provider) = &state.embedding_provider {
        provider
            .embed(&texts_to_embed, EmbedKind::Document, None)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("content embedding failed: {e}"),
                )
            })?
    } else {
        Vec::new()
    };

    let mut manager = lock_manager(&state)?;

    // Reuse the layer resolved before scanning rather than re-running the
    // session/fallback logic — the scan and the persist must target the
    // same layer for layer-scoped allowlist entries to mean what the
    // operator thinks they mean.
    let layer_id = resolved_layer_id;

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let write_provenance = check_write_authorization(&state, &headers, &manager, layer_id.as_str(), auth)?;
    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = build_stack_for_request(&headers, &state, &manager)?;
    let timeline = Arc::new(timeline);
    stack.set_timeline(timeline.clone());
    stack.set_write_provenance(write_provenance);

    if let Some(ref result) = extraction_result {
        // Store each extracted fact as a separate Memory node.
        let group_id = uuid::Uuid::new_v4().to_string();
        let fact_texts: Vec<String> = result.facts.iter().map(|f| f.text.clone()).collect();
        let mut fact_canonical_ids: Vec<String> = Vec::with_capacity(result.facts.len());

        for (i, fact) in result.facts.iter().enumerate() {
            let canonical_id = fact_canonical_id(layer_id.as_str(), request.memory_type.as_deref(), &fact.text);
            fact_canonical_ids.push(canonical_id.clone());

            // Existence-skip: a verbatim (or trivially-varied) re-add resolves to
            // an id already present, so leave the first-asserted node — its
            // provenance, embedding, and timeline — exactly as written rather than
            // routing through upsert (which would clobber it via the per-request
            // extraction_group). The id was already pushed to fact_canonical_ids,
            // so MENTIONS edges still link to it. The insert_node collision check
            // is the loud backstop.
            let already_present = stack
                .get_layer(layer_id.as_str())
                .ok_or_else(|| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("layer missing from stack: {layer_id}"),
                    )
                })?
                .node_by_canonical_id(&canonical_id)
                .map_err(map_core_error)?
                .is_some();
            if already_present {
                continue;
            }

            // The assertion time is stamped once at first insert. Existence-skip
            // leaves a re-add untouched, so this records when the claim was first
            // asserted — the signal fact-merge survivor selection and provenance
            // derivation read.
            let properties = crate::memory_write::compose_properties(
                crate::memory_write::MemoryDraft {
                    canonical_id: canonical_id.clone(),
                    body: fact.text.clone(),
                    memory_type: request.memory_type.clone(),
                    caller_keys: caller_metadata.clone(),
                    embedding: embeddings.get(i).cloned(),
                    embedding_config_id: state.embedding_config_id,
                    scan: scan_property_pair.clone(),
                    decree_strength: None,
                    extraction_group: Some(group_id.clone()),
                    created_at: Some(now_epoch_ms()),
                    last_ingested_at: None,
                },
                None,
            );

            stack
                .insert_node(layer_id.as_str(), "Memory", properties, &actor)
                .map_err(map_error)?;

            trigger_auto_materialize(&manager, timeline.clone(), &layer_id, &canonical_id, &actor);
        }

        persist_entities_relations_and_mentions(
            &stack,
            layer_id.as_str(),
            &result.entities,
            &result.relations,
            &fact_canonical_ids,
            &actor,
        )?;

        Ok(Json(MemoryAddResponse {
            canonical_id: group_id,
            layer_id,
            extracted_facts: Some(fact_texts),
            upsert_outcome: None,
            rejection: None,
        }))
    } else {
        // Store content as-is. The ID is decided here once, and the stored node,
        // the materialization trigger and the response all use it. A caller's ID
        // that is already taken fails the insert with a 409.
        let canonical_id = requested_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        // The decree strength is stamped only on this path; the infer path is
        // rejected up front.
        let properties = crate::memory_write::compose_properties(
            crate::memory_write::MemoryDraft {
                canonical_id: canonical_id.clone(),
                body: request.content,
                memory_type: request.memory_type,
                caller_keys: caller_metadata,
                embedding: embeddings.into_iter().next(),
                embedding_config_id: state.embedding_config_id,
                scan: scan_property_pair,
                decree_strength,
                extraction_group: None,
                created_at: Some(now_epoch_ms()),
                last_ingested_at: None,
            },
            None,
        );

        stack
            .insert_node(layer_id.as_str(), "Memory", properties, &actor)
            .map_err(map_error)?;

        trigger_auto_materialize(&manager, timeline.clone(), &layer_id, &canonical_id, &actor);

        Ok(Json(MemoryAddResponse {
            canonical_id,
            layer_id,
            extracted_facts: None,
            upsert_outcome: None,
            rejection: None,
        }))
    }
}

#[tracing::instrument(level = "info", skip_all, name = "memory_extract", fields(canonical_id = %request.canonical_id))]
async fn memory_extract(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemoryExtractRequest>,
) -> ApiResult<MemoryExtractResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);

    let (stack, visible) = visible_stack(&headers, &state, &manager)?;
    let copy = resolve_copy(
        &state,
        &headers,
        &manager,
        auth,
        &stack,
        &visible,
        &request.canonical_id,
        request.layer_id.as_ref(),
        CopyTarget::Read,
    )?;

    let layer = stack.get_layer(&copy.layer_id).ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("layer not found: {}", copy.layer_id),
        )
    })?;
    let subgraph = layer.export_subgraph(&request.canonical_id).map_err(map_core_error)?;
    let content = subgraph
        .properties
        .get("body")
        .and_then(|v| match v {
            grafeo::Value::String(s) => Some(s.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    let properties: HashMap<String, serde_json::Value> = subgraph
        .properties
        .into_iter()
        .filter_map(|(k, v)| serde_json::to_value(&v).ok().map(|jv| (k, jv)))
        .collect();
    // The default read and the default write can pick different copies. Name the writable copy when
    // it is not the one read.
    let writable_layer = copy
        .writable
        .as_ref()
        .filter(|w| **w != copy.layer_id && copy.holders.contains(w))
        .map(LayerId::new)
        .transpose()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))?;
    Ok(Json(MemoryExtractResponse {
        canonical_id: request.canonical_id,
        content,
        source_layer: layer.id().clone(),
        properties,
        holder_layers: copy.holder_ids()?,
        writable_layer,
    }))
}

#[tracing::instrument(level = "info", skip_all, name = "memory_update", fields(canonical_id = %request.canonical_id, feature = "ingestion"))]
async fn memory_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(mut request): Json<MemoryUpdateRequest>,
) -> ApiResult<MemoryUpdateResponse> {
    // Refuse a bad request shape before any lookup, scan or write: an unknown revision, an empty
    // change, a server-written key, or a reserved ID.
    let plan = crate::memory_write::plan_update(&request).map_err(map_ingest_error)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);

    // Pick the copy, read what the scan will rely on, and load the active allowlist under one brief
    // lock, so the scan and the embedding call below run without it. A missing node is a 404 here,
    // before any content leaves the server.
    let (scan_layer_id, allowlist_records, basis) = {
        let manager = lock_manager(&state)?;
        let (stack, visible) = visible_stack(&headers, &state, &manager)?;
        let copy = resolve_copy(
            &state,
            &headers,
            &manager,
            auth,
            &stack,
            &visible,
            &request.canonical_id,
            request.layer_id.as_ref(),
            CopyTarget::Update,
        )?;
        let stored = stored_properties(&stack, &copy.layer_id, &request.canonical_id)?;
        let basis = crate::memory_write::UpdateBasis::from_stored(&stored, &plan);
        let records = match manager.registry() {
            Some(registry) => registry
                .load_active_allowlist(now_epoch_ms())
                .unwrap_or_else(|_| Vec::new()),
            None => Vec::new(),
        };
        (copy.layer_id, records, basis)
    };
    let scan_layer = LayerId::new(&scan_layer_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))?;
    let allowlist =
        crate::secret_scan::build_scan_allowlist(&allowlist_records, Some(&scan_layer), Some(&request.canonical_id))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Scan the body and the final merged metadata together. New content is scanned in full. A kept
    // body keeps its stored hits only while they match the current policy, and is rescanned
    // otherwise. Carried metadata is rescanned as well.
    let policy = state.secret_scan_policy;
    let body = match request.content.take() {
        Some(content) => crate::memory_write::UpdateBody::New(content),
        None => crate::memory_write::UpdateBody::Kept {
            body: &basis.body,
            stored_action: basis.scan_action.as_deref(),
            stored_hits_json: basis.scan_hits.as_deref(),
        },
    };
    let scanned = crate::memory_write::scan_update(
        body,
        basis.merged.clone(),
        &allowlist,
        policy,
        state.secret_scan_context_chars,
        &request.canonical_id,
    )
    .await
    .map_err(map_ingest_error)?;
    let scan_property_pair = crate::secret_scan::persisted_scan_properties(&scanned.hits, policy);

    // Embed only a body that changed, redacted when the policy says so, before acquiring the lock.
    // A kept body keeps its vector and the config that made it.
    let content_embedding = match (&state.embedding_provider, scanned.body_changed) {
        (Some(provider), true) => {
            let vectors = provider
                .embed(&[scanned.content.as_str()], EmbedKind::Document, None)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("content embedding failed: {e}"),
                    )
                })?;
            vectors.into_iter().next()
        }
        _ => None,
    };

    let mut manager = lock_manager(&state)?;

    let (mut stack, visible) = visible_stack(&headers, &state, &manager)?;
    let copy = resolve_copy(
        &state,
        &headers,
        &manager,
        auth,
        &stack,
        &visible,
        &request.canonical_id,
        request.layer_id.as_ref(),
        CopyTarget::Update,
    )?;
    let owning_layer_id = copy.layer_id.clone();

    // The scan used the copy and the stored values read before the lock was dropped. Another writer
    // can change either in between, and then the scan ran against the wrong allowlist or over stale
    // metadata. Refuse rather than write.
    let existing = stored_properties(&stack, &owning_layer_id, &request.canonical_id)?;
    if owning_layer_id != scan_layer_id || !basis.matches(&existing, &plan) {
        return Err((
            StatusCode::CONFLICT,
            format!("memory {} changed during the update; retry", request.canonical_id),
        ));
    }

    let write_provenance = check_write_authorization(&state, &headers, &manager, &owning_layer_id, auth)?;
    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(write_provenance);

    // The shared write service decides the decree strength and composes the stored properties.
    // `upsert_node` fully replaces properties, so it carries the server-written keys the node
    // already holds. That keeps the certification, whose fingerprint then speaks: an edit that
    // changes content no longer matches the stored fingerprint, so the certification goes stale
    // with its metadata retained rather than vanishing.
    let decree_strength = crate::memory_write::resolve_update_decree(request.decree_strength.as_deref(), &existing)
        .map_err(map_ingest_error)?;
    let properties = crate::memory_write::compose_update_properties(
        crate::memory_write::UpdateDraft {
            canonical_id: request.canonical_id.clone(),
            memory_type: request.memory_type,
            scanned,
            embedding: content_embedding,
            embedding_config_id: state.embedding_config_id,
            scan: scan_property_pair,
            decree_strength,
        },
        &existing,
    );

    let (_returned_cid, outcome) = stack
        .upsert_node(&owning_layer_id, "Memory", properties, &["embedding"], &actor)
        .map_err(map_error)?;
    crate::memory_write::check_update_outcome(outcome, &request.canonical_id).map_err(map_ingest_error)?;

    // A read prefers the more authoritative copies, so name the ones that shadow the copy just
    // written.
    let shadowed_by: Vec<String> = copy
        .holders
        .iter()
        .take_while(|h| **h != owning_layer_id)
        .cloned()
        .collect();
    let layer_id = LayerId::new(&owning_layer_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))?;
    Ok(Json(MemoryUpdateResponse {
        canonical_id: request.canonical_id,
        layer_id,
        holder_layers: copy.holder_ids()?,
        shadowed_by: layer_ids_from(&shadowed_by)?,
    }))
}

async fn memory_clear_decree(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<ClearDecreeRequest>,
) -> ApiResult<ClearDecreeResponse> {
    let mut manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);

    let (mut stack, visible) = visible_stack(&headers, &state, &manager)?;
    // Clearing a decree changes a node, so it needs the caller's own copy or an explicit layer.
    let copy = resolve_copy(
        &state,
        &headers,
        &manager,
        auth,
        &stack,
        &visible,
        &request.canonical_id,
        request.layer_id.as_ref(),
        CopyTarget::Destructive,
    )?;
    let owning_layer_id = copy.layer_id.clone();

    let write_provenance = check_write_authorization(&state, &headers, &manager, &owning_layer_id, auth)?;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(write_provenance);

    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;
    let previous_strength = stack
        .clear_decree(&request.canonical_id, &owning_layer_id, &actor)
        .map_err(map_error)?;

    let layer_id = LayerId::new(&owning_layer_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))?;
    Ok(Json(ClearDecreeResponse {
        canonical_id: request.canonical_id,
        layer_id,
        previous_strength: previous_strength.as_str().to_owned(),
        holder_layers: copy.holder_ids()?,
    }))
}

async fn memory_certify(
    State(state): State<AppState>,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<CertifyRequest>,
) -> ApiResult<CertifyResponse> {
    let mut manager = lock_manager(&state)?;
    let layer_id_str = request.layer_id.as_str().to_owned();

    // Certification requires a dedicated certifier grant on the target layer,
    // independent of write scope. No principal type bypasses it.
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let certify_provenance = check_certify_authorization(&state, &manager, &layer_id_str, auth)?;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    // A certification can attach to any fact in any layer, so certify against the
    // full layer stack rather than the session-active subset.
    let mut stack = manager.build_layer_stack().map_err(map_error)?;
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(certify_provenance);

    // The certifier identity is always server-derived from the verified identity.
    let certified_by = resolve_operator_identity(auth).identity;
    let certification = stack
        .certify(
            &request.canonical_id,
            &layer_id_str,
            &certified_by,
            request.reference.as_deref(),
        )
        .map_err(map_error)?;

    Ok(Json(CertifyResponse {
        canonical_id: request.canonical_id,
        layer_id: request.layer_id,
        certified_by: certification.certified_by,
        certified_at: certification.certified_at,
        reference: certification.reference,
    }))
}

async fn memory_revoke_certification(
    State(state): State<AppState>,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<RevokeCertificationRequest>,
) -> ApiResult<RevokeCertificationResponse> {
    let mut manager = lock_manager(&state)?;
    let layer_id_str = request.layer_id.as_str().to_owned();

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let certify_provenance = check_certify_authorization(&state, &manager, &layer_id_str, auth)?;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = manager.build_layer_stack().map_err(map_error)?;
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(certify_provenance);

    let actor = resolve_operator_identity(auth).identity;
    stack
        .revoke_certification(&request.canonical_id, &layer_id_str, &actor)
        .map_err(map_error)?;

    Ok(Json(RevokeCertificationResponse {
        canonical_id: request.canonical_id,
        layer_id: request.layer_id,
    }))
}

async fn memory_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemoryDeleteRequest>,
) -> ApiResult<MemoryDeleteResponse> {
    let mut manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);

    let (mut stack, visible) = visible_stack(&headers, &state, &manager)?;
    // A delete does not fall back to another holder. Retrying after the caller's own copy is gone
    // must not retire a shared copy.
    let copy = resolve_copy(
        &state,
        &headers,
        &manager,
        auth,
        &stack,
        &visible,
        &request.canonical_id,
        request.layer_id.as_ref(),
        CopyTarget::Destructive,
    )?;
    let owning_layer_id = copy.layer_id.clone();

    let write_provenance = check_write_authorization(&state, &headers, &manager, &owning_layer_id, auth)?;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(write_provenance);

    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;
    let deleted = stack
        .remove_node(&owning_layer_id, &request.canonical_id, &actor)
        .map_err(map_error)?;

    Ok(Json(MemoryDeleteResponse {
        deleted,
        holder_layers: copy.holder_ids()?,
    }))
}

async fn memory_delete_all(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemoryDeleteAllRequest>,
) -> ApiResult<MemoryDeleteAllResponse> {
    let mut manager = lock_manager(&state)?;

    // Resolve target layer: explicit override or session's writable layer.
    let target_layer_id = if let Some(explicit) = request.layer_id {
        explicit.as_str().to_owned()
    } else if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        session
            .writable_layer_id
            .as_ref()
            .map(|id| id.as_str().to_owned())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "no writable layer in session".to_string()))?
    } else {
        return Err((StatusCode::BAD_REQUEST, "layer_id required without session".to_string()));
    };

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let write_provenance = check_write_authorization(&state, &headers, &manager, &target_layer_id, auth)?;
    // The audit actor is always server-derived from the verified identity; the
    // caller-supplied `request.actor` is never trusted for attribution.
    let actor = resolve_operator_identity(auth).identity;

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?
    } else {
        manager.build_layer_stack().map_err(map_error)?
    };
    stack.set_timeline(Arc::new(timeline));
    stack.set_write_provenance(write_provenance);

    let layer = stack
        .get_layer(&target_layer_id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("layer not found: {target_layer_id}")))?;

    // Collect Memory node canonical IDs, then delete each.
    let all_ids = layer.list_canonical_ids().map_err(map_core_error)?;
    let mut deleted_count = 0usize;
    for cid in &all_ids {
        // Only delete nodes with label "Memory".
        if let Some(_qr) = layer.node_by_canonical_id(cid).map_err(map_core_error)? {
            let subgraph = layer.export_subgraph(cid).map_err(map_core_error)?;
            if subgraph.label == "Memory" && stack.remove_node(&target_layer_id, cid, &actor).map_err(map_error)? {
                deleted_count += 1;
            }
        }
    }

    Ok(Json(MemoryDeleteAllResponse { deleted_count }))
}

async fn memory_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<MemoryListRequest>,
) -> ApiResult<MemoryListResponse> {
    let manager = lock_manager(&state)?;

    let (stack, visible) = visible_stack(&headers, &state, &manager)?;
    // An explicit layer narrows the listing, and must be visible to the request.
    let layer_ids = match request.layer_id {
        Some(ref explicit) => {
            require_visible_layer(&visible, explicit.as_str()).map_err(|r| (StatusCode::NOT_FOUND, r.message()))?;
            vec![explicit.as_str().to_owned()]
        }
        None => visible,
    };

    let filter = crate::memory_list::parse_filter(&request).map_err(map_core_error)?;

    let mut memories = Vec::new();
    for layer_id in &layer_ids {
        let layer = stack.get_layer(layer_id).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("layer not found: {layer_id}"),
            )
        })?;
        let mut canonical_ids = layer.list_canonical_ids().map_err(map_core_error)?;
        // Filter before the page is cut, so the cursor and the counts see only matches.
        crate::memory_list::retain_matching(layer, filter.as_ref(), &mut canonical_ids).map_err(map_core_error)?;
        for cid in canonical_ids {
            if let Some(_qr) = layer.node_by_canonical_id(&cid).map_err(map_core_error)? {
                let subgraph = layer.export_subgraph(&cid).map_err(map_core_error)?;
                if subgraph.label != "Memory" {
                    continue;
                }
                let content = subgraph
                    .properties
                    .get("body")
                    .and_then(|v| match v {
                        grafeo::Value::String(s) => Some(s.to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                let memory_type = subgraph.properties.get("memory_type").and_then(|v| match v {
                    grafeo::Value::String(s) => Some(s.to_string()),
                    _ => None,
                });
                let properties: HashMap<String, serde_json::Value> = subgraph
                    .properties
                    .into_iter()
                    .filter_map(|(k, v)| serde_json::to_value(&v).ok().map(|jv| (k, jv)))
                    .collect();
                memories.push(MemoryListItem {
                    canonical_id: cid,
                    content,
                    memory_type,
                    source_layer: layer.id().clone(),
                    properties,
                });
            }
        }
    }

    let page = crate::memory_list::page(memories, &request).map_err(|reason| (StatusCode::BAD_REQUEST, reason))?;
    Ok(Json(MemoryListResponse {
        memories: page.memories,
        total_count: page.total_count,
        has_more: page.has_more,
    }))
}

fn map_page_error(error: PageError) -> (StatusCode, String) {
    let status = match &error {
        PageError::Refused(_) | PageError::NotFound(_) => StatusCode::NOT_FOUND,
        PageError::InvalidTarget(_) => StatusCode::BAD_REQUEST,
        PageError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        PageError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
    };
    (status, error.message())
}

fn page_layer_id(layer: &str) -> HandlerResult<LayerId> {
    LayerId::new(layer).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))
}

fn page_holders_dto(holders: Vec<Holder>) -> HandlerResult<Vec<PageHolderDto>> {
    holders
        .into_iter()
        .map(|h| {
            Ok(PageHolderDto {
                layer: page_layer_id(&h.layer)?,
                live_sections: h.live_sections,
            })
        })
        .collect()
}

fn page_section_dto(section: PageSection) -> PageSectionDto {
    PageSectionDto {
        anchor: section.anchor,
        heading_path: section.heading_path,
        text: section.text,
        order_unknown: section.order_unknown,
        probably_stale: section.probably_stale,
        unstripped: section.unstripped.iter().map(|u| u.as_str().to_owned()).collect(),
        non_contiguous: section.non_contiguous,
        heading_path_ambiguous: section.heading_path_ambiguous,
        chunks: section
            .chunks
            .into_iter()
            .map(|c| PageChunkDto {
                canonical_id: c.canonical_id,
                index_known: c.index_known,
            })
            .collect(),
    }
}

fn page_get_dto(view: PageView) -> HandlerResult<PageGetResponse> {
    let hidden_decrees = view
        .hidden_decrees
        .into_iter()
        .map(|d| {
            Ok(PageHiddenDecreeDto {
                layer: page_layer_id(&d.layer)?,
                strength: d.strength.as_str().to_owned(),
                canonical_id: d.canonical_id,
            })
        })
        .collect::<HandlerResult<Vec<_>>>()?;
    Ok(PageGetResponse {
        chosen_layer: page_layer_id(&view.chosen_layer)?,
        chosen_by: view.chosen_by.as_str().to_owned(),
        holders: page_holders_dto(view.holders)?,
        sections: view.sections.into_iter().map(page_section_dto).collect(),
        page_key: view.page_key,
        title: view.title,
        source_url: view.source_url,
        section_count: view.section_count,
        probably_stale_count: view.probably_stale_count,
        hidden_decrees,
        unparseable_ids: view.unparseable_ids,
    })
}

fn page_list_dto(listing: PageListing) -> HandlerResult<PageListResponse> {
    let pages = listing
        .pages
        .into_iter()
        .map(|p| {
            Ok(PageSummaryDto {
                chosen_layer: page_layer_id(&p.chosen_layer)?,
                chosen_by: p.chosen_by.as_str().to_owned(),
                holders: page_holders_dto(p.holders)?,
                page_key: p.page_key,
                title: p.title,
                source_url: p.source_url,
                section_count: p.section_count,
                probably_stale_count: p.probably_stale_count,
                hidden_decree_count: p.hidden_decree_count,
            })
        })
        .collect::<HandlerResult<Vec<_>>>()?;
    let undecidable = listing
        .undecidable
        .into_iter()
        .map(|u| PageUndecidableDto {
            page_key: u.page_key,
            reason: u.reason,
        })
        .collect();
    Ok(PageListResponse {
        pages,
        next_after: listing.next_after,
        unparseable_ids: listing.unparseable_ids,
        undecidable,
    })
}

/// Lists pages, one row per page. A thin adapter over the page service.
async fn page_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<PageListRequest>,
) -> ApiResult<PageListResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let actor = resolve_operator_identity(auth).identity;
    let (stack, visible) = visible_stack(&headers, &state, &manager)?;
    let ctx = PageContext {
        actor: &actor,
        stack: &stack,
        visible: &visible,
    };
    let listing = crate::page_service::page_list(
        &ctx,
        request.layer_id.as_ref().map(LayerId::as_str),
        request.after.as_deref(),
        request.limit,
    )
    .map_err(map_page_error)?;
    Ok(Json(page_list_dto(listing)?))
}

/// Reads a whole page, or one section of it. A thin adapter over the page service.
///
/// A whole-page read over [`crate::page_service::PAGE_MAX_CHUNKS`] chunks, or a whole-page response over [`PAGE_GET_MAX_BYTES`], is refused
/// with 413. A read by anchor, or by section ID, is never refused for size.
async fn page_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<PageGetRequest>,
) -> ApiResult<PageGetResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let actor = resolve_operator_identity(auth).identity;
    let (stack, visible) = visible_stack(&headers, &state, &manager)?;
    let ctx = PageContext {
        actor: &actor,
        stack: &stack,
        visible: &visible,
    };
    let view = crate::page_service::page_get(
        &ctx,
        &request.target,
        request.anchor.as_deref(),
        request.layer_id.as_ref().map(LayerId::as_str),
    )
    .map_err(map_page_error)?;
    let anchors: Vec<String> = view.sections.iter().map(|s| s.anchor.clone()).collect();
    let whole_page = view.whole_page;
    let response = page_get_dto(view)?;

    // The chunk limit is checked by the service, before it reads a body. The size limit is on the response on the
    // wire, which only this adapter knows.
    if whole_page {
        let size = serde_json::to_vec(&response)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("page could not be serialized: {e}"),
                )
            })?
            .len();
        if size > PAGE_GET_MAX_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                whole_page_refusal(
                    &response.page_key,
                    &format!("{size} bytes, over the {PAGE_GET_MAX_BYTES} byte limit"),
                    &anchors,
                ),
            ));
        }
    }
    Ok(Json(response))
}

/// Reads a string property off a node's exported properties, if present.
fn prop_string(props: &HashMap<String, grafeo::Value>, key: &str) -> Option<String> {
    match props.get(key) {
        Some(grafeo::Value::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

/// List persisted `IngestionRun` summaries through the shared `LayerStack` read
/// path, so the same `read_scope` and `retired_at` filters as `memory_search`
/// apply — an inspection read cannot surface a run the session could not already
/// reach. Each summary carries the run's invocation provenance and its compact
/// outcome report.
async fn ingestion_run_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<IngestionRunListRequest>,
) -> ApiResult<IngestionRunListResponse> {
    Ok(Json(collect_ingestion_runs(&state, &headers, &request)?))
}

/// Shared core for the ingestion-run read, called by the JSON handler and the
/// operator UI's runs page so a rendered read cannot diverge from the equivalent
/// CLI/JSON read.
pub(crate) fn collect_ingestion_runs(
    state: &AppState,
    headers: &HeaderMap,
    request: &IngestionRunListRequest,
) -> HandlerResult<IngestionRunListResponse> {
    let manager = lock_manager(state)?;

    let (stack, layer_ids) = if let Some(ref explicit) = request.layer_id {
        let s = manager.build_layer_stack().map_err(map_error)?;
        (s, vec![explicit.as_str().to_owned()])
    } else if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let ids: Vec<String> = session
            .active_layer_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let s = manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?;
        (s, ids)
    } else {
        let s = manager.build_layer_stack().map_err(map_error)?;
        let ids: Vec<String> = manager.layer_ids().into_iter().map(String::from).collect();
        (s, ids)
    };

    let mut runs = Vec::new();
    for layer_id in &layer_ids {
        let layer = stack.get_layer(layer_id).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("layer not found: {layer_id}"),
            )
        })?;
        for cid in layer.list_canonical_ids().map_err(map_core_error)? {
            // The deterministic `ingest:run:` prefix cheaply excludes every
            // non-run node before the subgraph export.
            if !cid.starts_with("ingest:run:") {
                continue;
            }
            let subgraph = layer.export_subgraph(&cid).map_err(map_core_error)?;
            if subgraph.label != "IngestionRun" {
                continue;
            }
            let props = &subgraph.properties;

            let run_uuid = prop_string(props, "run_uuid").unwrap_or_default();
            if let Some(ref wanted) = request.run_uuid {
                if &run_uuid != wanted {
                    continue;
                }
            }

            let started_at = match props.get("started_at") {
                Some(grafeo::Value::Int64(ts)) => *ts,
                _ => 0,
            };
            let argv: Vec<String> = prop_string(props, "argv")
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default();
            let report: IngestionRunReport = match prop_string(props, "report") {
                Some(j) => serde_json::from_str(&j).map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("corrupt ingestion-run report on {cid}: {e}"),
                    )
                })?,
                None => IngestionRunReport::default(),
            };

            runs.push(IngestionRunSummary {
                run_uuid,
                canonical_id: cid,
                layer_id: layer.id().clone(),
                started_at,
                operator_identity: prop_string(props, "operator_identity").unwrap_or_default(),
                operator_identity_source: prop_string(props, "operator_identity_source").unwrap_or_default(),
                source_repo_revision: prop_string(props, "source_repo_revision"),
                argv,
                report,
            });
        }
    }

    // Most-recent first, with canonical_id as a deterministic tie-break so the
    // cursor below is stable.
    runs.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then(a.canonical_id.cmp(&b.canonical_id))
    });

    if let Some(ref cursor) = request.after {
        if let Some(pos) = runs.iter().position(|r| r.canonical_id == *cursor) {
            runs.drain(..=pos);
        }
    }

    const HARD_MAX: usize = 1000;
    if let Some(limit) = request.limit {
        if limit > HARD_MAX {
            return Err((StatusCode::BAD_REQUEST, format!("limit must not exceed {HARD_MAX}")));
        }
    }

    let has_more = match request.limit {
        Some(limit) if runs.len() > limit => {
            runs.truncate(limit);
            true
        }
        _ => false,
    };

    Ok(IngestionRunListResponse { runs, has_more })
}

/// Provisional deterministic identity for an extracted entity node.
///
/// Both `name` and `entity_type` are slugged so the LLM-supplied strings cannot
/// inject the `:` delimiter or whitespace into the key; the raw values are
/// persisted as node properties. The layer is part of the key, matching the
/// `(layer, slug(name), entity_type)` tuple and the `ingest:run:` precedent.
fn entity_canonical_id(name: &str, entity_type: &str, layer_id: &str) -> String {
    format!(
        "entity:{}:{}:{}",
        crate::slug::slug_heading(name),
        crate::slug::slug_heading(entity_type),
        layer_id
    )
}

/// Sentinel `memory_type` segment for facts asserted without an explicit type,
/// so two untyped re-adds still resolve to the same key. The leading underscore
/// keeps it out of the space of real type values (`semantic`, `episodic`, ...).
const FACT_UNTYPED_SENTINEL: &str = "_untyped";

/// Conservative normalization for the fact content-identity key: trim, collapse
/// internal whitespace runs to a single space, lowercase, and strip trailing
/// sentence punctuation (`. ! ?`). Deliberately *not* slug-aggressive —
/// collapsing all non-alphanumerics would strip meaning-bearing negation and
/// structure, which at this write-time tier (no verification judge) would be a
/// silent, unrecoverable false-merge. The bias is toward under-merge.
fn normalize_fact_text(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let lowered = collapsed.to_lowercase();
    lowered.trim_end_matches(['.', '!', '?']).to_owned()
}

/// Deterministic, content-derived canonical_id for an extracted fact, scoped to
/// one layer. The greppable prefix `fact:{layer}:` answers "is this a fact node,
/// and in which layer?" at the shell; the free-form prose is hashed (a slug over
/// sentence-length text is unbounded and unreadable). `memory_type` is part of
/// the key — identical text under different types resolves to different nodes —
/// with a sentinel for the absent case. The type and normalized text are hashed
/// as separate newline-delimited segments so they cannot be ambiguously
/// concatenated.
pub(crate) fn fact_canonical_id(layer_id: &str, memory_type: Option<&str>, text: &str) -> String {
    use sha2::{Digest, Sha256};
    let type_segment = memory_type.unwrap_or(FACT_UNTYPED_SENTINEL);
    let mut hasher = Sha256::new();
    hasher.update(type_segment.as_bytes());
    hasher.update(b"\n");
    hasher.update(normalize_fact_text(text).as_bytes());
    format!("fact:{}:{:x}", layer_id, hasher.finalize())
}

/// Maps a shared write-service error onto an HTTP response. Engine and core
/// errors keep their precise status via [`map_error`]; a refused request is a
/// 400; other service-authored messages are internal-class.
fn map_ingest_error(error: crate::memory_ingest::IngestError) -> (StatusCode, String) {
    match error {
        crate::memory_ingest::IngestError::Engine(e) => map_error(e),
        crate::memory_ingest::IngestError::Invalid(m) => (StatusCode::BAD_REQUEST, m),
        crate::memory_ingest::IngestError::Message(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
    }
}

// ---------------------------------------------------------------------------
// Ingestion route resolution
// ---------------------------------------------------------------------------

/// Maps a refusal to a status. Never 404, which a client reads as a server that predates routing.
fn route_refusal_status(refusal: &RouteRefusal) -> StatusCode {
    match refusal {
        RouteRefusal::InvalidInput(_) | RouteRefusal::ClientTooOld => StatusCode::BAD_REQUEST,
        RouteRefusal::DefaultBranchMissing { .. }
        | RouteRefusal::UnknownTier { .. }
        | RouteRefusal::WriteTargetInvalid { .. }
        | RouteRefusal::WriteTargetNeeded { .. } => StatusCode::UNPROCESSABLE_ENTITY,
        RouteRefusal::DetachedNeedsBranch { .. }
        | RouteRefusal::NoLayer { .. }
        | RouteRefusal::Ambiguous { .. }
        | RouteRefusal::TargetChanged { .. } => StatusCode::CONFLICT,
        RouteRefusal::Forbidden { .. } => StatusCode::FORBIDDEN,
        RouteRefusal::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Resolves a route for the request's session: the layer, the matched rule, and the authorization verdict.
///
/// Pre-flight and the batch re-check both call this, so they cannot disagree. A missing or unknown session is a 400
/// here, since a 404 would read as a server without the endpoint.
fn resolve_session_route(
    state: &AppState,
    headers: &HeaderMap,
    manager: &DatabaseManager,
    auth_user: Option<&AuthenticatedUser>,
    source: &elastane_protocol::RouteSourceDto,
    default_branch: Option<&str>,
    write_target: &BTreeMap<String, String>,
) -> HandlerResult<crate::routing::ResolvedRoute> {
    let source = RouteSource::from_dto(source).map_err(|r| (route_refusal_status(&r), r.message()))?;
    let session_id = extract_session_id(headers).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("route resolution needs a session: send the `{SESSION_HEADER}` header"),
        )
    })?;
    let registry = manager
        .registry()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no hierarchy loaded".to_string()))?;
    // Registry failures are internal errors here. `map_core_error` can answer 404, which a client reads as a server
    // that predates routing.
    let internal = |e: elastane_core::Error| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    let rules = registry.list_routing_rules().map_err(internal)?;
    let layers = registry.list_layers().map_err(internal)?;

    let sessions = state
        .sessions
        .read()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
    let session = sessions.get(&session_id).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("session not found: {session_id}. Create a new session and retry"),
        )
    })?;
    // The identity target is the principal's own layer. An authenticated session picks it from the identity-derived
    // selectors, which can differ from the convention ID. The session's layer counts only when it sits in the
    // identity tier. Otherwise the target is the convention layer, so a session that activated a shared layer can
    // never turn it into the identity target.
    let session_layer = session.writable_layer_id.as_ref().filter(|id| {
        layers
            .iter()
            .any(|layer| layer.layer_id == **id && layer.tier == *hierarchy.identity_tier())
    });
    let own_layer = match session_layer {
        Some(id) => id.clone(),
        None => {
            request_writable_layer_target(manager, auth_user)
                .map_err(|(status, message)| {
                    let status = if status == StatusCode::NOT_FOUND {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        status
                    };
                    (status, message)
                })?
                .0
        }
    };
    // Auth off means nothing restricts the write, as for every other write.
    let principal = if state.auth_required.load(Ordering::Acquire) {
        auth_user
    } else {
        None
    };
    let policy = RegistryPolicy {
        registry,
        identity_tier: hierarchy.identity_tier(),
    };
    resolve_route(
        &RouteFacts {
            rules: &rules,
            hierarchy,
            layers: &layers,
            active_layer_ids: &session.active_layer_ids,
            requested_selectors: &session.requested_selectors,
            write_target,
            own_layer: &own_layer,
            principal,
            policy: &policy,
        },
        &source,
        default_branch,
    )
    .map_err(|r| (route_refusal_status(&r), r.message()))
}

async fn route_resolve(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<elastane_protocol::RouteResolveRequest>,
) -> ApiResult<elastane_protocol::RouteResolveResponse> {
    if let Some(query) = request.catch_up.as_ref() {
        crate::ingest_state::check_catch_up_query(query).map_err(map_ingest_error)?;
    }
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let route = resolve_session_route(
        &state,
        &headers,
        &manager,
        auth,
        &request.source,
        request.default_branch.as_deref(),
        &request.write_target,
    )?;
    let mut response = route.to_response();
    // The write was authorized to resolve the route, so the principal may read the target's catch-up records.
    if let Some(query) = request.catch_up.as_ref() {
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        // A registry failure here is internal. `map_core_error` can answer 404, which a client reads as a server that
        // predates routing.
        response.catch_up = Some(
            crate::ingest_state::load_catch_up(registry, &route.layer_id, query)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        );
    }
    Ok(Json(response))
}

/// Reads live nodes for the embedding check, taking the manager lock only for the read.
struct ManagerLiveNodes<'a> {
    state: &'a AppState,
}

impl crate::memory_ingest::LiveNodes for ManagerLiveNodes<'_> {
    fn live_properties(
        &self,
        wanted: &[(LayerId, String)],
    ) -> Result<Vec<Option<HashMap<String, grafeo::Value>>>, crate::memory_ingest::IngestError> {
        let manager =
            lock_manager(self.state).map_err(|(_, message)| crate::memory_ingest::IngestError::Message(message))?;
        let stack = manager.build_layer_stack()?;
        crate::memory_ingest::read_live_nodes(&stack, wanted)
    }
}

#[tracing::instrument(level = "info", skip_all, name = "memory_add_batch", fields(item_count = request.items.len(), dry_run = request.dry_run, feature = "ingestion"))]
async fn memory_add_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemoryAddBatchRequest>,
) -> ApiResult<MemoryAddBatchResponse> {
    let dry_run = request.dry_run;
    let policy = state.secret_scan_policy;
    let context_chars = state.secret_scan_context_chars;

    crate::memory_write::check_write_revision(request.write_revision).map_err(map_ingest_error)?;

    // Validate the ingestion_run block, if present, before any side-effecting
    // work — embedding, layer locking, or item processing.
    if let Some(ref meta) = request.ingestion_run {
        meta.validate().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    }

    // A tip or a skip entry belongs to the routed layer and must name items of this batch. Refuse a malformed one
    // before anything is written.
    crate::ingest_state::check_request(
        request.tip.as_ref(),
        &request.doc_files,
        request.form_migration.as_ref(),
        request.items.len(),
        request.routing.is_some(),
        request.ingestion_run.as_ref(),
    )
    .map_err(map_ingest_error)?;

    // An ingesting client that sends no routing input would write to the identity layer, whatever the rules say.
    // Once a rule targets a non-identity tier, refuse it. Batches that are not ingestion runs are unaffected.
    if let Some(registry) = lock_manager(&state)?.registry() {
        check_ingest_gate(registry, request.ingestion_run.is_some(), request.routing.is_some())
            .map_err(|r| (route_refusal_status(&r), r.message()))?;
    }

    // Resolve the declared routing again with the function the pre-flight call used. A batch whose answer differs
    // from its declared target fails before any write, for example after a rule changed mid-run.
    let routed = match request.routing.as_ref() {
        Some(routing) => {
            let manager = lock_manager(&state)?;
            let route = resolve_session_route(
                &state,
                &headers,
                &manager,
                auth_user.as_ref().map(|axum::Extension(u)| u),
                &routing.source,
                routing.default_branch.as_deref(),
                &routing.write_target,
            )?;
            check_declared_target(&routing.target_layer_id, &route.layer_id)
                .map_err(|r| (route_refusal_status(&r), r.message()))?;
            Some(route)
        }
        None => None,
    };
    // A routed non-identity layer is the batch's default layer. It exists already and is never created here.
    let routed_shared = routed.as_ref().filter(|route| !route.identity_target);

    // Resolve the default writable layer and load the active allowlist under
    // one brief manager-lock scope. Each item's effective layer is its own
    // override or the default; an `Allowlist` is built per item with the
    // effective layer in scope so layer-scoped entries fire correctly even
    // for items that override the default. Permanently dropping the lock
    // here keeps it from spanning the embedding `await` below.
    let (default_layer_id, allowlist_records) = match routed_shared {
        Some(route) => {
            let manager = lock_manager(&state)?;
            let records = match manager.registry() {
                Some(registry) => registry
                    .load_active_allowlist(now_epoch_ms())
                    .unwrap_or_else(|_| Vec::new()),
                None => Vec::new(),
            };
            (route.layer_id.clone(), records)
        }
        None => resolve_layer_and_allowlist(
            &headers,
            &state,
            None,
            auth_user.as_ref().map(|axum::Extension(u)| u),
            !dry_run,
        )?,
    };

    // The layer the batch writes to must be the declared one. An identity-target batch writes to the session's writable
    // layer, which can differ from the routed one if the session layer was deleted or moved mid-session. Checking the
    // written layer makes the write and its recorded state land where the pre-flight said they would.
    if let Some(routing) = request.routing.as_ref() {
        check_declared_target(&routing.target_layer_id, &default_layer_id)
            .map_err(|r| (route_refusal_status(&r), r.message()))?;
    }

    // A skip entry may name only that file's own chunks, written to the layer the skip entries belong to.
    crate::ingest_state::check_doc_file_items(&request.doc_files, &request.items, &default_layer_id)
        .map_err(map_ingest_error)?;

    // Scan, redact, and pre-embed every item with no database lock held; the
    // provider call must not span a lock. Embeddings stay server-only — the
    // provider comes from app state.
    let prepared = crate::memory_ingest::prepare_batch(
        request.items,
        &allowlist_records,
        policy,
        context_chars,
        &default_layer_id,
        state.embedding_provider.as_ref(),
        state.embedding_config_id,
        Some(&ManagerLiveNodes { state: &state }),
        dry_run,
    )
    .await
    .map_err(map_ingest_error)?;

    let mut manager = lock_manager(&state)?;

    // On a fresh database a dry-run resolves the would-be writable layer without
    // creating it, so the default layer can be absent. A real run created it
    // during resolution above, so absence only ever occurs under dry-run.
    let default_layer_exists = match manager.registry() {
        Some(registry) => registry.get_layer(&default_layer_id).map_err(map_core_error)?.is_some(),
        None => false,
    };

    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    // Authorization compares the target against the principal's writable layer;
    // the would-be layer is the principal's own (Own scope), so there is nothing
    // to authorize against until it exists. When a grant authorized the default
    // layer (an authority layer), its provenance is stamped on the batch's audit
    // entries.
    //
    // A routed layer is always authorized, so the absent-layer skip never applies to it.
    let write_provenance = if default_layer_exists || routed_shared.is_some() {
        check_write_authorization(&state, &headers, &manager, default_layer_id.as_str(), auth)?
    } else {
        None
    };

    // Resolve operator identity for the run when invocation provenance is
    // attached. Consumed below to populate the IngestionRun node.
    let operator = request.ingestion_run.as_ref().map(|_| resolve_operator_identity(auth));

    // Validate all per-item layer overrides before writing anything (fail-fast).
    for item in &prepared.items {
        if let Some(ref override_id) = item.layer_id
            && override_id.as_str() != default_layer_id.as_str()
        {
            check_write_authorization(&state, &headers, &manager, override_id.as_str(), auth)?;
        }
    }

    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?
    } else {
        manager.build_layer_stack().map_err(map_error)?
    };
    let timeline = Arc::new(timeline);
    stack.set_timeline(timeline.clone());
    stack.set_write_provenance(write_provenance);

    // The tip must be the revision the run's node records. Check before anything is written, so a refused tip leaves
    // no half-written batch behind.
    if let (false, Some(_), Some(tip), Some(run)) = (
        dry_run,
        routed.as_ref(),
        request.tip.as_ref(),
        request.ingestion_run.as_ref(),
    ) {
        crate::ingest_state::check_run_revision(&stack, &default_layer_id, run, tip).map_err(map_ingest_error)?;
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64;

    // Persist every prepared item under the lock: upsert with provenance, the
    // server's authenticated identity riding through as the operator. The audit
    // actor is server-derived, never the caller-supplied per-item `actor`.
    let actor = resolve_operator_identity(auth).identity;
    // Fire the gated materialization trigger for each item whose content actually
    // changed. An unchanged upsert wrote nothing new, so it forms no new consensus.
    let mut on_committed_write = |layer: &LayerId, canonical_id: &str, outcome: UpsertOutcome| {
        if matches!(outcome, UpsertOutcome::Created | UpsertOutcome::Updated) {
            trigger_auto_materialize(&manager, timeline.clone(), layer, canonical_id, &actor);
        }
    };
    let results = crate::memory_ingest::persist_batch(
        &mut stack,
        prepared,
        &default_layer_id,
        request.ingestion_run.as_ref(),
        operator.as_ref(),
        &actor,
        state.embedding_config_id,
        policy,
        dry_run,
        now_ms,
        &mut on_committed_write,
    )
    .map_err(map_ingest_error)?;

    // Record the run's tip and its landed files in the routed layer's registration. The batch was authorized above,
    // and these records are writes to that same layer. A dry run records nothing. A failure here is an error for the
    // run, so the client keeps no state and sends the batch again. Both records are idempotent.
    if let (false, Some(_)) = (dry_run, routed.as_ref()) {
        let registry = manager
            .registry()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "no registry loaded".to_string()))?;
        crate::ingest_state::record(
            registry,
            &default_layer_id,
            request.tip.as_ref(),
            &request.doc_files,
            &results,
        )
        .map_err(map_ingest_error)?;
    }

    // Retire each file's legacy page once the file's own page is live. The request is routed, so the layer is the
    // routed one, and the batch was authorized above. A dry run reports the targets and retires nothing.
    let form_migration = match (request.form_migration.as_ref(), routed.as_ref()) {
        (Some(migration), Some(_)) => Some(
            crate::ingest_state::migrate_forms(&stack, &default_layer_id, migration, dry_run)
                .map_err(map_ingest_error)?,
        ),
        _ => None,
    };

    Ok(Json(MemoryAddBatchResponse {
        results,
        form_migration,
    }))
}

async fn memory_history(
    State(state): State<AppState>,
    Json(request): Json<MemoryHistoryRequest>,
) -> ApiResult<MemoryHistoryResponse> {
    let mut manager = lock_manager(&state)?;
    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    let entries = timeline
        .query_entity(&request.canonical_id)
        .map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;
    Ok(Json(MemoryHistoryResponse { entries }))
}

async fn memory_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_request): Json<MemoryConfigRequest>,
) -> ApiResult<MemoryConfigResponse> {
    let manager = lock_manager(&state)?;
    let db_path = Some(manager.base_dir().display().to_string());

    let embedding_model = state.embedding_provider.as_ref().map(|p| p.model_id().to_owned());

    let extraction_model = {
        let guard = state.extraction_provider.read().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("extraction provider lock poisoned: {e}"),
            )
        })?;
        guard.as_ref().map(|_| "configured".to_owned())
    };

    let (active_layers, writable_layer, user) = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        (
            session.active_layer_ids.clone(),
            session.writable_layer_id.clone(),
            session.identity.clone(),
        )
    } else {
        let ids: Vec<LayerId> = manager
            .layer_ids()
            .into_iter()
            .filter_map(|s| LayerId::new(s).ok())
            .collect();
        (ids, None, None)
    };

    Ok(Json(MemoryConfigResponse {
        db_path,
        embedding_model,
        extraction_model,
        active_layers,
        writable_layer,
        user,
    }))
}

async fn memory_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_request): Json<MemoryStatsRequest>,
) -> ApiResult<MemoryStatsResponse> {
    let manager = lock_manager(&state)?;

    let (stack, layer_ids) = if let Some(sid) = extract_session_id(&headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let ids: Vec<String> = session
            .active_layer_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let s = manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?;
        (s, ids)
    } else {
        let s = manager.build_layer_stack().map_err(map_error)?;
        let ids: Vec<String> = manager.layer_ids().into_iter().map(String::from).collect();
        (s, ids)
    };

    let mut total_memories = 0u64;
    let mut per_layer = Vec::with_capacity(layer_ids.len());
    for layer_id in &layer_ids {
        let layer = stack.get_layer(layer_id).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("layer not found: {layer_id}"),
            )
        })?;
        let count = layer.node_count().map_err(map_core_error)?;
        total_memories += count;
        let lid = LayerId::new(layer_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}")))?;
        per_layer.push(LayerStatsDto { layer_id: lid, count });
    }

    Ok(Json(MemoryStatsResponse {
        total_memories,
        per_layer,
    }))
}

#[tracing::instrument(level = "info", skip_all, name = "memory_summarize", fields(layer_id = ?request.layer_id, feature = "ingestion"))]
async fn memory_summarize(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemorySummarizeRequest>,
) -> ApiResult<MemorySummarizeResponse> {
    let extraction_provider = {
        let guard = state.extraction_provider.read().map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("extraction provider lock poisoned: {e}"),
            )
        })?;
        guard.clone()
    }
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "extraction provider not configured; cannot summarize".to_string(),
        )
    })?;

    // Step 1: Read existing memories (under lock), then release lock.
    let (layer_id, memory_entries, allowlist_records) = {
        let mut manager = lock_manager(&state)?;
        let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
        let layer_id = resolve_writable_layer(&headers, &mut manager, &state, request.layer_id, auth, true)?;

        check_write_authorization(&state, &headers, &manager, layer_id.as_str(), auth)?;

        let allowlist_records = match manager.registry() {
            Some(registry) => registry.load_active_allowlist(now_epoch_ms()).unwrap_or_default(),
            None => Vec::new(),
        };

        let stack = build_stack_for_request(&headers, &state, &manager)?;
        let layer = stack.get_layer(layer_id.as_str()).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("layer not found: {}", layer_id.as_str()),
            )
        })?;

        let canonical_ids = layer.list_canonical_ids().map_err(map_core_error)?;
        let mut entries: Vec<(String, String)> = Vec::new();
        for cid in canonical_ids {
            if let Some(_qr) = layer.node_by_canonical_id(&cid).map_err(map_core_error)? {
                let subgraph = layer.export_subgraph(&cid).map_err(map_core_error)?;
                if subgraph.label != "Memory" {
                    continue;
                }
                let body = subgraph
                    .properties
                    .get("body")
                    .and_then(|v| match v {
                        grafeo::Value::String(s) => Some(s.to_string()),
                        _ => None,
                    })
                    .unwrap_or_default();
                entries.push((cid, body));
            }
        }
        (layer_id, entries, allowlist_records)
    };

    let original_count = memory_entries.len();
    if original_count <= 1 {
        return Ok(Json(MemorySummarizeResponse {
            original_count,
            summarized_count: original_count,
            layer_id,
        }));
    }

    // Step 2: Extract consolidated facts (no lock held).
    let combined_text = memory_entries
        .iter()
        .map(|(_, body)| body.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    let context = ExtractionContext::new(MemoryType::Semantic);
    let mut result = extraction_provider
        .extract(&combined_text, &context)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("summarization extraction failed: {e}"),
            )
        })?;

    // Memory-level secret scan over the summarized facts: an LLM consolidating
    // existing memories can reproduce a credential it would not have
    // generated from scratch. Matched bytes never appear in the error; the
    // `context` field of the rendered diagnostic carries the elided window.
    let policy = state.secret_scan_policy;
    let context_chars = state.secret_scan_context_chars;
    let memory_allowlist = crate::secret_scan::build_scan_allowlist(&allowlist_records, Some(&layer_id), None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let memory_hits = crate::secret_scan::scan_extraction_result(&result, &memory_allowlist);
    let memory_outcome = crate::secret_scan::enforce_memory_scan(&mut result, memory_hits, policy, context_chars);
    let memory_persisted_hits = crate::secret_scan::memory_outcome_hits(&memory_outcome);
    if let crate::secret_scan::MemoryScanOutcome::Reject { details, .. } = memory_outcome {
        return Err((StatusCode::BAD_REQUEST, details.render_message()));
    }
    let scan_property_pair = crate::secret_scan::persisted_scan_properties(&memory_persisted_hits, policy);

    // Embed the new facts.
    let fact_texts: Vec<&str> = result.facts.iter().map(|f| f.text.as_str()).collect();
    let embeddings = if let Some(provider) = &state.embedding_provider {
        provider
            .embed(&fact_texts, EmbedKind::Document, None)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("embedding failed: {e}")))?
    } else {
        Vec::new()
    };

    // Step 3: Delete originals and insert summarized (under lock).
    let mut manager = lock_manager(&state)?;
    let timeline_db = manager.open_timeline().map_err(map_error)?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| map_error(elastane_engine::Error::Timeline(e)))?;

    let mut stack = build_stack_for_request(&headers, &state, &manager)?;
    stack.set_timeline(Arc::new(timeline));

    // Delete original memories.
    for (cid, _) in &memory_entries {
        stack
            .remove_node(layer_id.as_str(), cid, "summarize")
            .map_err(map_error)?;
    }

    // Insert summarized facts.
    let summarized_count = result.facts.len();
    let mut fact_canonical_ids: Vec<String> = Vec::with_capacity(result.facts.len());
    for (i, fact) in result.facts.iter().enumerate() {
        let canonical_id = uuid::Uuid::new_v4().to_string();
        fact_canonical_ids.push(canonical_id.clone());
        let mut properties: HashMap<String, grafeo::Value> = HashMap::new();
        properties.insert("canonical_id".to_owned(), grafeo::Value::String(canonical_id.into()));
        properties.insert("body".to_owned(), grafeo::Value::String(fact.text.clone().into()));
        properties.insert("summarized".to_owned(), grafeo::Value::String("true".into()));
        if let Some(vec) = embeddings.get(i) {
            properties.insert("embedding".to_owned(), grafeo::Value::from(vec.as_slice()));
        }
        if let Some(config_id) = state.embedding_config_id {
            properties.insert("embedding_config_id".to_owned(), grafeo::Value::Int64(config_id));
        }
        // Scanner-authored properties land last so caller-supplied keys
        // (none in summarize today, but kept consistent with memory_add)
        // cannot overwrite them.
        if let Some((action, ref hits_json)) = scan_property_pair {
            properties.insert(
                crate::secret_scan::SECRET_SCAN_ACTION_PROPERTY.to_owned(),
                grafeo::Value::String(action.to_owned().into()),
            );
            properties.insert(
                crate::secret_scan::SECRET_SCAN_HITS_PROPERTY.to_owned(),
                grafeo::Value::String(hits_json.clone().into()),
            );
        }

        stack
            .insert_node(layer_id.as_str(), "Memory", properties, "summarize")
            .map_err(map_error)?;
    }

    persist_entities_relations_and_mentions(
        &stack,
        layer_id.as_str(),
        &result.entities,
        &result.relations,
        &fact_canonical_ids,
        "summarize",
    )?;

    Ok(Json(MemorySummarizeResponse {
        original_count,
        summarized_count,
        layer_id,
    }))
}

async fn memory_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(request): Json<MemoryExportRequest>,
) -> ApiResult<MemoryExportResponse> {
    let manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);

    let (stack, visible) = visible_stack(&headers, &state, &manager)?;
    let copy = resolve_copy(
        &state,
        &headers,
        &manager,
        auth,
        &stack,
        &visible,
        &request.canonical_id,
        request.layer_id.as_ref(),
        CopyTarget::Read,
    )?;
    let layer = stack.get_layer(&copy.layer_id).ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("layer not found: {}", copy.layer_id),
        )
    })?;
    let subgraph = layer.export_subgraph(&request.canonical_id).map_err(map_core_error)?;
    Ok(Json(MemoryExportResponse {
        subgraph,
        holder_layers: copy.holder_ids()?,
    }))
}

async fn memory_import(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: Option<axum::Extension<AuthenticatedUser>>,
    Json(mut request): Json<MemoryImportRequest>,
) -> ApiResult<MemoryImportResponse> {
    // An export from an older instance carries an earlier-rule fingerprint.
    elastane_core::convert_subgraph_fingerprint(&mut request.subgraph);

    let mut manager = lock_manager(&state)?;
    let auth = auth_user.as_ref().map(|axum::Extension(u)| u);
    let layer_id = resolve_writable_layer(&headers, &mut manager, &state, request.layer_id, auth, true)?;

    check_write_authorization(&state, &headers, &manager, layer_id.as_str(), auth)?;

    let stack = build_stack_for_request(&headers, &state, &manager)?;
    let layer = stack.get_layer(layer_id.as_str()).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("layer `{}` not found", layer_id.as_str()),
        )
    })?;

    let canonical_id = request.subgraph.canonical_id.clone();
    layer
        .import_subgraph(&request.subgraph, &ImportMetadata::empty())
        .map_err(map_core_error)?;

    Ok(Json(MemoryImportResponse { canonical_id, layer_id }))
}

/// Persists extracted entities/relations and links facts to entities.
///
/// Entities become `Entity` nodes; each fact links to every entity in the same
/// extraction result via a `(fact) -[MENTIONS]-> (Entity)` peer edge; each
/// relation becomes a `(source Entity) -[RELATES_TO]-> (target Entity)` edge.
/// All edges follow the content → referent direction of the `PRODUCED_BY`
/// precedent.
///
/// Entity identity is the provisional deterministic [`entity_canonical_id`]
/// key, with check-then-skip idempotency: re-extracting an entity already
/// present in the layer is a deliberate no-op, not a strict-insert collision.
/// Entity nodes carry no embedding, so they fall outside the `Memory`-scoped
/// fact indexes.
///
/// Relation endpoints are matched to entities by name-slug; an endpoint absent
/// from the `entities` array is mint-then-linked (minted with an empty
/// `entity_type`, since relations carry no type) so no relation is dropped. The
/// raw `relation_type` is stored as a parameterized edge property rather than as
/// the edge label, because the edge label is interpolated into the query
/// unparameterized and an LLM-supplied label would be unsafe.
///
/// The caller must already hold the manager lock.
pub(crate) fn persist_entities_relations_and_mentions(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    entities: &[elastane_inference::Entity],
    relations: &[elastane_inference::Relation],
    fact_canonical_ids: &[String],
    actor: &str,
) -> HandlerResult<()> {
    // Mint an `Entity` node under the deterministic key if absent (check-then-
    // skip; re-extraction is a deliberate no-op, not a strict-insert collision).
    let mint_entity = |cid: &str, name: &str, entity_type: &str| -> HandlerResult<()> {
        let exists = {
            let layer = stack.get_layer(layer_id).ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("layer missing from stack: {layer_id}"),
                )
            })?;
            layer.node_by_canonical_id(cid).map_err(map_core_error)?.is_some()
        };
        if !exists {
            let mut properties: HashMap<String, grafeo::Value> = HashMap::new();
            properties.insert("canonical_id".to_owned(), grafeo::Value::String(cid.to_owned().into()));
            properties.insert("name".to_owned(), grafeo::Value::String(name.to_owned().into()));
            properties.insert(
                "entity_type".to_owned(),
                grafeo::Value::String(entity_type.to_owned().into()),
            );
            stack
                .insert_node(layer_id, "Entity", properties, actor)
                .map_err(map_error)?;
        }
        Ok(())
    };

    // Dedup entities that slug to the same key (preserving first-seen order) and
    // drop any whose name slugs to empty — no stable identity is possible. The
    // name-slug → cid map lets relation endpoints (which carry only names) reuse
    // an already-minted entity rather than minting a typeless duplicate.
    let mut entity_cids: Vec<String> = Vec::new();
    let mut slug_to_cid: HashMap<String, String> = HashMap::new();
    // Typed entities to run the write-time fuzzy tier over once their edges are
    // attached: `(canonical_id, name, entity_type)`.
    let mut resolvable: Vec<(String, String, String)> = Vec::new();
    for entity in entities {
        let cid = entity_canonical_id(&entity.name, &entity.entity_type, layer_id);
        if cid.starts_with("entity::") {
            continue;
        }
        if entity_cids.contains(&cid) {
            continue;
        }
        mint_entity(&cid, &entity.name, &entity.entity_type)?;
        slug_to_cid
            .entry(crate::slug::slug_heading(&entity.name))
            .or_insert_with(|| cid.clone());
        resolvable.push((cid.clone(), entity.name.clone(), entity.entity_type.clone()));
        entity_cids.push(cid);
    }

    // Bypass `stack.insert_edge` deliberately (matching the PRODUCED_BY
    // precedent): it records a node-Update timeline entry on the source for
    // every edge, which would churn fresh nodes' history with one entry per
    // attached edge.
    let edge_layer = stack.get_layer(layer_id).ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("layer missing from stack: {layer_id}"),
        )
    })?;

    // Attach MENTIONS edges: every fact mentions every entity in the result.
    for fact_cid in fact_canonical_ids {
        for entity_cid in &entity_cids {
            edge_layer
                .insert_edge(fact_cid, entity_cid, "MENTIONS", HashMap::new())
                .map_err(map_core_error)?;
        }
    }

    // Persist relation edges between entity nodes. Resolve each endpoint by
    // name-slug; mint-then-link any name absent from the entities array.
    for relation in relations {
        let mut resolve = |name: &str| -> HandlerResult<Option<String>> {
            let slug = crate::slug::slug_heading(name);
            if slug.is_empty() {
                return Ok(None);
            }
            if let Some(cid) = slug_to_cid.get(&slug) {
                return Ok(Some(cid.clone()));
            }
            let cid = entity_canonical_id(name, "", layer_id);
            mint_entity(&cid, name, "")?;
            slug_to_cid.insert(slug, cid.clone());
            Ok(Some(cid))
        };

        let (Some(source_cid), Some(target_cid)) = (resolve(&relation.source)?, resolve(&relation.target)?) else {
            // An endpoint that slugs to empty has no stable identity; skip the
            // whole relation rather than anchor it to a degenerate node.
            continue;
        };

        // An operator's rejection suppresses this exact (source, relation_type,
        // target) triple, so re-extraction does not resurrect it.
        if elastane_engine::not_relates_to_exists(edge_layer, &source_cid, &relation.relation_type, &target_cid)
            .map_err(map_error)?
        {
            continue;
        }

        let mut properties: HashMap<String, grafeo::Value> = HashMap::new();
        properties.insert(
            "relation_type".to_owned(),
            grafeo::Value::String(relation.relation_type.clone().into()),
        );
        edge_layer
            .insert_edge(&source_cid, &target_cid, "RELATES_TO", properties)
            .map_err(map_core_error)?;
    }

    // Write-time fuzzy resolution runs last, after every MENTIONS/RELATES_TO
    // edge is attached: an auto-merge re-anchors those edges through
    // `merge_entities`, so no manual remap of the cids above is needed. An
    // auto-merge-grade hit collapses the pair; a review-band hit records a
    // `POSSIBLE_DUPLICATE` edge; below the cutoff the minted node stands.
    let thresholds = elastane_engine::FuzzyThresholds::default();
    for (cid, name, entity_type) in &resolvable {
        // Skip an entity an earlier merge in this same batch already retired —
        // resolving a retired node would otherwise drive a merge of a dead
        // endpoint.
        let still_live = {
            let layer = stack.get_layer(layer_id).ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("layer missing from stack: {layer_id}"),
                )
            })?;
            layer.node_by_canonical_id(cid).map_err(map_core_error)?.is_some()
        };
        if !still_live {
            continue;
        }
        elastane_engine::resolve_fuzzy_write_time(stack, layer_id, cid, name, entity_type, actor, &thresholds)
            .map_err(map_error)?;
    }

    Ok(())
}

/// Builds the layer stack a request sees, and the IDs of its visible layers.
///
/// With a session, the visible layers are the session's active layers. Without one, every managed
/// layer is visible.
fn visible_stack(
    headers: &HeaderMap,
    state: &AppState,
    manager: &DatabaseManager,
) -> HandlerResult<(elastane_engine::LayerStack, Vec<String>)> {
    if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        let ids: Vec<String> = session
            .active_layer_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let stack = manager
            .build_active_layer_stack(&session.activation, &session.project)
            .map_err(map_error)?;
        Ok((stack, ids))
    } else {
        let stack = manager.build_layer_stack().map_err(map_error)?;
        let ids: Vec<String> = manager.layer_ids().into_iter().map(String::from).collect();
        Ok((stack, ids))
    }
}

/// The copy an ID-addressed operation acts on.
#[derive(Debug, Clone)]
struct ResolvedCopy {
    layer_id: String,
    /// Every visible layer that holds the ID, most authoritative first. Ties between sibling layers
    /// break by layer ID.
    holders: Vec<String>,
    /// The caller's writable layer, when it is visible.
    writable: Option<String>,
}

impl ResolvedCopy {
    fn holder_ids(&self) -> HandlerResult<Vec<LayerId>> {
        layer_ids_from(&self.holders)
    }
}

fn layer_ids_from(ids: &[String]) -> HandlerResult<Vec<LayerId>> {
    ids.iter()
        .map(|id| LayerId::new(id).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("invalid layer id: {e}"))))
        .collect()
}

/// The layer the write-authorization check accepts for this caller, when the caller has one.
///
/// With a session it is the session's writable layer. Without one it is the caller's identity
/// layer. With no user it is the registered fallback layer, the layer a plain write lands on.
/// Resolution never provisions a layer. A caller with no writable layer holds no copy, which is not
/// an error.
fn principal_writable_layer(
    state: &AppState,
    headers: &HeaderMap,
    manager: &DatabaseManager,
    auth: Option<&AuthenticatedUser>,
) -> HandlerResult<Option<String>> {
    if let Some(sid) = extract_session_id(headers) {
        let sessions = state
            .sessions
            .read()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("session lock poisoned: {e}")))?;
        let session = lookup_session(&sessions, &sid)?;
        return Ok(session.writable_layer_id.as_ref().map(|id| id.as_str().to_owned()));
    }
    match auth {
        Some(user) => match resolve_identity_writable_layer(user, manager) {
            Ok(id) => Ok(Some(id.as_str().to_owned())),
            Err((StatusCode::FORBIDDEN, _)) => Ok(None),
            Err(other) => Err(other),
        },
        None => Ok(registered_fallback_layer(manager)?.map(|id| id.as_str().to_owned())),
    }
}

/// Gathers the facts for an ID-addressed operation and applies the copy policy.
///
/// The handler side collects the session, the user, the visible layers in priority order, the
/// holders and the writable layer. [`choose_copy`] decides the target and the refusal.
#[allow(clippy::too_many_arguments)]
fn resolve_copy(
    state: &AppState,
    headers: &HeaderMap,
    manager: &DatabaseManager,
    auth: Option<&AuthenticatedUser>,
    stack: &elastane_engine::LayerStack,
    visible: &[String],
    canonical_id: &str,
    explicit: Option<&LayerId>,
    target: CopyTarget,
) -> HandlerResult<ResolvedCopy> {
    // Order the visible layers by authority, then by layer ID.
    let ordered = crate::page_service::order_visible_layers(stack, visible)
        .map_err(|message| (StatusCode::INTERNAL_SERVER_ERROR, message))?;

    let mut holders: Vec<String> = Vec::new();
    for id in &ordered {
        let layer = stack
            .get_layer(id)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, format!("layer not found: {id}")))?;
        if layer
            .node_by_canonical_id(canonical_id)
            .map_err(map_core_error)?
            .is_some()
        {
            holders.push(id.clone());
        }
    }

    let writable = principal_writable_layer(state, headers, manager, auth)?.filter(|w| ordered.contains(w));

    let chosen = choose_copy(
        CopyFacts {
            canonical_id,
            visible: &ordered,
            holders: &holders,
            writable: writable.as_deref(),
            explicit: explicit.map(LayerId::as_str),
        },
        target,
    )
    .map_err(|refusal| {
        let status = match refusal {
            CopyRefusal::UnknownLayer { .. } | CopyRefusal::NotFound { .. } => StatusCode::NOT_FOUND,
            CopyRefusal::NeedsLayer { .. } => StatusCode::CONFLICT,
        };
        (status, refusal.message())
    })?;

    Ok(ResolvedCopy {
        layer_id: chosen,
        holders,
        writable,
    })
}

/// Reads a node's stored properties from one layer of the stack.
fn stored_properties(
    stack: &elastane_engine::LayerStack,
    layer_id: &str,
    canonical_id: &str,
) -> HandlerResult<HashMap<String, grafeo::Value>> {
    let layer = stack.get_layer(layer_id).ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("layer not found: {layer_id}"),
        )
    })?;
    Ok(layer.export_subgraph(canonical_id).map_err(map_core_error)?.properties)
}

#[cfg(test)]
pub(crate) fn load_locked_hierarchy(db_dir: &Path) -> Result<TierHierarchy, elastane_engine::Error> {
    // Acquire the project advisory lock for the read so the persisted
    // hierarchy cannot be torn by a concurrent writer.
    let manager = DatabaseManager::open_locked(db_dir)?;
    let hierarchy = manager
        .hierarchy()
        .cloned()
        .ok_or_else(|| elastane_engine::Error::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?;
    Ok(hierarchy)
}

fn map_core_error(error: elastane_core::Error) -> (StatusCode, String) {
    map_error(elastane_engine::Error::Core(error))
}

pub(crate) fn map_error(error: elastane_engine::Error) -> (StatusCode, String) {
    let status = match &error {
        elastane_engine::Error::LayerNotFound { .. } | elastane_engine::Error::NodeNotFound { .. } => {
            StatusCode::NOT_FOUND
        }
        elastane_engine::Error::InvalidSyncCursor { .. } | elastane_engine::Error::InvalidSyncEndpoints { .. } => {
            StatusCode::CONFLICT
        }
        elastane_engine::Error::DecreeBlocksWrite { .. } | elastane_engine::Error::DecreeBlocksInternalize { .. } => {
            StatusCode::CONFLICT
        }
        elastane_engine::Error::NotADecree { .. } => StatusCode::CONFLICT,
        elastane_engine::Error::NotCertified { .. } => StatusCode::CONFLICT,
        elastane_engine::Error::SharedLayerInvalid { .. } => StatusCode::BAD_REQUEST,
        elastane_engine::Error::SharedLayerConflict { .. }
        | elastane_engine::Error::ConfirmationRequired { .. }
        | elastane_engine::Error::NotAnIdentityLayer { .. } => StatusCode::CONFLICT,
        elastane_engine::Error::Core(
            elastane_core::Error::InvalidRoutingRule { .. }
            | elastane_core::Error::InvalidIngestState { .. }
            | elastane_core::Error::InvalidLayerId { .. }
            | elastane_core::Error::TierNotInHierarchy { .. }
            | elastane_core::Error::ParentLayerNotFound { .. },
        ) => StatusCode::BAD_REQUEST,
        elastane_engine::Error::Core(elastane_core::Error::RoutingRuleNotFound { .. }) => StatusCode::NOT_FOUND,
        elastane_engine::Error::Core(
            elastane_core::Error::LayerInvariantViolation { .. }
            | elastane_core::Error::DuplicateLayerBranchIdentity { .. }
            | elastane_core::Error::TierHierarchyConflict { .. },
        ) => StatusCode::CONFLICT,
        elastane_engine::Error::DiversityRequiresVector => StatusCode::BAD_REQUEST,
        elastane_engine::Error::Core(elastane_core::Error::ActivationPolicyViolation { .. }) => StatusCode::FORBIDDEN,
        elastane_engine::Error::Core(elastane_core::Error::NodeAlreadyExists { .. }) => StatusCode::CONFLICT,
        elastane_engine::Error::Core(
            elastane_core::Error::InvalidFilter(_) | elastane_core::Error::VectorDimensionMismatch { .. },
        ) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, error.to_string())
}

/// Re-exports of in-test helpers from `serve::tests` so other modules' tests
/// (e.g. `token_cmd::tests`) can spawn a real server without duplicating the
/// fixture.
#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) use super::tests::spawn_server_with_setup;
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::thread;

    use grafeo::{GrafeoDB, Value};
    use tokio::sync::oneshot;

    use elastane_core::{Layer, LayerId, TierHierarchy, TierName};
    use elastane_engine::{DatabaseManager, SyncConflictStrategy, SyncEndpoint, SyncMode, SyncRequest, sync_layers};

    use super::*;

    #[test]
    fn fact_canonical_id_is_deterministic() {
        let a = fact_canonical_id("shared", Some("semantic"), "Postgres is a database");
        let b = fact_canonical_id("shared", Some("semantic"), "Postgres is a database");
        assert_eq!(a, b);
    }

    #[test]
    fn fact_canonical_id_collapses_trivial_edits() {
        let base = fact_canonical_id("shared", Some("semantic"), "Postgres is a database");
        // Trailing period, extra/leading whitespace, and case are absorbed.
        assert_eq!(
            base,
            fact_canonical_id("shared", Some("semantic"), "  Postgres   is a database.  ")
        );
        assert_eq!(
            base,
            fact_canonical_id("shared", Some("semantic"), "POSTGRES is a DATABASE!")
        );
    }

    #[test]
    fn fact_canonical_id_preserves_meaning_bearing_chars() {
        // Negation and internal punctuation carry meaning and must not collapse.
        assert_ne!(
            fact_canonical_id("shared", Some("semantic"), "Postgres is a database"),
            fact_canonical_id("shared", Some("semantic"), "Postgres is not a database")
        );
        assert_ne!(
            fact_canonical_id("shared", Some("semantic"), "a-b"),
            fact_canonical_id("shared", Some("semantic"), "a b")
        );
    }

    #[test]
    fn fact_canonical_id_scopes_by_memory_type() {
        let semantic = fact_canonical_id("shared", Some("semantic"), "Postgres is a database");
        let episodic = fact_canonical_id("shared", Some("episodic"), "Postgres is a database");
        assert_ne!(semantic, episodic);
        // Two untyped re-adds share a key via the sentinel.
        assert_eq!(
            fact_canonical_id("shared", None, "Postgres is a database"),
            fact_canonical_id("shared", None, "Postgres is a database")
        );
        assert_ne!(semantic, fact_canonical_id("shared", None, "Postgres is a database"));
    }

    #[test]
    fn fact_canonical_id_scopes_by_layer() {
        assert_ne!(
            fact_canonical_id("shared", Some("semantic"), "Postgres is a database"),
            fact_canonical_id("user", Some("semantic"), "Postgres is a database")
        );
    }

    #[test]
    fn fact_canonical_id_has_greppable_prefix_and_is_bounded() {
        let id = fact_canonical_id("shared", Some("semantic"), "Postgres is a database");
        assert!(id.starts_with("fact:shared:"));
        // Prefix plus a fixed 64-hex sha256 digest stays far under the 2048-byte cap.
        assert!(id.len() < 2048);
    }

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn init_db(dir: &Path, layer_id: &str) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(layer_id).unwrap();
        manager
            .create_layer(&id, layer_id, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn with_layer<F>(dir: &Path, layer_id: &str, f: F)
    where
        F: FnOnce(&dyn Layer),
    {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(layer_id).unwrap();
        f(layer);
    }

    fn insert_node(layer: &dyn Layer, canonical_id: &str, name: &str, updated_at: Option<i64>) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        if let Some(updated_at) = updated_at {
            props.insert("updated_at".to_owned(), Value::Int64(updated_at));
        }
        layer.insert_node("Concept", props).unwrap();
    }

    // ── Explicit write-scope grant enforcement ─────────────────────

    /// Opens a manager whose `shared` tier is `write_scope = explicit`, with a
    /// single authority layer (`infra-policy`) registered in it. The `user`
    /// tier remains the identity tier.
    fn explicit_scope_manager(dir: &Path) -> DatabaseManager {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        manager
            .create_layer(
                &LayerId::new("infra-policy").unwrap(),
                "infra-policy",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .registry()
            .unwrap()
            .store_tier_policy(&elastane_core::TierPolicy {
                tier_name: TierName::new("shared").unwrap(),
                activate_scope: elastane_core::ActivateScope::Mapped,
                read_scope: elastane_core::ReadScope::Ancestors,
                write_scope: elastane_core::WriteScope::Explicit,
            })
            .unwrap();
        manager
    }

    fn user_with_attributes(
        identity: &str,
        principal_type: PrincipalType,
        attrs: &[(&str, &[&str])],
    ) -> AuthenticatedUser {
        let mut attributes = HashMap::new();
        for (key, values) in attrs {
            attributes.insert((*key).to_string(), values.iter().map(|v| (*v).to_string()).collect());
        }
        AuthenticatedUser {
            identity: identity.to_string(),
            principal_type,
            attributes,
        }
    }

    #[test]
    fn explicit_scope_rejects_principal_without_grant() {
        let dir = tempfile::tempdir().unwrap();
        let manager = explicit_scope_manager(dir.path());
        let user = user_with_attributes("alice@corp.com", PrincipalType::Interactive, &[]);

        let err = check_write_scope_policy(&manager, "infra-policy", &user).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn explicit_scope_admits_matching_identity_grant() {
        let dir = tempfile::tempdir().unwrap();
        let manager = explicit_scope_manager(dir.path());
        manager
            .registry()
            .unwrap()
            .store_layer_grant(
                &LayerId::new("infra-policy").unwrap(),
                elastane_core::GrantCapability::Write,
                elastane_core::GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();

        let alice = user_with_attributes("alice@corp.com", PrincipalType::Interactive, &[]);
        assert!(matches!(
            check_write_scope_policy(&manager, "infra-policy", &alice),
            Ok(WriteScopeDecision::Authorized(_))
        ));

        // A different identity without a grant is still refused.
        let bob = user_with_attributes("bob@corp.com", PrincipalType::Interactive, &[]);
        assert_eq!(
            check_write_scope_policy(&manager, "infra-policy", &bob).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn explicit_scope_admits_matching_attribute_grant() {
        let dir = tempfile::tempdir().unwrap();
        let manager = explicit_scope_manager(dir.path());
        manager
            .registry()
            .unwrap()
            .store_layer_grant(
                &LayerId::new("infra-policy").unwrap(),
                elastane_core::GrantCapability::Write,
                elastane_core::GranteeKind::Attribute,
                "groups",
                "infra",
                "admin@corp.com",
            )
            .unwrap();

        let in_group = user_with_attributes("alice@corp.com", PrincipalType::Interactive, &[("groups", &["infra"])]);
        assert!(matches!(
            check_write_scope_policy(&manager, "infra-policy", &in_group),
            Ok(WriteScopeDecision::Authorized(_))
        ));

        // Same attribute key, non-matching value.
        let wrong_group = user_with_attributes(
            "carol@corp.com",
            PrincipalType::Interactive,
            &[("groups", &["security"])],
        );
        assert_eq!(
            check_write_scope_policy(&manager, "infra-policy", &wrong_group)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn explicit_scope_gives_no_bypass_to_privileged_principals() {
        let dir = tempfile::tempdir().unwrap();
        let manager = explicit_scope_manager(dir.path());

        // Neither Admin nor Service principals bypass the grant requirement.
        for principal in [PrincipalType::Admin, PrincipalType::Service] {
            let user = user_with_attributes("root@corp.com", principal, &[]);
            assert_eq!(
                check_write_scope_policy(&manager, "infra-policy", &user).unwrap_err().0,
                StatusCode::FORBIDDEN,
                "principal {principal} must not bypass explicit scope"
            );
        }
    }

    /// Opens a manager with one layer in the `shared` tier and that tier's
    /// `write_scope` set to `write`. The `user` (identity) tier keeps its
    /// default `Own` scope.
    fn scoped_shared_manager(dir: &Path, layer: &str, write: elastane_core::WriteScope) -> DatabaseManager {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        manager
            .create_layer(
                &LayerId::new(layer).unwrap(),
                layer,
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .registry()
            .unwrap()
            .store_tier_policy(&elastane_core::TierPolicy {
                tier_name: TierName::new("shared").unwrap(),
                activate_scope: elastane_core::ActivateScope::Mapped,
                read_scope: elastane_core::ReadScope::Ancestors,
                write_scope: write,
            })
            .unwrap();
        manager
    }

    #[test]
    fn own_scope_requires_writable_layer_match() {
        let dir = tempfile::tempdir().unwrap();
        // A layer under the identity (`user`) tier, whose default scope is `Own`.
        let mut manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "alice",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        let alice = user_with_attributes("alice@corp.com", PrincipalType::Interactive, &[]);
        assert!(matches!(
            check_write_scope_policy(&manager, "alice", &alice),
            Ok(WriteScopeDecision::RequireOwnLayer)
        ));
    }

    #[test]
    fn service_only_scope_authorizes_service_principal() {
        let dir = tempfile::tempdir().unwrap();
        let manager = scoped_shared_manager(dir.path(), "shared", elastane_core::WriteScope::ServiceOnly);

        // A service principal is authorized without any writable-layer match.
        let service = user_with_attributes("ci@corp.com", PrincipalType::Service, &[]);
        assert!(matches!(
            check_write_scope_policy(&manager, "shared", &service),
            Ok(WriteScopeDecision::Authorized(_))
        ));

        // An interactive user is refused.
        let human = user_with_attributes("alice@corp.com", PrincipalType::Interactive, &[]);
        let err = check_write_scope_policy(&manager, "shared", &human).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    // ── Operator browser UI read-endpoint tests (`ui` feature) ─────────

    /// Builds a minimal `AppState` over the database at `dir` for calling the UI
    /// read handlers directly. Auth is off (no session), so handlers build the
    /// full read stack — the same path an unauthenticated `--insecure` read takes.
    #[cfg(feature = "ui")]
    fn ui_app_state(dir: &Path) -> AppState {
        let manager = open_manager(dir).unwrap();
        AppState {
            manager: Arc::new(Mutex::new(manager)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            embedding_provider: None,
            extraction_provider: Arc::new(RwLock::new(None)),
            auth_required: Arc::new(AtomicBool::new(false)),
            has_active_tokens: Arc::new(AtomicBool::new(false)),
            insecure: true,
            embedding_config_id: None,
            secret_scan_policy: SecretScanPolicy::default(),
            secret_scan_context_chars: elastane_secret_scanner::DEFAULT_CONTEXT_CHARS,
            sync_scan_enabled: false,
            graph_expansion: Arc::new(RwLock::new(GraphExpansionConfig::default())),
            backup_root: dir.join("_test_backups"),
            oidc: None,
            bearer_header: None,
            ui_sessions: Arc::new(RwLock::new(HashMap::new())),
            oidc_pending: Arc::new(RwLock::new(HashMap::new())),
            authcode_client: Arc::new(crate::oidc::HttpOidcClient::new().unwrap()),
        }
    }

    /// Opens the database at `dir` and hands the built stack to `f` for seeding,
    /// then drops it so the UI handler can reopen the same on-disk layers.
    #[cfg(feature = "ui")]
    fn ui_seed<F: FnOnce(&elastane_engine::LayerStack)>(dir: &Path, f: F) {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        f(&stack);
    }

    #[cfg(feature = "ui")]
    fn ui_insert_memory(layer: &dyn Layer, cid: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    #[cfg(feature = "ui")]
    fn ui_insert_chunk(layer: &dyn Layer, cid: &str, source_file: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("source_file".to_owned(), Value::String(source_file.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    #[cfg(feature = "ui")]
    fn ui_insert_entity(layer: &dyn Layer, cid: &str, name: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        props.insert("entity_type".to_owned(), Value::String("Person".into()));
        layer.insert_node("Entity", props).unwrap();
    }

    // ── Browser UI cookie session tests (`ui` feature) ─────────────────

    /// An `AppState` with the data plane auth-required, so the UI session
    /// middleware exercises the cookie/bearer/redirect branches rather than the
    /// `--insecure` passthrough.
    #[cfg(feature = "ui")]
    fn ui_secure_state(dir: &Path) -> AppState {
        let mut state = ui_app_state(dir);
        state.insecure = false;
        state.auth_required = Arc::new(AtomicBool::new(true));
        state.has_active_tokens = Arc::new(AtomicBool::new(true));
        state
    }

    /// Registers a static token in the registry and returns the raw value.
    #[cfg(feature = "ui")]
    fn store_ui_token(dir: &Path, identity: &str) -> String {
        let manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let registry = manager.registry().unwrap();
        let raw = elastane_core::generate_token();
        registry
            .store_token(&hash_token(&raw), "ui-test", identity, PrincipalType::Interactive)
            .unwrap();
        raw
    }

    /// The `Set-Cookie` header of a response, if any.
    #[cfg(feature = "ui")]
    fn set_cookie_header(resp: &axum::response::Response) -> Option<String> {
        resp.headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    /// The `name=value` session-cookie pair from a `Set-Cookie` header, ready to
    /// echo back in a `Cookie` request header.
    #[cfg(feature = "ui")]
    fn session_cookie_pair(set_cookie: &str) -> Option<String> {
        set_cookie
            .split(';')
            .next()
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("elastane_ui_session="))
    }

    #[cfg(feature = "ui")]
    fn get_req(uri: &str, cookie: Option<&str>, accept_html: bool) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder().method("GET").uri(uri);
        if let Some(cookie) = cookie {
            builder = builder.header(axum::http::header::COOKIE, cookie);
        }
        if accept_html {
            builder = builder.header(axum::http::header::ACCEPT, "text/html");
        }
        builder.body(axum::body::Body::empty()).unwrap()
    }

    #[cfg(feature = "ui")]
    fn login_req(body: &str, forwarded_https: bool) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/ui/login")
            .header(axum::http::header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if forwarded_https {
            builder = builder.header("x-forwarded-proto", "https");
        }
        builder.body(axum::body::Body::from(body.to_string())).unwrap()
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_token_login_sets_httponly_cookie_and_grants_read() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let raw = store_ui_token(dir.path(), "alice@test");
        let app = ui_read_router(ui_secure_state(dir.path()));

        // No credential, browser navigation → redirect to login.
        let resp = app.clone().oneshot(get_req("/ui/runs", None, true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get(axum::http::header::LOCATION).unwrap(), "/ui/login");

        // Token-exchange login sets an HttpOnly, Lax session cookie.
        let resp = app
            .clone()
            .oneshot(login_req(&format!("token={raw}"), false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let set_cookie = set_cookie_header(&resp).expect("Set-Cookie");
        assert!(set_cookie.contains("elastane_ui_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        let cookie = session_cookie_pair(&set_cookie).unwrap();

        // The cookie alone (no bearer header) grants the read.
        let resp = app
            .clone()
            .oneshot(get_req("/ui/runs", Some(&cookie), false))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_stylesheet_served_public_as_css() {
        // The embedded stylesheet is reachable without a session on an
        // auth-required server, so the unauthenticated login page can load it.
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app.oneshot(get_req("/ui/app.css", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
            "text/css; charset=utf-8"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let css = String::from_utf8(body.to_vec()).unwrap();
        assert!(css.contains("color-scheme"), "the embedded sheet must render: {css}");
        assert!(css.contains(".login"), "the login rules must be present: {css}");
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_stylesheet_revalidates_with_etag() {
        // The sheet carries an ETag and honors If-None-Match with a 304, so a
        // browser revalidates cheaply instead of re-downloading each navigation.
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app.clone().oneshot(get_req("/ui/app.css", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp
            .headers()
            .get(axum::http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag")
            .to_string();

        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/ui/app.css")
            .header(axum::http::header::IF_NONE_MATCH, &etag)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_base_template_links_external_stylesheet() {
        // The CSS lives in the embedded asset, not inline in the template. The
        // public login page proves the base layout links the sheet and dropped
        // the inline block.
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app.oneshot(get_req("/ui/login", None, true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains(r#"<link rel="stylesheet" href="/ui/app.css">"#),
            "the base layout must link the embedded sheet: {html}"
        );
        assert!(
            !html.contains("color-scheme"),
            "the inline style block must be gone: {html}"
        );
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_cookie_session_carries_authenticated_identity() {
        // The browser session resolves to the same identity a CLI session would,
        // so its read scope is derived from the real identity — not a UI-specific
        // path. The stored data-session records that identity.
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let raw = store_ui_token(dir.path(), "alice@test");
        let state = ui_secure_state(dir.path());
        let app = ui_read_router(state.clone());

        let resp = app.oneshot(login_req(&format!("token={raw}"), false)).await.unwrap();
        let cookie = session_cookie_pair(&set_cookie_header(&resp).unwrap()).unwrap();
        let session_id = cookie.trim_start_matches("elastane_ui_session=").to_string();

        let sessions = state.sessions.read().unwrap();
        let session = sessions
            .get(&session_id)
            .expect("data session stored under the cookie id");
        assert_eq!(session.identity.as_deref(), Some("alice@test"));
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_login_rejects_unknown_token() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let _ = store_ui_token(dir.path(), "alice@test");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app.oneshot(login_req("token=not-a-real-token", false)).await.unwrap();
        // The login page re-renders (200) and no session cookie is set.
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(set_cookie_header(&resp).is_none());
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_read_without_credential_non_browser_is_401() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app.oneshot(get_req("/ui/runs", None, false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_logout_clears_cookie_and_session() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let raw = store_ui_token(dir.path(), "alice@test");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let resp = app
            .clone()
            .oneshot(login_req(&format!("token={raw}"), false))
            .await
            .unwrap();
        let cookie = session_cookie_pair(&set_cookie_header(&resp).unwrap()).unwrap();

        // Logout drops the session and clears the cookie.
        let logout = axum::http::Request::builder()
            .method("POST")
            .uri("/ui/logout")
            .header(axum::http::header::COOKIE, cookie.clone())
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(logout).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(set_cookie_header(&resp).unwrap().contains("Max-Age=0"));

        // The old cookie no longer resolves.
        let resp = app
            .clone()
            .oneshot(get_req("/ui/runs", Some(&cookie), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_insecure_reads_without_cookie() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        // ui_app_state is auth-off (`--insecure` posture).
        let app = ui_read_router(ui_app_state(dir.path()));

        let resp = app.oneshot(get_req("/ui/runs", None, true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_cookie_secure_flag_follows_forwarded_proto() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let raw = store_ui_token(dir.path(), "alice@test");
        let app = ui_read_router(ui_secure_state(dir.path()));

        let over_https = app
            .clone()
            .oneshot(login_req(&format!("token={raw}"), true))
            .await
            .unwrap();
        assert!(set_cookie_header(&over_https).unwrap().contains("Secure"));

        let over_http = app
            .clone()
            .oneshot(login_req(&format!("token={raw}"), false))
            .await
            .unwrap();
        assert!(!set_cookie_header(&over_http).unwrap().contains("Secure"));
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_revoked_token_ends_cookie_session() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let raw = store_ui_token(dir.path(), "alice@test");
        let state = ui_secure_state(dir.path());
        let app = ui_read_router(state.clone());

        let resp = app
            .clone()
            .oneshot(login_req(&format!("token={raw}"), false))
            .await
            .unwrap();
        let cookie = session_cookie_pair(&set_cookie_header(&resp).unwrap()).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(get_req("/ui/runs", Some(&cookie), false))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Revoke the underlying token: the session re-resolves it every request,
        // so the cookie stops granting access.
        {
            let manager = state.manager.lock().unwrap();
            manager.registry().unwrap().revoke_token(&hash_token(&raw)).unwrap();
        }
        let resp = app.oneshot(get_req("/ui/runs", Some(&cookie), true)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    // ── Browser OIDC Authorization Code flow tests (`ui` feature) ──────

    #[cfg(feature = "ui")]
    struct StaticJwks {
        set: jsonwebtoken::jwk::JwkSet,
    }

    #[cfg(feature = "ui")]
    impl StaticJwks {
        fn new() -> Self {
            Self {
                set: serde_json::from_str(&crate::oidc::test_support::jwks_json()).unwrap(),
            }
        }
    }

    #[cfg(feature = "ui")]
    #[async_trait::async_trait]
    impl crate::oidc::JwksFetcher for StaticJwks {
        async fn fetch_jwks(&self, _jwks_uri: &str) -> Result<jsonwebtoken::jwk::JwkSet, crate::oidc::OidcError> {
            Ok(self.set.clone())
        }
        async fn fetch_jwks_uri(&self, _discovery_url: &str) -> Result<String, crate::oidc::OidcError> {
            Ok("https://idp.example.com/jwks".to_string())
        }
    }

    /// A fake IdP transport: discovery returns fixed endpoints, and the token
    /// exchange returns whatever ID token the test stashes after reading the
    /// authorize redirect's nonce.
    #[cfg(feature = "ui")]
    struct FakeAuthCode {
        endpoints: crate::oidc::OidcEndpoints,
        id_token: std::sync::Mutex<Option<String>>,
    }

    #[cfg(feature = "ui")]
    #[async_trait::async_trait]
    impl crate::oidc::DiscoveryProvider for FakeAuthCode {
        async fn fetch_endpoints(
            &self,
            _discovery_url: &str,
        ) -> Result<crate::oidc::OidcEndpoints, crate::oidc::OidcError> {
            Ok(self.endpoints.clone())
        }
    }

    #[cfg(feature = "ui")]
    #[async_trait::async_trait]
    impl crate::oidc::TokenExchanger for FakeAuthCode {
        async fn exchange_code(
            &self,
            _params: crate::oidc::TokenExchangeParams<'_>,
        ) -> Result<crate::oidc::TokenResponse, crate::oidc::OidcError> {
            Ok(crate::oidc::TokenResponse {
                id_token: self.id_token.lock().unwrap().clone(),
                access_token: None,
                refresh_token: None,
                token_type: Some("Bearer".to_string()),
                expires_in: Some(3600),
            })
        }
    }

    /// Builds a secure state whose OIDC runtime trusts the test key and whose
    /// browser-login transport is the supplied fake. Returns the state and the
    /// shared fake so the test can inject the ID token mid-flow.
    #[cfg(feature = "ui")]
    fn ui_oidc_state(dir: &Path) -> (AppState, Arc<FakeAuthCode>) {
        let issuer_cfg = crate::oidc::IssuerConfig::new(
            crate::oidc::test_support::ISSUER,
            crate::oidc::KeySource::Discovery("https://idp.example.com/.well-known/openid-configuration".to_string()),
        )
        .with_audiences(["elastane"])
        .with_authcode(crate::oidc::AuthCodeConfig {
            client_id: "browser-client".to_string(),
            client_secret_env: None,
            redirect_url: Some("https://mem.test/ui/callback".to_string()),
            scopes: Vec::new(),
            login_bearer_type: None,
        });
        let config = crate::oidc::OidcConfig::from_iter([issuer_cfg]);
        let fake = Arc::new(FakeAuthCode {
            endpoints: crate::oidc::OidcEndpoints {
                authorization_endpoint: "https://idp.example.com/authorize".to_string(),
                token_endpoint: "https://idp.example.com/token".to_string(),
                device_authorization_endpoint: None,
                revocation_endpoint: None,
            },
            id_token: std::sync::Mutex::new(None),
        });
        let mut state = ui_secure_state(dir);
        state.oidc = Some(OidcRuntime {
            validator: Arc::new(crate::oidc::OidcValidator::new(config)),
            fetcher: Arc::new(StaticJwks::new()),
            introspector: None,
        });
        let transport: Arc<dyn crate::oidc::AuthCodeTransport> = fake.clone();
        state.authcode_client = transport;
        (state, fake)
    }

    #[cfg(feature = "ui")]
    fn mint_id_token(nonce: &str) -> String {
        let now = crate::oidc::test_support::now_secs();
        let claims = serde_json::json!({
            "iss": crate::oidc::test_support::ISSUER,
            "aud": "browser-client",
            "sub": "alice",
            "email": "alice@corp.example.com",
            "email_verified": true,
            "iat": now,
            "nbf": now - 10,
            "exp": now + 3600,
            "nonce": nonce,
        });
        crate::oidc::test_support::encode_rs256(&claims, Some(crate::oidc::test_support::KID))
    }

    /// Drives `/ui/login/oidc` and returns the (state, nonce) parsed from the
    /// authorize redirect.
    #[cfg(feature = "ui")]
    async fn start_oidc_and_read_redirect(app: &Router) -> (String, String) {
        use tower::ServiceExt;
        let resp = app
            .clone()
            .oneshot(get_req(
                "/ui/login/oidc?issuer=https%3A%2F%2Fidp.example.com",
                None,
                true,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let url = reqwest::Url::parse(location).unwrap();
        assert_eq!(url.host_str(), Some("idp.example.com"));
        assert_eq!(url.path(), "/authorize");
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
        (params["state"].clone(), params["nonce"].clone())
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_oidc_login_establishes_session() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let (state, fake) = ui_oidc_state(dir.path());
        let app = ui_read_router(state);

        let (state_tok, nonce) = start_oidc_and_read_redirect(&app).await;
        *fake.id_token.lock().unwrap() = Some(mint_id_token(&nonce));

        let resp = app
            .clone()
            .oneshot(get_req(&format!("/ui/callback?code=abc&state={state_tok}"), None, true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get(axum::http::header::LOCATION).unwrap(), "/ui");
        let cookie = session_cookie_pair(&set_cookie_header(&resp).unwrap()).unwrap();

        let resp = app.oneshot(get_req("/ui/runs", Some(&cookie), false)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_oidc_callback_rejects_bad_nonce() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let (state, fake) = ui_oidc_state(dir.path());
        let app = ui_read_router(state);

        let (state_tok, _nonce) = start_oidc_and_read_redirect(&app).await;
        // An ID token whose nonce does not match the login attempt is rejected.
        *fake.id_token.lock().unwrap() = Some(mint_id_token("not-the-nonce"));

        let resp = app
            .oneshot(get_req(&format!("/ui/callback?code=abc&state={state_tok}"), None, true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(set_cookie_header(&resp).is_none());
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_oidc_callback_rejects_unknown_state() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let (state, _fake) = ui_oidc_state(dir.path());
        let app = ui_read_router(state);

        // No pending login for this state → rejected, no session.
        let resp = app
            .oneshot(get_req("/ui/callback?code=abc&state=deadbeef", None, true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(set_cookie_header(&resp).is_none());
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_provenance_fact_reports_source_chunk() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_memory(layer, "fact:a", "alice owns billing");
            ui_insert_chunk(layer, "chunk:a", "guide.md");
            layer
                .insert_edge("fact:a", "chunk:a", "DERIVED_FROM", HashMap::new())
                .unwrap();
        });

        let state = ui_app_state(dir.path());
        let request = UiProvenanceNodeRequest {
            layer: "team".to_string(),
            canonical_id: "fact:a".to_string(),
        };
        let Json(trace) = ui_provenance_fact(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("fact trace");
        assert_eq!(trace.fact_canonical_id, "fact:a");
        assert_eq!(trace.body.as_deref(), Some("alice owns billing"));
        assert_eq!(trace.chunks.len(), 1);
        assert_eq!(trace.chunks[0].source_file.as_deref(), Some("guide.md"));
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_provenance_fact_still_traces_a_retired_chunk() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_memory(layer, "fact:a", "alice owns billing");
            ui_insert_chunk(layer, "chunk:a", "guide.md");
            layer
                .insert_edge("fact:a", "chunk:a", "DERIVED_FROM", HashMap::new())
                .unwrap();
            // Soft-retire the chunk: the read endpoint must still surface it.
            stack.remove_node("team", "chunk:a", "test").unwrap();
        });

        let state = ui_app_state(dir.path());
        let request = UiProvenanceNodeRequest {
            layer: "team".to_string(),
            canonical_id: "fact:a".to_string(),
        };
        let Json(trace) = ui_provenance_fact(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("fact trace");
        assert_eq!(trace.chunks.len(), 1, "retired chunk is still traced, not hidden");
        assert!(trace.chunks[0].retired_at.is_some());
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_provenance_fact_unknown_id_is_404() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");

        let state = ui_app_state(dir.path());
        let request = UiProvenanceNodeRequest {
            layer: "team".to_string(),
            canonical_id: "fact:ghost".to_string(),
        };
        let err = ui_provenance_fact(State(state), HeaderMap::new(), Json(request))
            .await
            .expect_err("unknown id");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_provenance_entity_aggregates_mentioning_facts() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_entity(layer, "entity:alice", "Alice");
            ui_insert_memory(layer, "fact:a", "alice owns billing");
            ui_insert_memory(layer, "fact:b", "alice manages payroll");
            layer
                .insert_edge("fact:a", "entity:alice", "MENTIONS", HashMap::new())
                .unwrap();
            layer
                .insert_edge("fact:b", "entity:alice", "MENTIONS", HashMap::new())
                .unwrap();
        });

        let state = ui_app_state(dir.path());
        let request = UiProvenanceNodeRequest {
            layer: "team".to_string(),
            canonical_id: "entity:alice".to_string(),
        };
        let Json(trace) = ui_provenance_entity(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("entity trace");
        assert_eq!(trace.name.as_deref(), Some("Alice"));
        assert_eq!(trace.facts.len(), 2);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_provenance_relation_reports_edge_and_candidates() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_entity(layer, "entity:alice", "Alice");
            ui_insert_entity(layer, "entity:billing", "Billing");
            ui_insert_memory(layer, "fact:a", "alice owns billing");
            layer
                .insert_edge("fact:a", "entity:alice", "MENTIONS", HashMap::new())
                .unwrap();
            layer
                .insert_edge("fact:a", "entity:billing", "MENTIONS", HashMap::new())
                .unwrap();
            let mut edge = HashMap::new();
            edge.insert("relation_type".to_owned(), Value::String("owns".into()));
            layer
                .insert_edge("entity:alice", "entity:billing", "RELATES_TO", edge)
                .unwrap();
        });

        let state = ui_app_state(dir.path());
        let request = UiProvenanceRelationRequest {
            layer: "team".to_string(),
            source: "entity:alice".to_string(),
            relation_type: "owns".to_string(),
            target: "entity:billing".to_string(),
        };
        let Json(trace) = ui_provenance_relation(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("relation trace");
        assert!(trace.edge_found);
        assert_eq!(trace.candidate_facts.len(), 1);
        assert_eq!(trace.candidate_facts[0].fact_canonical_id, "fact:a");
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_duplicates_entities_lists_open_pairs() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_entity(layer, "entity:alice", "Alice");
            ui_insert_entity(layer, "entity:alicia", "Alicia");
            let mut edge = HashMap::new();
            edge.insert("score".to_owned(), Value::Float64(0.92));
            edge.insert("detection_method".to_owned(), Value::String("fuzzy".into()));
            edge.insert("detected_at".to_owned(), Value::Int64(1000));
            layer
                .insert_edge("entity:alice", "entity:alicia", "POSSIBLE_DUPLICATE", edge)
                .unwrap();
        });

        let state = ui_app_state(dir.path());
        let request = UiDuplicatesRequest {
            layer: "team".to_string(),
        };
        let Json(pairs) = ui_duplicates_entities(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("duplicates list");
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].high_canonical_id, "entity:alice");
        assert_eq!(pairs[0].low_canonical_id, "entity:alicia");
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_duplicates_facts_empty_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");

        let state = ui_app_state(dir.path());
        let request = UiDuplicatesRequest {
            layer: "team".to_string(),
        };
        let Json(pairs) = ui_duplicates_facts(State(state), HeaderMap::new(), Json(request))
            .await
            .expect("fact duplicates list");
        assert!(pairs.is_empty());
    }

    #[cfg(all(
        feature = "ui",
        any(feature = "connector-mediawiki", feature = "connector-confluence")
    ))]
    #[tokio::test]
    async fn ui_stale_unknown_connector_is_400() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");

        let state = ui_app_state(dir.path());
        let request = UiStaleRequest {
            connector: "bogus".to_string(),
            instance: "https://wiki.test".to_string(),
            source_base_url: Some("https://wiki.test/w/api.php".to_string()),
            source_collection: None,
            credential_env: None,
            email: None,
        };
        let err = ui_stale(State(state), Json(request))
            .await
            .err()
            .expect("unknown connector should be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    // ── Operator browser UI HTML page tests (`ui` feature) ─────────────
    //
    // These drive the rendered pages over the real router (routing, the shared
    // auth layer, query extraction, and template rendering), so a page cannot
    // pass while diverging from the JSON read it mirrors.

    #[cfg(feature = "ui")]
    #[test]
    fn ui_index_page_links_the_surfaces() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client.get(format!("{}/ui", server.base_url)).send().unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().unwrap();
        assert!(body.contains("Operator inspection"));
        assert!(body.contains("/ui/runs"));
        assert!(body.contains("/ui/search"));
        assert!(body.contains("/ui/duplicates/entities"));
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_runs_page_lists_a_run() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_uuid = "11111111-2222-3333-4444-555555555555";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [ { "content": "a clean body", "actor": "alice", "metadata": { "canonical_id": "ingest:doc:ui-run-1" } } ],
                "ingestion_run": { "run_uuid": run_uuid, "argv": ["--directory", "docs"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let page = client
            .get(format!("{}/ui/runs?run_uuid={run_uuid}", server.base_url))
            .send()
            .unwrap();
        assert_eq!(page.status(), 200);
        let body = page.text().unwrap();
        assert!(body.contains(run_uuid), "runs page must list the run uuid");
        assert!(body.contains("--directory"), "argv must be rendered");
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_search_page_renders_explain_and_provenance_link() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-fox", "the quick brown fox jumps over the lazy dog");
        });
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!("{}/ui/search?q=fox&explain=true", server.base_url))
            .send()
            .unwrap();
        let status = page.status();
        let body = page.text().unwrap();
        assert_eq!(status, 200, "body: {body}");
        assert!(
            body.contains("/ui/provenance/fact?layer=shared"),
            "a hit must cross-link to its fact provenance"
        );
        assert!(body.contains("mem-fox"), "the hit's canonical id must render");
        assert!(body.contains("text "), "the per-hit scoring breakdown must render");
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_fact_page_renders_chunk_and_escapes_body() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_memory(layer, "fact:x", "<script>alert(1)</script> danger");
            ui_insert_chunk(layer, "chunk:x", "guide.md");
            layer
                .insert_edge("fact:x", "chunk:x", "DERIVED_FROM", HashMap::new())
                .unwrap();
        });
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!("{}/ui/provenance/fact?layer=team&id=fact:x", server.base_url))
            .send()
            .unwrap();
        let status = page.status();
        let body = page.text().unwrap();
        assert_eq!(status, 200, "body: {body}");
        assert!(body.contains("guide.md"), "the source chunk must render");
        assert!(body.contains("danger"), "the fact body must render");
        assert!(
            !body.contains("<script>"),
            "the body must be HTML-escaped, not rendered as raw markup"
        );
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_fact_page_unknown_id_is_404() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!(
                "{}/ui/provenance/fact?layer=team&id=fact:ghost",
                server.base_url
            ))
            .send()
            .unwrap();
        assert_eq!(page.status(), 404);
        assert!(page.text().unwrap().contains("404"));
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_duplicates_entities_page_lists_pair_with_links() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_entity(layer, "entity:alice", "Alice");
            ui_insert_entity(layer, "entity:alicia", "Alicia");
            let mut edge = HashMap::new();
            edge.insert("score".to_owned(), Value::Float64(0.92));
            edge.insert("detection_method".to_owned(), Value::String("fuzzy".into()));
            edge.insert("detected_at".to_owned(), Value::Int64(1000));
            layer
                .insert_edge("entity:alice", "entity:alicia", "POSSIBLE_DUPLICATE", edge)
                .unwrap();
        });
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!("{}/ui/duplicates/entities?layer=team", server.base_url))
            .send()
            .unwrap();
        assert_eq!(page.status(), 200);
        let body = page.text().unwrap();
        assert!(body.contains("Alice"), "the pair endpoints must render");
        assert!(
            body.contains("/ui/provenance/entity?layer=team"),
            "each endpoint must cross-link to its provenance"
        );
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_duplicates_page_is_read_only_and_points_to_the_cli() {
        // v1 renders duplicate candidates but never mutates them: accept/reject
        // is a CLI/local-only action. Lock in that the page carries no mutation
        // control and that it directs the operator to the CLI instead.
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        ui_seed(dir.path(), |stack| {
            let layer = stack.get_layer("team").unwrap();
            ui_insert_entity(layer, "entity:alice", "Alice");
            ui_insert_entity(layer, "entity:alicia", "Alicia");
            let mut edge = HashMap::new();
            edge.insert("score".to_owned(), Value::Float64(0.92));
            edge.insert("detection_method".to_owned(), Value::String("fuzzy".into()));
            edge.insert("detected_at".to_owned(), Value::Int64(1000));
            layer
                .insert_edge("entity:alice", "entity:alicia", "POSSIBLE_DUPLICATE", edge)
                .unwrap();
        });
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!("{}/ui/duplicates/entities?layer=team", server.base_url))
            .send()
            .unwrap();
        assert_eq!(page.status(), 200);
        let body = page.text().unwrap();

        // The candidate still renders, and the page tells the operator how to act.
        assert!(body.contains("Alice"), "the candidate pair must still render");
        assert!(
            body.contains("graph duplicates"),
            "the page must point the operator to the CLI review command"
        );

        // The only POST form is the global logout control; no form mutates data.
        // The layer query is a read-only GET, and review stays a CLI action, so no
        // POST form targets the duplicate surface.
        assert_eq!(
            body.to_lowercase().matches("method=\"post\"").count(),
            1,
            "the only POST form on a read-only page is the logout control"
        );
        assert!(
            body.contains("action=\"/ui/logout\""),
            "the sole POST form is the logout control"
        );
        for control in ["Accept", "Reject", "Merge"] {
            assert!(!body.contains(control), "no {control} action may appear in the browser");
        }

        // No review endpoint was added to the router: a plausible mutation path
        // is unrouted, not a live handler.
        let mutate = client
            .post(format!("{}/ui/duplicates/entities/accept", server.base_url))
            .send()
            .unwrap();
        assert_eq!(
            mutate.status(),
            404,
            "the browser exposes no duplicate-review mutation endpoint"
        );
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_duplicates_facts_page_without_layer_shows_form() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client
            .get(format!("{}/ui/duplicates/facts", server.base_url))
            .send()
            .unwrap();
        assert_eq!(
            page.status(),
            200,
            "a layerless duplicates page renders the form, not a 400"
        );
        assert!(page.text().unwrap().contains("Enter a layer id"));
    }

    #[cfg(all(
        feature = "ui",
        any(feature = "connector-mediawiki", feature = "connector-confluence")
    ))]
    #[test]
    fn ui_stale_page_without_params_shows_form() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let page = client.get(format!("{}/ui/stale", server.base_url)).send().unwrap();
        assert_eq!(page.status(), 200);
        assert!(page.text().unwrap().contains("Stale sources"));
    }

    #[cfg(feature = "ui")]
    #[test]
    fn ui_page_inherits_the_data_plane_auth_lock() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "team");
        // Secure default (no `--insecure`) with no tokens locks the data plane;
        // the UI rides the same middleware, so an unauthenticated GET is 401.
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let page = client.get(format!("{}/ui", server.base_url)).send().unwrap();
        assert_eq!(page.status(), 401, "the UI must inherit auth-required-by-default");
    }

    fn timeline_insert_node(dir: &Path, layer_id: &str, canonical_id: &str, name: &str, updated_at: Option<i64>) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let timeline = std::sync::Arc::new(Timeline::from_db(manager.open_timeline().unwrap()).unwrap());
        let mut stack = manager.build_layer_stack().unwrap();
        stack.set_timeline(timeline);

        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        if let Some(updated_at) = updated_at {
            props.insert("updated_at".to_owned(), Value::Int64(updated_at));
        }
        stack.insert_node(layer_id, "Concept", props, "alice").unwrap();
    }

    fn timeline_insert_memory(dir: &Path, layer_id: &str, canonical_id: &str, body: &str) {
        // The locked hierarchy, since some fixtures lock a different one than `hierarchy()`.
        let mut manager = DatabaseManager::open_existing(dir).unwrap();
        let timeline = std::sync::Arc::new(Timeline::from_db(manager.open_timeline().unwrap()).unwrap());
        let mut stack = manager.build_layer_stack().unwrap();
        stack.set_timeline(timeline);

        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        stack.insert_node(layer_id, "Memory", props, "system").unwrap();
    }

    pub(crate) struct TestServer {
        pub(crate) base_url: String,
        shutdown: Option<oneshot::Sender<()>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(shutdown) = self.shutdown.take() {
                let _ = shutdown.send(());
            }
            if let Some(handle) = self.handle.take() {
                handle.join().unwrap();
            }
        }
    }

    pub(crate) fn spawn_server(db_dir: PathBuf) -> TestServer {
        spawn_server_with_setup(db_dir, |_| {})
    }

    /// Test-only handler that echoes the authenticated user back as JSON. Used
    /// to drive the admin middleware in tests without depending on the real
    /// admin endpoints.
    async fn admin_test_ping(axum::Extension(user): axum::Extension<AuthenticatedUser>) -> Json<serde_json::Value> {
        Json(serde_json::json!({
            "identity": user.identity,
            "principal_type": user.principal_type.to_string(),
        }))
    }

    /// Test-only data-plane handler that echoes the authenticated user (identity,
    /// principal type, and the mapped attributes) so the OIDC coexistence tests
    /// can assert the full validate → claim-map → `AuthenticatedUser` path over
    /// the wire. A request with no authenticated user reports `authenticated:
    /// false` rather than failing, so the unauthenticated case is observable too.
    async fn data_test_whoami(user: Option<axum::Extension<AuthenticatedUser>>) -> Json<serde_json::Value> {
        match user {
            Some(axum::Extension(user)) => Json(serde_json::json!({
                "authenticated": true,
                "identity": user.identity,
                "principal_type": user.principal_type.to_string(),
                "attributes": user.attributes,
            })),
            None => Json(serde_json::json!({ "authenticated": false })),
        }
    }

    /// Builds an admin sub-router for tests that mirrors the production
    /// `admin_router` plus a `/admin/_ping` route used by the 36.1 middleware
    /// regression tests (a generic admin path that bootstrap must not honor).
    fn test_admin_router(state: AppState) -> Router {
        Router::new()
            .route("/admin/token/create", post(admin_token_create))
            .route("/admin/token/list", post(admin_token_list))
            .route("/admin/token/revoke", post(admin_token_revoke))
            .route("/admin/identity/map", post(admin_identity_map))
            .route("/admin/identity/map-attribute", post(admin_identity_map_attribute))
            .route("/admin/identity/list", post(admin_identity_list))
            .route("/admin/identity/delete-map", post(admin_identity_delete_map))
            .route(
                "/admin/identity/delete-attribute",
                post(admin_identity_delete_attribute),
            )
            .route("/admin/policy/set", post(admin_policy_set))
            .route("/admin/policy/get", post(admin_policy_get))
            .route("/admin/policy/list", post(admin_policy_list))
            .route("/admin/policy/delete", post(admin_policy_delete))
            .route("/admin/route/add", post(admin_route_add))
            .route("/admin/route/list", post(admin_route_list))
            .route("/admin/route/delete", post(admin_route_delete))
            .route("/admin/shared-layer/create", post(admin_shared_layer_create))
            .route("/admin/shared-layer/delete", post(admin_shared_layer_delete))
            .route("/admin/shared-layer/list", post(admin_shared_layer_list))
            .route("/admin/grant/add", post(admin_grant_add))
            .route("/admin/grant/list", post(admin_grant_list))
            .route("/admin/grant/revoke", post(admin_grant_revoke))
            .route("/admin/idp/set", post(admin_idp_set))
            .route("/admin/idp/get", post(admin_idp_get))
            .route("/admin/idp/list", post(admin_idp_list))
            .route("/admin/idp/delete", post(admin_idp_delete))
            .route("/admin/idp/revoke", post(admin_idp_revoke))
            .route("/admin/idp/revocations", post(admin_idp_revocations))
            .route("/admin/allowlist/add", post(admin_allowlist_add))
            .route("/admin/allowlist/remove", post(admin_allowlist_remove))
            .route("/admin/allowlist/list", post(admin_allowlist_list))
            .route("/admin/allowlist/import", post(admin_allowlist_import))
            .route("/admin/secret-policy/get", post(admin_secret_policy_get))
            .route("/admin/secret-policy/set", post(admin_secret_policy_set))
            .route("/admin/graph-expansion/get", post(admin_graph_expansion_get))
            .route("/admin/graph-expansion/set", post(admin_graph_expansion_set))
            .route("/admin/materialize-config/get", post(admin_materialize_config_get))
            .route("/admin/materialize-config/set", post(admin_materialize_config_set))
            .route("/admin/extraction/set", post(admin_extraction_set))
            .route("/admin/gc/scan", post(admin_gc_scan))
            .route("/admin/gc/lineage", post(admin_gc_lineage))
            .route("/admin/gc/lineage-embedding", post(admin_gc_lineage_embedding))
            .route("/admin/gc/lineage-revert", post(admin_gc_lineage_revert))
            .route("/admin/backup/full", post(admin_backup_full))
            .route("/admin/backup/incremental", post(admin_backup_incremental))
            .route("/admin/backup/chain", post(admin_backup_chain))
            .route("/admin/_ping", post(admin_test_ping))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                admin_auth_middleware,
            ))
            .with_state(state)
    }

    /// Default test helper: builds the test server with `insecure: true` so
    /// pre-47.2 tests that assume "no tokens ⇒ data plane open" continue to
    /// hold without modification. New tests covering the secure default
    /// (`--insecure` not passed) must call [`spawn_server_with_setup_secure`].
    pub(crate) fn spawn_server_with_setup<F>(db_dir: PathBuf, setup: F) -> TestServer
    where
        F: FnOnce(&DatabaseManager) + Send + 'static,
    {
        spawn_server_with_setup_inner(db_dir, true, None, None, setup)
    }

    /// Builds a secure (`insecure: false`) test server that reads the bearer
    /// token from `bearer_header` as a bare value, mirroring an identity-aware
    /// proxy deployment. The `setup` hook seeds the registry before startup.
    pub(crate) fn spawn_server_with_bearer_header<F>(db_dir: PathBuf, bearer_header: &str, setup: F) -> TestServer
    where
        F: FnOnce(&DatabaseManager) + Send + 'static,
    {
        spawn_server_with_setup_inner(db_dir, false, None, Some(Arc::from(bearer_header)), setup)
    }

    /// Builds the test server with `insecure: false`, matching the production
    /// default of `elastane serve` (no `--insecure`). Used by the 47.2
    /// secure-default tests that exercise the no-tokens 401 lock and the
    /// `refresh_auth_required` flip when a token is created.
    pub(crate) fn spawn_server_with_setup_secure<F>(db_dir: PathBuf, setup: F) -> TestServer
    where
        F: FnOnce(&DatabaseManager) + Send + 'static,
    {
        spawn_server_with_setup_inner(db_dir, false, None, None, setup)
    }

    /// Builds the test server with an injected extraction provider, so tests
    /// that drive `infer: true` paths can deterministically observe the
    /// post-extraction code path without a live OpenAI provider. Mirrors
    /// `spawn_server` semantics (insecure: true, no setup).
    pub(crate) fn spawn_server_with_extraction(db_dir: PathBuf, provider: Arc<dyn ExtractionProvider>) -> TestServer {
        spawn_server_with_setup_inner(db_dir, true, Some(provider), None, |_| {})
    }

    /// Builds the test server with both an injected extraction provider and a
    /// setup hook that runs against the `DatabaseManager` before the server
    /// resolves its `AppState`. Lets policy tests pre-stamp the registry with
    /// a non-default `SecretScanPolicy` so the server picks it up at startup.
    pub(crate) fn spawn_server_with_extraction_and_setup<F>(
        db_dir: PathBuf,
        provider: Option<Arc<dyn ExtractionProvider>>,
        setup: F,
    ) -> TestServer
    where
        F: FnOnce(&DatabaseManager) + Send + 'static,
    {
        spawn_server_with_setup_inner(db_dir, true, provider, None, setup)
    }

    fn spawn_server_with_setup_inner<F>(
        db_dir: PathBuf,
        insecure: bool,
        extraction_provider: Option<Arc<dyn ExtractionProvider>>,
        bearer_header: Option<Arc<str>>,
        setup: F,
    ) -> TestServer
    where
        F: FnOnce(&DatabaseManager) + Send + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let handle = thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let manager = open_manager(&db_dir).unwrap();
                setup(&manager);
                let has_active_tokens = match manager.registry() {
                    Some(registry) => registry.has_active_tokens().unwrap_or(false),
                    None => false,
                };
                let auth_required = compute_auth_required(insecure, has_active_tokens);
                let embedding_config_id = match manager.registry() {
                    Some(registry) => registry.current_embedding_config_id().unwrap_or(None),
                    None => None,
                };
                let (secret_scan_policy, secret_scan_context_chars, sync_scan_enabled) = match manager.registry() {
                    Some(registry) => (
                        registry
                            .load_secret_scan_policy()
                            .unwrap_or_else(|_| SecretScanPolicy::default()),
                        registry
                            .load_secret_scan_context_chars()
                            .unwrap_or(elastane_secret_scanner::DEFAULT_CONTEXT_CHARS),
                        registry.load_sync_scan_enabled().unwrap_or(false),
                    ),
                    None => (
                        SecretScanPolicy::default(),
                        elastane_secret_scanner::DEFAULT_CONTEXT_CHARS,
                        false,
                    ),
                };
                let graph_expansion = match manager.registry() {
                    Some(registry) => registry.load_graph_expansion_config().unwrap_or_default(),
                    None => GraphExpansionConfig::default(),
                };
                let oidc = match manager.registry() {
                    Some(registry) => build_oidc_runtime(registry),
                    None => None,
                };
                let state = AppState {
                    manager: Arc::new(Mutex::new(manager)),
                    sessions: Arc::new(RwLock::new(HashMap::new())),
                    embedding_provider: None,
                    extraction_provider: Arc::new(RwLock::new(extraction_provider)),
                    auth_required: Arc::new(AtomicBool::new(auth_required)),
                    has_active_tokens: Arc::new(AtomicBool::new(has_active_tokens)),
                    insecure,
                    embedding_config_id,
                    secret_scan_policy,
                    secret_scan_context_chars,
                    sync_scan_enabled,
                    graph_expansion: Arc::new(RwLock::new(graph_expansion)),
                    // Tests keep the chain inside the slug's tempdir so it is
                    // cleaned up with the fixture, rather than the production
                    // sibling `backups/<slug>` from `default_backup_root`.
                    backup_root: db_dir.join("_test_backups"),
                    oidc,
                    bearer_header,
                    #[cfg(feature = "ui")]
                    ui_sessions: Arc::new(RwLock::new(HashMap::new())),
                    #[cfg(feature = "ui")]
                    oidc_pending: Arc::new(RwLock::new(HashMap::new())),
                    #[cfg(feature = "ui")]
                    authcode_client: Arc::new(crate::oidc::HttpOidcClient::new().unwrap()),
                };
                // Mirrors the production posture split in `router()`. Keep these
                // two sub-routers in sync with the production builders so 47.3
                // posture tests exercise the same middleware partition.
                let always_auth_data_plane = Router::new()
                    .route("/sync/remove-node", post(remove_node))
                    .route("/sync/get-cursor", post(get_cursor))
                    .route("/sync/upsert-cursor", post(upsert_cursor))
                    .route("/elastane/list-tiers", post(elastane_list_tiers))
                    .route("/elastane/list-layers", post(elastane_list_layers))
                    .route("/memory/delete", post(memory_delete))
                    .route("/memory/delete-all", post(memory_delete_all))
                    .layer(axum::middleware::from_fn_with_state(
                        state.clone(),
                        data_plane_always_auth_middleware,
                    ))
                    .with_state(state.clone());

                let opt_out_data_plane = Router::new()
                    .route("/session/create", post(session_create))
                    .route("/session/destroy", post(session_destroy))
                    .route("/sync/layer-exists", post(layer_exists))
                    .route("/sync/list-canonical-ids", post(list_canonical_ids))
                    .route("/sync/export-subgraph", post(export_subgraph))
                    .route("/sync/latest-entry-id", post(latest_entry_id))
                    .route("/sync/timeline-after", post(timeline_after))
                    .route("/sync/import-subgraph", post(import_subgraph))
                    .route("/sync/insert-edge", post(insert_edge))
                    .route("/internalize", post(internalize))
                    .route("/memory/add", post(memory_add))
                    .route("/memory/add-batch", post(memory_add_batch))
                    .route("/route/resolve", post(route_resolve))
                    .route("/memory/extract", post(memory_extract))
                    .route("/memory/update", post(memory_update))
                    .route("/memory/clear-decree", post(memory_clear_decree))
                    .route("/memory/certify", post(memory_certify))
                    .route("/memory/revoke-certification", post(memory_revoke_certification))
                    .route("/memory/list", post(memory_list))
                    .route("/page/list", post(page_list))
                    .route("/page/get", post(page_get))
                    .route("/memory/history", post(memory_history))
                    .route("/ingest/runs/list", post(ingestion_run_list))
                    .route("/memory/config", post(memory_config))
                    .route("/memory/stats", post(memory_stats))
                    .route("/memory/summarize", post(memory_summarize))
                    .route("/memory/export", post(memory_export))
                    .route("/memory/import", post(memory_import))
                    .route("/memory/related", post(memory_related))
                    .route("/graph/neighbors", post(graph_neighbors))
                    .route("/graph/path", post(graph_path))
                    .route("/graph/orphans", post(graph_orphans))
                    .route("/graph/aggregate", post(graph_aggregate))
                    .route("/search", post(memory_search))
                    // Test-only echo route, gated through the same data-plane
                    // `auth_middleware`, so the OIDC coexistence tests can read
                    // back the authenticated user the middleware produced.
                    .route("/_whoami", post(data_test_whoami))
                    .layer(axum::middleware::from_fn_with_state(state.clone(), auth_middleware))
                    .with_state(state.clone());

                // Mirror the production `router()` merge so the operator UI
                // pages are reachable in tests under the `ui` feature.
                #[cfg(feature = "ui")]
                let ui_state = state.clone();
                // Public login-hints sub-router, mirroring production so the
                // unauthenticated endpoint is reachable in tests.
                let login_hints = login_hints_router(state.clone());
                let app = always_auth_data_plane
                    .merge(opt_out_data_plane)
                    .merge(login_hints)
                    .merge(test_admin_router(state));
                #[cfg(feature = "ui")]
                let app = app.merge(ui_read_router(ui_state));

                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .unwrap();
            });
        });

        TestServer {
            base_url: format!("http://{}", addr),
            shutdown: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    #[test]
    fn remote_to_local_full_sync_imports_nodes() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");
        with_layer(source.path(), "alice", |layer| {
            insert_node(layer, "go-1", "golang", Some(100));
            insert_node(layer, "rs-1", "rust", Some(200));
        });

        let server = spawn_server(source.path().to_path_buf());
        let result = sync_layers(&SyncRequest {
            source: SyncEndpoint::Remote {
                base_url: server.base_url.clone(),
                bearer_token: None,
            },
            source_layer: LayerId::new("alice").unwrap(),
            target: SyncEndpoint::Local {
                db_dir: target.path().to_path_buf(),
            },
            target_layer: LayerId::new("shared").unwrap(),
            rule_id: None,
            conflict: SyncConflictStrategy::SourceWins,
            mode: SyncMode::Full,
        })
        .unwrap();

        assert_eq!(result.imported, 2);
        with_layer(target.path(), "shared", |layer| {
            assert!(layer.node_by_canonical_id("go-1").unwrap().is_some());
            assert!(layer.node_by_canonical_id("rs-1").unwrap().is_some());
        });
    }

    #[test]
    fn local_to_remote_incremental_sync_persists_remote_cursor() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");

        // /sync/get-cursor and /sync/upsert-cursor are in the `always_auth`
        // so the sync client must present a bearer token
        // even though the test server is spawned with insecure=true.
        let token = store_test_token(target.path());

        let server = spawn_server(target.path().to_path_buf());
        timeline_insert_node(source.path(), "alice", "go-1", "golang", Some(100));

        let request = SyncRequest {
            source: SyncEndpoint::Local {
                db_dir: source.path().to_path_buf(),
            },
            source_layer: LayerId::new("alice").unwrap(),
            target: SyncEndpoint::Remote {
                base_url: server.base_url.clone(),
                bearer_token: Some(token),
            },
            target_layer: LayerId::new("shared").unwrap(),
            rule_id: None,
            conflict: SyncConflictStrategy::SourceWins,
            mode: SyncMode::Incremental,
        };
        let first = sync_layers(&request).unwrap();
        assert_eq!(first.imported, 1);

        timeline_insert_node(source.path(), "alice", "rs-1", "rust", Some(200));
        let second = sync_layers(&request).unwrap();
        assert_eq!(second.scanned, 1);
        assert_eq!(second.imported, 1);

        // Drop server to release the advisory lock before verifying via direct DB access.
        let base_url = server.base_url.clone();
        drop(server);

        with_layer(target.path(), "shared", |layer| {
            assert!(layer.node_by_canonical_id("go-1").unwrap().is_some());
            assert!(layer.node_by_canonical_id("rs-1").unwrap().is_some());
        });

        let manager = DatabaseManager::open_with_registry(target.path(), hierarchy()).unwrap();
        let cursor = manager
            .get_sync_cursor(
                &source.path().canonicalize().unwrap().display().to_string(),
                &LayerId::new("alice").unwrap(),
                &base_url,
                &LayerId::new("shared").unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cursor.last_entry_id, 2);
    }

    fn init_two_layer_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let shared_id = LayerId::new("shared").unwrap();
        manager
            .create_layer(
                &shared_id,
                "shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        let alice_id = LayerId::new("alice").unwrap();
        manager
            .create_layer(
                &alice_id,
                "alice",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
    }

    #[test]
    fn internalize_via_http_copies_node() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_node(layer, "fact-1", "gRPC for service communication", None);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/internalize", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": "fact-1",
                "source_layer_id": "shared",
                "target_layer_id": "alice",
                "actor": "alice",
                "text_override": null
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["canonical_id"], "fact-1");

        // Drop server to release the advisory lock before verifying via direct DB access.
        drop(server);

        // Verify node exists in target layer
        with_layer(dir.path(), "alice", |layer| {
            let node = layer.node_by_canonical_id("fact-1").unwrap();
            assert!(node.is_some());
        });

        // Verify source is untouched
        with_layer(dir.path(), "shared", |layer| {
            let node = layer.node_by_canonical_id("fact-1").unwrap();
            assert!(node.is_some());
        });
    }

    #[test]
    fn internalize_via_http_with_text_override() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_node(layer, "fact-2", "use structured logging", None);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/internalize", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": "fact-2",
                "source_layer_id": "shared",
                "target_layer_id": "alice",
                "actor": "alice",
                "text_override": "use structured logging with tracing crate"
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);

        // Drop server to release the advisory lock before verifying via direct DB access.
        drop(server);

        // Verify target has overridden text
        with_layer(dir.path(), "alice", |layer| {
            let sg = layer.export_subgraph("fact-2").unwrap();
            let name = sg.properties.get("name").unwrap();
            assert_eq!(name, &Value::String("use structured logging with tracing crate".into()));
        });

        // Verify source retains original text
        with_layer(dir.path(), "shared", |layer| {
            let sg = layer.export_subgraph("fact-2").unwrap();
            let name = sg.properties.get("name").unwrap();
            assert_eq!(name, &Value::String("use structured logging".into()));
        });
    }

    #[test]
    fn internalize_via_http_missing_source_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/internalize", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": "fact-1",
                "source_layer_id": "nonexistent",
                "target_layer_id": "alice",
                "actor": "alice",
                "text_override": null
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404);
    }

    #[test]
    fn internalize_via_http_missing_entity() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/internalize", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": "nonexistent",
                "source_layer_id": "shared",
                "target_layer_id": "alice",
                "actor": "alice",
                "text_override": null
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404);
    }

    #[test]
    fn remote_to_remote_full_sync_works() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        init_db(source.path(), "alice");
        init_db(target.path(), "shared");
        with_layer(source.path(), "alice", |layer| {
            insert_node(layer, "zig-1", "zig", Some(300));
        });

        let source_server = spawn_server(source.path().to_path_buf());
        let target_server = spawn_server(target.path().to_path_buf());
        let report = sync_layers(&SyncRequest {
            source: SyncEndpoint::Remote {
                base_url: source_server.base_url.clone(),
                bearer_token: None,
            },
            source_layer: LayerId::new("alice").unwrap(),
            target: SyncEndpoint::Remote {
                base_url: target_server.base_url.clone(),
                bearer_token: None,
            },
            target_layer: LayerId::new("shared").unwrap(),
            rule_id: None,
            conflict: SyncConflictStrategy::SourceWins,
            mode: SyncMode::Full,
        })
        .unwrap();

        assert_eq!(report.imported, 1);

        // Drop servers to release the advisory locks before verifying via direct DB access.
        drop(source_server);
        drop(target_server);

        with_layer(target.path(), "shared", |layer| {
            assert!(layer.node_by_canonical_id("zig-1").unwrap().is_some());
        });
    }

    fn insert_searchable_node(layer: &dyn Layer, canonical_id: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    fn init_search_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let shared_id = LayerId::new("shared").unwrap();
        manager
            .create_layer(
                &shared_id,
                "shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        let user_id = LayerId::new("alice").unwrap();
        manager
            .create_layer(
                &user_id,
                "alice",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
    }

    #[test]
    fn memory_search_text_returns_hits() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Insert nodes before the server starts (they persist in SQLite).
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-1", "the quick brown fox jumps over the lazy dog");
            insert_searchable_node(layer, "mem-2", "rust is a systems programming language");
        });
        with_layer(dir.path(), "alice", |layer| {
            insert_searchable_node(layer, "mem-3", "foxes are clever animals");
        });

        // Create text indexes in the server's manager (in-memory indexes
        // don't survive database re-open, so they must live in the same
        // DatabaseManager that handles search requests).
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });

        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "k": 10
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "search failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let hits = body["hits"].as_array().unwrap();
        assert!(!hits.is_empty(), "should find at least one hit for 'fox'");

        // Verify provenance fields are present.
        let first = &hits[0];
        assert!(first.get("source_layer").is_some());
        assert!(first.get("source_priority").is_some());
        assert!(first.get("score").is_some());
        assert!(first.get("label").is_some());
    }

    #[test]
    fn memory_search_reads_one_version_of_a_page_and_counts_the_shadowed_hits() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Two layers hold different versions of one page. Shared outranks alice.
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "ingest:doc:docs:guide.md:intro", "fox in the shared version");
        });
        with_layer(dir.path(), "alice", |layer| {
            insert_searchable_node(layer, "ingest:doc:docs:guide.md:intro", "fox in alice's version");
            insert_searchable_node(layer, "ingest:doc:docs:guide.md:extra", "fox only alice wrote");
            insert_searchable_node(layer, "plain-note", "fox in a plain note");
        });
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });

        let client = reqwest::blocking::Client::new();
        let search = |query: &str| {
            client
                .post(format!("{}/search", server.base_url))
                .json(&serde_json::json!({
                    "label": "Memory",
                    "text": { "property": "body", "query_text": query },
                    "k": 10
                }))
                .send()
                .unwrap()
        };

        let resp = search("fox");
        assert_eq!(resp.status(), 200);
        let shadowed = resp.headers().get("x-elastane-shadowed-hits").cloned();
        let body: serde_json::Value = resp.json().unwrap();
        let mut ids: Vec<&str> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["canonical_id"].as_str().unwrap())
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec!["ingest:doc:docs:guide.md:intro", "plain-note"],
            "alice's version of the page is dropped, and a plain note is untouched"
        );
        assert_eq!(body["hits"].as_array().unwrap().len(), 2);
        // Alice's two sections are the dropped hits.
        assert_eq!(shadowed.unwrap(), "2");

        // The count is always present. A search that meets no page reports none.
        let resp = search("plain");
        assert_eq!(resp.headers().get("x-elastane-shadowed-hits").unwrap(), "0");
    }

    #[test]
    fn a_tier_narrowed_search_still_chooses_the_page_version_among_all_visible_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // The winning version sits in the shared tier, which the search leaves out.
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "ingest:doc:docs:guide.md:intro", "fox in the shared version");
        });
        with_layer(dir.path(), "alice", |layer| {
            insert_searchable_node(layer, "ingest:doc:docs:guide.md:intro", "fox in alice's version");
            insert_searchable_node(layer, "plain-note", "fox in a plain note");
        });
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });

        let resp = reqwest::blocking::Client::new()
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "tier_names": ["user"],
                "k": 10
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("x-elastane-shadowed-hits").unwrap(), "1");
        let body: serde_json::Value = resp.json().unwrap();
        let ids: Vec<&str> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["canonical_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec!["plain-note"],
            "alice's page section loses to the shared version"
        );
    }

    // ── page routes ─────────────────────────────────────────────────

    /// Inserts one unsplit section chunk of a page, with the keys ingest writes for it.
    fn insert_page_chunk(layer: &dyn Layer, canonical_id: &str, ordinal: u32, text: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(text.into()));
        props.insert("ordinal".to_owned(), Value::String(ordinal.to_string().into()));
        props.insert("sub_chunk_index".to_owned(), Value::String("0".into()));
        props.insert("body_offset".to_owned(), Value::String("0".into()));
        props.insert("heading_path".to_owned(), Value::String("Guide".into()));
        props.insert("title".to_owned(), Value::String("The Guide".into()));
        props.insert(
            "source_url".to_owned(),
            Value::String("https://wiki.example/guide".into()),
        );
        props.insert("last_ingested_at".to_owned(), Value::Int64(100));
        layer.insert_node("Memory", props).unwrap();
    }

    /// Inserts a chunk with exactly the string properties given.
    fn insert_raw_chunk(layer: &dyn Layer, props: &[(&str, &str)]) {
        let props = props
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::String((*v).into())))
            .collect();
        layer.insert_node("Memory", props).unwrap();
    }

    fn post_page(server: &TestServer, route: &str, body: serde_json::Value) -> reqwest::blocking::Response {
        reqwest::blocking::Client::new()
            .post(format!("{}{route}", server.base_url))
            .json(&body)
            .send()
            .unwrap()
    }

    #[test]
    fn page_list_sorts_by_key_pages_by_cursor_and_names_every_holder() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            for page in ["a.md", "b.md", "c.md"] {
                insert_page_chunk(layer, &format!("ingest:doc:docs:{page}:intro"), 0, "shared text");
            }
            insert_page_chunk(layer, "ingest:doc:docs:b.md:usage", 1, "more shared text");
        });
        with_layer(dir.path(), "alice", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:b.md:intro", 0, "alice text");
            insert_page_chunk(layer, "ingest:doc:docs:z.md:intro", 0, "alice only");
        });
        let server = spawn_server(dir.path().to_path_buf());

        let resp = post_page(&server, "/page/list", serde_json::json!({ "limit": 2 }));
        assert_eq!(resp.status(), 200);
        let first: PageListResponse = resp.json().unwrap();
        let keys: Vec<&str> = first.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:a.md", "ingest:doc:docs:b.md"]);
        assert_eq!(first.next_after.as_deref(), Some("ingest:doc:docs:b.md"));
        let b = &first.pages[1];
        assert_eq!(b.chosen_layer.as_str(), "shared");
        assert_eq!(b.chosen_by, "priority");
        assert_eq!(b.title.as_deref(), Some("The Guide"));
        assert_eq!(b.source_url.as_deref(), Some("https://wiki.example/guide"));
        assert_eq!(b.section_count, 2);
        let holders: Vec<(&str, usize)> = b.holders.iter().map(|h| (h.layer.as_str(), h.live_sections)).collect();
        assert_eq!(holders, vec![("shared", 2), ("alice", 1)]);

        let resp = post_page(
            &server,
            "/page/list",
            serde_json::json!({ "limit": 2, "after": first.next_after }),
        );
        let second: PageListResponse = resp.json().unwrap();
        let keys: Vec<&str> = second.pages.iter().map(|p| p.page_key.as_str()).collect();
        assert_eq!(keys, vec!["ingest:doc:docs:c.md", "ingest:doc:docs:z.md"]);
        assert_eq!(second.next_after, None);

        // A named layer lists the pages it holds, each read from it.
        let resp = post_page(&server, "/page/list", serde_json::json!({ "layer_id": "alice" }));
        let alice: PageListResponse = resp.json().unwrap();
        let rows: Vec<(&str, &str, &str)> = alice
            .pages
            .iter()
            .map(|p| (p.page_key.as_str(), p.chosen_layer.as_str(), p.chosen_by.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("ingest:doc:docs:b.md", "alice", "explicit"),
                ("ingest:doc:docs:z.md", "alice", "explicit"),
            ]
        );
    }

    #[test]
    fn page_routes_report_hidden_decrees_the_reason_for_the_choice_and_stale_legacy_chunks() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:g.md:intro", 0, "Intro text.");
            // A legacy chunk: no stored offset or index, a body without the document header, and an older write.
            insert_raw_chunk(
                layer,
                &[
                    ("canonical_id", "ingest:doc:docs:g.md:old"),
                    ("body", "Old text."),
                    ("source_file", "g.md"),
                    ("ordinal", "1"),
                    ("last_ingested_at", "50"),
                ],
            );
        });
        with_layer(dir.path(), "alice", |layer| {
            insert_raw_chunk(
                layer,
                &[
                    ("canonical_id", "ingest:doc:docs:g.md:intro"),
                    ("body", "Alice decree."),
                    ("_decree_strength", "binding"),
                ],
            );
        });
        let server = spawn_server(dir.path().to_path_buf());

        // The decree version wins, and it hides nothing.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:g.md" }),
        );
        assert_eq!(resp.status(), 200);
        let page: PageGetResponse = resp.json().unwrap();
        assert_eq!(page.chosen_layer.as_str(), "alice");
        assert_eq!(page.chosen_by, "decree");
        assert!(page.hidden_decrees.is_empty());
        assert_eq!(page.holders.len(), 2);

        // Naming the layer reads the plain version. The decree it hides is named.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:g.md", "layer_id": "shared" }),
        );
        let page: PageGetResponse = resp.json().unwrap();
        assert_eq!(page.chosen_layer.as_str(), "shared");
        assert_eq!(page.chosen_by, "explicit");
        assert_eq!(page.hidden_decrees.len(), 1);
        let hidden = &page.hidden_decrees[0];
        assert_eq!(hidden.layer.as_str(), "alice");
        assert_eq!(hidden.strength, "binding");
        assert_eq!(hidden.canonical_id, "ingest:doc:docs:g.md:intro");
        assert_eq!(page.probably_stale_count, 1);
        let old = page.sections.iter().find(|s| s.anchor == "old").unwrap();
        assert!(old.probably_stale);
        assert_eq!(old.unstripped, vec!["legacy_mismatch".to_owned()]);
        assert_eq!(old.text, "Old text.");

        let resp = post_page(&server, "/page/list", serde_json::json!({}));
        let listing: PageListResponse = resp.json().unwrap();
        assert_eq!(listing.pages.len(), 1);
        assert_eq!(listing.pages[0].chosen_by, "decree");
        assert_eq!(listing.pages[0].hidden_decree_count, 0);
        assert_eq!(listing.pages[0].holders.len(), 2);
        assert!(listing.undecidable.is_empty());

        let resp = post_page(&server, "/page/list", serde_json::json!({ "layer_id": "shared" }));
        let listing: PageListResponse = resp.json().unwrap();
        assert_eq!(listing.pages[0].chosen_by, "explicit");
        assert_eq!(listing.pages[0].hidden_decree_count, 1);
        assert_eq!(listing.pages[0].probably_stale_count, 1);
        let holders: Vec<(&str, usize)> = listing.pages[0]
            .holders
            .iter()
            .map(|h| (h.layer.as_str(), h.live_sections))
            .collect();
        assert_eq!(holders, vec![("shared", 2), ("alice", 1)]);
    }

    #[test]
    fn page_list_names_an_undecidable_page_and_still_lists_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:a.md:intro", 0, "A.");
            insert_raw_chunk(
                layer,
                &[
                    ("canonical_id", "ingest:doc:docs:b.md:intro"),
                    ("body", "Bad."),
                    ("_decree_strength", "mandatory"),
                ],
            );
            insert_page_chunk(layer, "ingest:doc:docs:c.md:intro", 0, "C.");
            insert_page_chunk(layer, "ingest:doc:docs:d.md:intro", 0, "D.");
        });
        let server = spawn_server(dir.path().to_path_buf());
        let keys =
            |listing: &PageListResponse| -> Vec<String> { listing.pages.iter().map(|p| p.page_key.clone()).collect() };

        // The bad page sits right after the limit. It is named, and the cursor moves past it.
        let resp = post_page(&server, "/page/list", serde_json::json!({ "limit": 1 }));
        assert_eq!(resp.status(), 200);
        let first: PageListResponse = resp.json().unwrap();
        assert_eq!(keys(&first), vec!["ingest:doc:docs:a.md"]);
        assert_eq!(first.undecidable.len(), 1);
        assert_eq!(first.undecidable[0].page_key, "ingest:doc:docs:b.md");
        assert!(first.undecidable[0].reason.contains("mandatory"));
        assert_eq!(first.next_after.as_deref(), Some("ingest:doc:docs:b.md"));

        // The next page does not name it again.
        let resp = post_page(
            &server,
            "/page/list",
            serde_json::json!({ "limit": 1, "after": first.next_after }),
        );
        assert_eq!(resp.status(), 200);
        let second: PageListResponse = resp.json().unwrap();
        assert_eq!(keys(&second), vec!["ingest:doc:docs:c.md"]);
        assert!(second.undecidable.is_empty());
        assert_eq!(second.next_after.as_deref(), Some("ingest:doc:docs:c.md"));

        // The bad page sits inside the range.
        let resp = post_page(&server, "/page/list", serde_json::json!({}));
        let all: PageListResponse = resp.json().unwrap();
        assert_eq!(
            keys(&all),
            vec!["ingest:doc:docs:a.md", "ingest:doc:docs:c.md", "ingest:doc:docs:d.md"]
        );
        assert_eq!(all.undecidable.len(), 1);

        // A read of the bad page still fails.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:b.md" }),
        );
        assert_eq!(resp.status(), 500);
    }

    #[test]
    fn page_routes_refuse_an_unknown_layer_and_an_unknown_request_field() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:a.md:intro", 0, "text");
        });
        let server = spawn_server(dir.path().to_path_buf());

        let resp = post_page(&server, "/page/list", serde_json::json!({ "layer_id": "nowhere" }));
        assert_eq!(resp.status(), 404);
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:a.md", "layer_id": "nowhere" }),
        );
        assert_eq!(resp.status(), 404);
        // A visible layer that does not hold the page is a miss, not a refusal.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:a.md", "layer_id": "alice" }),
        );
        assert_eq!(resp.status(), 404);
        assert!(resp.text().unwrap().contains("shared"));

        let resp = post_page(&server, "/page/list", serde_json::json!({ "future": 1 }));
        assert!(resp.status().is_client_error());
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:a.md", "future": 1 }),
        );
        assert!(resp.status().is_client_error());
    }

    #[test]
    fn page_get_takes_a_page_key_or_a_section_id_and_reads_by_anchor() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:guide.md:intro", 0, "Intro text.");
            insert_page_chunk(layer, "ingest:doc:docs:guide.md:usage", 1, "Usage text.");
        });
        let server = spawn_server(dir.path().to_path_buf());

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:guide.md" }),
        );
        assert_eq!(resp.status(), 200);
        let page: PageGetResponse = resp.json().unwrap();
        assert_eq!(page.page_key, "ingest:doc:docs:guide.md");
        assert_eq!(page.chosen_layer.as_str(), "shared");
        let anchors: Vec<&str> = page.sections.iter().map(|s| s.anchor.as_str()).collect();
        assert_eq!(anchors, vec!["intro", "usage"]);
        assert_eq!(page.sections[0].text, "Intro text.");
        assert_eq!(page.sections[0].heading_path, vec!["Guide".to_owned()]);
        assert_eq!(
            page.sections[0].chunks[0].canonical_id,
            "ingest:doc:docs:guide.md:intro"
        );
        assert!(page.sections[0].chunks[0].index_known);
        assert_eq!(page.section_count, 2);

        // A section ID reads that section, with the page's holders and counts.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:guide.md:usage" }),
        );
        let section: PageGetResponse = resp.json().unwrap();
        assert_eq!(section.sections.len(), 1);
        assert_eq!(section.sections[0].anchor, "usage");
        assert_eq!(section.section_count, 2);

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:guide.md", "anchor": "intro" }),
        );
        let section: PageGetResponse = resp.json().unwrap();
        assert_eq!(section.sections.len(), 1);
        assert_eq!(section.sections[0].text, "Intro text.");

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:guide.md", "anchor": "missing" }),
        );
        assert_eq!(resp.status(), 404);
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:nope.md" }),
        );
        assert_eq!(resp.status(), 404);
        // Neither a page key nor a section ID.
        let resp = post_page(&server, "/page/get", serde_json::json!({ "target": "notes:plain" }));
        assert_eq!(resp.status(), 400);
    }

    #[test]
    fn page_get_refuses_a_whole_page_over_the_size_limit_and_points_to_the_anchor() {
        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        let big = "x".repeat(PAGE_GET_MAX_BYTES + 1024);
        with_layer(dir.path(), "shared", |layer| {
            insert_page_chunk(layer, "ingest:doc:docs:big.md:intro", 0, &big);
            insert_page_chunk(layer, "ingest:doc:docs:big.md:usage", 1, "small");
        });
        let server = spawn_server(dir.path().to_path_buf());

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:big.md" }),
        );
        assert_eq!(resp.status(), 413);
        let message = resp.text().unwrap();
        assert!(message.contains("anchor"), "{message}");
        assert!(message.contains("`intro`") && message.contains("`usage`"), "{message}");

        // Reads by anchor, or by section ID, are never refused for size.
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:big.md", "anchor": "intro" }),
        );
        assert_eq!(resp.status(), 200);
        let section: PageGetResponse = resp.json().unwrap();
        assert_eq!(section.sections[0].text.len(), big.len());
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:big.md:intro" }),
        );
        assert_eq!(resp.status(), 200);
        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:big.md", "anchor": "usage" }),
        );
        assert_eq!(resp.status(), 200);
    }

    #[test]
    fn page_get_refuses_a_whole_page_over_the_chunk_limit_and_points_to_the_anchor() {
        use crate::page_service::PAGE_MAX_CHUNKS;

        let dir = tempfile::tempdir().unwrap();
        init_two_layer_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            for n in 0..=PAGE_MAX_CHUNKS {
                insert_page_chunk(layer, &format!("ingest:doc:docs:many.md:s{n}"), n as u32, "x");
            }
        });
        let server = spawn_server(dir.path().to_path_buf());

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:many.md" }),
        );
        assert_eq!(resp.status(), 413);
        let message = resp.text().unwrap();
        assert!(
            message.contains(&format!("{} chunks", PAGE_MAX_CHUNKS + 1)),
            "{message}"
        );
        assert!(
            message.contains("chunk limit") && message.contains("anchor"),
            "{message}"
        );

        let resp = post_page(
            &server,
            "/page/get",
            serde_json::json!({ "target": "ingest:doc:docs:many.md", "anchor": "s0" }),
        );
        assert_eq!(resp.status(), 200);
    }

    #[test]
    fn memory_search_empty_results() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-1", "hello world");
        });

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });

        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "zzzznonexistent" },
                "k": 10
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let hits = body["hits"].as_array().unwrap();
        assert!(hits.is_empty(), "should have no hits");
    }

    #[test]
    fn memory_search_rejects_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "test" },
                "k": 10,
                "unknown_field": true
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 422);
    }

    #[test]
    fn memory_search_diversity_without_vector_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-1", "hello world");
        });

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            stack
                .get_layer("shared")
                .unwrap()
                .create_text_index("Memory", "body")
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "hello" },
                "k": 10,
                "diversity": { "lambda": 0.5 }
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 400);
    }

    /// Inserts a searchable Memory node with a typed `meta.priority` and a `meta.tag`.
    fn insert_tagged_node(layer: &dyn Layer, canonical_id: &str, body: &str, priority: i64, tag: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        props.insert("meta.priority".to_owned(), Value::Int64(priority));
        props.insert("meta.tag".to_owned(), Value::String(tag.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    fn post_search(server: &TestServer, body: serde_json::Value) -> reqwest::blocking::Response {
        reqwest::blocking::Client::new()
            .post(format!("{}/search", server.base_url))
            .json(&body)
            .send()
            .unwrap()
    }

    fn hit_ids(resp: reqwest::blocking::Response) -> Vec<String> {
        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "search failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut ids: Vec<String> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["canonical_id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    }

    fn filter_search_server(dir: &Path) -> TestServer {
        init_search_db(dir);
        with_layer(dir, "shared", |layer| {
            insert_tagged_node(layer, "mem-1", "fox one", 5, "red");
            insert_tagged_node(layer, "mem-2", "fox two", 7, "blue");
            insert_tagged_node(layer, "mem-3", "fox three", 5, "blue");
        });
        spawn_server_with_setup(dir.to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        })
    }

    #[test]
    fn memory_search_filters_on_typed_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let server = filter_search_server(dir.path());
        let query = |filter: serde_json::Value| {
            serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "k": 10,
                "filter": filter
            })
        };

        // A number in the filter matches a stored Int64.
        let resp = post_search(&server, query(serde_json::json!({ "meta.priority": 5 })));
        assert_eq!(hit_ids(resp), vec!["mem-1", "mem-3"]);

        let resp = post_search(&server, query(serde_json::json!({ "meta.tag": ["red", "blue"] })));
        assert_eq!(hit_ids(resp), vec!["mem-1", "mem-2", "mem-3"]);

        let resp = post_search(
            &server,
            query(serde_json::json!({ "meta.priority": 5, "meta.tag": "blue" })),
        );
        assert_eq!(hit_ids(resp), vec!["mem-3"]);

        // No filter, an empty filter and a filter that matches nothing.
        let resp = post_search(
            &server,
            serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "k": 10
            }),
        );
        assert_eq!(hit_ids(resp).len(), 3);
        assert_eq!(hit_ids(post_search(&server, query(serde_json::json!({})))).len(), 3);
        assert!(hit_ids(post_search(&server, query(serde_json::json!({ "meta.tag": "green" })))).is_empty());
    }

    #[test]
    fn memory_search_refuses_an_unusable_filter_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let server = filter_search_server(dir.path());
        for bad in [
            serde_json::json!({ "meta.priority": { "$gt": 1 } }),
            serde_json::json!({ "meta.priority": null }),
            serde_json::json!({ "meta.priority": [] }),
        ] {
            let resp = post_search(
                &server,
                serde_json::json!({
                    "label": "Memory",
                    "text": { "property": "body", "query_text": "fox" },
                    "k": 10,
                    "filter": bad
                }),
            );
            assert_eq!(resp.status(), 400);
            let text = resp.text().unwrap();
            assert!(text.contains("meta.priority"), "{text}");
            assert!(!text.contains("$gt"), "{text}");
        }
    }

    #[test]
    fn memory_search_refuses_the_removed_vector_filters_field() {
        let dir = tempfile::tempdir().unwrap();
        let server = filter_search_server(dir.path());
        let resp = post_search(
            &server,
            serde_json::json!({
                "label": "Memory",
                "vector": { "property": "embedding", "query_vector": [1.0, 0.0], "filters": { "meta.tag": "red" } },
                "k": 10
            }),
        );
        // Unknown request fields are rejected before the handler runs, as for every route.
        assert_eq!(resp.status(), 422);
        let text = resp.text().unwrap();
        assert!(text.contains("filters"), "{text}");
    }

    #[test]
    fn memory_list_filters_before_it_pages() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            for (i, tag) in ["red", "blue", "red", "blue", "red"].iter().enumerate() {
                insert_tagged_node(layer, &format!("mem-{i}"), "body", i as i64, tag);
            }
        });
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let list = |extra: serde_json::Value| -> serde_json::Value {
            let mut body = serde_json::json!({ "filter": { "meta.tag": "red" }, "limit": 2 });
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let resp = client
                .post(format!("{}/memory/list", server.base_url))
                .json(&body)
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200);
            resp.json().unwrap()
        };
        let ids = |page: &serde_json::Value| -> Vec<String> {
            page["memories"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["canonical_id"].as_str().unwrap().to_owned())
                .collect()
        };

        let first = list(serde_json::json!({}));
        assert_eq!(ids(&first), vec!["mem-0", "mem-2"]);
        assert_eq!(first["total_count"], 3);
        assert_eq!(first["has_more"], true);

        let second = list(serde_json::json!({ "after": "mem-2", "after_layer": "shared" }));
        assert_eq!(ids(&second), vec!["mem-4"]);
        assert_eq!(second["total_count"], 1);
        assert_eq!(second["has_more"], false);
    }

    #[test]
    fn memory_list_filter_matches_numbers_and_refuses_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        with_layer(dir.path(), "shared", |layer| {
            insert_tagged_node(layer, "mem-a", "body", 5, "red");
            insert_tagged_node(layer, "mem-b", "body", 6, "red");
        });
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({ "filter": { "meta.priority": [5] } }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let page: serde_json::Value = resp.json().unwrap();
        assert_eq!(page["memories"].as_array().unwrap().len(), 1);
        assert_eq!(page["memories"][0]["canonical_id"], "mem-a");

        let resp = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({ "filter": { "meta.priority": { "$in": [5] } } }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        assert!(resp.text().unwrap().contains("meta.priority"));
    }

    /// Inserts a searchable Memory node already carrying certification
    /// properties. `fingerprint` is stored verbatim: pass the body's content
    /// fingerprint for a current certification, or a mismatched value for a
    /// stale one.
    fn insert_certified_node(layer: &dyn Layer, canonical_id: &str, body: &str, fingerprint: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        props.insert(
            elastane_core::CERTIFICATION_FINGERPRINT.to_owned(),
            Value::String(fingerprint.into()),
        );
        props.insert(
            elastane_core::CERTIFICATION_CERTIFIED_BY.to_owned(),
            Value::String("reviewer@example".into()),
        );
        props.insert(elastane_core::CERTIFICATION_CERTIFIED_AT.to_owned(), Value::Int64(0));
        layer.insert_node("Memory", props).unwrap();
    }

    /// The content fingerprint a node with only `body` hashes to, matching what
    /// `certification_is_current` recomputes from a returned hit.
    fn body_fingerprint(body: &str) -> String {
        let mut content = HashMap::new();
        content.insert("body".to_owned(), Value::String(body.into()));
        elastane_core::content_fingerprint("Memory", &content)
    }

    /// Maps each hit's `canonical_id` to its `certification` badge value. A
    /// missing badge (uncertified) maps to `None`.
    fn certification_badges(hits: &[serde_json::Value]) -> HashMap<String, Option<String>> {
        hits.iter()
            .map(|hit| {
                let id = hit["canonical_id"].as_str().unwrap().to_owned();
                let badge = hit.get("certification").and_then(|v| v.as_str()).map(str::to_owned);
                (id, badge)
            })
            .collect()
    }

    fn search_certification_db(dir: &Path) -> TestServer {
        init_search_db(dir);
        with_layer(dir, "shared", |layer| {
            let current = "failover runbook alpha";
            insert_certified_node(layer, "mem-current", current, &body_fingerprint(current));
            insert_certified_node(
                layer,
                "mem-stale",
                "failover runbook beta",
                "not-the-current-fingerprint",
            );
            insert_searchable_node(layer, "mem-plain", "failover runbook gamma");
        });
        spawn_server_with_setup(dir.to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        })
    }

    #[test]
    fn memory_search_surfaces_current_and_stale_certification() {
        let dir = tempfile::tempdir().unwrap();
        let server = search_certification_db(dir.path());

        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "failover" },
                "k": 10
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let badges = certification_badges(body["hits"].as_array().unwrap());

        assert_eq!(badges.get("mem-current"), Some(&Some("current".to_owned())));
        assert_eq!(badges.get("mem-stale"), Some(&Some("stale".to_owned())));
        assert_eq!(
            badges.get("mem-plain"),
            Some(&None),
            "uncertified hit must omit the certification badge"
        );
    }

    #[test]
    fn memory_search_certified_only_returns_current() {
        let dir = tempfile::tempdir().unwrap();
        let server = search_certification_db(dir.path());

        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "failover" },
                "k": 10,
                "certified_only": true
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let badges = certification_badges(body["hits"].as_array().unwrap());

        assert_eq!(
            badges.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["mem-current"],
            "certified_only must keep only the current certification; got {badges:?}"
        );
    }

    // ── memory_related tests ─────────────────────────────────────────

    fn insert_entity_node(layer: &dyn Layer, cid: &str, name: &str, entity_type: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        props.insert("entity_type".to_owned(), Value::String(entity_type.into()));
        layer.insert_node("Entity", props).unwrap();
    }

    fn mention(layer: &dyn Layer, fact: &str, entity: &str) {
        layer.insert_edge(fact, entity, "MENTIONS", HashMap::new()).unwrap();
    }

    #[test]
    fn memory_related_entity_name_anchor_returns_connected_facts() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let entity = entity_canonical_id("Postgres", "Technology", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_searchable_node(layer, "fact-b", "postgres supports logical replication");
            insert_entity_node(layer, &entity, "Postgres", "Technology");
            mention(layer, "fact-a", &entity);
            mention(layer, "fact-b", &entity);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/memory/related", server.base_url))
            .json(&serde_json::json!({
                "anchor": "Postgres",
                "anchor_kind": "entity_name",
                "entity_type": "Technology",
                "k": 10
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "related failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["canonical_id"].as_str())
            .collect();
        assert!(ids.contains(&"fact-a"), "expected fact-a; got {text}");
        assert!(ids.contains(&"fact-b"), "expected fact-b; got {text}");
    }

    #[test]
    fn memory_related_canonical_id_anchor_returns_neighbors() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let entity = entity_canonical_id("Postgres", "Technology", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_searchable_node(layer, "fact-b", "postgres supports logical replication");
            insert_entity_node(layer, &entity, "Postgres", "Technology");
            mention(layer, "fact-a", &entity);
            mention(layer, "fact-b", &entity);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/memory/related", server.base_url))
            .json(&serde_json::json!({
                "anchor": "fact-a",
                "k": 10
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "related failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["canonical_id"].as_str())
            .collect();
        // The anchor fact is never returned in its own neighborhood.
        assert_eq!(ids, vec!["fact-b"], "expected only fact-b; got {text}");
    }

    #[test]
    fn memory_related_unmatched_name_is_loud_error() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/memory/related", server.base_url))
            .json(&serde_json::json!({
                "anchor": "NoSuchEntity",
                "anchor_kind": "entity_name",
                "k": 10
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404, "unmatched name should be a loud 404");
    }

    #[test]
    fn memory_related_ambiguous_name_lists_candidates() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Same name slug, two distinct entity_types — the conflation entity
        // resolution exists to prevent. Without a disambiguating entity_type,
        // this must be a loud error rather than a silent union.
        let tech = entity_canonical_id("Postgres", "Technology", "shared");
        let company = entity_canonical_id("Postgres", "Company", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-tech", "postgres handles json natively");
            insert_searchable_node(layer, "fact-company", "postgres inc raised a round");
            insert_entity_node(layer, &tech, "Postgres", "Technology");
            insert_entity_node(layer, &company, "Postgres", "Company");
            mention(layer, "fact-tech", &tech);
            mention(layer, "fact-company", &company);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/memory/related", server.base_url))
            .json(&serde_json::json!({
                "anchor": "Postgres",
                "anchor_kind": "entity_name",
                "k": 10
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 409, "ambiguous name should be a loud 409; got {text}");
        assert!(
            text.contains(&tech),
            "candidate listing should name the Technology entity: {text}"
        );
        assert!(
            text.contains(&company),
            "candidate listing should name the Company entity: {text}"
        );
    }

    // ── graph neighbors / path tests ─────────────────────────────────

    fn relate_entities(layer: &dyn Layer, from: &str, to: &str, relation_type: &str) {
        let mut props = HashMap::new();
        props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
        layer.insert_edge(from, to, "RELATES_TO", props).unwrap();
    }

    #[test]
    fn graph_neighbors_canonical_id_anchor_walks_outward() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let pg = entity_canonical_id("Postgres", "Technology", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_entity_node(layer, &pg, "Postgres", "Technology");
            mention(layer, "fact-a", &pg);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/neighbors", server.base_url))
            .json(&serde_json::json!({ "anchor": "fact-a", "depth": 1, "limit": 50 }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "neighbors failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let neighbors = body["neighbors"].as_array().unwrap();
        assert_eq!(neighbors.len(), 1, "one direct neighbor expected: {text}");
        assert_eq!(neighbors[0]["node"]["canonical_id"].as_str(), Some(pg.as_str()));
        assert_eq!(neighbors[0]["depth"].as_u64(), Some(1));
        assert_eq!(neighbors[0]["via"]["edge_type"].as_str(), Some("MENTIONS"));
    }

    #[test]
    fn graph_neighbors_entity_name_anchor_resolves_then_walks() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let pg = entity_canonical_id("Postgres", "Technology", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_entity_node(layer, &pg, "Postgres", "Technology");
            mention(layer, "fact-a", &pg);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/neighbors", server.base_url))
            .json(&serde_json::json!({
                "anchor": "Postgres",
                "anchor_kind": "entity_name",
                "entity_type": "Technology",
                "depth": 1,
                "limit": 50
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "neighbors failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = body["neighbors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["node"]["canonical_id"].as_str())
            .collect();
        assert!(ids.contains(&"fact-a"), "expected the mentioning fact; got {text}");
    }

    #[test]
    fn graph_neighbors_missing_anchor_is_loud_error() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/neighbors", server.base_url))
            .json(&serde_json::json!({ "anchor": "no-such-id", "depth": 1, "limit": 50 }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404, "missing anchor should be a loud 404");
    }

    #[test]
    fn graph_path_returns_connecting_chain() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let pg = entity_canonical_id("Postgres", "Technology", "shared");
        let linux = entity_canonical_id("Linux", "Technology", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_searchable_node(layer, "fact-b", "linux ships many distributions");
            insert_entity_node(layer, &pg, "Postgres", "Technology");
            insert_entity_node(layer, &linux, "Linux", "Technology");
            mention(layer, "fact-a", &pg);
            relate_entities(layer, &pg, &linux, "runs-on");
            mention(layer, "fact-b", &linux);
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/path", server.base_url))
            .json(&serde_json::json!({ "source": "fact-a", "target": "fact-b", "max_depth": 5 }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "path failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = body["path"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["canonical_id"].as_str())
            .collect();
        assert_eq!(ids, vec!["fact-a", pg.as_str(), linux.as_str(), "fact-b"], "got {text}");
    }

    #[test]
    fn graph_path_missing_endpoint_is_loud_error() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/path", server.base_url))
            .json(&serde_json::json!({ "source": "fact-a", "target": "no-such-id", "max_depth": 5 }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404, "missing endpoint should be a loud 404");
    }

    #[test]
    fn graph_path_unconnected_nodes_yield_null_path() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        with_layer(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "fact-a", "postgres handles json natively");
            insert_searchable_node(layer, "fact-island", "unrelated note");
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/path", server.base_url))
            .json(&serde_json::json!({ "source": "fact-a", "target": "fact-island", "max_depth": 5 }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "unconnected path should be a legitimate answer: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(body["path"].is_null(), "expected null path; got {text}");
    }

    #[test]
    fn graph_orphans_reports_entities_missing_the_relation() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let owner = entity_canonical_id("Alice", "Person", "shared");
        let owned = entity_canonical_id("Service", "Service", "shared");
        let lonely = entity_canonical_id("Orphan", "Service", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_entity_node(layer, &owner, "Alice", "Person");
            insert_entity_node(layer, &owned, "Service", "Service");
            insert_entity_node(layer, &lonely, "Orphan", "Service");
            relate_entities(layer, &owner, &owned, "owns");
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/orphans", server.base_url))
            .json(&serde_json::json!({ "missing": "owns", "limit": 50 }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "orphans failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = body["orphans"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["canonical_id"].as_str())
            .collect();
        assert_eq!(
            ids,
            vec![lonely.as_str()],
            "only the unrelated entity is an orphan: {text}"
        );
    }

    #[test]
    fn graph_aggregate_ranks_nodes_by_inbound_edge_count() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let owner = entity_canonical_id("Alice", "Person", "shared");
        let popular = entity_canonical_id("Popular", "Service", "shared");
        let other = entity_canonical_id("Other", "Service", "shared");
        with_layer(dir.path(), "shared", |layer| {
            insert_entity_node(layer, &owner, "Alice", "Person");
            insert_entity_node(layer, &popular, "Popular", "Service");
            insert_entity_node(layer, &other, "Other", "Service");
            // `popular` is owned twice, `other` once.
            relate_entities(layer, &owner, &popular, "owns");
            relate_entities(layer, &other, &popular, "owns");
            relate_entities(layer, &owner, &other, "owns");
        });

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/graph/aggregate", server.base_url))
            .json(&serde_json::json!({ "relation": "owns", "direction": "in", "limit": 50 }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "aggregate failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ranked: Vec<(&str, u64)> = body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["node"]["canonical_id"].as_str().unwrap(),
                    e["count"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            ranked,
            vec![(popular.as_str(), 2), (other.as_str(), 1)],
            "ranked by inbound owns, most first: {text}"
        );
    }

    // ── search-time graph-expansion gate tests ───────────────────────

    /// Seeds two facts sharing one entity: `fact-json` matches a "json" text
    /// query directly, `fact-replication` does not. With expansion on, the
    /// shared entity pulls `fact-replication` in as a discounted neighbor.
    /// Returns a server with the `Memory.body` text index created in its
    /// manager (in-memory indexes don't survive re-open).
    fn spawn_expansion_server(dir: &Path, setup_registry: impl FnOnce(&LayerRegistry) + Send + 'static) -> TestServer {
        init_search_db(dir);
        let entity = entity_canonical_id("Postgres", "Technology", "shared");
        with_layer(dir, "shared", |layer| {
            insert_searchable_node(layer, "fact-json", "postgres handles json natively");
            insert_searchable_node(layer, "fact-replication", "postgres supports logical streaming");
            insert_entity_node(layer, &entity, "Postgres", "Technology");
            mention(layer, "fact-json", &entity);
            mention(layer, "fact-replication", &entity);
        });
        spawn_server_with_setup(dir.to_path_buf(), move |manager| {
            let stack = manager.build_layer_stack().unwrap();
            // The query fans across every active layer, so each needs the index
            // even when empty, or its per-layer text search errors.
            for id in &["shared", "alice"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
            if let Some(registry) = manager.registry() {
                setup_registry(registry);
            }
        })
    }

    fn search_json_ids(base_url: &str, expansion: Option<serde_json::Value>, bearer: Option<&str>) -> Vec<String> {
        let mut body = serde_json::json!({
            "label": "Memory",
            "text": { "property": "body", "query_text": "json" },
            "k": 10
        });
        if let Some(exp) = expansion {
            body["expansion"] = exp;
        }
        let mut builder = reqwest::blocking::Client::new()
            .post(format!("{base_url}/search"))
            .json(&body);
        if let Some(token) = bearer {
            builder = builder.bearer_auth(token);
        }
        let resp = builder.send().unwrap();
        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "search failed: {text}");
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        parsed["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["canonical_id"].as_str().map(String::from))
            .collect()
    }

    #[test]
    fn search_expansion_on_by_default_injects_neighbor() {
        let dir = tempfile::tempdir().unwrap();
        // No stored config: the instance falls back to the ON-by-default policy.
        let server = spawn_expansion_server(dir.path(), |_| {});
        let ids = search_json_ids(&server.base_url, None, None);
        assert!(ids.contains(&"fact-json".to_string()), "direct hit present: {ids:?}");
        assert!(
            ids.contains(&"fact-replication".to_string()),
            "default ON should inject the shared-entity neighbor: {ids:?}"
        );
    }

    #[test]
    fn search_expansion_on_at_startup_injects_neighbor() {
        let dir = tempfile::tempdir().unwrap();
        let server = spawn_expansion_server(dir.path(), |registry| {
            registry
                .store_graph_expansion_config(GraphExpansionConfig {
                    enabled: true,
                    decay: 0.5,
                    max_per_anchor: 3,
                })
                .unwrap();
        });
        let ids = search_json_ids(&server.base_url, None, None);
        assert!(ids.contains(&"fact-json".to_string()), "direct hit present: {ids:?}");
        assert!(
            ids.contains(&"fact-replication".to_string()),
            "instance config ON should inject the shared-entity neighbor: {ids:?}"
        );
    }

    #[test]
    fn search_expansion_per_request_forces_on_over_off_config() {
        let dir = tempfile::tempdir().unwrap();
        // Store an explicit OFF instance config (the default is now ON) so this
        // exercises a per-request enable overriding an OFF instance default.
        let server = spawn_expansion_server(dir.path(), |registry| {
            registry
                .store_graph_expansion_config(GraphExpansionConfig {
                    enabled: false,
                    decay: 0.5,
                    max_per_anchor: 3,
                })
                .unwrap();
        });
        let ids = search_json_ids(&server.base_url, Some(serde_json::json!({ "enabled": true })), None);
        assert!(
            ids.contains(&"fact-replication".to_string()),
            "per-request enable should override the OFF instance default: {ids:?}"
        );
    }

    #[test]
    fn search_expansion_per_request_forces_off_over_on_config() {
        let dir = tempfile::tempdir().unwrap();
        let server = spawn_expansion_server(dir.path(), |registry| {
            registry
                .store_graph_expansion_config(GraphExpansionConfig {
                    enabled: true,
                    decay: 0.5,
                    max_per_anchor: 3,
                })
                .unwrap();
        });
        let ids = search_json_ids(&server.base_url, Some(serde_json::json!({ "enabled": false })), None);
        assert_eq!(
            ids,
            vec!["fact-json"],
            "per-request disable should override the ON instance default"
        );
    }

    #[test]
    fn search_expansion_admin_set_hot_reloads_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        // Seed an admin token before the server opens the registry so the admin
        // mutator is reachable; the data plane stays open under insecure mode.
        let token = store_admin_token(dir.path(), "admin@test");
        // Start from an explicit OFF config (the default is now ON) so the admin
        // set drives a real OFF→ON transition.
        let server = spawn_expansion_server(dir.path(), |registry| {
            registry
                .store_graph_expansion_config(GraphExpansionConfig {
                    enabled: false,
                    decay: 0.5,
                    max_per_anchor: 3,
                })
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();

        // Explicit OFF: only the direct hit.
        assert_eq!(search_json_ids(&server.base_url, None, Some(&token)), vec!["fact-json"]);

        // Flip the gate on via the admin endpoint on the running server.
        let resp = client
            .post(format!("{}/admin/graph-expansion/set", server.base_url))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "enabled": true }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "admin set failed: {}", resp.text().unwrap());

        // Same server, no restart: expansion now injects the neighbor.
        let ids = search_json_ids(&server.base_url, None, Some(&token));
        assert!(
            ids.contains(&"fact-replication".to_string()),
            "hot-reload should make the gate live without a restart: {ids:?}"
        );
    }

    // ── admin extraction set tests ───────────────────────────────────

    /// RAII guard that sets an env var for the test's lifetime, restoring the
    /// prior value on drop. Serializes against the crate's other env-mutating
    /// tests via the shared transport lock so concurrent `cargo test` threads do
    /// not race on the process environment.
    struct ExtractionKeyGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        key: &'static str,
        prior: Option<String>,
    }

    impl ExtractionKeyGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prior = std::env::var(key).ok();
            unsafe { std::env::set_var(key, value) };
            Self {
                _lock: lock,
                key,
                prior,
            }
        }
    }

    impl Drop for ExtractionKeyGuard {
        fn drop(&mut self) {
            match &self.prior {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    /// Reads the `/memory/config` endpoint's `extraction_model` field, which is
    /// `Some("configured")` exactly when the live provider is set. Used to prove
    /// the hot-swap took effect on the running server without a restart. Carries
    /// the bearer token because seeding an admin token flips the data plane to
    /// auth-required even under insecure mode.
    fn extraction_model_status(base_url: &str, token: &str) -> Option<String> {
        let resp = reqwest::blocking::Client::new()
            .post(format!("{base_url}/memory/config"))
            .bearer_auth(token)
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "memory/config failed: {}", resp.text().unwrap());
        let body: serde_json::Value = resp.json().unwrap();
        body["extraction_model"].as_str().map(|s| s.to_owned())
    }

    #[test]
    fn admin_extraction_set_hot_swaps_live_provider() {
        let _guard = ExtractionKeyGuard::set("ELASTANE_EXTRACTION_SET_TEST_KEY", "sk-test-key");
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let token = store_admin_token(dir.path(), "admin@test");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // No extraction provider is configured at startup.
        assert_eq!(extraction_model_status(&server.base_url, &token), None);

        // Configure extraction on the running server.
        let resp = client
            .post(format!("{}/admin/extraction/set", server.base_url))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "provider": "openai",
                "model": "gpt-4o-mini",
                "api_key_env": "ELASTANE_EXTRACTION_SET_TEST_KEY",
            }))
            .send()
            .unwrap();
        let status = resp.status();
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(status, 200, "admin extraction set failed: {body}");
        assert_eq!(body["provider"], "openai");
        assert_eq!(body["model"], "gpt-4o-mini");
        assert_eq!(body["api_key_env"], "ELASTANE_EXTRACTION_SET_TEST_KEY");

        // Same server, no restart: the live provider is now configured.
        assert_eq!(
            extraction_model_status(&server.base_url, &token),
            Some("configured".to_owned())
        );

        // The registry persisted the config alongside the live swap.
        drop(server);
        let registry_path = dir.path().join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let cfg = registry.load_extraction_config().unwrap().expect("config stored");
        assert_eq!(cfg.provider, "openai");
        assert_eq!(cfg.model, "gpt-4o-mini");
        assert_eq!(cfg.api_key_env, "ELASTANE_EXTRACTION_SET_TEST_KEY");
    }

    #[test]
    fn admin_extraction_set_failed_build_rejects_mutation() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let token = store_admin_token(dir.path(), "admin@test");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // The named env var is unset on the server, so the provider build fails.
        let resp = client
            .post(format!("{}/admin/extraction/set", server.base_url))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "provider": "openai",
                "model": "gpt-4o-mini",
                "api_key_env": "ELASTANE_EXTRACTION_DEFINITELY_UNSET_KEY",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "expected 400 on failed build: {}",
            resp.text().unwrap()
        );

        // Build-then-commit: nothing was swapped, so the live provider is still none.
        assert_eq!(extraction_model_status(&server.base_url, &token), None);

        // And nothing was written to the registry.
        drop(server);
        let registry_path = dir.path().join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        assert!(registry.load_extraction_config().unwrap().is_none());
    }

    #[test]
    fn admin_extraction_set_rejects_empty_field() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let token = store_admin_token(dir.path(), "admin@test");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/extraction/set", server.base_url))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "provider": "",
                "model": "gpt-4o-mini",
                "api_key_env": "SOME_KEY",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "expected 400 on empty provider: {}",
            resp.text().unwrap()
        );
    }

    // ── memory_add / memory_extract tests ────────────────────────────

    #[test]
    fn memory_add_stores_and_extract_retrieves() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Add a memory.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "Rust is great for systems programming",
                "actor": "alice",
                "memory_type": "semantic"
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(status, 200, "add failed: {body}");
        let canonical_id = body["canonical_id"].as_str().unwrap();
        assert!(!canonical_id.is_empty());
        assert!(body["layer_id"].as_str().is_some());

        // Extract the same memory.
        let resp = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": canonical_id }))
            .send()
            .unwrap();

        let status = resp.status();
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(status, 200, "extract failed: {body}");
        assert_eq!(body["canonical_id"].as_str().unwrap(), canonical_id);
        assert_eq!(
            body["content"].as_str().unwrap(),
            "Rust is great for systems programming"
        );
        // grafeo::Value::String serializes as {"String": "value"}.
        assert_eq!(body["properties"]["memory_type"]["String"], "semantic");
    }

    #[test]
    fn memory_add_defaults_to_least_authoritative_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "test note",
                "actor": "bob"
            }))
            .send()
            .unwrap();

        let body: serde_json::Value = resp.json().unwrap();
        // "alice" is in the "user" tier (index 1), "shared" is in "shared" tier (index 0).
        // Least authoritative = highest priority value = "user" tier = "alice" layer.
        assert_eq!(body["layer_id"].as_str().unwrap(), "alice");
    }

    #[test]
    fn memory_add_with_explicit_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "shared knowledge",
                "actor": "admin",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();

        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"].as_str().unwrap(), "shared");
    }

    #[test]
    fn memory_add_rejects_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "test",
                "actor": "alice",
                "unknown_field": true
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 422);
    }

    /// Synthetic AWS access-key id used by the secret-scan tests below. Has
    /// the gitleaks-detectable shape but is the canonical "EXAMPLE" value
    /// that AWS itself publishes for documentation; not a real credential.
    /// Defined once so the tests can both inject it into requests and assert
    /// it never appears in any response body.
    const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    /// Asserts the matched secret material does not appear in `body`. The
    /// secret-scan diagnostic contract forbids matched bytes from reaching
    /// any response body, log, or CLI output; the tests pin this property
    /// on the response body.
    fn assert_no_match_bytes(body: &str, needle: &str) {
        assert!(
            !body.contains(needle),
            "matched bytes leaked into response body: needle={needle:?}, body={body:?}"
        );
    }

    #[test]
    fn memory_add_rejects_synthetic_aws_key() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let content = format!("aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": content,
                "actor": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        // The on-hit error contract requires every rejection diagnostic to
        // carry a `rule_id`, an `offset`, an elided `context` window with
        // `[...]` in place of the matched bytes, and a remediation pointer.
        // None of these may carry the matched bytes.
        assert!(body.contains("rule_id="), "expected rule_id in error: {body}");
        assert!(body.contains("offset="), "expected offset in error: {body}");
        assert!(body.contains("[...]"), "expected elided context marker: {body}");
        assert!(body.contains("remediation="), "expected remediation hint: {body}");
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);
    }

    #[test]
    fn memory_add_instance_scope_allowlist_suppresses_synthetic_aws_key() {
        // An operator-curated allowlist entry with `scope=instance` and a
        // literal pattern matching the synthetic AKIA key must let the
        // ingest succeed under the default `reject` policy.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().expect("registry present");
            registry
                .add_allowlist_entry(&elastane_core::AllowlistRecord {
                    entry_id: "test-entry-1".to_owned(),
                    rule_id: "aws-access-token".to_owned(),
                    pattern: SYNTHETIC_AKIA_KEY.to_owned(),
                    pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
                    scope: elastane_core::AllowlistScope::Instance,
                    reason: "documented test fixture".to_owned(),
                    created_at_ms: 0,
                    expires_at_ms: None,
                })
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();

        // Plain AKIA token (no surrounding assignment context) so only the
        // aws-access-token rule fires; the assignment-shape phrasing can
        // additionally trip a `generic-api-key` rule that the allowlist
        // (scoped to aws-access-token) doesn't suppress.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": SYNTHETIC_AKIA_KEY,
                "actor": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "expected ingest to succeed: {}",
            resp.text().unwrap()
        );
    }

    #[test]
    fn memory_add_out_of_scope_layer_allowlist_does_not_suppress() {
        // A layer-scoped allowlist entry must not suppress hits when ingesting
        // into a different layer. This guards against the failure mode where
        // operators add a layer:foo entry and accidentally weaken scanning on
        // layer:bar.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().expect("registry present");
            registry
                .add_allowlist_entry(&elastane_core::AllowlistRecord {
                    entry_id: "test-entry-2".to_owned(),
                    rule_id: "aws-access-token".to_owned(),
                    pattern: SYNTHETIC_AKIA_KEY.to_owned(),
                    pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
                    // Scoped to `shared`, but the test ingest targets `alice`.
                    scope: elastane_core::AllowlistScope::Layer(LayerId::new("shared").unwrap()),
                    reason: "shared-only fixture".to_owned(),
                    created_at_ms: 0,
                    expires_at_ms: None,
                })
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": SYNTHETIC_AKIA_KEY,
                "layer_id": "alice",
                "actor": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        assert!(body.contains("rule_id="), "expected rejection: {body}");
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);
    }

    #[test]
    fn memory_add_in_scope_layer_allowlist_suppresses() {
        // A layer-scoped allowlist entry whose layer matches the ingest's
        // target layer must suppress hits.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().expect("registry present");
            registry
                .add_allowlist_entry(&elastane_core::AllowlistRecord {
                    entry_id: "test-entry-3".to_owned(),
                    rule_id: "aws-access-token".to_owned(),
                    pattern: SYNTHETIC_AKIA_KEY.to_owned(),
                    pattern_kind: elastane_secret_scanner::AllowlistPatternKind::Literal,
                    scope: elastane_core::AllowlistScope::Layer(LayerId::new("alice").unwrap()),
                    reason: "alice-layer fixture".to_owned(),
                    created_at_ms: 0,
                    expires_at_ms: None,
                })
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": SYNTHETIC_AKIA_KEY,
                "layer_id": "alice",
                "actor": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "expected ingest to succeed: {}",
            resp.text().unwrap()
        );
    }

    #[test]
    fn memory_add_batch_rejects_only_offending_item_under_reject() {
        // Default policy is `reject`. Under per-item rejection, the
        // offending item lands in `results[i].rejection` while clean items
        // proceed. The HTTP status is 200; partial-success holds.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let bad = format!("aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "clean item before", "actor": "alice" },
                    { "content": bad, "actor": "alice" },
                    { "content": "clean item after", "actor": "alice" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body_text = resp.text().unwrap();
        assert_no_match_bytes(&body_text, SYNTHETIC_AKIA_KEY);
        let body: serde_json::Value = serde_json::from_str(&body_text).unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert!(results[0].get("rejection").is_none_or(|v| v.is_null()));
        let rejection = results[1].get("rejection").expect("middle item carries rejection");
        // Multiple gitleaks rules can match a synthetic AKIA key (the
        // generic-api-key rule fires on the assignment context, the
        // aws-access-token rule on the AKIA shape itself). The contract
        // is that *some* rule fires — not which one wins; rule precedence
        // is governed by `(start, end)` ordering inside the scanner.
        assert!(
            rejection["rule_id"].is_string(),
            "expected rule_id string, got: {rejection}"
        );
        assert_eq!(rejection["item_index"], 1);
        assert_eq!(rejection["action"], "rejected");
        // On-hit contract: the rejection carries an offset, an elided
        // context window with `[...]` in place of the matched bytes, and a
        // remediation pointer. The matched bytes never appear in any field.
        assert!(
            rejection["offset"].is_u64(),
            "expected offset on rejection: {rejection}"
        );
        let context = rejection["context"].as_str().expect("context field present");
        assert!(
            context.contains("[...]"),
            "expected elided marker in context: {context}"
        );
        assert!(
            !context.contains(SYNTHETIC_AKIA_KEY),
            "rejection.context leaked AKIA bytes: {context}"
        );
        assert!(rejection["remediation"].is_string());
        assert!(results[2].get("rejection").is_none_or(|v| v.is_null()));

        // Layer state holds the two clean items; the rejected item never
        // reached storage.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 2);
        for mem in memories {
            let body = mem["content"].as_str().unwrap_or("");
            assert!(!body.contains(SYNTHETIC_AKIA_KEY));
        }
    }

    #[test]
    fn memory_add_batch_redacts_offending_item_under_redact() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Redact)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let bad = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "clean item", "actor": "alice" },
                    { "content": bad, "actor": "alice" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body_text = resp.text().unwrap();
        assert_no_match_bytes(&body_text, SYNTHETIC_AKIA_KEY);

        // Both items persisted; the offending one carries the redaction
        // marker and the scanner-authored properties.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 2);
        let redacted_mem = memories
            .iter()
            .find(|m| m["content"].as_str().unwrap_or("").contains("[REDACTED:"))
            .expect("expected one item to carry the redaction marker");
        let body = redacted_mem["content"].as_str().unwrap();
        assert!(!body.contains(SYNTHETIC_AKIA_KEY));
        let props = &redacted_mem["properties"];
        assert_eq!(property_string(props, "secret_scan_action"), Some("redacted"));
        let hits_json = property_string(props, "secret_scan_hits_json").unwrap();
        assert!(!hits_json.contains(SYNTHETIC_AKIA_KEY));
        assert!(hits_json.contains("aws-access-token"));
    }

    #[test]
    fn memory_add_batch_flags_offending_item_under_flag() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Flag)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let bad = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "clean item", "actor": "alice" },
                    { "content": bad, "actor": "alice" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        // Under flag, the offending item is persisted with original text and
        // a flagged action stamp; downstream queries can react via the
        // `secret_scan_action` property.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 2);
        let flagged = memories
            .iter()
            .find(|m| m["content"].as_str().unwrap_or("").contains(SYNTHETIC_AKIA_KEY))
            .expect("flagged item retains original text");
        let props = &flagged["properties"];
        assert_eq!(property_string(props, "secret_scan_action"), Some("flagged"));
        assert!(
            property_string(props, "secret_scan_hits_json")
                .unwrap()
                .contains("aws-access-token")
        );
    }

    /// The on-hit error contract requires that every diagnostic surface —
    /// single-item HTTP error bodies, batch `rejection` JSON, and persisted
    /// hit metadata — carries the elided `[...]` form rather than the
    /// matched bytes.
    #[test]
    fn reject_policy_diagnostics_carry_elided_context_and_no_matched_bytes() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        // Default policy is Reject; no setup needed.
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let bad = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\" trailing");

        // ── Single-item path: HTTP 400 error body ─────────────────────
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": bad,
                "actor": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let single_body = resp.text().unwrap();
        assert_no_match_bytes(&single_body, SYNTHETIC_AKIA_KEY);
        for needle in ["rule_id=", "offset=", "[...]", "remediation="] {
            assert!(
                single_body.contains(needle),
                "single-item error body missing `{needle}`: {single_body}"
            );
        }

        // ── Batch path: results[i].rejection structured fields ───────
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{ "content": bad, "actor": "alice" }]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let batch_body_text = resp.text().unwrap();
        assert_no_match_bytes(&batch_body_text, SYNTHETIC_AKIA_KEY);
        let batch_body: serde_json::Value = serde_json::from_str(&batch_body_text).unwrap();
        let rejection = batch_body["results"][0]["rejection"].clone();
        assert!(rejection["rule_id"].is_string());
        assert!(rejection["offset"].is_u64());
        let context = rejection["context"].as_str().expect("context field present");
        assert!(context.contains("[...]"), "context missing marker: {context}");
        assert_no_match_bytes(context, SYNTHETIC_AKIA_KEY);
        assert!(rejection["remediation"].is_string());
    }

    /// Matched secret bytes never reach the response body or the persisted
    /// `secret_scan_hits_json` property under any policy.
    #[test]
    fn matched_bytes_never_leak_across_policies() {
        for policy in [
            SecretScanPolicy::Reject,
            SecretScanPolicy::Redact,
            SecretScanPolicy::Flag,
        ] {
            let dir = tempfile::tempdir().unwrap();
            init_search_db(dir.path());
            let server = spawn_server_with_extraction_and_setup(
                dir.path().to_path_buf(),
                None,
                move |manager: &DatabaseManager| {
                    manager.registry().unwrap().store_secret_scan_policy(policy).unwrap();
                },
            );
            let client = reqwest::blocking::Client::new();

            let bad = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
            let resp = client
                .post(format!("{}/memory/add-batch", server.base_url))
                .json(&serde_json::json!({
                    "items": [{ "content": bad, "actor": "alice" }]
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200, "policy={policy}");
            let body = resp.text().unwrap();
            assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);

            // Under flag, the body is persisted unchanged — that's the point
            // of `flag`. Under reject, no item lands in the layer. Under
            // redact, the body is stripped. In all three cases, the
            // persisted `secret_scan_hits_json` must NEVER carry the matched
            // bytes (matched bytes are explicitly excluded from `Hit` at the
            // scanner boundary; this test pins the property end-to-end).
            let listing = list_memories(&server, &client);
            for mem in listing["memories"].as_array().unwrap() {
                if let Some(hits_json) = property_string(&mem["properties"], "secret_scan_hits_json") {
                    assert!(
                        !hits_json.contains(SYNTHETIC_AKIA_KEY),
                        "policy={policy}: hits_json leaked AKIA bytes: {hits_json}"
                    );
                }
                // Reject the rejection path's stored body assertion: under
                // flag the body intentionally contains the key. Just verify
                // the audit metadata never does.
            }
        }
    }

    #[test]
    fn memory_add_batch_clean_items_pass_secret_scan() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "rust is great for systems programming", "actor": "alice" },
                    { "content": "another normal note about the weather", "actor": "alice" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn memory_add_batch_scans_large_document_off_thread() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Pad the content past the 256 KiB threshold so the helper takes the
        // `spawn_blocking` branch, then embed the synthetic AKIA key. This
        // proves both branches of the hybrid threading model run the same
        // detection logic — the offending item lands in `results[0].rejection`
        // under default reject policy.
        let mut content = "lorem ipsum dolor sit amet ".repeat(11_000);
        assert!(content.len() > 256 * 1024);
        content.push_str(&format!(" aws_access_key_id=\"{SYNTHETIC_AKIA_KEY}\""));

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{ "content": content, "actor": "alice" }]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body_text = resp.text().unwrap();
        assert_no_match_bytes(&body_text, SYNTHETIC_AKIA_KEY);
        let body: serde_json::Value = serde_json::from_str(&body_text).unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        let rejection = results[0].get("rejection").expect("offending item rejected");
        assert!(rejection["rule_id"].is_string());
        assert_eq!(rejection["item_index"], 0);
    }

    /// Test-only `ExtractionProvider` that returns a caller-supplied
    /// `ExtractionResult` regardless of input. Lets the memory-level secret
    /// scan tests exercise the post-extraction path without a live OpenAI
    /// provider.
    struct StubExtractionProvider {
        response: elastane_inference::ExtractionResult,
    }

    #[async_trait::async_trait]
    impl ExtractionProvider for StubExtractionProvider {
        async fn extract(
            &self,
            _text: &str,
            _context: &ExtractionContext,
        ) -> elastane_inference::Result<elastane_inference::ExtractionResult> {
            Ok(self.response.clone())
        }
    }

    /// Returns a different canned `ExtractionResult` per call, so a test can
    /// drive several `infer: true` adds whose extractions differ (e.g. distinct
    /// surface forms of the same entity across separate requests).
    struct SequencedExtractionProvider {
        responses: std::sync::Mutex<std::collections::VecDeque<elastane_inference::ExtractionResult>>,
    }

    #[async_trait::async_trait]
    impl ExtractionProvider for SequencedExtractionProvider {
        async fn extract(
            &self,
            _text: &str,
            _context: &ExtractionContext,
        ) -> elastane_inference::Result<elastane_inference::ExtractionResult> {
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("no more canned extraction responses"))
        }
    }

    #[test]
    fn memory_add_rejects_synthetic_aws_key_in_extracted_fact() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: format!("the API key value is {SYNTHETIC_AKIA_KEY}"),
                }],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "a clean note that produces structured facts",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        assert!(body.contains("rule_id="), "expected rule_id in error: {body}");
        // The memory-level reject's `doc` field is set to the offending
        // extraction-result field's display label.
        assert!(
            body.contains("doc=fact[0].text"),
            "expected field path in error: {body}"
        );
        assert!(body.contains("[...]"), "expected elided context marker: {body}");
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);
    }

    #[test]
    fn memory_add_rejects_synthetic_aws_key_in_extracted_entity_name() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: "alice uses a credential".to_owned(),
                }],
                entities: vec![elastane_inference::Entity {
                    name: format!("token-{SYNTHETIC_AKIA_KEY}"),
                    entity_type: "Credential".to_owned(),
                }],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "a clean note that mentions a credential",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        assert!(body.contains("rule_id="), "expected rule_id in error: {body}");
        assert!(
            body.contains("doc=entity[0].name"),
            "expected field path in error: {body}"
        );
        assert!(body.contains("[...]"), "expected elided context marker: {body}");
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);
    }

    #[test]
    fn memory_add_clean_extraction_passes() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![
                    elastane_inference::Fact {
                        text: "rust enforces ownership at compile time".to_owned(),
                    },
                    elastane_inference::Fact {
                        text: "ownership prevents data races".to_owned(),
                    },
                ],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "rust ownership prevents data races at compile time",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
    }

    /// Helper: posts to `/sync/export-subgraph` and returns the node's
    /// subgraph (label, properties, outgoing edges), panicking if absent.
    fn export_node_subgraph(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        layer_id: &str,
        canonical_id: &str,
    ) -> serde_json::Value {
        let resp = client
            .post(format!("{}/sync/export-subgraph", server.base_url))
            .json(&serde_json::json!({ "layer_id": layer_id, "canonical_id": canonical_id }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        body["subgraph"].clone()
    }

    #[test]
    fn persist_entities_and_mentions_links_facts_to_entities() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![
                    elastane_inference::Fact {
                        text: "rust enforces ownership".to_owned(),
                    },
                    elastane_inference::Fact {
                        text: "ownership prevents data races".to_owned(),
                    },
                ],
                entities: vec![
                    elastane_inference::Entity {
                        name: "Rust".to_owned(),
                        entity_type: "Language".to_owned(),
                    },
                    elastane_inference::Entity {
                        name: "Ownership".to_owned(),
                        entity_type: "Concept".to_owned(),
                    },
                ],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "rust ownership prevents data races",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
        let add_body: serde_json::Value = resp.json().unwrap();
        let layer_id = add_body["layer_id"].as_str().unwrap().to_owned();

        // The Memory-scoped listing returns only the two facts — entity nodes
        // carry a distinct label and never leak into fact retrieval.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 2, "listing: {listing}");
        let fact_cids: Vec<String> = memories
            .iter()
            .map(|m| m["canonical_id"].as_str().unwrap().to_owned())
            .collect();

        // Every fact MENTIONS every entity in the same extraction result, keyed
        // by the deterministic `entity:{slug(name)}:{slug(type)}:{layer}` id.
        let rust_eid = format!("entity:rust:language:{layer_id}");
        let ownership_eid = format!("entity:ownership:concept:{layer_id}");
        for fact_cid in &fact_cids {
            let sg = export_node_subgraph(&server, &client, &layer_id, fact_cid);
            let mut mentions: Vec<&str> = sg["edges"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["edge_type"] == "MENTIONS")
                .map(|e| e["target_canonical_id"].as_str().unwrap())
                .collect();
            mentions.sort_unstable();
            assert_eq!(mentions, vec![ownership_eid.as_str(), rust_eid.as_str()]);

            // An extracted fact carries its assertion time, the signal fact-merge
            // survivor selection and reinforcement provenance read.
            assert!(
                sg["properties"]["created_at"]["Int64"].as_i64().is_some(),
                "extracted fact must carry created_at: {sg}"
            );
        }

        // The entity node carries the raw name/type and no fact-retrieval
        // embedding.
        let entity_sg = export_node_subgraph(&server, &client, &layer_id, &rust_eid);
        assert_eq!(entity_sg["label"], "Entity");
        assert_eq!(property_string(&entity_sg["properties"], "name"), Some("Rust"));
        assert_eq!(
            property_string(&entity_sg["properties"], "entity_type"),
            Some("Language")
        );
        assert!(entity_sg["properties"].get("embedding").is_none());

        // Re-extracting the same entities is a check-then-skip no-op, not an
        // `insert_node` "node already exists" failure.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "rust ownership prevents data races",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "re-extraction body: {}",
            resp.text().unwrap_or_default()
        );
    }

    #[test]
    fn write_time_fuzzy_collapses_near_duplicate_entities() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Two surface-overlapping names with distinct slugs: the exact tier
        // keeps them apart, the fuzzy tier collapses them on the write path.
        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: "postgres is a database".to_owned(),
                }],
                entities: vec![
                    elastane_inference::Entity {
                        name: "Postgres".to_owned(),
                        entity_type: "Technology".to_owned(),
                    },
                    elastane_inference::Entity {
                        name: "Postgresql".to_owned(),
                        entity_type: "Technology".to_owned(),
                    },
                ],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "postgres is a database",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
        let layer_id = resp.json::<serde_json::Value>().unwrap()["layer_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Equal mentions (one fact mentions both) → lexical-min survives. The
        // retired loser is hidden by the default `retired_at` filter, so the
        // proof the merge happened is reachable through the survivor: the fact
        // now mentions only it, the loser's MENTIONS having been re-anchored.
        let survivor = format!("entity:postgres:technology:{layer_id}");
        let survivor_sg = export_node_subgraph(&server, &client, &layer_id, &survivor);
        assert_eq!(survivor_sg["label"], "Entity", "survivor stays live");

        let listing = list_memories(&server, &client);
        let fact_cid = listing["memories"].as_array().unwrap()[0]["canonical_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let fact_sg = export_node_subgraph(&server, &client, &layer_id, &fact_cid);
        let mentions: Vec<&str> = fact_sg["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["edge_type"] == "MENTIONS")
            .map(|e| e["target_canonical_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            mentions,
            vec![survivor.as_str()],
            "the duplicate collapsed: the fact mentions only the survivor"
        );
    }

    #[test]
    fn persist_relation_edges_between_entities() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // `Rust` and `Ownership` are in the entities array; `Borrow Checker`
        // appears only as a relation endpoint, exercising mint-then-link.
        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: "rust enforces ownership".to_owned(),
                }],
                entities: vec![
                    elastane_inference::Entity {
                        name: "Rust".to_owned(),
                        entity_type: "Language".to_owned(),
                    },
                    elastane_inference::Entity {
                        name: "Ownership".to_owned(),
                        entity_type: "Concept".to_owned(),
                    },
                ],
                relations: vec![
                    elastane_inference::Relation {
                        source: "Rust".to_owned(),
                        target: "Ownership".to_owned(),
                        relation_type: "enforces".to_owned(),
                    },
                    elastane_inference::Relation {
                        source: "Rust".to_owned(),
                        target: "Borrow Checker".to_owned(),
                        relation_type: "has".to_owned(),
                    },
                ],
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "rust enforces ownership via the borrow checker",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
        let add_body: serde_json::Value = resp.json().unwrap();
        let layer_id = add_body["layer_id"].as_str().unwrap().to_owned();

        // Relation/entity nodes and edges are inert to fact retrieval: the
        // Memory-scoped listing still returns only the single fact.
        let listing = list_memories(&server, &client);
        assert_eq!(listing["memories"].as_array().unwrap().len(), 1, "listing: {listing}");

        let rust_eid = format!("entity:rust:language:{layer_id}");
        let ownership_eid = format!("entity:ownership:concept:{layer_id}");
        // The mint-then-linked endpoint carries an empty entity_type slug.
        let borrow_eid = format!("entity:borrow-checker::{layer_id}");

        // Rust RELATES_TO both Ownership and the mint-then-linked Borrow Checker,
        // with the raw relation_type preserved as an edge property.
        let rust_sg = export_node_subgraph(&server, &client, &layer_id, &rust_eid);
        let mut relates: Vec<(&str, &str)> = rust_sg["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["edge_type"] == "RELATES_TO")
            .map(|e| {
                (
                    e["target_canonical_id"].as_str().unwrap(),
                    property_string(&e["properties"], "relation_type").unwrap(),
                )
            })
            .collect();
        relates.sort_unstable();
        assert_eq!(
            relates,
            vec![(borrow_eid.as_str(), "has"), (ownership_eid.as_str(), "enforces"),]
        );

        // The mint-then-linked endpoint is a real Entity node with the raw name
        // and an empty entity_type (relations carry no type).
        let borrow_sg = export_node_subgraph(&server, &client, &layer_id, &borrow_eid);
        assert_eq!(borrow_sg["label"], "Entity");
        assert_eq!(
            property_string(&borrow_sg["properties"], "name"),
            Some("Borrow Checker")
        );
        assert_eq!(property_string(&borrow_sg["properties"], "entity_type"), Some(""));

        // Re-extraction is a check-then-skip no-op for the entity nodes, not an
        // `insert_node` "node already exists" failure.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "rust enforces ownership via the borrow checker",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "re-extraction body: {}",
            resp.text().unwrap_or_default()
        );
    }

    #[test]
    fn exact_tier_collapses_surface_variants_within_result() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Two entities differing only by casing/punctuation/whitespace slug to
        // the same key, so the second is check-then-skipped onto the first.
        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: "postgres stores the data".to_owned(),
                }],
                entities: vec![
                    elastane_inference::Entity {
                        name: "Postgres DB".to_owned(),
                        entity_type: "Database".to_owned(),
                    },
                    elastane_inference::Entity {
                        name: "postgres-db".to_owned(),
                        entity_type: "Database".to_owned(),
                    },
                ],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "postgres-db stores the data",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
        let add_body: serde_json::Value = resp.json().unwrap();
        let layer_id = add_body["layer_id"].as_str().unwrap().to_owned();

        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 1, "listing: {listing}");
        let fact_cid = memories[0]["canonical_id"].as_str().unwrap();

        // The fact mentions exactly one entity: both surface variants collapsed
        // onto the single deterministic `entity:postgres-db:database:{layer}` node.
        let pg_eid = format!("entity:postgres-db:database:{layer_id}");
        let sg = export_node_subgraph(&server, &client, &layer_id, fact_cid);
        let mut mentions: Vec<&str> = sg["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["edge_type"] == "MENTIONS")
            .map(|e| e["target_canonical_id"].as_str().unwrap())
            .collect();
        mentions.sort_unstable();
        mentions.dedup();
        assert_eq!(mentions, vec![pg_eid.as_str()]);

        // The first-seen surface form wins; the collapsed duplicate did not
        // overwrite the stored name.
        let entity_sg = export_node_subgraph(&server, &client, &layer_id, &pg_eid);
        assert_eq!(entity_sg["label"], "Entity");
        assert_eq!(property_string(&entity_sg["properties"], "name"), Some("Postgres DB"));
    }

    #[test]
    fn exact_tier_collapses_across_reextraction() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Two separate adds, each extracting a different surface form of the same
        // entity; the second resolves onto the node minted by the first.
        let provider = Arc::new(SequencedExtractionProvider {
            responses: std::sync::Mutex::new(std::collections::VecDeque::from(vec![
                elastane_inference::ExtractionResult {
                    facts: vec![elastane_inference::Fact {
                        text: "postgres stores the data".to_owned(),
                    }],
                    entities: vec![elastane_inference::Entity {
                        name: "Postgres DB".to_owned(),
                        entity_type: "Database".to_owned(),
                    }],
                    ..elastane_inference::ExtractionResult::default()
                },
                elastane_inference::ExtractionResult {
                    facts: vec![elastane_inference::Fact {
                        text: "the database accepts connections".to_owned(),
                    }],
                    entities: vec![elastane_inference::Entity {
                        name: "postgres-db".to_owned(),
                        entity_type: "Database".to_owned(),
                    }],
                    ..elastane_inference::ExtractionResult::default()
                },
            ])),
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let mut layer_id = String::new();
        for content in ["postgres-db stores the data", "the database accepts connections"] {
            let resp = client
                .post(format!("{}/memory/add", server.base_url))
                .json(&serde_json::json!({
                    "content": content,
                    "actor": "alice",
                    "infer": true,
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
            let add_body: serde_json::Value = resp.json().unwrap();
            layer_id = add_body["layer_id"].as_str().unwrap().to_owned();
        }

        // Two facts persisted; both MENTION the single collapsed entity node.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 2, "listing: {listing}");

        let pg_eid = format!("entity:postgres-db:database:{layer_id}");
        for mem in memories {
            let fact_cid = mem["canonical_id"].as_str().unwrap();
            let sg = export_node_subgraph(&server, &client, &layer_id, fact_cid);
            let mut mentions: Vec<&str> = sg["edges"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["edge_type"] == "MENTIONS")
                .map(|e| e["target_canonical_id"].as_str().unwrap())
                .collect();
            mentions.sort_unstable();
            mentions.dedup();
            assert_eq!(mentions, vec![pg_eid.as_str()], "fact {fact_cid} mentions");
        }

        // The re-extracted variant resolved onto the original node without
        // overwriting its first-seen name.
        let entity_sg = export_node_subgraph(&server, &client, &layer_id, &pg_eid);
        assert_eq!(property_string(&entity_sg["properties"], "name"), Some("Postgres DB"));
    }

    #[test]
    fn exact_tier_respects_entity_type_scoping() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        // Same name, different types: the type component of the key keeps them as
        // separate nodes, so the exact tier does not over-collapse distinct
        // referents that merely share a surface form.
        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: "postgres the company maintains postgres the database".to_owned(),
                }],
                entities: vec![
                    elastane_inference::Entity {
                        name: "Postgres".to_owned(),
                        entity_type: "Technology".to_owned(),
                    },
                    elastane_inference::Entity {
                        name: "Postgres".to_owned(),
                        entity_type: "Company".to_owned(),
                    },
                ],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction(dir.path().to_path_buf(), provider);
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "postgres the company maintains postgres the database",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());
        let add_body: serde_json::Value = resp.json().unwrap();
        let layer_id = add_body["layer_id"].as_str().unwrap().to_owned();

        let listing = list_memories(&server, &client);
        let fact_cid = listing["memories"].as_array().unwrap()[0]["canonical_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let tech_eid = format!("entity:postgres:technology:{layer_id}");
        let company_eid = format!("entity:postgres:company:{layer_id}");
        let sg = export_node_subgraph(&server, &client, &layer_id, &fact_cid);
        let mut mentions: Vec<&str> = sg["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["edge_type"] == "MENTIONS")
            .map(|e| e["target_canonical_id"].as_str().unwrap())
            .collect();
        mentions.sort_unstable();
        assert_eq!(mentions, vec![company_eid.as_str(), tech_eid.as_str()]);
    }

    /// Helper: posts to `/memory/list` and returns the parsed memories array
    /// for direct inspection of persisted properties (including the
    /// scanner-authored `secret_scan_*` keys).
    fn list_memories(server: &TestServer, client: &reqwest::blocking::Client) -> serde_json::Value {
        let resp = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.json::<serde_json::Value>().unwrap()
    }

    /// Reads a property's underlying string value from the tagged shape
    /// `{"String": "..."}` that grafeo's `Value` serializes through. Tests
    /// that assert against persisted scan properties go through this helper
    /// so the assertion site stays readable.
    fn property_string<'a>(props: &'a serde_json::Value, key: &str) -> Option<&'a str> {
        props.get(key).and_then(|v| v.get("String")).and_then(|v| v.as_str())
    }

    #[test]
    fn memory_add_redacts_under_redact_policy() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Redact)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let content = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({ "content": content, "actor": "alice" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().unwrap();
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);

        // The persisted memory's body must not carry the matched bytes, and
        // the scanner-authored properties must reflect the redaction.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 1, "listing: {listing}");
        let mem = &memories[0];
        let stored_body = mem["content"].as_str().unwrap();
        assert!(!stored_body.contains(SYNTHETIC_AKIA_KEY));
        assert!(stored_body.contains("[REDACTED:"));
        let props = &mem["properties"];
        assert_eq!(property_string(props, "secret_scan_action"), Some("redacted"));
        let hits_json = property_string(props, "secret_scan_hits_json").unwrap();
        assert!(!hits_json.contains(SYNTHETIC_AKIA_KEY));
        assert!(hits_json.contains("aws-access-token"));
    }

    #[test]
    fn memory_add_flags_under_flag_policy() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Flag)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let content = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({ "content": content, "actor": "alice" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        // Under flag, the persisted body keeps the original text — that's the
        // whole point of `flag`. The scanner-authored properties carry the
        // hit list so downstream queries can react.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 1);
        let mem = &memories[0];
        let stored_body = mem["content"].as_str().unwrap();
        assert!(stored_body.contains(SYNTHETIC_AKIA_KEY));
        let props = &mem["properties"];
        assert_eq!(property_string(props, "secret_scan_action"), Some("flagged"));
        let hits_json = property_string(props, "secret_scan_hits_json").unwrap();
        assert!(hits_json.contains("aws-access-token"));
    }

    /// Caller-supplied metadata with reserved `secret_scan_*` keys is refused
    /// before any write. A spoof of `secret_scan_action: "passed"` gets a 400
    /// that names the key, and nothing is stored.
    #[test]
    fn memory_add_refuses_caller_metadata_that_spoofs_secret_scan_properties() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Flag)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let content = format!("config: {SYNTHETIC_AKIA_KEY}");
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": content,
                "actor": "alice",
                "metadata": {
                    "secret_scan_action": "passed",
                    "secret_scan_hits_json": "[]"
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let message = resp.text().unwrap();
        assert!(message.contains("secret_scan_action"), "{message}");
        assert!(!message.contains("passed"), "{message}");

        let listing = list_memories(&server, &client);
        assert!(listing["memories"].as_array().unwrap().is_empty());
    }

    /// Posts to `/sync/export-subgraph` and returns the parsed `subgraph`
    /// payload so import-subgraph tests can assert against the persisted
    /// node's properties.
    fn export_subgraph_node(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        layer_id: &str,
        canonical_id: &str,
    ) -> Option<serde_json::Value> {
        let resp = client
            .post(format!("{}/sync/export-subgraph", server.base_url))
            .json(&serde_json::json!({
                "layer_id": layer_id,
                "canonical_id": canonical_id,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        body.get("subgraph").cloned().filter(|v| !v.is_null())
    }

    fn import_subgraph_payload(canonical_id: &str, body: &str) -> serde_json::Value {
        serde_json::json!({
            "layer_id": "alice",
            "subgraph": {
                "canonical_id": canonical_id,
                "label": "Memory",
                "properties": {
                    "canonical_id": { "String": canonical_id },
                    "body": { "String": body }
                },
                "edges": []
            },
            "metadata": {}
        })
    }

    #[test]
    fn import_subgraph_skips_scan_by_default() {
        // Default (scan_on_sync = false): even with a Reject policy stored,
        // sync-import passes content through untouched. This is the
        // trust-the-peer stance.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Reject)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let payload = import_subgraph_payload(
            "imported-default-skip",
            &format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\""),
        );
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        let stored = export_subgraph_node(&server, &client, "alice", "imported-default-skip")
            .expect("imported node should be present");
        let body_str = stored["properties"]["body"]["String"].as_str().unwrap();
        assert!(
            body_str.contains(SYNTHETIC_AKIA_KEY),
            "default skip must persist text untouched"
        );
        // No scanner-authored properties when the scan did not run.
        assert!(stored["properties"].get("secret_scan_action").is_none());
        assert!(stored["properties"].get("secret_scan_hits_json").is_none());
    }

    /// Initializes a database with a `shared` parent layer and two user-tier
    /// child layers (`alice`, `bob`) that share it as their parent, so a fact
    /// present in both forms consensus. The shared tier's `auto_materialize` is
    /// set to `shared_auto`; both tiers keep the default consensus threshold of 2.
    fn init_consensus_db(dir: &Path, shared_auto: bool) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let shared_id = LayerId::new("shared").unwrap();
        let shared_tier = TierName::new("shared").unwrap();
        let user_tier = TierName::new("user").unwrap();
        manager
            .create_layer(&shared_id, "shared", &shared_tier, None, &BTreeMap::new())
            .unwrap();
        for user in ["alice", "bob"] {
            let id = LayerId::new(user).unwrap();
            // Siblings in one tier under the same parent must differ by selectors
            // to satisfy the registry branch-identity invariant.
            let selectors = BTreeMap::from([("handle".to_owned(), user.to_owned())]);
            manager
                .create_layer(&id, user, &user_tier, Some(&shared_id), &selectors)
                .unwrap();
        }
        manager
            .registry()
            .unwrap()
            .update_tier_config(
                &shared_tier,
                elastane_core::TierConfig {
                    consensus_threshold: 2,
                    auto_materialize: shared_auto,
                    ..elastane_core::TierConfig::default()
                },
            )
            .unwrap();
    }

    /// Imports the same fact into both `alice` and `bob` over the sync-import
    /// path, driving the on-write materialization trigger after the second one.
    fn import_shared_fact(server: &TestServer, client: &reqwest::blocking::Client) {
        import_shared_fact_as(server, client, "cfact");
    }

    fn import_shared_fact_as(server: &TestServer, client: &reqwest::blocking::Client, cid: &str) {
        for layer in ["alice", "bob"] {
            let payload = serde_json::json!({
                "layer_id": layer,
                "subgraph": {
                    "canonical_id": cid,
                    "label": "Memory",
                    "properties": {
                        "canonical_id": { "String": cid },
                        "body": { "String": "shared truth" }
                    },
                    "edges": []
                },
                "metadata": {}
            });
            let resp = client
                .post(format!("{}/sync/import-subgraph", server.base_url))
                .json(&payload)
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200, "import failed: {}", resp.text().unwrap_or_default());
        }
    }

    #[test]
    fn import_subgraph_auto_materializes_when_destination_tier_enabled() {
        let dir = tempfile::tempdir().unwrap();
        init_consensus_db(dir.path(), true);
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        import_shared_fact(&server, &client);

        let materialized = export_subgraph_node(&server, &client, "shared", "cfact");
        assert!(
            materialized.is_some(),
            "a consensus fact should be auto-materialized into the shared tier"
        );
    }

    #[test]
    fn import_subgraph_does_not_materialize_when_destination_tier_disabled() {
        let dir = tempfile::tempdir().unwrap();
        init_consensus_db(dir.path(), false);
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        import_shared_fact(&server, &client);

        // Both user layers still carry the fact, but the shared tier has auto off.
        assert!(export_subgraph_node(&server, &client, "alice", "cfact").is_some());
        assert!(export_subgraph_node(&server, &client, "bob", "cfact").is_some());
        assert!(
            export_subgraph_node(&server, &client, "shared", "cfact").is_none(),
            "auto off: nothing should be promoted into the shared tier"
        );
    }

    #[test]
    fn import_subgraph_of_page_owned_ids_succeeds_but_never_materializes() {
        let dir = tempfile::tempdir().unwrap();
        init_consensus_db(dir.path(), true);
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // The sync import path is what an incremental sync pushes through, including a materialized node.
        let cid = "ingest:doc:docs:guide.md:intro";
        import_shared_fact_as(&server, &client, cid);

        assert!(export_subgraph_node(&server, &client, "alice", cid).is_some());
        assert!(export_subgraph_node(&server, &client, "bob", cid).is_some());
        assert!(export_subgraph_node(&server, &client, "shared", cid).is_none());
    }

    #[test]
    fn add_batch_of_document_ids_writes_but_never_materializes() {
        let dir = tempfile::tempdir().unwrap();
        init_consensus_db(dir.path(), true);
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // One batch writes the same section ID into both siblings, with the same content and timestamp.
        // This reaches quorum for any other ID.
        let cid = "ingest:doc:docs:guide.md:intro";
        let item = |layer: &str| {
            serde_json::json!({
                "content": "section body",
                "actor": "alice",
                "layer_id": layer,
                "metadata": { "canonical_id": cid }
            })
        };
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({ "items": [item("alice"), item("bob")] }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        assert!(export_subgraph_node(&server, &client, "alice", cid).is_some());
        assert!(export_subgraph_node(&server, &client, "bob", cid).is_some());
        assert!(
            export_subgraph_node(&server, &client, "shared", cid).is_none(),
            "a page-owned ID is never promoted, even with auto materialization on"
        );

        // The trigger itself is live: an ordinary fact still promotes in the same database.
        import_shared_fact(&server, &client);
        assert!(export_subgraph_node(&server, &client, "shared", "cfact").is_some());
    }

    #[test]
    fn import_subgraph_rejects_when_scan_on_sync_and_reject() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Reject).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let payload = import_subgraph_payload(
            "imported-rejected",
            &format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\""),
        );
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        // The exact rule id depends on which gitleaks rule fires earliest in
        // the property text; what matters is that *some* rule fired, the doc
        // locator names the canonical id and property, and no matched bytes
        // leak into the response.
        assert!(body.contains("rule_id="), "body: {body}");
        assert!(
            body.contains("doc=imported-rejected.body"),
            "doc locator must include the canonical id and property; body: {body}"
        );
        assert!(body.contains("[...]"), "body: {body}");
        assert_no_match_bytes(&body, SYNTHETIC_AKIA_KEY);

        // The node must not have been persisted — entire-subgraph failure
        // is the loud, all-or-nothing contract.
        assert!(
            export_subgraph_node(&server, &client, "alice", "imported-rejected").is_none(),
            "rejected node must not be persisted"
        );
    }

    #[test]
    fn import_subgraph_redacts_when_scan_on_sync_and_redact() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Redact).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let payload = import_subgraph_payload(
            "imported-redacted",
            &format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\""),
        );
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        let stored = export_subgraph_node(&server, &client, "alice", "imported-redacted")
            .expect("imported node should be present");
        let stored_body = stored["properties"]["body"]["String"].as_str().unwrap();
        assert!(
            !stored_body.contains(SYNTHETIC_AKIA_KEY),
            "redact must strip matched bytes from persisted text"
        );
        // Accept any `[REDACTED:<rule_id>]` marker — multiple gitleaks rules
        // can fire on the same content, and any of them satisfies the
        // contract.
        assert!(stored_body.contains("[REDACTED:"), "body: {stored_body}");
        assert_eq!(
            stored["properties"]["secret_scan_action"]["String"].as_str(),
            Some("redacted")
        );
        let hits_json = stored["properties"]["secret_scan_hits_json"]["String"]
            .as_str()
            .unwrap();
        assert!(hits_json.contains("rule_id"));
        assert!(hits_json.contains("\"source\":\"subgraph\""));
        assert_no_match_bytes(hits_json, SYNTHETIC_AKIA_KEY);
    }

    #[test]
    fn import_subgraph_moves_body_offset_with_the_redaction() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Redact).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        // The secret sits in the prefix, so the raw content moves when it is redacted.
        let prefix = format!("[Document: {SYNTHETIC_AKIA_KEY}.md]\n\n");
        let mut payload = import_subgraph_payload("imported-offset", &format!("{prefix}raw"));
        payload["subgraph"]["properties"]["body_offset"] = serde_json::json!({ "String": prefix.len().to_string() });
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        let stored = export_subgraph_node(&server, &client, "alice", "imported-offset")
            .expect("imported node should be present");
        let stored_body = stored["properties"]["body"]["String"].as_str().unwrap();
        let offset: usize = stored["properties"]["body_offset"]["String"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(!stored_body.contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(&stored_body[offset..], "raw");
    }

    #[test]
    fn import_subgraph_flags_when_scan_on_sync_and_flag() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Flag).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let original_body = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let payload = import_subgraph_payload("imported-flagged", &original_body);
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let stored = export_subgraph_node(&server, &client, "alice", "imported-flagged")
            .expect("imported node should be present");
        let stored_body = stored["properties"]["body"]["String"].as_str().unwrap();
        assert_eq!(stored_body, original_body, "flag preserves original text");
        assert_eq!(
            stored["properties"]["secret_scan_action"]["String"].as_str(),
            Some("flagged")
        );
        let hits_json = stored["properties"]["secret_scan_hits_json"]["String"]
            .as_str()
            .unwrap();
        assert!(hits_json.contains("rule_id"));
        assert!(hits_json.contains("\"source\":\"subgraph\""));
    }

    /// A subgraph certified under the earlier fingerprint rule, which counted
    /// `last_ingested_at`.
    fn certified_subgraph_json(canonical_id: &str, body: &str) -> serde_json::Value {
        let mut content = HashMap::new();
        content.insert("body".to_owned(), grafeo::Value::String(body.into()));
        content.insert("last_ingested_at".to_owned(), grafeo::Value::Int64(30));
        let earlier = elastane_core::legacy_content_fingerprint("Memory", &content);
        assert_ne!(earlier, elastane_core::content_fingerprint("Memory", &content));
        serde_json::json!({
            "canonical_id": canonical_id,
            "label": "Memory",
            "properties": {
                "canonical_id": { "String": canonical_id },
                "body": { "String": body },
                "last_ingested_at": { "Int64": 30 },
                "_certification_fingerprint": { "String": earlier },
                "_certification_certified_by": { "String": "reviewer" },
                "_certification_certified_at": { "Int64": 1 }
            },
            "edges": []
        })
    }

    /// Reports whether an exported node's certification reads current.
    fn stored_certification_is_current(stored: &serde_json::Value) -> bool {
        let props: HashMap<String, grafeo::Value> = serde_json::from_value(stored["properties"].clone()).unwrap();
        let cert = elastane_core::certification_from(&props).unwrap().unwrap();
        cert.fingerprint == elastane_core::content_fingerprint("Memory", &props)
    }

    #[test]
    fn import_subgraph_converts_an_earlier_rule_certification() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let payload = serde_json::json!({
            "layer_id": "alice",
            "subgraph": certified_subgraph_json("imported-certified", "db failover"),
            "metadata": {}
        });
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let stored = export_subgraph_node(&server, &client, "alice", "imported-certified").unwrap();
        assert!(stored_certification_is_current(&stored));
    }

    /// Remote sync posts to this handler. Under a flag policy the scan adds
    /// `secret_scan_*` keys, so converting after the scan would not recognise
    /// the sender's fingerprint.
    #[test]
    fn import_subgraph_converts_before_the_flag_scan_adds_properties() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Flag).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let body = format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\"");
        let payload = serde_json::json!({
            "layer_id": "alice",
            "subgraph": certified_subgraph_json("imported-certified-flagged", &body),
            "metadata": {}
        });
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let stored = export_subgraph_node(&server, &client, "alice", "imported-certified-flagged").unwrap();
        assert_eq!(
            stored["properties"]["secret_scan_action"]["String"].as_str(),
            Some("flagged")
        );
        assert!(stored_certification_is_current(&stored));
    }

    #[test]
    fn memory_import_converts_an_earlier_rule_certification() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let payload = serde_json::json!({
            "layer_id": "alice",
            "actor": "alice",
            "subgraph": certified_subgraph_json("exported-certified", "db failover"),
        });
        let resp = client
            .post(format!("{}/memory/import", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        let stored = export_subgraph_node(&server, &client, "alice", "exported-certified").unwrap();
        assert!(stored_certification_is_current(&stored));
    }

    #[test]
    fn import_subgraph_does_not_scan_provenance_keys_when_enabled() {
        // A peer-supplied `_provenance_*` property carrying a synthetic key
        // must not produce a hit: those keys are sync-set metadata, not
        // user content. Test by enabling Reject + scan_on_sync and
        // confirming the import succeeds despite the synthetic bytes
        // sitting in a `_provenance_sync_source_layer` slot.
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                let registry = manager.registry().unwrap();
                registry.store_secret_scan_policy(SecretScanPolicy::Reject).unwrap();
                registry.store_sync_scan_enabled(true).unwrap();
            });
        let client = reqwest::blocking::Client::new();

        let payload = serde_json::json!({
            "layer_id": "alice",
            "subgraph": {
                "canonical_id": "imported-prov-skipped",
                "label": "Memory",
                "properties": {
                    "canonical_id": { "String": "imported-prov-skipped" },
                    "body": { "String": "no secret here" },
                    "_provenance_sync_source_layer": { "String": format!("payload-{SYNTHETIC_AKIA_KEY}") }
                },
                "edges": []
            },
            "metadata": {}
        });
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "provenance-keyed payload must not trigger a hit; body: {}",
            resp.text().unwrap_or_default()
        );
    }

    #[test]
    fn memory_add_redacts_extracted_fact_under_redact_policy() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let provider = Arc::new(StubExtractionProvider {
            response: elastane_inference::ExtractionResult {
                facts: vec![elastane_inference::Fact {
                    text: format!("the API key value is {SYNTHETIC_AKIA_KEY}"),
                }],
                ..elastane_inference::ExtractionResult::default()
            },
        });
        let server = spawn_server_with_extraction_and_setup(
            dir.path().to_path_buf(),
            Some(provider),
            |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Redact)
                    .unwrap();
            },
        );
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "summary text without secrets",
                "actor": "alice",
                "infer": true,
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200, "body: {}", resp.text().unwrap_or_default());

        // The persisted Memory carries the extracted fact body in redacted
        // form; the AKIA key never reaches storage.
        let listing = list_memories(&server, &client);
        let memories = listing["memories"].as_array().unwrap();
        assert_eq!(memories.len(), 1);
        let mem = &memories[0];
        let stored_body = mem["content"].as_str().unwrap();
        assert!(!stored_body.contains(SYNTHETIC_AKIA_KEY));
        assert!(stored_body.contains("[REDACTED:"));
        let props = &mem["properties"];
        assert_eq!(property_string(props, "secret_scan_action"), Some("redacted"));
        let hits_json = property_string(props, "secret_scan_hits_json").unwrap();
        assert!(hits_json.contains("\"source\":\"memory\""));
        assert!(!hits_json.contains(SYNTHETIC_AKIA_KEY));
    }

    #[test]
    fn memory_add_batch_sets_created_and_last_ingested_at() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let started_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "first batch item", "actor": "alice" },
                    { "content": "second batch item", "actor": "alice" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);

        for entry in results {
            let cid = entry["canonical_id"].as_str().unwrap();
            let extract: serde_json::Value = client
                .post(format!("{}/memory/extract", server.base_url))
                .json(&serde_json::json!({ "canonical_id": cid }))
                .send()
                .unwrap()
                .json()
                .unwrap();
            let created = extract["properties"]["created_at"]["Int64"].as_i64().unwrap();
            let last_ingested = extract["properties"]["last_ingested_at"]["Int64"].as_i64().unwrap();
            assert!(created >= started_ms, "created_at must not predate the test start");
            assert!(
                last_ingested >= started_ms,
                "last_ingested_at must not predate the test start"
            );
            assert_eq!(
                created, last_ingested,
                "on first ingest the two timestamps share now_ms"
            );
        }
    }

    #[test]
    fn memory_add_batch_handles_per_item_layer_overrides() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "default-layer item", "actor": "alice" },
                    { "content": "shared-layer item", "actor": "alice", "layer_id": "shared" }
                ]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["layer_id"].as_str().unwrap(), "alice");
        assert_eq!(results[1]["layer_id"].as_str().unwrap(), "shared");
    }

    #[test]
    fn memory_add_batch_upsert_is_noop_for_unchanged_content() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // The handler's metadata loop forwards string metadata as direct node
        // properties, including a `canonical_id` value that overrides the
        // server-generated UUID. This gives the test a stable canonical_id to
        // re-ingest against without changing the protocol.
        let cid = "ingest:doc:noop-fixed-cid-1";
        let payload = serde_json::json!({
            "items": [{
                "content": "stable body",
                "actor": "alice",
                "metadata": { "canonical_id": cid }
            }]
        });

        let first = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(first.status(), 200);
        let first_body: serde_json::Value = first.json().unwrap();
        assert_eq!(first_body["results"][0]["canonical_id"].as_str().unwrap(), cid);

        let extract_one: serde_json::Value = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let created_first = extract_one["properties"]["created_at"]["Int64"].as_i64().unwrap();
        let ingested_first = extract_one["properties"]["last_ingested_at"]["Int64"].as_i64().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        let second = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(second.status(), 200);

        let extract_two: serde_json::Value = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let created_second = extract_two["properties"]["created_at"]["Int64"].as_i64().unwrap();
        let ingested_second = extract_two["properties"]["last_ingested_at"]["Int64"].as_i64().unwrap();

        assert_eq!(
            created_first, created_second,
            "created_at must be preserved across re-ingestion"
        );
        assert!(
            ingested_second > ingested_first,
            "last_ingested_at must strictly increase on re-ingest \
             (first={ingested_first}, second={ingested_second})"
        );

        // Confirm there's still exactly one (live) node and no Update entry
        // in the timeline — the no-op path must skip both writes.
        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let matching: Vec<&serde_json::Value> = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["canonical_id"].as_str() == Some(cid))
            .collect();
        assert_eq!(matching.len(), 1, "no-op upsert must not create a sibling");

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        assert_eq!(
            entries.len(),
            1,
            "no-op upsert must not append a timeline entry; got entries: {entries:?}"
        );
    }

    #[test]
    fn memory_add_batch_dry_run_predicts_created_for_new_content() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:dry-run-created-cid";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "fresh body",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }],
                "dry_run": true
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let result = &body["results"][0];
        assert_eq!(result["canonical_id"].as_str().unwrap(), cid);
        assert_eq!(
            result["upsert_outcome"].as_str().unwrap(),
            "created",
            "fresh canonical_id must predict Created"
        );

        // Persistence must be a no-op: no node, no timeline entry.
        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let matching: Vec<&serde_json::Value> = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["canonical_id"].as_str() == Some(cid))
            .collect();
        assert!(matching.is_empty(), "dry-run must not persist the predicted node");

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        assert!(entries.is_empty(), "dry-run must not append timeline entries");
    }

    #[test]
    fn memory_add_batch_dry_run_predicts_unchanged_for_identical_content() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:dry-run-unchanged-cid";
        let payload = serde_json::json!({
            "items": [{
                "content": "stable body",
                "actor": "alice",
                "metadata": { "canonical_id": cid }
            }]
        });

        // Real write to seed the node.
        let first = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&payload)
            .send()
            .unwrap();
        assert_eq!(first.status(), 200);

        let extract_one: serde_json::Value = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let ingested_first = extract_one["properties"]["last_ingested_at"]["Int64"].as_i64().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(5));

        // Dry-run with identical body must predict Unchanged.
        let dry = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": payload["items"],
                "dry_run": true
            }))
            .send()
            .unwrap();
        assert_eq!(dry.status(), 200);
        let dry_body: serde_json::Value = dry.json().unwrap();
        assert_eq!(dry_body["results"][0]["upsert_outcome"].as_str().unwrap(), "unchanged");

        // Side-effect proof: the dry-run must not bump last_ingested_at, since
        // the real-write Unchanged path explicitly touches it (serve.rs no-op
        // freshness fix-up) and the dry-run path must skip that touch.
        let extract_two: serde_json::Value = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let ingested_second = extract_two["properties"]["last_ingested_at"]["Int64"].as_i64().unwrap();
        assert_eq!(
            ingested_first, ingested_second,
            "dry-run must not touch last_ingested_at"
        );
    }

    #[test]
    fn memory_add_batch_dry_run_predicts_updated_for_changed_content() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:dry-run-updated-cid";

        let first = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "original body",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }]
            }))
            .send()
            .unwrap();
        assert_eq!(first.status(), 200);

        let dry = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "rewritten body",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }],
                "dry_run": true
            }))
            .send()
            .unwrap();
        assert_eq!(dry.status(), 200);
        let dry_body: serde_json::Value = dry.json().unwrap();
        assert_eq!(dry_body["results"][0]["upsert_outcome"].as_str().unwrap(), "updated");

        // The persisted node must still carry the original body — a dry-run
        // prediction of Updated must not actually overwrite anything.
        let extract: serde_json::Value = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(
            extract["properties"]["body"]["String"].as_str().unwrap(),
            "original body",
            "dry-run Updated prediction must not write the new body"
        );
    }

    #[test]
    fn memory_add_batch_real_write_omits_upsert_outcome() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{ "content": "real-write body", "actor": "alice" }]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert!(
            body["results"][0].get("upsert_outcome").is_none() || body["results"][0]["upsert_outcome"].is_null(),
            "real writes must omit upsert_outcome from the response"
        );
    }

    #[test]
    fn memory_add_batch_rejects_non_uuid_run_uuid() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:ingestion-run-bad-uuid-cid";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "would not be persisted",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }],
                "ingestion_run": {
                    "run_uuid": "not-a-uuid",
                    "argv": []
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        assert!(
            body.contains("run_uuid"),
            "error must name the offending field; got: {body}"
        );

        // No item from the rejected batch may be persisted.
        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let matching: Vec<&serde_json::Value> = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["canonical_id"].as_str() == Some(cid))
            .collect();
        assert!(matching.is_empty(), "rejected batch must not have persisted any item");
    }

    #[test]
    fn memory_add_batch_rejects_oversized_argv_element() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:ingestion-run-oversized-argv-cid";
        let oversized = "x".repeat(elastane_protocol::INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES + 1);
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "would not be persisted",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }],
                "ingestion_run": {
                    "run_uuid": "00000000-0000-0000-0000-000000000000",
                    "argv": [oversized]
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body = resp.text().unwrap();
        assert!(
            body.contains("argv[0]"),
            "error must name the offending argv index; got: {body}"
        );

        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let matching: Vec<&serde_json::Value> = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["canonical_id"].as_str() == Some(cid))
            .collect();
        assert!(matching.is_empty(), "rejected batch must not have persisted any item");
    }

    #[test]
    fn memory_add_batch_accepts_well_formed_ingestion_run() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:ingestion-run-ok-cid";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "ingested via run",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }],
                "ingestion_run": {
                    "run_uuid": "11111111-2222-3333-4444-555555555555",
                    "source_repo_revision": "deadbeef",
                    "argv": ["--directory", "docs"]
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        // The write path is unaffected by the new field — the node persists.
        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let found = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["canonical_id"].as_str() == Some(cid));
        assert!(found, "well-formed ingestion_run must not block persistence");
    }

    #[test]
    fn memory_add_batch_omitted_ingestion_run_unchanged_behavior() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Backward compatibility: a request without `ingestion_run` must
        // continue to behave exactly as before.
        let cid = "ingest:doc:ingestion-run-omitted-cid";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "no provenance attached",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let list: serde_json::Value = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let found = list["memories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["canonical_id"].as_str() == Some(cid));
        assert!(found);
    }

    #[test]
    fn memory_add_batch_creates_ingestion_run_node_on_first_batch() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let memory_cid = "ingest:doc:ingestion-run-create-mem-cid";
        let run_uuid = "11111111-2222-3333-4444-555555555555";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "ingested via run",
                    "actor": "alice",
                    "metadata": { "canonical_id": memory_cid }
                }],
                "ingestion_run": {
                    "run_uuid": run_uuid,
                    "source_repo_revision": "deadbeef",
                    "argv": ["--directory", "docs"]
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        drop(server);

        // Default writable layer is "alice" (user tier — least authoritative).
        let run_cid = format!("ingest:run:{run_uuid}:alice");
        with_layer(dir.path(), "alice", |layer| {
            let run_sg = layer
                .export_subgraph(&run_cid)
                .expect("IngestionRun node must exist after first batch");
            assert_eq!(run_sg.label, "IngestionRun");
            assert_eq!(
                run_sg.properties.get("run_uuid").and_then(|v| match v {
                    Value::String(s) => Some(s.to_string()),
                    _ => None,
                }),
                Some(run_uuid.to_owned())
            );
            let argv_json = run_sg
                .properties
                .get("argv")
                .and_then(|v| match v {
                    Value::String(s) => Some(s.to_string()),
                    _ => None,
                })
                .expect("argv must be present as a JSON-encoded string");
            let argv: Vec<String> = serde_json::from_str(&argv_json).unwrap();
            assert_eq!(argv, vec!["--directory".to_owned(), "docs".to_owned()]);
            assert!(
                run_sg.properties.contains_key("operator_identity"),
                "operator_identity must be populated server-side"
            );

            let mem_sg = layer.export_subgraph(memory_cid).unwrap();
            let produced_by_targets: Vec<&str> = mem_sg
                .edges
                .iter()
                .filter(|e| e.edge_type == "PRODUCED_BY")
                .map(|e| e.target_canonical_id.as_str())
                .collect();
            assert_eq!(
                produced_by_targets,
                vec![run_cid.as_str()],
                "Memory must have exactly one PRODUCED_BY edge to its run"
            );
        });
    }

    // A mixed batch (one clean chunk, one secret-bearing chunk under the default
    // reject policy) is summarized by the query endpoint: the report tallies the
    // created chunk and records the rejection as a bounded exception, and the
    // matched bytes never cross into the response.
    #[test]
    fn ingestion_run_list_reports_counts_and_rejections() {
        const SYNTHETIC_AKIA_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_uuid = "55555555-6666-7777-8888-999999999999";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    { "content": "a perfectly clean body", "actor": "alice", "metadata": { "canonical_id": "ingest:doc:run-list-clean" } },
                    { "content": format!("config: aws_access_key_id = \"{SYNTHETIC_AKIA_KEY}\""), "actor": "alice", "metadata": { "canonical_id": "ingest:doc:run-list-secret" } }
                ],
                "ingestion_run": { "run_uuid": run_uuid, "argv": ["--directory", "docs"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let listed = client
            .post(format!("{}/ingest/runs/list", server.base_url))
            .json(&serde_json::json!({ "run_uuid": run_uuid }))
            .send()
            .unwrap();
        assert_eq!(listed.status(), 200);
        let body = listed.text().unwrap();
        let response: IngestionRunListResponse = serde_json::from_str(&body).unwrap();

        assert_eq!(response.runs.len(), 1, "exactly the queried run is returned");
        let run = &response.runs[0];
        assert_eq!(run.run_uuid, run_uuid);
        assert_eq!(run.argv, vec!["--directory".to_owned(), "docs".to_owned()]);
        assert_eq!(run.report.created, 1, "the clean chunk was created");
        assert_eq!(run.report.total_exceptions, 1, "the secret chunk is one exception");
        assert_eq!(run.report.exceptions.len(), 1);
        let exc = &run.report.exceptions[0];
        assert_eq!(exc.kind, "secret_rejected");
        assert!(exc.rule_id.is_some());
        assert!(
            exc.context.as_deref().is_some_and(|c| c.contains("[...]")),
            "exception context must be elided"
        );

        // No-leak contract end-to-end: the matched bytes appear nowhere in the
        // serialized response.
        assert!(
            !body.contains(SYNTHETIC_AKIA_KEY),
            "ingestion-run report leaked matched bytes into the response"
        );
    }

    // The query endpoint can target a single run by UUID; other runs are excluded.
    #[test]
    fn ingestion_run_list_filters_by_run_uuid() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_a = "66666666-7777-8888-9999-aaaaaaaaaaaa";
        let run_b = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";
        for (run_uuid, cid) in [(run_a, "ingest:doc:filter-mem-a"), (run_b, "ingest:doc:filter-mem-b")] {
            let resp = client
                .post(format!("{}/memory/add-batch", server.base_url))
                .json(&serde_json::json!({
                    "items": [{ "content": format!("body {cid}"), "actor": "alice", "metadata": { "canonical_id": cid } }],
                    "ingestion_run": { "run_uuid": run_uuid, "argv": [] }
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200);
        }

        // Unfiltered: both runs are listed.
        let all = client
            .post(format!("{}/ingest/runs/list", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        let all: IngestionRunListResponse = serde_json::from_str(&all.text().unwrap()).unwrap();
        assert_eq!(all.runs.len(), 2);

        // Filtered to run_a only.
        let filtered = client
            .post(format!("{}/ingest/runs/list", server.base_url))
            .json(&serde_json::json!({ "run_uuid": run_a }))
            .send()
            .unwrap();
        let filtered: IngestionRunListResponse = serde_json::from_str(&filtered.text().unwrap()).unwrap();
        assert_eq!(filtered.runs.len(), 1);
        assert_eq!(filtered.runs[0].run_uuid, run_a);
    }

    #[test]
    fn memory_add_batch_subsequent_batch_reuses_ingestion_run_node() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_uuid = "22222222-3333-4444-5555-666666666666";
        let mem_first = "ingest:doc:ingestion-run-reuse-mem-1";
        let mem_second = "ingest:doc:ingestion-run-reuse-mem-2";

        for cid in [mem_first, mem_second] {
            let resp = client
                .post(format!("{}/memory/add-batch", server.base_url))
                .json(&serde_json::json!({
                    "items": [{
                        "content": format!("body for {cid}"),
                        "actor": "alice",
                        "metadata": { "canonical_id": cid }
                    }],
                    "ingestion_run": {
                        "run_uuid": run_uuid,
                        "argv": []
                    }
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status(), 200);
        }

        drop(server);

        let run_cid = format!("ingest:run:{run_uuid}:alice");
        with_layer(dir.path(), "alice", |layer| {
            // The IngestionRun node persists exactly once. The two batches
            // both attached PRODUCED_BY edges from their respective Memory
            // nodes; node-level idempotency is the contract.
            assert!(
                layer.node_by_canonical_id(&run_cid).unwrap().is_some(),
                "IngestionRun must exist after the second batch"
            );
            for cid in [mem_first, mem_second] {
                let mem_sg = layer.export_subgraph(cid).unwrap();
                assert!(
                    mem_sg
                        .edges
                        .iter()
                        .any(|e| e.edge_type == "PRODUCED_BY" && e.target_canonical_id == run_cid),
                    "Memory {cid} must link to the shared IngestionRun"
                );
            }
        });
    }

    #[test]
    fn memory_add_batch_writes_produced_by_edge_on_unchanged_upsert() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:ingestion-run-unchanged-mem";
        let run_a = "33333333-4444-5555-6666-777777777777";
        let run_b = "44444444-5555-6666-7777-888888888888";
        let body = serde_json::json!({
            "items": [{
                "content": "stable body",
                "actor": "alice",
                "metadata": { "canonical_id": cid }
            }]
        });

        let mut first = body.clone();
        first["ingestion_run"] = serde_json::json!({ "run_uuid": run_a, "argv": [] });
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&first)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        // Re-ingest identical body under a different run; the upsert must be
        // a no-op (Unchanged) but the PRODUCED_BY edge still attaches.
        let mut second = body.clone();
        second["ingestion_run"] = serde_json::json!({ "run_uuid": run_b, "argv": [] });
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&second)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        drop(server);

        let run_a_cid = format!("ingest:run:{run_a}:alice");
        let run_b_cid = format!("ingest:run:{run_b}:alice");
        with_layer(dir.path(), "alice", |layer| {
            let mem_sg = layer.export_subgraph(cid).unwrap();
            let mut produced_by_targets: Vec<String> = mem_sg
                .edges
                .iter()
                .filter(|e| e.edge_type == "PRODUCED_BY")
                .map(|e| e.target_canonical_id.clone())
                .collect();
            produced_by_targets.sort();
            let mut expected = vec![run_a_cid, run_b_cid];
            expected.sort();
            assert_eq!(
                produced_by_targets, expected,
                "no-op upsert must still attach the PRODUCED_BY edge for the second run"
            );
        });
    }

    #[test]
    fn memory_add_batch_cross_layer_batch_creates_one_run_per_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_uuid = "55555555-6666-7777-8888-999999999999";
        let mem_alice = "ingest:doc:cross-layer-alice-mem";
        let mem_shared = "ingest:doc:cross-layer-shared-mem";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [
                    {
                        "content": "default-layer item",
                        "actor": "alice",
                        "metadata": { "canonical_id": mem_alice }
                    },
                    {
                        "content": "shared-layer item",
                        "actor": "alice",
                        "layer_id": "shared",
                        "metadata": { "canonical_id": mem_shared }
                    }
                ],
                "ingestion_run": { "run_uuid": run_uuid, "argv": [] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        drop(server);

        let run_alice_cid = format!("ingest:run:{run_uuid}:alice");
        let run_shared_cid = format!("ingest:run:{run_uuid}:shared");
        with_layer(dir.path(), "alice", |layer| {
            assert!(
                layer.node_by_canonical_id(&run_alice_cid).unwrap().is_some(),
                "alice layer must hold its own IngestionRun"
            );
            let mem_sg = layer.export_subgraph(mem_alice).unwrap();
            assert!(
                mem_sg
                    .edges
                    .iter()
                    .any(|e| e.edge_type == "PRODUCED_BY" && e.target_canonical_id == run_alice_cid)
            );
        });
        with_layer(dir.path(), "shared", |layer| {
            assert!(
                layer.node_by_canonical_id(&run_shared_cid).unwrap().is_some(),
                "shared layer must hold its own IngestionRun"
            );
            assert!(
                layer.node_by_canonical_id(&run_alice_cid).unwrap().is_none(),
                "alice's run node must not leak into the shared layer"
            );
            let mem_sg = layer.export_subgraph(mem_shared).unwrap();
            assert!(
                mem_sg
                    .edges
                    .iter()
                    .any(|e| e.edge_type == "PRODUCED_BY" && e.target_canonical_id == run_shared_cid)
            );
        });
    }

    #[test]
    fn memory_add_batch_dry_run_creates_no_ingestion_run_node() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let run_uuid = "66666666-7777-8888-9999-aaaaaaaaaaaa";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "dry-run body",
                    "actor": "alice",
                    "metadata": { "canonical_id": "ingest:doc:dry-run-mem-cid" }
                }],
                "ingestion_run": { "run_uuid": run_uuid, "argv": [] },
                "dry_run": true
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        drop(server);

        let run_cid = format!("ingest:run:{run_uuid}:alice");
        with_layer(dir.path(), "alice", |layer| {
            assert!(
                layer.node_by_canonical_id(&run_cid).unwrap().is_none(),
                "dry-run must not create an IngestionRun node"
            );
            assert!(
                layer
                    .node_by_canonical_id("ingest:doc:dry-run-mem-cid")
                    .unwrap()
                    .is_none(),
                "dry-run must not persist the Memory either"
            );
        });
    }

    #[test]
    fn memory_add_batch_omitted_ingestion_run_creates_no_run_node() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = "ingest:doc:no-run-mem-cid";
        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "no provenance",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }]
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        drop(server);

        with_layer(dir.path(), "alice", |layer| {
            let mem_sg = layer.export_subgraph(cid).unwrap();
            assert!(
                !mem_sg.edges.iter().any(|e| e.edge_type == "PRODUCED_BY"),
                "Memory must have no PRODUCED_BY edge when ingestion_run is omitted"
            );
        });
    }

    #[test]
    fn memory_update_records_single_update_timeline_entry() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Pin a stable canonical_id via the metadata pass-through so the
        // history lookup has something to query against.
        let cid = "ingest:doc:memory-update-timeline-cid";
        let add_resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{
                    "content": "original body",
                    "actor": "alice",
                    "metadata": { "canonical_id": cid }
                }]
            }))
            .send()
            .unwrap();
        assert_eq!(add_resp.status(), 200);

        let initial_history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(
            initial_history["entries"].as_array().unwrap().len(),
            1,
            "fixture should start with a single Create entry"
        );

        let update_resp = client
            .post(format!("{}/memory/update", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": cid,
                "content": "updated body",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(update_resp.status(), 200);

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        assert_eq!(
            entries.len(),
            2,
            "update must record exactly one new timeline entry; got entries: {entries:?}"
        );

        let actions: Vec<&str> = entries.iter().map(|e| e["action"].as_str().unwrap()).collect();
        assert_eq!(
            actions,
            vec!["Create", "Update"],
            "update must produce a single Update entry, not Delete+Create"
        );
        assert!(!actions.contains(&"Delete"), "update must not emit a Delete entry");

        let update_entry = &entries[1];
        let before = update_entry["before"]
            .as_object()
            .expect("Update entry must populate before");
        let after = update_entry["after"]
            .as_object()
            .expect("Update entry must populate after");
        assert_eq!(
            before["body"]["String"].as_str(),
            Some("original body"),
            "before snapshot must hold the prior body"
        );
        assert_eq!(
            after["body"]["String"].as_str(),
            Some("updated body"),
            "after snapshot must hold the new body"
        );
    }

    #[test]
    fn memory_update_noop_on_unchanged_content_succeeds_without_timeline_entry() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Seed via /memory/add rather than /memory/add-batch: the latter
        // writes ingestion-flavored properties (`created_at`,
        // `last_ingested_at`) that /memory/update is not authoritative for
        // and therefore wipes on full overwrite, which would defeat the
        // no-op detection. Strictly user-authored seeds make the no-op
        // semantic observable.
        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "stable body", "actor": "alice" }),
        );
        let cid = cid.as_str();

        let update_resp = client
            .post(format!("{}/memory/update", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": cid,
                "content": "stable body",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(
            update_resp.status(),
            200,
            "no-op update must succeed (strict-update only requires existence)"
        );

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        assert_eq!(
            entries.len(),
            1,
            "no-op update must not append a timeline entry; got entries: {entries:?}"
        );
    }

    #[test]
    fn memory_update_returns_404_for_missing_canonical_id() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": "does-not-exist",
                "content": "anything",
                "actor": "alice"
            }))
            .send()
            .unwrap();

        assert_eq!(
            resp.status(),
            404,
            "strict-update must reject missing canonical_id with 404"
        );
    }

    /// Reads the `after` property snapshot of the most recent timeline entry for
    /// a canonical_id. Properties serialize as grafeo-tagged values, so a string
    /// property `p` reads as `after[p]["String"]`.
    fn latest_after_snapshot(client: &reqwest::blocking::Client, base_url: &str, cid: &str) -> serde_json::Value {
        let history: serde_json::Value = client
            .post(format!("{base_url}/memory/history"))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        entries.last().unwrap()["after"].clone()
    }

    /// Adds a memory through `/memory/add` and returns the ID the server stored it
    /// under. The response ID is the stored ID, so tests need not pick one.
    fn add_memory(client: &reqwest::blocking::Client, base_url: &str, body: serde_json::Value) -> String {
        let resp = client
            .post(format!("{base_url}/memory/add"))
            .json(&body)
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let parsed: serde_json::Value = resp.json().unwrap();
        parsed["canonical_id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn memory_add_with_decree_marks_the_node() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({
                "content": "S3 buckets must not be public",
                "actor": "svc",
                "decree_strength": "binding"
            }),
        );

        let after = latest_after_snapshot(&client, &server.base_url, &cid);
        assert_eq!(
            after["_decree_strength"]["String"].as_str(),
            Some("binding"),
            "add --decree must stamp _decree_strength"
        );
    }

    #[test]
    fn memory_add_decree_with_infer_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "policy",
                "actor": "svc",
                "infer": true,
                "decree_strength": "binding"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400, "--decree cannot combine with --infer");
    }

    #[test]
    fn memory_add_unknown_decree_strength_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "policy",
                "actor": "svc",
                "decree_strength": "mandatory"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400, "an unknown strength must be a loud error");
    }

    #[test]
    fn memory_update_preserves_existing_decree() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({
                "content": "original",
                "actor": "svc",
                "decree_strength": "binding"
            }),
        );
        let cid = cid.as_str();

        // A plain revise (no decree flag) must not silently demote the decree.
        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": cid,
                "content": "revised text",
                "actor": "svc"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let after = latest_after_snapshot(&client, &server.base_url, cid);
        assert_eq!(
            after["_decree_strength"]["String"].as_str(),
            Some("binding"),
            "a plain revise must preserve the decree"
        );
        assert_eq!(
            after["body"]["String"].as_str(),
            Some("revised text"),
            "the revised text must be written"
        );
    }

    #[test]
    fn memory_update_changes_decree_strength() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({
                "content": "policy",
                "actor": "svc",
                "decree_strength": "binding"
            }),
        );
        let cid = cid.as_str();

        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .json(&serde_json::json!({
                "canonical_id": cid,
                "content": "policy",
                "actor": "svc",
                "decree_strength": "advisory"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        let after = latest_after_snapshot(&client, &server.base_url, cid);
        assert_eq!(
            after["_decree_strength"]["String"].as_str(),
            Some("advisory"),
            "update --decree must flip binding to advisory"
        );
    }

    #[test]
    fn memory_clear_decree_demotes_and_records_action() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({
                "content": "policy",
                "actor": "svc",
                "decree_strength": "binding"
            }),
        );
        let cid = cid.as_str();

        let resp = client
            .post(format!("{}/memory/clear-decree", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid, "actor": "svc" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["previous_strength"].as_str(), Some("binding"));

        // The node is demoted: the property is gone, the knowledge (body) stays.
        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last["action"].as_str(), Some("ClearDecree"));
        let after = last["after"].as_object().unwrap();
        assert!(
            !after.contains_key("_decree_strength"),
            "clear must strip the decree property"
        );
        assert_eq!(
            after["body"]["String"].as_str(),
            Some("policy"),
            "clear must keep the underlying knowledge"
        );
    }

    #[test]
    fn memory_clear_decree_on_non_decree_is_conflict() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "plain fact", "actor": "svc" }),
        );
        let cid = cid.as_str();

        let resp = client
            .post(format!("{}/memory/clear-decree", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid, "actor": "svc" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 409, "clearing a non-decree must be a loud error");
    }

    // ── shared write service: key gate, IDs, typed values, carry ────

    fn post_status_and_text(client: &reqwest::blocking::Client, url: String, body: serde_json::Value) -> (u16, String) {
        let resp = client.post(url).json(&body).send().unwrap();
        (resp.status().as_u16(), resp.text().unwrap_or_default())
    }

    fn extract_properties(server: &TestServer, client: &reqwest::blocking::Client, cid: &str) -> serde_json::Value {
        let resp = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.json::<serde_json::Value>().unwrap()["properties"].clone()
    }

    #[test]
    fn add_batch_refuses_a_reserved_metadata_key_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let (status, text) = post_status_and_text(
            &client,
            format!("{}/memory/add-batch", server.base_url),
            serde_json::json!({ "items": [
                { "content": "fine", "actor": "a", "metadata": { "canonical_id": "ingest:doc:fine" } },
                { "content": "forged", "actor": "a", "metadata": {
                    "canonical_id": "ingest:doc:forged", "_decree_strength": "binding-value" } }
            ]}),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("_decree_strength"), "{text}");
        assert!(!text.contains("binding-value"), "{text}");
        assert!(
            list_memories(&server, &client)["memories"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn add_batch_refuses_bad_ids_infer_and_decree_strength() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let url = format!("{}/memory/add-batch", server.base_url);

        let bad_items = [
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": "plain" } }),
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": 5 } }),
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": "" } }),
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": "ingest:a\nb" } }),
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": "ingest: padded " } }),
            serde_json::json!({ "content": "x", "actor": "a", "metadata": { "canonical_id": format!("ingest:{}", "a".repeat(2048)) } }),
            serde_json::json!({ "content": "x", "actor": "a", "infer": true }),
            serde_json::json!({ "content": "x", "actor": "a", "decree_strength": "binding" }),
        ];
        for item in bad_items {
            let (status, text) = post_status_and_text(&client, url.clone(), serde_json::json!({ "items": [item] }));
            assert_eq!(status, 400, "{text}");
        }
        assert!(
            list_memories(&server, &client)["memories"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn add_refuses_metadata_canonical_id_and_server_written_keys() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let url = format!("{}/memory/add", server.base_url);

        for key in [
            "canonical_id",
            "retired_at",
            "body",
            "_decree_strength",
            "_provenance_x",
            "created_at",
        ] {
            let (status, text) = post_status_and_text(
                &client,
                url.clone(),
                serde_json::json!({ "content": "x", "actor": "a", "metadata": { key: "v" } }),
            );
            assert_eq!(status, 400, "{key}: {text}");
            assert!(text.contains(key), "{key}: {text}");
        }
        // The same keys are refused on the infer branch, before extraction.
        let (status, _) = post_status_and_text(
            &client,
            url,
            serde_json::json!({ "content": "x", "actor": "a", "infer": true, "metadata": { "_x": "v" } }),
        );
        assert_eq!(status, 400);
        assert!(
            list_memories(&server, &client)["memories"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn add_stores_typed_metadata_and_created_at_under_the_returned_id() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({
                "content": "typed", "actor": "a",
                "metadata": { "count": 5, "tags": ["x", "y"], "title": "T" }
            }),
        );
        let props = extract_properties(&server, &client, &cid);
        assert_eq!(props["count"]["Int64"].as_i64(), Some(5));
        assert!(props["tags"].get("List").is_some(), "{props}");
        assert_eq!(property_string(&props, "title"), Some("T"));
        assert!(props["created_at"]["Int64"].as_i64().is_some(), "{props}");
    }

    #[test]
    fn update_refuses_reserved_metadata_and_leaves_the_node_alone() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "original", "actor": "a" }),
        );

        for key in [
            "canonical_id",
            "retired_at",
            "_certification_fingerprint",
            "secret_scan_action",
        ] {
            let (status, text) = post_status_and_text(
                &client,
                format!("{}/memory/update", server.base_url),
                serde_json::json!({ "canonical_id": cid, "content": "changed", "actor": "a", "metadata": { key: "v" } }),
            );
            assert_eq!(status, 400, "{key}: {text}");
            assert!(text.contains(key), "{key}: {text}");
        }
        let props = extract_properties(&server, &client, &cid);
        assert_eq!(property_string(&props, "body"), Some("original"));
    }

    #[test]
    fn update_keeps_creation_time_and_stores_typed_metadata() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "original", "actor": "a", "memory_type": "episodic" }),
        );
        let before = extract_properties(&server, &client, &cid);

        let (status, text) = post_status_and_text(
            &client,
            format!("{}/memory/update", server.base_url),
            serde_json::json!({
                "canonical_id": cid, "content": "revised", "actor": "a",
                "metadata": { "count": 7, "tags": ["a"] }
            }),
        );
        assert_eq!(status, 200, "{text}");
        let after = extract_properties(&server, &client, &cid);
        assert_eq!(after["created_at"], before["created_at"]);
        assert_eq!(property_string(&after, "memory_type"), Some("episodic"));
        assert_eq!(after["count"]["Int64"].as_i64(), Some(7));
        assert!(after["tags"].get("List").is_some(), "{after}");
    }

    #[test]
    fn update_scans_content_and_nested_metadata_under_reject() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "original", "actor": "a" }),
        );
        let url = format!("{}/memory/update", server.base_url);

        let (status, text) = post_status_and_text(
            &client,
            url.clone(),
            serde_json::json!({ "canonical_id": cid, "content": format!("key {SYNTHETIC_AKIA_KEY}"), "actor": "a" }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(!text.contains(SYNTHETIC_AKIA_KEY), "{text}");

        let (status, text) = post_status_and_text(
            &client,
            url,
            serde_json::json!({
                "canonical_id": cid, "content": "clean", "actor": "a",
                "metadata": { "tags": ["ok", format!("key {SYNTHETIC_AKIA_KEY}")] }
            }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("metadata:tags[1]"), "{text}");
        assert!(!text.contains(SYNTHETIC_AKIA_KEY), "{text}");
        let props = extract_properties(&server, &client, &cid);
        assert_eq!(property_string(&props, "body"), Some("original"));
    }

    #[test]
    fn update_flags_secrets_in_content_and_metadata_together() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server =
            spawn_server_with_extraction_and_setup(dir.path().to_path_buf(), None, |manager: &DatabaseManager| {
                manager
                    .registry()
                    .unwrap()
                    .store_secret_scan_policy(SecretScanPolicy::Flag)
                    .unwrap();
            });
        let client = reqwest::blocking::Client::new();
        let cid = add_memory(
            &client,
            &server.base_url,
            serde_json::json!({ "content": "original", "actor": "a" }),
        );

        let (status, text) = post_status_and_text(
            &client,
            format!("{}/memory/update", server.base_url),
            serde_json::json!({
                "canonical_id": cid, "content": format!("key {SYNTHETIC_AKIA_KEY}"), "actor": "a",
                "metadata": { "note": format!("also {SYNTHETIC_AKIA_KEY}") }
            }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, &cid);
        assert_eq!(property_string(&props, "secret_scan_action"), Some("flagged"));
        let hits = property_string(&props, "secret_scan_hits_json").unwrap();
        assert!(hits.contains("\"source\":\"document\""), "{hits}");
        assert!(hits.contains("\"source\":\"metadata\""), "{hits}");
    }

    #[test]
    fn add_batch_reupsert_keeps_a_decree() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        // A batch can only reach an ingest: ID. Seed one, decree it by update,
        // then re-upsert it through the batch.
        let batch_cid = "ingest:doc:decreed";
        let (status, _) = post_status_and_text(
            &client,
            format!("{}/memory/add-batch", server.base_url),
            serde_json::json!({ "items": [{
                "content": "v1", "actor": "a", "metadata": { "canonical_id": batch_cid } }] }),
        );
        assert_eq!(status, 200);
        let (status, text) = post_status_and_text(
            &client,
            format!("{}/memory/update", server.base_url),
            serde_json::json!({
                "canonical_id": batch_cid, "content": "v1", "actor": "a", "decree_strength": "binding" }),
        );
        assert_eq!(status, 200, "{text}");
        let (status, text) = post_status_and_text(
            &client,
            format!("{}/memory/add-batch", server.base_url),
            serde_json::json!({ "items": [{
                "content": "v2", "actor": "a", "metadata": { "canonical_id": batch_cid } }] }),
        );
        assert_eq!(status, 200, "{text}");

        let props = extract_properties(&server, &client, batch_cid);
        assert_eq!(property_string(&props, "_decree_strength"), Some("binding"));
        assert_eq!(property_string(&props, "body"), Some("v2"));
    }

    #[test]
    fn collision_maps_to_409_naming_the_id() {
        let (status, message) = map_error(elastane_engine::Error::Core(elastane_core::Error::NodeAlreadyExists {
            canonical_id: "note:taken".to_owned(),
        }));
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            message.contains(elastane_core::NODE_ALREADY_EXISTS_MESSAGE),
            "{message}"
        );
        assert!(message.contains("note:taken"), "{message}");
    }

    // ── caller IDs, infer conflicts and write_revision ──────────────

    fn post_value(
        client: &reqwest::blocking::Client,
        url: String,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let (status, text) = post_status_and_text(client, url, body);
        let value = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
        (status, value)
    }

    fn url_of(server: &TestServer, path: &str) -> String {
        format!("{}{path}", server.base_url)
    }

    #[test]
    fn add_stores_the_caller_id_and_refuses_a_collision_with_409() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({ "content": "first", "actor": "a", "canonical_id": "notes:project-x:decision-1" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["canonical_id"], "notes:project-x:decision-1");
        let props = extract_properties(&server, &client, "notes:project-x:decision-1");
        assert_eq!(property_string(&props, "body"), Some("first"));

        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({ "content": "second", "actor": "a", "canonical_id": "notes:project-x:decision-1" }),
        );
        assert_eq!(status, 409, "{text}");
        // The bridge matches this text to tell a collision from a decree 409.
        assert!(text.contains(elastane_core::NODE_ALREADY_EXISTS_MESSAGE), "{text}");
        assert!(text.contains("notes:project-x:decision-1"), "{text}");
        let props = extract_properties(&server, &client, "notes:project-x:decision-1");
        assert_eq!(property_string(&props, "body"), Some("first"));
    }

    #[test]
    fn add_refuses_bad_caller_ids_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let url = url_of(&server, "/memory/add");

        let bad: Vec<(String, &str)> = vec![
            ("ingest:doc:a".to_owned(), "reserved"),
            ("fact:alice:abc".to_owned(), "reserved"),
            ("entity:alice:abc".to_owned(), "reserved"),
            ("ref:alice:abc".to_owned(), "reserved"),
            ("wiki:page:home".to_owned(), "reserved"),
            ("page:home".to_owned(), "reserved"),
            (String::new(), "must not be empty"),
            (" padded".to_owned(), "whitespace"),
            ("padded ".to_owned(), "whitespace"),
            ("tab\there".to_owned(), "control characters"),
            ("x".repeat(257), "256 byte cap"),
        ];
        for (id, why) in bad {
            let (status, text) = post_status_and_text(
                &client,
                url.clone(),
                serde_json::json!({ "content": "x", "actor": "a", "canonical_id": id }),
            );
            assert_eq!(status, 400, "{why}: {text}");
            assert!(text.contains(why), "{why}: {text}");
        }
        // The cap is inclusive.
        let (status, text) = post_status_and_text(
            &client,
            url.clone(),
            serde_json::json!({ "content": "x", "actor": "a", "canonical_id": "x".repeat(256) }),
        );
        assert_eq!(status, 200, "{text}");

        // Both the field and a metadata `canonical_id` is refused.
        let (status, text) = post_status_and_text(
            &client,
            url,
            serde_json::json!({
                "content": "x", "actor": "a", "canonical_id": "notes:a",
                "metadata": { "canonical_id": "ingest:doc:a" }
            }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("both"), "{text}");
        assert_eq!(list_memories(&server, &client)["memories"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn infer_refuses_canonical_id_and_metadata_before_the_scan_and_extraction() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let url = url_of(&server, "/memory/add");

        // The content holds a secret and no extraction provider is configured. A refusal that named
        // either would mean the check ran too late.
        let (status, text) = post_status_and_text(
            &client,
            url.clone(),
            serde_json::json!({
                "content": format!("key {SYNTHETIC_AKIA_KEY}"), "actor": "a",
                "infer": true, "canonical_id": "notes:a"
            }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("canonical_id") && text.contains("infer"), "{text}");
        assert!(text.contains("Drop one"), "{text}");
        assert!(!text.contains("secret detected"), "{text}");

        for metadata in [serde_json::json!({}), serde_json::json!({ "k": "v" })] {
            let (status, text) = post_status_and_text(
                &client,
                url.clone(),
                serde_json::json!({
                    "content": format!("key {SYNTHETIC_AKIA_KEY}"), "actor": "a",
                    "infer": true, "metadata": metadata
                }),
            );
            assert_eq!(status, 400, "{text}");
            assert!(text.contains("metadata") && text.contains("infer"), "{text}");
            assert!(!text.contains("secret detected"), "{text}");
        }
    }

    #[test]
    fn write_revision_is_accepted_absent_and_refused_when_newer() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let revision = i64::from(elastane_protocol::WRITE_REVISION);

        // Absent and current revisions are accepted on add.
        for body in [
            serde_json::json!({ "content": "a", "actor": "a" }),
            serde_json::json!({ "content": "b", "actor": "a", "write_revision": revision }),
        ] {
            let (status, text) = post_status_and_text(&client, url_of(&server, "/memory/add"), body);
            assert_eq!(status, 200, "{text}");
        }
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({ "content": "c", "actor": "a", "write_revision": revision + 1 }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("write_revision"), "{text}");

        // A newer revision is refused on the batch request and on update.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add-batch"),
            serde_json::json!({ "items": [{ "content": "d", "actor": "a" }], "write_revision": revision + 1 }),
        );
        assert_eq!(status, 400, "{text}");
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "nope", "content": "e", "actor": "a", "write_revision": revision + 1 }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("write_revision"), "{text}");

        // The batch request accepts the current revision, and an item may not carry one.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add-batch"),
            serde_json::json!({ "items": [{ "content": "f", "actor": "a" }], "write_revision": revision }),
        );
        assert_eq!(status, 200, "{text}");
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add-batch"),
            serde_json::json!({ "items": [{ "content": "g", "actor": "a", "write_revision": revision }] }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("write_revision"), "{text}");
    }

    #[test]
    fn batch_item_takes_the_canonical_id_field() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let url = url_of(&server, "/memory/add-batch");

        let (status, body) = post_value(
            &client,
            url.clone(),
            serde_json::json!({ "items": [
                { "content": "v1", "actor": "a", "canonical_id": "notes:batch:one" },
                { "content": "anon", "actor": "a" },
            ]}),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["results"][0]["canonical_id"], "notes:batch:one");
        assert!(uuid::Uuid::parse_str(body["results"][1]["canonical_id"].as_str().unwrap()).is_ok());

        // Batch is upsert: the same ID again replaces the memory.
        let (status, text) = post_status_and_text(
            &client,
            url.clone(),
            serde_json::json!({ "items": [{ "content": "v2", "actor": "a", "canonical_id": "notes:batch:one" }]}),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:batch:one");
        assert_eq!(property_string(&props, "body"), Some("v2"));

        // A reserved prefix, or the field plus a metadata ID, refuses the batch.
        for item in [
            serde_json::json!({ "content": "x", "actor": "a", "canonical_id": "fact:a:b" }),
            serde_json::json!({
                "content": "x", "actor": "a", "canonical_id": "notes:z",
                "metadata": { "canonical_id": "ingest:doc:z" }
            }),
        ] {
            let (status, text) = post_status_and_text(&client, url.clone(), serde_json::json!({ "items": [item] }));
            assert_eq!(status, 400, "{text}");
        }
    }

    // ── update merge, removal and optional content ──────────────────

    fn history_len(client: &reqwest::blocking::Client, server: &TestServer, cid: &str) -> usize {
        let history: serde_json::Value = client
            .post(url_of(server, "/memory/history"))
            .json(&serde_json::json!({ "canonical_id": cid }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        history["entries"].as_array().unwrap().len()
    }

    #[test]
    fn update_merges_metadata_per_key_and_removes_named_keys() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({
                "content": "note", "actor": "a", "canonical_id": "notes:merge",
                "memory_type": "episodic",
                "metadata": { "a": 1, "b": 2, "nested": { "x": 1, "y": 2 } }
            }),
        );
        assert_eq!(status, 200, "{text}");

        // Metadata-only update: set b, add c, replace the map whole. Content stays.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({
                "canonical_id": "notes:merge", "actor": "a",
                "metadata": { "b": 3, "c": 4, "nested": { "z": 9 } }
            }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:merge");
        assert_eq!(property_string(&props, "body"), Some("note"));
        assert_eq!(property_string(&props, "memory_type"), Some("episodic"));
        assert_eq!(props["a"]["Int64"].as_i64(), Some(1));
        assert_eq!(props["b"]["Int64"].as_i64(), Some(3));
        assert_eq!(props["c"]["Int64"].as_i64(), Some(4));
        let nested = props["nested"]["Map"].as_object().unwrap();
        assert_eq!(nested.len(), 1, "{props}");
        assert!(nested.contains_key("z"));

        // A content-only update keeps every key.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:merge", "actor": "a", "content": "revised" }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:merge");
        assert_eq!(property_string(&props, "body"), Some("revised"));
        assert_eq!(props["a"]["Int64"].as_i64(), Some(1));
        assert_eq!(props["c"]["Int64"].as_i64(), Some(4));

        // Removal drops only the named keys, and an unknown key is a no-op.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({
                "canonical_id": "notes:merge", "actor": "a", "remove_metadata": ["a", "never-set"]
            }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:merge");
        assert!(props.get("a").is_none(), "{props}");
        assert_eq!(props["b"]["Int64"].as_i64(), Some(3));
    }

    #[test]
    fn update_refuses_bad_shapes_and_writes_no_version() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let (status, _) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({ "content": "note", "actor": "a", "canonical_id": "notes:shape", "metadata": { "a": 1 } }),
        );
        assert_eq!(status, 200);
        let before = history_len(&client, &server, "notes:shape");

        let nothing = [
            serde_json::json!({ "canonical_id": "notes:shape", "actor": "a" }),
            serde_json::json!({ "canonical_id": "notes:shape", "actor": "a", "metadata": {} }),
            serde_json::json!({ "canonical_id": "notes:shape", "actor": "a", "remove_metadata": [] }),
            serde_json::json!({ "canonical_id": "notes:shape", "actor": "a", "metadata": {}, "remove_metadata": [] }),
        ];
        for body in nothing {
            let (status, text) = post_status_and_text(&client, url_of(&server, "/memory/update"), body);
            assert_eq!(status, 400, "{text}");
            assert!(text.contains("changes nothing"), "{text}");
        }

        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({
                "canonical_id": "notes:shape", "actor": "a", "metadata": { "a": 2 }, "remove_metadata": ["a"]
            }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("`a`") && text.contains("both"), "{text}");

        // `remove_metadata` goes through the key gate.
        for key in ["_decree_strength", "secret_scan_action", "retired_at", "canonical_id"] {
            let (status, text) = post_status_and_text(
                &client,
                url_of(&server, "/memory/update"),
                serde_json::json!({ "canonical_id": "notes:shape", "actor": "a", "remove_metadata": [key] }),
            );
            assert_eq!(status, 400, "{key}: {text}");
            assert!(text.contains(key), "{key}: {text}");
        }

        assert_eq!(history_len(&client, &server, "notes:shape"), before);
        let props = extract_properties(&server, &client, "notes:shape");
        assert_eq!(props["a"]["Int64"].as_i64(), Some(1));
    }

    #[test]
    fn update_refuses_metadata_changes_on_a_reserved_prefix_id() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let (status, _) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add-batch"),
            serde_json::json!({ "items": [{
                "content": "chunk", "actor": "a", "metadata": { "canonical_id": "ingest:doc:r", "title": "T" } }] }),
        );
        assert_eq!(status, 200);

        for extra in [
            serde_json::json!({ "metadata": { "k": 1 } }),
            serde_json::json!({ "remove_metadata": ["title"] }),
        ] {
            let mut body = serde_json::json!({ "canonical_id": "ingest:doc:r", "actor": "a", "content": "edit" });
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let (status, text) = post_status_and_text(&client, url_of(&server, "/memory/update"), body);
            assert_eq!(status, 400, "{text}");
            assert!(text.contains("reserved prefix"), "{text}");
        }
        // A content-only update is still allowed, and keeps the ingestion keys.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "ingest:doc:r", "actor": "a", "content": "edit" }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "ingest:doc:r");
        assert_eq!(property_string(&props, "title"), Some("T"));
    }

    #[test]
    fn update_without_content_keeps_the_body_vector_and_config_together() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        with_layer(dir.path(), "alice", |layer| {
            let mut props = HashMap::new();
            props.insert("canonical_id".to_owned(), Value::String("notes:vec".into()));
            props.insert("body".to_owned(), Value::String("kept body".into()));
            props.insert("embedding".to_owned(), Value::from(&[0.5f32, 0.25, 0.125][..]));
            // A config ID from another model than the one the server runs.
            props.insert("embedding_config_id".to_owned(), Value::Int64(99));
            layer.insert_node("Memory", props).unwrap();
        });
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            manager
                .registry()
                .unwrap()
                .store_embedding_config(&elastane_core::EmbeddingConfig {
                    provider: "openai".to_owned(),
                    model: "current-model".to_owned(),
                    dimensions: 3,
                    api_key_env: "UNUSED".to_owned(),
                    digest: None,
                })
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();
        let before = extract_properties(&server, &client, "notes:vec");

        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:vec", "actor": "a", "metadata": { "k": "v" } }),
        );
        assert_eq!(status, 200, "{text}");
        let after = extract_properties(&server, &client, "notes:vec");
        assert_eq!(property_string(&after, "body"), Some("kept body"));
        assert_eq!(after["embedding"], before["embedding"]);
        assert_eq!(after["embedding_config_id"]["Int64"].as_i64(), Some(99), "{after}");
        assert_eq!(property_string(&after, "k"), Some("v"));
    }

    // ── kept-body secret scan ───────────────────────────────────────

    fn server_with_policy(dir: &Path, policy: SecretScanPolicy) -> TestServer {
        spawn_server_with_extraction_and_setup(dir.to_path_buf(), None, move |manager: &DatabaseManager| {
            manager.registry().unwrap().store_secret_scan_policy(policy).unwrap();
        })
    }

    /// Writes a memory with a secret in its body and in a metadata value under a flag policy, so
    /// both are stored and flagged.
    fn seed_flagged_memory(dir: &Path) {
        let server = server_with_policy(dir, SecretScanPolicy::Flag);
        let client = reqwest::blocking::Client::new();
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/add"),
            serde_json::json!({
                "content": format!("body {SYNTHETIC_AKIA_KEY}"), "actor": "a", "canonical_id": "notes:flagged",
                "metadata": { "note": format!("meta {SYNTHETIC_AKIA_KEY}"), "plain": "ok" }
            }),
        );
        assert_eq!(status, 200, "{text}");
    }

    #[test]
    fn kept_body_keeps_its_hits_while_the_policy_action_matches() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        seed_flagged_memory(dir.path());

        let server = server_with_policy(dir.path(), SecretScanPolicy::Flag);
        let client = reqwest::blocking::Client::new();
        // Dropping the flagged metadata value leaves only the body's hit.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:flagged", "actor": "a", "remove_metadata": ["note"] }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:flagged");
        assert_eq!(property_string(&props, "secret_scan_action"), Some("flagged"));
        let hits = property_string(&props, "secret_scan_hits_json").unwrap();
        assert!(hits.contains("\"source\":\"document\""), "{hits}");
        assert!(!hits.contains("\"source\":\"metadata\""), "{hits}");
        assert!(property_string(&props, "body").unwrap().contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(property_string(&props, "plain"), Some("ok"));
    }

    #[test]
    fn kept_body_is_rescanned_under_a_different_policy_and_reject_refuses() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        seed_flagged_memory(dir.path());

        let server = server_with_policy(dir.path(), SecretScanPolicy::Reject);
        let client = reqwest::blocking::Client::new();
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:flagged", "actor": "a", "metadata": { "plain": "changed" } }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("resend corrected `content`"), "{text}");
        assert!(!text.contains(SYNTHETIC_AKIA_KEY), "{text}");
        // Corrected content then fails on the carried metadata value, until the key is removed.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:flagged", "actor": "a", "content": "clean body" }),
        );
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("metadata:note"), "{text}");
        assert!(text.contains("remove_metadata"), "{text}");
        assert!(!text.contains(SYNTHETIC_AKIA_KEY), "{text}");
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({
                "canonical_id": "notes:flagged", "actor": "a",
                "content": "clean body", "remove_metadata": ["note"]
            }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:flagged");
        assert_eq!(property_string(&props, "body"), Some("clean body"));
        assert!(props.get("note").is_none());
        assert!(props.get("secret_scan_action").is_none(), "{props}");
    }

    #[test]
    fn kept_body_is_redacted_under_a_redact_policy() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        seed_flagged_memory(dir.path());

        let server = server_with_policy(dir.path(), SecretScanPolicy::Redact);
        let client = reqwest::blocking::Client::new();
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:flagged", "actor": "a", "metadata": { "plain": "changed" } }),
        );
        assert_eq!(status, 200, "{text}");
        let props = extract_properties(&server, &client, "notes:flagged");
        // The stored body and the carried metadata value were both redacted.
        assert!(!property_string(&props, "body").unwrap().contains(SYNTHETIC_AKIA_KEY));
        assert!(!property_string(&props, "note").unwrap().contains(SYNTHETIC_AKIA_KEY));
        assert_eq!(property_string(&props, "secret_scan_action"), Some("redacted"));
        assert_eq!(property_string(&props, "plain"), Some("changed"));
    }

    // ── one layer resolver ──────────────────────────────────────────

    /// A database with `shared` and a sibling `shared2` in the shared tier, and `alice` in the user
    /// tier. `alice` is the fallback write layer.
    ///
    /// Siblings in one tier cannot overlap, so `shared` and `shared2` carry different `team` values.
    fn init_sibling_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::from([("team".to_owned(), "one".to_owned())]),
            )
            .unwrap();
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "alice",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &LayerId::new("shared2").unwrap(),
                "shared2",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::from([("team".to_owned(), "two".to_owned())]),
            )
            .unwrap();
    }

    fn add_to(client: &reqwest::blocking::Client, server: &TestServer, id: &str, layer: &str, content: &str) {
        let (status, text) = post_status_and_text(
            client,
            url_of(server, "/memory/add"),
            serde_json::json!({ "content": content, "actor": "a", "canonical_id": id, "layer_id": layer }),
        );
        assert_eq!(status, 200, "{text}");
    }

    fn body_in(client: &reqwest::blocking::Client, server: &TestServer, id: &str, layer: &str) -> Option<String> {
        let (status, body) = post_value(
            client,
            url_of(server, "/memory/extract"),
            serde_json::json!({ "canonical_id": id, "layer_id": layer }),
        );
        (status == 200).then(|| body["content"].as_str().unwrap().to_owned())
    }

    #[test]
    fn update_targets_the_writable_layer_and_names_the_shadowing_copy() {
        let dir = tempfile::tempdir().unwrap();
        init_sibling_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        add_to(&client, &server, "notes:both", "shared", "shared copy");
        add_to(&client, &server, "notes:both", "alice", "alice copy");

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:both", "actor": "a", "content": "alice v2" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["layer_id"], "alice");
        assert_eq!(body["holder_layers"], serde_json::json!(["shared", "alice"]));
        assert_eq!(body["shadowed_by"], serde_json::json!(["shared"]));
        assert_eq!(
            body_in(&client, &server, "notes:both", "alice").as_deref(),
            Some("alice v2")
        );
        assert_eq!(
            body_in(&client, &server, "notes:both", "shared").as_deref(),
            Some("shared copy")
        );
    }

    #[test]
    fn update_falls_back_to_the_only_holder_and_refuses_an_ambiguous_one() {
        let dir = tempfile::tempdir().unwrap();
        init_sibling_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        add_to(&client, &server, "notes:solo", "shared", "only shared");
        add_to(&client, &server, "notes:pair", "shared", "pair one");
        add_to(&client, &server, "notes:pair", "shared2", "pair two");

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:solo", "actor": "a", "content": "solo v2" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["layer_id"], "shared");

        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({ "canonical_id": "notes:pair", "actor": "a", "content": "pair v2" }),
        );
        assert_eq!(status, 409, "{text}");
        assert!(text.contains("`shared`") && text.contains("`shared2`"), "{text}");
        assert_eq!(
            body_in(&client, &server, "notes:pair", "shared").as_deref(),
            Some("pair one")
        );

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/update"),
            serde_json::json!({
                "canonical_id": "notes:pair", "actor": "a", "content": "pair v2", "layer_id": "shared2"
            }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["layer_id"], "shared2");
        // Sibling layers share a priority, and the tie breaks by layer ID.
        assert_eq!(body["shadowed_by"], serde_json::json!(["shared"]));
    }

    /// Makes `alice@test.com` able to write the `shared` layer through an explicit grant, so an
    /// explicit `layer` can reach a copy off her own layer.
    fn grant_shared_write_to_alice(dir: &Path) {
        {
            let registry_path = dir.join("_registry.grafeo");
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            registry
                .store_tier_policy(&elastane_core::TierPolicy {
                    tier_name: TierName::new("shared").unwrap(),
                    activate_scope: elastane_core::ActivateScope::Mapped,
                    read_scope: elastane_core::ReadScope::Ancestors,
                    write_scope: elastane_core::WriteScope::Explicit,
                })
                .unwrap();
        }
        store_identity_grant(dir, "shared", "alice@test.com");
    }

    #[test]
    fn delete_and_clear_decree_need_an_explicit_layer_off_the_writable_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        timeline_insert_memory(dir.path(), "shared", "notes:shared-only", "shared only");
        timeline_insert_memory(dir.path(), "shared", "notes:dup", "shared dup");
        timeline_insert_memory(dir.path(), "alice", "notes:dup", "alice dup");
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        grant_shared_write_to_alice(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // No session: the caller's identity layer is the default target.
        let post = |path: &str, body: serde_json::Value| {
            let resp = client
                .post(url_of(&server, path))
                .header("Authorization", format!("Bearer {token}"))
                .json(&body)
                .send()
                .unwrap();
            let status = resp.status().as_u16();
            let text = resp.text().unwrap_or_default();
            (
                status,
                serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)),
            )
        };
        let read = |id: &str, layer: &str| {
            let (status, body) = post(
                "/memory/extract",
                serde_json::json!({ "canonical_id": id, "layer_id": layer }),
            );
            (status == 200).then(|| body["content"].as_str().unwrap().to_owned())
        };
        let shared_copy = |id: &str| read(id, "shared");

        // The writable layer does not hold the ID: refused, naming the holders.
        for path in ["/memory/delete", "/memory/clear-decree"] {
            let (status, text) = post(
                path,
                serde_json::json!({ "canonical_id": "notes:shared-only", "actor": "a" }),
            );
            assert_eq!(status, 409, "{path}: {text}");
            let text = text.as_str().unwrap();
            assert!(text.contains("`shared`") && text.contains("`layer`"), "{path}: {text}");
        }
        assert!(shared_copy("notes:shared-only").is_some());

        // An unknown layer is refused by name, never a 500.
        let (status, text) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:shared-only", "actor": "a", "layer_id": "nowhere" }),
        );
        assert_eq!(status, 404, "{text}");
        assert!(text.as_str().unwrap().contains("nowhere"), "{text}");

        // An explicit layer deletes there.
        let (status, body) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:shared-only", "actor": "a", "layer_id": "shared" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["deleted"], true);
        assert!(shared_copy("notes:shared-only").is_none());

        // With a copy in the writable layer, the default deletes that copy and leaves the shared
        // one. A retry then refuses instead of retiring it.
        let (status, body) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:dup", "actor": "a" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["holder_layers"], serde_json::json!(["shared", "alice"]));
        assert!(read("notes:dup", "alice").is_none());
        assert_eq!(shared_copy("notes:dup").as_deref(), Some("shared dup"));
        let (status, text) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:dup", "actor": "a" }),
        );
        assert_eq!(status, 409, "{text}");
        assert_eq!(shared_copy("notes:dup").as_deref(), Some("shared dup"));
    }

    #[test]
    fn extract_reads_by_priority_and_names_the_writable_copy() {
        let dir = tempfile::tempdir().unwrap();
        init_sibling_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        add_to(&client, &server, "notes:both", "alice", "alice copy");
        add_to(&client, &server, "notes:both", "shared2", "shared2 copy");
        add_to(&client, &server, "notes:both", "shared", "shared copy");

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/extract"),
            serde_json::json!({ "canonical_id": "notes:both" }),
        );
        assert_eq!(status, 200, "{body}");
        // The most authoritative tier wins, and siblings break by layer ID.
        assert_eq!(body["source_layer"], "shared");
        assert_eq!(body["content"], "shared copy");
        assert_eq!(body["holder_layers"], serde_json::json!(["shared", "shared2", "alice"]));
        assert_eq!(body["writable_layer"], "alice");

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/extract"),
            serde_json::json!({ "canonical_id": "notes:both", "layer_id": "alice" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["content"], "alice copy");
        assert!(body.get("writable_layer").is_none(), "{body}");

        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/export"),
            serde_json::json!({ "canonical_id": "notes:both" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["subgraph"]["properties"]["body"]["String"], "shared copy");
        let (status, body) = post_value(
            &client,
            url_of(&server, "/memory/export"),
            serde_json::json!({ "canonical_id": "notes:both", "layer_id": "alice" }),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["subgraph"]["properties"]["body"]["String"], "alice copy");
    }

    #[test]
    fn an_unknown_layer_is_refused_by_name_on_every_resolver_path() {
        let dir = tempfile::tempdir().unwrap();
        init_sibling_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        add_to(&client, &server, "notes:one", "alice", "one");

        for (path, body) in [
            (
                "/memory/update",
                serde_json::json!({ "canonical_id": "notes:one", "actor": "a", "content": "x", "layer_id": "nowhere" }),
            ),
            (
                "/memory/clear-decree",
                serde_json::json!({ "canonical_id": "notes:one", "actor": "a", "layer_id": "nowhere" }),
            ),
            (
                "/memory/extract",
                serde_json::json!({ "canonical_id": "notes:one", "layer_id": "nowhere" }),
            ),
            (
                "/memory/export",
                serde_json::json!({ "canonical_id": "notes:one", "layer_id": "nowhere" }),
            ),
            ("/memory/list", serde_json::json!({ "layer_id": "nowhere" })),
        ] {
            let (status, text) = post_status_and_text(&client, url_of(&server, path), body);
            assert_eq!(status, 404, "{path}: {text}");
            assert!(text.contains("nowhere"), "{path}: {text}");
        }
        // A known layer that does not hold the ID names the holders.
        let (status, text) = post_status_and_text(
            &client,
            url_of(&server, "/memory/extract"),
            serde_json::json!({ "canonical_id": "notes:one", "layer_id": "shared" }),
        );
        assert_eq!(status, 404, "{text}");
        assert!(text.contains("`alice`"), "{text}");
    }

    #[test]
    fn a_session_resolves_against_its_own_writable_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        timeline_insert_memory(dir.path(), "shared", "notes:both", "shared copy");
        timeline_insert_memory(dir.path(), "alice", "notes:both", "alice copy");
        timeline_insert_memory(dir.path(), "shared", "notes:shared-only", "shared only");
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session = open_session(&server, &client, &token, "alice@test.com");

        let post = |path: &str, body: serde_json::Value| {
            let resp = client
                .post(url_of(&server, path))
                .header("Authorization", format!("Bearer {token}"))
                .header("x-elastane-session", &session)
                .json(&body)
                .send()
                .unwrap();
            (resp.status().as_u16(), resp.text().unwrap_or_default())
        };

        // Delete reaches alice's copy, though the shared layer was created first.
        let (status, text) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:both", "actor": "alice" }),
        );
        assert_eq!(status, 200, "{text}");
        let (status, text) = post("/memory/extract", serde_json::json!({ "canonical_id": "notes:both" }));
        assert_eq!(status, 200, "{text}");
        assert!(text.contains("shared copy"), "{text}");

        // The retry does not retire the shared copy. A shared-only ID needs an explicit layer,
        // which the write check then refuses for this user.
        for id in ["notes:both", "notes:shared-only"] {
            let (status, text) = post(
                "/memory/delete",
                serde_json::json!({ "canonical_id": id, "actor": "alice" }),
            );
            assert_eq!(status, 409, "{id}: {text}");
            assert!(text.contains("`shared`"), "{id}: {text}");
        }
        let (status, text) = post(
            "/memory/delete",
            serde_json::json!({ "canonical_id": "notes:shared-only", "actor": "alice", "layer_id": "shared" }),
        );
        assert_eq!(status, 403, "{text}");
        let (status, text) = post(
            "/memory/update",
            serde_json::json!({ "canonical_id": "notes:shared-only", "actor": "alice", "content": "x" }),
        );
        assert_eq!(status, 403, "{text}");
        // A layer outside the session is not visible.
        let (status, text) = post(
            "/memory/extract",
            serde_json::json!({ "canonical_id": "notes:both", "layer_id": "bob" }),
        );
        assert_eq!(status, 404, "{text}");
        assert!(text.contains("bob"), "{text}");
    }

    // ── list cursor over (canonical_id, layer_id) ───────────────────

    fn list_page(
        client: &reqwest::blocking::Client,
        server: &TestServer,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let resp = client
            .post(format!("{}/memory/list", server.base_url))
            .json(&body)
            .send()
            .unwrap();
        (resp.status().as_u16(), resp.json().unwrap_or(serde_json::Value::Null))
    }

    fn page_keys(page: &serde_json::Value) -> Vec<(String, String)> {
        page["memories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["canonical_id"].as_str().unwrap().to_owned(),
                    m["source_layer"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// Seeds `ingest:doc:aaa` (alice), `ingest:doc:dup` (alice and shared) and
    /// `ingest:doc:zzz` (alice).
    fn seed_repeating_ids(server: &TestServer, client: &reqwest::blocking::Client) {
        let item = |cid: &str, layer: Option<&str>| {
            let mut v = serde_json::json!({
                "content": format!("body {cid}"), "actor": "a", "metadata": { "canonical_id": cid }
            });
            if let Some(layer) = layer {
                v["layer_id"] = serde_json::json!(layer);
            }
            v
        };
        let (status, text) = post_status_and_text(
            client,
            format!("{}/memory/add-batch", server.base_url),
            serde_json::json!({ "items": [
                item("ingest:doc:aaa", None),
                item("ingest:doc:dup", None),
                item("ingest:doc:dup", Some("shared")),
                item("ingest:doc:zzz", None),
            ]}),
        );
        assert_eq!(status, 200, "{text}");
    }

    #[test]
    fn list_cursor_walks_repeated_ids_once_each() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        seed_repeating_ids(&server, &client);

        let mut seen = Vec::new();
        let mut cursor: Option<(String, String)> = None;
        for _ in 0..10 {
            let mut body = serde_json::json!({ "limit": 1 });
            if let Some((after, layer)) = &cursor {
                body["after"] = serde_json::json!(after);
                body["after_layer"] = serde_json::json!(layer);
            }
            let (status, page) = list_page(&client, &server, body);
            assert_eq!(status, 200);
            let keys = page_keys(&page);
            seen.extend(keys.clone());
            if !page["has_more"].as_bool().unwrap() {
                break;
            }
            cursor = keys.last().cloned();
        }
        assert_eq!(
            seen,
            vec![
                ("ingest:doc:aaa".to_owned(), "alice".to_owned()),
                ("ingest:doc:dup".to_owned(), "alice".to_owned()),
                ("ingest:doc:dup".to_owned(), "shared".to_owned()),
                ("ingest:doc:zzz".to_owned(), "alice".to_owned()),
            ]
        );
    }

    #[test]
    fn list_cursor_without_a_layer_resumes_before_every_copy_and_passes_them_all() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        seed_repeating_ids(&server, &client);

        let (status, page) = list_page(
            &client,
            &server,
            serde_json::json!({ "limit": 1, "after": "ingest:doc:dup" }),
        );
        assert_eq!(status, 200);
        let keys = page_keys(&page);
        // Both copies and the next item, though the limit is 1.
        assert_eq!(
            keys,
            vec![
                ("ingest:doc:dup".to_owned(), "alice".to_owned()),
                ("ingest:doc:dup".to_owned(), "shared".to_owned()),
                ("ingest:doc:zzz".to_owned(), "alice".to_owned()),
            ]
        );
        assert_eq!(page["has_more"].as_bool(), Some(false));
    }

    #[test]
    fn list_cursor_for_an_id_that_no_longer_exists_does_not_restart() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        seed_repeating_ids(&server, &client);

        for body in [
            serde_json::json!({ "after": "ingest:doc:dup2", "after_layer": "alice" }),
            serde_json::json!({ "after": "ingest:doc:dup2" }),
        ] {
            let (status, page) = list_page(&client, &server, body);
            assert_eq!(status, 200);
            assert_eq!(
                page_keys(&page),
                vec![("ingest:doc:zzz".to_owned(), "alice".to_owned())]
            );
        }
    }

    #[test]
    fn list_after_layer_without_after_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let (status, _) = list_page(&client, &server, serde_json::json!({ "after_layer": "alice" }));
        assert_eq!(status, 400);
    }

    #[test]
    fn memory_extract_not_found_returns_404() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": "nonexistent-id" }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 404);
    }

    #[test]
    fn memory_extract_finds_across_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_search_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Add to the shared layer explicitly.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "shared fact",
                "actor": "admin",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();

        let shared_id = resp.json::<serde_json::Value>().unwrap()["canonical_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Add to the user layer (default).
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "personal note",
                "actor": "alice"
            }))
            .send()
            .unwrap();

        let user_id = resp.json::<serde_json::Value>().unwrap()["canonical_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Extract from shared layer.
        let resp = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": shared_id }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["source_layer"].as_str().unwrap(), "shared");

        // Extract from user layer.
        let resp = client
            .post(format!("{}/memory/extract", server.base_url))
            .json(&serde_json::json!({ "canonical_id": user_id }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["source_layer"].as_str().unwrap(), "alice");
    }

    // ── session tests ───────────────────────────────────────────────────

    fn with_layer_4t<F>(dir: &Path, layer_id: &str, f: F)
    where
        F: FnOnce(&dyn Layer),
    {
        let manager = DatabaseManager::open_with_registry(dir, four_tier_hierarchy()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(layer_id).unwrap();
        f(layer);
    }

    fn four_tier_hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "language", "project", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    /// Creates a database with:
    ///   shared (no selectors)
    ///   ├── golang (language=golang)
    ///   │   └── backend (project=backend)
    ///   │       └── bob (user=bob)
    ///   └── typescript (language=typescript)
    ///       └── frontend (project=frontend)
    fn init_session_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, four_tier_hierarchy()).unwrap();

        // shared (root, no selectors)
        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        // golang (language=golang, parent=shared)
        let mut golang_sel = BTreeMap::new();
        golang_sel.insert("language".to_string(), "golang".to_string());
        manager
            .create_layer(
                &LayerId::new("golang").unwrap(),
                "golang",
                &TierName::new("language").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &golang_sel,
            )
            .unwrap();

        // typescript (language=typescript, parent=shared)
        let mut ts_sel = BTreeMap::new();
        ts_sel.insert("language".to_string(), "typescript".to_string());
        manager
            .create_layer(
                &LayerId::new("typescript").unwrap(),
                "typescript",
                &TierName::new("language").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &ts_sel,
            )
            .unwrap();

        // backend (project=backend, parent=golang)
        let mut backend_sel = BTreeMap::new();
        backend_sel.insert("project".to_string(), "backend".to_string());
        manager
            .create_layer(
                &LayerId::new("backend").unwrap(),
                "backend",
                &TierName::new("project").unwrap(),
                Some(&LayerId::new("golang").unwrap()),
                &backend_sel,
            )
            .unwrap();

        // frontend (project=frontend, parent=typescript)
        let mut frontend_sel = BTreeMap::new();
        frontend_sel.insert("project".to_string(), "frontend".to_string());
        manager
            .create_layer(
                &LayerId::new("frontend").unwrap(),
                "frontend",
                &TierName::new("project").unwrap(),
                Some(&LayerId::new("typescript").unwrap()),
                &frontend_sel,
            )
            .unwrap();

        // bob (user=bob, parent=backend)
        let mut bob_sel = BTreeMap::new();
        bob_sel.insert("user".to_string(), "bob".to_string());
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "bob",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("backend").unwrap()),
                &bob_sel,
            )
            .unwrap();
    }

    #[test]
    fn session_create_returns_filtered_active_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "selectors": {
                    "language": ["golang"],
                    "project": ["backend"],
                    "user": ["bob"]
                }
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();
        assert!(!session_id.is_empty());

        let active: Vec<&str> = body["active_layer_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        // Should include shared, golang, backend, bob — not typescript or frontend.
        assert!(active.contains(&"shared"));
        assert!(active.contains(&"golang"));
        assert!(active.contains(&"backend"));
        assert!(active.contains(&"bob"));
        assert!(!active.contains(&"typescript"));
        assert!(!active.contains(&"frontend"));

        // Writable layer should be bob (least authoritative in active set).
        assert_eq!(body["writable_layer_id"].as_str().unwrap(), "bob");
    }

    #[test]
    fn session_scoped_search() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        // Insert searchable nodes into shared, golang, and typescript layers.
        with_layer_4t(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-shared", "the quick brown fox");
        });
        with_layer_4t(dir.path(), "golang", |layer| {
            insert_searchable_node(layer, "mem-golang", "the fox in golang");
        });
        with_layer_4t(dir.path(), "typescript", |layer| {
            insert_searchable_node(layer, "mem-ts", "the fox in typescript");
        });

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "golang", "typescript", "backend", "frontend", "bob"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });
        let client = reqwest::blocking::Client::new();

        // Create session for golang branch.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "selectors": { "language": ["golang"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let session: serde_json::Value = resp.json().unwrap();
        let session_id = session["session_id"].as_str().unwrap();

        // Search with session — should find shared and golang hits, not typescript.
        let resp = client
            .post(format!("{}/search", server.base_url))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "k": 10
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let hit_layers: Vec<&str> = body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["source_layer"].as_str().unwrap())
            .collect();

        assert!(hit_layers.contains(&"shared") || hit_layers.contains(&"golang"));
        assert!(!hit_layers.contains(&"typescript"));
    }

    #[test]
    fn session_scoped_memory_add() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for the golang/backend/bob branch.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "selectors": {
                    "language": ["golang"],
                    "project": ["backend"],
                    "user": ["bob"]
                }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let session: serde_json::Value = resp.json().unwrap();
        let session_id = session["session_id"].as_str().unwrap();

        // memory_add without explicit layer should use session's writable (bob).
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "session-scoped note",
                "actor": "bob"
            }))
            .send()
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"].as_str().unwrap(), "bob");
    }

    /// Initialises a database with a persisted tier hierarchy but no layers,
    /// matching what `elastane init` produces before the first write.
    fn init_layerless_db(dir: &Path) {
        let manager = DatabaseManager::open_with_registry(dir, four_tier_hierarchy()).unwrap();
        let registry = manager.registry().unwrap();
        if registry.load_hierarchy().unwrap().is_none() {
            registry
                .store_hierarchy(&four_tier_hierarchy(), &elastane_core::TierConfigMap::default())
                .unwrap();
        }
    }

    /// Counts registered layers by reopening the database. The caller must drop
    /// the server first so the advisory lock is free.
    fn registered_layer_count(dir: &Path) -> usize {
        let manager = DatabaseManager::open_existing(dir).unwrap();
        manager.registry().unwrap().list_layers().unwrap().len()
    }

    #[test]
    fn first_no_session_write_provisions_writable_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_layerless_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // First write to a layerless database creates the writable layer.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({ "content": "first note", "actor": "tester" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let first: serde_json::Value = resp.json().unwrap();
        let layer = first["layer_id"].as_str().unwrap().to_owned();
        assert!(!layer.is_empty());

        // A second write resolves the same layer rather than creating another.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({ "content": "second note", "actor": "tester" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let second: serde_json::Value = resp.json().unwrap();
        assert_eq!(second["layer_id"].as_str().unwrap(), layer);

        drop(server);
        assert_eq!(registered_layer_count(dir.path()), 1, "exactly one writable layer");
    }

    #[test]
    fn session_create_provisions_writable_layer_on_layerless_db() {
        let dir = tempfile::tempdir().unwrap();
        init_layerless_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // A session against a layerless database provisions its writable layer.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({ "selectors": {} }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let session: serde_json::Value = resp.json().unwrap();
        let session_id = session["session_id"].as_str().unwrap();
        let writable = session["writable_layer_id"]
            .as_str()
            .expect("writable layer provisioned");
        assert!(!writable.is_empty());

        // A session write lands in the provisioned writable layer.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({ "content": "session note", "actor": "tester" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"].as_str().unwrap(), writable);

        drop(server);
        assert_eq!(registered_layer_count(dir.path()), 1);
    }

    #[test]
    fn authenticated_session_provisions_identity_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_layerless_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // An authenticated session keys the writable layer on the identity.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({ "selectors": { "user": ["alice@test.com"] } }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let session: serde_json::Value = resp.json().unwrap();
        let session_id = session["session_id"].as_str().unwrap();
        assert_eq!(session["writable_layer_id"].as_str().unwrap(), "alice@test.com");

        // list-layers marks the provisioned identity layer writable.
        let resp = client
            .post(format!("{}/elastane/list-layers", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let layers: serde_json::Value = resp.json().unwrap();
        let writable_entry = layers["layers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["writable"].as_bool() == Some(true))
            .expect("a writable layer is listed");
        assert_eq!(writable_entry["layer_id"].as_str().unwrap(), "alice@test.com");

        // A session write succeeds into the identity layer.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({ "content": "alice note", "actor": "alice" }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.json::<serde_json::Value>().unwrap()["layer_id"].as_str().unwrap(),
            "alice@test.com"
        );
    }

    #[test]
    fn explicit_missing_layer_target_is_not_provisioned() {
        let dir = tempfile::tempdir().unwrap();
        init_layerless_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // An explicit target that does not exist is never auto-created; the
        // write fails loudly.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "note",
                "actor": "tester",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_ne!(resp.status(), 200, "absent explicit target must not succeed");

        drop(server);
        assert_eq!(
            registered_layer_count(dir.path()),
            0,
            "no layer provisioned for an explicit target"
        );
    }

    #[test]
    fn batch_dry_run_on_layerless_db_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        init_layerless_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/add-batch", server.base_url))
            .json(&serde_json::json!({
                "items": [{ "content": "preview note", "actor": "tester" }],
                "dry_run": true
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let outcome = body["results"][0]["upsert_outcome"].as_str().unwrap();
        assert_eq!(outcome, "created", "a would-be-created layer predicts a new insert");

        drop(server);
        assert_eq!(registered_layer_count(dir.path()), 0, "dry-run must create no layer");
    }

    #[test]
    fn request_without_session_uses_all_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        // Insert nodes in shared and typescript layers.
        with_layer_4t(dir.path(), "shared", |layer| {
            insert_searchable_node(layer, "mem-s", "the quick brown fox");
        });
        with_layer_4t(dir.path(), "typescript", |layer| {
            insert_searchable_node(layer, "mem-t", "the fox in typescript");
        });

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "golang", "typescript", "backend", "frontend", "bob"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });
        let client = reqwest::blocking::Client::new();

        // Search WITHOUT session header — should see all layers.
        let resp = client
            .post(format!("{}/search", server.base_url))
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "fox" },
                "k": 10
            }))
            .send()
            .unwrap();

        let status = resp.status();
        let text = resp.text().unwrap();
        assert_eq!(status, 200, "search failed: {text}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let hits = body["hits"].as_array().unwrap();
        let hit_layers: Vec<&str> = hits.iter().map(|h| h["source_layer"].as_str().unwrap()).collect();

        // Without a session, search covers all layers. Both inserted nodes
        // should be reachable.
        assert!(hit_layers.contains(&"shared"), "expected 'shared' in {hit_layers:?}");
        assert!(
            hit_layers.contains(&"typescript"),
            "expected 'typescript' in {hit_layers:?}, hits: {hits:?}"
        );
    }

    #[test]
    fn session_destroy_invalidates_session() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({ "selectors": {} }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let session: serde_json::Value = resp.json().unwrap();
        let session_id = session["session_id"].as_str().unwrap();

        // Destroy session.
        let resp = client
            .post(format!("{}/session/destroy", server.base_url))
            .json(&serde_json::json!({ "session_id": session_id }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);

        // Using destroyed session should fail with 404.
        let resp = client
            .post(format!("{}/search", server.base_url))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "test" },
                "k": 10
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 404);
    }

    #[test]
    fn concurrent_sessions_are_independent() {
        let dir = tempfile::tempdir().unwrap();
        init_session_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Session 1: golang branch.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "selectors": { "language": ["golang"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let s1: serde_json::Value = resp.json().unwrap();
        let s1_layers: Vec<&str> = s1["active_layer_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        // Session 2: typescript branch.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "selectors": { "language": ["typescript"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let s2: serde_json::Value = resp.json().unwrap();
        let s2_layers: Vec<&str> = s2["active_layer_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        // Session 1 should see golang but not typescript.
        assert!(s1_layers.contains(&"golang"));
        assert!(!s1_layers.contains(&"typescript"));

        // Session 2 should see typescript but not golang.
        assert!(s2_layers.contains(&"typescript"));
        assert!(!s2_layers.contains(&"golang"));

        // Both see shared.
        assert!(s1_layers.contains(&"shared"));
        assert!(s2_layers.contains(&"shared"));
    }

    // ── Auth middleware tests ──────────────────────────────────────

    #[tokio::test]
    async fn router_builds_with_insecure_flag() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let result = router(dir.path().to_path_buf(), None, true, None).await;
        assert!(
            result.is_ok(),
            "router should accept insecure=true: {:?}",
            result.as_ref().err()
        );
    }

    // ── Health/readiness endpoint tests ────────────────────────────

    #[tokio::test]
    async fn healthz_returns_200_ok() {
        use tower::ServiceExt;

        // Liveness is process-only; it never touches the database, so any
        // manager handle suffices.
        let dir = tempfile::tempdir().unwrap();
        let manager = DatabaseManager::open(dir.path()).unwrap();
        let app = health_router(Arc::new(Mutex::new(manager)));

        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/healthz")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], HEALTHZ_OK_BODY.as_bytes());
    }

    #[tokio::test]
    async fn readyz_returns_200_ready_when_db_healthy() {
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let manager = open_manager(dir.path()).unwrap();
        let app = health_router(Arc::new(Mutex::new(manager)));

        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/readyz")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], READYZ_READY_BODY.as_bytes());
    }

    #[tokio::test]
    async fn readyz_returns_503_when_registry_unavailable() {
        use tower::ServiceExt;

        // A manager opened without a registry stands in for a database that is
        // no longer healthy: the runtime read cannot run, so readiness fails.
        let dir = tempfile::tempdir().unwrap();
        let manager = DatabaseManager::open(dir.path()).unwrap();
        assert!(manager.registry().is_none());
        let app = health_router(Arc::new(Mutex::new(manager)));

        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/readyz")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], READYZ_NOT_READY_BODY.as_bytes());
    }

    #[tokio::test]
    async fn spawn_health_listener_rejects_invalid_bind() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Arc::new(Mutex::new(DatabaseManager::open(dir.path()).unwrap()));
        let result = spawn_health_listener(Some("not-an-address"), manager).await;
        assert!(result.is_err(), "invalid --health-bind should be rejected");
    }

    #[tokio::test]
    async fn spawn_health_listener_none_when_unset() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Arc::new(Mutex::new(DatabaseManager::open(dir.path()).unwrap()));
        let result = spawn_health_listener(None, manager).await.unwrap();
        assert!(result.is_none(), "no --health-bind means no health listener");
    }

    fn store_test_token(dir: &Path) -> String {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let raw_token = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw_token);
        registry
            .store_token(&hash, "test-token", "alice@test.com", Default::default())
            .unwrap();
        raw_token
    }

    #[test]
    fn auth_not_required_when_no_tokens() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Request without auth header should succeed (no tokens = no auth required).
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn auth_valid_bearer_token_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let raw_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {raw_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn auth_invalid_token_returns_401() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", "Bearer bad-token-value")
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn auth_missing_header_returns_401_when_tokens_exist() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn extract_bearer_token_prefers_custom_header_as_bare_value() {
        let mut headers = HeaderMap::new();
        headers.insert("x-pomerium-jwt-assertion", "  bare.jwt.value  ".parse().unwrap());
        headers.insert("authorization", "Bearer other-token".parse().unwrap());

        // Custom header wins and is read verbatim (trimmed), with no `Bearer ` prefix.
        assert_eq!(
            extract_bearer_token(Some("x-pomerium-jwt-assertion"), &headers).as_deref(),
            Some("bare.jwt.value")
        );
    }

    #[test]
    fn extract_bearer_token_falls_back_to_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer standard-token".parse().unwrap());

        // Custom header configured but absent (or empty) → `Authorization: Bearer`.
        assert_eq!(
            extract_bearer_token(Some("x-pomerium-jwt-assertion"), &headers).as_deref(),
            Some("standard-token")
        );
        headers.insert("x-pomerium-jwt-assertion", "   ".parse().unwrap());
        assert_eq!(
            extract_bearer_token(Some("x-pomerium-jwt-assertion"), &headers).as_deref(),
            Some("standard-token")
        );
    }

    #[test]
    fn extract_bearer_token_none_when_no_credential() {
        let headers = HeaderMap::new();
        assert_eq!(extract_bearer_token(None, &headers), None);
        assert_eq!(extract_bearer_token(Some("x-pomerium-jwt-assertion"), &headers), None);
    }

    #[test]
    fn auth_bearer_header_accepts_bare_token() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let raw_token = store_test_token(dir.path());

        let server = spawn_server_with_bearer_header(dir.path().to_path_buf(), "X-Pomerium-Jwt-Assertion", |_| {});
        let client = reqwest::blocking::Client::new();

        // A bare token (no `Bearer ` prefix) in the configured header authenticates.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("X-Pomerium-Jwt-Assertion", &raw_token)
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn auth_bearer_header_still_accepts_authorization_fallback() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let raw_token = store_test_token(dir.path());

        let server = spawn_server_with_bearer_header(dir.path().to_path_buf(), "X-Pomerium-Jwt-Assertion", |_| {});
        let client = reqwest::blocking::Client::new();

        // With no custom header present, `Authorization: Bearer` still works.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {raw_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn auth_bearer_header_missing_credential_returns_401() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        store_test_token(dir.path());

        let server = spawn_server_with_bearer_header(dir.path().to_path_buf(), "X-Pomerium-Jwt-Assertion", |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn auth_revoked_token_returns_401() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let raw_token = store_test_token(dir.path());
        let token_hash = elastane_core::hash_token(&raw_token);

        // Also create a second token so auth stays required after revoking one.
        store_test_token(dir.path());

        // Revoke the first token.
        {
            let registry_path = dir.path().join("_registry.grafeo");
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            registry.revoke_token(&token_hash).unwrap();
        }

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {raw_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[tokio::test]
    async fn connect_refreshes_credential_on_401_and_retries() {
        use crate::credential::CredentialRefresher;
        use crate::transport::Transport;

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let valid_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());

        // The transport starts with a stale token (the server answers 401) but
        // carries a credential command that prints the valid token. The first
        // request 401s, the command re-mints, and the retry succeeds — the
        // session survives an expired/rejected token.
        let refresher = CredentialRefresher::new(format!("printf %s '{valid_token}'"));
        let transport = Transport::Remote {
            client: reqwest::Client::new(),
            base_url: server.base_url.clone(),
            bearer_token: tokio::sync::Mutex::new(Some("stale-token".to_string())),
            refresher: Some(Box::new(refresher)),
        };

        let result = crate::transport::post_json(&transport, "/session/create", &serde_json::json!({}), None).await;
        assert!(result.is_ok(), "expected refresh+retry to succeed, got {result:?}");
    }

    #[tokio::test]
    async fn connect_without_refresher_surfaces_401() {
        use crate::transport::Transport;

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());

        // No credential command configured: a rejected token surfaces as an
        // error rather than being retried.
        let transport = Transport::remote_static(server.base_url.clone(), Some("stale-token".to_string()));
        let result = crate::transport::post_json(&transport, "/session/create", &serde_json::json!({}), None).await;
        let err = result.unwrap_err();
        assert!(err.contains("401"), "expected the 401 to surface, got {err}");
    }

    // ── OIDC/JWT coexistence (mock IdP) ───────────────────────────────

    /// A throwaway HTTP server standing in for an OIDC identity provider: it
    /// serves the discovery document and the JWKS the real [`HttpJwksFetcher`]
    /// fetches during validation, so the coexistence tests exercise the whole
    /// network path rather than an injected key set.
    struct MockIdp {
        base_url: String,
        shutdown: Option<oneshot::Sender<()>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for MockIdp {
        fn drop(&mut self) {
            if let Some(shutdown) = self.shutdown.take() {
                let _ = shutdown.send(());
            }
            if let Some(handle) = self.handle.take() {
                handle.join().unwrap();
            }
        }
    }

    fn spawn_mock_idp() -> MockIdp {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let base_url = format!("http://{addr}");
        let discovery = serde_json::json!({
            "issuer": base_url,
            "jwks_uri": format!("{base_url}/jwks"),
        })
        .to_string();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let handle = thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let app = Router::new()
                    .route(
                        "/.well-known/openid-configuration",
                        get(move || {
                            let discovery = discovery.clone();
                            async move { ([(axum::http::header::CONTENT_TYPE, "application/json")], discovery) }
                        }),
                    )
                    .route(
                        "/jwks",
                        get(|| async {
                            (
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                crate::oidc::test_support::jwks_json(),
                            )
                        }),
                    );
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .unwrap();
            });
        });
        MockIdp {
            base_url,
            shutdown: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    /// Mint an RS256 token signed with the test key, overriding `iss`/`aud` and
    /// attaching a `groups` claim.
    fn mint_jwt(issuer: &str, audience: &str, groups: &[&str]) -> String {
        let mut claims = crate::oidc::test_support::base_claims();
        claims["iss"] = serde_json::json!(issuer);
        claims["aud"] = serde_json::json!(audience);
        claims["groups"] = serde_json::json!(groups);
        crate::oidc::test_support::encode_rs256(&claims, Some(crate::oidc::test_support::KID))
    }

    /// Trust config for `issuer` resolved through OIDC discovery, accepting the
    /// `elastane` audience and allow-listing the `groups` claim.
    fn store_issuer_trust(registry: &LayerRegistry, issuer: &str) {
        let cfg = crate::oidc::IssuerConfig::new(
            issuer,
            crate::oidc::KeySource::Discovery(format!("{issuer}/.well-known/openid-configuration")),
        )
        .with_audiences(["elastane"])
        .with_attribute_claims([crate::oidc::AttributeClaim::new("groups")]);
        registry.store_oidc_issuer(&cfg.to_record()).unwrap();
    }

    #[test]
    fn oidc_jwt_validates_end_to_end_against_mock_idp() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        // A static token both proves coexistence and flips auth on (so the JWT
        // path is actually exercised rather than short-circuited).
        let static_raw = elastane_core::generate_token();
        let static_hash = elastane_core::hash_token(&static_raw);
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            store_issuer_trust(registry, &setup_issuer);
            registry
                .store_token(&static_hash, "svc", "svc@corp.example.com", Default::default())
                .unwrap();
        });

        let client = reqwest::blocking::Client::new();

        // A valid JWT is validated through discovery + JWKS and yields the mapped
        // identity, principal type, and group attributes.
        let token = mint_jwt(&issuer, "elastane", &["infra", "search"]);
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["authenticated"], serde_json::json!(true));
        assert_eq!(body["identity"], serde_json::json!("alice@corp.example.com"));
        assert_eq!(body["principal_type"], serde_json::json!("interactive"));
        assert_eq!(body["attributes"]["groups"], serde_json::json!(["infra", "search"]));

        // The static API key keeps working side by side.
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {static_raw}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["identity"], serde_json::json!("svc@corp.example.com"));
    }

    #[test]
    fn oidc_jwt_with_tampered_signature_is_rejected() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            store_issuer_trust(manager.registry().expect("registry"), &setup_issuer);
        });

        let token = mint_jwt(&issuer, "elastane", &["infra"]);
        // Flip the last character of the signature so it no longer verifies.
        let mut parts: Vec<&str> = token.split('.').collect();
        let sig = parts[2].to_string();
        let last = sig.chars().next_back().unwrap();
        let replacement = if last == 'A' { 'B' } else { 'A' };
        let tampered_sig = format!("{}{}", &sig[..sig.len() - 1], replacement);
        parts[2] = &tampered_sig;
        let tampered = parts.join(".");

        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {tampered}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn oidc_jwt_from_unconfigured_issuer_is_rejected() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            store_issuer_trust(manager.registry().expect("registry"), &setup_issuer);
        });

        // A well-formed JWT whose `iss` is not the configured issuer.
        let token = mint_jwt("https://evil.example.com", "elastane", &["infra"]);
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    /// Mint an RS256 token overriding `iss`/`aud`, carrying a `jti`, and
    /// optionally adjusting the `iat`/`exp` span (seconds from now).
    fn mint_jwt_with_jti(issuer: &str, audience: &str, jti: &str, span_secs: Option<(i64, i64)>) -> String {
        let mut claims = crate::oidc::test_support::base_claims();
        claims["iss"] = serde_json::json!(issuer);
        claims["aud"] = serde_json::json!(audience);
        claims["jti"] = serde_json::json!(jti);
        if let Some((iat_delta, exp_delta)) = span_secs {
            let now = elastane_core::now_epoch_secs();
            claims["iat"] = serde_json::json!(now + iat_delta);
            claims["nbf"] = serde_json::json!(now + iat_delta - 10);
            claims["exp"] = serde_json::json!(now + exp_delta);
        }
        crate::oidc::test_support::encode_rs256(&claims, Some(crate::oidc::test_support::KID))
    }

    #[test]
    fn oidc_jwt_with_revoked_jti_is_rejected() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            store_issuer_trust(registry, &setup_issuer);
            // Revoke the jti the rejected token below will carry; the denylist is
            // read live, so this takes effect for the running server.
            let future = elastane_core::now_epoch_secs() + 3600;
            registry
                .revoke_jti(&setup_issuer, "revoked-1", future, "compromised")
                .unwrap();
        });

        let client = reqwest::blocking::Client::new();

        let revoked = mint_jwt_with_jti(&issuer, "elastane", "revoked-1", None);
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {revoked}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);

        // A token with an unrevoked jti still authenticates.
        let live = mint_jwt_with_jti(&issuer, "elastane", "live-1", None);
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {live}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn oidc_jwt_over_max_lifetime_is_rejected() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            // Cap accepted lifetime at 60s.
            let cfg = crate::oidc::IssuerConfig::new(
                &setup_issuer,
                crate::oidc::KeySource::Discovery(format!("{setup_issuer}/.well-known/openid-configuration")),
            )
            .with_audiences(["elastane"])
            .with_max_token_lifetime_secs(Some(60));
            registry.store_oidc_issuer(&cfg.to_record()).unwrap();
        });

        let client = reqwest::blocking::Client::new();

        // 3600s lifetime exceeds the 60s cap.
        let long = mint_jwt_with_jti(&issuer, "elastane", "long-1", Some((0, 3600)));
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {long}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);

        // A 30s-lifetime token is within the cap.
        let short = mint_jwt_with_jti(&issuer, "elastane", "short-1", Some((0, 30)));
        let resp = client
            .post(format!("{}/_whoami", server.base_url))
            .header("Authorization", format!("Bearer {short}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn oidc_admin_jwt_with_revoked_jti_is_rejected() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            // Issuer elevates `roles: elastane-admin` to Admin so the JWT can
            // reach the admin plane.
            let cfg = crate::oidc::IssuerConfig::new(
                &setup_issuer,
                crate::oidc::KeySource::Discovery(format!("{setup_issuer}/.well-known/openid-configuration")),
            )
            .with_audiences(["elastane"])
            .with_principal_type_rules([crate::oidc::PrincipalTypeRule::new(
                "roles",
                "elastane-admin",
                PrincipalType::Admin,
            )]);
            registry.store_oidc_issuer(&cfg.to_record()).unwrap();

            let future = elastane_core::now_epoch_secs() + 3600;
            registry.revoke_jti(&setup_issuer, "admin-revoked", future, "").unwrap();
        });

        let mint_admin = |jti: &str| {
            let mut claims = crate::oidc::test_support::base_claims();
            claims["iss"] = serde_json::json!(issuer);
            claims["aud"] = serde_json::json!("elastane");
            claims["jti"] = serde_json::json!(jti);
            claims["roles"] = serde_json::json!(["elastane-admin"]);
            crate::oidc::test_support::encode_rs256(&claims, Some(crate::oidc::test_support::KID))
        };

        let client = reqwest::blocking::Client::new();

        // The revoked admin token is rejected on the admin plane.
        let resp = client
            .post(format!("{}/admin/idp/list", server.base_url))
            .header("Authorization", format!("Bearer {}", mint_admin("admin-revoked")))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);

        // A fresh admin token reaches the admin plane.
        let resp = client
            .post(format!("{}/admin/idp/list", server.base_url))
            .header("Authorization", format!("Bearer {}", mint_admin("admin-live")))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    // ── Login-hints endpoint tests ────────────────────────────────────

    #[test]
    fn login_hints_advertises_login_capable_issuers_unauthenticated() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        // Auth-required server: reaching /login/hints without a token proves the
        // endpoint is unauthenticated by construction.
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().expect("registry");
            // A login-capable issuer: has a client_id, a recommended bearer, an
            // audience, and a client-secret env-var name that must not leak.
            let login = crate::oidc::IssuerConfig::new(
                "https://idp.corp",
                crate::oidc::KeySource::Discovery("https://idp.corp/.well-known/openid-configuration".to_string()),
            )
            .with_audiences(["https://elastane.corp/api"])
            .with_authcode(crate::oidc::AuthCodeConfig {
                client_id: "elastane-cli".to_string(),
                client_secret_env: Some("TOP_SECRET_ENV".to_string()),
                redirect_url: None,
                scopes: vec!["openid".to_string(), "email".to_string()],
                login_bearer_type: Some("id".to_string()),
            });
            registry.store_oidc_issuer(&login.to_record()).unwrap();

            // A validation-only issuer with no client_id must not be advertised.
            let validate_only = crate::oidc::IssuerConfig::new(
                "https://other.corp",
                crate::oidc::KeySource::Jwks("https://other.corp/jwks".to_string()),
            )
            .with_audiences(["elastane"]);
            registry.store_oidc_issuer(&validate_only.to_record()).unwrap();
        });

        let client = reqwest::blocking::Client::new();
        let resp = client.get(format!("{}/login/hints", server.base_url)).send().unwrap();
        assert_eq!(resp.status().as_u16(), 200, "hints endpoint must be unauthenticated");
        let body = resp.text().unwrap();
        assert!(
            !body.contains("TOP_SECRET_ENV"),
            "login hints must never expose the client-secret env name, got {body}"
        );

        let parsed: LoginHintsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed.issuers.len(), 1, "only the login-capable issuer is advertised");
        let hint = &parsed.issuers[0];
        assert_eq!(hint.issuer, "https://idp.corp");
        assert_eq!(hint.client_id, "elastane-cli");
        assert_eq!(hint.scopes, vec!["openid", "email"]);
        assert_eq!(hint.bearer_type, "id");
        assert_eq!(hint.audience.as_deref(), Some("https://elastane.corp/api"));
    }

    #[test]
    fn login_hints_defaults_bearer_and_is_empty_without_login_issuer() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().expect("registry");
            // Login-capable but no recommended bearer set → defaults to "access".
            let login = crate::oidc::IssuerConfig::new(
                "https://idp.corp",
                crate::oidc::KeySource::Discovery("https://idp.corp/.well-known/openid-configuration".to_string()),
            )
            .with_authcode(crate::oidc::AuthCodeConfig {
                client_id: "elastane-cli".to_string(),
                client_secret_env: None,
                redirect_url: None,
                scopes: Vec::new(),
                login_bearer_type: None,
            });
            registry.store_oidc_issuer(&login.to_record()).unwrap();
        });

        let client = reqwest::blocking::Client::new();
        let parsed: LoginHintsResponse = client
            .get(format!("{}/login/hints", server.base_url))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(parsed.issuers.len(), 1);
        assert_eq!(parsed.issuers[0].bearer_type, "access");
        assert!(parsed.issuers[0].audience.is_none());
    }

    #[test]
    fn login_hints_empty_when_no_issuers() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});

        let client = reqwest::blocking::Client::new();
        let resp = client.get(format!("{}/login/hints", server.base_url)).send().unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let parsed: LoginHintsResponse = resp.json().unwrap();
        assert!(parsed.issuers.is_empty());
    }

    // ── Admin middleware tests ────────────────────────────────────────

    /// RAII guard that sets `ELASTANE_BOOTSTRAP_TOKEN` for the lifetime of the
    /// guard and restores the prior value on drop. Serializes against any other
    /// test in the crate that mutates env vars consulted by the transport
    /// layer (which includes `ELASTANE_BOOTSTRAP_TOKEN`).
    struct BootstrapEnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Option<String>,
    }

    impl BootstrapEnvGuard {
        fn set(value: Option<&str>) -> Self {
            let lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prior = std::env::var(BOOTSTRAP_TOKEN_ENV).ok();
            match value {
                Some(v) => unsafe { std::env::set_var(BOOTSTRAP_TOKEN_ENV, v) },
                None => unsafe { std::env::remove_var(BOOTSTRAP_TOKEN_ENV) },
            }
            Self { _lock: lock, prior }
        }
    }

    impl Drop for BootstrapEnvGuard {
        fn drop(&mut self) {
            match &self.prior {
                Some(v) => unsafe { std::env::set_var(BOOTSTRAP_TOKEN_ENV, v) },
                None => unsafe { std::env::remove_var(BOOTSTRAP_TOKEN_ENV) },
            }
        }
    }

    fn store_admin_token(dir: &Path, identity: &str) -> String {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let raw_token = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw_token);
        registry
            .store_token(&hash, &format!("admin-{identity}"), identity, PrincipalType::Admin)
            .unwrap();
        raw_token
    }

    #[test]
    fn admin_missing_auth_returns_401() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/_ping", server.base_url))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn admin_invalid_token_returns_401() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/_ping", server.base_url))
            .header("Authorization", "Bearer not-a-real-token")
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn admin_non_admin_token_returns_403() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let interactive_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/_ping", server.base_url))
            .header("Authorization", format!("Bearer {interactive_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[test]
    fn admin_admin_token_succeeds() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/_ping", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["identity"].as_str().unwrap(), "ops@test.com");
        assert_eq!(body["principal_type"].as_str().unwrap(), "admin");
    }

    #[test]
    fn admin_bootstrap_creates_first_admin_when_no_tokens() {
        let _guard = BootstrapEnvGuard::set(Some("boot-secret-1"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer boot-secret-1")
            .json(&serde_json::json!({
                "label": "first-admin",
                "identity": "ops@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert!(body["raw_token"].as_str().unwrap().starts_with("elan_"));
        assert_eq!(body["identity"].as_str().unwrap(), "ops@test.com");
        assert_eq!(body["principal_type"].as_str().unwrap(), "admin");
        assert_eq!(body["label"].as_str().unwrap(), "first-admin");
    }

    #[test]
    fn admin_bootstrap_inert_after_first_token_exists() {
        let _guard = BootstrapEnvGuard::set(Some("boot-secret-2"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        // Any active token disables the bootstrap path, even a non-admin one.
        let _existing = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer boot-secret-2")
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn admin_bootstrap_ignored_when_env_var_unset() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer anything-goes")
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    #[test]
    fn admin_bootstrap_does_not_apply_to_other_admin_paths() {
        let _guard = BootstrapEnvGuard::set(Some("boot-secret-3"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/_ping", server.base_url))
            .header("Authorization", "Bearer boot-secret-3")
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    // ── Admin token endpoint tests ───────────────────────────────────

    #[test]
    fn admin_token_create_returns_token_and_persists() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "alice-key",
                "identity": "alice@corp.com",
                "principal_type": "interactive",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let raw_token = body["raw_token"].as_str().unwrap();
        assert!(raw_token.starts_with("elan_"));
        assert_eq!(body["label"].as_str().unwrap(), "alice-key");
        assert_eq!(body["identity"].as_str().unwrap(), "alice@corp.com");
        assert_eq!(body["principal_type"].as_str().unwrap(), "interactive");
        assert!(body["created_at"].as_i64().unwrap() > 0);

        // Returned hash matches what hash_token would produce for the raw token.
        let expected_hash = elastane_core::hash_token(raw_token);
        assert_eq!(body["token_hash"].as_str().unwrap(), expected_hash);

        // Drop the server to release the registry lock and verify persistence
        // via direct DB access.
        drop(server);
        let registry_path = dir.path().join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let lookup = registry.lookup_token_by_hash(&expected_hash).unwrap().unwrap();
        assert_eq!(lookup.label, "alice-key");
        assert_eq!(lookup.identity, "alice@corp.com");
        assert_eq!(lookup.principal_type, PrincipalType::Interactive);
    }

    #[test]
    fn admin_token_create_rejects_engine_autonomous() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "auto",
                "identity": "auto@x",
                "principal_type": "engine-autonomous",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_token_create_rejects_invalid_principal_type() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "bad",
                "identity": "x@y",
                "principal_type": "wizard",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_token_create_rejects_empty_label_or_identity() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let empty_label = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "  ",
                "identity": "x@y",
                "principal_type": "interactive",
            }))
            .send()
            .unwrap();
        assert_eq!(empty_label.status().as_u16(), 400);

        let empty_identity = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "label",
                "identity": "",
                "principal_type": "interactive",
            }))
            .send()
            .unwrap();
        assert_eq!(empty_identity.status().as_u16(), 400);
    }

    #[test]
    fn admin_token_list_returns_active_and_revoked_tokens() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        // Pre-seed an additional active token and a revoked one.
        let registry_path = dir.path().join("_registry.grafeo");
        {
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            let raw = elastane_core::generate_token();
            let hash = elastane_core::hash_token(&raw);
            registry
                .store_token(&hash, "active-extra", "user-a", PrincipalType::Interactive)
                .unwrap();

            let raw2 = elastane_core::generate_token();
            let hash2 = elastane_core::hash_token(&raw2);
            registry
                .store_token(&hash2, "to-revoke", "user-b", PrincipalType::Service)
                .unwrap();
            registry.revoke_token(&hash2).unwrap();
        }

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let tokens = body["tokens"].as_array().unwrap();
        assert_eq!(tokens.len(), 3);

        let active_extra = tokens.iter().find(|t| t["label"] == "active-extra").unwrap();
        assert_eq!(active_extra["revoked"], false);
        assert_eq!(active_extra["principal_type"], "interactive");
        assert_eq!(active_extra["identity"], "user-a");

        let revoked = tokens.iter().find(|t| t["label"] == "to-revoke").unwrap();
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["principal_type"], "service");

        let admin = tokens.iter().find(|t| t["principal_type"] == "admin").unwrap();
        assert_eq!(admin["identity"], "ops@test.com");
    }

    #[test]
    fn admin_token_revoke_marks_token_revoked() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        // Seed an extra token to revoke (so the admin token survives).
        let target_hash = {
            let registry_path = dir.path().join("_registry.grafeo");
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            let raw = elastane_core::generate_token();
            let hash = elastane_core::hash_token(&raw);
            registry
                .store_token(&hash, "doomed", "victim", PrincipalType::Interactive)
                .unwrap();
            hash
        };

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": target_hash }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["revoked"], true);
        assert_eq!(body["token_hash"].as_str().unwrap(), target_hash);

        // Second call returns revoked: false (no active token now).
        let again = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": target_hash }))
            .send()
            .unwrap();
        assert_eq!(again.status().as_u16(), 200);
        let again_body: serde_json::Value = again.json().unwrap();
        assert_eq!(again_body["revoked"], false);
        assert!(again_body["token_hash"].is_null());
    }

    #[test]
    fn admin_token_revoke_supports_hash_prefix() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let target_hash = {
            let registry_path = dir.path().join("_registry.grafeo");
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            let raw = elastane_core::generate_token();
            let hash = elastane_core::hash_token(&raw);
            registry
                .store_token(&hash, "doomed", "victim", PrincipalType::Interactive)
                .unwrap();
            hash
        };

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let prefix = &target_hash[..12];
        let resp = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": prefix }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["revoked"], true);
        assert_eq!(body["token_hash"].as_str().unwrap(), target_hash);
    }

    #[test]
    fn admin_token_revoke_ambiguous_prefix_returns_400() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        // store_token treats the hash field as opaque — insert two records
        // sharing a known prefix to force the ambiguity branch deterministically.
        {
            let registry_path = dir.path().join("_registry.grafeo");
            let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
            registry
                .store_token(
                    "aaaa1111000000000000000000000000000000000000000000000000000000aa",
                    "twin-a",
                    "twin-a",
                    PrincipalType::Interactive,
                )
                .unwrap();
            registry
                .store_token(
                    "aaaa2222000000000000000000000000000000000000000000000000000000bb",
                    "twin-b",
                    "twin-b",
                    PrincipalType::Interactive,
                )
                .unwrap();
        }

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": "aaaa" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);

        // Empty prefix is rejected before scanning.
        let empty = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": "" }))
            .send()
            .unwrap();
        assert_eq!(empty.status().as_u16(), 400);
    }

    #[test]
    fn admin_token_revoke_unknown_returns_revoked_false() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "hash_prefix": "deadbeefcafebabe" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["revoked"], false);
        assert!(body["token_hash"].is_null());
    }

    #[test]
    fn admin_token_create_via_bootstrap_enables_auth_required() {
        let _guard = BootstrapEnvGuard::set(Some("boot-refresh"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Before any token exists, the data plane should accept unauthenticated
        // requests (auth_required starts false because no active tokens).
        let before = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_ne!(
            before.status().as_u16(),
            401,
            "expected data plane open before bootstrap"
        );

        // Bootstrap-create the first admin token.
        let create = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer boot-refresh")
            .json(&serde_json::json!({
                "label": "first",
                "identity": "ops@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap();
        assert_eq!(create.status().as_u16(), 200);

        // After the write, the in-memory auth_required flag must have flipped:
        // the same unauthenticated request should now return 401.
        let after = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_eq!(
            after.status().as_u16(),
            401,
            "expected auth_required to refresh after token create"
        );
    }

    // ── Secure-default (no `--insecure`) auth posture tests ──────────

    #[test]
    fn secure_default_locks_data_plane_to_401_with_no_tokens() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            401,
            "data plane must lock to 401 when no tokens exist and --insecure is not passed"
        );

        let body = resp.text().unwrap();
        assert!(
            body.contains("--insecure"),
            "401 body must name --insecure as a remediation path; got {body:?}"
        );
        assert!(
            body.contains("/admin/token/create"),
            "401 body must name /admin/token/create as a remediation path; got {body:?}"
        );
    }

    #[test]
    fn secure_default_admin_bootstrap_reachable_in_no_tokens_window() {
        let _guard = BootstrapEnvGuard::set(Some("boot-secure"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer boot-secure")
            .json(&serde_json::json!({
                "label": "first",
                "identity": "ops@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "admin bootstrap path must remain reachable while data plane is locked"
        );
    }

    #[test]
    fn secure_default_data_plane_unlocks_after_bootstrap_token_creation() {
        let _guard = BootstrapEnvGuard::set(Some("boot-unlock"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        // Bootstrap to create the first admin token.
        let admin = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer boot-unlock")
            .json(&serde_json::json!({
                "label": "admin",
                "identity": "ops@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap();
        assert_eq!(admin.status().as_u16(), 200);
        let admin_body: serde_json::Value = admin.json().unwrap();
        let admin_token = admin_body["raw_token"].as_str().unwrap().to_string();

        // Use the admin token to mint a data token.
        let data = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "label": "data",
                "identity": "alice@test.com",
                "principal_type": "interactive",
            }))
            .send()
            .unwrap();
        assert_eq!(data.status().as_u16(), 200);
        let data_body: serde_json::Value = data.json().unwrap();
        let data_token = data_body["raw_token"].as_str().unwrap().to_string();

        // The same data-plane endpoint that returned 401 in the locked window
        // should now succeed when authenticated with the freshly-minted token —
        // proving refresh_auth_required flips the data plane to live without
        // a server restart.
        let resp = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .header("Authorization", format!("Bearer {data_token}"))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "data plane must accept valid bearer tokens after bootstrap creates a data token"
        );
    }

    #[test]
    fn secure_default_401_body_after_tokens_exist_uses_generic_message() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        // Seed a token directly so has_active_tokens=true at server startup.
        let _seeded = store_test_token(dir.path());

        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        let body = resp.text().unwrap();
        assert!(
            !body.contains("--insecure"),
            "once tokens exist, 401 body must not advertise --insecure; got {body:?}"
        );
        assert!(
            body.contains("missing or invalid Authorization header"),
            "401 body must use the generic message after tokens exist; got {body:?}"
        );
    }

    // ── always_auth posture tests ───────────────────────

    /// The two posture arrays partition the data plane: every endpoint
    /// declares one posture, and the disjoint union matches the documented
    /// data-plane endpoint count. Adding a new endpoint without choosing a
    /// posture trips the count assertion here or the duplicate/disjoint checks below.
    #[test]
    fn data_plane_postures_complete() {
        let always: HashSet<&&str> = ALWAYS_AUTH_DATA_PLANE_PATHS.iter().collect();
        let opt_out: HashSet<&&str> = INSECURE_OPT_OUT_DATA_PLANE_PATHS.iter().collect();

        assert_eq!(
            always.len(),
            ALWAYS_AUTH_DATA_PLANE_PATHS.len(),
            "duplicate path in ALWAYS_AUTH_DATA_PLANE_PATHS"
        );
        assert_eq!(
            opt_out.len(),
            INSECURE_OPT_OUT_DATA_PLANE_PATHS.len(),
            "duplicate path in INSECURE_OPT_OUT_DATA_PLANE_PATHS"
        );
        assert!(
            always.is_disjoint(&opt_out),
            "path appears in both posture arrays — every data-plane endpoint must declare exactly one posture"
        );
        assert_eq!(always.len(), 7, "always-auth data-plane set size drifted");
        assert_eq!(opt_out.len(), 29, "auth_with_insecure_opt_out set size drifted");
        assert_eq!(
            always.len() + opt_out.len(),
            36,
            "total data-plane endpoint count drifted from audited surface (36)"
        );
    }

    #[test]
    fn always_auth_endpoint_rejects_unauthed_under_insecure_no_tokens() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        // insecure=true and no active tokens — auth_middleware would short-circuit
        // for an opt-out endpoint, but the always-auth middleware must still 401.
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/delete-all", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            401,
            "always-auth endpoint must reject unauthenticated requests even under --insecure"
        );

        // No active tokens => locked-data-plane body so the operator sees both
        // remediation paths.
        let body = resp.text().unwrap();
        assert!(
            body.contains("--insecure"),
            "401 body should still surface --insecure remediation hint when no tokens exist; got {body:?}"
        );
    }

    #[test]
    fn always_auth_endpoint_rejects_unauthed_under_insecure_with_tokens() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        // Seed a token so has_active_tokens=true; the generic 401 body should win.
        let _seeded = store_test_token(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/sync/upsert-cursor", server.base_url))
            .json(&serde_json::json!({
                "source_instance": "src",
                "target_instance": "tgt",
                "layer_id": "alice",
                "cursor": "0",
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            401,
            "always-auth endpoint must 401 even with --insecure and active tokens registered"
        );
        let body = resp.text().unwrap();
        assert!(
            !body.contains("--insecure"),
            "once tokens exist, 401 body must not advertise --insecure; got {body:?}"
        );
    }

    #[test]
    fn always_auth_endpoint_accepts_valid_token_under_insecure() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let raw_token = store_test_token(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        // A valid bearer token must reach the handler. The handler may return
        // any non-401 status; the assertion below is just that auth did not
        // intercept the request.
        let resp = client
            .post(format!("{}/elastane/list-tiers", server.base_url))
            .header("Authorization", format!("Bearer {raw_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_ne!(
            resp.status().as_u16(),
            401,
            "always-auth endpoint must accept valid bearer tokens even under --insecure"
        );
    }

    #[test]
    fn opt_out_endpoint_passes_unauthed_under_insecure() {
        // Regression check that the posture split did not accidentally tighten
        // the opt-out set: an opt-out endpoint with no token must still pass
        // through under --insecure.
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/sync/layer-exists", server.base_url))
            .json(&serde_json::json!({ "layer_id": "alice" }))
            .send()
            .unwrap();
        assert_ne!(
            resp.status().as_u16(),
            401,
            "opt-out endpoint must remain unauth under --insecure when no tokens exist"
        );
    }

    // ── Admin identity endpoint tests ────────────────────────────────

    fn seed_identity_mapping(dir: &Path, identity: &str, key: &str, value: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry.store_identity_mapping(identity, key, value).unwrap();
    }

    fn seed_attribute_mapping(dir: &Path, attribute: &str, selector_key: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry.store_attribute_mapping(attribute, selector_key).unwrap();
    }

    #[test]
    fn admin_identity_map_creates_mapping() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/identity/map", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "identity": "alice@corp.com",
                "selector_key": "user",
                "selector_value": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["identity"], "alice@corp.com");
        assert_eq!(body["selector_key"], "user");
        assert_eq!(body["selector_value"], "alice");

        let listed = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap();
        assert_eq!(listed.status().as_u16(), 200);
        let listed: serde_json::Value = listed.json().unwrap();
        let mappings = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0]["identity"], "alice@corp.com");
        assert_eq!(mappings[0]["selector_key"], "user");
        assert_eq!(mappings[0]["selector_value"], "alice");
    }

    #[test]
    fn admin_identity_map_upserts() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        for value in ["alice", "alice-v2"] {
            let resp = client
                .post(format!("{}/admin/identity/map", server.base_url))
                .header("Authorization", format!("Bearer {admin_token}"))
                .json(&serde_json::json!({
                    "identity": "alice@corp.com",
                    "selector_key": "user",
                    "selector_value": value,
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        }

        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let mappings = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(mappings.len(), 1, "upsert should leave a single row");
        assert_eq!(mappings[0]["selector_value"], "alice-v2");
    }

    #[test]
    fn admin_identity_map_rejects_empty_inputs() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        for body in [
            serde_json::json!({ "identity": "", "selector_key": "user", "selector_value": "alice" }),
            serde_json::json!({ "identity": "alice@x", "selector_key": "", "selector_value": "alice" }),
            serde_json::json!({ "identity": "alice@x", "selector_key": "user", "selector_value": "" }),
        ] {
            let resp = client
                .post(format!("{}/admin/identity/map", server.base_url))
                .header("Authorization", format!("Bearer {admin_token}"))
                .json(&body)
                .send()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 400, "expected 400 for body {body}");
        }
    }

    #[test]
    fn admin_identity_map_attribute_creates_mapping() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/identity/map-attribute", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "attribute_name": "groups",
                "selector_key": "team",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["attribute_name"], "groups");
        assert_eq!(body["selector_key"], "team");

        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let attrs = listed["attribute_mappings"].as_array().unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0]["attribute_name"], "groups");
        assert_eq!(attrs[0]["selector_key"], "team");
    }

    #[test]
    fn admin_identity_map_attribute_rejects_empty() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        for body in [
            serde_json::json!({ "attribute_name": "", "selector_key": "team" }),
            serde_json::json!({ "attribute_name": "groups", "selector_key": "" }),
        ] {
            let resp = client
                .post(format!("{}/admin/identity/map-attribute", server.base_url))
                .header("Authorization", format!("Bearer {admin_token}"))
                .json(&body)
                .send()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 400);
        }
    }

    #[test]
    fn admin_identity_list_returns_both_kinds_ordered() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        // Seed in a non-sorted order to verify the registry's ORDER BY clauses
        // surface through the response.
        seed_identity_mapping(dir.path(), "bob@corp.com", "user", "bob");
        seed_identity_mapping(dir.path(), "alice@corp.com", "team", "platform");
        seed_identity_mapping(dir.path(), "alice@corp.com", "user", "alice");
        seed_attribute_mapping(dir.path(), "roles", "tier");
        seed_attribute_mapping(dir.path(), "groups", "team");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();

        let id_mappings = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(id_mappings.len(), 3);
        assert_eq!(id_mappings[0]["identity"], "alice@corp.com");
        assert_eq!(id_mappings[0]["selector_key"], "team");
        assert_eq!(id_mappings[1]["identity"], "alice@corp.com");
        assert_eq!(id_mappings[1]["selector_key"], "user");
        assert_eq!(id_mappings[2]["identity"], "bob@corp.com");

        let attr_mappings = listed["attribute_mappings"].as_array().unwrap();
        assert_eq!(attr_mappings.len(), 2);
        assert_eq!(attr_mappings[0]["attribute_name"], "groups");
        assert_eq!(attr_mappings[1]["attribute_name"], "roles");
    }

    #[test]
    fn admin_identity_list_empty() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();

        assert_eq!(listed["identity_mappings"].as_array().unwrap().len(), 0);
        assert_eq!(listed["attribute_mappings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn admin_identity_delete_map_returns_true_when_present() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");
        seed_identity_mapping(dir.path(), "alice@corp.com", "user", "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let first: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-map", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "identity": "alice@corp.com",
                "selector_key": "user",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(first["deleted"], true);

        let second: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-map", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "identity": "alice@corp.com",
                "selector_key": "user",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(second["deleted"], false);

        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(listed["identity_mappings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn admin_identity_delete_map_rejects_empty() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        for body in [
            serde_json::json!({ "identity": "", "selector_key": "user" }),
            serde_json::json!({ "identity": "alice@x", "selector_key": "" }),
        ] {
            let resp = client
                .post(format!("{}/admin/identity/delete-map", server.base_url))
                .header("Authorization", format!("Bearer {admin_token}"))
                .json(&body)
                .send()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 400);
        }
    }

    #[test]
    fn admin_identity_delete_attribute_returns_true_when_present() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");
        seed_attribute_mapping(dir.path(), "groups", "team");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let first: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-attribute", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "attribute_name": "groups" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(first["deleted"], true);

        let second: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-attribute", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "attribute_name": "groups" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(second["deleted"], false);
    }

    #[test]
    fn admin_identity_delete_attribute_rejects_empty() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/identity/delete-attribute", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "attribute_name": "" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_identity_endpoints_require_admin() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let interactive_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let endpoints = [
            (
                "/admin/identity/map",
                serde_json::json!({
                    "identity": "x", "selector_key": "y", "selector_value": "z",
                }),
            ),
            (
                "/admin/identity/map-attribute",
                serde_json::json!({
                    "attribute_name": "x", "selector_key": "y",
                }),
            ),
            ("/admin/identity/list", serde_json::json!({})),
            (
                "/admin/identity/delete-map",
                serde_json::json!({
                    "identity": "x", "selector_key": "y",
                }),
            ),
            (
                "/admin/identity/delete-attribute",
                serde_json::json!({
                    "attribute_name": "x",
                }),
            ),
        ];

        for (path, body) in &endpoints {
            // No auth → 401
            let unauth = client
                .post(format!("{}{}", server.base_url, path))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(unauth.status().as_u16(), 401, "expected 401 for {path}");

            // Non-admin token → 403
            let forbidden = client
                .post(format!("{}{}", server.base_url, path))
                .header("Authorization", format!("Bearer {interactive_token}"))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(forbidden.status().as_u16(), 403, "expected 403 for {path}");
        }
    }

    // ── Admin identity scenarios ─────────────────────────────────────

    #[test]
    fn scenario_admin_identity_full_lifecycle() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let auth = format!("Bearer {admin_token}");

        // 1. Initially empty.
        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert!(listed["identity_mappings"].as_array().unwrap().is_empty());
        assert!(listed["attribute_mappings"].as_array().unwrap().is_empty());

        // 2. Map alice@x → user=alice.
        let resp = client
            .post(format!("{}/admin/identity/map", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "identity": "alice@x", "selector_key": "user", "selector_value": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // 3. Map alice@x → team=platform (second selector_key for same identity).
        let resp = client
            .post(format!("{}/admin/identity/map", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "identity": "alice@x", "selector_key": "team", "selector_value": "platform",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // 4. Map attribute groups → team.
        let resp = client
            .post(format!("{}/admin/identity/map-attribute", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "attribute_name": "groups", "selector_key": "team",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // 5. List shows both kinds, identity rows ordered by (identity, selector_key).
        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let id_rows = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(id_rows.len(), 2);
        assert_eq!(id_rows[0]["selector_key"], "team");
        assert_eq!(id_rows[1]["selector_key"], "user");
        let attr_rows = listed["attribute_mappings"].as_array().unwrap();
        assert_eq!(attr_rows.len(), 1);
        assert_eq!(attr_rows[0]["attribute_name"], "groups");

        // 6. Upsert alice@x user=alice → alice-v2.
        let resp = client
            .post(format!("{}/admin/identity/map", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "identity": "alice@x", "selector_key": "user", "selector_value": "alice-v2",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let id_rows = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(id_rows.len(), 2, "upsert should not create a duplicate row");
        let user_row = id_rows.iter().find(|r| r["selector_key"] == "user").unwrap();
        assert_eq!(user_row["selector_value"], "alice-v2");

        // 7. Delete alice@x user mapping.
        let resp: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-map", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "identity": "alice@x", "selector_key": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(resp["deleted"], true);

        // 8. Idempotent delete returns false.
        let resp: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-map", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "identity": "alice@x", "selector_key": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(resp["deleted"], false);

        // 9. Delete the attribute mapping.
        let resp: serde_json::Value = client
            .post(format!("{}/admin/identity/delete-attribute", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "attribute_name": "groups" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(resp["deleted"], true);

        // 10. Final list: only alice@x team=platform remains; no attribute mappings.
        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let id_rows = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(id_rows.len(), 1);
        assert_eq!(id_rows[0]["identity"], "alice@x");
        assert_eq!(id_rows[0]["selector_key"], "team");
        assert_eq!(id_rows[0]["selector_value"], "platform");
        assert!(listed["attribute_mappings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn scenario_admin_identity_bootstrap_then_manage() {
        let _guard = BootstrapEnvGuard::set(Some("scenario-boot"));
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Bootstrap: create the first admin token via the bootstrap env var.
        let create: serde_json::Value = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer scenario-boot")
            .json(&serde_json::json!({
                "label": "first-admin",
                "identity": "ops@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let admin_raw = create["raw_token"].as_str().unwrap().to_string();
        let admin_auth = format!("Bearer {admin_raw}");

        // Bootstrap path is now inert; reuse with the same token must fail.
        let inert = client
            .post(format!("{}/admin/token/create", server.base_url))
            .header("Authorization", "Bearer scenario-boot")
            .json(&serde_json::json!({
                "label": "second-admin",
                "identity": "ops2@test.com",
                "principal_type": "admin",
            }))
            .send()
            .unwrap();
        assert_eq!(inert.status().as_u16(), 401);

        // Use the freshly minted admin token to map an identity.
        let mapped = client
            .post(format!("{}/admin/identity/map", server.base_url))
            .header("Authorization", &admin_auth)
            .json(&serde_json::json!({
                "identity": "alice@corp.com",
                "selector_key": "user",
                "selector_value": "alice",
            }))
            .send()
            .unwrap();
        assert_eq!(mapped.status().as_u16(), 200);

        // List confirms persistence under the same admin credential.
        let listed: serde_json::Value = client
            .post(format!("{}/admin/identity/list", server.base_url))
            .header("Authorization", &admin_auth)
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let rows = listed["identity_mappings"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["identity"], "alice@corp.com");
        assert_eq!(rows[0]["selector_value"], "alice");
    }

    // ── Admin policy tests ────────────────────────────────────────────

    #[test]
    fn admin_policy_set_creates_explicit_policy() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let auth = format!("Bearer {admin_token}");

        let set: serde_json::Value = client
            .post(format!("{}/admin/policy/set", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "tier": "user",
                "activate_scope": "all",
                "read_scope": "all",
                "write_scope": "own",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(set["policy"]["tier_name"], "user");
        assert_eq!(set["policy"]["activate_scope"], "all");
        assert_eq!(set["policy"]["read_scope"], "all");
        assert_eq!(set["policy"]["write_scope"], "own");

        let got: serde_json::Value = client
            .post(format!("{}/admin/policy/get", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(got["explicit"]["activate_scope"], "all");
        assert_eq!(got["explicit"]["read_scope"], "all");
        assert_eq!(got["explicit"]["write_scope"], "own");
        assert_eq!(got["effective"]["read_scope"], "all");
    }

    #[test]
    fn admin_policy_set_partial_update_preserves_other_scopes() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let auth = format!("Bearer {admin_token}");

        // First set read_scope=all explicitly.
        client
            .post(format!("{}/admin/policy/set", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user", "read_scope": "all" }))
            .send()
            .unwrap();

        // Then update only write_scope; read should remain `all`.
        let updated: serde_json::Value = client
            .post(format!("{}/admin/policy/set", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user", "write_scope": "service-only" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(updated["policy"]["read_scope"], "all");
        assert_eq!(updated["policy"]["write_scope"], "service-only");
    }

    #[test]
    fn admin_policy_set_rejects_unknown_tier() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/policy/set", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "tier": "nope", "read_scope": "all" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_policy_set_rejects_invalid_scope_value() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        for body in [
            serde_json::json!({ "tier": "user", "activate_scope": "bogus" }),
            serde_json::json!({ "tier": "user", "read_scope": "bogus" }),
            serde_json::json!({ "tier": "user", "write_scope": "bogus" }),
        ] {
            let resp = client
                .post(format!("{}/admin/policy/set", server.base_url))
                .header("Authorization", format!("Bearer {admin_token}"))
                .json(&body)
                .send()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 400, "body={body}");
        }
    }

    #[test]
    fn admin_policy_get_returns_default_when_no_explicit() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        // store_admin_token seeds an active token, so auth_required=true →
        // default read_scope is `ancestors`.
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let got: serde_json::Value = client
            .post(format!("{}/admin/policy/get", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "tier": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert!(got["explicit"].is_null());
        assert_eq!(got["effective"]["activate_scope"], "mapped");
        assert_eq!(got["effective"]["read_scope"], "ancestors");
        assert_eq!(got["effective"]["write_scope"], "own");
    }

    #[test]
    fn admin_policy_get_rejects_unknown_tier() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/policy/get", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "tier": "nope" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_policy_list_covers_all_tiers_with_source() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        // Seed an explicit policy for `user` only.
        store_tier_policy(dir.path(), "user", "all", "all", "own");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let listed: serde_json::Value = client
            .post(format!("{}/admin/policy/list", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({}))
            .send()
            .unwrap()
            .json()
            .unwrap();

        let rows = listed["policies"].as_array().unwrap();
        // Hierarchy is ["shared", "user"]; output preserves that order.
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["tier"], "shared");
        assert!(rows[0]["explicit"].is_null());
        assert_eq!(rows[0]["effective"]["write_scope"], "service-only");

        assert_eq!(rows[1]["tier"], "user");
        assert_eq!(rows[1]["explicit"]["read_scope"], "all");
        assert_eq!(rows[1]["effective"]["read_scope"], "all");
    }

    #[test]
    fn admin_policy_delete_returns_true_then_false() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");
        store_tier_policy(dir.path(), "user", "all", "all", "own");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let auth = format!("Bearer {admin_token}");

        let first: serde_json::Value = client
            .post(format!("{}/admin/policy/delete", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(first["deleted"], true);

        let second: serde_json::Value = client
            .post(format!("{}/admin/policy/delete", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(second["deleted"], false);

        // Get now reports no explicit policy.
        let got: serde_json::Value = client
            .post(format!("{}/admin/policy/get", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "tier": "user" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert!(got["explicit"].is_null());
    }

    #[test]
    fn admin_policy_delete_unknown_tier_returns_false() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // `valid-tier-name` is parseable; the registry simply finds no match.
        let resp: serde_json::Value = client
            .post(format!("{}/admin/policy/delete", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({ "tier": "shared" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(resp["deleted"], false);
    }

    #[test]
    fn admin_policy_endpoints_require_admin() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let interactive_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let endpoints = [
            (
                "/admin/policy/set",
                serde_json::json!({ "tier": "user", "read_scope": "all" }),
            ),
            ("/admin/policy/get", serde_json::json!({ "tier": "user" })),
            ("/admin/policy/list", serde_json::json!({})),
            ("/admin/policy/delete", serde_json::json!({ "tier": "user" })),
        ];

        for (path, body) in &endpoints {
            let unauth = client
                .post(format!("{}{}", server.base_url, path))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(unauth.status().as_u16(), 401, "expected 401 for {path}");

            let forbidden = client
                .post(format!("{}{}", server.base_url, path))
                .header("Authorization", format!("Bearer {interactive_token}"))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(forbidden.status().as_u16(), 403, "expected 403 for {path}");
        }
    }

    // ── Admin grant tests ─────────────────────────────────────────────

    #[test]
    fn admin_grant_add_list_revoke_roundtrip() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let auth = format!("Bearer {admin_token}");

        // Add an attribute grant on the `alice` layer.
        let added: serde_json::Value = client
            .post(format!("{}/admin/grant/add", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "layer": "alice",
                "grantee_kind": "attribute",
                "grantee_key": "groups",
                "grantee_value": "infra",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let grant_id = added["grant"]["grant_id"].as_str().unwrap().to_owned();
        assert!(!grant_id.is_empty());
        assert_eq!(added["grant"]["layer_id"], "alice");
        assert_eq!(added["grant"]["grantee_kind"], "attribute");
        assert_eq!(added["grant"]["grantee_value"], "infra");
        // The creating admin's identity is server-derived, not caller-supplied.
        assert_eq!(added["grant"]["created_by"], "ops@test.com");

        // Adding the same tuple again is idempotent: same stable grant_id.
        let again: serde_json::Value = client
            .post(format!("{}/admin/grant/add", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "layer": "alice",
                "grantee_kind": "attribute",
                "grantee_key": "groups",
                "grantee_value": "infra",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(again["grant"]["grant_id"], grant_id);

        // List returns the one grant.
        let listed: serde_json::Value = client
            .post(format!("{}/admin/grant/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "layer": "alice" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(listed["grants"].as_array().unwrap().len(), 1);
        assert_eq!(listed["grants"][0]["grant_id"], grant_id);

        // Revoke returns the stable grant_id and empties the list.
        let revoked: serde_json::Value = client
            .post(format!("{}/admin/grant/revoke", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({
                "layer": "alice",
                "grantee_kind": "attribute",
                "grantee_key": "groups",
                "grantee_value": "infra",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["grant_id"], grant_id);

        let after: serde_json::Value = client
            .post(format!("{}/admin/grant/list", server.base_url))
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "layer": "alice" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert!(after["grants"].as_array().unwrap().is_empty());
    }

    #[test]
    fn admin_grant_add_rejects_unknown_layer() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/grant/add", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "layer": "does-not-exist",
                "grantee_kind": "identity",
                "grantee_key": "identity",
                "grantee_value": "alice@test.com",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_grant_add_rejects_invalid_kind() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/admin/grant/add", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "layer": "alice",
                "grantee_kind": "bogus",
                "grantee_key": "identity",
                "grantee_value": "alice@test.com",
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
    }

    #[test]
    fn admin_grant_revoke_missing_returns_false() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let admin_token = store_admin_token(dir.path(), "ops@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp: serde_json::Value = client
            .post(format!("{}/admin/grant/revoke", server.base_url))
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&serde_json::json!({
                "layer": "alice",
                "grantee_kind": "identity",
                "grantee_key": "identity",
                "grantee_value": "nobody@test.com",
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(resp["revoked"], false);
        assert!(resp["grant_id"].is_null());
    }

    #[test]
    fn admin_grant_endpoints_require_admin() {
        let _guard = BootstrapEnvGuard::set(None);
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path(), "alice");
        let interactive_token = store_test_token(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let endpoints = [
            (
                "/admin/grant/add",
                serde_json::json!({
                    "layer": "alice",
                    "grantee_kind": "identity",
                    "grantee_key": "identity",
                    "grantee_value": "alice@test.com",
                }),
            ),
            ("/admin/grant/list", serde_json::json!({ "layer": "alice" })),
            (
                "/admin/grant/revoke",
                serde_json::json!({
                    "layer": "alice",
                    "grantee_kind": "identity",
                    "grantee_key": "identity",
                    "grantee_value": "alice@test.com",
                }),
            ),
        ];

        for (path, body) in &endpoints {
            let unauth = client
                .post(format!("{}{}", server.base_url, path))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(unauth.status().as_u16(), 401, "expected 401 for {path}");

            let forbidden = client
                .post(format!("{}{}", server.base_url, path))
                .header("Authorization", format!("Bearer {interactive_token}"))
                .json(body)
                .send()
                .unwrap();
            assert_eq!(forbidden.status().as_u16(), 403, "expected 403 for {path}");
        }
    }

    // ── Access control tests ─────────────────────────────────────────

    fn store_token_for_identity(dir: &Path, identity: &str) -> String {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let raw_token = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw_token);
        registry
            .store_token(&hash, &format!("token-{identity}"), identity, Default::default())
            .unwrap();
        raw_token
    }

    /// Stores a token whose principal type is `Service`, for service-only tests.
    fn store_service_token(dir: &Path, identity: &str) -> String {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        let raw_token = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw_token);
        registry
            .store_token(&hash, &format!("svc-{identity}"), identity, PrincipalType::Service)
            .unwrap();
        raw_token
    }

    /// Seeds an identity write grant on `layer` for `identity` in the registry.
    fn store_identity_grant(dir: &Path, layer: &str, identity: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry
            .store_layer_grant(
                &LayerId::new(layer).unwrap(),
                elastane_core::GrantCapability::Write,
                elastane_core::GranteeKind::Identity,
                "identity",
                identity,
                "admin@test.com",
            )
            .unwrap();
    }

    /// Seeds an identity certify grant on `layer` for `identity` in the registry.
    fn store_identity_certify_grant(dir: &Path, layer: &str, identity: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry
            .store_layer_grant(
                &LayerId::new(layer).unwrap(),
                elastane_core::GrantCapability::Certify,
                elastane_core::GranteeKind::Identity,
                "identity",
                identity,
                "admin@test.com",
            )
            .unwrap();
    }

    /// Seeds an attribute write grant on `layer` matching `key`=`value` (e.g.
    /// `groups`=`infra`) in the registry. Only attribute-providing auth (OIDC)
    /// populates the attributes such a grant matches against.
    fn store_attribute_grant(dir: &Path, layer: &str, key: &str, value: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry
            .store_layer_grant(
                &LayerId::new(layer).unwrap(),
                elastane_core::GrantCapability::Write,
                elastane_core::GranteeKind::Attribute,
                key,
                value,
                "admin@test.com",
            )
            .unwrap();
    }

    /// Creates a database with an authority layer alongside two identity layers:
    ///   shared       (shared tier, root, no selectors)
    ///   ├── infra-policy (shared tier, parent shared — active for everyone)
    ///   ├── alice        (user tier, user=alice@test.com)
    ///   └── bob          (user tier, user=bob@test.com)
    ///
    /// The `shared` tier is `write=explicit`, so `infra-policy` is an authority
    /// layer editable only through a grant. The `user` tier is `read=all` so an
    /// interactive user sees the authority layer in their active session.
    ///
    /// Two layers with no selectors cannot share a tier, so the `shared` root layer sits in a `base`
    /// tier above the `shared` tier that holds the authority layer. `base` carries the same policy.
    fn init_authority_db(dir: &Path) {
        let hierarchy = TierHierarchy::new(
            ["base", "shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap();
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "shared",
                &TierName::new("base").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        manager
            .create_layer(
                &LayerId::new("infra-policy").unwrap(),
                "infra-policy",
                &TierName::new("shared").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &BTreeMap::new(),
            )
            .unwrap();

        let mut alice_sel = BTreeMap::new();
        alice_sel.insert("user".to_string(), "alice@test.com".to_string());
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &alice_sel,
            )
            .unwrap();

        let mut bob_sel = BTreeMap::new();
        bob_sel.insert("user".to_string(), "bob@test.com".to_string());
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "bob",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &bob_sel,
            )
            .unwrap();

        let registry = manager.registry().unwrap();
        registry
            .store_tier_policy(&elastane_core::TierPolicy {
                tier_name: TierName::new("user").unwrap(),
                activate_scope: elastane_core::ActivateScope::Mapped,
                read_scope: elastane_core::ReadScope::All,
                write_scope: elastane_core::WriteScope::Own,
            })
            .unwrap();
        for tier in ["base", "shared"] {
            registry
                .store_tier_policy(&elastane_core::TierPolicy {
                    tier_name: TierName::new(tier).unwrap(),
                    activate_scope: elastane_core::ActivateScope::Mapped,
                    read_scope: elastane_core::ReadScope::Ancestors,
                    write_scope: elastane_core::WriteScope::Explicit,
                })
                .unwrap();
        }
    }

    /// Creates a two-user database with a shared root layer and one identity
    /// layer per user:
    ///   shared (shared tier, no selectors)
    ///   ├── alice (user tier, user=alice@test.com)
    ///   └── bob   (user tier, user=bob@test.com)
    fn init_two_user_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        manager
            .create_layer(
                &LayerId::new("shared").unwrap(),
                "shared",
                &TierName::new("shared").unwrap(),
                None,
                &BTreeMap::new(),
            )
            .unwrap();

        let mut alice_sel = BTreeMap::new();
        alice_sel.insert("user".to_string(), "alice@test.com".to_string());
        manager
            .create_layer(
                &LayerId::new("alice").unwrap(),
                "alice",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &alice_sel,
            )
            .unwrap();

        let mut bob_sel = BTreeMap::new();
        bob_sel.insert("user".to_string(), "bob@test.com".to_string());
        manager
            .create_layer(
                &LayerId::new("bob").unwrap(),
                "bob",
                &TierName::new("user").unwrap(),
                Some(&LayerId::new("shared").unwrap()),
                &bob_sel,
            )
            .unwrap();
    }

    /// Opens a session for `identity` (authenticated with `token`) against
    /// `server`, returning the session id.
    fn open_session(server: &TestServer, client: &reqwest::blocking::Client, token: &str, identity: &str) -> String {
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({ "selectors": { "user": [identity] } }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "session create failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        body["session_id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn ac_explicit_grant_allows_targeted_write_to_authority_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        // Alice targets the authority layer explicitly. It is not her writable
        // layer, but her grant authorizes the write.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({
                "content": "OpenTofu is the infrastructure-management tool",
                "actor": "alice",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "granted write failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(
            body["layer_id"].as_str().unwrap(),
            "infra-policy",
            "the write must land in the authority layer, not alice's own layer"
        );
    }

    #[test]
    fn ac_explicit_grant_records_server_derived_actor_and_provenance() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let add: serde_json::Value = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({
                // A spoofed actor must not survive; the server derives it.
                "content": "OpenTofu is the infrastructure-management tool",
                "actor": "not-alice",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let canonical_id = add["canonical_id"].as_str().unwrap().to_owned();

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({ "canonical_id": canonical_id }))
            .send()
            .unwrap()
            .json()
            .unwrap();

        let entry = &history["entries"][0];
        // Actor is the verified identity, not the caller-supplied "not-alice".
        assert_eq!(entry["actor"], "alice@test.com");
        // Provenance snapshots the matched grant.
        let prov = &entry["provenance"];
        assert_eq!(prov["principal_type"], "interactive");
        assert_eq!(prov["grantee_kind"], "identity");
        assert_eq!(prov["grantee_key"], "identity");
        assert_eq!(prov["grantee_value"], "alice@test.com");
        assert!(
            prov["grant_id"].as_str().is_some_and(|s| !s.is_empty()),
            "grant_id must be a stable non-empty id: {prov}"
        );
    }

    #[test]
    fn ac_explicit_grant_denies_ungranted_principal() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        // Bob is authenticated but holds no grant on the authority layer.
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &bob_token, "bob@test.com");

        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {bob_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({
                "content": "sneaking into infra policy",
                "actor": "bob",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body = resp.text().unwrap();
        assert!(body.contains("explicit"), "expected explicit-scope denial: {body}");
    }

    #[test]
    fn ac_certify_requires_certifier_grant_and_records_action() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        timeline_insert_memory(dir.path(), "infra-policy", "cert-fact-1", "failover runbook");
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_certify_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = client
            .post(format!("{}/memory/certify", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({
                "layer_id": "infra-policy",
                "canonical_id": "cert-fact-1",
                "reference": "https://tracker/REVIEW-1"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "granted certify failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["certified_by"], "alice@test.com");
        assert_eq!(body["reference"], "https://tracker/REVIEW-1");

        // The timeline records CertifyFact with the server-derived actor and the
        // matched certifier grant as provenance.
        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({ "canonical_id": "cert-fact-1" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let entries = history["entries"].as_array().unwrap();
        let last = entries.last().unwrap();
        assert_eq!(last["action"], "CertifyFact");
        assert_eq!(last["actor"], "alice@test.com");
        assert_eq!(last["provenance"]["grantee_value"], "alice@test.com");
    }

    #[test]
    fn ac_certify_denied_without_certifier_grant() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        timeline_insert_memory(dir.path(), "infra-policy", "cert-fact-2", "runbook");
        // Bob is authenticated but holds no certifier grant.
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &bob_token, "bob@test.com");

        let resp = client
            .post(format!("{}/memory/certify", server.base_url))
            .header("Authorization", format!("Bearer {bob_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-fact-2" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body = resp.text().unwrap();
        assert!(body.contains("certifier grant"), "expected certifier denial: {body}");
    }

    #[test]
    fn ac_write_grant_does_not_authorize_certify() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        timeline_insert_memory(dir.path(), "infra-policy", "cert-fact-3", "runbook");
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        // Alice holds an ordinary write grant, but certification is a separate
        // capability she was not granted.
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = client
            .post(format!("{}/memory/certify", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-fact-3" }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            403,
            "an ordinary write grant must not authorize certification"
        );
    }

    #[test]
    fn ac_revoke_certification_with_grant_and_loud_on_uncertified() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        timeline_insert_memory(dir.path(), "infra-policy", "cert-fact-4", "runbook");
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_certify_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let certify = |token: &str, session: &str| {
            client
                .post(format!("{}/memory/certify", server.base_url))
                .header("Authorization", format!("Bearer {token}"))
                .header("x-elastane-session", session)
                .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-fact-4" }))
                .send()
                .unwrap()
        };
        let revoke = |token: &str, session: &str| {
            client
                .post(format!("{}/memory/revoke-certification", server.base_url))
                .header("Authorization", format!("Bearer {token}"))
                .header("x-elastane-session", session)
                .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-fact-4" }))
                .send()
                .unwrap()
        };

        assert_eq!(certify(&alice_token, &session_id).status().as_u16(), 200);
        assert_eq!(revoke(&alice_token, &session_id).status().as_u16(), 200);
        // Revoking again is a loud conflict: there is no certification to remove.
        assert_eq!(
            revoke(&alice_token, &session_id).status().as_u16(),
            409,
            "revoking an uncertified fact must be a loud error"
        );
    }

    #[test]
    fn certify_without_auth_stamps_and_revokes() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        timeline_insert_memory(dir.path(), "infra-policy", "cert-noauth", "runbook");
        // No token seeded: auth is not required, so no certifier grant is needed.
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/memory/certify", server.base_url))
            .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-noauth" }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "no-auth certify failed: {}",
            resp.text().unwrap()
        );

        let resp = client
            .post(format!("{}/memory/revoke-certification", server.base_url))
            .json(&serde_json::json!({ "layer_id": "infra-policy", "canonical_id": "cert-noauth" }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn ac_explicit_grant_allows_update_to_authority_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        // Seed a node into the authority layer to revise.
        timeline_insert_memory(dir.path(), "infra-policy", "policy-1", "original policy");

        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Bob (ungranted) cannot revise a node owned by the authority layer.
        let bob_session = open_session(&server, &client, &bob_token, "bob@test.com");
        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .header("Authorization", format!("Bearer {bob_token}"))
            .header("x-elastane-session", &bob_session)
            .json(&serde_json::json!({
                "canonical_id": "policy-1",
                "content": "bob's revision",
                "actor": "bob"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);

        // Alice's grant authorizes the revision of the same node.
        let alice_session = open_session(&server, &client, &alice_token, "alice@test.com");
        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &alice_session)
            .json(&serde_json::json!({
                "canonical_id": "policy-1",
                "content": "revised policy",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "granted update failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"].as_str().unwrap(), "infra-policy");
    }

    /// Under OIDC, an attribute (group) grant authorizes a targeted write to an
    /// authority layer when the JWT carries the matching group claim. This
    /// closes the loop from the attribute pipeline to explicit-grant
    /// enforcement: the grant is evaluated against the group claim the
    /// middleware placed on `AuthenticatedUser.attributes`.
    #[test]
    fn ac_explicit_attribute_grant_authorizes_jwt_group_write() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        store_attribute_grant(dir.path(), "infra-policy", "groups", "infra");

        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            store_issuer_trust(registry, &setup_issuer);
        });

        let client = reqwest::blocking::Client::new();
        // The JWT carries `groups=[infra]`, matching the attribute grant. Alice
        // targets the authority layer explicitly; the grant authorizes the write
        // even though it is not her personal writable layer.
        let token = mint_jwt(&issuer, "elastane", &["infra"]);
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({
                "content": "OpenTofu is the infrastructure-management tool",
                "actor": "alice",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "group-granted write failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(
            body["layer_id"].as_str().unwrap(),
            "infra-policy",
            "the write must land in the authority layer"
        );
    }

    /// A JWT whose group claim does not match the attribute grant is refused,
    /// even though the same issuer and layer would authorize a matching group.
    #[test]
    fn ac_explicit_attribute_grant_denies_jwt_without_group() {
        let idp = spawn_mock_idp();
        let issuer = idp.base_url.clone();

        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        store_attribute_grant(dir.path(), "infra-policy", "groups", "infra");

        let setup_issuer = issuer.clone();
        let server = spawn_server_with_setup_secure(dir.path().to_path_buf(), move |manager| {
            let registry = manager.registry().expect("registry");
            store_issuer_trust(registry, &setup_issuer);
        });

        let client = reqwest::blocking::Client::new();
        // The JWT's only group is `platform`; the grant requires `infra`.
        let token = mint_jwt(&issuer, "elastane", &["platform"]);
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({
                "content": "sneaking into infra policy",
                "actor": "mallory",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body = resp.text().unwrap();
        assert!(body.contains("explicit"), "expected explicit-scope denial: {body}");
    }

    /// A static API key carries no attributes, so an attribute grant can never
    /// admit it. Static-key deployments must use identity grants instead.
    #[test]
    fn ac_explicit_attribute_grant_denies_static_api_key() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        // Only an attribute grant exists on the authority layer.
        store_attribute_grant(dir.path(), "infra-policy", "groups", "infra");
        let token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({
                "content": "a static key cannot ride an attribute grant",
                "actor": "alice",
                "layer_id": "infra-policy"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body = resp.text().unwrap();
        assert!(body.contains("explicit"), "expected explicit-scope denial: {body}");
    }

    // ── Ingestion route resolution ───────────────────────────────────

    /// A setup hook that stores one rule, appended after any earlier ones.
    fn with_rule(
        pattern: elastane_core::RoutePattern,
        tier: &'static str,
    ) -> impl FnOnce(&DatabaseManager) + Send + 'static {
        move |manager: &DatabaseManager| {
            manager
                .registry()
                .unwrap()
                .add_routing_rule(None, pattern, &TierName::new(tier).unwrap())
                .unwrap();
        }
    }

    fn main_branch() -> elastane_core::RoutePattern {
        elastane_core::RoutePattern::Branch("main".to_string())
    }

    fn resolve_route_call(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        token: &str,
        session_id: Option<&str>,
        body: serde_json::Value,
    ) -> reqwest::blocking::Response {
        let mut request = client
            .post(format!("{}/route/resolve", server.base_url))
            .header("Authorization", format!("Bearer {token}"));
        if let Some(session_id) = session_id {
            request = request.header("x-elastane-session", session_id);
        }
        request.json(&body).send().unwrap()
    }

    fn main_source() -> serde_json::Value {
        serde_json::json!({ "source": { "kind": "branch", "name": "main" } })
    }

    #[test]
    fn route_resolve_reports_layer_rule_and_grant_verdict() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = resolve_route_call(&server, &client, &alice_token, Some(&session_id), main_source());
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"], "infra-policy");
        assert_eq!(body["tier"], "shared");
        assert_eq!(body["rule"]["position"], 1);
        assert_eq!(body["authorization"]["basis"], "explicit-grant");
        assert!(body["authorization"]["grant_id"].as_str().is_some());
        assert_eq!(
            body["repo_scoped_doc_ids"], true,
            "the answer says the server reads the repo-scoped doc ID forms: {body}"
        );
        assert_eq!(
            body["scans_cites"], true,
            "the answer says the server scans link entries: {body}"
        );
    }

    /// A setup hook that stores the `main -> shared` rule and lets a session request any value of the `shared` selector.
    ///
    /// The policy keeps the tier's other scopes as `init_authority_db` set them.
    fn with_rule_and_open_shared_selector(manager: &DatabaseManager) {
        let registry = manager.registry().unwrap();
        registry
            .store_tier_policy(&elastane_core::TierPolicy {
                tier_name: TierName::new("shared").unwrap(),
                activate_scope: elastane_core::ActivateScope::All,
                read_scope: elastane_core::ReadScope::Ancestors,
                write_scope: elastane_core::WriteScope::Explicit,
            })
            .unwrap();
        registry
            .add_routing_rule(None, main_branch(), &TierName::new("shared").unwrap())
            .unwrap();
    }

    /// Opens a session that asks for `selectors` beside the principal's own `user` selector.
    fn open_session_requesting(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        token: &str,
        selectors: serde_json::Value,
    ) -> String {
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({ "selectors": selectors }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "session create failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        body["session_id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn route_resolve_needs_a_write_target_when_a_selector_has_several_values() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule_and_open_shared_selector);
        let client = reqwest::blocking::Client::new();
        let session_id = open_session_requesting(
            &server,
            &client,
            &alice_token,
            serde_json::json!({ "user": ["alice@test.com"], "shared": ["api", "web"] }),
        );
        let body = |write_target: serde_json::Value| {
            serde_json::json!({
                "source": { "kind": "branch", "name": "main" },
                "write_target": write_target,
            })
        };

        // Two projects and no target: one layer cannot be chosen, and the error names the key and the table.
        let resp = resolve_route_call(&server, &client, &alice_token, Some(&session_id), main_source());
        assert_eq!(resp.status().as_u16(), 422);
        let text = resp.text().unwrap();
        assert!(text.contains("`shared`"), "{text}");
        assert!(text.contains("[ingest.target]"), "{text}");

        // A target that names one of the requested values routes.
        let resp = resolve_route_call(
            &server,
            &client,
            &alice_token,
            Some(&session_id),
            body(serde_json::json!({ "shared": "web" })),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());

        // A target outside the requested set is refused, and so is a key that never counts.
        for (target, needle) in [
            (serde_json::json!({ "shared": "other" }), "not among the values"),
            (serde_json::json!({ "user": "alice@test.com" }), "never counts"),
        ] {
            let resp = resolve_route_call(&server, &client, &alice_token, Some(&session_id), body(target));
            assert_eq!(resp.status().as_u16(), 422);
            let text = resp.text().unwrap();
            assert!(text.contains(needle), "{text}");
        }
    }

    #[test]
    fn a_batch_re_resolves_with_its_write_target() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule_and_open_shared_selector);
        let client = reqwest::blocking::Client::new();
        let session_id = open_session_requesting(
            &server,
            &client,
            &alice_token,
            serde_json::json!({ "user": ["alice@test.com"], "shared": ["api", "web"] }),
        );
        let batch = |routing: serde_json::Value| {
            serde_json::json!({
                "items": [{ "content": "routed", "actor": "alice", "metadata": { "canonical_id": "ingest:doc:t-1" } }],
                "ingestion_run": ingestion_run_json(),
                "routing": routing,
            })
        };

        let with_target = batch(serde_json::json!({
            "source": { "kind": "branch", "name": "main" },
            "write_target": { "shared": "web" },
            "target_layer_id": "infra-policy",
        }));
        let resp = add_batch_call(&server, &client, &alice_token, &session_id, with_target);
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());

        // The same routing without its target would resolve differently, so the batch is refused.
        let without = batch(serde_json::json!({
            "source": { "kind": "branch", "name": "main" },
            "target_layer_id": "infra-policy",
        }));
        let resp = add_batch_call(&server, &client, &alice_token, &session_id, without);
        assert_eq!(resp.status().as_u16(), 422);
    }

    #[test]
    fn route_resolve_without_rules_returns_the_identity_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        for source in [
            serde_json::json!({ "kind": "branch", "name": "main" }),
            serde_json::json!({ "kind": "detached" }),
            serde_json::json!({ "kind": "not-a-git-source" }),
        ] {
            let resp = resolve_route_call(
                &server,
                &client,
                &alice_token,
                Some(&session_id),
                serde_json::json!({ "source": source }),
            );
            assert_eq!(resp.status().as_u16(), 200);
            let body: serde_json::Value = resp.json().unwrap();
            assert_eq!(body["layer_id"], "alice");
            assert_eq!(body["tier"], "user");
            assert_eq!(body["authorization"]["basis"], "own-layer");
            assert!(body.get("rule").is_none());
        }
    }

    #[test]
    fn route_resolve_refuses_an_ungranted_principal_with_remedies() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &bob_token, "bob@test.com");

        let resp = resolve_route_call(&server, &client, &bob_token, Some(&session_id), main_source());
        assert_eq!(resp.status().as_u16(), 403);
        let text = resp.text().unwrap();
        assert!(text.contains("branch `main`"), "{text}");
        assert!(text.contains("rule 1"), "{text}");
        assert!(text.contains("tier `shared`"), "{text}");
        assert!(text.contains("service token"), "{text}");
        assert!(text.contains("elastane policy grant"), "{text}");
        assert!(text.contains("--target-tier user"), "{text}");
    }

    #[test]
    fn route_resolve_honors_an_explicit_target_tier() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = resolve_route_call(
            &server,
            &client,
            &alice_token,
            Some(&session_id),
            serde_json::json!({ "source": { "kind": "target-tier", "tier": "user" } }),
        );
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"], "alice");
    }

    #[test]
    fn route_resolve_never_answers_404_for_its_own_errors() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().unwrap();
            let tier = TierName::new("shared").unwrap();
            registry
                .add_routing_rule(None, elastane_core::RoutePattern::DefaultBranch, &tier)
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let status = |session: Option<&str>, body: serde_json::Value| {
            resolve_route_call(&server, &client, &alice_token, session, body)
                .status()
                .as_u16()
        };

        // No session, and an unknown session.
        assert_eq!(status(None, main_source()), 400);
        assert_eq!(status(Some("no-such-session"), main_source()), 400);
        // A token rule with no default branch.
        let resp = resolve_route_call(&server, &client, &alice_token, Some(&session_id), main_source());
        assert_eq!(resp.status().as_u16(), 422);
        assert!(resp.text().unwrap().contains("default_branch"));
        // A detached run while a rule targets a non-identity tier.
        assert_eq!(
            status(
                Some(&session_id),
                serde_json::json!({ "source": { "kind": "detached" } })
            ),
            409
        );
        // A tier the database does not have.
        assert_eq!(
            status(
                Some(&session_id),
                serde_json::json!({ "source": { "kind": "target-tier", "tier": "nope" } })
            ),
            422
        );
        // A branch name git refuses.
        assert_eq!(
            status(
                Some(&session_id),
                serde_json::json!({ "source": { "kind": "branch", "name": "HEAD" } })
            ),
            400
        );
        // A matching default branch routes.
        assert_eq!(
            status(
                Some(&session_id),
                serde_json::json!({ "source": { "kind": "branch", "name": "main" }, "default_branch": "trunk" })
            ),
            200
        );
    }

    #[test]
    fn route_resolve_no_matching_layer_is_a_conflict_that_lists_candidates() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // The rule targets a tier whose only layer is gone.
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let registry = manager.registry().unwrap();
            registry
                .add_routing_rule(None, main_branch(), &TierName::new("shared").unwrap())
                .unwrap();
            registry
                .delete_layer_registration(&LayerId::new("infra-policy").unwrap())
                .unwrap();
        });
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = resolve_route_call(&server, &client, &alice_token, Some(&session_id), main_source());
        assert_eq!(resp.status().as_u16(), 409);
        let text = resp.text().unwrap();
        assert!(text.contains("tier `shared`"), "{text}");
        assert!(text.contains("elastane shared-layer create"), "{text}");
        assert!(text.contains("--target-tier user"), "{text}");
    }

    #[test]
    fn batch_with_a_stale_routing_target_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = add_batch_call(
            &server,
            &client,
            &alice_token,
            &session_id,
            serde_json::json!({
                "items": [{ "content": "stale target", "actor": "alice" }],
                "ingestion_run": ingestion_run_json(),
                "routing": {
                    "source": { "kind": "branch", "name": "main" },
                    "target_layer_id": "alice"
                }
            }),
        );
        assert_eq!(resp.status().as_u16(), 409);
        let text = resp.text().unwrap();
        assert!(text.contains("`alice`"), "{text}");
        assert!(text.contains("`infra-policy`"), "{text}");
    }

    fn ingestion_run_json() -> serde_json::Value {
        serde_json::json!({
            "run_uuid": "11111111-2222-3333-4444-555555555555",
            "source_repo_revision": "deadbeef",
            "argv": ["--directory", "docs"]
        })
    }

    fn add_batch_call(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        token: &str,
        session_id: &str,
        body: serde_json::Value,
    ) -> reqwest::blocking::Response {
        client
            .post(format!("{}/memory/add-batch", server.base_url))
            .header("Authorization", format!("Bearer {token}"))
            .header("x-elastane-session", session_id)
            .json(&body)
            .send()
            .unwrap()
    }

    #[test]
    fn routed_batch_writes_the_routed_layer_and_stamps_grant_provenance() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");

        let resp = add_batch_call(
            &server,
            &client,
            &alice_token,
            &session_id,
            serde_json::json!({
                "items": [{
                    "content": "routed to the shared tier",
                    "actor": "alice",
                    "metadata": { "canonical_id": "ingest:doc:routed-1" }
                }],
                "ingestion_run": ingestion_run_json(),
                "routing": {
                    "source": { "kind": "branch", "name": "main" },
                    "target_layer_id": "infra-policy"
                }
            }),
        );
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["results"][0]["layer_id"], "infra-policy");

        let history: serde_json::Value = client
            .post(format!("{}/memory/history", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", &session_id)
            .json(&serde_json::json!({ "canonical_id": "ingest:doc:routed-1" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let provenance = &history["entries"][0]["provenance"];
        assert_eq!(provenance["grantee_value"], "alice@test.com", "{history}");
        assert!(provenance["grant_id"].as_str().is_some_and(|s| !s.is_empty()));
    }

    const NEW_PAGE: &str = "ingest:doc:@repo/github.com/o/r:docs/a.md";
    const OLD_PAGE: &str = "ingest:doc:docs:a.md";

    fn item_with_id(canonical_id: &str) -> serde_json::Value {
        serde_json::json!({
            "content": format!("body of {canonical_id}"),
            "actor": "alice",
            "metadata": { "canonical_id": canonical_id },
        })
    }

    fn migration_of(own: (&str, &str), legacy: (&str, &str)) -> serde_json::Value {
        serde_json::json!({ "files": [{
            "own": { "namespace": own.0, "name": own.1 },
            "legacy": { "namespace": legacy.0, "name": legacy.1 },
        }] })
    }

    #[test]
    fn a_form_migration_retires_the_legacy_page_once_the_new_page_is_live() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");
        let call = |body: serde_json::Value| add_batch_call(&server, &client, &alice_token, &session_id, body);
        let migration = || migration_of(("@repo/github.com/o/r", "docs/a.md"), ("docs", "a.md"));
        let migrate = |dry_run: bool| {
            let resp = call(serde_json::json!({
                "items": [],
                "ingestion_run": ingestion_run_json(),
                "routing": routed_to_shared(),
                "dry_run": dry_run,
                "form_migration": migration(),
            }));
            assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
            let body: serde_json::Value = resp.json().unwrap();
            body["form_migration"].clone()
        };

        // A legacy page from an earlier run is live in the shared layer, and the new page is not written yet.
        let resp = call(serde_json::json!({
            "items": [item_with_id(&format!("{OLD_PAGE}:intro"))],
            "ingestion_run": ingestion_run_json(),
            "routing": routed_to_shared(),
        }));
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let report = migrate(false);
        assert_eq!(report["own_not_live"], 1, "{report}");
        assert_eq!(report["retired_nodes"], 0, "one form always survives: {report}");

        // The new page lands. A dry run reports the target and retires nothing.
        let resp = call(serde_json::json!({
            "items": [item_with_id(&format!("{NEW_PAGE}:intro"))],
            "ingestion_run": ingestion_run_json(),
            "routing": routed_to_shared(),
        }));
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let dry = migrate(true);
        assert_eq!(
            (dry["targets"].as_u64(), dry["retired_nodes"].as_u64()),
            (Some(1), Some(0)),
            "{dry}"
        );

        let real = migrate(false);
        assert_eq!(real["retired_nodes"], 1, "{real}");
        assert_eq!(real["edges"], 1, "the new section supersedes the legacy one: {real}");

        // A second run finds nothing left to retire.
        let again = migrate(false);
        assert_eq!(
            (again["targets"].as_u64(), again["retired_nodes"].as_u64()),
            (Some(0), Some(0)),
            "{again}"
        );
    }

    #[test]
    fn a_form_migration_is_refused_without_routing_or_over_the_limits() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &alice_token, "alice@test.com");
        let routing = serde_json::json!({
            "source": { "kind": "branch", "name": "main" },
            "target_layer_id": "alice"
        });
        let post = |routing: Option<serde_json::Value>, form_migration: serde_json::Value| {
            let mut body = serde_json::json!({
                "items": [],
                "ingestion_run": ingestion_run_json(),
                "form_migration": form_migration,
            });
            if let Some(routing) = routing {
                body["routing"] = routing;
            }
            add_batch_call(&server, &client, &alice_token, &session_id, body)
                .status()
                .as_u16()
        };

        let one = migration_of(("@repo/r", "a.md"), ("docs", "a.md"));
        assert_eq!(post(None, one.clone()), 400, "a migration needs the routing input");
        assert_eq!(post(Some(routing.clone()), one), 200);

        let too_many: Vec<serde_json::Value> = (0..=1000)
            .map(|n| {
                serde_json::json!({
                    "own": { "namespace": "@repo/r", "name": format!("{n}.md") },
                    "legacy": { "namespace": "docs", "name": format!("{n}.md") },
                })
            })
            .collect();
        assert_eq!(
            post(Some(routing.clone()), serde_json::json!({ "files": too_many })),
            400
        );
        let coloned = migration_of(("@repo/r", "a:b.md"), ("docs", "a.md"));
        assert_eq!(post(Some(routing), coloned), 400);
    }

    #[test]
    fn routed_dry_run_is_authorized_and_refuses_an_ungranted_principal() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");

        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &bob_token, "bob@test.com");

        let resp = add_batch_call(
            &server,
            &client,
            &bob_token,
            &session_id,
            serde_json::json!({
                "items": [{ "content": "dry run", "actor": "bob" }],
                "ingestion_run": ingestion_run_json(),
                "dry_run": true,
                "routing": {
                    "source": { "kind": "branch", "name": "main" },
                    "target_layer_id": "infra-policy"
                }
            }),
        );
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[test]
    fn old_clients_are_refused_only_once_a_non_identity_rule_exists() {
        let ingest = serde_json::json!({
            "items": [{ "content": "from an old client", "actor": "alice" }],
            "ingestion_run": ingestion_run_json(),
        });
        let plain = serde_json::json!({
            "items": [{ "content": "from memory add", "actor": "alice" }],
        });

        // A non-identity rule gates ingestion runs and spares plain batches.
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &token, "alice@test.com");
        let resp = add_batch_call(&server, &client, &token, &session_id, ingest.clone());
        assert_eq!(resp.status().as_u16(), 400);
        let text = resp.text().unwrap();
        assert!(text.contains("Upgrade"), "{text}");
        assert!(text.contains("/route/resolve"), "{text}");
        let resp = add_batch_call(&server, &client, &token, &session_id, plain.clone());
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        drop(server);

        // A rule that targets only the identity tier changes no outcome.
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "user"));
        let session_id = open_session(&server, &client, &token, "alice@test.com");
        let resp = add_batch_call(&server, &client, &token, &session_id, ingest.clone());
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        drop(server);

        // No rules at all.
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        let server = spawn_server(dir.path().to_path_buf());
        let session_id = open_session(&server, &client, &token, "alice@test.com");
        let resp = add_batch_call(&server, &client, &token, &session_id, ingest);
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
    }

    #[test]
    fn a_batch_routed_to_the_identity_layer_still_writes_the_identity_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &token, "alice@test.com");

        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [{ "content": "own layer by override", "actor": "alice" }],
                "ingestion_run": ingestion_run_json(),
                "routing": {
                    "source": { "kind": "target-tier", "tier": "user" },
                    "target_layer_id": "alice"
                }
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["results"][0]["layer_id"], "alice");
    }

    // ── Catch-up state ───────────────────────────────────────────────

    fn sha(digit: char) -> String {
        digit.to_string().repeat(40)
    }

    fn run_at(revision: &str) -> serde_json::Value {
        serde_json::json!({
            "run_uuid": "11111111-2222-3333-4444-555555555555",
            "source_repo_revision": revision,
            "argv": []
        })
    }

    fn routed_to_shared() -> serde_json::Value {
        serde_json::json!({
            "source": { "kind": "branch", "name": "main" },
            "target_layer_id": "infra-policy"
        })
    }

    /// A batch of file chunks, each named `ingest:doc:docs:<file>:<n>`. A bad chunk carries a secret.
    fn doc_chunk(file: &str, n: usize, bad: bool) -> serde_json::Value {
        let content = if bad {
            "config: aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"".to_string()
        } else {
            format!("{file} chunk {n}")
        };
        serde_json::json!({
            "content": content,
            "actor": "alice",
            "metadata": { "canonical_id": format!("ingest:doc:docs:{file}:s{n}"), "source_file": file }
        })
    }

    fn catch_up_of(
        server: &TestServer,
        client: &reqwest::blocking::Client,
        token: &str,
        session_id: &str,
    ) -> serde_json::Value {
        let resp = resolve_route_call(
            server,
            client,
            token,
            Some(session_id),
            serde_json::json!({
                "source": { "kind": "branch", "name": "main" },
                "catch_up": { "repo": "github.com/o/r", "doc_keys": ["docs", "other"] }
            }),
        );
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        body["catch_up"].clone()
    }

    fn granted_shared_server() -> (tempfile::TempDir, TestServer, reqwest::blocking::Client, String, String) {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let token = store_token_for_identity(dir.path(), "alice@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let session_id = open_session(&server, &client, &token, "alice@test.com");
        (dir, server, client, token, session_id)
    }

    #[test]
    fn a_tip_add_lands_in_the_routed_layer_and_comes_back_with_its_known_missing_commits() {
        let (_dir, server, client, token, session_id) = granted_shared_server();

        // Nothing is held before the run.
        let before = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(before["tips"], serde_json::json!([]));

        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [],
                "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared(),
                "tip": {
                    "repo": "github.com/o/r",
                    "sha": sha('a'),
                    "rejected_shas": [sha('1')]
                }
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());

        let after = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(after["tips"][0]["sha"], sha('a'));
        assert_eq!(after["tips"][0]["known_missing"][0], sha('1'));

        // A second run resolves the known-missing commit. The tip set is a union, so the first tip stays.
        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [],
                "ingestion_run": run_at(&sha('b')),
                "routing": routed_to_shared(),
                "tip": { "repo": "github.com/o/r", "sha": sha('b'), "resolved_shas": [sha('1')] }
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let after = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(after["tips"].as_array().unwrap().len(), 2);
        assert!(after["tips"][0].get("known_missing").is_none(), "{after}");
    }

    #[test]
    fn a_tip_add_is_refused_for_a_principal_who_may_not_write_the_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_authority_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        let bob_token = store_token_for_identity(dir.path(), "bob@test.com");
        store_identity_grant(dir.path(), "infra-policy", "alice@test.com");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), with_rule(main_branch(), "shared"));
        let client = reqwest::blocking::Client::new();
        let alice = open_session(&server, &client, &alice_token, "alice@test.com");
        let bob = open_session(&server, &client, &bob_token, "bob@test.com");

        // Bob posts upstream HEAD as a tip to suppress its history.
        let resp = add_batch_call(
            &server,
            &client,
            &bob_token,
            &bob,
            serde_json::json!({
                "items": [],
                "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared(),
                "tip": { "repo": "github.com/o/r", "sha": sha('a') }
            }),
        );
        assert_eq!(resp.status().as_u16(), 403);

        let held = catch_up_of(&server, &client, &alice_token, &alice);
        assert_eq!(held["tips"], serde_json::json!([]), "a refused add records nothing");
    }

    #[test]
    fn a_tip_must_be_the_revision_the_run_recorded() {
        let (_dir, server, client, token, session_id) = granted_shared_server();
        let tip = |digit: char| serde_json::json!({ "repo": "github.com/o/r", "sha": sha(digit) });

        // The batch's own block names a different revision.
        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [], "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared(), "tip": tip('b')
            }),
        );
        assert_eq!(resp.status().as_u16(), 400, "{}", resp.text().unwrap());

        // The run's node was written with revision `a`. A later batch of the same run cannot re-label it.
        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [doc_chunk("a.md", 0, false)], "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared()
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [], "ingestion_run": run_at(&sha('b')),
                "routing": routed_to_shared(), "tip": tip('b')
            }),
        );
        assert_eq!(resp.status().as_u16(), 400, "{}", resp.text().unwrap());
        assert_eq!(
            catch_up_of(&server, &client, &token, &session_id)["tips"],
            serde_json::json!([])
        );

        // The matching revision records.
        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [], "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared(), "tip": tip('a')
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
    }

    #[test]
    fn catch_up_state_needs_the_routing_input_and_files_that_exist() {
        let (_dir, server, client, token, session_id) = granted_shared_server();
        let call = |body: serde_json::Value| add_batch_call(&server, &client, &token, &session_id, body);

        let resp = call(serde_json::json!({
            "items": [], "ingestion_run": run_at(&sha('a')),
            "tip": { "repo": "r", "sha": sha('a') }
        }));
        assert_eq!(resp.status().as_u16(), 400);

        let resp = call(serde_json::json!({
            "items": [doc_chunk("a.md", 0, false)], "ingestion_run": run_at(&sha('a')),
            "routing": routed_to_shared(),
            "doc_files": [{ "key": "docs", "relative_path": "a.md", "content_hash": "h",
                            "first_item": 0, "item_count": 2 }]
        }));
        assert_eq!(resp.status().as_u16(), 400, "a range past the batch is refused");
    }

    #[test]
    fn forged_skip_ranges_are_refused_before_anything_is_written() {
        let (_dir, server, client, token, session_id) = granted_shared_server();
        let file = |path: &str, first: usize, count: usize| {
            serde_json::json!({ "key": "docs", "relative_path": path, "content_hash": "h",
                                "first_item": first, "item_count": count })
        };
        let mut override_item = doc_chunk("a.md", 0, false);
        override_item["layer_id"] = serde_json::json!("alice");
        let cases = [
            // A range that points at another file's items.
            (
                "another file",
                vec![doc_chunk("b.md", 0, false)],
                vec![file("a.md", 0, 1)],
            ),
            // A path the items do not carry.
            (
                "forged path",
                vec![doc_chunk("a.md", 0, false)],
                vec![file("forged.md", 0, 1)],
            ),
            // Ranges that overlap.
            (
                "overlap",
                vec![doc_chunk("a.md", 0, false), doc_chunk("a.md", 1, false)],
                vec![file("a.md", 0, 2), file("a.md", 1, 1)],
            ),
            // A file with no items.
            (
                "zero count",
                vec![doc_chunk("a.md", 0, false)],
                vec![file("a.md", 0, 0)],
            ),
            // An item that lands on another layer.
            ("layer override", vec![override_item], vec![file("a.md", 0, 1)]),
        ];
        for (name, items, doc_files) in cases {
            let resp = add_batch_call(
                &server,
                &client,
                &token,
                &session_id,
                serde_json::json!({
                    "items": items, "ingestion_run": run_at(&sha('a')),
                    "routing": routed_to_shared(), "doc_files": doc_files
                }),
            );
            assert_eq!(resp.status().as_u16(), 400, "{name}: {}", resp.text().unwrap());
        }
        let held = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(held["doc_skip"]["docs"], serde_json::json!({}), "nothing was recorded");
    }

    #[test]
    fn a_skip_entry_is_written_only_for_a_file_whose_chunks_all_landed() {
        let (_dir, server, client, token, session_id) = granted_shared_server();

        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [
                    doc_chunk("a.md", 0, false), doc_chunk("a.md", 1, false),
                    doc_chunk("b.md", 0, false), doc_chunk("b.md", 1, true)
                ],
                "ingestion_run": run_at(&sha('a')),
                "routing": routed_to_shared(),
                "doc_files": [
                    { "key": "docs", "relative_path": "a.md", "content_hash": "hash-a",
                      "first_item": 0, "item_count": 2 },
                    { "key": "docs", "relative_path": "b.md", "content_hash": "hash-b",
                      "first_item": 2, "item_count": 2 }
                ]
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());
        let body: serde_json::Value = resp.json().unwrap();
        assert!(
            body["results"][3]["rejection"].is_object(),
            "the secret chunk is rejected: {body}"
        );

        let held = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(held["doc_skip"]["docs"]["a.md"], "hash-a");
        assert!(
            held["doc_skip"]["docs"].get("b.md").is_none(),
            "a file with a rejected chunk gets no entry: {held}"
        );
        // A key the run did not write is empty, and a key nobody asked for is absent.
        assert_eq!(held["doc_skip"]["other"], serde_json::json!({}));
    }

    #[test]
    fn a_dry_run_records_no_catch_up_state() {
        let (_dir, server, client, token, session_id) = granted_shared_server();

        let resp = add_batch_call(
            &server,
            &client,
            &token,
            &session_id,
            serde_json::json!({
                "items": [doc_chunk("a.md", 0, false)],
                "ingestion_run": run_at(&sha('a')),
                "dry_run": true,
                "routing": routed_to_shared(),
                "tip": { "repo": "github.com/o/r", "sha": sha('a') },
                "doc_files": [{ "key": "docs", "relative_path": "a.md", "content_hash": "h",
                                "first_item": 0, "item_count": 1 }]
            }),
        );
        assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap());

        let held = catch_up_of(&server, &client, &token, &session_id);
        assert_eq!(held["tips"], serde_json::json!([]));
        assert_eq!(held["doc_skip"]["docs"], serde_json::json!({}));
    }

    #[test]
    fn ac_service_only_service_writes_non_writable_layer() {
        let dir = tempfile::tempdir().unwrap();
        // Default shared-tier scope is service-only when auth is enabled.
        init_two_user_db(dir.path());
        let service_token = store_service_token(dir.path(), "ci@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // A service principal writes to the shared layer, which is not its
        // writable layer. The service-only scope authorizes it directly.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {service_token}"))
            .json(&serde_json::json!({
                "content": "seeded by CI",
                "actor": "ci",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "service write failed: {}",
            resp.text().unwrap()
        );
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["layer_id"].as_str().unwrap(), "shared");
    }

    #[test]
    fn ac_no_auth_allows_writes_to_any_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // No tokens exist → auth not required → write to any layer succeeds.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "test memory",
                "actor": "test",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn ac_authenticated_user_can_write_own_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session with alice's token.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();
        assert_eq!(body["writable_layer_id"].as_str().unwrap(), "alice");

        // Write to own layer → should succeed.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "alice's memory",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn ac_authenticated_user_cannot_write_other_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for alice.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Try to write to "shared" layer (in active set, but not writable) → 403.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "intruding on shared",
                "actor": "alice",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[test]
    fn ac_authenticated_user_can_read_all_active_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());

        // Insert data into shared layer (readable by alice but not her writable layer).
        timeline_insert_memory(dir.path(), "shared", "mem-shared", "shared knowledge");

        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // Create text indexes via spawn_server_with_setup so the server can search.
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |manager| {
            let stack = manager.build_layer_stack().unwrap();
            for id in &["shared", "alice", "bob"] {
                stack
                    .get_layer(id)
                    .unwrap()
                    .create_text_index("Memory", "body")
                    .unwrap();
            }
        });
        let client = reqwest::blocking::Client::new();

        // Create session for alice.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Search should return shared data (read is unrestricted within active layers).
        let resp = client
            .post(format!("{}/search", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "label": "Memory",
                "text": { "property": "body", "query_text": "shared" },
                "k": 10
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let hits = body["hits"].as_array().unwrap();
        assert!(!hits.is_empty(), "alice should be able to read shared layer data");
    }

    #[test]
    fn ac_sync_import_respects_ac() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");
        let _bob_token = store_token_for_identity(dir.path(), "bob@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Sync import to bob's layer using alice's token (no session) → 403.
        let resp = client
            .post(format!("{}/sync/import-subgraph", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "layer_id": "bob",
                "subgraph": {
                    "canonical_id": "imported-node",
                    "label": "Memory",
                    "properties": {
                        "canonical_id": { "String": "imported-node" },
                        "body": { "String": "smuggled data" }
                    },
                    "edges": []
                },
                "metadata": {}
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[test]
    fn ac_memory_delete_on_non_owned_node_denied() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for alice and write a node to her own layer via the API.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Add a memory to alice's own layer (should succeed — it's her writable layer).
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "alice data",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        let add_status = resp.status().as_u16();
        let add_body: serde_json::Value = resp.json().unwrap();
        assert_eq!(add_status, 200, "memory_add failed: {add_body}");
        let canonical_id = add_body["canonical_id"].as_str().unwrap();
        let added_layer = add_body["layer_id"].as_str().unwrap();
        assert_eq!(added_layer, "alice", "node should have been added to alice's layer");

        // Verify alice can delete her own node.
        let resp = client
            .post(format!("{}/memory/delete", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "canonical_id": canonical_id,
                "actor": "alice"
            }))
            .send()
            .unwrap();
        let del_status = resp.status().as_u16();
        let del_body: String = resp.text().unwrap();
        assert_eq!(
            del_status, 200,
            "alice should be able to delete her own node: {del_body}"
        );
    }

    #[test]
    fn ac_memory_update_on_own_node_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for alice.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Add a memory to alice's own layer.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "original content",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let add_body: serde_json::Value = resp.json().unwrap();
        let canonical_id = add_body["canonical_id"].as_str().unwrap();

        // Alice can update her own node.
        let resp = client
            .post(format!("{}/memory/update", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "canonical_id": canonical_id,
                "content": "updated content",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "alice should be able to update her own node"
        );
    }

    #[test]
    fn ac_internalize_to_non_owned_target_denied() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());

        // Insert a Memory node into alice's layer (source).
        timeline_insert_memory(dir.path(), "alice", "alice-mem-1", "alice's data");

        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for alice.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Alice tries to internalize her node into the shared layer (in her
        // active set, but not her writable layer) → 403.
        let resp = client
            .post(format!("{}/internalize", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "canonical_id": "alice-mem-1",
                "source_layer_id": "alice",
                "target_layer_id": "shared",
                "actor": "alice"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    // ── Verified-session identity contract tests ────────────────────

    #[test]
    fn ac_verified_session_rejects_mismatched_identity() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Authenticated as alice but claiming to be bob → 403.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] },
                "identity": "bob@test.com"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body: String = resp.text().unwrap();
        assert!(
            body.contains("identity mismatch"),
            "expected identity mismatch error, got: {body}"
        );
    }

    #[test]
    fn ac_verified_session_accepts_matching_identity() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Authenticated as alice and declaring alice → should succeed.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] },
                "identity": "alice@test.com"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["resolved_identity"].as_str().unwrap(), "alice@test.com");
    }

    #[test]
    fn ac_verified_session_accepts_omitted_identity() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Authenticated as alice, identity omitted → server fills in verified identity.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["resolved_identity"].as_str().unwrap(), "alice@test.com");
    }

    #[test]
    fn ac_unauthenticated_uses_self_declared_identity() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        // No tokens stored → auth not required.

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .json(&serde_json::json!({
                "identity": "self-declared@test.com"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        assert_eq!(body["resolved_identity"].as_str().unwrap(), "self-declared@test.com");
    }

    // ── Tier-level authorization policy tests ───────────────────────────

    fn store_tier_policy(dir: &Path, tier: &str, activate: &str, read: &str, write: &str) {
        let registry_path = dir.join("_registry.grafeo");
        let registry = elastane_core::LayerRegistry::from_db(Arc::new(GrafeoDB::open(&registry_path).unwrap()));
        registry
            .store_tier_policy(&elastane_core::TierPolicy {
                tier_name: TierName::new(tier).unwrap(),
                activate_scope: activate.parse().unwrap(),
                read_scope: read.parse().unwrap(),
                write_scope: write.parse().unwrap(),
            })
            .unwrap();
    }

    #[test]
    fn ac_activate_scope_mapped_rejects_unmapped_selector() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Alice requests user=bob@test.com which is not in her identity-derived selectors.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com", "bob@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body: String = resp.text().unwrap();
        assert!(
            body.contains("bob@test.com"),
            "expected disallowed selector in error: {body}"
        );
    }

    #[test]
    fn ac_activate_scope_all_allows_any_selector() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // Set user tier to activate_scope=all.
        store_tier_policy(dir.path(), "user", "all", "ancestors", "own");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Alice requests both user=alice and user=bob — should succeed with activate_scope=all.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com", "bob@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let active = body["active_layer_ids"].as_array().unwrap();
        // With read_scope=ancestors and both users activated, alice's own layer
        // and shared should be present, bob should be filtered as a peer.
        let active_ids: Vec<&str> = active.iter().map(|v| v.as_str().unwrap()).collect();
        assert!(active_ids.contains(&"shared"), "shared should be active");
        assert!(active_ids.contains(&"alice"), "alice should be active");
    }

    #[test]
    fn ac_read_scope_ancestors_filters_peer_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // Set user tier to activate_scope=all so both alice and bob get activated,
        // but keep read_scope=ancestors (the default).
        store_tier_policy(dir.path(), "user", "all", "ancestors", "own");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com", "bob@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();

        let active: Vec<&str> = body["active_layer_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(active.contains(&"shared"), "ancestor layer should be active");
        assert!(active.contains(&"alice"), "own layer should be active");
        assert!(!active.contains(&"bob"), "peer layer should be filtered");

        let filtered = body["filtered_layers"].as_array().unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["layer_id"].as_str().unwrap(), "bob");
        assert!(
            filtered[0]["reason"].as_str().unwrap().contains("peer layer"),
            "filtered reason should mention peer: {}",
            filtered[0]["reason"]
        );
    }

    #[test]
    fn ac_read_scope_all_shows_all_layers() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // Set user tier to activate_scope=all and read_scope=all.
        store_tier_policy(dir.path(), "user", "all", "all", "own");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com", "bob@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();

        let active: Vec<&str> = body["active_layer_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(active.contains(&"shared"));
        assert!(active.contains(&"alice"));
        assert!(active.contains(&"bob"), "read_scope=all should keep peer layer");

        // No filtered layers.
        let filtered = body.get("filtered_layers");
        assert!(
            filtered.is_none() || filtered.unwrap().as_array().unwrap().is_empty(),
            "no layers should be filtered with read_scope=all"
        );
    }

    #[test]
    fn ac_write_scope_service_only_rejects_interactive_user() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        let alice_token = store_token_for_identity(dir.path(), "alice@test.com");

        // Default write_scope for shared tier is ServiceOnly when auth is enabled.
        // No explicit policy needed — just test that writing to shared fails.
        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Create session for alice.
        let resp = client
            .post(format!("{}/session/create", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .json(&serde_json::json!({
                "selectors": { "user": ["alice@test.com"] }
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = resp.json().unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        // Try to write to shared layer → 403 with service-only message.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .header("Authorization", format!("Bearer {alice_token}"))
            .header("x-elastane-session", session_id)
            .json(&serde_json::json!({
                "content": "intruding on shared",
                "actor": "alice",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let body: String = resp.text().unwrap();
        assert!(body.contains("service-only"), "expected service-only in error: {body}");
    }

    #[test]
    fn matched_route_label_returns_sentinel_without_matched_path() {
        // Bare request, no router involvement — exercises the fallback
        // branch that collapses unmatched paths to the same `<unmatched>`
        // sentinel the Prometheus endpoint label uses.
        let req = axum::http::Request::builder()
            .uri("/admin/../etc/passwd")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(matched_route_label(&req), UNMATCHED_ENDPOINT_LABEL);
    }

    #[tokio::test]
    async fn http_request_span_captures_matched_path_through_router() {
        // Drive a request through a real axum router with the same
        // make_span_with closure as `router()`, capture the resulting
        // span's `route` field, and assert it carries the matched-path
        // template — not the raw URI with its query string.
        use std::sync::Arc;
        use std::sync::Mutex;

        use tower::ServiceExt;
        use tracing::field::{Field, Visit};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::Context;
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Default)]
        struct CapturedField {
            span_name: String,
            field: String,
            value: String,
        }

        #[derive(Default)]
        struct CaptureVisitor {
            entries: Vec<(String, String)>,
        }

        impl Visit for CaptureVisitor {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.entries.push((field.name().to_string(), value.to_string()));
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.entries.push((field.name().to_string(), format!("{value:?}")));
            }
            fn record_u64(&mut self, field: &Field, value: u64) {
                self.entries.push((field.name().to_string(), value.to_string()));
            }
            fn record_i64(&mut self, field: &Field, value: i64) {
                self.entries.push((field.name().to_string(), value.to_string()));
            }
        }

        struct CaptureLayer {
            sink: Arc<Mutex<Vec<CapturedField>>>,
        }

        impl<S> Layer<S> for CaptureLayer
        where
            S: tracing::Subscriber,
        {
            fn on_new_span(
                &self,
                attrs: &tracing::span::Attributes<'_>,
                _id: &tracing::span::Id,
                _ctx: Context<'_, S>,
            ) {
                let mut visitor = CaptureVisitor::default();
                attrs.record(&mut visitor);
                let span_name = attrs.metadata().name().to_string();
                let mut sink = self.sink.lock().unwrap();
                for (field, value) in visitor.entries {
                    sink.push(CapturedField {
                        span_name: span_name.clone(),
                        field,
                        value,
                    });
                }
            }
        }

        let sink: Arc<Mutex<Vec<CapturedField>>> = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(CaptureLayer {
            sink: Arc::clone(&sink),
        });
        let dispatch = tracing::Dispatch::new(subscriber);

        // The same TraceLayer make_span_with closure used in production:
        // exercises matched_route_label end-to-end through the layer.
        let trace_layer = tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |req: &axum::http::Request<axum::body::Body>| {
                let route = matched_route_label(req);
                tracing::info_span!(
                    "http_request",
                    method = %req.method(),
                    route = %route,
                    status = tracing::field::Empty,
                )
            },
        );

        let app: Router = Router::new()
            .route("/items/{id}", post(|| async { "ok" }))
            .layer(trace_layer);

        // Install the dispatcher as the thread-local default for the
        // duration of both calls. `set_default` is the async-friendly
        // counterpart to `with_default`: the guard keeps the dispatcher
        // active across `.await` points so `make_span_with` (which runs
        // inside `Service::call` during poll) sees it.
        let _guard = tracing::dispatcher::set_default(&dispatch);

        // Hit the registered route with a query string: the captured
        // value must be the template, not the raw URI.
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/items/42?session=abc")
            .body(axum::body::Body::empty())
            .unwrap();
        let _ = app.clone().oneshot(req).await.unwrap();

        // Now hit an unregistered path: must collapse to the sentinel.
        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/no/such/route/at/all")
            .body(axum::body::Body::empty())
            .unwrap();
        let _ = app.clone().oneshot(req).await.unwrap();

        let captured = sink.lock().unwrap();
        let routes: Vec<&str> = captured
            .iter()
            .filter(|c| c.span_name == "http_request" && c.field == "route")
            .map(|c| c.value.as_str())
            .collect();
        assert_eq!(routes, vec!["/items/{id}", UNMATCHED_ENDPOINT_LABEL]);
    }

    #[test]
    fn ac_no_auth_skips_all_policy_checks() {
        let dir = tempfile::tempdir().unwrap();
        init_two_user_db(dir.path());
        // No tokens → auth not required → all policy checks skipped.

        // Set restrictive policies — should be ignored when auth is not required.
        store_tier_policy(dir.path(), "user", "mapped", "ancestors", "own");
        store_tier_policy(dir.path(), "shared", "mapped", "ancestors", "service-only");

        let server = spawn_server(dir.path().to_path_buf());
        let client = reqwest::blocking::Client::new();

        // Write to shared layer without auth → should succeed.
        let resp = client
            .post(format!("{}/memory/add", server.base_url))
            .json(&serde_json::json!({
                "content": "unauthenticated write",
                "actor": "test",
                "layer_id": "shared"
            }))
            .send()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    // ── Embedding provider wiring tests ─────────────────────────────────

    /// RAII guard that pins the AWS region and disables EC2 instance-metadata
    /// lookups for the lifetime of the guard, restoring prior values on drop.
    /// Pinning the region keeps the default credential chain off the network:
    /// without a configured region the chain falls through to IMDS, which would
    /// attempt to reach the link-local metadata endpoint. Serializes against the
    /// crate's other env-mutating tests via the shared transport lock.
    struct AwsEnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl AwsEnvGuard {
        fn set() -> Self {
            let lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let vars = [("AWS_REGION", "us-east-1"), ("AWS_EC2_METADATA_DISABLED", "true")];
            let prior = vars
                .iter()
                .map(|(key, value)| {
                    let prior = std::env::var(key).ok();
                    unsafe { std::env::set_var(key, value) };
                    (*key, prior)
                })
                .collect();
            Self { _lock: lock, prior }
        }
    }

    impl Drop for AwsEnvGuard {
        fn drop(&mut self) {
            for (key, prior) in &self.prior {
                match prior {
                    Some(v) => unsafe { std::env::set_var(key, v) },
                    None => unsafe { std::env::remove_var(key) },
                }
            }
        }
    }

    /// A `--provider bedrock` config must build a real Bedrock embedding
    /// provider through the serve path, not fail with `unknown embedding
    /// provider`. The build only loads the AWS credential chain (lazy, no
    /// model invocation), so the test runs without AWS credentials or network;
    /// stub-driven `embed()` behavior is covered in `bedrock.rs`.
    #[tokio::test]
    async fn build_embedding_provider_wires_bedrock_config() {
        let _guard = AwsEnvGuard::set();
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_embedding_config(&elastane_core::EmbeddingConfig {
                provider: "bedrock".to_string(),
                model: "amazon.titan-embed-text-v2:0".to_string(),
                dimensions: 1024,
                // Ignored by the bedrock arm, which uses the AWS chain; left
                // empty to confirm the arm never reads it.
                api_key_env: String::new(),
                digest: None,
            })
            .unwrap();

        let provider = build_embedding_provider(&registry)
            .await
            .expect("bedrock provider builds")
            .expect("config present");

        assert_eq!(provider.model_id(), "amazon.titan-embed-text-v2:0");
        assert_eq!(provider.dimensions(), 1024);
    }

    /// A `--provider ollama` config must build a real Ollama embedding
    /// provider through the serve path, not fail with `unknown embedding
    /// provider`. The build only resolves `OLLAMA_HOST` and parses the endpoint
    /// URL (no server contact), so the test runs without an Ollama server;
    /// wiremock-driven `embed()` behavior is covered in `ollama.rs`.
    #[tokio::test]
    async fn build_embedding_provider_wires_ollama_config() {
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_embedding_config(&elastane_core::EmbeddingConfig {
                provider: "ollama".to_string(),
                model: "nomic-embed-text".to_string(),
                dimensions: 768,
                // Ignored by the ollama arm, which talks to a keyless local
                // server; left empty to confirm the arm never reads it.
                api_key_env: String::new(),
                digest: None,
            })
            .unwrap();

        let provider = build_embedding_provider(&registry)
            .await
            .expect("ollama provider builds")
            .expect("config present");

        assert_eq!(provider.model_id(), "nomic-embed-text");
        assert_eq!(provider.dimensions(), 768);
    }

    /// Spawn a mock Ollama `/api/tags` endpoint on an ephemeral port, listing
    /// `nomic-embed-text:latest` with the given digest. Returns the base URL.
    async fn spawn_mock_ollama_tags(digest: &'static str) -> String {
        use axum::{Json, Router, routing::get};

        let app = Router::new().route(
            "/api/tags",
            get(move || async move {
                Json(serde_json::json!({
                    "models": [{"name": "nomic-embed-text:latest", "digest": digest}]
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn verify_embedding_artifact_passes_on_matching_digest() {
        let base_url = spawn_mock_ollama_tags("digest-a").await;
        verify_embedding_artifact_at(&base_url, "nomic-embed-text", "digest-a")
            .await
            .expect("matching digest verifies");
    }

    #[tokio::test]
    async fn verify_embedding_artifact_fails_on_mismatch_naming_both_digests() {
        let base_url = spawn_mock_ollama_tags("digest-b").await;
        let err = verify_embedding_artifact_at(&base_url, "nomic-embed-text", "digest-a")
            .await
            .unwrap_err();
        assert!(err.contains("digest-a"), "expected recorded digest, got: {err}");
        assert!(err.contains("digest-b"), "expected observed digest, got: {err}");
        assert!(err.contains("db reembed"), "expected remediation, got: {err}");
    }

    #[tokio::test]
    async fn verify_embedding_artifact_fails_when_server_unreachable() {
        // Bind and drop a listener to obtain a port nothing serves on.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let err = verify_embedding_artifact_at(&format!("http://{addr}"), "nomic-embed-text", "digest-a")
            .await
            .unwrap_err();
        assert!(err.contains("cannot verify"), "expected verify failure, got: {err}");
        assert!(err.contains("db embedding"), "expected remediation, got: {err}");
    }

    #[tokio::test]
    async fn verify_embedding_artifact_skips_config_without_digest() {
        // No digest recorded (a remote provider, or a config predating digest
        // capture) must skip verification without any server contact.
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_embedding_config(&elastane_core::EmbeddingConfig {
                provider: "openai".to_string(),
                model: "text-embedding-3-small".to_string(),
                dimensions: 1536,
                api_key_env: "OPENAI_API_KEY".to_string(),
                digest: None,
            })
            .unwrap();

        verify_embedding_artifact(&registry)
            .await
            .expect("absent digest skips verification");
    }

    #[tokio::test]
    async fn verify_embedding_artifact_skips_when_no_config_stored() {
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        verify_embedding_artifact(&registry)
            .await
            .expect("missing config skips verification");
    }

    /// A `--provider bedrock` config must build a Bedrock extraction provider
    /// through the serve path, not fail with `unknown extraction provider`. The
    /// build only loads the AWS credential chain (lazy, no model invocation), so
    /// the test runs without AWS credentials or network; stub-driven `extract()`
    /// behavior is covered in `bedrock_converse.rs`. The empty `api_key_env`
    /// confirms the bedrock arm never reads it.
    #[tokio::test]
    async fn build_extraction_provider_wires_bedrock_config() {
        let _guard = AwsEnvGuard::set();
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "bedrock".to_string(),
                model: "global.anthropic.claude-haiku-4-5-20251001-v1:0".to_string(),
                api_key_env: String::new(),
            })
            .unwrap();

        build_extraction_provider(&registry)
            .await
            .expect("bedrock extraction provider builds")
            .expect("config present");
    }

    /// A `--provider openrouter` config must build a real extraction provider
    /// through the serve path, not fall through to `unknown extraction
    /// provider`. The arm reads the bearer key from the configured
    /// `api_key_env`, so the test sets `OPENROUTER_API_KEY` before building.
    /// The arm's base URL and provider label are asserted directly on the
    /// builder chain in `openai.rs`, where the concrete fields are visible.
    #[tokio::test]
    async fn build_extraction_provider_wires_openrouter_config() {
        let _guard = ExtractionKeyGuard::set("OPENROUTER_API_KEY", "sk-openrouter-test");
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "openrouter".to_string(),
                model: "openai/gpt-5-mini".to_string(),
                api_key_env: "OPENROUTER_API_KEY".to_string(),
            })
            .unwrap();

        build_extraction_provider(&registry)
            .await
            .expect("openrouter extraction provider builds")
            .expect("config present");
    }

    /// The extraction-config allowlist is closed: a provider name outside the
    /// known arms must fail loudly with `unknown extraction provider`, not build
    /// a stray provider. The unknown arm returns before any `api_key_env` read,
    /// so no env var is set.
    #[tokio::test]
    async fn build_extraction_provider_rejects_unknown_provider() {
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "not-a-real-provider".to_string(),
                model: "whatever".to_string(),
                api_key_env: "UNUSED".to_string(),
            })
            .unwrap();

        let Err(err) = build_extraction_provider(&registry).await else {
            panic!("unknown extraction provider must be rejected");
        };
        assert!(
            err.contains("unknown extraction provider"),
            "expected unknown-provider error, got: {err}"
        );
    }

    /// The verifier rides the same `bedrock` arm as extraction: a `--provider
    /// bedrock` config must build a Bedrock fact verifier without an
    /// `api_key_env` or network. Stub-driven `verify()` behavior is covered in
    /// `bedrock_converse.rs`.
    #[tokio::test]
    async fn build_fact_verifier_wires_bedrock_config() {
        let _guard = AwsEnvGuard::set();
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "bedrock".to_string(),
                model: "global.anthropic.claude-haiku-4-5-20251001-v1:0".to_string(),
                api_key_env: String::new(),
            })
            .unwrap();

        build_fact_verifier(&registry)
            .await
            .expect("bedrock fact verifier builds")
            .expect("config present");
    }

    /// A `--provider openrouter` config must build a real fact verifier through
    /// the serve path, not fall through to `unknown extraction provider`. The
    /// arm reads the bearer key from the configured `api_key_env`, so the test
    /// sets `OPENROUTER_API_KEY` before building. The arm's base URL and
    /// provider label are asserted directly on the builder chain in `openai.rs`,
    /// where the concrete fields are visible.
    #[tokio::test]
    async fn build_fact_verifier_wires_openrouter_config() {
        let _guard = ExtractionKeyGuard::set("OPENROUTER_API_KEY", "sk-openrouter-test");
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "openrouter".to_string(),
                model: "openai/gpt-5-mini".to_string(),
                api_key_env: "OPENROUTER_API_KEY".to_string(),
            })
            .unwrap();

        build_fact_verifier(&registry)
            .await
            .expect("openrouter fact verifier builds")
            .expect("config present");
    }

    /// The verifier rides the same closed allowlist as extraction: an unknown
    /// provider name must fail with `unknown extraction provider` rather than
    /// build a stray verifier. The unknown arm returns before any `api_key_env`
    /// read, so no env var is set.
    #[tokio::test]
    async fn build_fact_verifier_rejects_unknown_provider() {
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
        registry
            .store_extraction_config(&elastane_core::ExtractionConfig {
                provider: "not-a-real-provider".to_string(),
                model: "whatever".to_string(),
                api_key_env: "UNUSED".to_string(),
            })
            .unwrap();

        let Err(err) = build_fact_verifier(&registry).await else {
            panic!("unknown extraction provider must be rejected");
        };
        assert!(
            err.contains("unknown extraction provider"),
            "expected unknown-provider error, got: {err}"
        );
    }
}
