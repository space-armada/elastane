use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::Uri;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use tower::Service;
use tracing::{debug, info};

use elastane_core::{StarterTemplate, TierHierarchy};
use elastane_engine::DatabaseManager;
use elastane_protocol::{ProjectActivationDto, SessionCreateRequest, SessionCreateResponse};

use crate::instance;
use crate::project_config;
use crate::{CliError, CliResult};

pub(crate) const DEFAULT_INSTANCE: &str = "local://default";
const SERVER_POLL_INTERVAL: Duration = Duration::from_millis(50);
const SERVER_LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Erase a concrete refresher into the trait object the transport stores.
fn box_refresher(refresher: crate::credential::CredentialRefresher) -> Box<dyn crate::credential::BearerRefresher> {
    Box::new(refresher)
}

/// The winning credential source for a remote instance's primary bearer.
///
/// [`Fallback`](PrimaryCredential::Fallback) covers the lower half of the
/// resolution order — a stored static key, then a credential command — which the
/// caller resolves only when neither higher source is present.
#[derive(Debug, PartialEq, Eq)]
enum PrimaryCredential {
    EnvKey,
    LoginSession,
    Fallback,
}

/// Pick the primary credential source by precedence: `ELASTANE_API_KEY`, then a
/// cached login session, then the static-key / credential-command fallback.
fn select_primary_credential(has_env_key: bool, has_login_session: bool) -> PrimaryCredential {
    if has_env_key {
        PrimaryCredential::EnvKey
    } else if has_login_session {
        PrimaryCredential::LoginSession
    } else {
        PrimaryCredential::Fallback
    }
}

// ---------------------------------------------------------------------------
// Unix socket HTTP connector
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct UnixConnector {
    sock_path: PathBuf,
}

impl Service<Uri> for UnixConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::UnixStream>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let path = self.sock_path.clone();
        Box::pin(async move {
            let stream = tokio::net::UnixStream::connect(path).await?;
            Ok(hyper_util::rt::TokioIo::new(stream))
        })
    }
}

pub(crate) type UnixClient = Client<UnixConnector, Full<Bytes>>;

pub(crate) fn build_unix_client(sock_path: &Path) -> UnixClient {
    Client::builder(TokioExecutor::new()).build(UnixConnector {
        sock_path: sock_path.to_path_buf(),
    })
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum Transport {
    Unix {
        client: UnixClient,
    },
    Remote {
        client: reqwest::Client,
        base_url: String,
        /// The bearer token sent on each request. Interior-mutable so the 401
        /// refresh path can swap in a freshly-minted token mid-session without
        /// rebuilding the transport.
        bearer_token: tokio::sync::Mutex<Option<String>>,
        /// When set, `post_json` re-mints the bearer and retries once on a 401,
        /// keeping interactive sessions alive across short-lived IdP tokens. Either
        /// a credential command or a login session drives this seam.
        refresher: Option<Box<dyn crate::credential::BearerRefresher>>,
    },
}

impl Transport {
    /// Build a remote transport carrying a static bearer token and no refresh
    /// hook. The interactive `connect` path constructs `Transport::Remote`
    /// directly so it can attach a [`crate::credential::CredentialRefresher`];
    /// one-shot commands use this helper.
    #[cfg(test)]
    pub(crate) fn remote_static(base_url: String, bearer_token: Option<String>) -> Self {
        Transport::Remote {
            client: reqwest::Client::new(),
            base_url,
            bearer_token: tokio::sync::Mutex::new(bearer_token),
            refresher: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Instance resolution
// ---------------------------------------------------------------------------

pub(crate) fn resolve_instance(project_config_path: Option<&Path>) -> CliResult<String> {
    if let Ok(val) = std::env::var("ELASTANE_INSTANCE")
        && !val.is_empty()
    {
        return Ok(val);
    }

    if let Some(path) = project_config_path
        && let Some(inst) = project_config::load_project_defaults(path)?
    {
        return Ok(inst);
    }

    Ok(DEFAULT_INSTANCE.to_string())
}

#[derive(Debug)]
pub(crate) enum ResolvedInstance {
    Local { db_dir: PathBuf },
    Remote { base_url: String },
}

pub(crate) fn resolve_instance_target(instance_str: &str) -> CliResult<ResolvedInstance> {
    if let Some(slug) = instance_str.strip_prefix("local://") {
        if slug.is_empty() {
            return Err(CliError::Validation {
                reason: format!("empty database slug in instance URI `{instance_str}`"),
            });
        }
        return Ok(ResolvedInstance::Local {
            db_dir: instance::resolve_local_db_dir(slug),
        });
    }

    if instance_str.starts_with("http://") || instance_str.starts_with("https://") {
        let base_url = instance_str.trim_end_matches('/').to_string();
        return Ok(ResolvedInstance::Remote { base_url });
    }

    Err(CliError::Validation {
        reason: format!(
            "unsupported instance URI scheme: `{instance_str}` \
             (expected local://slug, http://host, or https://host)"
        ),
    })
}

// ---------------------------------------------------------------------------
// Database auto-creation
// ---------------------------------------------------------------------------

/// Translate engine errors raised during a local-instance open into the
/// CLI-friendly variants. `LockHeld` becomes `LocalDbLocked` (carrying the
/// actionable `--instance http(s)://...` hint); `UninitializedDatabase`
/// becomes `CliError::UninitializedDatabase` so callers don't repeat the
/// match; the two storage-format errors gain a `migrate-storage` hint. Every
/// other engine error is wrapped through `CliError::Engine`.
pub(crate) fn map_local_open_error(err: elastane_engine::Error) -> CliError {
    match err {
        elastane_engine::Error::LockHeld { path, holder } => CliError::LocalDbLocked { path, holder },
        elastane_engine::Error::UninitializedDatabase { path } => CliError::UninitializedDatabase { path },
        elastane_engine::Error::LegacyStorageFormat { path } => CliError::LegacyStorageFormat { path },
        elastane_engine::Error::InterruptedMigration { path } => CliError::InterruptedMigration { path },
        other => CliError::Engine(other),
    }
}

/// Open an already-initialised project database under the advisory lock,
/// translating lock-busy and uninitialised cases into actionable CLI errors.
pub(crate) fn open_existing(db_dir: &Path) -> CliResult<DatabaseManager> {
    DatabaseManager::open_existing(db_dir).map_err(map_local_open_error)
}

/// Acquire the advisory lock and read the registry without opening per-layer
/// databases. Use for pure read paths that only need registry metadata.
#[cfg(test)]
pub(crate) fn open_locked(db_dir: &Path) -> CliResult<DatabaseManager> {
    DatabaseManager::open_locked(db_dir).map_err(map_local_open_error)
}

/// Open (or create) a project database with a caller-supplied hierarchy,
/// acquiring the advisory lock. Use at init time when no persisted hierarchy
/// is required to exist yet.
pub(crate) fn open_with_registry(db_dir: &Path, hierarchy: TierHierarchy) -> CliResult<DatabaseManager> {
    DatabaseManager::open_with_registry(db_dir, hierarchy).map_err(map_local_open_error)
}

pub(crate) fn ensure_database_exists(db_dir: &Path) -> CliResult<()> {
    if elastane_engine::registry_present(db_dir) {
        return Ok(());
    }

    std::fs::create_dir_all(db_dir).map_err(|e| CliError::Server {
        reason: format!("failed to create database directory `{}`: {e}", db_dir.display()),
    })?;

    let template = StarterTemplate::from_name("personal").expect("personal template exists");
    let hierarchy = template.tier_hierarchy();
    let tier_configs = template.tier_config_map();

    let manager = open_with_registry(db_dir, hierarchy.clone())?;
    if let Some(registry) = manager.registry()
        && registry.load_hierarchy()?.is_none()
    {
        registry.store_hierarchy(&hierarchy, &tier_configs)?;
    }

    info!(db_dir = %db_dir.display(), "created database");
    Ok(())
}

// ---------------------------------------------------------------------------
// Server detection and auto-launch
// ---------------------------------------------------------------------------

pub(crate) async fn is_server_running(sock_path: &Path) -> bool {
    tokio::net::UnixStream::connect(sock_path).await.is_ok()
}

pub(crate) fn launch_server(db_dir: &Path) -> CliResult<()> {
    let exe = std::env::current_exe().map_err(|e| CliError::Server {
        reason: format!("failed to determine current executable path: {e}"),
    })?;

    let mut cmd = std::process::Command::new(exe);
    cmd.args(["serve", "--socket", "--db-dir"])
        .arg(db_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    // Detach the server process into its own process group so SIGHUP from
    // the MCP client session does not propagate.
    cmd.process_group(0);

    cmd.spawn().map_err(|e| CliError::Server {
        reason: format!("failed to launch server: {e}"),
    })?;

    info!(db_dir = %db_dir.display(), "launched server");
    Ok(())
}

pub(crate) async fn wait_for_server(sock_path: &Path) -> CliResult<()> {
    let deadline = tokio::time::Instant::now() + SERVER_LAUNCH_TIMEOUT;
    loop {
        if is_server_running(sock_path).await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError::Server {
                reason: format!(
                    "server did not start within {}s (socket: {})",
                    SERVER_LAUNCH_TIMEOUT.as_secs(),
                    sock_path.display()
                ),
            });
        }
        tokio::time::sleep(SERVER_POLL_INTERVAL).await;
    }
}

// ---------------------------------------------------------------------------
// HTTP request helpers
// ---------------------------------------------------------------------------

/// Posts JSON and returns the response body, or the failure as text.
///
/// Callers that must tell one HTTP status from another use [`post_json_status`].
pub(crate) async fn post_json(
    transport: &Transport,
    path: &str,
    body: &impl Serialize,
    session_id: Option<&str>,
) -> Result<Bytes, String> {
    post_json_status(transport, path, body, session_id)
        .await
        .map_err(|failure| failure.message)
}

/// A failed POST. `status` is set when the server answered, and is `None` for any other failure.
#[derive(Debug)]
pub(crate) struct PostFailure {
    pub status: Option<u16>,
    pub message: String,
    /// The server answered 404 with no body. A handler's own 404 always carries a message, so this is a route the
    /// server does not have.
    pub route_missing: bool,
}

impl PostFailure {
    fn http(status: http::StatusCode, body: &[u8]) -> Self {
        Self {
            status: Some(status.as_u16()),
            message: format!("server returned {status}: {}", String::from_utf8_lossy(body)),
            route_missing: status == http::StatusCode::NOT_FOUND && body.is_empty(),
        }
    }
}

impl From<String> for PostFailure {
    fn from(message: String) -> Self {
        Self {
            status: None,
            message,
            route_missing: false,
        }
    }
}

/// The message for a client that calls `/page/backlinks` on a server that has no such route.
pub(crate) const BACKLINKS_UNSUPPORTED: &str =
    "the server does not have `/page/backlinks`, so it predates `page_backlinks`. Upgrade the server";

/// Like [`post_json`], but a failure carries the HTTP status. A caller can then act on a 404 without matching text.
pub(crate) async fn post_json_status(
    transport: &Transport,
    path: &str,
    body: &impl Serialize,
    session_id: Option<&str>,
) -> Result<Bytes, PostFailure> {
    match transport {
        Transport::Unix { client } => {
            let body_bytes = serde_json::to_vec(body).map_err(|e| format!("serialize request: {e}"))?;

            let mut builder = http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("http://localhost{path}"))
                .header(http::header::CONTENT_TYPE, "application/json");

            if let Some(sid) = session_id {
                builder = builder.header("x-elastane-session", sid);
            }

            let request = builder
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| format!("build request: {e}"))?;

            let response = client
                .request(request)
                .await
                .map_err(|e| format!("request failed: {e}"))?;

            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("read response body: {e}"))?
                .to_bytes();

            if !status.is_success() {
                return Err(PostFailure::http(status, &body));
            }

            Ok(body)
        }
        Transport::Remote {
            client,
            base_url,
            bearer_token,
            refresher,
        } => {
            let url = format!("{base_url}{path}");
            let payload = serde_json::to_vec(body).map_err(|e| format!("serialize request: {e}"))?;

            // Build and send a request carrying the supplied token. Borrows are
            // only held while the request is constructed; the returned future
            // owns the parsed URL, headers, and body.
            let send = |token: Option<String>| {
                let mut request = client.post(&url).header(http::header::CONTENT_TYPE, "application/json");
                if let Some(t) = &token {
                    request = request.header(http::header::AUTHORIZATION, format!("Bearer {t}"));
                }
                if let Some(sid) = session_id {
                    request = request.header("x-elastane-session", sid);
                }
                request.body(payload.clone()).send()
            };

            // Snapshot the current token without holding the lock across the send.
            let token = bearer_token.lock().await.clone();
            let response = send(token).await.map_err(|e| format!("request failed: {e}"))?;
            let status = response.status();

            // On a 401, a configured credential command re-mints the token and
            // the request is retried once, so an expired or revoked token does
            // not end an interactive session.
            if status == reqwest::StatusCode::UNAUTHORIZED
                && let Some(refresher) = refresher
            {
                let new_token = refresher.refresh().await?;
                *bearer_token.lock().await = Some(new_token.clone());
                let retry = send(Some(new_token))
                    .await
                    .map_err(|e| format!("request failed: {e}"))?;
                let retry_status = retry.status();
                let retry_body = retry.bytes().await.map_err(|e| format!("read response body: {e}"))?;
                if !retry_status.is_success() {
                    return Err(PostFailure::http(retry_status, &retry_body));
                }
                return Ok(retry_body);
            }

            let body = response.bytes().await.map_err(|e| format!("read response body: {e}"))?;
            if !status.is_success() {
                return Err(PostFailure::http(status, &body));
            }

            Ok(body)
        }
    }
}

// ---------------------------------------------------------------------------
// Session lifecycle
// ---------------------------------------------------------------------------

/// Resolves the caller's identity: `ELASTANE_USER`, then the OS user.
///
/// An `ELASTANE_USER` in the reserved shared-layer namespace fails, naming the
/// variable.
pub(crate) fn resolve_user_identity() -> CliResult<Option<String>> {
    if let Ok(val) = std::env::var("ELASTANE_USER") {
        elastane_core::reject_reserved_user_value(&val)?;
        if !val.is_empty() {
            return Ok(Some(val));
        }
    }
    // Fall back to OS username.
    #[cfg(unix)]
    {
        Ok(std::env::var("USER").ok().filter(|s| !s.is_empty()))
    }
    #[cfg(not(unix))]
    {
        Ok(None)
    }
}

pub(crate) async fn create_session(
    transport: &Transport,
    project_config_path: Option<&Path>,
) -> CliResult<Option<String>> {
    let (selectors, project_config, identity) = match project_config_path {
        Some(path) if path.exists() => {
            let (sel, cfg) = project_config::load_full_project_config(path)?;
            (sel, cfg, resolve_user_identity()?)
        }
        _ => (Default::default(), Default::default(), resolve_user_identity()?),
    };

    // Merge user identity into selectors if present and not already set.
    let mut merged_selectors = selectors;
    if let Some(ref user) = identity {
        merged_selectors
            .entry("user".to_string())
            .or_default()
            .insert(user.clone());
    }

    let request = SessionCreateRequest {
        selectors: merged_selectors,
        project: ProjectActivationDto::from(project_config),
        identity: identity.clone(),
    };

    let response_bytes = post_json(transport, "/session/create", &request, None)
        .await
        .map_err(|msg| CliError::Server {
            reason: format!("failed to create session: {msg}"),
        })?;

    let response: SessionCreateResponse = serde_json::from_slice(&response_bytes).map_err(|e| CliError::Server {
        reason: format!("failed to parse session response: {e}"),
    })?;

    info!(
        session_id = %response.session_id,
        active_layers = response.active_layer_ids.len(),
        "session created",
    );

    Ok(Some(response.session_id))
}

// ---------------------------------------------------------------------------
// Full transport setup
// ---------------------------------------------------------------------------

/// Resolve the instance, ensure the database exists (for local instances),
/// auto-launch the server if needed, build the transport, and create a session.
///
/// Returns `(Transport, Option<session_id>)`.
pub(crate) async fn connect_transport(project_config_path: Option<&Path>) -> CliResult<(Transport, Option<String>)> {
    connect_transport_with_instance(project_config_path, None).await
}

/// Like [`connect_transport`], but accepts an explicit instance override that
/// bypasses env-var and config-file resolution.
pub(crate) async fn connect_transport_with_instance(
    project_config_path: Option<&Path>,
    instance_override: Option<&str>,
) -> CliResult<(Transport, Option<String>)> {
    connect_transport_with_selectors(project_config_path, instance_override, project_config_path).await
}

/// Like [`connect_transport_with_instance`], but the session's selectors come from `selectors_config_path`.
///
/// `project_config_path` still supplies the instance and the credential command. An ingest run uses the split when
/// the file that names the routing selectors is not the one that may name the instance.
pub(crate) async fn connect_transport_with_selectors(
    project_config_path: Option<&Path>,
    instance_override: Option<&str>,
    selectors_config_path: Option<&Path>,
) -> CliResult<(Transport, Option<String>)> {
    let instance_str = match instance_override {
        Some(inst) => inst.to_string(),
        None => resolve_instance(project_config_path)?,
    };
    let target = resolve_instance_target(&instance_str)?;

    let transport = match target {
        ResolvedInstance::Local { db_dir } => {
            ensure_database_exists(&db_dir)?;
            let sock_path = db_dir.join(".elastane.sock");
            if !is_server_running(&sock_path).await {
                launch_server(&db_dir)?;
                wait_for_server(&sock_path).await?;
            }
            Transport::Unix {
                client: build_unix_client(&sock_path),
            }
        }
        ResolvedInstance::Remote { base_url } => {
            info!(base_url = %base_url, "connecting to remote instance");

            // A configured credential command both refreshes the token on a 401
            // and seeds the initial token when no higher-precedence credential is
            // present.
            let command_refresher = crate::credential::resolve_credential_command(project_config_path)?
                .map(crate::credential::CredentialRefresher::new);

            // Resolution order: ELASTANE_API_KEY, then a cached login session,
            // then a stored static key, then a credential command.
            let env_key = std::env::var("ELASTANE_API_KEY").ok().filter(|v| !v.is_empty());
            let login_session = crate::credential::get_login_session(&base_url);

            let (bearer_token, refresher): (Option<String>, Option<Box<dyn crate::credential::BearerRefresher>>) =
                match select_primary_credential(env_key.is_some(), login_session.is_some()) {
                    PrimaryCredential::EnvKey => {
                        // Top override for CI and per-invocation use. A credential
                        // command, if configured, still renews on a 401.
                        debug!(base_url = %base_url, "using ELASTANE_API_KEY");
                        (env_key, command_refresher.map(box_refresher))
                    }
                    PrimaryCredential::LoginSession => {
                        let session = login_session.expect("login session present per selection");
                        // A login session is the primary interactive credential.
                        // Warn when a credential command is also configured so the
                        // shadowing is visible rather than silent.
                        if command_refresher.is_some() {
                            eprintln!(
                                "warning: a login session and a credential command are both configured for \
                                 {base_url}; using the login session (run `elastane logout` to fall back to \
                                 the command)"
                            );
                        }
                        debug!(base_url = %base_url, "using login session");
                        let exchanger =
                            std::sync::Arc::new(crate::oidc::HttpOidcClient::new().map_err(|e| CliError::Login {
                                reason: format!("could not build the OAuth client: {e}"),
                            })?);
                        let instance_key = base_url.clone();
                        let persist = Box::new(move |s: &crate::credential::LoginSession| {
                            crate::credential::store_login_session(&instance_key, s)
                        });
                        let refresher = crate::credential::LoginSessionRefresher::new(session, exchanger, persist);
                        // Proactively refresh a bearer that is missing or near
                        // expiry before the first request; the 401 retry is the
                        // reactive fallback.
                        let now = elastane_core::now_epoch_secs();
                        let bearer = refresher
                            .initial_bearer(now)
                            .await
                            .map_err(|e| CliError::Login { reason: e.to_string() })?;
                        (Some(bearer), Some(Box::new(refresher)))
                    }
                    PrimaryCredential::Fallback => {
                        // No env key and no login session: the existing static-key-
                        // then-credential-command behavior, unchanged.
                        let static_token = crate::credential::keychain_static_credential(&base_url);
                        match (static_token, command_refresher) {
                            (Some(token), cmd) => {
                                debug!(base_url = %base_url, "using stored credential");
                                (Some(token), cmd.map(box_refresher))
                            }
                            (None, Some(cmd)) => {
                                debug!(base_url = %base_url, "minting initial credential via credential command");
                                let token = cmd.fetch().await.map_err(|reason| CliError::Server {
                                    reason: format!("failed to obtain initial credential: {reason}"),
                                })?;
                                (Some(token), Some(Box::new(cmd)))
                            }
                            (None, None) => (None, None),
                        }
                    }
                };

            Transport::Remote {
                client: reqwest::Client::new(),
                base_url,
                bearer_token: tokio::sync::Mutex::new(bearer_token),
                refresher,
            }
        }
    };

    let session_id = create_session(&transport, selectors_config_path).await?;
    Ok((transport, session_id))
}

// ---------------------------------------------------------------------------
// Admin transport — session-less variant for `/admin/*` endpoints
// ---------------------------------------------------------------------------

/// Env var carrying the one-shot bootstrap token. Mirrors the server-side
/// constant in `serve.rs`. When no normal credential is available, the admin
/// transport falls back to this so a fresh remote deployment can create its
/// first admin token without the user having to also set `ELASTANE_API_KEY`.
pub(crate) const BOOTSTRAP_TOKEN_ENV: &str = "ELASTANE_BOOTSTRAP_TOKEN";

/// Where an admin command should send its operations. Local instances bypass
/// HTTP entirely and use direct DB access; remote instances build a session-
/// less HTTP transport carrying a bearer token.
#[allow(clippy::large_enum_variant)]
pub(crate) enum AdminTarget {
    Local { db_dir: PathBuf },
    Remote(Transport),
}

/// Resolve the instance for an admin command.
///
/// For `local://` URIs this returns `AdminTarget::Local` with the resolved DB
/// directory and ensures the directory exists; it does not start a server,
/// since admin commands hitting a local DB use direct access.
///
/// For `http(s)://` URIs this builds a `Transport::Remote` with a bearer token
/// resolved from (in order): `ELASTANE_API_KEY`, the system keychain, and
/// finally `ELASTANE_BOOTSTRAP_TOKEN`. No session is created — admin endpoints
/// take only `State` + `Json`.
pub(crate) async fn connect_admin_transport(
    project_config_path: Option<&Path>,
    instance_override: Option<&str>,
) -> CliResult<AdminTarget> {
    let instance_str = match instance_override {
        Some(inst) => inst.to_string(),
        None => resolve_instance(project_config_path)?,
    };
    let target = resolve_instance_target(&instance_str)?;

    match target {
        ResolvedInstance::Local { db_dir } => {
            ensure_database_exists(&db_dir)?;
            Ok(AdminTarget::Local { db_dir })
        }
        ResolvedInstance::Remote { base_url } => {
            info!(base_url = %base_url, "connecting to remote instance");
            let credential = crate::credential::resolve_remote_credential(&base_url);
            let bearer_token = match credential {
                Some(elastane_core::Credential::BearerToken(t)) => {
                    debug!(base_url = %base_url, "using stored credential");
                    Some(t)
                }
                None => match std::env::var(BOOTSTRAP_TOKEN_ENV) {
                    Ok(boot) if !boot.is_empty() => {
                        info!(
                            env = BOOTSTRAP_TOKEN_ENV,
                            "using bootstrap token (server accepts only at /admin/token/create \
                             when no active tokens exist)",
                        );
                        Some(boot)
                    }
                    _ => None,
                },
            };
            Ok(AdminTarget::Remote(Transport::Remote {
                client: reqwest::Client::new(),
                base_url,
                bearer_token: tokio::sync::Mutex::new(bearer_token),
                // Admin commands are one-shot and rely on the static API-key /
                // bootstrap-token chain, so no credential-command refresh here.
                refresher: None,
            }))
        }
    }
}

/// Destroy an ephemeral session. Errors are silently ignored since this is
/// best-effort cleanup.
pub(crate) async fn destroy_session(transport: &Transport, session_id: &str) {
    let request = elastane_protocol::SessionDestroyRequest {
        session_id: session_id.to_string(),
    };
    let _ = post_json(transport, "/session/destroy", &request, None).await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Helpers shared between this module's tests and other modules' tests
/// (e.g. `token_cmd::tests`) that mutate the same environment variables.
#[cfg(test)]
pub(crate) mod test_support {
    /// Serializes tests that mutate the env vars consulted by `transport`
    /// (`ELASTANE_INSTANCE`, `ELASTANE_API_KEY`, `ELASTANE_BOOTSTRAP_TOKEN`)
    /// so they don't race against each other.
    pub(crate) static TRANSPORT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
}

#[cfg(test)]
mod tests {
    use super::test_support::TRANSPORT_ENV_LOCK;
    use super::*;

    #[test]
    fn a_404_with_no_body_is_a_missing_route_and_one_with_a_message_is_not() {
        assert!(PostFailure::http(http::StatusCode::NOT_FOUND, b"").route_missing);
        assert!(!PostFailure::http(http::StatusCode::NOT_FOUND, b"layer not visible").route_missing);
        assert!(!PostFailure::http(http::StatusCode::BAD_REQUEST, b"").route_missing);
        assert!(!PostFailure::from("request failed".to_owned()).route_missing);
    }

    #[test]
    fn resolve_instance_env_var_takes_precedence() {
        let _lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let original = std::env::var("ELASTANE_INSTANCE").ok();
        unsafe { std::env::set_var("ELASTANE_INSTANCE", "local://from-env") };
        let result = resolve_instance(None).unwrap();
        assert_eq!(result, "local://from-env");
        match original {
            Some(val) => unsafe { std::env::set_var("ELASTANE_INSTANCE", val) },
            None => unsafe { std::env::remove_var("ELASTANE_INSTANCE") },
        }
    }

    #[test]
    fn resolve_instance_falls_back_to_default() {
        let _lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let original = std::env::var("ELASTANE_INSTANCE").ok();
        unsafe { std::env::remove_var("ELASTANE_INSTANCE") };
        let result = resolve_instance(None).unwrap();
        assert_eq!(result, "local://default");
        if let Some(val) = original {
            unsafe { std::env::set_var("ELASTANE_INSTANCE", val) };
        }
    }

    #[test]
    fn resolve_instance_reads_project_config() {
        let _lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let original = std::env::var("ELASTANE_INSTANCE").ok();
        unsafe { std::env::remove_var("ELASTANE_INSTANCE") };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".elastane.toml");
        std::fs::write(
            &config_path,
            r#"
[defaults]
instance = "local://from-config"
"#,
        )
        .unwrap();

        let result = resolve_instance(Some(&config_path)).unwrap();
        assert_eq!(result, "local://from-config");

        if let Some(val) = original {
            unsafe { std::env::set_var("ELASTANE_INSTANCE", val) };
        }
    }

    #[test]
    fn primary_credential_prefers_env_key_over_a_login_session() {
        // ELASTANE_API_KEY keeps its top-override role even when a login session
        // and everything below it are also present.
        assert_eq!(select_primary_credential(true, true), PrimaryCredential::EnvKey);
        assert_eq!(select_primary_credential(true, false), PrimaryCredential::EnvKey);
    }

    #[test]
    fn primary_credential_prefers_a_login_session_over_the_fallback() {
        // With no env key, a cached login session wins over the static-key /
        // credential-command fallback.
        assert_eq!(select_primary_credential(false, true), PrimaryCredential::LoginSession);
    }

    #[test]
    fn primary_credential_falls_back_when_neither_is_present() {
        assert_eq!(select_primary_credential(false, false), PrimaryCredential::Fallback);
    }

    #[test]
    fn resolve_instance_target_parses_local_uri() {
        let result = resolve_instance_target("local://my-db").unwrap();
        match result {
            ResolvedInstance::Local { db_dir } => {
                assert!(db_dir.ends_with("elastane/dbs/my-db"));
            }
            _ => panic!("expected Local variant"),
        }
    }

    #[test]
    fn resolve_instance_target_parses_http_url() {
        let result = resolve_instance_target("http://localhost:9090").unwrap();
        match result {
            ResolvedInstance::Remote { base_url } => {
                assert_eq!(base_url, "http://localhost:9090");
            }
            _ => panic!("expected Remote variant"),
        }
    }

    #[test]
    fn resolve_instance_target_parses_https_url() {
        let result = resolve_instance_target("https://elastane.corp.example.com").unwrap();
        match result {
            ResolvedInstance::Remote { base_url } => {
                assert_eq!(base_url, "https://elastane.corp.example.com");
            }
            _ => panic!("expected Remote variant"),
        }
    }

    #[test]
    fn resolve_instance_target_strips_trailing_slash() {
        let result = resolve_instance_target("https://elastane.corp.example.com/").unwrap();
        match result {
            ResolvedInstance::Remote { base_url } => {
                assert_eq!(base_url, "https://elastane.corp.example.com");
            }
            _ => panic!("expected Remote variant"),
        }
    }

    #[test]
    fn resolve_instance_target_rejects_empty_slug() {
        let err = resolve_instance_target("local://").unwrap_err();
        assert!(err.to_string().contains("empty database slug"));
    }

    #[test]
    fn resolve_instance_target_rejects_unknown_scheme() {
        let err = resolve_instance_target("ftp://example.com").unwrap_err();
        assert!(err.to_string().contains("unsupported instance URI scheme"));
    }

    /// RAII helper: snapshot a set of env vars on construction, apply the
    /// requested mutations, restore the snapshot on drop. The lock guard keeps
    /// these mutations serialized across tests in this module.
    struct AdminEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl AdminEnv {
        fn new() -> Self {
            let lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let keys = ["ELASTANE_API_KEY", BOOTSTRAP_TOKEN_ENV];
            let prior = keys
                .into_iter()
                .map(|k| {
                    let v = std::env::var(k).ok();
                    unsafe { std::env::remove_var(k) };
                    (k, v)
                })
                .collect();
            Self { _lock: lock, prior }
        }

        fn set(self, key: &'static str, value: &str) -> Self {
            unsafe { std::env::set_var(key, value) };
            self
        }
    }

    impl Drop for AdminEnv {
        fn drop(&mut self) {
            for (k, v) in self.prior.drain(..) {
                match v {
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    None => unsafe { std::env::remove_var(k) },
                }
            }
        }
    }

    fn extract_remote_bearer(target: AdminTarget) -> (String, Option<String>) {
        match target {
            AdminTarget::Remote(Transport::Remote {
                base_url, bearer_token, ..
            }) => (base_url, bearer_token.into_inner()),
            AdminTarget::Remote(_) => panic!("AdminTarget::Remote must hold Transport::Remote"),
            AdminTarget::Local { .. } => panic!("expected AdminTarget::Remote, got Local"),
        }
    }

    #[tokio::test]
    async fn admin_transport_remote_uses_api_key_when_set() {
        let _env = AdminEnv::new().set("ELASTANE_API_KEY", "api-key-value");
        let target = connect_admin_transport(None, Some("https://admin.example.test"))
            .await
            .unwrap();
        let (base_url, bearer) = extract_remote_bearer(target);
        assert_eq!(base_url, "https://admin.example.test");
        assert_eq!(bearer.as_deref(), Some("api-key-value"));
    }

    #[tokio::test]
    async fn admin_transport_remote_falls_back_to_bootstrap_token() {
        let _env = AdminEnv::new().set(BOOTSTRAP_TOKEN_ENV, "boot-secret");
        let target = connect_admin_transport(None, Some("https://admin.example.test"))
            .await
            .unwrap();
        let (_, bearer) = extract_remote_bearer(target);
        assert_eq!(bearer.as_deref(), Some("boot-secret"));
    }

    #[tokio::test]
    async fn admin_transport_remote_no_credential_yields_none() {
        let _env = AdminEnv::new();
        let target = connect_admin_transport(None, Some("https://admin.example.test"))
            .await
            .unwrap();
        let (_, bearer) = extract_remote_bearer(target);
        assert!(bearer.is_none());
    }

    #[tokio::test]
    async fn admin_transport_remote_strips_trailing_slash_in_base_url() {
        let _env = AdminEnv::new();
        let target = connect_admin_transport(None, Some("https://admin.example.test/"))
            .await
            .unwrap();
        let (base_url, _) = extract_remote_bearer(target);
        assert_eq!(base_url, "https://admin.example.test");
    }

    #[test]
    fn map_local_open_error_translates_lock_held() {
        let engine_err = elastane_engine::Error::LockHeld {
            path: "/tmp/elastane-locked/.lock".to_string(),
            holder: None,
        };
        let mapped = map_local_open_error(engine_err);
        match &mapped {
            CliError::LocalDbLocked { path, holder } => {
                assert_eq!(path, "/tmp/elastane-locked/.lock");
                assert_eq!(*holder, None);
            }
            other => panic!("expected LocalDbLocked, got {other:?}"),
        }
        let display = mapped.to_string();
        assert!(
            display.contains("--instance"),
            "display missing --instance hint: {display}"
        );
        assert!(
            display.contains("/tmp/elastane-locked/.lock"),
            "display missing path: {display}"
        );
    }

    #[test]
    fn map_local_open_error_carries_the_lock_holder_pid_through() {
        // The PID is the only handle an operator has on which process to go
        // look at, so the CLI translation must not drop it.
        let engine_err = elastane_engine::Error::LockHeld {
            path: "/tmp/elastane-locked/.lock".to_string(),
            holder: Some(4242),
        };
        let mapped = map_local_open_error(engine_err);
        match &mapped {
            CliError::LocalDbLocked { holder, .. } => assert_eq!(*holder, Some(4242)),
            other => panic!("expected LocalDbLocked, got {other:?}"),
        }
        assert!(
            mapped.to_string().contains("pid 4242"),
            "display missing holder pid: {mapped}"
        );
    }

    #[test]
    fn map_local_open_error_translates_uninitialized() {
        let engine_err = elastane_engine::Error::UninitializedDatabase {
            path: "/tmp/elastane-uninit".to_string(),
        };
        let mapped = map_local_open_error(engine_err);
        match mapped {
            CliError::UninitializedDatabase { path } => {
                assert_eq!(path, "/tmp/elastane-uninit");
            }
            other => panic!("expected UninitializedDatabase, got {other:?}"),
        }
    }

    #[test]
    fn map_local_open_error_translates_legacy_storage_format() {
        let engine_err = elastane_engine::Error::LegacyStorageFormat {
            path: "/tmp/elastane/dbs/team".to_string(),
        };
        let mapped = map_local_open_error(engine_err);
        match &mapped {
            CliError::LegacyStorageFormat { path } => {
                assert_eq!(path, "/tmp/elastane/dbs/team");
            }
            other => panic!("expected LegacyStorageFormat, got {other:?}"),
        }
        let display = mapped.to_string();
        assert!(
            display.contains("migrate-storage"),
            "display missing migrate-storage hint: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/dbs/team"),
            "display missing path: {display}"
        );
    }

    #[test]
    fn map_local_open_error_translates_interrupted_migration() {
        let engine_err = elastane_engine::Error::InterruptedMigration {
            path: "/tmp/elastane/dbs/team".to_string(),
        };
        let mapped = map_local_open_error(engine_err);
        match &mapped {
            CliError::InterruptedMigration { path } => {
                assert_eq!(path, "/tmp/elastane/dbs/team");
            }
            other => panic!("expected InterruptedMigration, got {other:?}"),
        }
        let display = mapped.to_string();
        assert!(
            display.contains("migrate-storage"),
            "display missing migrate-storage hint: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/dbs/team"),
            "display missing path: {display}"
        );
    }

    #[test]
    fn map_local_open_error_wraps_other_engine_errors() {
        let engine_err = elastane_engine::Error::LockAcquisitionFailed {
            path: "/tmp/elastane/.lock".to_string(),
            reason: "permission denied".to_string(),
        };
        let mapped = map_local_open_error(engine_err);
        match mapped {
            CliError::Engine(elastane_engine::Error::LockAcquisitionFailed { path, reason }) => {
                assert_eq!(path, "/tmp/elastane/.lock");
                assert_eq!(reason, "permission denied");
            }
            other => panic!("expected Engine(LockAcquisitionFailed), got {other:?}"),
        }
    }

    #[test]
    fn remote_credential_lookup_uses_api_key_env() {
        // Locks in the wiring at `connect_transport_with_instance`'s Remote arm,
        // which feeds the bearer token to authenticated `db info`/`db layers`
        // queries. Mirrors the admin-transport coverage above for the non-admin
        // chokepoint.
        let _env = AdminEnv::new().set("ELASTANE_API_KEY", "api-key-value");
        let credential = crate::credential::resolve_remote_credential("https://example.test");
        match credential {
            Some(elastane_core::Credential::BearerToken(token)) => {
                assert_eq!(token, "api-key-value");
            }
            None => panic!("expected BearerToken, got None"),
        }
    }
}
