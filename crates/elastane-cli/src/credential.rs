use std::sync::Arc;

use base64::Engine;
use elastane_core::auth::{Credential, resolve_credential};
use serde::{Deserialize, Serialize};

use crate::CliResult;
use crate::oidc::{OidcError, RefreshTokenParams, TokenRefreshExchanger, TokenResponse};

const SERVICE_NAME: &str = "elastane";
const ENV_VAR_NAME: &str = "ELASTANE_API_KEY";

/// Keychain service under which an interactive `elastane login` session is
/// stored. It is deliberately distinct from [`SERVICE_NAME`] so a login session
/// and a `credential store` static key can coexist for the same instance URL
/// without colliding.
const LOGIN_SERVICE_NAME: &str = "elastane-login";

/// Env var naming the shell command `elastane connect` runs to mint a bearer
/// token. The value is a command line (config, not a secret), so it may also
/// live in `.elastane.toml` — see [`crate::project_config::load_credential_command`].
const CREDENTIAL_COMMAND_ENV: &str = "ELASTANE_CREDENTIAL_COMMAND";

/// Resolve a credential for a remote server URL.
///
/// Checks `ELASTANE_API_KEY` env var first, then the system keychain keyed by
/// the normalized server URL.
pub(crate) fn resolve_remote_credential(server_url: &str) -> Option<Credential> {
    let env_val = std::env::var(ENV_VAR_NAME).ok();
    let normalized = normalize_server_url(server_url);
    resolve_credential(&normalized, env_val.as_deref(), keychain_get)
}

/// Resolve a source-system credential for a connector run.
///
/// A connector authenticates to its *source* wiki, not to an Elastane server, so
/// the secret is a different token than `ELASTANE_API_KEY`. It still flows
/// through the one audited path: the named environment variable first (the env
/// var *name* is connector config, not a secret), then the OS keychain keyed by
/// the normalized source URL. Returns `None` when neither is present, leaving the
/// caller to decide whether the source needs authentication.
// Consumed by the connectors that authenticate to a source system; kept ready
// ahead of the first one, the same staged-scaffold pattern the interface uses.
#[allow(dead_code)]
pub(crate) fn resolve_connector_credential(source_url: &str, env_var_name: &str) -> Option<Credential> {
    let env_val = std::env::var(env_var_name).ok();
    let normalized = normalize_server_url(source_url);
    resolve_credential(&normalized, env_val.as_deref(), keychain_get)
}

/// Resolve the client secret an RFC 7662 introspection call presents to the IdP.
///
/// The secret follows the project's secret-handling rule: never plaintext on
/// disk. Only the env var *name* is config; the value comes from that named
/// environment variable first, then the OS keychain keyed by the (normalized)
/// introspection endpoint. Returns `None` when neither holds a value, leaving the
/// caller to decide whether the endpoint requires authentication.
pub(crate) fn resolve_introspection_secret(endpoint: &str, env_var_name: &str) -> Option<String> {
    let env_val = std::env::var(env_var_name).ok();
    let normalized = normalize_server_url(endpoint);
    match resolve_credential(&normalized, env_val.as_deref(), keychain_get)? {
        Credential::BearerToken(secret) => Some(secret),
    }
}

/// Resolve a provider API key by its configured env-var name.
///
/// Embedding- and extraction-provider credentials follow the same env → keychain
/// chain as every other secret in the binary. The env-var value wins; when it is
/// unset, the OS keychain is consulted under an entry keyed by that exact env-var
/// name (e.g. `OPENAI_API_KEY`). Returns `None` when neither holds a value.
pub(crate) fn resolve_provider_api_key(env_var_name: &str) -> Option<String> {
    let env_val = std::env::var(env_var_name).ok();
    resolve_provider_api_key_with(env_var_name, env_val.as_deref(), keychain_get)
}

/// Testable core of [`resolve_provider_api_key`] with an injected keychain lookup.
///
/// The env-var name doubles as the keychain key (no URL normalization — a
/// provider key has no server URL), so the lookup receives it verbatim.
fn resolve_provider_api_key_with(
    env_var_name: &str,
    env_val: Option<&str>,
    keychain: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    match resolve_credential(env_var_name, env_val, keychain)? {
        Credential::BearerToken(secret) => Some(secret),
    }
}

/// Resolve the credential command `elastane connect` runs to mint a token.
///
/// The command line is configuration, not a secret, so it follows the same
/// env → `.elastane.toml` → none chain the instance setting uses: the
/// `ELASTANE_CREDENTIAL_COMMAND` env var wins, then `[defaults] credential_command`
/// from the project config. Returns `None` (and the static `ELASTANE_API_KEY` /
/// keychain chain remains the zero-config default) when neither is set.
pub(crate) fn resolve_credential_command(project_config_path: Option<&std::path::Path>) -> CliResult<Option<String>> {
    if let Ok(val) = std::env::var(CREDENTIAL_COMMAND_ENV) {
        if !val.is_empty() {
            return Ok(Some(val));
        }
    }
    if let Some(path) = project_config_path {
        if let Some(cmd) = crate::project_config::load_credential_command(path)? {
            return Ok(Some(cmd));
        }
    }
    Ok(None)
}

/// Runs a configured shell command to fetch a fresh bearer token.
///
/// `elastane connect` holds one of these for the lifetime of a session when a
/// credential command is configured, re-running it when the server rejects the
/// current token with a 401 so short-lived IdP tokens stay usable without an
/// embedded OAuth client.
#[derive(Clone)]
pub(crate) struct CredentialRefresher {
    command: String,
}

impl CredentialRefresher {
    pub(crate) fn new(command: String) -> Self {
        Self { command }
    }

    /// Run the command via `sh -c`, returning its trimmed stdout as the token.
    ///
    /// The command is executed on a blocking thread (the workspace `tokio` has
    /// no `process` feature). A non-zero exit, a spawn failure, or empty output
    /// is an error; the token itself is never logged.
    pub(crate) async fn fetch(&self) -> Result<String, String> {
        let command = self.command.clone();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&command)
                .stdin(std::process::Stdio::null())
                .output()
        })
        .await
        .map_err(|e| format!("credential command task panicked: {e}"))?
        .map_err(|e| format!("failed to run credential command: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("credential command failed: {}", stderr.trim()));
        }

        let token = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if token.is_empty() {
            return Err("credential command produced no token on stdout".to_string());
        }
        Ok(token)
    }
}

/// A source that mints a fresh bearer token for the transport's refresh seam.
///
/// The transport calls it on an HTTP 401 to renew a rejected token and retry the
/// request once. Both a configured credential command and an interactive login
/// session implement it, so a single seam keeps interactive sessions alive across
/// short-lived IdP tokens without a parallel refresh subsystem.
#[async_trait::async_trait]
pub(crate) trait BearerRefresher: Send + Sync {
    async fn refresh(&self) -> Result<String, String>;
}

#[async_trait::async_trait]
impl BearerRefresher for CredentialRefresher {
    async fn refresh(&self) -> Result<String, String> {
        self.fetch().await
    }
}

/// The proactive-refresh leeway. A cached bearer within this many seconds of its
/// expiry is renewed before use rather than risking a request that arrives just
/// after the token lapses.
const REFRESH_LEEWAY_SECS: i64 = 60;

/// A failure encountered while refreshing a login session.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RefreshError {
    #[error("the login session has no refresh token; run `elastane login` to sign in again")]
    NoRefreshToken,
    #[error("login session expired — run `elastane login` to sign in again")]
    SessionExpired,
    #[error("the identity provider returned no access token when refreshing the session")]
    NoAccessToken,
    #[error(
        "the identity provider returned no ID token when refreshing the session; run `elastane login` to sign in again"
    )]
    NoIdToken,
    #[error("could not refresh the login session: {0}")]
    Exchange(String),
    #[error("could not cache the refreshed login session: {0}")]
    Persist(String),
}

/// Sink that writes a refreshed session back to durable storage (the keychain in
/// production). Injected so [`LoginSessionRefresher`] is testable without one.
type SessionPersist = Box<dyn Fn(&LoginSession) -> Result<(), String> + Send + Sync>;

/// A [`BearerRefresher`] backed by an interactive login session.
///
/// It renews the session's short-lived bearer with the OAuth refresh-token grant
/// (RFC 6749 §6) and persists a rotated refresh token back to the keychain. The
/// session sits behind a mutex because a refresh mutates it — a new access token,
/// a new expiry, and possibly a new refresh token. The persist hook is injected so
/// the refresher is testable without a live keychain; production stores the session
/// with [`store_login_session`].
pub(crate) struct LoginSessionRefresher {
    exchanger: Arc<dyn TokenRefreshExchanger>,
    session: tokio::sync::Mutex<LoginSession>,
    persist: SessionPersist,
}

impl LoginSessionRefresher {
    pub(crate) fn new(
        session: LoginSession,
        exchanger: Arc<dyn TokenRefreshExchanger>,
        persist: SessionPersist,
    ) -> Self {
        Self {
            exchanger,
            session: tokio::sync::Mutex::new(session),
            persist,
        }
    }

    /// The bearer to seed a fresh transport with.
    ///
    /// Returns the cached access token unless it is missing or within
    /// [`REFRESH_LEEWAY_SECS`] of its expiry, in which case it refreshes first.
    /// This is the proactive half of the refresh policy; the transport's 401 retry
    /// is the reactive fallback.
    pub(crate) async fn initial_bearer(&self, now: i64) -> Result<String, RefreshError> {
        {
            let session = self.session.lock().await;
            if let Some(bearer) = session.bearer() {
                if !bearer.is_empty() && !bearer_near_expiry(session.expires_at, now) {
                    return Ok(bearer.to_string());
                }
            }
        }
        self.refresh_now(now).await
    }

    /// Run the refresh-token grant, merge and persist the renewed session, and
    /// return the new access token. Forces a refresh regardless of the cached
    /// token's expiry, so it is also the body of [`BearerRefresher::refresh`].
    async fn refresh_now(&self, now: i64) -> Result<String, RefreshError> {
        let mut session = self.session.lock().await;
        let refresh_token = session.refresh_token.clone().ok_or(RefreshError::NoRefreshToken)?;
        let response = self
            .exchanger
            .refresh_token(RefreshTokenParams {
                token_endpoint: &session.token_endpoint,
                client_id: &session.client_id,
                refresh_token: &refresh_token,
                scopes: &session.scopes,
            })
            .await
            .map_err(|e| match e {
                OidcError::InvalidGrant => RefreshError::SessionExpired,
                other => RefreshError::Exchange(other.to_string()),
            })?;

        // Select the fresh bearer for the session's mode. The refresh response
        // must carry the token being presented; a missing one means the session
        // cannot be renewed without a new login.
        let bearer = match session.bearer_type {
            BearerType::Access => response.access_token.clone().ok_or(RefreshError::NoAccessToken)?,
            BearerType::Id => response.id_token.clone().ok_or(RefreshError::NoIdToken)?,
        };
        session.expires_at = bearer_expiry(session.bearer_type, &response, now);
        // Merge the renewed tokens, keeping the cached value when the response
        // omits one. An IdP may rotate the refresh token on use.
        if let Some(access_token) = response.access_token {
            session.access_token = access_token;
        }
        if let Some(id_token) = response.id_token {
            session.id_token = Some(id_token);
        }
        if let Some(rotated) = response.refresh_token {
            session.refresh_token = Some(rotated);
        }
        if response.token_type.is_some() {
            session.token_type = response.token_type;
        }

        (self.persist)(&session).map_err(RefreshError::Persist)?;
        Ok(bearer)
    }
}

#[async_trait::async_trait]
impl BearerRefresher for LoginSessionRefresher {
    async fn refresh(&self) -> Result<String, String> {
        self.refresh_now(elastane_core::now_epoch_secs())
            .await
            .map_err(|e| e.to_string())
    }
}

/// Whether a bearer with the given expiry is close enough to `exp` to renew now.
///
/// A session with no known expiry is treated as not near expiry — the reactive
/// 401 retry still covers a token the server rejects.
fn bearer_near_expiry(expires_at: Option<i64>, now: i64) -> bool {
    match expires_at {
        Some(exp) => now + REFRESH_LEEWAY_SECS >= exp,
        None => false,
    }
}

/// Store a credential in the system keychain, keyed by normalized server URL.
pub(crate) fn keychain_store(server_url: &str, token: &str) -> Result<(), String> {
    let normalized = normalize_server_url(server_url);
    let entry =
        keyring::Entry::new(SERVICE_NAME, &normalized).map_err(|e| format!("failed to create keychain entry: {e}"))?;
    entry
        .set_password(token)
        .map_err(|e| format!("failed to store credential in keychain: {e}"))
}

/// Delete a credential from the system keychain.
pub(crate) fn keychain_delete(server_url: &str) -> Result<(), String> {
    let normalized = normalize_server_url(server_url);
    let entry =
        keyring::Entry::new(SERVICE_NAME, &normalized).map_err(|e| format!("failed to create keychain entry: {e}"))?;
    entry
        .delete_credential()
        .map_err(|e| format!("failed to delete credential from keychain: {e}"))
}

fn keychain_get(server_url: &str) -> Option<String> {
    let entry = keyring::Entry::new(SERVICE_NAME, server_url).ok()?;
    entry.get_password().ok()
}

/// Look up a stored static API key for a server URL, skipping the env var.
///
/// [`resolve_remote_credential`] bundles the env var and the keychain. The login
/// session must sit *between* those two in the resolution order, so this exposes
/// the keychain-only half for the resolution path to use below it.
pub(crate) fn keychain_static_credential(server_url: &str) -> Option<String> {
    let normalized = normalize_server_url(server_url);
    match resolve_credential(&normalized, None, keychain_get)? {
        Credential::BearerToken(token) => Some(token),
    }
}

/// Which token the login session presents to the server as its bearer.
///
/// The access token is the OAuth-correct API credential for IdPs that mint a JWT
/// access token for a configured audience (Okta, Auth0, Entra). The ID token is
/// the escape hatch for IdPs whose access tokens are opaque (e.g. Google), kept
/// behind a flag rather than a provider branch in the flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum BearerType {
    /// Present the OAuth access token (the default).
    #[default]
    Access,
    /// Present the OIDC ID token.
    Id,
}

impl BearerType {
    /// The wire/config name: `"access"` or `"id"`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            BearerType::Access => "access",
            BearerType::Id => "id",
        }
    }

    /// Parse a wire/config name back into a [`BearerType`]; unknown values yield
    /// `None` so a caller can fall back to the default.
    pub(crate) fn from_wire(s: &str) -> Option<BearerType> {
        match s {
            "access" => Some(BearerType::Access),
            "id" => Some(BearerType::Id),
            _ => None,
        }
    }
}

/// Decode an ID token's `exp` claim (epoch seconds) without verifying its
/// signature. The value is used only to schedule a proactive refresh, never for
/// a trust decision — the server validates the bearer.
fn id_token_exp(id_token: &str) -> Option<i64> {
    let payload_b64 = id_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("exp").and_then(serde_json::Value::as_i64)
}

/// The expiry to track for the token actually presented as the bearer.
///
/// For the access token this is `now + expires_in` (the token response's
/// lifetime). For the ID token it is the token's own `exp`, since a response's
/// `expires_in` describes the access token — falling back to `now + expires_in`
/// when the ID token carries no `exp`. Keeping expiry aligned with the presented
/// token keeps the proactive-refresh leeway meaningful in either mode.
pub(crate) fn bearer_expiry(bearer_type: BearerType, token: &TokenResponse, now: i64) -> Option<i64> {
    let from_expires_in = || token.expires_in.map(|secs| now + secs);
    match bearer_type {
        BearerType::Access => from_expires_in(),
        BearerType::Id => token
            .id_token
            .as_deref()
            .and_then(id_token_exp)
            .or_else(from_expires_in),
    }
}

/// A cached interactive OAuth login session for one instance.
///
/// The whole session — the current short-lived bearer, its refresh token, and
/// the non-secret metadata needed to refresh it — is one keychain entry keyed by
/// instance URL. It is never written to a plaintext file. `client_id`,
/// `token_endpoint`, and `scopes` are the metadata a later refresh needs; they
/// carry no secret. `identity` is a best-effort, display-only label taken from
/// the ID token and is not a trust decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LoginSession {
    /// The OIDC issuer that authenticated the user.
    pub issuer: String,
    /// The OAuth client id used for the flow (needed to refresh).
    pub client_id: String,
    /// The issuer's token endpoint (needed to refresh).
    pub token_endpoint: String,
    /// The scopes the flow requested.
    pub scopes: Vec<String>,
    /// Which token this session presents as the bearer. Absent in sessions
    /// cached before bearer selection existed, which default to the access token.
    #[serde(default)]
    pub bearer_type: BearerType,
    /// The OAuth access token. Presented as the bearer under [`BearerType::Access`];
    /// may be empty in ID-token mode when the IdP returns no access token.
    pub access_token: String,
    /// The ID token, when the flow requested `openid`. Presented as the bearer
    /// under [`BearerType::Id`].
    #[serde(default)]
    pub id_token: Option<String>,
    /// The refresh token, present only when offline access was granted.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// The token type reported by the IdP (typically `Bearer`).
    #[serde(default)]
    pub token_type: Option<String>,
    /// When the bearer expires, in epoch seconds, when the IdP reports a lifetime.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// A display-only identity label (email or subject) from the ID token.
    #[serde(default)]
    pub identity: Option<String>,
    /// When the session was obtained, in epoch seconds.
    pub obtained_at: i64,
}

impl LoginSession {
    /// The token presented to the server as the bearer: the access token under
    /// [`BearerType::Access`], the ID token under [`BearerType::Id`]. `None` when
    /// the selected token is absent (an ID-token session with no cached ID token).
    pub(crate) fn bearer(&self) -> Option<&str> {
        match self.bearer_type {
            BearerType::Access => Some(&self.access_token),
            BearerType::Id => self.id_token.as_deref(),
        }
    }
}

/// Store a login session in the system keychain, keyed by normalized instance URL.
///
/// The session is serialized to JSON and written to a single keychain slot under
/// the login service. A keychain failure is returned to the caller; there is no
/// plaintext fallback.
pub(crate) fn store_login_session(instance_url: &str, session: &LoginSession) -> Result<(), String> {
    let normalized = normalize_server_url(instance_url);
    let entry = keyring::Entry::new(LOGIN_SERVICE_NAME, &normalized)
        .map_err(|e| format!("failed to create keychain entry: {e}"))?;
    let payload = serde_json::to_string(session).map_err(|e| format!("failed to serialize login session: {e}"))?;
    entry
        .set_password(&payload)
        .map_err(|e| format!("failed to store login session in keychain: {e}"))
}

/// Fetch the stored login session for an instance, if one is cached and parses.
pub(crate) fn get_login_session(instance_url: &str) -> Option<LoginSession> {
    let normalized = normalize_server_url(instance_url);
    let entry = keyring::Entry::new(LOGIN_SERVICE_NAME, &normalized).ok()?;
    let payload = entry.get_password().ok()?;
    serde_json::from_str(&payload).ok()
}

/// Delete the stored login session for an instance.
pub(crate) fn delete_login_session(instance_url: &str) -> Result<(), String> {
    let normalized = normalize_server_url(instance_url);
    let entry = keyring::Entry::new(LOGIN_SERVICE_NAME, &normalized)
        .map_err(|e| format!("failed to create keychain entry: {e}"))?;
    entry
        .delete_credential()
        .map_err(|e| format!("failed to delete login session from keychain: {e}"))
}

/// Normalize a server URL for consistent keychain keys: strip trailing slashes.
fn normalize_server_url(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> LoginSession {
        LoginSession {
            issuer: "https://idp.example.com".to_string(),
            client_id: "cli-client".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            scopes: vec!["openid".to_string(), "offline_access".to_string()],
            bearer_type: BearerType::Access,
            access_token: "access-abc".to_string(),
            id_token: Some("id-xyz".to_string()),
            refresh_token: Some("refresh-123".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_at: Some(1_700_003_600),
            identity: Some("user@example.com".to_string()),
            obtained_at: 1_700_000_000,
        }
    }

    #[test]
    fn login_session_round_trips_through_json() {
        let session = sample_session();
        let json = serde_json::to_string(&session).unwrap();
        let parsed: LoginSession = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, session);
    }

    #[test]
    fn login_session_tolerates_absent_optional_fields() {
        // A minimal payload (no id/refresh token, no expiry, no identity) must
        // still parse so a session from an IdP that omits them is usable.
        let json = r#"{
            "issuer": "https://idp.example.com",
            "client_id": "cli-client",
            "token_endpoint": "https://idp.example.com/token",
            "scopes": ["openid"],
            "access_token": "access-abc",
            "obtained_at": 1700000000
        }"#;
        let parsed: LoginSession = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.access_token, "access-abc");
        assert!(parsed.refresh_token.is_none());
        assert!(parsed.expires_at.is_none());
        assert!(parsed.identity.is_none());
        // A session cached before bearer selection existed presents the access token.
        assert_eq!(parsed.bearer_type, BearerType::Access);
        assert_eq!(parsed.bearer(), Some("access-abc"));
    }

    #[test]
    fn bearer_type_serializes_lowercase() {
        assert_eq!(serde_json::to_string(&BearerType::Access).unwrap(), "\"access\"");
        assert_eq!(serde_json::to_string(&BearerType::Id).unwrap(), "\"id\"");
    }

    #[test]
    fn bearer_selects_the_token_for_the_mode() {
        let mut session = sample_session();
        session.bearer_type = BearerType::Access;
        assert_eq!(session.bearer(), Some("access-abc"));
        session.bearer_type = BearerType::Id;
        assert_eq!(session.bearer(), Some("id-xyz"));
        // ID mode with no cached ID token has no bearer to present.
        session.id_token = None;
        assert_eq!(session.bearer(), None);
    }

    #[test]
    fn id_token_exp_reads_the_exp_claim() {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"none"}"#);
        let claims = engine.encode(serde_json::to_vec(&serde_json::json!({ "exp": 1_700_009_999i64 })).unwrap());
        let token = format!("{header}.{claims}.");
        assert_eq!(id_token_exp(&token), Some(1_700_009_999));
        // A token without an `exp`, or one that is not a JWT, yields nothing.
        let no_exp = format!("{header}.{}.", engine.encode(br#"{"sub":"s"}"#));
        assert_eq!(id_token_exp(&no_exp), None);
        assert_eq!(id_token_exp("not-a-jwt"), None);
    }

    #[test]
    fn bearer_expiry_tracks_the_presented_token() {
        let now = 1_700_000_000;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"none"}"#);
        let claims = engine.encode(serde_json::to_vec(&serde_json::json!({ "exp": now + 900 })).unwrap());
        let id_token = format!("{header}.{claims}.");
        let token = TokenResponse {
            id_token: Some(id_token),
            access_token: Some("acc".to_string()),
            refresh_token: None,
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
        };
        // Access mode follows the response's `expires_in`.
        assert_eq!(bearer_expiry(BearerType::Access, &token, now), Some(now + 3600));
        // ID mode follows the ID token's own `exp`.
        assert_eq!(bearer_expiry(BearerType::Id, &token, now), Some(now + 900));
        // ID mode with no `exp` in the ID token falls back to `expires_in`.
        let no_exp = TokenResponse {
            id_token: Some(format!("{header}.{}.", engine.encode(br#"{"sub":"s"}"#))),
            ..token.clone()
        };
        assert_eq!(bearer_expiry(BearerType::Id, &no_exp, now), Some(now + 3600));
    }

    #[test]
    fn store_login_session_writes_without_error_under_mock_backend() {
        // Route keychain I/O through the in-memory mock. The mock persists only
        // within a single `Entry`, so this asserts the store path (serialize +
        // keychain write) succeeds, not a cross-`Entry` read-back.
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        store_login_session("https://store.example.com", &sample_session()).unwrap();
    }

    #[test]
    fn normalize_strips_trailing_slash() {
        assert_eq!(normalize_server_url("https://example.com/"), "https://example.com");
    }

    #[test]
    fn normalize_preserves_clean_url() {
        assert_eq!(normalize_server_url("https://example.com"), "https://example.com");
    }

    #[test]
    fn normalize_strips_multiple_trailing_slashes() {
        assert_eq!(normalize_server_url("https://example.com///"), "https://example.com");
    }

    // ── LoginSessionRefresher ─────────────────────────────────────────

    use std::sync::{Arc, Mutex};

    /// A scripted outcome for one refresh-token exchange.
    enum RefreshOutcome {
        Ok(TokenResponse),
        InvalidGrant,
    }

    /// A fake [`TokenRefreshExchanger`] with a canned outcome that records the
    /// refresh token it was handed.
    struct FakeRefreshExchanger {
        outcome: Mutex<RefreshOutcome>,
        seen_refresh_token: Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl TokenRefreshExchanger for FakeRefreshExchanger {
        async fn refresh_token(&self, params: RefreshTokenParams<'_>) -> Result<TokenResponse, OidcError> {
            *self.seen_refresh_token.lock().unwrap() = Some(params.refresh_token.to_string());
            match &*self.outcome.lock().unwrap() {
                RefreshOutcome::Ok(token) => Ok(token.clone()),
                RefreshOutcome::InvalidGrant => Err(OidcError::InvalidGrant),
            }
        }
    }

    fn session_with(access_token: &str, expires_at: Option<i64>, refresh_token: Option<&str>) -> LoginSession {
        LoginSession {
            issuer: "https://idp.example.com".to_string(),
            client_id: "cli-client".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            scopes: vec!["openid".to_string(), "offline_access".to_string()],
            bearer_type: BearerType::Access,
            access_token: access_token.to_string(),
            id_token: None,
            refresh_token: refresh_token.map(str::to_string),
            token_type: Some("Bearer".to_string()),
            expires_at,
            identity: Some("user@example.com".to_string()),
            obtained_at: 1_700_000_000,
        }
    }

    /// Build a refresher plus the sink that captures the persisted session.
    fn refresher_with(
        session: LoginSession,
        outcome: RefreshOutcome,
    ) -> (
        LoginSessionRefresher,
        Arc<FakeRefreshExchanger>,
        Arc<Mutex<Option<LoginSession>>>,
    ) {
        let exchanger = Arc::new(FakeRefreshExchanger {
            outcome: Mutex::new(outcome),
            seen_refresh_token: Mutex::new(None),
        });
        let sink: Arc<Mutex<Option<LoginSession>>> = Arc::new(Mutex::new(None));
        let persisted = sink.clone();
        let persist = Box::new(move |s: &LoginSession| {
            *persisted.lock().unwrap() = Some(s.clone());
            Ok(())
        });
        let refresher = LoginSessionRefresher::new(session, exchanger.clone(), persist);
        (refresher, exchanger, sink)
    }

    #[tokio::test]
    async fn initial_bearer_returns_cached_token_far_from_expiry() {
        let now = 1_700_000_000;
        let session = session_with("cached-token", Some(now + 3600), Some("r1"));
        let dummy = TokenResponse {
            id_token: None,
            access_token: Some("should-not-be-used".to_string()),
            refresh_token: None,
            token_type: None,
            expires_in: None,
        };
        let (refresher, exchanger, sink) = refresher_with(session, RefreshOutcome::Ok(dummy));

        let bearer = refresher.initial_bearer(now).await.unwrap();
        assert_eq!(bearer, "cached-token");
        // The cached token was fresh, so no refresh and no re-persist happened.
        assert!(exchanger.seen_refresh_token.lock().unwrap().is_none());
        assert!(sink.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn initial_bearer_refreshes_and_persists_rotated_token_near_expiry() {
        let now = 1_700_000_000;
        // Expiry within the leeway forces a proactive refresh.
        let session = session_with("old-token", Some(now + 30), Some("r1"));
        let response = TokenResponse {
            id_token: Some("new-id".to_string()),
            access_token: Some("new-token".to_string()),
            refresh_token: Some("r2".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
        };
        let (refresher, exchanger, sink) = refresher_with(session, RefreshOutcome::Ok(response));

        let bearer = refresher.initial_bearer(now).await.unwrap();
        assert_eq!(bearer, "new-token");
        // The grant used the stored refresh token.
        assert_eq!(exchanger.seen_refresh_token.lock().unwrap().as_deref(), Some("r1"));
        // The renewed session was persisted with the rotated refresh token and new expiry.
        let persisted = sink.lock().unwrap().clone().unwrap();
        assert_eq!(persisted.access_token, "new-token");
        assert_eq!(persisted.refresh_token.as_deref(), Some("r2"));
        assert_eq!(persisted.expires_at, Some(now + 3600));
        assert_eq!(persisted.id_token.as_deref(), Some("new-id"));
    }

    #[tokio::test]
    async fn id_mode_refresh_presents_the_id_token_and_tracks_its_expiry() {
        let now = 1_700_000_000;
        let mut session = session_with("old-access", Some(now + 30), Some("r1"));
        session.bearer_type = BearerType::Id;
        session.id_token = Some("old-id".to_string());

        // The refreshed ID token carries its own `exp`, distinct from the access
        // token's `expires_in`, so the tracked expiry must follow the ID token.
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"none"}"#);
        let claims = engine.encode(serde_json::to_vec(&serde_json::json!({ "exp": now + 900 })).unwrap());
        let new_id = format!("{header}.{claims}.");
        let response = TokenResponse {
            id_token: Some(new_id.clone()),
            access_token: Some("new-access".to_string()),
            refresh_token: Some("r2".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
        };
        let (refresher, _exchanger, sink) = refresher_with(session, RefreshOutcome::Ok(response));

        let bearer = refresher.initial_bearer(now).await.unwrap();
        // The presented bearer is the ID token, not the access token.
        assert_eq!(bearer, new_id);
        let persisted = sink.lock().unwrap().clone().unwrap();
        assert_eq!(persisted.id_token.as_deref(), Some(new_id.as_str()));
        assert_eq!(persisted.access_token, "new-access");
        // Expiry tracks the ID token's `exp`, not `now + expires_in`.
        assert_eq!(persisted.expires_at, Some(now + 900));
    }

    #[tokio::test]
    async fn id_mode_refresh_without_an_id_token_fails() {
        let now = 1_700_000_000;
        let mut session = session_with("old-access", Some(now + 30), Some("r1"));
        session.bearer_type = BearerType::Id;
        session.id_token = Some("old-id".to_string());
        let response = TokenResponse {
            id_token: None,
            access_token: Some("new-access".to_string()),
            refresh_token: None,
            token_type: None,
            expires_in: Some(3600),
        };
        let (refresher, _exchanger, sink) = refresher_with(session, RefreshOutcome::Ok(response));

        let err = refresher.initial_bearer(now).await.unwrap_err();
        assert!(matches!(err, RefreshError::NoIdToken), "got {err:?}");
        // Nothing was persisted on a failed renewal.
        assert!(sink.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn refresh_keeps_old_refresh_token_when_idp_omits_a_new_one() {
        let now = 1_700_000_000;
        let session = session_with("old-token", Some(now + 30), Some("r1"));
        let response = TokenResponse {
            id_token: None,
            access_token: Some("new-token".to_string()),
            refresh_token: None,
            token_type: None,
            expires_in: Some(3600),
        };
        let (refresher, _exchanger, sink) = refresher_with(session, RefreshOutcome::Ok(response));

        refresher.initial_bearer(now).await.unwrap();
        let persisted = sink.lock().unwrap().clone().unwrap();
        // No rotation: the original refresh token is retained.
        assert_eq!(persisted.refresh_token.as_deref(), Some("r1"));
    }

    #[tokio::test]
    async fn refresh_maps_invalid_grant_to_an_actionable_error() {
        let now = 1_700_000_000;
        let session = session_with("old-token", Some(now + 30), Some("r1"));
        let (refresher, _exchanger, _sink) = refresher_with(session, RefreshOutcome::InvalidGrant);

        let err = refresher.initial_bearer(now).await.unwrap_err();
        assert!(matches!(err, RefreshError::SessionExpired), "got {err:?}");
        assert!(err.to_string().contains("elastane login"), "got {err}");
    }

    #[tokio::test]
    async fn refresh_errors_when_the_session_has_no_refresh_token() {
        let now = 1_700_000_000;
        // Near expiry but no refresh token: renewal is impossible.
        let session = session_with("old-token", Some(now + 30), None);
        let dummy = TokenResponse {
            id_token: None,
            access_token: Some("unused".to_string()),
            refresh_token: None,
            token_type: None,
            expires_in: None,
        };
        let (refresher, _exchanger, _sink) = refresher_with(session, RefreshOutcome::Ok(dummy));

        let err = refresher.initial_bearer(now).await.unwrap_err();
        assert!(matches!(err, RefreshError::NoRefreshToken), "got {err:?}");
    }

    #[test]
    fn bearer_near_expiry_honors_the_leeway() {
        let now = 1_700_000_000;
        // Just inside the leeway → near expiry; just outside → not.
        assert!(bearer_near_expiry(Some(now + REFRESH_LEEWAY_SECS - 1), now));
        assert!(!bearer_near_expiry(Some(now + REFRESH_LEEWAY_SECS + 1), now));
        // An unknown expiry is never treated as near expiry.
        assert!(!bearer_near_expiry(None, now));
    }

    #[tokio::test]
    async fn refresher_returns_trimmed_stdout() {
        let refresher = CredentialRefresher::new("printf 'tok123\\n'".to_string());
        let token = refresher.fetch().await.unwrap();
        assert_eq!(token, "tok123");
    }

    #[tokio::test]
    async fn refresher_errors_on_nonzero_exit() {
        let refresher = CredentialRefresher::new("echo boom >&2; exit 1".to_string());
        let err = refresher.fetch().await.unwrap_err();
        assert!(err.contains("credential command failed"), "got {err}");
        assert!(err.contains("boom"), "got {err}");
    }

    #[tokio::test]
    async fn refresher_errors_on_empty_output() {
        let refresher = CredentialRefresher::new("true".to_string());
        let err = refresher.fetch().await.unwrap_err();
        assert!(err.contains("no token"), "got {err}");
    }

    #[test]
    fn resolve_credential_command_env_wins_over_config() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, "from-env") };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".elastane.toml");
        std::fs::write(&config_path, "[defaults]\ncredential_command = \"from-config\"\n").unwrap();

        let resolved = resolve_credential_command(Some(&config_path)).unwrap();
        assert_eq!(resolved.as_deref(), Some("from-env"));

        match original {
            Some(val) => unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) },
            None => unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) },
        }
    }

    #[test]
    fn resolve_credential_command_falls_back_to_config() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".elastane.toml");
        std::fs::write(&config_path, "[defaults]\ncredential_command = \"from-config\"\n").unwrap();

        let resolved = resolve_credential_command(Some(&config_path)).unwrap();
        assert_eq!(resolved.as_deref(), Some("from-config"));

        if let Some(val) = original {
            unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) };
        }
    }

    #[test]
    fn resolve_provider_api_key_prefers_env_var() {
        let key = resolve_provider_api_key_with("OPENAI_API_KEY", Some("env-key"), |_| Some("keychain-key".into()));
        assert_eq!(key.as_deref(), Some("env-key"));
    }

    #[test]
    fn resolve_provider_api_key_falls_back_to_keychain() {
        let key = resolve_provider_api_key_with("OPENAI_API_KEY", None, |name| {
            assert_eq!(name, "OPENAI_API_KEY");
            Some("keychain-key".into())
        });
        assert_eq!(key.as_deref(), Some("keychain-key"));
    }

    #[test]
    fn resolve_provider_api_key_ignores_empty_env_var() {
        let key = resolve_provider_api_key_with("OPENAI_API_KEY", Some(""), |_| Some("keychain-key".into()));
        assert_eq!(key.as_deref(), Some("keychain-key"));
    }

    #[test]
    fn resolve_provider_api_key_none_when_nothing_available() {
        let key = resolve_provider_api_key_with("OPENAI_API_KEY", None, |_| None);
        assert_eq!(key, None);
    }

    #[test]
    fn resolve_credential_command_none_when_unset() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) };

        let resolved = resolve_credential_command(None).unwrap();
        assert_eq!(resolved, None);

        if let Some(val) = original {
            unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) };
        }
    }
}
