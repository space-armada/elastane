//! OAuth 2.0 / OIDC Authorization Code login mechanics.
//!
//! This is the OIDC *client* half — the rest of the module is a token
//! *validator*. It resolves an issuer's authorize and token endpoints from its
//! discovery document, builds the authorize-redirect URL with PKCE + state +
//! nonce, and exchanges the returned code for tokens. It backs both the browser
//! UI login (behind the `ui` feature) and the CLI `elastane login` command, so
//! it is feature-independent. The ID token that comes back is validated by
//! [`OidcValidator::validate_id_token`], so no trust decision lives here — this
//! module only drives the standard redirect handshake.
//!
//! The network steps are behind traits ([`DiscoveryProvider`], [`TokenExchanger`])
//! so the login handlers are testable against a fake IdP without a live network.

use async_trait::async_trait;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::OidcError;

/// A PKCE code verifier and its S256 challenge (RFC 7636).
///
/// The verifier is 64 hex characters (two v4 UUIDs' worth of entropy) — all
/// characters are in the unreserved set PKCE requires and the length is within
/// the 43–128 bound. The challenge is the URL-safe, unpadded base64 of the
/// verifier's SHA-256, the form sent to the authorize endpoint.
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

/// Generate a fresh PKCE verifier/challenge pair.
pub fn generate_pkce() -> Pkce {
    let verifier = format!("{:032x}{:032x}", Uuid::new_v4().as_u128(), Uuid::new_v4().as_u128());
    let challenge = pkce_challenge(&verifier);
    Pkce { verifier, challenge }
}

/// The S256 PKCE challenge for a verifier: base64url(SHA-256(verifier)).
pub fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// A fresh opaque random token (32 hex chars) for an OAuth `state` or `nonce`.
pub fn random_token() -> String {
    format!("{:032x}", Uuid::new_v4().as_u128())
}

/// Build the authorize-endpoint redirect URL for the Authorization Code flow.
///
/// Encodes `response_type=code` plus the client id, redirect URI, requested
/// scopes (space-joined), the CSRF `state`, the replay-guard `nonce`, and the
/// PKCE `code_challenge` (S256). `extra_params` are provider-specific pairs
/// (e.g. `hd`, `prompt`, `resource`/`audience`) appended after the standard
/// parameters, so a new provider is onboarded by configuration rather than a
/// branch here. Returns an error only if `endpoint` is not a parseable URL.
// The parameters are the flat set of standard OAuth authorize fields plus the
// pass-through extras; a struct would only rename the same positional values.
#[allow(clippy::too_many_arguments)]
pub fn build_authorize_url(
    endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    nonce: &str,
    code_challenge: &str,
    extra_params: &[(String, String)],
) -> Result<String, OidcError> {
    let mut url = reqwest::Url::parse(endpoint)
        .map_err(|e| OidcError::KeyResolution(format!("authorize endpoint is not a valid URL: {e}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        for (key, value) in extra_params {
            pairs.append_pair(key, value);
        }
    }
    Ok(url.to_string())
}

/// The authorize and token endpoints resolved from an issuer's discovery document.
///
/// `device_authorization_endpoint` is present only when the issuer advertises the
/// Device Authorization Grant (RFC 8628); the loopback flow ignores it and the
/// device flow errors clearly when it is absent. `revocation_endpoint` is present
/// only when the issuer advertises RFC 7009 token revocation; `elastane logout`
/// revokes the refresh token there and simply skips revocation when it is absent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
}

/// Resolves an issuer's Authorization Code endpoints from its discovery document.
/// Abstracted like [`JwksFetcher`](super::JwksFetcher) so the login flow is
/// testable without a live IdP.
#[async_trait]
pub trait DiscoveryProvider: Send + Sync {
    async fn fetch_endpoints(&self, discovery_url: &str) -> Result<OidcEndpoints, OidcError>;
}

/// Parameters for a code-for-token exchange at the token endpoint.
pub struct TokenExchangeParams<'a> {
    pub token_endpoint: &'a str,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub client_id: &'a str,
    /// The client secret for a confidential client (sent via HTTP Basic), or
    /// `None` for a public PKCE-only client.
    pub client_secret: Option<&'a str>,
    pub code_verifier: &'a str,
}

/// The token endpoint's response. Browser login consumes `id_token`; CLI login
/// also reads `access_token`, `refresh_token`, and `expires_in`. The remaining
/// fields are accepted so a spec-complete response deserializes.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenResponse {
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    /// The refresh token, present only when the request carried a scope that
    /// grants offline access (e.g. `offline_access`).
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<i64>,
}

/// Exchanges an authorization code for tokens at the token endpoint. Abstracted
/// so the callback handler is testable against a fake IdP.
#[async_trait]
pub trait TokenExchanger: Send + Sync {
    async fn exchange_code(&self, params: TokenExchangeParams<'_>) -> Result<TokenResponse, OidcError>;
}

/// Convenience bound for a transport that does both discovery and token exchange.
pub trait AuthCodeTransport: DiscoveryProvider + TokenExchanger {}
impl<T: DiscoveryProvider + TokenExchanger> AuthCodeTransport for T {}

/// Parameters for a refresh-token grant at the token endpoint (RFC 6749 §6).
pub struct RefreshTokenParams<'a> {
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub refresh_token: &'a str,
    /// Scopes to re-request; joined with spaces when non-empty. Some issuers want
    /// the original scope echoed on refresh, so it is passed through rather than
    /// hardcoded. An empty slice omits the `scope` parameter.
    pub scopes: &'a [String],
}

/// Exchanges a refresh token for a fresh access token (and possibly a rotated
/// refresh token). Abstracted like [`TokenExchanger`] so the credential-refresh
/// path is testable against a fake IdP. A revoked or expired refresh token comes
/// back as [`OidcError::InvalidGrant`]; other failures are generic errors.
#[async_trait]
pub trait TokenRefreshExchanger: Send + Sync {
    async fn refresh_token(&self, params: RefreshTokenParams<'_>) -> Result<TokenResponse, OidcError>;
}

/// Parameters for an RFC 7009 token-revocation request.
pub struct RevocationParams<'a> {
    pub revocation_endpoint: &'a str,
    /// The token to revoke — the session's refresh token, so the whole grant is
    /// invalidated at the IdP.
    pub token: &'a str,
    /// The `token_type_hint` (RFC 7009 §2.1), e.g. `refresh_token`. A hint only;
    /// the IdP may revoke regardless.
    pub token_type_hint: &'a str,
    pub client_id: &'a str,
}

/// Revokes a token at the issuer's RFC 7009 revocation endpoint. Abstracted like
/// [`TokenRefreshExchanger`] so `elastane logout` is testable against a fake IdP
/// without a live network. Revocation is best-effort at the call site: a failure
/// still lets logout clear the local session.
#[async_trait]
pub trait TokenRevoker: Send + Sync {
    async fn revoke_token(&self, params: RevocationParams<'_>) -> Result<(), OidcError>;
}

/// Parameters for a Device Authorization Grant request (RFC 8628 §3.1).
pub struct DeviceAuthorizationParams<'a> {
    pub device_authorization_endpoint: &'a str,
    pub client_id: &'a str,
    pub scopes: &'a [String],
    /// Provider-specific pairs appended to the device authorization request —
    /// the device flow's authorize step. Carries the same `--auth-param` extras
    /// (e.g. `audience`/`resource`) the loopback authorize URL does.
    pub extra_params: &'a [(String, String)],
}

/// The device authorization endpoint's response (RFC 8628 §3.2). `user_code` and
/// `verification_uri` are shown to the user; `device_code` is polled at the token
/// endpoint. The `verification_url*` aliases accept the pre-RFC field names some
/// providers still emit, without a provider branch in the core.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    #[serde(alias = "verification_url")]
    pub verification_uri: String,
    #[serde(default, alias = "verification_url_complete")]
    pub verification_uri_complete: Option<String>,
    /// Lifetime of the device/user code in seconds.
    pub expires_in: i64,
    /// Minimum seconds between token-endpoint polls; defaults to 5 when omitted.
    #[serde(default)]
    pub interval: Option<i64>,
}

/// Parameters for a device-code poll at the token endpoint (RFC 8628 §3.4).
pub struct DeviceTokenParams<'a> {
    pub token_endpoint: &'a str,
    pub device_code: &'a str,
    pub client_id: &'a str,
}

/// The outcome of one device-code poll. `Pending` and `SlowDown` are the RFC 8628
/// keep-polling signals; a terminal failure (`access_denied`, `expired_token`, or
/// an unrecognized error) comes back as an [`OidcError`] instead.
#[derive(Debug)]
pub enum DeviceTokenStatus {
    /// The user approved; tokens are available.
    Complete(Box<TokenResponse>),
    /// `authorization_pending`: keep polling at the current interval.
    Pending,
    /// `slow_down`: keep polling, but lengthen the interval.
    SlowDown,
}

/// Requests a device/user code pair from the issuer's device authorization
/// endpoint. Abstracted like [`DiscoveryProvider`] so the flow is testable.
#[async_trait]
pub trait DeviceAuthorizer: Send + Sync {
    async fn authorize_device(&self, params: DeviceAuthorizationParams<'_>) -> Result<DeviceAuthorization, OidcError>;
}

/// Polls the token endpoint for a device-code grant. Abstracted so the polling
/// loop is testable against a fake IdP without a live network.
#[async_trait]
pub trait DeviceTokenPoller: Send + Sync {
    async fn poll_device_token(&self, params: DeviceTokenParams<'_>) -> Result<DeviceTokenStatus, OidcError>;
}

/// Convenience bound for a transport that drives the whole device flow.
pub trait DeviceFlowTransport: DiscoveryProvider + DeviceAuthorizer + DeviceTokenPoller {}
impl<T: DiscoveryProvider + DeviceAuthorizer + DeviceTokenPoller> DeviceFlowTransport for T {}

/// The minimal slice of a discovery document the client flows need. The device
/// endpoint is optional: issuers that do not support the Device Authorization
/// Grant simply omit it.
#[derive(Deserialize)]
struct AuthCodeDiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
    #[serde(default)]
    revocation_endpoint: Option<String>,
}

/// Production HTTP client for the Authorization Code flow, backed by a
/// redirect-disabled reqwest client (SSRF hardening, matching the JWKS and
/// introspection clients).
pub struct HttpOidcClient {
    client: reqwest::Client,
}

impl HttpOidcClient {
    /// Build a client whose HTTP transport refuses to follow redirects.
    pub fn new() -> Result<Self, OidcError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| OidcError::KeyResolution(format!("could not build HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl DiscoveryProvider for HttpOidcClient {
    async fn fetch_endpoints(&self, discovery_url: &str) -> Result<OidcEndpoints, OidcError> {
        let resp = self
            .client
            .get(discovery_url)
            .send()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("discovery request failed: {e}")))?
            .error_for_status()
            .map_err(|e| OidcError::KeyResolution(format!("discovery endpoint returned an error: {e}")))?;
        let doc = resp
            .json::<AuthCodeDiscoveryDocument>()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("discovery document was invalid: {e}")))?;
        Ok(OidcEndpoints {
            authorization_endpoint: doc.authorization_endpoint,
            token_endpoint: doc.token_endpoint,
            device_authorization_endpoint: doc.device_authorization_endpoint,
            revocation_endpoint: doc.revocation_endpoint,
        })
    }
}

#[async_trait]
impl TokenExchanger for HttpOidcClient {
    async fn exchange_code(&self, params: TokenExchangeParams<'_>) -> Result<TokenResponse, OidcError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", params.code),
            ("redirect_uri", params.redirect_uri),
            ("client_id", params.client_id),
            ("code_verifier", params.code_verifier),
        ];
        let mut request = self.client.post(params.token_endpoint).form(&form);
        // Confidential clients authenticate with HTTP Basic; a public client sends
        // only the client_id in the body (already included above).
        if let Some(secret) = params.client_secret {
            request = request.basic_auth(params.client_id, Some(secret));
        }
        let resp = request
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("token exchange request failed: {e}")))?
            .error_for_status()
            .map_err(|e| OidcError::IntrospectionFailed(format!("token endpoint returned an error: {e}")))?;
        resp.json::<TokenResponse>()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("token response was invalid: {e}")))
    }
}

#[async_trait]
impl TokenRefreshExchanger for HttpOidcClient {
    async fn refresh_token(&self, params: RefreshTokenParams<'_>) -> Result<TokenResponse, OidcError> {
        let scope = params.scopes.join(" ");
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", params.refresh_token),
            ("client_id", params.client_id),
        ];
        if !scope.is_empty() {
            form.push(("scope", scope.as_str()));
        }
        // A refresh grant must read the body on a 4xx: RFC 6749 §5.2 delivers
        // `invalid_grant` (the token is expired or revoked) as an HTTP 400 with an
        // `error` field, and that code drives the "run `elastane login`" path, so
        // `error_for_status()` would discard the signal we need.
        let resp = self
            .client
            .post(params.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("token refresh request failed: {e}")))?;
        let is_success = resp.status().is_success();
        let body = resp
            .text()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("token refresh response was unreadable: {e}")))?;
        classify_refresh_token_response(is_success, &body)
    }
}

/// Map a refresh-grant HTTP response to a [`TokenResponse`].
///
/// A success body is the token response. On failure, `invalid_grant` becomes
/// [`OidcError::InvalidGrant`] (the caller turns it into a re-login prompt); every
/// other `error` code is a generic failure. Kept pure (status + body in, result
/// out) so the RFC 6749 §5.2 mapping is unit-testable without a network.
fn classify_refresh_token_response(is_success: bool, body: &str) -> Result<TokenResponse, OidcError> {
    if is_success {
        return serde_json::from_str::<TokenResponse>(body)
            .map_err(|e| OidcError::IntrospectionFailed(format!("token refresh response was invalid: {e}")));
    }
    let error = serde_json::from_str::<OAuthErrorBody>(body)
        .map(|b| b.error)
        .map_err(|e| OidcError::IntrospectionFailed(format!("token refresh error response was invalid: {e}")))?;
    match error.as_str() {
        "invalid_grant" => Err(OidcError::InvalidGrant),
        other => Err(OidcError::IntrospectionFailed(format!(
            "the identity provider rejected the token refresh: {other}"
        ))),
    }
}

#[async_trait]
impl TokenRevoker for HttpOidcClient {
    async fn revoke_token(&self, params: RevocationParams<'_>) -> Result<(), OidcError> {
        // A native-app client is a public PKCE client with no secret, so the
        // client_id goes in the body and there is no Basic auth (mirroring the
        // refresh grant). RFC 7009 returns 200 with an empty body on success and
        // also on an already-invalid token, so the body is discarded.
        self.client
            .post(params.revocation_endpoint)
            .form(&[
                ("token", params.token),
                ("token_type_hint", params.token_type_hint),
                ("client_id", params.client_id),
            ])
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("token revocation request failed: {e}")))?
            .error_for_status()
            .map_err(|e| OidcError::IntrospectionFailed(format!("revocation endpoint returned an error: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl DeviceAuthorizer for HttpOidcClient {
    async fn authorize_device(&self, params: DeviceAuthorizationParams<'_>) -> Result<DeviceAuthorization, OidcError> {
        let scope = params.scopes.join(" ");
        let mut form = vec![("client_id", params.client_id), ("scope", scope.as_str())];
        for (key, value) in params.extra_params {
            form.push((key.as_str(), value.as_str()));
        }
        let resp = self
            .client
            .post(params.device_authorization_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("device authorization request failed: {e}")))?
            .error_for_status()
            .map_err(|e| {
                OidcError::IntrospectionFailed(format!("device authorization endpoint returned an error: {e}"))
            })?;
        resp.json::<DeviceAuthorization>()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("device authorization response was invalid: {e}")))
    }
}

#[async_trait]
impl DeviceTokenPoller for HttpOidcClient {
    async fn poll_device_token(&self, params: DeviceTokenParams<'_>) -> Result<DeviceTokenStatus, OidcError> {
        let form = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", params.device_code),
            ("client_id", params.client_id),
        ];
        // A device poll must read the body on a 4xx: RFC 8628 delivers
        // `authorization_pending` / `slow_down` as an HTTP 400 with an `error`
        // field, so `error_for_status()` would discard the signal we need.
        let resp = self
            .client
            .post(params.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("device token poll failed: {e}")))?;
        let is_success = resp.status().is_success();
        let body = resp
            .text()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("device token response was unreadable: {e}")))?;
        classify_device_token_response(is_success, &body)
    }
}

/// The `error` field of an OAuth error response (RFC 6749 §5.2 / RFC 8628 §3.5).
#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
}

/// Map a device-poll HTTP response to a [`DeviceTokenStatus`].
///
/// A success body is the token response. A failure body's `error` code drives the
/// loop: `authorization_pending` and `slow_down` keep it polling; `access_denied`,
/// `expired_token`, and anything else are terminal. Kept pure (status + body in,
/// status out) so the RFC 8628 mapping is unit-testable without a network.
fn classify_device_token_response(is_success: bool, body: &str) -> Result<DeviceTokenStatus, OidcError> {
    if is_success {
        let token = serde_json::from_str::<TokenResponse>(body)
            .map_err(|e| OidcError::IntrospectionFailed(format!("device token response was invalid: {e}")))?;
        return Ok(DeviceTokenStatus::Complete(Box::new(token)));
    }
    let error = serde_json::from_str::<OAuthErrorBody>(body)
        .map(|b| b.error)
        .map_err(|e| OidcError::IntrospectionFailed(format!("device token error response was invalid: {e}")))?;
    match error.as_str() {
        "authorization_pending" => Ok(DeviceTokenStatus::Pending),
        "slow_down" => Ok(DeviceTokenStatus::SlowDown),
        "access_denied" => Err(OidcError::Validation(
            "the login request was denied at the identity provider".to_string(),
        )),
        "expired_token" => Err(OidcError::Validation(
            "the device code expired before the login was approved".to_string(),
        )),
        other => Err(OidcError::Validation(format!(
            "the identity provider rejected the device login: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_base64url_sha256_of_verifier() {
        // Known-answer from RFC 7636 Appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_challenge(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn generated_pkce_verifier_meets_length_and_charset() {
        let pkce = generate_pkce();
        assert_eq!(pkce.verifier.len(), 64);
        assert!(
            pkce.verifier
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        // The challenge is the S256 of the verifier, not the verifier itself.
        assert_eq!(pkce.challenge, pkce_challenge(&pkce.verifier));
        assert_ne!(pkce.challenge, pkce.verifier);
    }

    #[test]
    fn random_tokens_are_distinct() {
        assert_ne!(random_token(), random_token());
    }

    #[test]
    fn authorize_url_carries_all_flow_params() {
        let url = build_authorize_url(
            "https://idp.example.com/authorize",
            "browser-client",
            "https://mem.example.com/ui/callback",
            &["openid".to_string(), "email".to_string()],
            "state-abc",
            "nonce-xyz",
            "challenge-123",
            &[],
        )
        .unwrap();
        let parsed = reqwest::Url::parse(&url).unwrap();
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(parsed.path(), "/authorize");
        assert_eq!(params.get("response_type").unwrap(), "code");
        assert_eq!(params.get("client_id").unwrap(), "browser-client");
        assert_eq!(
            params.get("redirect_uri").unwrap(),
            "https://mem.example.com/ui/callback"
        );
        assert_eq!(params.get("scope").unwrap(), "openid email");
        assert_eq!(params.get("state").unwrap(), "state-abc");
        assert_eq!(params.get("nonce").unwrap(), "nonce-xyz");
        assert_eq!(params.get("code_challenge").unwrap(), "challenge-123");
        assert_eq!(params.get("code_challenge_method").unwrap(), "S256");
    }

    #[test]
    fn authorize_url_appends_extra_params_and_keeps_standard_ones() {
        let extras = vec![
            ("hd".to_string(), "corp.example.com".to_string()),
            ("audience".to_string(), "https://api.example.com".to_string()),
        ];
        let url = build_authorize_url(
            "https://idp.example.com/authorize",
            "cli-client",
            "http://127.0.0.1:1234/callback",
            &["openid".to_string()],
            "s",
            "n",
            "ch",
            &extras,
        )
        .unwrap();
        let parsed = reqwest::Url::parse(&url).unwrap();
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        // The provider-specific extras are present.
        assert_eq!(params.get("hd").unwrap(), "corp.example.com");
        assert_eq!(params.get("audience").unwrap(), "https://api.example.com");
        // And the standard OAuth parameters still come through.
        assert_eq!(params.get("response_type").unwrap(), "code");
        assert_eq!(params.get("client_id").unwrap(), "cli-client");
        assert_eq!(params.get("code_challenge_method").unwrap(), "S256");
    }

    #[test]
    fn authorize_url_rejects_a_bad_endpoint() {
        let err = build_authorize_url("not a url", "c", "r", &[], "s", "n", "ch", &[]).unwrap_err();
        assert!(matches!(err, OidcError::KeyResolution(_)));
    }

    #[test]
    fn device_token_success_yields_the_token_response() {
        let body = r#"{"access_token":"acc","refresh_token":"ref","expires_in":3600,"token_type":"Bearer"}"#;
        let status = classify_device_token_response(true, body).unwrap();
        match status {
            DeviceTokenStatus::Complete(token) => {
                assert_eq!(token.access_token.as_deref(), Some("acc"));
                assert_eq!(token.refresh_token.as_deref(), Some("ref"));
                assert_eq!(token.expires_in, Some(3600));
            }
            _ => panic!("expected a completed token response"),
        }
    }

    #[test]
    fn device_token_pending_and_slow_down_keep_polling() {
        assert!(matches!(
            classify_device_token_response(false, r#"{"error":"authorization_pending"}"#).unwrap(),
            DeviceTokenStatus::Pending
        ));
        assert!(matches!(
            classify_device_token_response(false, r#"{"error":"slow_down"}"#).unwrap(),
            DeviceTokenStatus::SlowDown
        ));
    }

    #[test]
    fn device_token_terminal_errors_surface() {
        for code in ["access_denied", "expired_token", "unsupported_grant_type"] {
            let body = format!(r#"{{"error":"{code}"}}"#);
            let err = classify_device_token_response(false, &body).unwrap_err();
            assert!(matches!(err, OidcError::Validation(_)), "code {code} gave {err:?}");
        }
    }

    #[test]
    fn refresh_token_success_yields_the_token_response() {
        let body = r#"{"access_token":"new-acc","refresh_token":"new-ref","expires_in":3600,"token_type":"Bearer"}"#;
        let token = classify_refresh_token_response(true, body).unwrap();
        assert_eq!(token.access_token.as_deref(), Some("new-acc"));
        assert_eq!(token.refresh_token.as_deref(), Some("new-ref"));
        assert_eq!(token.expires_in, Some(3600));
    }

    #[test]
    fn refresh_token_invalid_grant_maps_to_invalid_grant_error() {
        let err = classify_refresh_token_response(false, r#"{"error":"invalid_grant"}"#).unwrap_err();
        assert!(matches!(err, OidcError::InvalidGrant), "got {err:?}");
    }

    #[test]
    fn refresh_token_other_errors_are_generic() {
        let err = classify_refresh_token_response(false, r#"{"error":"invalid_client"}"#).unwrap_err();
        assert!(matches!(err, OidcError::IntrospectionFailed(_)), "got {err:?}");
    }

    #[test]
    fn device_authorization_accepts_pre_rfc_field_names() {
        // Some providers emit `verification_url` rather than the RFC 8628 spelling.
        let body = r#"{
            "device_code": "dev-1",
            "user_code": "WDJB-MJHT",
            "verification_url": "https://idp.example.com/device",
            "expires_in": 600
        }"#;
        let auth: DeviceAuthorization = serde_json::from_str(body).unwrap();
        assert_eq!(auth.verification_uri, "https://idp.example.com/device");
        assert_eq!(auth.user_code, "WDJB-MJHT");
        assert_eq!(auth.interval, None);
    }

    #[test]
    fn discovery_document_defaults_revocation_endpoint_to_none() {
        // A document that omits `revocation_endpoint` parses with it absent, so an
        // issuer without RFC 7009 support simply advertises no endpoint.
        let body = r#"{
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://idp.example.com/token"
        }"#;
        let doc: AuthCodeDiscoveryDocument = serde_json::from_str(body).unwrap();
        assert_eq!(doc.revocation_endpoint, None);
    }

    /// Spawn a mock discovery endpoint on an ephemeral port that serves the given
    /// JSON body. Returns the discovery URL.
    async fn spawn_mock_discovery(body: serde_json::Value) -> String {
        use axum::{Json, Router, routing::get};
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/.well-known/openid-configuration")
    }

    #[tokio::test]
    async fn fetch_endpoints_maps_the_revocation_endpoint() {
        let discovery_url = spawn_mock_discovery(serde_json::json!({
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://idp.example.com/token",
            "revocation_endpoint": "https://idp.example.com/revoke",
        }))
        .await;
        let client = HttpOidcClient::new().unwrap();
        let endpoints = client.fetch_endpoints(&discovery_url).await.unwrap();
        assert_eq!(
            endpoints.revocation_endpoint.as_deref(),
            Some("https://idp.example.com/revoke")
        );
    }

    /// Spawn a mock RFC 7009 revocation endpoint on an ephemeral port. It records
    /// the last form body it saw and answers 200 with an empty body. Returns the
    /// endpoint URL and the shared slot holding the observed body.
    async fn spawn_mock_revocation() -> (String, std::sync::Arc<std::sync::Mutex<Option<String>>>) {
        use axum::{Router, routing::post};
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen_handler = seen.clone();
        let app = Router::new().route(
            "/revoke",
            post(move |body: String| {
                let seen = seen_handler.clone();
                async move {
                    *seen.lock().unwrap() = Some(body);
                    ""
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/revoke"), seen)
    }

    #[tokio::test]
    async fn revoke_token_posts_the_token_and_hint() {
        let (endpoint, seen_body) = spawn_mock_revocation().await;
        let client = HttpOidcClient::new().unwrap();
        client
            .revoke_token(RevocationParams {
                revocation_endpoint: &endpoint,
                token: "refresh-abc",
                token_type_hint: "refresh_token",
                client_id: "cli-client",
            })
            .await
            .unwrap();
        let body = seen_body.lock().unwrap().clone().expect("revocation body seen");
        assert!(body.contains("token=refresh-abc"), "got {body}");
        assert!(body.contains("token_type_hint=refresh_token"), "got {body}");
        assert!(body.contains("client_id=cli-client"), "got {body}");
    }

    #[tokio::test]
    async fn revoke_token_surfaces_a_server_error() {
        use axum::{Router, http::StatusCode, routing::post};
        let app = Router::new().route("/revoke", post(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = HttpOidcClient::new().unwrap();
        let err = client
            .revoke_token(RevocationParams {
                revocation_endpoint: &format!("http://{addr}/revoke"),
                token: "refresh-abc",
                token_type_hint: "refresh_token",
                client_id: "cli-client",
            })
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::IntrospectionFailed(_)), "got {err:?}");
    }
}
