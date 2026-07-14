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
/// PKCE `code_challenge` (S256). Returns an error only if `endpoint` is not a
/// parseable URL.
pub fn build_authorize_url(
    endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<String, OidcError> {
    let mut url = reqwest::Url::parse(endpoint)
        .map_err(|e| OidcError::KeyResolution(format!("authorize endpoint is not a valid URL: {e}")))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.to_string())
}

/// The authorize and token endpoints resolved from an issuer's discovery document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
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

/// The minimal slice of a discovery document the Authorization Code flow needs.
#[derive(Deserialize)]
struct AuthCodeDiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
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
    fn authorize_url_rejects_a_bad_endpoint() {
        let err = build_authorize_url("not a url", "c", "r", &[], "s", "n", "ch").unwrap_err();
        assert!(matches!(err, OidcError::KeyResolution(_)));
    }
}
