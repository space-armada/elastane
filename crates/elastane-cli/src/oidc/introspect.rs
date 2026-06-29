//! RFC 7662 token introspection: validating opaque access tokens by asking the
//! issuer's introspection endpoint instead of verifying a signature locally.
//!
//! The resource server posts the token to the endpoint (authenticating with its
//! client credentials), and the IdP answers whether the token is `active` and
//! returns its claims. Those claims feed the same identity / principal_type /
//! attribute mapping a JWT's claims would, so an introspection-validated token
//! produces the same [`AuthenticatedUser`](elastane_core::AuthenticatedUser).
//!
//! Because the IdP reports current token state on every call, a revoked token
//! comes back `active: false` — near-instant revocation, with no local denylist.
//! To keep the per-request round trip off the hot path, positive results are
//! cached briefly (bounded by the token's `exp` and a configured maximum).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use elastane_core::{AuthenticatedUser, hash_token};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::OidcError;
use super::config::IssuerConfig;

/// The parsed result of an RFC 7662 introspection call.
#[derive(Debug)]
pub struct IntrospectionResponse {
    /// The response's `active` flag — the authoritative signal that the token is
    /// currently valid (not expired, not revoked).
    pub active: bool,
    /// The remaining claims (`sub`, `email`, `aud`, `exp`, `iss`, scopes, …),
    /// mapped exactly like a JWT's payload.
    pub claims: Map<String, Value>,
}

/// Posts a token to an issuer's introspection endpoint. Abstracted like
/// [`JwksFetcher`](super::jwks::JwksFetcher) so the validator stays free of HTTP
/// and secret-resolution concerns and can be unit-tested with an in-memory stub.
#[async_trait]
pub trait TokenIntrospector: Send + Sync {
    /// Introspect `token` against `cfg`'s endpoint, returning the parsed response.
    /// An `Err` means the endpoint could not be consulted (network, HTTP, auth, or
    /// parse failure) and the validator treats it as a reason to reject, never to
    /// admit.
    async fn introspect(&self, cfg: &IssuerConfig, token: &str) -> Result<IntrospectionResponse, OidcError>;
}

/// The wire shape of an RFC 7662 response: `active` plus arbitrary claims.
#[derive(Deserialize)]
struct RawIntrospection {
    #[serde(default)]
    active: bool,
    #[serde(flatten)]
    claims: Map<String, Value>,
}

/// Resolves the client secret for an introspection call from the environment or
/// keychain (never plaintext on disk), given the endpoint and env-var name.
type SecretResolver = Box<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// Default [`TokenIntrospector`] backed by an HTTP client with redirect following
/// disabled (the same SSRF hardening the JWKS fetcher uses: a redirect could
/// otherwise steer the request to an attacker-chosen host).
pub struct HttpTokenIntrospector {
    client: reqwest::Client,
    resolve_secret: SecretResolver,
}

impl HttpTokenIntrospector {
    /// Build an introspector that resolves client secrets through the standard
    /// env-then-keychain path.
    pub fn new() -> Result<Self, OidcError> {
        Self::with_secret_resolver(Box::new(|endpoint, env| {
            crate::credential::resolve_introspection_secret(endpoint, env)
        }))
    }

    /// Build an introspector with a custom secret resolver (for tests that must
    /// not touch the process environment).
    pub fn with_secret_resolver(resolve_secret: SecretResolver) -> Result<Self, OidcError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| OidcError::IntrospectionFailed(format!("could not build HTTP client: {e}")))?;
        Ok(Self { client, resolve_secret })
    }
}

#[async_trait]
impl TokenIntrospector for HttpTokenIntrospector {
    async fn introspect(&self, cfg: &IssuerConfig, token: &str) -> Result<IntrospectionResponse, OidcError> {
        let intro = cfg
            .introspection
            .as_ref()
            .ok_or_else(|| OidcError::IntrospectionFailed("issuer is not configured for introspection".to_string()))?;

        let mut request = self
            .client
            .post(&intro.endpoint)
            .form(&[("token", token), ("token_type_hint", "access_token")]);

        // Authenticate to the endpoint with HTTP Basic when a client id is set.
        if let Some(client_id) = &intro.client_id {
            let secret = match &intro.client_secret_env {
                Some(env) => Some((self.resolve_secret)(&intro.endpoint, env).ok_or_else(|| {
                    OidcError::IntrospectionFailed(format!(
                        "introspection client secret not found in env var `{env}` or keychain"
                    ))
                })?),
                None => None,
            };
            request = request.basic_auth(client_id, secret);
        }

        let resp = request
            .send()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("introspection request failed: {e}")))?;
        let resp = resp
            .error_for_status()
            .map_err(|e| OidcError::IntrospectionFailed(format!("introspection endpoint returned an error: {e}")))?;
        let raw = resp
            .json::<RawIntrospection>()
            .await
            .map_err(|e| OidcError::IntrospectionFailed(format!("introspection response was not valid JSON: {e}")))?;

        Ok(IntrospectionResponse {
            active: raw.active,
            claims: raw.claims,
        })
    }
}

/// A cached introspection result and the instant it expires.
struct CachedIntrospection {
    user: AuthenticatedUser,
    expires_at: Instant,
}

/// Caches positive introspection results, keyed by `(issuer, token hash)`.
///
/// Only `active` results are cached. The token is hashed rather than stored raw
/// so the cache never holds bearer material. An entry's TTL is bounded by the
/// lesser of the token's remaining `exp` and the issuer's configured maximum, so
/// a revoked token stops validating within that small window.
pub struct IntrospectionCache {
    entries: Mutex<HashMap<String, CachedIntrospection>>,
}

impl IntrospectionCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The cache key for an `(issuer, token)` pair, hashing the token.
    fn key(issuer: &str, token: &str) -> String {
        format!("{issuer}\n{}", hash_token(token))
    }

    /// Return the cached user for this `(issuer, token)` if present and unexpired.
    pub fn lookup(&self, issuer: &str, token: &str, now: Instant) -> Option<AuthenticatedUser> {
        let guard = self.entries.lock().unwrap();
        let entry = guard.get(&Self::key(issuer, token))?;
        if entry.expires_at <= now {
            return None;
        }
        Some(entry.user.clone())
    }

    /// Cache `user` for `ttl` against this `(issuer, token)`.
    pub fn store(&self, issuer: &str, token: &str, user: AuthenticatedUser, ttl: Duration, now: Instant) {
        let mut guard = self.entries.lock().unwrap();
        guard.insert(
            Self::key(issuer, token),
            CachedIntrospection {
                user,
                expires_at: now + ttl,
            },
        );
    }
}

impl Default for IntrospectionCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::config::IntrospectionConfig;
    use elastane_core::PrincipalType;

    fn user(identity: &str) -> AuthenticatedUser {
        AuthenticatedUser {
            identity: identity.to_string(),
            principal_type: PrincipalType::Interactive,
            attributes: HashMap::new(),
        }
    }

    #[test]
    fn cache_returns_fresh_entry_and_expires_old_one() {
        let cache = IntrospectionCache::new();
        let now = Instant::now();
        cache.store("iss", "tok", user("alice"), Duration::from_secs(30), now);

        // Fresh: still within TTL.
        let hit = cache.lookup("iss", "tok", now + Duration::from_secs(10)).unwrap();
        assert_eq!(hit.identity, "alice");
        // Expired: past the TTL.
        assert!(cache.lookup("iss", "tok", now + Duration::from_secs(31)).is_none());
        // Different token never collides.
        assert!(cache.lookup("iss", "other", now).is_none());
    }

    #[tokio::test]
    async fn http_introspector_requires_introspection_config() {
        // A local-JWT issuer has no introspection config, so the HTTP path refuses
        // it rather than calling an empty endpoint.
        let introspector = HttpTokenIntrospector::with_secret_resolver(Box::new(|_, _| None)).unwrap();
        let cfg = IssuerConfig::new(
            "https://jwt.example.com",
            crate::oidc::config::KeySource::Jwks("https://jwt.example.com/jwks".to_string()),
        );
        let err = introspector.introspect(&cfg, "tok").await.unwrap_err();
        assert!(matches!(err, OidcError::IntrospectionFailed(_)));
    }

    /// Spawn a mock RFC 7662 endpoint on an ephemeral port. It records the last
    /// `Authorization` header it saw and answers `active: true` for a token of
    /// `"good"`, `active: false` otherwise. Returns the endpoint URL and the
    /// shared slot holding the observed auth header.
    async fn spawn_mock_introspection() -> (String, std::sync::Arc<Mutex<Option<String>>>) {
        use axum::{Json, Router, http::HeaderMap, routing::post};

        let seen = std::sync::Arc::new(Mutex::new(None));
        let seen_handler = seen.clone();
        let app = Router::new().route(
            "/introspect",
            post(move |headers: HeaderMap, body: String| {
                let seen = seen_handler.clone();
                async move {
                    *seen.lock().unwrap() = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    if body.contains("token=good") {
                        Json(serde_json::json!({
                            "active": true,
                            "sub": "alice",
                            "email": "alice@corp.example.com",
                            "email_verified": true,
                            "aud": "elastane",
                            "iss": "https://opaque.example.com",
                        }))
                    } else {
                        Json(serde_json::json!({ "active": false }))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/introspect"), seen)
    }

    fn introspection_cfg(endpoint: &str) -> IssuerConfig {
        IssuerConfig::new_introspection(
            "https://opaque.example.com",
            IntrospectionConfig {
                endpoint: endpoint.to_string(),
                client_id: Some("elastane-rs".to_string()),
                client_secret_env: Some("ENV".to_string()),
                cache_max_secs: None,
            },
        )
        .with_audiences(["elastane"])
    }

    #[tokio::test]
    async fn http_introspector_validates_against_real_endpoint() {
        let (endpoint, seen_auth) = spawn_mock_introspection().await;
        let introspector =
            HttpTokenIntrospector::with_secret_resolver(Box::new(|_, _| Some("s3cr3t".to_string()))).unwrap();
        let cfg = introspection_cfg(&endpoint);

        // An active token comes back active with its claims.
        let active = introspector.introspect(&cfg, "good").await.unwrap();
        assert!(active.active);
        assert_eq!(active.claims.get("sub").unwrap(), "alice");

        // A revoked/unknown token comes back inactive.
        let inactive = introspector.introspect(&cfg, "revoked").await.unwrap();
        assert!(!inactive.active);

        // The resource server authenticated with HTTP Basic using its client id.
        let auth = seen_auth.lock().unwrap().clone().expect("auth header seen");
        assert!(auth.starts_with("Basic "), "expected Basic auth, got {auth}");
    }

    #[tokio::test]
    async fn http_introspector_errors_when_secret_unresolved() {
        let introspector = HttpTokenIntrospector::with_secret_resolver(Box::new(|_, _| None)).unwrap();
        let cfg = IssuerConfig::new_introspection(
            "https://opaque.example.com",
            IntrospectionConfig {
                endpoint: "https://opaque.example.com/introspect".to_string(),
                client_id: Some("rs".to_string()),
                client_secret_env: Some("MISSING_ENV".to_string()),
                cache_max_secs: None,
            },
        );
        let err = introspector.introspect(&cfg, "tok").await.unwrap_err();
        match err {
            OidcError::IntrospectionFailed(msg) => assert!(msg.contains("client secret not found")),
            other => panic!("expected IntrospectionFailed, got {other:?}"),
        }
    }
}
