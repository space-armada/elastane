//! Signing-key retrieval and caching.
//!
//! Keys are fetched from an issuer's JWKS endpoint (optionally discovered via
//! its OIDC discovery document) and cached per issuer. The cache refreshes when
//! it goes stale and, critically, when a token presents a key id the cached set
//! does not contain — covering key rotation without waiting for the TTL.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use serde::Deserialize;

use super::OidcError;
use super::config::{IssuerConfig, KeySource};

/// Default lifetime of a cached key set before a staleness refresh.
pub const DEFAULT_JWKS_TTL_SECS: u64 = 3600;

/// Fetches OIDC discovery and JWKS documents. Abstracted so the validator can be
/// tested with in-memory keys and so the network client stays in one place.
#[async_trait]
pub trait JwksFetcher: Send + Sync {
    /// Fetch and parse a JWKS document from a JWKS URL.
    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcError>;

    /// Fetch an OIDC discovery document and return its `jwks_uri`.
    async fn fetch_jwks_uri(&self, discovery_url: &str) -> Result<String, OidcError>;
}

/// The minimal slice of an OIDC discovery document this engine needs.
#[derive(Deserialize)]
struct DiscoveryDocument {
    jwks_uri: String,
}

/// Default [`JwksFetcher`] backed by an HTTP client with redirect following
/// disabled. Refusing redirects keeps key resolution pinned to the configured
/// host: a redirect could otherwise steer it to an attacker-chosen address
/// (server-side request forgery).
pub struct HttpJwksFetcher {
    client: reqwest::Client,
}

impl HttpJwksFetcher {
    /// Build a fetcher whose client refuses to follow redirects.
    pub fn new() -> Result<Self, OidcError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| OidcError::KeyResolution(format!("could not build HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl JwksFetcher for HttpJwksFetcher {
    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcError> {
        let resp = self
            .client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("JWKS request failed: {e}")))?;
        let resp = resp
            .error_for_status()
            .map_err(|e| OidcError::KeyResolution(format!("JWKS endpoint returned an error: {e}")))?;
        resp.json::<JwkSet>()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("JWKS response was not a valid key set: {e}")))
    }

    async fn fetch_jwks_uri(&self, discovery_url: &str) -> Result<String, OidcError> {
        let resp = self
            .client
            .get(discovery_url)
            .send()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("discovery request failed: {e}")))?;
        let resp = resp
            .error_for_status()
            .map_err(|e| OidcError::KeyResolution(format!("discovery endpoint returned an error: {e}")))?;
        let doc = resp
            .json::<DiscoveryDocument>()
            .await
            .map_err(|e| OidcError::KeyResolution(format!("discovery document was invalid: {e}")))?;
        Ok(doc.jwks_uri)
    }
}

/// A cached key set together with the time it was fetched.
struct CachedKeys {
    set: JwkSet,
    fetched_at: Instant,
}

/// Per-issuer cache of signing keys.
pub struct JwksCache {
    ttl: Duration,
    entries: Mutex<HashMap<String, CachedKeys>>,
}

impl JwksCache {
    /// A cache with the default TTL.
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(DEFAULT_JWKS_TTL_SECS))
    }

    /// A cache with an explicit TTL.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve the signing key for `kid` under `cfg`.
    ///
    /// Returns immediately from cache when a fresh set already holds the key.
    /// Otherwise it refreshes once from the issuer — covering a cold cache, a
    /// stale cache, and key rotation (an unknown `kid` forces a single re-fetch
    /// and retry) — then looks the key up again.
    pub async fn signing_key(
        &self,
        cfg: &IssuerConfig,
        kid: Option<&str>,
        fetcher: &dyn JwksFetcher,
    ) -> Result<Jwk, OidcError> {
        if let Some(jwk) = self.lookup_fresh(&cfg.issuer, kid) {
            return Ok(jwk);
        }

        let set = self.refresh(cfg, fetcher).await?;
        find_key(&set, kid)
            .cloned()
            .ok_or_else(|| OidcError::UnknownKeyId(kid.map(str::to_owned)))
    }

    /// Look up `kid` in the cached set for `issuer`, but only if the set is
    /// still within its TTL. A miss (stale, absent, or no matching key) returns
    /// `None` so the caller refreshes.
    fn lookup_fresh(&self, issuer: &str, kid: Option<&str>) -> Option<Jwk> {
        let guard = self.entries.lock().unwrap();
        let entry = guard.get(issuer)?;
        if entry.fetched_at.elapsed() > self.ttl {
            return None;
        }
        find_key(&entry.set, kid).cloned()
    }

    /// Fetch a fresh key set for `cfg` (following discovery when configured) and
    /// store it in the cache. The lock is not held across the network call.
    async fn refresh(&self, cfg: &IssuerConfig, fetcher: &dyn JwksFetcher) -> Result<JwkSet, OidcError> {
        let jwks_uri = match &cfg.key_source {
            KeySource::Jwks(uri) => uri.clone(),
            KeySource::Discovery(url) => fetcher.fetch_jwks_uri(url).await?,
        };
        let set = fetcher.fetch_jwks(&jwks_uri).await?;
        let mut guard = self.entries.lock().unwrap();
        guard.insert(
            cfg.issuer.clone(),
            CachedKeys {
                set: set.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(set)
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Find a key in `set` by `kid`. When the token carries no `kid`, accept the set
/// only if it holds exactly one key (the unambiguous case).
fn find_key<'a>(set: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(k) => set.keys.iter().find(|j| j.common.key_id.as_deref() == Some(k)),
        None => {
            if set.keys.len() == 1 {
                set.keys.first()
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::oidc::test_support::{KID, jwks_json, jwks_without_test_key};

    /// A fetcher that returns a fixed key set and counts calls.
    struct CountingFetcher {
        set: JwkSet,
        jwks_calls: AtomicUsize,
        discovery_calls: AtomicUsize,
    }

    impl CountingFetcher {
        fn new(set: JwkSet) -> Self {
            Self {
                set,
                jwks_calls: AtomicUsize::new(0),
                discovery_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl JwksFetcher for CountingFetcher {
        async fn fetch_jwks(&self, _jwks_uri: &str) -> Result<JwkSet, OidcError> {
            self.jwks_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.set.clone())
        }

        async fn fetch_jwks_uri(&self, _discovery_url: &str) -> Result<String, OidcError> {
            self.discovery_calls.fetch_add(1, Ordering::SeqCst);
            Ok("https://idp.example.com/jwks".to_string())
        }
    }

    fn parse(json: &str) -> JwkSet {
        serde_json::from_str(json).expect("fixture JWKS parses")
    }

    fn jwks_cfg() -> IssuerConfig {
        IssuerConfig::new(
            "https://idp.example.com",
            KeySource::Jwks("https://idp.example.com/jwks".to_string()),
        )
    }

    #[tokio::test]
    async fn cold_cache_fetches_once_then_serves_from_cache() {
        let cache = JwksCache::new();
        let fetcher = CountingFetcher::new(parse(&jwks_json()));
        let cfg = jwks_cfg();

        let first = cache.signing_key(&cfg, Some(KID), &fetcher).await.unwrap();
        assert_eq!(first.common.key_id.as_deref(), Some(KID));
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 1);

        // Second resolution of the same fresh key hits the cache.
        cache.signing_key(&cfg, Some(KID), &fetcher).await.unwrap();
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discovery_source_resolves_jwks_uri() {
        let cache = JwksCache::new();
        let fetcher = CountingFetcher::new(parse(&jwks_json()));
        let cfg = IssuerConfig::new(
            "https://idp.example.com",
            KeySource::Discovery("https://idp.example.com/.well-known/openid-configuration".to_string()),
        );

        cache.signing_key(&cfg, Some(KID), &fetcher).await.unwrap();
        assert_eq!(fetcher.discovery_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unknown_kid_triggers_exactly_one_refresh() {
        // Cache primed with a set that lacks the requested key id.
        let cache = JwksCache::new();
        let fetcher = CountingFetcher::new(parse(&jwks_without_test_key()));
        let cfg = jwks_cfg();

        let result = cache.signing_key(&cfg, Some(KID), &fetcher).await;
        assert!(matches!(result, Err(OidcError::UnknownKeyId(_))));
        // Exactly one refresh: the cold-cache fetch that still did not yield the key.
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rotation_refreshes_when_fresh_cache_lacks_kid() {
        // A fresh cache that holds an old key; a request for a new key id must
        // still trigger a refresh rather than failing against the stale set.
        let cache = JwksCache::new();
        let fetcher = CountingFetcher::new(parse(&jwks_json()));
        let cfg = jwks_cfg();

        // Prime with the real key so the cache entry is fresh.
        cache.signing_key(&cfg, Some(KID), &fetcher).await.unwrap();
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 1);

        // Now ask for a key id absent from the cached set: forces one refresh.
        let result = cache.signing_key(&cfg, Some("rotated-key"), &fetcher).await;
        assert!(matches!(result, Err(OidcError::UnknownKeyId(_))));
        assert_eq!(fetcher.jwks_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn no_kid_resolves_single_key() {
        let cache = JwksCache::new();
        let fetcher = CountingFetcher::new(parse(&jwks_json()));
        let cfg = jwks_cfg();

        let key = cache.signing_key(&cfg, None, &fetcher).await.unwrap();
        assert_eq!(key.common.key_id.as_deref(), Some(KID));
    }
}
