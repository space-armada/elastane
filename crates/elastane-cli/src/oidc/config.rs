//! In-memory OIDC trust configuration, keyed by issuer.
//!
//! These are plain structs constructed by the validator's callers (and tests).
//! Loading them from durable storage and exposing a management surface is a
//! separate concern handled elsewhere.

use std::collections::BTreeMap;

use jsonwebtoken::Algorithm;

/// Default clock skew, in seconds, tolerated for `exp`/`nbf`/`iat`.
pub const DEFAULT_LEEWAY_SECS: u64 = 60;

/// Where an issuer's signing keys come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// An OIDC discovery document URL (e.g. `.../.well-known/openid-configuration`);
    /// its `jwks_uri` is followed to the actual key set.
    Discovery(String),
    /// A direct JWKS document URL.
    Jwks(String),
}

/// Trust configuration for a single issuer.
///
/// Every issuer carries its own audience, key source, accepted algorithms, and
/// clock skew so the validator can route a token by its `iss` claim and apply
/// that issuer's rules.
#[derive(Debug, Clone)]
pub struct IssuerConfig {
    /// The expected `iss` claim value; also this config's key in [`OidcConfig`].
    pub issuer: String,
    /// Where to fetch this issuer's signing keys.
    pub key_source: KeySource,
    /// Audiences accepted in the `aud` claim. Only meaningful (and only
    /// permitted to be empty) when `audience_required` is `false`.
    pub audiences: Vec<String>,
    /// Require an `aud` claim matching one of `audiences`. Secure default: a
    /// token minted by the same issuer for a different service must not validate
    /// here unless the operator explicitly relaxes this.
    pub audience_required: bool,
    /// Asymmetric signing algorithms accepted for this issuer. Symmetric (HMAC)
    /// and `none` are always rejected regardless of this list.
    pub allowed_algorithms: Vec<Algorithm>,
    /// Clock skew, in seconds, tolerated when checking `exp`/`nbf`/`iat`.
    pub leeway_secs: u64,
}

impl IssuerConfig {
    /// Construct a config with secure defaults: audience required, `RS256` only,
    /// and the default clock skew. Audiences start empty and should be set
    /// before use while `audience_required` is `true`.
    pub fn new(issuer: impl Into<String>, key_source: KeySource) -> Self {
        Self {
            issuer: issuer.into(),
            key_source,
            audiences: Vec::new(),
            audience_required: true,
            allowed_algorithms: vec![Algorithm::RS256],
            leeway_secs: DEFAULT_LEEWAY_SECS,
        }
    }

    /// Replace the accepted audiences.
    pub fn with_audiences(mut self, audiences: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.audiences = audiences.into_iter().map(Into::into).collect();
        self
    }

    /// Set whether an `aud` claim is required.
    pub fn with_audience_required(mut self, required: bool) -> Self {
        self.audience_required = required;
        self
    }

    /// Replace the accepted signing algorithms.
    pub fn with_algorithms(mut self, algorithms: Vec<Algorithm>) -> Self {
        self.allowed_algorithms = algorithms;
        self
    }

    /// Set the tolerated clock skew in seconds.
    pub fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }

    /// True if every configured algorithm is asymmetric. A config that fails this
    /// would never validate a token (the algorithm gate rejects symmetric algs),
    /// so callers can use it to detect a misconfiguration early.
    pub fn algorithms_are_asymmetric(&self) -> bool {
        !self.allowed_algorithms.is_empty() && self.allowed_algorithms.iter().copied().all(is_asymmetric)
    }
}

/// Whether `alg` is an asymmetric (public-key) signature algorithm. Symmetric
/// HMAC algorithms return `false`; the JWT library has no `none` variant.
///
/// The match is exhaustive on purpose: if the JWT library adds an algorithm, the
/// compiler forces a deliberate classification here rather than letting an
/// unclassified algorithm slip through. That is why it is not collapsed into a
/// `matches!`.
#[allow(clippy::match_like_matches_macro)]
pub fn is_asymmetric(alg: Algorithm) -> bool {
    use Algorithm::*;
    match alg {
        RS256 | RS384 | RS512 | ES256 | ES384 | PS256 | PS384 | PS512 | EdDSA => true,
        HS256 | HS384 | HS512 => false,
    }
}

/// A set of issuer trust configurations, keyed by issuer string, supporting
/// multiple issuers (multi-tenant) in a single server.
#[derive(Debug, Clone, Default)]
pub struct OidcConfig {
    issuers: BTreeMap<String, IssuerConfig>,
}

impl OidcConfig {
    /// An empty configuration (no trusted issuers).
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace the configuration for an issuer.
    pub fn insert(&mut self, config: IssuerConfig) {
        self.issuers.insert(config.issuer.clone(), config);
    }

    /// Look up the configuration for an issuer string.
    pub fn get(&self, issuer: &str) -> Option<&IssuerConfig> {
        self.issuers.get(issuer)
    }

    /// True if no issuers are configured.
    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty()
    }

    /// Number of configured issuers.
    pub fn len(&self) -> usize {
        self.issuers.len()
    }
}

impl FromIterator<IssuerConfig> for OidcConfig {
    fn from_iter<I: IntoIterator<Item = IssuerConfig>>(iter: I) -> Self {
        let mut config = OidcConfig::new();
        for issuer in iter {
            config.insert(issuer);
        }
        config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(issuer: &str) -> IssuerConfig {
        IssuerConfig::new(issuer, KeySource::Jwks(format!("{issuer}/jwks")))
    }

    #[test]
    fn new_has_secure_defaults() {
        let c = cfg("https://idp.example.com");
        assert!(c.audience_required);
        assert_eq!(c.allowed_algorithms, vec![Algorithm::RS256]);
        assert_eq!(c.leeway_secs, DEFAULT_LEEWAY_SECS);
        assert!(c.audiences.is_empty());
    }

    #[test]
    fn builders_override_fields() {
        let c = cfg("https://idp.example.com")
            .with_audiences(["elastane", "elastane-admin"])
            .with_audience_required(false)
            .with_algorithms(vec![Algorithm::ES256])
            .with_leeway_secs(120);
        assert_eq!(c.audiences, vec!["elastane".to_string(), "elastane-admin".to_string()]);
        assert!(!c.audience_required);
        assert_eq!(c.allowed_algorithms, vec![Algorithm::ES256]);
        assert_eq!(c.leeway_secs, 120);
    }

    #[test]
    fn asymmetric_classification() {
        for alg in [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::EdDSA,
        ] {
            assert!(is_asymmetric(alg), "{alg:?} should be asymmetric");
        }
        for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            assert!(!is_asymmetric(alg), "{alg:?} should be symmetric");
        }
    }

    #[test]
    fn algorithms_are_asymmetric_guard() {
        assert!(
            cfg("i")
                .with_algorithms(vec![Algorithm::RS256, Algorithm::ES256])
                .algorithms_are_asymmetric()
        );
        assert!(
            !cfg("i")
                .with_algorithms(vec![Algorithm::RS256, Algorithm::HS256])
                .algorithms_are_asymmetric()
        );
        assert!(!cfg("i").with_algorithms(vec![]).algorithms_are_asymmetric());
    }

    #[test]
    fn multi_issuer_lookup() {
        let config = OidcConfig::from_iter([cfg("https://a.example.com"), cfg("https://b.example.com")]);
        assert_eq!(config.len(), 2);
        assert_eq!(
            config.get("https://a.example.com").unwrap().issuer,
            "https://a.example.com"
        );
        assert_eq!(
            config.get("https://b.example.com").unwrap().issuer,
            "https://b.example.com"
        );
        assert!(config.get("https://unknown.example.com").is_none());
    }

    #[test]
    fn insert_replaces_same_issuer() {
        let mut config = OidcConfig::new();
        config.insert(cfg("https://a.example.com"));
        config.insert(cfg("https://a.example.com").with_leeway_secs(5));
        assert_eq!(config.len(), 1);
        assert_eq!(config.get("https://a.example.com").unwrap().leeway_secs, 5);
    }
}
