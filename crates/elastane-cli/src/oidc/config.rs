//! In-memory OIDC trust configuration, keyed by issuer.
//!
//! These are plain structs constructed by the validator's callers (and tests).
//! Loading them from durable storage and exposing a management surface is a
//! separate concern handled elsewhere.

use std::collections::BTreeMap;

use elastane_core::{OidcAttributeClaimRecord, OidcIssuerRecord, OidcPrincipalTypeRuleRecord, PrincipalType};
use jsonwebtoken::Algorithm;

use super::OidcError;

/// Default clock skew, in seconds, tolerated for `exp`/`nbf`/`iat`.
pub const DEFAULT_LEEWAY_SECS: u64 = 60;

/// Which claim becomes [`AuthenticatedUser`](elastane_core::AuthenticatedUser)'s
/// identity, and how the value is stored.
///
/// The choice bundles the claim name, the verified-email requirement, and whether
/// the stored identity is issuer-qualified, so an invalid combination (e.g. an
/// unqualified `sub`, which collides across issuers) cannot be expressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityClaim {
    /// `email`; requires `email_verified == true`; stored as-is because `email`
    /// is globally namespaced.
    Email,
    /// `sub`; stored issuer-qualified as `{iss}#{sub}` since a subject is unique
    /// only within its issuer.
    Subject,
    /// `preferred_username`; stored issuer-qualified for the same reason as
    /// [`Subject`](IdentityClaim::Subject).
    PreferredUsername,
}

impl IdentityClaim {
    /// The JWT claim name this identity choice reads.
    pub fn claim_name(&self) -> &'static str {
        match self {
            IdentityClaim::Email => "email",
            IdentityClaim::Subject => "sub",
            IdentityClaim::PreferredUsername => "preferred_username",
        }
    }

    /// Whether the claim is globally namespaced (stored as-is) rather than unique
    /// only within its issuer (stored issuer-qualified).
    pub fn is_global(&self) -> bool {
        matches!(self, IdentityClaim::Email)
    }
}

/// A claim/value marker that elevates `principal_type`.
///
/// Rules are evaluated in configured order and the first match wins; a token that
/// matches no rule defaults to [`PrincipalType::Interactive`]. `Admin` and
/// `Service` are therefore opt-in: an OIDC token can never reach the `/admin/*`
/// plane unless an operator configures a rule for it.
#[derive(Debug, Clone)]
pub struct PrincipalTypeRule {
    /// The claim to inspect (e.g. `roles`).
    pub claim: String,
    /// The value that, when present in the claim, selects `principal_type`
    /// (e.g. `elastane-admin`).
    pub value: String,
    /// The principal type assigned when the claim contains `value`.
    pub principal_type: PrincipalType,
}

impl PrincipalTypeRule {
    /// Construct a rule mapping `claim` containing `value` to `principal_type`.
    pub fn new(claim: impl Into<String>, value: impl Into<String>, principal_type: PrincipalType) -> Self {
        Self {
            claim: claim.into(),
            value: value.into(),
            principal_type,
        }
    }
}

/// An allow-listed claim copied into
/// [`AuthenticatedUser`](elastane_core::AuthenticatedUser)'s attributes.
///
/// The stored attribute key is the claim name, so an existing
/// `identity map-attribute groups team` mapping keeps working unchanged.
#[derive(Debug, Clone)]
pub struct AttributeClaim {
    /// The claim name to extract; also the attribute key under which values are
    /// stored.
    pub claim: String,
    /// When set, each string value of the claim is split on this delimiter
    /// (covering space-delimited `scope` and comma-delimited custom claims).
    pub delimiter: Option<String>,
}

impl AttributeClaim {
    /// Allow-list a claim with no value splitting.
    pub fn new(claim: impl Into<String>) -> Self {
        Self {
            claim: claim.into(),
            delimiter: None,
        }
    }

    /// Split this claim's string values on `delimiter`.
    pub fn with_delimiter(mut self, delimiter: impl Into<String>) -> Self {
        self.delimiter = Some(delimiter.into());
        self
    }
}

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
    /// Which claim becomes the identity, and how it is stored.
    pub identity_claim: IdentityClaim,
    /// Ordered rules mapping a claim/value marker to a `principal_type`. Empty by
    /// default, so every token from this issuer is `Interactive`.
    pub principal_type_rules: Vec<PrincipalTypeRule>,
    /// Allow-listed claims copied into the user's attributes. Empty by default,
    /// so no claim drives the attribute → selector pipeline unless permitted.
    pub attribute_claims: Vec<AttributeClaim>,
    /// Hard maximum accepted token lifetime, in seconds. When set, a token whose
    /// `exp - iat` exceeds this bound is rejected, capping the exposure window
    /// even if the issuer mints long-lived tokens. `None` (default) means no cap.
    pub max_token_lifetime_secs: Option<u64>,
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
            identity_claim: IdentityClaim::Email,
            principal_type_rules: Vec::new(),
            attribute_claims: Vec::new(),
            max_token_lifetime_secs: None,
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

    /// Choose which claim becomes the identity.
    pub fn with_identity_claim(mut self, identity_claim: IdentityClaim) -> Self {
        self.identity_claim = identity_claim;
        self
    }

    /// Replace the principal-type elevation rules.
    pub fn with_principal_type_rules(mut self, rules: impl IntoIterator<Item = PrincipalTypeRule>) -> Self {
        self.principal_type_rules = rules.into_iter().collect();
        self
    }

    /// Replace the attribute claim allow-list.
    pub fn with_attribute_claims(mut self, claims: impl IntoIterator<Item = AttributeClaim>) -> Self {
        self.attribute_claims = claims.into_iter().collect();
        self
    }

    /// Set the hard maximum accepted token lifetime, in seconds.
    pub fn with_max_token_lifetime_secs(mut self, max: Option<u64>) -> Self {
        self.max_token_lifetime_secs = max;
        self
    }

    /// True if every configured algorithm is asymmetric. A config that fails this
    /// would never validate a token (the algorithm gate rejects symmetric algs),
    /// so callers can use it to detect a misconfiguration early.
    pub fn algorithms_are_asymmetric(&self) -> bool {
        !self.allowed_algorithms.is_empty() && self.allowed_algorithms.iter().copied().all(is_asymmetric)
    }

    /// Builds a validated [`IssuerConfig`] from a persisted
    /// [`OidcIssuerRecord`].
    ///
    /// This is the gate between durable storage and the validator: it parses the
    /// stringly-typed record (algorithm names, identity-claim, principal types)
    /// and enforces the same secure-by-default invariants a hand-built config
    /// must satisfy, so a record that could never validate a token is rejected
    /// here rather than silently accepted.
    pub fn from_record(record: &OidcIssuerRecord) -> Result<Self, OidcError> {
        let invalid = |reason: String| OidcError::InvalidConfig {
            issuer: record.issuer.clone(),
            reason,
        };

        if record.issuer.trim().is_empty() {
            return Err(invalid("issuer must not be empty".to_string()));
        }
        if record.key_source_url.trim().is_empty() {
            return Err(invalid("key source URL must not be empty".to_string()));
        }

        let key_source = match record.key_source_kind.as_str() {
            "discovery" => KeySource::Discovery(record.key_source_url.clone()),
            "jwks" => KeySource::Jwks(record.key_source_url.clone()),
            other => return Err(invalid(format!("unknown key source kind `{other}`"))),
        };

        let identity_claim = match record.identity_claim.as_str() {
            "email" => IdentityClaim::Email,
            "sub" => IdentityClaim::Subject,
            "preferred_username" => IdentityClaim::PreferredUsername,
            other => return Err(invalid(format!("unknown identity claim `{other}`"))),
        };

        let allowed_algorithms = record
            .algorithms
            .iter()
            .map(|name| parse_algorithm(name).ok_or_else(|| invalid(format!("unknown signing algorithm `{name}`"))))
            .collect::<Result<Vec<_>, _>>()?;
        if allowed_algorithms.is_empty() {
            return Err(invalid("at least one signing algorithm is required".to_string()));
        }
        if !allowed_algorithms.iter().copied().all(is_asymmetric) {
            return Err(invalid(
                "only asymmetric signing algorithms are allowed (HMAC/none are rejected)".to_string(),
            ));
        }

        if record.audience_required && record.audiences.iter().all(|a| a.trim().is_empty()) {
            return Err(invalid(
                "audience_required is set but no audience is configured".to_string(),
            ));
        }

        let principal_type_rules = record
            .principal_type_rules
            .iter()
            .map(|rule| {
                let principal_type = rule
                    .principal_type
                    .parse::<PrincipalType>()
                    .map_err(|_| invalid(format!("unknown principal type `{}`", rule.principal_type)))?;
                if principal_type == PrincipalType::EngineAutonomous {
                    return Err(invalid(
                        "principal type `engine-autonomous` cannot be assigned from a token".to_string(),
                    ));
                }
                Ok(PrincipalTypeRule::new(
                    rule.claim.clone(),
                    rule.value.clone(),
                    principal_type,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let attribute_claims = record
            .attribute_claims
            .iter()
            .map(|claim| {
                let mut ac = AttributeClaim::new(claim.claim.clone());
                if let Some(delimiter) = &claim.delimiter {
                    ac = ac.with_delimiter(delimiter.clone());
                }
                ac
            })
            .collect();

        if record.max_token_lifetime_secs == Some(0) {
            return Err(invalid(
                "max_token_lifetime_secs must be greater than zero (omit it for no cap)".to_string(),
            ));
        }

        Ok(IssuerConfig {
            issuer: record.issuer.clone(),
            key_source,
            audiences: record.audiences.clone(),
            audience_required: record.audience_required,
            allowed_algorithms,
            leeway_secs: record.leeway_secs,
            identity_claim,
            principal_type_rules,
            attribute_claims,
            max_token_lifetime_secs: record.max_token_lifetime_secs,
        })
    }

    /// Produces the durable [`OidcIssuerRecord`] form of this config, the inverse
    /// of [`from_record`](IssuerConfig::from_record).
    pub fn to_record(&self) -> OidcIssuerRecord {
        let (key_source_kind, key_source_url) = match &self.key_source {
            KeySource::Discovery(url) => ("discovery", url.clone()),
            KeySource::Jwks(url) => ("jwks", url.clone()),
        };

        OidcIssuerRecord {
            issuer: self.issuer.clone(),
            key_source_kind: key_source_kind.to_string(),
            key_source_url,
            audiences: self.audiences.clone(),
            audience_required: self.audience_required,
            algorithms: self
                .allowed_algorithms
                .iter()
                .copied()
                .map(algorithm_name)
                .map(str::to_string)
                .collect(),
            leeway_secs: self.leeway_secs,
            identity_claim: self.identity_claim.claim_name().to_string(),
            principal_type_rules: self
                .principal_type_rules
                .iter()
                .map(|rule| OidcPrincipalTypeRuleRecord {
                    claim: rule.claim.clone(),
                    value: rule.value.clone(),
                    principal_type: rule.principal_type.to_string(),
                })
                .collect(),
            attribute_claims: self
                .attribute_claims
                .iter()
                .map(|claim| OidcAttributeClaimRecord {
                    claim: claim.claim.clone(),
                    delimiter: claim.delimiter.clone(),
                })
                .collect(),
            max_token_lifetime_secs: self.max_token_lifetime_secs,
        }
    }
}

/// The canonical wire name for an algorithm (e.g. `"RS256"`). Exhaustive on
/// purpose: a new JWT algorithm forces a deliberate name here.
pub fn algorithm_name(alg: Algorithm) -> &'static str {
    use Algorithm::*;
    match alg {
        HS256 => "HS256",
        HS384 => "HS384",
        HS512 => "HS512",
        RS256 => "RS256",
        RS384 => "RS384",
        RS512 => "RS512",
        ES256 => "ES256",
        ES384 => "ES384",
        PS256 => "PS256",
        PS384 => "PS384",
        PS512 => "PS512",
        EdDSA => "EdDSA",
    }
}

/// Parses an algorithm name produced by [`algorithm_name`]; `None` for an
/// unrecognized name.
pub fn parse_algorithm(name: &str) -> Option<Algorithm> {
    use Algorithm::*;
    match name {
        "HS256" => Some(HS256),
        "HS384" => Some(HS384),
        "HS512" => Some(HS512),
        "RS256" => Some(RS256),
        "RS384" => Some(RS384),
        "RS512" => Some(RS512),
        "ES256" => Some(ES256),
        "ES384" => Some(ES384),
        "PS256" => Some(PS256),
        "PS384" => Some(PS384),
        "PS512" => Some(PS512),
        "EdDSA" => Some(EdDSA),
        _ => None,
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

    fn full_config() -> IssuerConfig {
        IssuerConfig::new(
            "https://idp.example.com",
            KeySource::Discovery("https://idp.example.com/.well-known/openid-configuration".to_string()),
        )
        .with_audiences(["elastane"])
        .with_algorithms(vec![Algorithm::RS256, Algorithm::ES256])
        .with_leeway_secs(120)
        .with_identity_claim(IdentityClaim::Subject)
        .with_principal_type_rules([PrincipalTypeRule::new("roles", "elastane-admin", PrincipalType::Admin)])
        .with_attribute_claims([
            AttributeClaim::new("groups"),
            AttributeClaim::new("scope").with_delimiter(" "),
        ])
        .with_max_token_lifetime_secs(Some(900))
    }

    #[test]
    fn record_round_trip_preserves_config() {
        let original = full_config();
        let record = original.to_record();
        let rebuilt = IssuerConfig::from_record(&record).unwrap();

        assert_eq!(rebuilt.issuer, original.issuer);
        assert_eq!(rebuilt.key_source, original.key_source);
        assert_eq!(rebuilt.audiences, original.audiences);
        assert_eq!(rebuilt.audience_required, original.audience_required);
        assert_eq!(rebuilt.allowed_algorithms, original.allowed_algorithms);
        assert_eq!(rebuilt.leeway_secs, original.leeway_secs);
        assert_eq!(rebuilt.identity_claim, original.identity_claim);
        assert_eq!(rebuilt.principal_type_rules.len(), 1);
        assert_eq!(rebuilt.principal_type_rules[0].claim, "roles");
        assert_eq!(rebuilt.principal_type_rules[0].principal_type, PrincipalType::Admin);
        assert_eq!(rebuilt.attribute_claims.len(), 2);
        assert_eq!(rebuilt.attribute_claims[1].delimiter.as_deref(), Some(" "));
        assert_eq!(rebuilt.max_token_lifetime_secs, Some(900));
    }

    #[test]
    fn from_record_rejects_zero_max_lifetime() {
        let mut record = full_config().to_record();
        record.max_token_lifetime_secs = Some(0);
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("max_token_lifetime_secs"));
    }

    #[test]
    fn from_record_rejects_hmac_algorithm() {
        let mut record = full_config().to_record();
        record.algorithms = vec!["HS256".to_string()];
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(matches!(err, OidcError::InvalidConfig { .. }));
        assert!(err.to_string().contains("asymmetric"));
    }

    #[test]
    fn from_record_rejects_unknown_algorithm() {
        let mut record = full_config().to_record();
        record.algorithms = vec!["RS256".to_string(), "BOGUS".to_string()];
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("unknown signing algorithm"));
    }

    #[test]
    fn from_record_rejects_audience_required_without_audiences() {
        let mut record = full_config().to_record();
        record.audience_required = true;
        record.audiences = Vec::new();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("no audience"));
    }

    #[test]
    fn from_record_allows_no_audiences_when_not_required() {
        let mut record = full_config().to_record();
        record.audience_required = false;
        record.audiences = Vec::new();
        IssuerConfig::from_record(&record).unwrap();
    }

    #[test]
    fn from_record_rejects_engine_autonomous_rule() {
        let mut record = full_config().to_record();
        record.principal_type_rules[0].principal_type = "engine-autonomous".to_string();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("engine-autonomous"));
    }

    #[test]
    fn from_record_rejects_unknown_identity_claim() {
        let mut record = full_config().to_record();
        record.identity_claim = "username".to_string();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("unknown identity claim"));
    }

    #[test]
    fn from_record_rejects_empty_key_source_url() {
        let mut record = full_config().to_record();
        record.key_source_url = String::new();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("key source URL"));
    }
}
