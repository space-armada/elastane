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

/// Default upper bound, in seconds, on caching an introspection response. Kept
/// short so a revoked token stops validating quickly — the whole point of
/// introspection is near-instant revocation.
pub const DEFAULT_INTROSPECTION_CACHE_MAX_SECS: u64 = 60;

/// Configuration for validating an issuer's tokens via RFC 7662 introspection
/// instead of local JWT signature verification.
///
/// Used for IdPs that mint opaque access tokens: the resource server posts the
/// token to `endpoint`, the IdP reports whether it is `active` and returns its
/// claims, and those claims feed the same identity/principal/attribute mapping a
/// JWT would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionConfig {
    /// The RFC 7662 introspection endpoint URL.
    pub endpoint: String,
    /// Client identifier the resource server presents to the endpoint (HTTP Basic
    /// username). An identifier, not a secret. `None` when the endpoint needs no
    /// client authentication.
    pub client_id: Option<String>,
    /// Name of the environment variable holding the client secret. The name is
    /// config; the secret itself is resolved from the environment or keychain at
    /// request time and never persisted in plaintext.
    pub client_secret_env: Option<String>,
    /// Upper bound, in seconds, on caching a response. The effective TTL is the
    /// lesser of this and the token's remaining `exp`. `None` selects
    /// [`DEFAULT_INTROSPECTION_CACHE_MAX_SECS`].
    pub cache_max_secs: Option<u64>,
}

impl IntrospectionConfig {
    /// The effective cache TTL bound, applying the engine default when unset.
    pub fn cache_max(&self) -> u64 {
        self.cache_max_secs.unwrap_or(DEFAULT_INTROSPECTION_CACHE_MAX_SECS)
    }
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
    /// Local-JWT mode only; introspection delegates validity to the IdP.
    pub max_token_lifetime_secs: Option<u64>,
    /// When `Some`, this issuer's tokens are validated by RFC 7662 introspection
    /// rather than local JWT signature verification. `None` (default) is local
    /// JWT mode, so `key_source` and `allowed_algorithms` apply.
    pub introspection: Option<IntrospectionConfig>,
    /// When `Some`, browser login via the OAuth Authorization Code flow is
    /// enabled for this issuer. Requires a discovery key source so the authorize
    /// and token endpoints are discoverable. `None` (default) means this issuer
    /// accepts only bearer/JWT presentation, not a browser redirect login.
    pub authcode: Option<AuthCodeConfig>,
}

/// OAuth Authorization Code client configuration for browser login.
///
/// The ID token returned by the flow is validated by the same local-JWT path
/// (`key_source` JWKS, `allowed_algorithms`) the bearer path uses, so browser
/// login is only meaningful on a local-JWT, discovery-mode issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCodeConfig {
    /// OAuth client identifier registered at the IdP.
    pub client_id: String,
    /// Name of the environment variable holding the client secret. The name is
    /// config; the secret is resolved at request time and never stored plaintext.
    /// `None` for a public client (PKCE-only, no client secret).
    pub client_secret_env: Option<String>,
    /// Absolute redirect URL registered at the IdP (the server's `…/ui/callback`).
    /// `None` falls back to the request origin at flow time.
    pub redirect_url: Option<String>,
    /// Requested scopes. Empty selects [`DEFAULT_AUTHCODE_SCOPES`].
    pub scopes: Vec<String>,
    /// Recommended bearer for CLI `elastane login`: `"access"` or `"id"`. `None`
    /// leaves the CLI default (`access`). Advertised by the login-hints endpoint;
    /// distinct from the browser flow, which always validates the ID token.
    pub login_bearer_type: Option<String>,
}

/// Scopes requested when an issuer configures no explicit scope list.
pub const DEFAULT_AUTHCODE_SCOPES: [&str; 3] = ["openid", "email", "profile"];

impl AuthCodeConfig {
    /// The effective scope list, applying the engine default when none are set.
    pub fn effective_scopes(&self) -> Vec<String> {
        if self.scopes.is_empty() {
            DEFAULT_AUTHCODE_SCOPES.iter().map(|s| s.to_string()).collect()
        } else {
            self.scopes.clone()
        }
    }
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
            introspection: None,
            authcode: None,
        }
    }

    /// Construct an introspection-mode config: the issuer's tokens are validated
    /// by the IdP's RFC 7662 endpoint rather than a local signature check. The
    /// `key_source` is inert in this mode; a placeholder is stored so callers that
    /// only read it (e.g. serialization) keep working.
    pub fn new_introspection(issuer: impl Into<String>, introspection: IntrospectionConfig) -> Self {
        let mut cfg = Self::new(issuer, KeySource::Jwks(String::new()));
        cfg.introspection = Some(introspection);
        cfg
    }

    /// Whether this issuer is validated by RFC 7662 introspection rather than
    /// local JWT signature verification.
    pub fn is_introspection(&self) -> bool {
        self.introspection.is_some()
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

    /// Switch this issuer to RFC 7662 introspection validation.
    pub fn with_introspection(mut self, introspection: IntrospectionConfig) -> Self {
        self.introspection = Some(introspection);
        self
    }

    /// Enable browser Authorization Code login for this issuer.
    pub fn with_authcode(mut self, authcode: AuthCodeConfig) -> Self {
        self.authcode = Some(authcode);
        self
    }

    /// Whether browser Authorization Code login is enabled for this issuer.
    pub fn has_authcode(&self) -> bool {
        self.authcode.is_some()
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

        // Introspection mode validates against the IdP's RFC 7662 endpoint, so the
        // signing-key source and algorithm allow-list do not apply; only the
        // endpoint (and the shared claim-mapping rules below) are required.
        let introspection = match record.validation_mode.as_str() {
            "introspection" => {
                if record.introspection_endpoint.trim().is_empty() {
                    return Err(invalid(
                        "introspection mode requires an introspection endpoint URL".to_string(),
                    ));
                }
                Some(IntrospectionConfig {
                    endpoint: record.introspection_endpoint.clone(),
                    client_id: record.introspection_client_id.clone(),
                    client_secret_env: record.introspection_client_secret_env.clone(),
                    cache_max_secs: record.introspection_cache_max_secs,
                })
            }
            "local_jwt" => None,
            other => return Err(invalid(format!("unknown validation mode `{other}`"))),
        };

        // For local-JWT mode the key source must be present and usable; for
        // introspection it is inert and a placeholder stands in.
        let key_source = if introspection.is_some() {
            KeySource::Jwks(String::new())
        } else {
            if record.key_source_url.trim().is_empty() {
                return Err(invalid("key source URL must not be empty".to_string()));
            }
            match record.key_source_kind.as_str() {
                "discovery" => KeySource::Discovery(record.key_source_url.clone()),
                "jwks" => KeySource::Jwks(record.key_source_url.clone()),
                other => return Err(invalid(format!("unknown key source kind `{other}`"))),
            }
        };

        let identity_claim = match record.identity_claim.as_str() {
            "email" => IdentityClaim::Email,
            "sub" => IdentityClaim::Subject,
            "preferred_username" => IdentityClaim::PreferredUsername,
            other => return Err(invalid(format!("unknown identity claim `{other}`"))),
        };

        // Algorithm allow-list governs local JWT verification only. Under
        // introspection the IdP validates the signature, so the list is inert and
        // a placeholder stands in rather than forcing operators to configure one.
        let allowed_algorithms = if introspection.is_some() {
            vec![Algorithm::RS256]
        } else {
            let parsed = record
                .algorithms
                .iter()
                .map(|name| parse_algorithm(name).ok_or_else(|| invalid(format!("unknown signing algorithm `{name}`"))))
                .collect::<Result<Vec<_>, _>>()?;
            if parsed.is_empty() {
                return Err(invalid("at least one signing algorithm is required".to_string()));
            }
            if !parsed.iter().copied().all(is_asymmetric) {
                return Err(invalid(
                    "only asymmetric signing algorithms are allowed (HMAC/none are rejected)".to_string(),
                ));
            }
            parsed
        };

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

        // Browser Authorization Code login. The ID token it returns is validated by
        // the local-JWT path, and the authorize/token endpoints are read from the
        // discovery document, so browser login requires a local-JWT, discovery-mode
        // issuer. Reject a config that could never complete the flow.
        let authcode = match record.client_id.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(client_id) => {
                if introspection.is_some() {
                    return Err(invalid(
                        "browser login (client_id) is not supported on an introspection issuer; \
                         use a local-JWT discovery issuer"
                            .to_string(),
                    ));
                }
                if !matches!(key_source, KeySource::Discovery(_)) {
                    return Err(invalid(
                        "browser login (client_id) requires a discovery key source so the authorize \
                         and token endpoints can be resolved"
                            .to_string(),
                    ));
                }
                let login_bearer_type = match record.login_bearer_type.as_deref().filter(|s| !s.is_empty()) {
                    Some(mode) if mode == "access" || mode == "id" => Some(mode.to_string()),
                    Some(other) => {
                        return Err(invalid(format!(
                            "login_bearer_type must be `access` or `id`, got `{other}`"
                        )));
                    }
                    None => None,
                };
                Some(AuthCodeConfig {
                    client_id: client_id.to_string(),
                    client_secret_env: record.client_secret_env.clone().filter(|s| !s.is_empty()),
                    redirect_url: record.redirect_url.clone().filter(|s| !s.is_empty()),
                    scopes: record.scopes.clone(),
                    login_bearer_type,
                })
            }
            None => None,
        };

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
            introspection,
            authcode,
        })
    }

    /// Produces the durable [`OidcIssuerRecord`] form of this config, the inverse
    /// of [`from_record`](IssuerConfig::from_record).
    pub fn to_record(&self) -> OidcIssuerRecord {
        // An introspection issuer's key source is inert, so store empty key-source
        // columns and let the validation mode carry the meaning.
        let (key_source_kind, key_source_url) = match (&self.introspection, &self.key_source) {
            (Some(_), _) => (String::new(), String::new()),
            (None, KeySource::Discovery(url)) => ("discovery".to_string(), url.clone()),
            (None, KeySource::Jwks(url)) => ("jwks".to_string(), url.clone()),
        };
        let validation_mode = if self.introspection.is_some() {
            "introspection"
        } else {
            "local_jwt"
        };

        OidcIssuerRecord {
            issuer: self.issuer.clone(),
            key_source_kind,
            key_source_url,
            audiences: self.audiences.clone(),
            audience_required: self.audience_required,
            // The algorithm allow-list is inert under introspection, so persist it
            // empty there rather than the placeholder the config carries.
            algorithms: if self.introspection.is_some() {
                Vec::new()
            } else {
                self.allowed_algorithms
                    .iter()
                    .copied()
                    .map(algorithm_name)
                    .map(str::to_string)
                    .collect()
            },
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
            validation_mode: validation_mode.to_string(),
            introspection_endpoint: self
                .introspection
                .as_ref()
                .map(|i| i.endpoint.clone())
                .unwrap_or_default(),
            introspection_client_id: self.introspection.as_ref().and_then(|i| i.client_id.clone()),
            introspection_client_secret_env: self.introspection.as_ref().and_then(|i| i.client_secret_env.clone()),
            introspection_cache_max_secs: self.introspection.as_ref().and_then(|i| i.cache_max_secs),
            client_id: self.authcode.as_ref().map(|a| a.client_id.clone()),
            client_secret_env: self.authcode.as_ref().and_then(|a| a.client_secret_env.clone()),
            redirect_url: self.authcode.as_ref().and_then(|a| a.redirect_url.clone()),
            scopes: self.authcode.as_ref().map(|a| a.scopes.clone()).unwrap_or_default(),
            login_bearer_type: self.authcode.as_ref().and_then(|a| a.login_bearer_type.clone()),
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

    /// Iterate the issuers validated by RFC 7662 introspection, in issuer order.
    pub fn introspection_issuers(&self) -> impl Iterator<Item = &IssuerConfig> {
        self.issuers.values().filter(|c| c.is_introspection())
    }

    /// True if any configured issuer uses introspection validation.
    pub fn has_introspection(&self) -> bool {
        self.issuers.values().any(IssuerConfig::is_introspection)
    }

    /// Iterate the issuers that have browser Authorization Code login enabled, in
    /// issuer order.
    pub fn authcode_issuers(&self) -> impl Iterator<Item = &IssuerConfig> {
        self.issuers.values().filter(|c| c.has_authcode())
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

    fn introspection_config() -> IssuerConfig {
        IssuerConfig::new_introspection(
            "https://opaque.example.com",
            IntrospectionConfig {
                endpoint: "https://opaque.example.com/oauth2/introspect".to_string(),
                client_id: Some("elastane-rs".to_string()),
                client_secret_env: Some("ELASTANE_INTROSPECT_SECRET".to_string()),
                cache_max_secs: Some(30),
            },
        )
        .with_audiences(["elastane"])
        .with_attribute_claims([AttributeClaim::new("scope").with_delimiter(" ")])
    }

    #[test]
    fn introspection_round_trips_through_record() {
        let original = introspection_config();
        assert!(original.is_introspection());
        let record = original.to_record();
        assert_eq!(record.validation_mode, "introspection");
        assert!(record.algorithms.is_empty());
        assert!(record.key_source_url.is_empty());

        let rebuilt = IssuerConfig::from_record(&record).unwrap();
        assert!(rebuilt.is_introspection());
        let intro = rebuilt.introspection.unwrap();
        assert_eq!(intro.endpoint, "https://opaque.example.com/oauth2/introspect");
        assert_eq!(intro.client_id.as_deref(), Some("elastane-rs"));
        assert_eq!(intro.client_secret_env.as_deref(), Some("ELASTANE_INTROSPECT_SECRET"));
        assert_eq!(intro.cache_max_secs, Some(30));
    }

    #[test]
    fn introspection_cache_max_defaults_when_unset() {
        let intro = IntrospectionConfig {
            endpoint: "https://idp/introspect".to_string(),
            client_id: None,
            client_secret_env: None,
            cache_max_secs: None,
        };
        assert_eq!(intro.cache_max(), DEFAULT_INTROSPECTION_CACHE_MAX_SECS);
    }

    #[test]
    fn from_record_rejects_introspection_without_endpoint() {
        let mut record = introspection_config().to_record();
        record.introspection_endpoint = String::new();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("introspection endpoint"));
    }

    #[test]
    fn from_record_rejects_unknown_validation_mode() {
        let mut record = introspection_config().to_record();
        record.validation_mode = "magic".to_string();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("unknown validation mode"));
    }

    #[test]
    fn introspection_skips_local_jwt_key_and_algo_requirements() {
        // An introspection record carries no key source or algorithms; from_record
        // must accept it rather than applying the local-JWT requirements.
        let record = introspection_config().to_record();
        assert!(IssuerConfig::from_record(&record).is_ok());
    }

    fn authcode_config() -> IssuerConfig {
        IssuerConfig::new(
            "https://idp.example.com",
            KeySource::Discovery("https://idp.example.com/.well-known/openid-configuration".to_string()),
        )
        .with_audiences(["elastane"])
        .with_authcode(AuthCodeConfig {
            client_id: "elastane-browser".to_string(),
            client_secret_env: Some("ELASTANE_OIDC_CLIENT_SECRET".to_string()),
            redirect_url: Some("https://mem.example.com/ui/callback".to_string()),
            scopes: vec!["openid".to_string(), "email".to_string()],
            login_bearer_type: Some("id".to_string()),
        })
    }

    #[test]
    fn authcode_round_trips_through_record() {
        let original = authcode_config();
        let record = original.to_record();
        assert_eq!(record.client_id.as_deref(), Some("elastane-browser"));
        assert_eq!(record.client_secret_env.as_deref(), Some("ELASTANE_OIDC_CLIENT_SECRET"));
        assert_eq!(
            record.redirect_url.as_deref(),
            Some("https://mem.example.com/ui/callback")
        );
        assert_eq!(record.scopes, vec!["openid", "email"]);
        assert_eq!(record.login_bearer_type.as_deref(), Some("id"));

        let rebuilt = IssuerConfig::from_record(&record).unwrap();
        assert!(rebuilt.has_authcode());
        let ac = rebuilt.authcode.unwrap();
        assert_eq!(ac.client_id, "elastane-browser");
        assert_eq!(ac.client_secret_env.as_deref(), Some("ELASTANE_OIDC_CLIENT_SECRET"));
        assert_eq!(ac.effective_scopes(), vec!["openid", "email"]);
        assert_eq!(ac.login_bearer_type.as_deref(), Some("id"));
    }

    #[test]
    fn from_record_rejects_bad_login_bearer_type() {
        let mut record = authcode_config().to_record();
        record.login_bearer_type = Some("bogus".to_string());
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(
            err.to_string().contains("login_bearer_type"),
            "expected a login_bearer_type error, got {err}"
        );
    }

    #[test]
    fn authcode_default_scopes_apply_when_empty() {
        let ac = AuthCodeConfig {
            client_id: "c".to_string(),
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        };
        assert_eq!(ac.effective_scopes(), vec!["openid", "email", "profile"]);
    }

    #[test]
    fn from_record_rejects_authcode_on_jwks_issuer() {
        // A jwks (non-discovery) issuer cannot resolve the authorize/token
        // endpoints, so a client_id there is a loud config error.
        let mut record = authcode_config().to_record();
        record.key_source_kind = "jwks".to_string();
        record.key_source_url = "https://idp.example.com/jwks".to_string();
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("discovery key source"));
    }

    #[test]
    fn from_record_rejects_authcode_on_introspection_issuer() {
        let mut record = introspection_config().to_record();
        record.client_id = Some("elastane-browser".to_string());
        let err = IssuerConfig::from_record(&record).unwrap_err();
        assert!(err.to_string().contains("introspection issuer"));
    }

    #[test]
    fn config_reports_introspection_issuers() {
        let config = OidcConfig::from_iter([cfg("https://jwt.example.com"), introspection_config()]);
        assert!(config.has_introspection());
        let introspection: Vec<_> = config.introspection_issuers().map(|c| c.issuer.as_str()).collect();
        assert_eq!(introspection, vec!["https://opaque.example.com"]);
    }
}
