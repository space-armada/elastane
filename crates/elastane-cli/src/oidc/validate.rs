//! Token validation: from a bearer string to an [`AuthenticatedUser`].

use std::time::{Duration, Instant};

use base64::Engine;
use elastane_core::{AuthenticatedUser, now_epoch_secs};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::OidcError;
use super::claims;
use super::config::{
    DEFAULT_INTROSPECTION_CACHE_MAX_SECS, IntrospectionConfig, IssuerConfig, OidcConfig, is_asymmetric,
};
use super::introspect::{IntrospectionCache, TokenIntrospector};
use super::jwks::{JwksCache, JwksFetcher};

/// Claims deserialized from a validated token. `iat`/`exp` are kept typed for
/// the future-skew and lifetime checks, and `jti` for the revocation-denylist
/// lookup; the full payload is retained so the per-issuer mapping rules can read
/// arbitrary identity / principal / attribute claims. Registered claims like
/// `exp`/`aud`/`nbf`/`iss` are validated by the JWT library independently of
/// this struct.
#[derive(Debug, Deserialize)]
struct Claims {
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    jti: Option<String>,
    /// Present on an OIDC ID token from the Authorization Code flow; bound to the
    /// login attempt's server-generated nonce to defeat replay.
    #[serde(default)]
    nonce: Option<String>,
    #[serde(flatten)]
    all: serde_json::Map<String, serde_json::Value>,
}

/// A lookup against the revoked-token denylist, consulted per request for a
/// token that carries a `jti`. Injected like [`JwksFetcher`] so the validator
/// stays free of registry/storage concerns and remains unit-testable.
pub trait JtiDenylist: Send + Sync {
    /// Returns `true` if `(issuer, jti)` is on the active revocation denylist.
    /// An `Err` is treated by the validator as a reason to reject the token
    /// (fail closed), never to admit it.
    fn is_revoked(&self, issuer: &str, jti: &str) -> Result<bool, OidcError>;
}

/// A denylist that revokes nothing. Used where no registry is wired (the
/// validator's own tests) and where revocation does not apply.
pub struct NoRevocations;

impl JtiDenylist for NoRevocations {
    fn is_revoked(&self, _issuer: &str, _jti: &str) -> Result<bool, OidcError> {
        Ok(false)
    }
}

/// Just enough of the payload to read the (still unverified) `iss`, so the
/// matching issuer configuration can be chosen before signature verification.
#[derive(Deserialize)]
struct IssuerClaim {
    iss: String,
}

/// A validated OIDC ID token: the resolved identity plus the `jti`/`exp` a
/// browser session needs to track revocation and lifetime.
pub struct ValidatedIdToken {
    pub user: AuthenticatedUser,
    pub jti: Option<String>,
    pub expires_at: Option<i64>,
}

/// Validates OIDC/JWT bearer tokens against a set of trusted issuers, caching
/// each issuer's signing keys.
pub struct OidcValidator {
    config: OidcConfig,
    cache: JwksCache,
    introspection_cache: IntrospectionCache,
}

impl OidcValidator {
    /// Build a validator over the given issuer configuration with a default key
    /// cache.
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            cache: JwksCache::new(),
            introspection_cache: IntrospectionCache::new(),
        }
    }

    /// Build a validator with an explicit key cache (e.g. a custom TTL).
    pub fn with_cache(config: OidcConfig, cache: JwksCache) -> Self {
        Self {
            config,
            cache,
            introspection_cache: IntrospectionCache::new(),
        }
    }

    /// The trust config for an issuer, if configured. Used by the browser login
    /// flow to read an issuer's Authorization Code client settings.
    pub fn issuer_config(&self, issuer: &str) -> Option<&IssuerConfig> {
        self.config.get(issuer)
    }

    /// The issuers with browser Authorization Code login enabled.
    pub fn authcode_issuers(&self) -> Vec<&IssuerConfig> {
        self.config.authcode_issuers().collect()
    }

    /// Validate `token` and produce an [`AuthenticatedUser`].
    ///
    /// Steps: route by the unverified `iss` to its trust config; enforce an
    /// asymmetric algorithm on that issuer's allow-list (rejecting `none`/HMAC
    /// closes the algorithm-confusion attack); resolve the signing key by `kid`
    /// (refreshing on an unknown id); verify the signature and `iss`/`aud`/
    /// `exp`/`nbf`; enforce `iat` is not beyond the allowed skew into the future;
    /// reject a token whose lifetime exceeds the issuer's cap or whose `jti` is
    /// on the revocation denylist; then derive a baseline identity.
    pub async fn validate(
        &self,
        token: &str,
        fetcher: &dyn JwksFetcher,
        denylist: &dyn JtiDenylist,
    ) -> Result<AuthenticatedUser, OidcError> {
        Ok(self.validate_inner(token, fetcher, denylist, None, None).await?.user)
    }

    /// Validate an OIDC ID token returned by the browser Authorization Code flow.
    ///
    /// Same hardened path as [`validate`](OidcValidator::validate), with two
    /// ID-token specifics: the audience must be the browser `client_id` (an ID
    /// token's `aud` is the client, not the API audience), and the token's
    /// `nonce` must equal the login attempt's server-generated nonce, which
    /// binds the token to this browser session and defeats replay.
    pub async fn validate_id_token(
        &self,
        token: &str,
        fetcher: &dyn JwksFetcher,
        denylist: &dyn JtiDenylist,
        client_id: &str,
        expected_nonce: &str,
    ) -> Result<ValidatedIdToken, OidcError> {
        self.validate_inner(token, fetcher, denylist, Some(client_id), Some(expected_nonce))
            .await
    }

    async fn validate_inner(
        &self,
        token: &str,
        fetcher: &dyn JwksFetcher,
        denylist: &dyn JtiDenylist,
        audience_override: Option<&str>,
        expected_nonce: Option<&str>,
    ) -> Result<ValidatedIdToken, OidcError> {
        let issuer = unverified_issuer(token)?;
        let cfg = self.config.get(&issuer).ok_or(OidcError::UntrustedIssuer(issuer))?;
        // An introspection-mode issuer is not validated by local signature checks;
        // a JWT presented for it is not something this path can verify.
        if cfg.is_introspection() {
            return Err(OidcError::UntrustedIssuer(cfg.issuer.clone()));
        }

        let header = decode_header(token).map_err(|e| OidcError::MalformedToken(e.to_string()))?;
        if !is_asymmetric(header.alg) || !cfg.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::DisallowedAlgorithm(header.alg));
        }

        let jwk = self.cache.signing_key(cfg, header.kid.as_deref(), fetcher).await?;
        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| OidcError::KeyResolution(format!("signing key is unusable: {e}")))?;

        let validation = build_validation(cfg, header.alg, audience_override);
        let claims = decode::<Claims>(token, &decoding_key, &validation)
            .map_err(|e| OidcError::Validation(e.to_string()))?
            .claims;

        // Bind an ID token to its login attempt: the `nonce` must match the value
        // the server generated and stashed for this browser session.
        if let Some(expected) = expected_nonce {
            match claims.nonce.as_deref() {
                Some(actual) if actual == expected => {}
                _ => {
                    return Err(OidcError::Validation(
                        "ID token `nonce` does not match the login attempt".to_string(),
                    ));
                }
            }
        }

        // The JWT library validates `exp`/`nbf` but not `iat`. Reject a token
        // stamped further into the future than the configured skew allows.
        if let Some(iat) = claims.iat {
            if iat > now_epoch_secs() + cfg.leeway_secs as i64 {
                return Err(OidcError::IssuedInFuture);
            }
        }

        // Hard-max accepted lifetime (defense-in-depth on the short-lived-token
        // posture): cap `exp - iat`. Proving the bound needs `iat`; without it
        // the token's lifetime is unknowable, so reject when a cap is set.
        if let Some(max) = cfg.max_token_lifetime_secs {
            let iat = claims.iat.ok_or(OidcError::LifetimeUnverifiable)?;
            let exp = claims.exp.ok_or(OidcError::LifetimeUnverifiable)?;
            if exp.saturating_sub(iat) > max as i64 {
                return Err(OidcError::LifetimeExceeded);
            }
        }

        // Emergency revocation: a token carrying a `jti` is rejected if that
        // `jti` is on the issuer's denylist. Tokens without a `jti` cannot be
        // revoked by lookup and rely on the short-lived-token posture.
        if let Some(jti) = claims.jti.as_deref() {
            if denylist.is_revoked(&cfg.issuer, jti)? {
                return Err(OidcError::Revoked);
            }
        }

        // Apply the issuer's claim-mapping rules: select and qualify the identity
        // (verified-email required for `email`), derive `principal_type` from its
        // markers, and copy the allow-listed claims into attributes.
        let identity = claims::extract_identity(cfg, &claims.all)?;
        let principal_type = claims::derive_principal_type(cfg, &claims.all);
        let attributes = claims::extract_attributes(cfg, &claims.all);

        Ok(ValidatedIdToken {
            user: AuthenticatedUser {
                identity,
                principal_type,
                attributes,
            },
            jti: claims.jti,
            expires_at: claims.exp,
        })
    }

    /// Validate an opaque token via RFC 7662 introspection and produce an
    /// [`AuthenticatedUser`].
    ///
    /// Because the token carries no readable `iss`, each introspection-mode issuer
    /// is tried in turn (the common deployment configures one). A served cache hit
    /// returns immediately; otherwise the issuer's endpoint is called and the first
    /// `active` response wins. The response's claims pass the same audience check
    /// and identity / principal_type / attribute mapping a JWT's claims would, and a
    /// positive result is cached with a TTL bounded by the token's `exp` and the
    /// issuer's configured maximum. A token no issuer accepts is rejected; an
    /// endpoint that could not be reached fails closed.
    pub async fn introspect(
        &self,
        token: &str,
        introspector: &dyn TokenIntrospector,
    ) -> Result<AuthenticatedUser, OidcError> {
        let mut last_error: Option<OidcError> = None;
        for cfg in self.config.introspection_issuers() {
            let now = Instant::now();
            if let Some(user) = self.introspection_cache.lookup(&cfg.issuer, token, now) {
                return Ok(user);
            }

            let resp = match introspector.introspect(cfg, token).await {
                Ok(resp) => resp,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            if !resp.active {
                continue;
            }

            // The endpoint we called belongs to this issuer; if the response echoes
            // an `iss`, it must agree, guarding against a misconfigured endpoint.
            if let Some(iss) = resp.claims.get("iss").and_then(Value::as_str) {
                if iss != cfg.issuer {
                    last_error = Some(OidcError::UntrustedIssuer(iss.to_string()));
                    continue;
                }
            }

            // Enforce the audience when required, mirroring the local-JWT path.
            if cfg.audience_required && !audience_matches(&resp.claims, &cfg.audiences) {
                last_error = Some(OidcError::Validation(
                    "introspection response audience does not match the issuer's expected audience".to_string(),
                ));
                continue;
            }

            // The token is this issuer's; map its claims (a mapping failure such as
            // an unverified email is terminal, not a reason to try another issuer).
            let identity = claims::extract_identity(cfg, &resp.claims)?;
            let principal_type = claims::derive_principal_type(cfg, &resp.claims);
            let attributes = claims::extract_attributes(cfg, &resp.claims);
            let user = AuthenticatedUser {
                identity,
                principal_type,
                attributes,
            };

            let ttl = introspection_ttl(&resp.claims, cfg.introspection.as_ref());
            if !ttl.is_zero() {
                self.introspection_cache
                    .store(&cfg.issuer, token, user.clone(), ttl, now);
            }
            return Ok(user);
        }

        Err(last_error.unwrap_or(OidcError::IntrospectionInactive))
    }
}

/// Whether the response's `aud` claim (a string or array of strings) intersects
/// the issuer's accepted audiences.
fn audience_matches(claims: &Map<String, Value>, audiences: &[String]) -> bool {
    match claims.get("aud") {
        Some(Value::String(s)) => audiences.iter().any(|a| a == s),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|s| audiences.iter().any(|a| a == s)),
        _ => false,
    }
}

/// Cache TTL for a positive introspection result: the lesser of the token's
/// remaining `exp` and the issuer's configured maximum. A response with no `exp`
/// uses the maximum; an already-expired `exp` yields zero (do not cache).
fn introspection_ttl(claims: &Map<String, Value>, intro: Option<&IntrospectionConfig>) -> Duration {
    let max = intro
        .map(IntrospectionConfig::cache_max)
        .unwrap_or(DEFAULT_INTROSPECTION_CACHE_MAX_SECS);
    let secs = match claims.get("exp").and_then(Value::as_i64) {
        Some(exp) => {
            let remaining = exp - now_epoch_secs();
            if remaining <= 0 {
                0
            } else {
                remaining.min(max as i64) as u64
            }
        }
        None => max,
    };
    Duration::from_secs(secs)
}

/// Build the JWT library's validation rules from an issuer config: pin the
/// issuer, restrict algorithms to the asymmetric allow-list, enforce `exp`/`nbf`
/// within the configured skew, and require/relax `aud` per the issuer's setting.
///
/// `audience_override` pins `aud` to a specific value regardless of the issuer's
/// configured audiences and requirement flag. The ID-token path uses it to
/// require `aud == client_id`, since an ID token's audience is the OAuth client,
/// not the API audience the access-token path checks.
fn build_validation(cfg: &IssuerConfig, alg: Algorithm, audience_override: Option<&str>) -> Validation {
    let mut validation = Validation::new(alg);
    validation.algorithms = cfg.allowed_algorithms.clone();
    validation.set_issuer(&[cfg.issuer.as_str()]);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.leeway = cfg.leeway_secs;

    let mut required = vec!["exp".to_string(), "iss".to_string()];
    match audience_override {
        Some(aud) => {
            validation.validate_aud = true;
            validation.set_audience(&[aud]);
            required.push("aud".to_string());
        }
        None if cfg.audience_required => {
            validation.validate_aud = true;
            validation.set_audience(&cfg.audiences);
            required.push("aud".to_string());
        }
        None => {
            validation.validate_aud = false;
        }
    }
    validation.set_required_spec_claims(&required);
    validation
}

/// Read the `iss` claim from the token payload without verifying the signature,
/// used only to select the issuer configuration before verification.
fn unverified_issuer(token: &str) -> Result<String, OidcError> {
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| OidcError::MalformedToken("token is not a JWT".to_string()))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| OidcError::MalformedToken(format!("payload is not valid base64url: {e}")))?;
    let claim: IssuerClaim = serde_json::from_slice(&bytes)
        .map_err(|_| OidcError::MalformedToken("payload has no usable `iss` claim".to_string()))?;
    Ok(claim.iss)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::oidc::config::{AttributeClaim, IdentityClaim, IntrospectionConfig, KeySource, PrincipalTypeRule};
    use crate::oidc::introspect::{IntrospectionResponse, TokenIntrospector};
    use crate::oidc::jwks::JwksFetcher;
    use crate::oidc::test_support::{
        AUDIENCE, ISSUER, KID, base_claims, encode_alg_none, encode_hs256, encode_rs256, jwks_json, now_secs,
    };
    use async_trait::async_trait;
    use elastane_core::PrincipalType;
    use jsonwebtoken::jwk::JwkSet;

    struct StaticFetcher {
        set: JwkSet,
    }

    impl StaticFetcher {
        fn new() -> Self {
            Self {
                set: serde_json::from_str(&jwks_json()).expect("fixture JWKS parses"),
            }
        }
    }

    #[async_trait]
    impl JwksFetcher for StaticFetcher {
        async fn fetch_jwks(&self, _jwks_uri: &str) -> Result<JwkSet, OidcError> {
            Ok(self.set.clone())
        }
        async fn fetch_jwks_uri(&self, _discovery_url: &str) -> Result<String, OidcError> {
            Ok("https://idp.example.com/jwks".to_string())
        }
    }

    fn issuer_cfg() -> IssuerConfig {
        IssuerConfig::new(ISSUER, KeySource::Jwks("https://idp.example.com/jwks".to_string()))
            .with_audiences([AUDIENCE])
    }

    fn validator() -> OidcValidator {
        OidcValidator::new(OidcConfig::from_iter([issuer_cfg()]))
    }

    async fn validate(token: &str) -> Result<AuthenticatedUser, OidcError> {
        validator().validate(token, &StaticFetcher::new(), &NoRevocations).await
    }

    #[tokio::test]
    async fn valid_token_yields_authenticated_user() {
        let token = encode_rs256(&base_claims(), Some(KID));
        let user = validate(&token).await.expect("valid token");
        assert_eq!(user.identity, "alice@corp.example.com");
        assert_eq!(user.principal_type, PrincipalType::Interactive);
        assert!(user.attributes.is_empty());
    }

    // ── Identity claim ────────────────────────────────────────────

    #[tokio::test]
    async fn unverified_email_is_rejected() {
        let mut claims = base_claims();
        claims["email_verified"] = serde_json::json!(false);
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::EmailNotVerified)));
    }

    #[tokio::test]
    async fn missing_email_verified_is_rejected() {
        let mut claims = base_claims();
        claims.as_object_mut().unwrap().remove("email_verified");
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::EmailNotVerified)));
    }

    #[tokio::test]
    async fn subject_identity_is_issuer_qualified() {
        let cfg = issuer_cfg().with_identity_claim(IdentityClaim::Subject);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let token = encode_rs256(&base_claims(), Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(user.identity, "https://idp.example.com#alice");
    }

    #[tokio::test]
    async fn preferred_username_identity_is_issuer_qualified() {
        let cfg = issuer_cfg().with_identity_claim(IdentityClaim::PreferredUsername);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims["preferred_username"] = serde_json::json!("alice-pu");
        let token = encode_rs256(&claims, Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(user.identity, "https://idp.example.com#alice-pu");
    }

    // ── Principal type ────────────────────────────────────────────

    #[tokio::test]
    async fn admin_elevation_is_opt_in() {
        // The token carries the admin role, but no issuer rule maps it, so the
        // principal stays Interactive.
        let mut claims = base_claims();
        claims["roles"] = serde_json::json!(["elastane-admin"]);
        let token = encode_rs256(&claims, Some(KID));
        let user = validate(&token).await.expect("valid token");
        assert_eq!(user.principal_type, PrincipalType::Interactive);
    }

    #[tokio::test]
    async fn configured_admin_rule_elevates() {
        let cfg = issuer_cfg().with_principal_type_rules([PrincipalTypeRule::new(
            "roles",
            "elastane-admin",
            PrincipalType::Admin,
        )]);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims["roles"] = serde_json::json!(["member", "elastane-admin"]);
        let token = encode_rs256(&claims, Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(user.principal_type, PrincipalType::Admin);
    }

    #[tokio::test]
    async fn configured_service_marker_sets_service() {
        // A marker is matched by membership, the same shape as the admin `roles`
        // rule: the claim is an array (or scalar) whose values are compared whole.
        let cfg = issuer_cfg().with_principal_type_rules([PrincipalTypeRule::new(
            "roles",
            "service-account",
            PrincipalType::Service,
        )]);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims["roles"] = serde_json::json!(["service-account"]);
        let token = encode_rs256(&claims, Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(user.principal_type, PrincipalType::Service);
    }

    // ── Attributes ────────────────────────────────────────────────

    #[tokio::test]
    async fn allow_listed_group_claim_populates_attributes() {
        let cfg = issuer_cfg().with_attribute_claims([AttributeClaim::new("groups")]);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims["groups"] = serde_json::json!(["infra", "search"]);
        claims["department"] = serde_json::json!("eng");
        let token = encode_rs256(&claims, Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(
            user.attributes.get("groups").unwrap(),
            &vec!["infra".to_string(), "search".to_string()]
        );
        // A claim that is not allow-listed is never copied.
        assert!(!user.attributes.contains_key("department"));
    }

    #[tokio::test]
    async fn delimited_scope_claim_is_split() {
        let cfg = issuer_cfg().with_attribute_claims([AttributeClaim::new("scope").with_delimiter(" ")]);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims["scope"] = serde_json::json!("read write");
        let token = encode_rs256(&claims, Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(
            user.attributes.get("scope").unwrap(),
            &vec!["read".to_string(), "write".to_string()]
        );
    }

    // ── Algorithm hardening ───────────────────────────────────────

    #[tokio::test]
    async fn hmac_token_is_rejected() {
        // Algorithm-confusion attempt: HMAC signed, asking the server to treat a
        // public key as a shared secret.
        let token = encode_hs256(&base_claims());
        assert!(matches!(validate(&token).await, Err(OidcError::DisallowedAlgorithm(_))));
    }

    #[tokio::test]
    async fn alg_none_token_is_rejected() {
        let token = encode_alg_none(&base_claims());
        // `none` is not a recognized algorithm; the header fails to decode.
        assert!(matches!(validate(&token).await, Err(OidcError::MalformedToken(_))));
    }

    #[tokio::test]
    async fn algorithm_not_on_allow_list_is_rejected() {
        // Issuer accepts only ES256, but the token is RS256.
        let cfg = issuer_cfg().with_algorithms(vec![Algorithm::ES256]);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let token = encode_rs256(&base_claims(), Some(KID));
        let result = validator.validate(&token, &StaticFetcher::new(), &NoRevocations).await;
        assert!(matches!(result, Err(OidcError::DisallowedAlgorithm(Algorithm::RS256))));
    }

    // ── Issuer routing ────────────────────────────────────────────

    #[tokio::test]
    async fn unknown_issuer_is_rejected() {
        let mut claims = base_claims();
        claims["iss"] = serde_json::json!("https://evil.example.com");
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::UntrustedIssuer(_))));
    }

    #[tokio::test]
    async fn multi_issuer_routes_to_matching_config() {
        // Two issuers configured; only the one matching the token's `iss` carries
        // the audience the token was minted for.
        let primary = issuer_cfg();
        let other = IssuerConfig::new(
            "https://other.example.com",
            KeySource::Jwks("https://other.example.com/jwks".to_string()),
        )
        .with_audiences(["other-aud"]);
        let validator = OidcValidator::new(OidcConfig::from_iter([primary, other]));
        let token = encode_rs256(&base_claims(), Some(KID));
        let user = validator
            .validate(&token, &StaticFetcher::new(), &NoRevocations)
            .await
            .expect("valid token");
        assert_eq!(user.identity, "alice@corp.example.com");
    }

    // ── Time-based claims ─────────────────────────────────────────

    #[tokio::test]
    async fn expired_token_is_rejected() {
        let mut claims = base_claims();
        let now = now_secs();
        claims["iat"] = serde_json::json!(now - 7200);
        claims["nbf"] = serde_json::json!(now - 7200);
        claims["exp"] = serde_json::json!(now - 3600);
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn not_yet_valid_token_is_rejected() {
        let mut claims = base_claims();
        let now = now_secs();
        claims["nbf"] = serde_json::json!(now + 3600);
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn nbf_within_skew_is_accepted() {
        let mut claims = base_claims();
        let now = now_secs();
        // 30s in the future, within the default 60s skew.
        claims["nbf"] = serde_json::json!(now + 30);
        let token = encode_rs256(&claims, Some(KID));
        assert!(validate(&token).await.is_ok());
    }

    #[tokio::test]
    async fn iat_in_future_beyond_skew_is_rejected() {
        let mut claims = base_claims();
        let now = now_secs();
        claims["iat"] = serde_json::json!(now + 3600);
        // exp must stay in the future so only iat is the issue.
        claims["exp"] = serde_json::json!(now + 7200);
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::IssuedInFuture)));
    }

    #[tokio::test]
    async fn iat_within_skew_is_accepted() {
        let mut claims = base_claims();
        let now = now_secs();
        claims["iat"] = serde_json::json!(now + 30);
        let token = encode_rs256(&claims, Some(KID));
        assert!(validate(&token).await.is_ok());
    }

    // ── Hard-max accepted lifetime ────────────────────────────────

    fn validator_with(cfg: IssuerConfig) -> OidcValidator {
        OidcValidator::new(OidcConfig::from_iter([cfg]))
    }

    #[tokio::test]
    async fn lifetime_within_max_is_accepted() {
        // base_claims spans 3600s; a 7200s cap admits it.
        let v = validator_with(issuer_cfg().with_max_token_lifetime_secs(Some(7200)));
        let token = encode_rs256(&base_claims(), Some(KID));
        assert!(v.validate(&token, &StaticFetcher::new(), &NoRevocations).await.is_ok());
    }

    #[tokio::test]
    async fn lifetime_over_max_is_rejected() {
        // base_claims spans 3600s; a 1800s cap rejects it.
        let v = validator_with(issuer_cfg().with_max_token_lifetime_secs(Some(1800)));
        let token = encode_rs256(&base_claims(), Some(KID));
        let result = v.validate(&token, &StaticFetcher::new(), &NoRevocations).await;
        assert!(matches!(result, Err(OidcError::LifetimeExceeded)));
    }

    #[tokio::test]
    async fn missing_iat_with_max_is_rejected() {
        let v = validator_with(issuer_cfg().with_max_token_lifetime_secs(Some(7200)));
        let mut claims = base_claims();
        claims.as_object_mut().unwrap().remove("iat");
        let token = encode_rs256(&claims, Some(KID));
        let result = v.validate(&token, &StaticFetcher::new(), &NoRevocations).await;
        assert!(matches!(result, Err(OidcError::LifetimeUnverifiable)));
    }

    #[tokio::test]
    async fn missing_iat_without_max_is_accepted() {
        // No cap configured, so a missing `iat` is fine.
        let mut claims = base_claims();
        claims.as_object_mut().unwrap().remove("iat");
        let token = encode_rs256(&claims, Some(KID));
        assert!(validate(&token).await.is_ok());
    }

    // ── Revocation denylist ───────────────────────────────────────

    struct StubDenylist {
        revoked: Option<(String, String)>,
        error: bool,
    }

    impl StubDenylist {
        fn empty() -> Self {
            Self {
                revoked: None,
                error: false,
            }
        }
        fn revoking(issuer: &str, jti: &str) -> Self {
            Self {
                revoked: Some((issuer.to_string(), jti.to_string())),
                error: false,
            }
        }
        fn failing() -> Self {
            Self {
                revoked: None,
                error: true,
            }
        }
    }

    impl JtiDenylist for StubDenylist {
        fn is_revoked(&self, issuer: &str, jti: &str) -> Result<bool, OidcError> {
            if self.error {
                return Err(OidcError::RevocationUnavailable("backend down".to_string()));
            }
            Ok(self.revoked.as_ref().is_some_and(|(i, j)| i == issuer && j == jti))
        }
    }

    #[tokio::test]
    async fn revoked_jti_is_rejected() {
        let mut claims = base_claims();
        claims["jti"] = serde_json::json!("tok-1");
        let token = encode_rs256(&claims, Some(KID));
        let denylist = StubDenylist::revoking(ISSUER, "tok-1");
        let result = validator().validate(&token, &StaticFetcher::new(), &denylist).await;
        assert!(matches!(result, Err(OidcError::Revoked)));
    }

    #[tokio::test]
    async fn unrevoked_jti_is_accepted() {
        let mut claims = base_claims();
        claims["jti"] = serde_json::json!("tok-2");
        let token = encode_rs256(&claims, Some(KID));
        let denylist = StubDenylist::revoking(ISSUER, "tok-1");
        assert!(
            validator()
                .validate(&token, &StaticFetcher::new(), &denylist)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn denylist_error_fails_closed() {
        let mut claims = base_claims();
        claims["jti"] = serde_json::json!("tok-1");
        let token = encode_rs256(&claims, Some(KID));
        let result = validator()
            .validate(&token, &StaticFetcher::new(), &StubDenylist::failing())
            .await;
        assert!(matches!(result, Err(OidcError::RevocationUnavailable(_))));
    }

    #[tokio::test]
    async fn token_without_jti_skips_denylist() {
        // base_claims carries no `jti`; even a failing denylist is never consulted.
        let token = encode_rs256(&base_claims(), Some(KID));
        assert!(
            validator()
                .validate(&token, &StaticFetcher::new(), &StubDenylist::failing())
                .await
                .is_ok()
        );
    }

    // ── Audience ──────────────────────────────────────────────────

    #[tokio::test]
    async fn missing_audience_when_required_is_rejected() {
        let mut claims = base_claims();
        claims.as_object_mut().unwrap().remove("aud");
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn wrong_audience_when_required_is_rejected() {
        let mut claims = base_claims();
        claims["aud"] = serde_json::json!("some-other-service");
        let token = encode_rs256(&claims, Some(KID));
        assert!(matches!(validate(&token).await, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn missing_audience_when_relaxed_is_accepted() {
        let cfg = issuer_cfg()
            .with_audiences(Vec::<String>::new())
            .with_audience_required(false);
        let validator = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = base_claims();
        claims.as_object_mut().unwrap().remove("aud");
        let token = encode_rs256(&claims, Some(KID));
        assert!(
            validator
                .validate(&token, &StaticFetcher::new(), &NoRevocations)
                .await
                .is_ok()
        );
    }

    // ── Signature ─────────────────────────────────────────────────

    #[tokio::test]
    async fn tampered_signature_is_rejected() {
        let token = encode_rs256(&base_claims(), Some(KID));
        // Replace the last character of the signature with a guaranteed-different
        // one so the signature no longer verifies.
        let mut parts: Vec<&str> = token.split('.').collect();
        let sig = parts[2].to_string();
        let last = sig.chars().next_back().unwrap();
        let replacement = if last == 'A' { 'B' } else { 'A' };
        let tampered_sig = format!("{}{}", &sig[..sig.len() - 1], replacement);
        parts[2] = &tampered_sig;
        let tampered = parts.join(".");
        assert!(matches!(validate(&tampered).await, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn unknown_kid_is_rejected() {
        let token = encode_rs256(&base_claims(), Some("rotated-key"));
        assert!(matches!(validate(&token).await, Err(OidcError::UnknownKeyId(_))));
    }

    #[tokio::test]
    async fn malformed_token_is_rejected() {
        assert!(matches!(validate("not-a-jwt").await, Err(OidcError::MalformedToken(_))));
    }

    // ── ID token (Authorization Code flow) ────────────────────────

    fn id_token_claims(client_id: &str, nonce: Option<&str>) -> serde_json::Value {
        let mut c = base_claims();
        c["aud"] = serde_json::json!(client_id);
        if let Some(n) = nonce {
            c["nonce"] = serde_json::json!(n);
        }
        c
    }

    async fn validate_id(token: &str, client_id: &str, nonce: &str) -> Result<ValidatedIdToken, OidcError> {
        validator()
            .validate_id_token(token, &StaticFetcher::new(), &NoRevocations, client_id, nonce)
            .await
    }

    #[tokio::test]
    async fn id_token_with_matching_nonce_and_client_aud_is_accepted() {
        let mut claims = id_token_claims("browser-client", Some("n-123"));
        claims["jti"] = serde_json::json!("id-1");
        let token = encode_rs256(&claims, Some(KID));
        let validated = validate_id(&token, "browser-client", "n-123")
            .await
            .expect("valid id token");
        assert_eq!(validated.user.identity, "alice@corp.example.com");
        assert_eq!(validated.jti.as_deref(), Some("id-1"));
        assert!(validated.expires_at.is_some());
    }

    #[tokio::test]
    async fn id_token_with_mismatched_nonce_is_rejected() {
        let token = encode_rs256(&id_token_claims("browser-client", Some("n-123")), Some(KID));
        assert!(matches!(
            validate_id(&token, "browser-client", "n-999").await,
            Err(OidcError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn id_token_without_nonce_is_rejected() {
        let token = encode_rs256(&id_token_claims("browser-client", None), Some(KID));
        assert!(matches!(
            validate_id(&token, "browser-client", "n-123").await,
            Err(OidcError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn id_token_with_wrong_client_aud_is_rejected() {
        // `aud` carries the API audience, not the browser client id: rejected.
        let token = encode_rs256(&id_token_claims("elastane", Some("n-123")), Some(KID));
        assert!(matches!(
            validate_id(&token, "browser-client", "n-123").await,
            Err(OidcError::Validation(_))
        ));
    }

    // ── Introspection ─────────────────────────────────────────────

    /// A `TokenIntrospector` that returns a canned response and counts calls.
    struct StubIntrospector {
        active: bool,
        claims: Map<String, Value>,
        calls: AtomicUsize,
        fail: bool,
    }

    impl StubIntrospector {
        fn active(claims: serde_json::Value) -> Self {
            Self {
                active: true,
                claims: claims.as_object().expect("object").clone(),
                calls: AtomicUsize::new(0),
                fail: false,
            }
        }
        fn inactive() -> Self {
            Self {
                active: false,
                claims: Map::new(),
                calls: AtomicUsize::new(0),
                fail: false,
            }
        }
        fn failing() -> Self {
            Self {
                active: false,
                claims: Map::new(),
                calls: AtomicUsize::new(0),
                fail: true,
            }
        }
    }

    #[async_trait]
    impl TokenIntrospector for StubIntrospector {
        async fn introspect(&self, _cfg: &IssuerConfig, _token: &str) -> Result<IntrospectionResponse, OidcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(OidcError::IntrospectionFailed("endpoint down".to_string()));
            }
            Ok(IntrospectionResponse {
                active: self.active,
                claims: self.claims.clone(),
            })
        }
    }

    fn introspection_cfg() -> IssuerConfig {
        IssuerConfig::new_introspection(
            ISSUER,
            IntrospectionConfig {
                endpoint: "https://idp.example.com/introspect".to_string(),
                client_id: None,
                client_secret_env: None,
                cache_max_secs: Some(30),
            },
        )
        .with_audiences([AUDIENCE])
    }

    fn introspection_validator() -> OidcValidator {
        OidcValidator::new(OidcConfig::from_iter([introspection_cfg()]))
    }

    fn active_claims() -> serde_json::Value {
        serde_json::json!({
            "email": "alice@corp.example.com",
            "email_verified": true,
            "aud": "elastane",
            "iss": ISSUER,
        })
    }

    #[tokio::test]
    async fn introspection_active_token_maps_user() {
        let v = introspection_validator();
        let user = v
            .introspect("opaque-token", &StubIntrospector::active(active_claims()))
            .await
            .expect("active token");
        assert_eq!(user.identity, "alice@corp.example.com");
        assert_eq!(user.principal_type, PrincipalType::Interactive);
    }

    #[tokio::test]
    async fn introspection_inactive_token_is_rejected() {
        let v = introspection_validator();
        let result = v.introspect("opaque-token", &StubIntrospector::inactive()).await;
        assert!(matches!(result, Err(OidcError::IntrospectionInactive)));
    }

    #[tokio::test]
    async fn introspection_audience_required_is_enforced() {
        let v = introspection_validator();
        let mut claims = active_claims();
        claims["aud"] = serde_json::json!("some-other-service");
        let result = v.introspect("opaque-token", &StubIntrospector::active(claims)).await;
        assert!(matches!(result, Err(OidcError::Validation(_))));
    }

    #[tokio::test]
    async fn introspection_iss_mismatch_is_rejected() {
        let v = introspection_validator();
        let mut claims = active_claims();
        claims["iss"] = serde_json::json!("https://evil.example.com");
        let result = v.introspect("opaque-token", &StubIntrospector::active(claims)).await;
        assert!(matches!(result, Err(OidcError::UntrustedIssuer(_))));
    }

    #[tokio::test]
    async fn introspection_caches_positive_result() {
        let v = introspection_validator();
        let mut claims = active_claims();
        claims["exp"] = serde_json::json!(now_secs() + 300);
        let stub = StubIntrospector::active(claims);
        v.introspect("opaque-token", &stub).await.unwrap();
        v.introspect("opaque-token", &stub).await.unwrap();
        // Second call served from cache: the endpoint is hit exactly once.
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn introspection_endpoint_error_fails_closed() {
        let v = introspection_validator();
        let result = v.introspect("opaque-token", &StubIntrospector::failing()).await;
        assert!(matches!(result, Err(OidcError::IntrospectionFailed(_))));
    }

    #[tokio::test]
    async fn introspection_unverified_email_is_rejected() {
        let v = introspection_validator();
        let mut claims = active_claims();
        claims["email_verified"] = serde_json::json!(false);
        let result = v.introspect("opaque-token", &StubIntrospector::active(claims)).await;
        assert!(matches!(result, Err(OidcError::EmailNotVerified)));
    }

    #[tokio::test]
    async fn introspection_maps_attributes_and_principal_type() {
        let cfg = introspection_cfg()
            .with_attribute_claims([AttributeClaim::new("groups")])
            .with_principal_type_rules([PrincipalTypeRule::new("roles", "elastane-admin", PrincipalType::Admin)]);
        let v = OidcValidator::new(OidcConfig::from_iter([cfg]));
        let mut claims = active_claims();
        claims["groups"] = serde_json::json!(["infra", "search"]);
        claims["roles"] = serde_json::json!(["elastane-admin"]);
        let user = v
            .introspect("opaque-token", &StubIntrospector::active(claims))
            .await
            .expect("active token");
        assert_eq!(user.principal_type, PrincipalType::Admin);
        assert_eq!(
            user.attributes.get("groups").unwrap(),
            &vec!["infra".to_string(), "search".to_string()]
        );
    }

    #[tokio::test]
    async fn jwt_for_introspection_issuer_is_not_locally_validated() {
        // A JWT whose `iss` is an introspection-mode issuer cannot be verified by
        // the local-signature path; it is rejected as untrusted there.
        let v = introspection_validator();
        let token = encode_rs256(&base_claims(), Some(KID));
        let result = v.validate(&token, &StaticFetcher::new(), &NoRevocations).await;
        assert!(matches!(result, Err(OidcError::UntrustedIssuer(_))));
    }
}
