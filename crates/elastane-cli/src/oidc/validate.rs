//! Token validation: from a bearer string to an [`AuthenticatedUser`].

use base64::Engine;
use elastane_core::{AuthenticatedUser, now_epoch_secs};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;

use super::OidcError;
use super::claims;
use super::config::{IssuerConfig, OidcConfig, is_asymmetric};
use super::jwks::{JwksCache, JwksFetcher};

/// Claims deserialized from a validated token. `iat` is kept typed for the
/// future-skew check; the full payload is retained so the per-issuer mapping
/// rules can read arbitrary identity / principal / attribute claims. Registered
/// claims like `exp`/`aud`/`nbf`/`iss` are validated by the JWT library
/// independently of this struct.
#[derive(Debug, Deserialize)]
struct Claims {
    #[serde(default)]
    iat: Option<i64>,
    #[serde(flatten)]
    all: serde_json::Map<String, serde_json::Value>,
}

/// Just enough of the payload to read the (still unverified) `iss`, so the
/// matching issuer configuration can be chosen before signature verification.
#[derive(Deserialize)]
struct IssuerClaim {
    iss: String,
}

/// Validates OIDC/JWT bearer tokens against a set of trusted issuers, caching
/// each issuer's signing keys.
pub struct OidcValidator {
    config: OidcConfig,
    cache: JwksCache,
}

impl OidcValidator {
    /// Build a validator over the given issuer configuration with a default key
    /// cache.
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            cache: JwksCache::new(),
        }
    }

    /// Build a validator with an explicit key cache (e.g. a custom TTL).
    pub fn with_cache(config: OidcConfig, cache: JwksCache) -> Self {
        Self { config, cache }
    }

    /// Validate `token` and produce an [`AuthenticatedUser`].
    ///
    /// Steps: route by the unverified `iss` to its trust config; enforce an
    /// asymmetric algorithm on that issuer's allow-list (rejecting `none`/HMAC
    /// closes the algorithm-confusion attack); resolve the signing key by `kid`
    /// (refreshing on an unknown id); verify the signature and `iss`/`aud`/
    /// `exp`/`nbf`; enforce `iat` is not beyond the allowed skew into the future;
    /// then derive a baseline identity.
    pub async fn validate(&self, token: &str, fetcher: &dyn JwksFetcher) -> Result<AuthenticatedUser, OidcError> {
        let issuer = unverified_issuer(token)?;
        let cfg = self.config.get(&issuer).ok_or(OidcError::UntrustedIssuer(issuer))?;

        let header = decode_header(token).map_err(|e| OidcError::MalformedToken(e.to_string()))?;
        if !is_asymmetric(header.alg) || !cfg.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::DisallowedAlgorithm(header.alg));
        }

        let jwk = self.cache.signing_key(cfg, header.kid.as_deref(), fetcher).await?;
        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| OidcError::KeyResolution(format!("signing key is unusable: {e}")))?;

        let validation = build_validation(cfg, header.alg);
        let claims = decode::<Claims>(token, &decoding_key, &validation)
            .map_err(|e| OidcError::Validation(e.to_string()))?
            .claims;

        // The JWT library validates `exp`/`nbf` but not `iat`. Reject a token
        // stamped further into the future than the configured skew allows.
        if let Some(iat) = claims.iat {
            if iat > now_epoch_secs() + cfg.leeway_secs as i64 {
                return Err(OidcError::IssuedInFuture);
            }
        }

        // Apply the issuer's claim-mapping rules: select and qualify the identity
        // (verified-email required for `email`), derive `principal_type` from its
        // markers, and copy the allow-listed claims into attributes.
        let identity = claims::extract_identity(cfg, &claims.all)?;
        let principal_type = claims::derive_principal_type(cfg, &claims.all);
        let attributes = claims::extract_attributes(cfg, &claims.all);

        Ok(AuthenticatedUser {
            identity,
            principal_type,
            attributes,
        })
    }
}

/// Build the JWT library's validation rules from an issuer config: pin the
/// issuer, restrict algorithms to the asymmetric allow-list, enforce `exp`/`nbf`
/// within the configured skew, and require/relax `aud` per the issuer's setting.
fn build_validation(cfg: &IssuerConfig, alg: Algorithm) -> Validation {
    let mut validation = Validation::new(alg);
    validation.algorithms = cfg.allowed_algorithms.clone();
    validation.set_issuer(&[cfg.issuer.as_str()]);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.leeway = cfg.leeway_secs;

    let mut required = vec!["exp".to_string(), "iss".to_string()];
    if cfg.audience_required {
        validation.validate_aud = true;
        validation.set_audience(&cfg.audiences);
        required.push("aud".to_string());
    } else {
        validation.validate_aud = false;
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
    use super::*;
    use crate::oidc::config::{AttributeClaim, IdentityClaim, KeySource, PrincipalTypeRule};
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
        validator().validate(token, &StaticFetcher::new()).await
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
            .validate(&token, &StaticFetcher::new())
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
            .validate(&token, &StaticFetcher::new())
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
            .validate(&token, &StaticFetcher::new())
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
            .validate(&token, &StaticFetcher::new())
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
            .validate(&token, &StaticFetcher::new())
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
            .validate(&token, &StaticFetcher::new())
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
        let result = validator.validate(&token, &StaticFetcher::new()).await;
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
            .validate(&token, &StaticFetcher::new())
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
        assert!(validator.validate(&token, &StaticFetcher::new()).await.is_ok());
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
}
