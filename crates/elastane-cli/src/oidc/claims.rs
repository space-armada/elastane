//! Config-driven extraction of identity, `principal_type`, and attributes from a
//! validated token's claims.
//!
//! These functions run only after signature and registered-claim validation has
//! succeeded; they translate the per-issuer mapping rules ([`IdentityClaim`],
//! [`PrincipalTypeRule`], [`AttributeClaim`]) into the parts of an
//! [`AuthenticatedUser`](elastane_core::AuthenticatedUser).

use std::collections::HashMap;

use elastane_core::PrincipalType;
use serde_json::{Map, Value};

use super::OidcError;
use super::config::{IdentityClaim, IssuerConfig};

/// Normalize a claim value into a list of strings per the M-ATTRS rules:
///
/// - string → `[s]` (split on `delimiter` when set),
/// - array of scalars → each element stringified (each split when `delimiter` set),
/// - number/bool → a single stringified element,
/// - `null`, object, or array-of-object → `[]` (omitted).
///
/// Nested-object extraction is a documented v1 limitation, so object-shaped values
/// contribute nothing.
pub fn normalize(value: &Value, delimiter: Option<&str>) -> Vec<String> {
    match value {
        Value::String(s) => split(s, delimiter),
        Value::Number(n) => vec![n.to_string()],
        Value::Bool(b) => vec![b.to_string()],
        Value::Array(items) => items
            .iter()
            .flat_map(|item| match item {
                Value::String(s) => split(s, delimiter),
                Value::Number(n) => vec![n.to_string()],
                Value::Bool(b) => vec![b.to_string()],
                // Nested objects/arrays and nulls inside an array are skipped.
                _ => Vec::new(),
            })
            .collect(),
        // null, object: nothing.
        _ => Vec::new(),
    }
}

/// Split a single string on `delimiter` when configured, dropping empty pieces;
/// otherwise keep it whole (no implicit splitting, so `"Infra Team"` stays one
/// value).
fn split(s: &str, delimiter: Option<&str>) -> Vec<String> {
    match delimiter {
        Some(d) if !d.is_empty() => s.split(d).filter(|p| !p.is_empty()).map(str::to_string).collect(),
        _ => vec![s.to_string()],
    }
}

/// Derive the identity from the configured claim. For `email`, `email_verified`
/// must be JSON `true`; non-global claims are stored issuer-qualified as
/// `{iss}#{value}`.
pub fn extract_identity(cfg: &IssuerConfig, claims: &Map<String, Value>) -> Result<String, OidcError> {
    let value = claims
        .get(cfg.identity_claim.claim_name())
        .and_then(Value::as_str)
        .ok_or(OidcError::MissingIdentity)?;

    if cfg.identity_claim == IdentityClaim::Email && claims.get("email_verified") != Some(&Value::Bool(true)) {
        return Err(OidcError::EmailNotVerified);
    }

    if cfg.identity_claim.is_global() {
        Ok(value.to_string())
    } else {
        Ok(format!("{}#{}", cfg.issuer, value))
    }
}

/// Derive `principal_type` from the configured rules: the first rule whose claim
/// contains its value wins; otherwise [`PrincipalType::Interactive`].
pub fn derive_principal_type(cfg: &IssuerConfig, claims: &Map<String, Value>) -> PrincipalType {
    for rule in &cfg.principal_type_rules {
        if let Some(value) = claims.get(&rule.claim) {
            if normalize(value, None).iter().any(|v| v == &rule.value) {
                return rule.principal_type;
            }
        }
    }
    PrincipalType::Interactive
}

/// Extract the allow-listed claims into the attributes map, normalizing each per
/// its optional delimiter and omitting any that produce no values.
pub fn extract_attributes(cfg: &IssuerConfig, claims: &Map<String, Value>) -> HashMap<String, Vec<String>> {
    let mut attributes = HashMap::new();
    for allowed in &cfg.attribute_claims {
        if let Some(value) = claims.get(&allowed.claim) {
            let values = normalize(value, allowed.delimiter.as_deref());
            if !values.is_empty() {
                attributes.insert(allowed.claim.clone(), values);
            }
        }
    }
    attributes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::config::{AttributeClaim, KeySource, PrincipalTypeRule};

    fn claims(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    fn cfg() -> IssuerConfig {
        IssuerConfig::new(
            "https://idp.example.com",
            KeySource::Jwks("https://idp.example.com/jwks".into()),
        )
    }

    // ── normalize ─────────────────────────────────────────────────

    #[test]
    fn normalize_string_is_single_element() {
        assert_eq!(normalize(&Value::String("Infra Team".into()), None), vec!["Infra Team"]);
    }

    #[test]
    fn normalize_string_splits_on_delimiter() {
        assert_eq!(
            normalize(&Value::String("read write admin".into()), Some(" ")),
            vec!["read", "write", "admin"]
        );
    }

    #[test]
    fn normalize_array_of_scalars_stringifies_each() {
        let v = serde_json::json!(["infra", 7, true]);
        assert_eq!(normalize(&v, None), vec!["infra", "7", "true"]);
    }

    #[test]
    fn normalize_number_and_bool_are_single_elements() {
        assert_eq!(normalize(&serde_json::json!(42), None), vec!["42"]);
        assert_eq!(normalize(&serde_json::json!(false), None), vec!["false"]);
    }

    #[test]
    fn normalize_null_and_object_are_empty() {
        assert!(normalize(&Value::Null, None).is_empty());
        assert!(normalize(&serde_json::json!({"name": "infra"}), None).is_empty());
    }

    #[test]
    fn normalize_array_skips_nested_objects() {
        let v = serde_json::json!(["infra", {"name": "search"}, "platform"]);
        assert_eq!(normalize(&v, None), vec!["infra", "platform"]);
    }

    // ── extract_identity ──────────────────────────────────────────

    #[test]
    fn identity_from_verified_email() {
        let c = claims(serde_json::json!({"email": "alice@corp.example.com", "email_verified": true}));
        assert_eq!(extract_identity(&cfg(), &c).unwrap(), "alice@corp.example.com");
    }

    #[test]
    fn identity_email_unverified_is_rejected() {
        let c = claims(serde_json::json!({"email": "alice@corp.example.com", "email_verified": false}));
        assert!(matches!(extract_identity(&cfg(), &c), Err(OidcError::EmailNotVerified)));
        let missing = claims(serde_json::json!({"email": "alice@corp.example.com"}));
        assert!(matches!(
            extract_identity(&cfg(), &missing),
            Err(OidcError::EmailNotVerified)
        ));
    }

    #[test]
    fn identity_from_subject_is_issuer_qualified() {
        let c = claims(serde_json::json!({"sub": "alice"}));
        let config = cfg().with_identity_claim(IdentityClaim::Subject);
        assert_eq!(extract_identity(&config, &c).unwrap(), "https://idp.example.com#alice");
    }

    #[test]
    fn identity_from_preferred_username_is_issuer_qualified() {
        let c = claims(serde_json::json!({"preferred_username": "alice"}));
        let config = cfg().with_identity_claim(IdentityClaim::PreferredUsername);
        assert_eq!(extract_identity(&config, &c).unwrap(), "https://idp.example.com#alice");
    }

    #[test]
    fn identity_missing_claim_is_rejected() {
        let c = claims(serde_json::json!({"sub": "alice"}));
        // Default identity claim is email, which is absent here.
        assert!(matches!(extract_identity(&cfg(), &c), Err(OidcError::MissingIdentity)));
    }

    // ── derive_principal_type ─────────────────────────────────────

    #[test]
    fn principal_type_defaults_to_interactive() {
        let c = claims(serde_json::json!({"roles": ["member"]}));
        assert_eq!(derive_principal_type(&cfg(), &c), PrincipalType::Interactive);
    }

    #[test]
    fn principal_type_admin_rule_elevates() {
        let c = claims(serde_json::json!({"roles": ["member", "elastane-admin"]}));
        let config =
            cfg().with_principal_type_rules([PrincipalTypeRule::new("roles", "elastane-admin", PrincipalType::Admin)]);
        assert_eq!(derive_principal_type(&config, &c), PrincipalType::Admin);
    }

    #[test]
    fn principal_type_admin_is_opt_in() {
        // A token carrying the role but no configured rule stays Interactive.
        let c = claims(serde_json::json!({"roles": ["elastane-admin"]}));
        assert_eq!(derive_principal_type(&cfg(), &c), PrincipalType::Interactive);
    }

    #[test]
    fn principal_type_service_marker() {
        let c = claims(serde_json::json!({"scope": "elastane.service"}));
        let config = cfg().with_principal_type_rules([PrincipalTypeRule::new(
            "scope",
            "elastane.service",
            PrincipalType::Service,
        )]);
        assert_eq!(derive_principal_type(&config, &c), PrincipalType::Service);
    }

    #[test]
    fn principal_type_first_matching_rule_wins() {
        let c = claims(serde_json::json!({"roles": ["svc", "elastane-admin"]}));
        let config = cfg().with_principal_type_rules([
            PrincipalTypeRule::new("roles", "svc", PrincipalType::Service),
            PrincipalTypeRule::new("roles", "elastane-admin", PrincipalType::Admin),
        ]);
        assert_eq!(derive_principal_type(&config, &c), PrincipalType::Service);
    }

    // ── extract_attributes ────────────────────────────────────────

    #[test]
    fn attributes_extracts_allow_listed_array() {
        let c = claims(serde_json::json!({"groups": ["infra", "search"], "department": "eng"}));
        let config = cfg().with_attribute_claims([AttributeClaim::new("groups")]);
        let attrs = extract_attributes(&config, &c);
        assert_eq!(
            attrs.get("groups").unwrap(),
            &vec!["infra".to_string(), "search".to_string()]
        );
        // `department` is not allow-listed.
        assert!(!attrs.contains_key("department"));
    }

    #[test]
    fn attributes_string_claim_is_single_element() {
        let c = claims(serde_json::json!({"department": "eng"}));
        let config = cfg().with_attribute_claims([AttributeClaim::new("department")]);
        assert_eq!(
            extract_attributes(&config, &c).get("department").unwrap(),
            &vec!["eng".to_string()]
        );
    }

    #[test]
    fn attributes_delimiter_splits_scope() {
        let c = claims(serde_json::json!({"scope": "read write"}));
        let config = cfg().with_attribute_claims([AttributeClaim::new("scope").with_delimiter(" ")]);
        assert_eq!(
            extract_attributes(&config, &c).get("scope").unwrap(),
            &vec!["read".to_string(), "write".to_string()]
        );
    }

    #[test]
    fn attributes_omit_null_and_absent() {
        let c = claims(serde_json::json!({"groups": null}));
        let config = cfg().with_attribute_claims([AttributeClaim::new("groups"), AttributeClaim::new("roles")]);
        assert!(extract_attributes(&config, &c).is_empty());
    }

    #[test]
    fn attributes_stringify_number_and_bool() {
        let c = claims(serde_json::json!({"level": 3, "verified": true}));
        let config = cfg().with_attribute_claims([AttributeClaim::new("level"), AttributeClaim::new("verified")]);
        let attrs = extract_attributes(&config, &c);
        assert_eq!(attrs.get("level").unwrap(), &vec!["3".to_string()]);
        assert_eq!(attrs.get("verified").unwrap(), &vec!["true".to_string()]);
    }
}
