use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Error, TierName};

/// Distinguishes interactive users, service accounts, and engine-autonomous operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PrincipalType {
    /// Human user interacting via CLI or MCP client.
    #[default]
    Interactive,
    /// Automation client (sync, commit ingestion, admin tools).
    Service,
    /// Engine-internal operation (materialization, cascading, retirement).
    EngineAutonomous,
    /// Operator with access to administrative API endpoints (token, identity,
    /// and policy management).
    Admin,
}

impl fmt::Display for PrincipalType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interactive => f.write_str("interactive"),
            Self::Service => f.write_str("service"),
            Self::EngineAutonomous => f.write_str("engine-autonomous"),
            Self::Admin => f.write_str("admin"),
        }
    }
}

impl FromStr for PrincipalType {
    type Err = Error;

    fn from_str(s: &str) -> crate::Result<Self> {
        match s {
            "interactive" => Ok(Self::Interactive),
            "service" => Ok(Self::Service),
            "engine-autonomous" => Ok(Self::EngineAutonomous),
            "admin" => Ok(Self::Admin),
            _ => Err(Error::InvalidPrincipalType(s.to_string())),
        }
    }
}

impl PrincipalType {
    /// Returns true if this principal is allowed to write to `ServiceOnly` tiers.
    pub fn is_service_or_engine(&self) -> bool {
        matches!(self, Self::Service | Self::EngineAutonomous)
    }

    /// Returns true if this principal can access administrative API endpoints.
    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// A server-verified identity extracted from authentication middleware.
///
/// Downstream axum handlers receive this type after successful authentication.
/// The `identity` field is the primary identity string (e.g., email or username).
/// The `attributes` map carries protocol-neutral metadata (OAuth claims, mTLS
/// cert fields, etc.) — initially empty for API key auth.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub identity: String,
    pub principal_type: PrincipalType,
    pub attributes: HashMap<String, Vec<String>>,
}

/// Returns an `AuthenticatedUser` representing the engine itself for
/// system-autonomous operations (materialization, cascading, retirement).
pub fn engine_autonomous_user() -> AuthenticatedUser {
    AuthenticatedUser {
        identity: "_engine".to_string(),
        principal_type: PrincipalType::EngineAutonomous,
        attributes: HashMap::new(),
    }
}

/// Where the operator identity attached to an ingestion run came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorIdentitySource {
    /// Identity was supplied by the authentication middleware (remote mode).
    Authenticated,
    /// Identity was derived from the local OS user/hostname (local mode,
    /// where there is no `AuthenticatedUser`).
    LocalOs,
}

/// Operator identity attached to an `IngestionRun` node. In remote mode the
/// server reads identity from the authenticated principal; in local mode it
/// falls back to the OS user (`$ELASTANE_USER` → `$USER`) and the system
/// hostname. Hostname is local-mode-only because in remote mode it would
/// describe the *server* host, which is not the audit signal we want.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorIdentity {
    pub identity: String,
    pub hostname: Option<String>,
    pub source: OperatorIdentitySource,
}

/// Resolve the operator identity for the current request.
///
/// `Some(auth)` ⇒ remote mode: identity comes from `auth.identity`.
/// `None`       ⇒ local mode: identity comes from `$ELASTANE_USER` →
///               `$USER` (Unix), defaulting to `"unknown"` so the field is
///               always populated; hostname comes from `gethostname` and is
///               omitted only if the OS returns an empty string.
pub fn resolve_operator_identity(auth: Option<&AuthenticatedUser>) -> OperatorIdentity {
    if let Some(user) = auth {
        return OperatorIdentity {
            identity: user.identity.clone(),
            hostname: None,
            source: OperatorIdentitySource::Authenticated,
        };
    }

    let identity = resolve_os_user().unwrap_or_else(|| "unknown".to_string());

    let hostname = gethostname::gethostname().into_string().ok().filter(|s| !s.is_empty());

    OperatorIdentity {
        identity,
        hostname,
        source: OperatorIdentitySource::LocalOs,
    }
}

/// Resolve the OS user for the current process: `$ELASTANE_USER` → `$USER`
/// (Unix only), returning `None` when neither yields a non-empty value.
fn resolve_os_user() -> Option<String> {
    std::env::var("ELASTANE_USER")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            #[cfg(unix)]
            {
                std::env::var("USER").ok().filter(|s| !s.is_empty())
            }
            #[cfg(not(unix))]
            {
                None
            }
        })
}

/// Conventional fallback actor for local writes when no OS user resolves.
pub const LOCAL_LAYER_ACTOR: &str = "local";

/// Actor identity used to key the writable layer for local/no-session writes:
/// `$ELASTANE_USER` → `$USER`, falling back to the fixed conventional identity
/// `"local"` (rather than the `"unknown"` provenance sentinel) so the selector
/// is always clean.
///
/// An `ELASTANE_USER` in the reserved shared-layer namespace fails, naming the
/// variable. The actor becomes a layer ID, and no identity may take that prefix.
pub fn resolve_local_layer_actor() -> crate::Result<String> {
    if let Ok(value) = std::env::var("ELASTANE_USER") {
        reject_reserved_user_value(&value)?;
    }
    Ok(resolve_os_user().unwrap_or_else(|| LOCAL_LAYER_ACTOR.to_string()))
}

/// Fails when an `ELASTANE_USER` value is in the reserved shared-layer
/// namespace, and names the variable.
pub fn reject_reserved_user_value(value: &str) -> crate::Result<()> {
    if crate::is_shared_layer_id(value) {
        return Err(crate::Error::InvalidLayerId {
            id: value.to_string(),
            reason: format!(
                "ELASTANE_USER must not start with `{}`, which is reserved for shared-tier layers",
                crate::SHARED_LAYER_ID_PREFIX
            ),
        });
    }
    Ok(())
}

/// A resolved client-side credential for authenticating to a remote server.
#[derive(Debug, Clone)]
pub enum Credential {
    /// A bearer token (API key) to send in the Authorization header.
    BearerToken(String),
}

impl Credential {
    /// Returns the value for an HTTP `Authorization` header.
    pub fn authorization_header_value(&self) -> String {
        match self {
            Credential::BearerToken(token) => format!("Bearer {token}"),
        }
    }
}

/// Resolves a credential for a remote server.
///
/// Priority: `env_var_value` (from `ELASTANE_API_KEY`) then `keychain_lookup`
/// by server URL. Returns `None` if no credential is available.
pub fn resolve_credential(
    server_url: &str,
    env_var_value: Option<&str>,
    keychain_lookup: impl FnOnce(&str) -> Option<String>,
) -> Option<Credential> {
    if let Some(token) = env_var_value
        && !token.is_empty()
    {
        return Some(Credential::BearerToken(token.to_owned()));
    }
    keychain_lookup(server_url).map(Credential::BearerToken)
}

/// Metadata about a stored API token (never contains the raw token material).
#[derive(Debug, Clone)]
pub struct TokenRecord {
    pub token_hash: String,
    pub label: String,
    pub identity: String,
    pub principal_type: PrincipalType,
    pub created_at: i64,
    pub revoked: bool,
}

impl fmt::Display for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hash_prefix = &self.token_hash[..self.token_hash.len().min(12)];
        let status = if self.revoked { "revoked" } else { "active" };
        write!(
            f,
            "{}  {}  {}  {}  {}",
            hash_prefix, self.label, self.identity, self.created_at, status
        )
    }
}

/// Compute the SHA-256 hex digest of a raw API token.
pub fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Generate a new random API token string.
///
/// Returns a hex-encoded string built from two UUIDv4 values (256 bits of
/// randomness). The token is prefixed with `elan_` for easy identification.
pub fn generate_token() -> String {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    format!("elan_{:x}{:x}", a.as_u128(), b.as_u128())
}

/// Returns the current Unix timestamp in seconds.
pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

/// Resolves identity-derived selectors from an authenticated user.
///
/// Three sources feed the resolution (in priority order):
/// 1. **Convention-based default:** `identity_tier = user.identity`
/// 2. **Override mappings:** explicit identity→selector entries from registry.
///    If an override key matches the identity tier name, it replaces the
///    convention entry; otherwise it adds a new selector.
/// 3. **Attribute mappings:** for each (attribute_name → selector_key) rule,
///    look up `user.attributes[attribute_name]` and extend the selector set.
pub fn resolve_identity_selectors(
    user: &AuthenticatedUser,
    identity_tier: &TierName,
    identity_overrides: &BTreeMap<String, String>,
    attribute_mappings: &BTreeMap<String, String>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut selectors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // 1. Convention-based default.
    selectors
        .entry(identity_tier.as_str().to_owned())
        .or_default()
        .insert(user.identity.clone());

    // 2. Override mappings.
    for (key, value) in identity_overrides {
        if key == identity_tier.as_str() {
            // Replace the convention entry for the identity tier.
            let set = selectors.entry(key.clone()).or_default();
            set.clear();
            set.insert(value.clone());
        } else {
            selectors.entry(key.clone()).or_default().insert(value.clone());
        }
    }

    // 3. Attribute mappings.
    for (attr_name, selector_key) in attribute_mappings {
        if let Some(values) = user.attributes.get(attr_name) {
            selectors
                .entry(selector_key.clone())
                .or_default()
                .extend(values.iter().cloned());
        }
    }

    selectors
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── PrincipalType tests ──────────────────────────────────────

    #[test]
    fn principal_type_default_is_interactive() {
        assert_eq!(PrincipalType::default(), PrincipalType::Interactive);
    }

    #[test]
    fn principal_type_display_fromstr_roundtrip() {
        for variant in [
            PrincipalType::Interactive,
            PrincipalType::Service,
            PrincipalType::EngineAutonomous,
            PrincipalType::Admin,
        ] {
            let s = variant.to_string();
            let parsed: PrincipalType = s.parse().unwrap();
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn principal_type_invalid_string_returns_error() {
        assert!("bogus".parse::<PrincipalType>().is_err());
    }

    #[test]
    fn principal_type_is_service_or_engine() {
        assert!(!PrincipalType::Interactive.is_service_or_engine());
        assert!(PrincipalType::Service.is_service_or_engine());
        assert!(PrincipalType::EngineAutonomous.is_service_or_engine());
        assert!(!PrincipalType::Admin.is_service_or_engine());
    }

    #[test]
    fn principal_type_is_admin() {
        assert!(!PrincipalType::Interactive.is_admin());
        assert!(!PrincipalType::Service.is_admin());
        assert!(!PrincipalType::EngineAutonomous.is_admin());
        assert!(PrincipalType::Admin.is_admin());
    }

    #[test]
    fn engine_autonomous_user_has_correct_fields() {
        let u = engine_autonomous_user();
        assert_eq!(u.identity, "_engine");
        assert_eq!(u.principal_type, PrincipalType::EngineAutonomous);
        assert!(u.attributes.is_empty());
    }

    // ── Token tests ─────────────────────────────────────────────

    #[test]
    fn hash_token_is_deterministic() {
        let hash1 = hash_token("my-secret-token");
        let hash2 = hash_token("my-secret-token");
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn hash_token_is_sha256_hex() {
        let hash = hash_token("test");
        assert_eq!(hash.len(), 64); // 256 bits = 64 hex chars
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn hash_token_different_inputs_differ() {
        let h1 = hash_token("token-a");
        let h2 = hash_token("token-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn generate_token_has_prefix() {
        let token = generate_token();
        assert!(token.starts_with("elan_"));
    }

    #[test]
    fn generate_token_is_unique() {
        let t1 = generate_token();
        let t2 = generate_token();
        assert_ne!(t1, t2);
    }

    #[test]
    fn generate_token_sufficient_length() {
        let token = generate_token();
        // "elan_" (5) + 64 hex chars (2 * 32 bytes) = 69
        assert!(token.len() >= 60);
    }

    #[test]
    fn resolve_credential_prefers_env_var() {
        let cred = resolve_credential("https://example.com", Some("env-token"), |_| {
            Some("keychain-token".into())
        });
        assert!(matches!(cred, Some(Credential::BearerToken(t)) if t == "env-token"));
    }

    #[test]
    fn resolve_credential_falls_back_to_keychain() {
        let cred = resolve_credential("https://example.com", None, |_| Some("keychain-token".into()));
        assert!(matches!(cred, Some(Credential::BearerToken(t)) if t == "keychain-token"));
    }

    #[test]
    fn resolve_credential_returns_none_when_nothing_available() {
        let cred = resolve_credential("https://example.com", None, |_| None);
        assert!(cred.is_none());
    }

    #[test]
    fn resolve_credential_ignores_empty_env_var() {
        let cred = resolve_credential("https://example.com", Some(""), |_| Some("keychain-token".into()));
        assert!(matches!(cred, Some(Credential::BearerToken(t)) if t == "keychain-token"));
    }

    #[test]
    fn credential_authorization_header_value() {
        let cred = Credential::BearerToken("my-token".into());
        assert_eq!(cred.authorization_header_value(), "Bearer my-token");
    }

    // ── resolve_identity_selectors tests ──────────────────────────

    fn tier(name: &str) -> TierName {
        TierName::new(name).unwrap()
    }

    fn user(identity: &str) -> AuthenticatedUser {
        AuthenticatedUser {
            identity: identity.to_string(),
            principal_type: PrincipalType::Interactive,
            attributes: HashMap::new(),
        }
    }

    fn user_with_attrs(identity: &str, attrs: &[(&str, &[&str])]) -> AuthenticatedUser {
        let attributes = attrs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|v| v.to_string()).collect()))
            .collect();
        AuthenticatedUser {
            identity: identity.to_string(),
            principal_type: PrincipalType::Interactive,
            attributes,
        }
    }

    #[test]
    fn resolve_identity_selectors_convention_default() {
        let result = resolve_identity_selectors(
            &user("alice@corp.com"),
            &tier("contributor"),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );

        assert_eq!(result.len(), 1);
        assert_eq!(result["contributor"], BTreeSet::from(["alice@corp.com".to_string()]));
    }

    #[test]
    fn resolve_identity_selectors_override_replaces_convention() {
        let mut overrides = BTreeMap::new();
        overrides.insert("contributor".to_string(), "alice".to_string());

        let result = resolve_identity_selectors(
            &user("alice@corp.com"),
            &tier("contributor"),
            &overrides,
            &BTreeMap::new(),
        );

        assert_eq!(result.len(), 1);
        assert_eq!(result["contributor"], BTreeSet::from(["alice".to_string()]));
    }

    #[test]
    fn resolve_identity_selectors_override_adds_new_key() {
        let mut overrides = BTreeMap::new();
        overrides.insert("team".to_string(), "platform".to_string());

        let result = resolve_identity_selectors(
            &user("alice@corp.com"),
            &tier("contributor"),
            &overrides,
            &BTreeMap::new(),
        );

        assert_eq!(result.len(), 2);
        assert_eq!(result["contributor"], BTreeSet::from(["alice@corp.com".to_string()]));
        assert_eq!(result["team"], BTreeSet::from(["platform".to_string()]));
    }

    #[test]
    fn resolve_identity_selectors_attribute_mapping() {
        let mut attr_mappings = BTreeMap::new();
        attr_mappings.insert("groups".to_string(), "team".to_string());

        let u = user_with_attrs("alice@corp.com", &[("groups", &["platform", "infra"])]);

        let result = resolve_identity_selectors(&u, &tier("contributor"), &BTreeMap::new(), &attr_mappings);

        assert_eq!(result.len(), 2);
        assert_eq!(
            result["team"],
            BTreeSet::from(["platform".to_string(), "infra".to_string()])
        );
    }

    #[test]
    fn resolve_identity_selectors_combined() {
        let mut overrides = BTreeMap::new();
        overrides.insert("contributor".to_string(), "alice".to_string());
        overrides.insert("project".to_string(), "web-frontend".to_string());

        let mut attr_mappings = BTreeMap::new();
        attr_mappings.insert("groups".to_string(), "team".to_string());

        let u = user_with_attrs("alice@corp.com", &[("groups", &["platform"])]);

        let result = resolve_identity_selectors(&u, &tier("contributor"), &overrides, &attr_mappings);

        assert_eq!(result.len(), 3);
        assert_eq!(result["contributor"], BTreeSet::from(["alice".to_string()]));
        assert_eq!(result["project"], BTreeSet::from(["web-frontend".to_string()]));
        assert_eq!(result["team"], BTreeSet::from(["platform".to_string()]));
    }

    #[test]
    fn resolve_identity_selectors_empty_attributes_ignored() {
        let mut attr_mappings = BTreeMap::new();
        attr_mappings.insert("groups".to_string(), "team".to_string());

        // User has no "groups" attribute.
        let result = resolve_identity_selectors(
            &user("alice@corp.com"),
            &tier("contributor"),
            &BTreeMap::new(),
            &attr_mappings,
        );

        assert_eq!(result.len(), 1);
        assert!(!result.contains_key("team"));
    }

    // ── resolve_operator_identity tests ──────────────────────────

    #[test]
    fn resolve_operator_identity_uses_authenticated_user_when_present() {
        let auth = AuthenticatedUser {
            identity: "alice@example.com".to_string(),
            principal_type: PrincipalType::Interactive,
            attributes: HashMap::new(),
        };

        let resolved = resolve_operator_identity(Some(&auth));

        assert_eq!(resolved.identity, "alice@example.com");
        assert_eq!(resolved.source, OperatorIdentitySource::Authenticated);
        // Hostname is intentionally None in remote mode — it would describe
        // the server host, not the operator's host.
        assert_eq!(resolved.hostname, None);
    }

    #[test]
    fn resolve_operator_identity_falls_back_to_local_os_when_unauth() {
        let resolved = resolve_operator_identity(None);

        assert_eq!(resolved.source, OperatorIdentitySource::LocalOs);
        // Identity must always be populated — the resolver substitutes
        // `"unknown"` if no env var supplies a username.
        assert!(!resolved.identity.is_empty());
    }

    #[test]
    fn reserved_user_value_fails_naming_the_variable() {
        let err = reject_reserved_user_value("@shared/project/project=web").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("ELASTANE_USER"), "{text}");
        assert!(text.contains("@shared/"), "{text}");
    }

    #[test]
    fn ordinary_user_values_pass_the_reserved_check() {
        for value in [
            "alice",
            "alice@corp.com",
            "spiffe://corp/ns/ci",
            "@acme/web",
            "shared/x",
        ] {
            assert!(reject_reserved_user_value(value).is_ok(), "{value}");
        }
    }
}
