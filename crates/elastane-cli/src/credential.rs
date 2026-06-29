use elastane_core::auth::{Credential, resolve_credential};

const SERVICE_NAME: &str = "elastane";
const ENV_VAR_NAME: &str = "ELASTANE_API_KEY";

/// Resolve a credential for a remote server URL.
///
/// Checks `ELASTANE_API_KEY` env var first, then the system keychain keyed by
/// the normalized server URL.
pub(crate) fn resolve_remote_credential(server_url: &str) -> Option<Credential> {
    let env_val = std::env::var(ENV_VAR_NAME).ok();
    let normalized = normalize_server_url(server_url);
    resolve_credential(&normalized, env_val.as_deref(), keychain_get)
}

/// Resolve a source-system credential for a connector run.
///
/// A connector authenticates to its *source* wiki, not to an Elastane server, so
/// the secret is a different token than `ELASTANE_API_KEY`. It still flows
/// through the one audited path: the named environment variable first (the env
/// var *name* is connector config, not a secret), then the OS keychain keyed by
/// the normalized source URL. Returns `None` when neither is present, leaving the
/// caller to decide whether the source needs authentication.
// Consumed by the connectors that authenticate to a source system; kept ready
// ahead of the first one, the same staged-scaffold pattern the interface uses.
#[allow(dead_code)]
pub(crate) fn resolve_connector_credential(source_url: &str, env_var_name: &str) -> Option<Credential> {
    let env_val = std::env::var(env_var_name).ok();
    let normalized = normalize_server_url(source_url);
    resolve_credential(&normalized, env_val.as_deref(), keychain_get)
}

/// Resolve the client secret an RFC 7662 introspection call presents to the IdP.
///
/// The secret follows the project's secret-handling rule: never plaintext on
/// disk. Only the env var *name* is config; the value comes from that named
/// environment variable first, then the OS keychain keyed by the (normalized)
/// introspection endpoint. Returns `None` when neither holds a value, leaving the
/// caller to decide whether the endpoint requires authentication.
pub(crate) fn resolve_introspection_secret(endpoint: &str, env_var_name: &str) -> Option<String> {
    let env_val = std::env::var(env_var_name).ok();
    let normalized = normalize_server_url(endpoint);
    match resolve_credential(&normalized, env_val.as_deref(), keychain_get)? {
        Credential::BearerToken(secret) => Some(secret),
    }
}

/// Store a credential in the system keychain, keyed by normalized server URL.
pub(crate) fn keychain_store(server_url: &str, token: &str) -> Result<(), String> {
    let normalized = normalize_server_url(server_url);
    let entry =
        keyring::Entry::new(SERVICE_NAME, &normalized).map_err(|e| format!("failed to create keychain entry: {e}"))?;
    entry
        .set_password(token)
        .map_err(|e| format!("failed to store credential in keychain: {e}"))
}

/// Delete a credential from the system keychain.
pub(crate) fn keychain_delete(server_url: &str) -> Result<(), String> {
    let normalized = normalize_server_url(server_url);
    let entry =
        keyring::Entry::new(SERVICE_NAME, &normalized).map_err(|e| format!("failed to create keychain entry: {e}"))?;
    entry
        .delete_credential()
        .map_err(|e| format!("failed to delete credential from keychain: {e}"))
}

fn keychain_get(server_url: &str) -> Option<String> {
    let entry = keyring::Entry::new(SERVICE_NAME, server_url).ok()?;
    entry.get_password().ok()
}

/// Normalize a server URL for consistent keychain keys: strip trailing slashes.
fn normalize_server_url(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_trailing_slash() {
        assert_eq!(normalize_server_url("https://example.com/"), "https://example.com");
    }

    #[test]
    fn normalize_preserves_clean_url() {
        assert_eq!(normalize_server_url("https://example.com"), "https://example.com");
    }

    #[test]
    fn normalize_strips_multiple_trailing_slashes() {
        assert_eq!(normalize_server_url("https://example.com///"), "https://example.com");
    }
}
