use elastane_core::auth::{Credential, resolve_credential};

use crate::CliResult;

const SERVICE_NAME: &str = "elastane";
const ENV_VAR_NAME: &str = "ELASTANE_API_KEY";

/// Env var naming the shell command `elastane connect` runs to mint a bearer
/// token. The value is a command line (config, not a secret), so it may also
/// live in `.elastane.toml` — see [`crate::project_config::load_credential_command`].
const CREDENTIAL_COMMAND_ENV: &str = "ELASTANE_CREDENTIAL_COMMAND";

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

/// Resolve the credential command `elastane connect` runs to mint a token.
///
/// The command line is configuration, not a secret, so it follows the same
/// env → `.elastane.toml` → none chain the instance setting uses: the
/// `ELASTANE_CREDENTIAL_COMMAND` env var wins, then `[defaults] credential_command`
/// from the project config. Returns `None` (and the static `ELASTANE_API_KEY` /
/// keychain chain remains the zero-config default) when neither is set.
pub(crate) fn resolve_credential_command(project_config_path: Option<&std::path::Path>) -> CliResult<Option<String>> {
    if let Ok(val) = std::env::var(CREDENTIAL_COMMAND_ENV) {
        if !val.is_empty() {
            return Ok(Some(val));
        }
    }
    if let Some(path) = project_config_path {
        if let Some(cmd) = crate::project_config::load_credential_command(path)? {
            return Ok(Some(cmd));
        }
    }
    Ok(None)
}

/// Runs a configured shell command to fetch a fresh bearer token.
///
/// `elastane connect` holds one of these for the lifetime of a session when a
/// credential command is configured, re-running it when the server rejects the
/// current token with a 401 so short-lived IdP tokens stay usable without an
/// embedded OAuth client.
#[derive(Clone)]
pub(crate) struct CredentialRefresher {
    command: String,
}

impl CredentialRefresher {
    pub(crate) fn new(command: String) -> Self {
        Self { command }
    }

    /// Run the command via `sh -c`, returning its trimmed stdout as the token.
    ///
    /// The command is executed on a blocking thread (the workspace `tokio` has
    /// no `process` feature). A non-zero exit, a spawn failure, or empty output
    /// is an error; the token itself is never logged.
    pub(crate) async fn fetch(&self) -> Result<String, String> {
        let command = self.command.clone();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&command)
                .stdin(std::process::Stdio::null())
                .output()
        })
        .await
        .map_err(|e| format!("credential command task panicked: {e}"))?
        .map_err(|e| format!("failed to run credential command: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("credential command failed: {}", stderr.trim()));
        }

        let token = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if token.is_empty() {
            return Err("credential command produced no token on stdout".to_string());
        }
        Ok(token)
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

    #[tokio::test]
    async fn refresher_returns_trimmed_stdout() {
        let refresher = CredentialRefresher::new("printf 'tok123\\n'".to_string());
        let token = refresher.fetch().await.unwrap();
        assert_eq!(token, "tok123");
    }

    #[tokio::test]
    async fn refresher_errors_on_nonzero_exit() {
        let refresher = CredentialRefresher::new("echo boom >&2; exit 1".to_string());
        let err = refresher.fetch().await.unwrap_err();
        assert!(err.contains("credential command failed"), "got {err}");
        assert!(err.contains("boom"), "got {err}");
    }

    #[tokio::test]
    async fn refresher_errors_on_empty_output() {
        let refresher = CredentialRefresher::new("true".to_string());
        let err = refresher.fetch().await.unwrap_err();
        assert!(err.contains("no token"), "got {err}");
    }

    #[test]
    fn resolve_credential_command_env_wins_over_config() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, "from-env") };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".elastane.toml");
        std::fs::write(&config_path, "[defaults]\ncredential_command = \"from-config\"\n").unwrap();

        let resolved = resolve_credential_command(Some(&config_path)).unwrap();
        assert_eq!(resolved.as_deref(), Some("from-env"));

        match original {
            Some(val) => unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) },
            None => unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) },
        }
    }

    #[test]
    fn resolve_credential_command_falls_back_to_config() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".elastane.toml");
        std::fs::write(&config_path, "[defaults]\ncredential_command = \"from-config\"\n").unwrap();

        let resolved = resolve_credential_command(Some(&config_path)).unwrap();
        assert_eq!(resolved.as_deref(), Some("from-config"));

        if let Some(val) = original {
            unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) };
        }
    }

    #[test]
    fn resolve_credential_command_none_when_unset() {
        let _lock = crate::transport::test_support::TRANSPORT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var(CREDENTIAL_COMMAND_ENV).ok();
        unsafe { std::env::remove_var(CREDENTIAL_COMMAND_ENV) };

        let resolved = resolve_credential_command(None).unwrap();
        assert_eq!(resolved, None);

        if let Some(val) = original {
            unsafe { std::env::set_var(CREDENTIAL_COMMAND_ENV, val) };
        }
    }
}
