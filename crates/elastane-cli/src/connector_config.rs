//! Connector run configuration: how a connector reaches its source system and
//! which Elastane instance receives the result.
//!
//! Values resolve with the project's standard precedence — a CLI flag wins, then
//! the `[connector]` section of `.elastane.toml`, then a convention default. Only
//! `credential_env` has a default (the env var *name* to read the source token
//! from; the name is config, never the secret). The source URL, collection, and
//! target instance carry no default here — a connector validates the ones it
//! requires when it runs, so this layer stays a pure precedence merge.

// The resolver is exercised by tests now and consumed by connectors in later
// work, so it carries `#[allow(dead_code)]` in the meantime — the same
// staged-scaffold pattern the connector interface uses.
#![allow(dead_code)]

use std::path::Path;

use crate::CliResult;
use crate::project_config;

/// Default environment variable a connector reads its source-system token from
/// when neither a flag nor config names another. Following the credential
/// discipline, the *name* is configuration; the token itself lives only in the
/// environment or the OS keychain.
pub(crate) const DEFAULT_CREDENTIAL_ENV: &str = "ELASTANE_CONNECTOR_TOKEN";

/// CLI-supplied overrides for a connector run. Each `Some` wins over config and
/// the default; `None` defers to the next source.
#[derive(Debug, Default)]
pub(crate) struct ConnectorOverrides {
    pub source_base_url: Option<String>,
    pub source_collection: Option<String>,
    pub instance: Option<String>,
    pub credential_env: Option<String>,
    pub email: Option<String>,
}

/// Resolved connector configuration after layering flags over config over
/// defaults. The source URL, collection, and instance stay optional because not
/// every entry point needs them (the `--from-json` hatch, for one, supplies
/// pre-fetched documents); the consuming connector validates what it requires.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConnectorConfig {
    pub source_base_url: Option<String>,
    pub source_collection: Option<String>,
    pub instance: Option<String>,
    pub credential_env: String,
    /// Non-secret account identity a credentialed connector pairs with its token
    /// (e.g. the Atlassian account email for basic auth). Optional because not
    /// every connector needs it; the consuming connector validates it when it does.
    pub email: Option<String>,
}

impl ConnectorConfig {
    /// Resolve configuration from CLI overrides and the `[connector]` section of
    /// the config file at `config_path` (skipped when the file does not exist),
    /// applying the flag > config > default precedence.
    pub(crate) fn resolve(overrides: ConnectorOverrides, config_path: &Path) -> CliResult<Self> {
        let file = if config_path.exists() {
            project_config::load_connector_config(config_path)?
        } else {
            project_config::ConnectorFileConfig::default()
        };

        Ok(Self {
            source_base_url: first_nonempty(overrides.source_base_url, file.source_base_url),
            source_collection: first_nonempty(overrides.source_collection, file.source_collection),
            instance: first_nonempty(overrides.instance, file.instance),
            credential_env: first_nonempty(overrides.credential_env, file.credential_env)
                .unwrap_or_else(|| DEFAULT_CREDENTIAL_ENV.to_string()),
            email: first_nonempty(overrides.email, file.email),
        })
    }
}

/// First of `flag` then `file` that is present and not whitespace-only, trimmed.
/// A blank value is treated as unset so an empty config entry never shadows a
/// lower-precedence source.
fn first_nonempty(flag: Option<String>, file: Option<String>) -> Option<String> {
    flag.into_iter()
        .chain(file)
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_config(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        std::fs::write(&path, body).unwrap();
        (dir, path)
    }

    #[test]
    fn flag_beats_config_beats_default() {
        let (_dir, path) = write_config(
            r#"
[connector]
source_base_url = "https://config.example/api.php"
credential_env = "CONFIG_TOKEN"
"#,
        );
        let overrides = ConnectorOverrides {
            source_base_url: Some("https://flag.example/api.php".to_string()),
            ..Default::default()
        };

        let cfg = ConnectorConfig::resolve(overrides, &path).unwrap();
        // Flag wins for the URL.
        assert_eq!(cfg.source_base_url.as_deref(), Some("https://flag.example/api.php"));
        // Config wins where there is no flag.
        assert_eq!(cfg.credential_env, "CONFIG_TOKEN");
    }

    #[test]
    fn falls_back_to_default_credential_env() {
        let (_dir, path) = write_config("[project]\n");
        let cfg = ConnectorConfig::resolve(ConnectorOverrides::default(), &path).unwrap();
        assert_eq!(cfg.credential_env, DEFAULT_CREDENTIAL_ENV);
        assert_eq!(cfg.source_base_url, None);
        assert_eq!(cfg.source_collection, None);
        assert_eq!(cfg.instance, None);
    }

    #[test]
    fn missing_config_file_uses_overrides_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.toml");
        let overrides = ConnectorOverrides {
            source_collection: Some("ENG".to_string()),
            ..Default::default()
        };

        let cfg = ConnectorConfig::resolve(overrides, &path).unwrap();
        assert_eq!(cfg.source_collection.as_deref(), Some("ENG"));
        assert_eq!(cfg.credential_env, DEFAULT_CREDENTIAL_ENV);
    }

    #[test]
    fn email_resolves_flag_over_config() {
        let (_dir, path) = write_config(
            r#"
[connector]
email = "config@example.com"
"#,
        );
        // No flag: config wins.
        let cfg = ConnectorConfig::resolve(ConnectorOverrides::default(), &path).unwrap();
        assert_eq!(cfg.email.as_deref(), Some("config@example.com"));

        // Flag wins over config.
        let overrides = ConnectorOverrides {
            email: Some("flag@example.com".to_string()),
            ..Default::default()
        };
        let cfg = ConnectorConfig::resolve(overrides, &path).unwrap();
        assert_eq!(cfg.email.as_deref(), Some("flag@example.com"));
    }

    #[test]
    fn email_absent_resolves_to_none() {
        let (_dir, path) = write_config("[project]\n");
        let cfg = ConnectorConfig::resolve(ConnectorOverrides::default(), &path).unwrap();
        assert_eq!(cfg.email, None);
    }

    #[test]
    fn blank_flag_does_not_shadow_config() {
        let (_dir, path) = write_config(
            r#"
[connector]
source_collection = "ENG"
"#,
        );
        let overrides = ConnectorOverrides {
            source_collection: Some("   ".to_string()),
            ..Default::default()
        };

        let cfg = ConnectorConfig::resolve(overrides, &path).unwrap();
        assert_eq!(cfg.source_collection.as_deref(), Some("ENG"));
    }
}
