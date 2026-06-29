use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::GraphExpansionConfig;
use elastane_protocol::{
    AdminGraphExpansionGetResponse, AdminGraphExpansionSetRequest, AdminGraphExpansionSetResponse,
};

use crate::secret_policy_cmd::InfoFormat;
use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum GraphExpansionAction {
    /// Show the current per-instance graph-expansion config.
    Get {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = InfoFormat::Text)]
        format: InfoFormat,
    },

    /// Update one or more fields of the per-instance graph-expansion config. At
    /// least one of `--enabled`, `--decay`, `--max-per-anchor` is required.
    /// Unset fields are preserved. The change takes effect immediately on a
    /// running server (no restart required).
    Set {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Whether search-time graph expansion runs by default.
        #[arg(long)]
        enabled: Option<bool>,

        /// Decay multiplier applied to injected neighbors. Must be within 0.0..=1.0.
        #[arg(long)]
        decay: Option<f64>,

        /// Maximum neighbors injected per anchoring hit. Must be greater than 0.
        #[arg(long)]
        max_per_anchor: Option<usize>,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_graph_expansion(action: GraphExpansionAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_graph_expansion_async(action))
}

async fn run_graph_expansion_async(action: GraphExpansionAction) -> CliResult<()> {
    match action {
        GraphExpansionAction::Get {
            db_dir,
            project,
            instance,
            format,
        } => {
            if let Some(dir) = db_dir {
                return cmd_get_local(&dir, format);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_get_local(&db_dir, format),
                AdminTarget::Remote(transport) => cmd_get_remote(&transport, format).await,
            }
        }
        GraphExpansionAction::Set {
            db_dir,
            project,
            instance,
            enabled,
            decay,
            max_per_anchor,
        } => {
            if enabled.is_none() && decay.is_none() && max_per_anchor.is_none() {
                return Err(CliError::Validation {
                    reason: "set requires at least one of --enabled, --decay, --max-per-anchor".to_string(),
                });
            }
            if let Some(d) = decay
                && !(0.0..=1.0).contains(&d)
            {
                return Err(CliError::Validation {
                    reason: "--decay must be within 0.0..=1.0".to_string(),
                });
            }
            if let Some(c) = max_per_anchor
                && c == 0
            {
                return Err(CliError::Validation {
                    reason: "--max-per-anchor must be greater than 0".to_string(),
                });
            }
            if let Some(dir) = db_dir {
                return cmd_set_local(&dir, enabled, decay, max_per_anchor);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_set_local(&db_dir, enabled, decay, max_per_anchor),
                AdminTarget::Remote(transport) => cmd_set_remote(&transport, enabled, decay, max_per_anchor).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_get_local(db_dir: &Path, format: InfoFormat) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let config = registry.load_graph_expansion_config().map_err(CliError::Core)?;
    print_get(&config, format);
    Ok(())
}

fn cmd_set_local(
    db_dir: &Path,
    enabled: Option<bool>,
    decay: Option<f64>,
    max_per_anchor: Option<usize>,
) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let mut config = registry.load_graph_expansion_config().map_err(CliError::Core)?;
    if let Some(e) = enabled {
        config.enabled = e;
    }
    if let Some(d) = decay {
        config.decay = d;
    }
    if let Some(c) = max_per_anchor {
        config.max_per_anchor = c;
    }
    registry
        .store_graph_expansion_config(config.clone())
        .map_err(CliError::Core)?;
    print_set(&config);
    Ok(())
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_get_remote(transport: &Transport, format: InfoFormat) -> CliResult<()> {
    let body = post_json(transport, "/admin/graph-expansion/get", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminGraphExpansionGetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin graph-expansion-get response: {e}"),
    })?;
    print_get(
        &GraphExpansionConfig {
            enabled: response.enabled,
            decay: response.decay,
            max_per_anchor: response.max_per_anchor,
        },
        format,
    );
    Ok(())
}

async fn cmd_set_remote(
    transport: &Transport,
    enabled: Option<bool>,
    decay: Option<f64>,
    max_per_anchor: Option<usize>,
) -> CliResult<()> {
    let request = AdminGraphExpansionSetRequest {
        enabled,
        decay,
        max_per_anchor,
    };
    let body = post_json(transport, "/admin/graph-expansion/set", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminGraphExpansionSetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin graph-expansion-set response: {e}"),
    })?;
    print_set(&GraphExpansionConfig {
        enabled: response.enabled,
        decay: response.decay,
        max_per_anchor: response.max_per_anchor,
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn print_get(config: &GraphExpansionConfig, format: InfoFormat) {
    match format {
        InfoFormat::Json => {
            let value = serde_json::json!({
                "enabled": config.enabled,
                "decay": config.decay,
                "max_per_anchor": config.max_per_anchor,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&value).expect("JSON serializes infallibly")
            );
        }
        InfoFormat::Text => {
            println!("Enabled:         {}", config.enabled);
            println!("Decay:           {}", config.decay);
            println!("Max per anchor:  {}", config.max_per_anchor);
        }
    }
}

fn print_set(config: &GraphExpansionConfig) {
    eprintln!("Updated graph-expansion config:");
    eprintln!("  enabled:         {}", config.enabled);
    eprintln!("  decay:           {}", config.decay);
    eprintln!("  max_per_anchor:  {}", config.max_per_anchor);
    eprintln!();
    eprintln!("Note: a running `elastane serve` applies this change immediately; no restart needed.");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve;
    use crate::serve::test_support::spawn_server_with_setup;
    use crate::transport::BOOTSTRAP_TOKEN_ENV;
    use crate::transport::test_support::TRANSPORT_ENV_LOCK;
    use elastane_core::PrincipalType;
    use elastane_engine::DatabaseManager;

    struct EnvOverride {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl EnvOverride {
        fn new() -> Self {
            let lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let keys = ["ELASTANE_API_KEY", BOOTSTRAP_TOKEN_ENV];
            let prior = keys
                .into_iter()
                .map(|k| {
                    let v = std::env::var(k).ok();
                    unsafe { std::env::remove_var(k) };
                    (k, v)
                })
                .collect();
            Self { _lock: lock, prior }
        }
    }

    impl Drop for EnvOverride {
        fn drop(&mut self) {
            for (k, v) in self.prior.drain(..) {
                match v {
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    None => unsafe { std::env::remove_var(k) },
                }
            }
        }
    }

    fn seed_db(dir: &Path) {
        crate::transport::ensure_database_exists(dir).unwrap();
    }

    fn seed_admin_token_in(dir: &Path, identity: &str) -> String {
        let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
        let manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        let registry = manager.registry().expect("registry");
        let raw = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw);
        registry
            .store_token(&hash, &format!("admin-{identity}"), identity, PrincipalType::Admin)
            .unwrap();
        raw
    }

    fn build_remote_transport(base_url: String, bearer_token: Option<String>) -> Transport {
        Transport::remote_static(base_url, bearer_token)
    }

    #[test]
    fn local_get_reports_default() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        cmd_get_local(dir.path(), InfoFormat::Text).unwrap();
        cmd_get_local(dir.path(), InfoFormat::Json).unwrap();
    }

    #[test]
    fn local_set_persists_each_field() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), Some(true), Some(0.4), Some(7)).unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        let cfg = registry.load_graph_expansion_config().unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.decay, 0.4);
        assert_eq!(cfg.max_per_anchor, 7);
    }

    #[test]
    fn local_set_partial_preserves_other_fields() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), Some(true), Some(0.6), Some(4)).unwrap();
        // Update only the cap; enabled and decay are preserved.
        cmd_set_local(dir.path(), None, None, Some(2)).unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        let cfg = registry.load_graph_expansion_config().unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.decay, 0.6);
        assert_eq!(cfg.max_per_anchor, 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_get_set() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        // Default state: ON.
        let body = post_json(&transport, "/admin/graph-expansion/get", &serde_json::json!({}), None)
            .await
            .unwrap();
        let initial: AdminGraphExpansionGetResponse = serde_json::from_slice(&body).unwrap();
        assert!(initial.enabled);

        cmd_set_remote(&transport, Some(true), Some(0.7), Some(5))
            .await
            .unwrap();

        let body = post_json(&transport, "/admin/graph-expansion/get", &serde_json::json!({}), None)
            .await
            .unwrap();
        let after: AdminGraphExpansionGetResponse = serde_json::from_slice(&body).unwrap();
        assert!(after.enabled);
        assert_eq!(after.decay, 0.7);
        assert_eq!(after.max_per_anchor, 5);

        cmd_get_remote(&transport, InfoFormat::Text).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_empty_request() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let err = post_json(
            &transport,
            "/admin/graph-expansion/set",
            &AdminGraphExpansionSetRequest::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("400"), "expected 400 on empty set, got: {err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_out_of_range_decay() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let bad = AdminGraphExpansionSetRequest {
            enabled: None,
            decay: Some(1.5),
            max_per_anchor: None,
        };
        let err = post_json(&transport, "/admin/graph-expansion/set", &bad, None)
            .await
            .unwrap_err();
        assert!(err.contains("400"), "expected 400 on bad decay, got: {err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_zero_cap() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let bad = AdminGraphExpansionSetRequest {
            enabled: None,
            decay: None,
            max_per_anchor: Some(0),
        };
        let err = post_json(&transport, "/admin/graph-expansion/set", &bad, None)
            .await
            .unwrap_err();
        assert!(err.contains("400"), "expected 400 on zero cap, got: {err}");
    }
}
