use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};

use elastane_core::{TierConfig, TierName};
use elastane_protocol::{
    AdminMaterializeConfigGetResponse, AdminMaterializeConfigSetRequest, AdminMaterializeConfigSetResponse,
    MaterializeTierConfigDto,
};

use crate::secret_policy_cmd::InfoFormat;
use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

/// Explicit on/off value for the `set` command, so the operator always states
/// the intent rather than relying on a bare presence flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AutoSetting {
    On,
    Off,
}

impl AutoSetting {
    fn as_bool(self) -> bool {
        matches!(self, AutoSetting::On)
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum MaterializeConfigAction {
    /// Show each tier's automatic-materialization control.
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

    /// Turn automatic consensus materialization on or off for one tier. The
    /// change takes effect immediately on a running server (no restart
    /// required). Manual materialization stays available regardless.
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

        /// The tier to configure (e.g. shared).
        #[arg(long)]
        tier: String,

        /// Turn automatic consensus materialization `on` or `off` for writes
        /// destined for a child of this tier.
        #[arg(long, value_enum)]
        auto: AutoSetting,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_materialize_config(action: MaterializeConfigAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_materialize_config_async(action))
}

async fn run_materialize_config_async(action: MaterializeConfigAction) -> CliResult<()> {
    match action {
        MaterializeConfigAction::Get {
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
        MaterializeConfigAction::Set {
            db_dir,
            project,
            instance,
            tier,
            auto,
        } => {
            let auto = auto.as_bool();
            if let Some(dir) = db_dir {
                return cmd_set_local(&dir, &tier, auto);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_set_local(&db_dir, &tier, auto),
                AdminTarget::Remote(transport) => cmd_set_remote(&transport, &tier, auto).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_get_local(db_dir: &Path, format: InfoFormat) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let hierarchy = manager.hierarchy().ok_or_else(|| CliError::Server {
        reason: "database has no locked tier hierarchy".to_string(),
    })?;
    let tier_configs = manager.tier_configs();

    let tiers: Vec<MaterializeTierConfigDto> = hierarchy
        .iter()
        .map(|tier| {
            let config = tier_configs.get(tier);
            MaterializeTierConfigDto {
                tier: tier.as_str().to_owned(),
                auto_materialize: config.auto_materialize,
                consensus_threshold: config.consensus_threshold,
            }
        })
        .collect();

    print_get(&tiers, format);
    Ok(())
}

fn cmd_set_local(db_dir: &Path, tier: &str, auto: bool) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;
    let mut manager = open_existing(db_dir)?;

    // Reject an unknown tier with a clear message instead of a registry
    // not-found error.
    let known = manager
        .hierarchy()
        .ok_or_else(|| CliError::Server {
            reason: "database has no locked tier hierarchy".to_string(),
        })?
        .iter()
        .any(|t| t == &tier_name);
    if !known {
        return Err(CliError::Validation {
            reason: format!("unknown tier: {tier}"),
        });
    }

    let config = TierConfig {
        auto_materialize: auto,
        ..manager.tier_configs().get(&tier_name)
    };
    manager
        .update_tier_config(&tier_name, config)
        .map_err(map_engine_error)?;

    print_set(tier, auto);
    Ok(())
}

fn map_engine_error(error: elastane_engine::Error) -> CliError {
    match error {
        elastane_engine::Error::Core(e) => CliError::Core(e),
        other => CliError::Server {
            reason: other.to_string(),
        },
    }
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_get_remote(transport: &Transport, format: InfoFormat) -> CliResult<()> {
    let body = post_json(transport, "/admin/materialize-config/get", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminMaterializeConfigGetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin materialize-config-get response: {e}"),
    })?;
    print_get(&response.tiers, format);
    Ok(())
}

async fn cmd_set_remote(transport: &Transport, tier: &str, auto: bool) -> CliResult<()> {
    let request = AdminMaterializeConfigSetRequest {
        tier: tier.to_owned(),
        auto_materialize: auto,
    };
    let body = post_json(transport, "/admin/materialize-config/set", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminMaterializeConfigSetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin materialize-config-set response: {e}"),
    })?;
    print_set(&response.tier, response.auto_materialize);
    Ok(())
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn print_get(tiers: &[MaterializeTierConfigDto], format: InfoFormat) {
    match format {
        InfoFormat::Json => {
            let value = serde_json::json!({
                "tiers": tiers.iter().map(|t| serde_json::json!({
                    "tier": t.tier,
                    "auto_materialize": t.auto_materialize,
                    "consensus_threshold": t.consensus_threshold,
                })).collect::<Vec<_>>(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&value).expect("JSON serializes infallibly")
            );
        }
        InfoFormat::Text => {
            println!("Automatic materialization by tier:");
            for t in tiers {
                let state = if t.auto_materialize { "on" } else { "off" };
                println!(
                    "  {:<16} auto_materialize: {:<3} (consensus_threshold: {})",
                    t.tier, state, t.consensus_threshold,
                );
            }
        }
    }
}

fn print_set(tier: &str, auto: bool) {
    let state = if auto { "on" } else { "off" };
    eprintln!("Set automatic materialization for tier `{tier}` to {state}.");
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
    fn local_get_reports_default_off() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        // Every tier defaults off.
        let manager = open_existing(dir.path()).unwrap();
        for (_tier, config) in manager.tier_configs().iter() {
            assert!(!config.auto_materialize);
        }
        drop(manager);

        cmd_get_local(dir.path(), InfoFormat::Text).unwrap();
        cmd_get_local(dir.path(), InfoFormat::Json).unwrap();
    }

    #[test]
    fn local_set_flips_tier_and_preserves_threshold() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let tier = TierName::new("shared").unwrap();
        let before = open_existing(dir.path()).unwrap().tier_configs().get(&tier);

        cmd_set_local(dir.path(), "shared", true).unwrap();

        let after = open_existing(dir.path()).unwrap().tier_configs().get(&tier);
        assert!(after.auto_materialize, "the tier is now on");
        assert_eq!(
            after.consensus_threshold, before.consensus_threshold,
            "flipping the control leaves the threshold untouched"
        );
    }

    #[test]
    fn local_set_unknown_tier_rejected() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let err = cmd_set_local(dir.path(), "nonexistent", true).unwrap_err();
        assert!(
            matches!(err, CliError::Validation { .. }),
            "unknown tier should be a validation error, got: {err:?}"
        );
    }

    // Proves the state-preserving hot-reload end to end: `get` reads the running
    // server's in-memory tier config, which `set` updates in place on the same
    // process — so a `get` reflecting the flip means the live value changed
    // without a restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_get_set() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        // Default: every tier off.
        let body = post_json(
            &transport,
            "/admin/materialize-config/get",
            &serde_json::json!({}),
            None,
        )
        .await
        .unwrap();
        let initial: AdminMaterializeConfigGetResponse = serde_json::from_slice(&body).unwrap();
        assert!(initial.tiers.iter().all(|t| !t.auto_materialize));

        cmd_set_remote(&transport, "shared", true).await.unwrap();

        let body = post_json(
            &transport,
            "/admin/materialize-config/get",
            &serde_json::json!({}),
            None,
        )
        .await
        .unwrap();
        let after: AdminMaterializeConfigGetResponse = serde_json::from_slice(&body).unwrap();
        let shared = after.tiers.iter().find(|t| t.tier == "shared").unwrap();
        assert!(shared.auto_materialize, "shared is now on");

        cmd_get_remote(&transport, InfoFormat::Text).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_unknown_tier() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let bad = AdminMaterializeConfigSetRequest {
            tier: "nonexistent".to_string(),
            auto_materialize: true,
        };
        let err = post_json(&transport, "/admin/materialize-config/set", &bad, None)
            .await
            .unwrap_err();
        assert!(err.contains("400"), "expected 400 on unknown tier, got: {err}");
    }
}
