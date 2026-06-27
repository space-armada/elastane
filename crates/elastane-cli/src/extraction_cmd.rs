use std::path::{Path, PathBuf};

use elastane_core::ExtractionConfig;
use elastane_protocol::{AdminExtractionSetRequest, AdminExtractionSetResponse};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Arguments for `elastane db extraction <provider> <model> --api-key-env <VAR>`.
///
/// A single set-style mutator: it replaces the per-instance extraction provider
/// config. Local instances write the registry directly (applies at the next
/// server start); remote instances POST the admin endpoint, which writes the
/// registry and hot-swaps the live provider in the same handler.
pub(crate) struct ExtractionArgs {
    pub provider: String,
    pub model: String,
    pub api_key_env: String,
    pub project: Option<PathBuf>,
    pub instance: Option<String>,
    pub db_dir: Option<PathBuf>,
}

pub(crate) fn run_extraction(args: ExtractionArgs) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_extraction_async(args))
}

async fn run_extraction_async(args: ExtractionArgs) -> CliResult<()> {
    let ExtractionArgs {
        provider,
        model,
        api_key_env,
        project,
        instance,
        db_dir,
    } = args;

    if let Some(dir) = db_dir {
        return cmd_set_local(&dir, &provider, &model, &api_key_env);
    }
    match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
        AdminTarget::Local { db_dir } => cmd_set_local(&db_dir, &provider, &model, &api_key_env),
        AdminTarget::Remote(transport) => cmd_set_remote(&transport, &provider, &model, &api_key_env).await,
    }
}

// ---------------------------------------------------------------------------
// Local handler (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_set_local(db_dir: &Path, provider: &str, model: &str, api_key_env: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let config = ExtractionConfig {
        provider: provider.to_string(),
        model: model.to_string(),
        api_key_env: api_key_env.to_string(),
    };
    registry.store_extraction_config(&config).map_err(CliError::Core)?;
    print_set(&config, false);
    Ok(())
}

// ---------------------------------------------------------------------------
// Remote handler (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_set_remote(transport: &Transport, provider: &str, model: &str, api_key_env: &str) -> CliResult<()> {
    let request = AdminExtractionSetRequest {
        provider: provider.to_string(),
        model: model.to_string(),
        api_key_env: api_key_env.to_string(),
    };
    let body = post_json(transport, "/admin/extraction/set", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminExtractionSetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin extraction-set response: {e}"),
    })?;
    print_set(
        &ExtractionConfig {
            provider: response.provider,
            model: response.model,
            api_key_env: response.api_key_env,
        },
        true,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Output helper
// ---------------------------------------------------------------------------

fn print_set(config: &ExtractionConfig, remote: bool) {
    eprintln!("Updated extraction config:");
    eprintln!("  provider:     {}", config.provider);
    eprintln!("  model:        {}", config.model);
    eprintln!("  api_key_env:  {}", config.api_key_env);
    eprintln!();
    if remote {
        eprintln!("Note: the running `elastane serve` applied this change immediately; no restart needed.");
    } else {
        eprintln!("Note: a running `elastane serve` picks this up at its next start.");
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_db(dir: &Path) {
        crate::transport::ensure_database_exists(dir).unwrap();
    }

    #[test]
    fn local_set_persists_config() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), "openai", "gpt-4o-mini", "OPENAI_API_KEY").unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        let cfg = registry.load_extraction_config().unwrap().expect("config stored");
        assert_eq!(cfg.provider, "openai");
        assert_eq!(cfg.model, "gpt-4o-mini");
        assert_eq!(cfg.api_key_env, "OPENAI_API_KEY");
    }

    #[test]
    fn local_set_replaces_existing() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), "openai", "gpt-4o-mini", "OPENAI_API_KEY").unwrap();
        // A second set fully replaces the singleton config.
        cmd_set_local(dir.path(), "openai", "gpt-4o", "OTHER_KEY").unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        let cfg = registry.load_extraction_config().unwrap().expect("config stored");
        assert_eq!(cfg.model, "gpt-4o");
        assert_eq!(cfg.api_key_env, "OTHER_KEY");
    }
}
