use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Subcommand;

#[cfg(test)]
use elastane_engine::DatabaseManager;
use elastane_protocol::{
    AdminTokenCreateRequest, AdminTokenCreateResponse, AdminTokenListResponse, AdminTokenRevokeRequest,
    AdminTokenRevokeResponse,
};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum TokenAction {
    /// Create a new API token and print it (the token is only shown once).
    Create {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Human-readable label for this token.
        #[arg(long)]
        label: String,

        /// Identity string associated with this token (e.g., email or username).
        #[arg(long)]
        identity: String,

        /// Principal type: "interactive" (default), "service", or "admin".
        #[arg(long, default_value = "interactive")]
        principal_type: String,
    },

    /// List all tokens (active and revoked) without showing key material.
    List {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Revoke a token identified by its hash prefix.
    Revoke {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// SHA-256 hash prefix of the token to revoke.
        hash_prefix: String,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_token(action: TokenAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_token_async(action))
}

async fn run_token_async(action: TokenAction) -> CliResult<()> {
    match action {
        TokenAction::Create {
            db_dir,
            project,
            instance,
            label,
            identity,
            principal_type,
        } => {
            if let Some(dir) = db_dir {
                return cmd_create_local(&dir, &label, &identity, &principal_type);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_create_local(&db_dir, &label, &identity, &principal_type),
                AdminTarget::Remote(transport) => {
                    cmd_create_remote(&transport, &label, &identity, &principal_type).await
                }
            }
        }
        TokenAction::List {
            db_dir,
            project,
            instance,
        } => {
            if let Some(dir) = db_dir {
                return cmd_list_local(&dir);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_list_local(&db_dir),
                AdminTarget::Remote(transport) => cmd_list_remote(&transport).await,
            }
        }
        TokenAction::Revoke {
            db_dir,
            project,
            instance,
            hash_prefix,
        } => {
            if let Some(dir) = db_dir {
                return cmd_revoke_local(&dir, &hash_prefix);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_revoke_local(&db_dir, &hash_prefix),
                AdminTarget::Remote(transport) => cmd_revoke_remote(&transport, &hash_prefix).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_create_local(db_dir: &Path, label: &str, identity: &str, principal_type_str: &str) -> CliResult<()> {
    let principal_type: elastane_core::PrincipalType = principal_type_str.parse().map_err(CliError::Core)?;
    if principal_type == elastane_core::PrincipalType::EngineAutonomous {
        return Err(CliError::Server {
            reason: "engine-autonomous tokens cannot be created manually".to_string(),
        });
    }

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let raw_token = elastane_core::generate_token();
    let token_hash = elastane_core::hash_token(&raw_token);

    registry
        .store_token(&token_hash, label, identity, principal_type)
        .map_err(CliError::Core)?;

    println!("{raw_token}");
    eprintln!("Token created. This is the only time the token will be shown.");
    eprintln!("Hash prefix: {}", &token_hash[..12]);
    eprintln!("Label:       {label}");
    eprintln!("Identity:    {identity}");
    eprintln!("Principal:   {principal_type}");

    Ok(())
}

fn cmd_list_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let tokens = registry.list_tokens().map_err(CliError::Core)?;

    print_token_table(tokens.into_iter().map(|t| TokenRow {
        token_hash: t.token_hash,
        label: t.label,
        identity: t.identity,
        created_at: t.created_at,
        revoked: t.revoked,
    }));

    Ok(())
}

fn cmd_revoke_local(db_dir: &Path, hash_prefix: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let revoked = registry.revoke_token(hash_prefix).map_err(CliError::Core)?;

    if revoked {
        println!("Token revoked.");
        Ok(())
    } else {
        eprintln!("No active token found matching prefix `{hash_prefix}`.");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_create_remote(transport: &Transport, label: &str, identity: &str, principal_type: &str) -> CliResult<()> {
    let request = AdminTokenCreateRequest {
        label: label.to_string(),
        identity: identity.to_string(),
        principal_type: principal_type.to_string(),
    };
    let body = post_json(transport, "/admin/token/create", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminTokenCreateResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin token-create response: {e}"),
    })?;

    println!("{}", response.raw_token);
    eprintln!("Token created. This is the only time the token will be shown.");
    eprintln!(
        "Hash prefix: {}",
        &response.token_hash[..12.min(response.token_hash.len())]
    );
    eprintln!("Label:       {}", response.label);
    eprintln!("Identity:    {}", response.identity);
    eprintln!("Principal:   {}", response.principal_type);

    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/token/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminTokenListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin token-list response: {e}"),
    })?;

    print_token_table(response.tokens.into_iter().map(|t| TokenRow {
        token_hash: t.token_hash,
        label: t.label,
        identity: t.identity,
        created_at: t.created_at,
        revoked: t.revoked,
    }));

    Ok(())
}

async fn cmd_revoke_remote(transport: &Transport, hash_prefix: &str) -> CliResult<()> {
    let request = AdminTokenRevokeRequest {
        hash_prefix: hash_prefix.to_string(),
    };
    let body = post_json(transport, "/admin/token/revoke", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminTokenRevokeResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin token-revoke response: {e}"),
    })?;

    if response.revoked {
        println!("Token revoked.");
        Ok(())
    } else {
        eprintln!("No active token found matching prefix `{hash_prefix}`.");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Shared rendering helpers
// ---------------------------------------------------------------------------

struct TokenRow {
    token_hash: String,
    label: String,
    identity: String,
    created_at: i64,
    revoked: bool,
}

fn print_token_table<I: IntoIterator<Item = TokenRow>>(rows: I) {
    let rows: Vec<TokenRow> = rows.into_iter().collect();
    if rows.is_empty() {
        println!("No tokens.");
        return;
    }

    println!(
        "{:<14} {:<20} {:<30} {:<24} STATUS",
        "HASH PREFIX", "LABEL", "IDENTITY", "CREATED"
    );
    for t in &rows {
        let hash_prefix = &t.token_hash[..t.token_hash.len().min(12)];
        let status = if t.revoked { "revoked" } else { "active" };
        let created = format_epoch(t.created_at);
        println!(
            "{:<14} {:<20} {:<30} {:<24} {}",
            hash_prefix, t.label, t.identity, created, status
        );
    }
}

fn format_epoch(epoch_secs: i64) -> String {
    let d = Duration::from_secs(epoch_secs as u64);
    let secs = d.as_secs();
    let days = secs / 86400;
    let remaining = secs % 86400;
    let hours = remaining / 3600;
    let minutes = (remaining % 3600) / 60;

    let (year, month, day) = epoch_days_to_date(days as i64);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02} UTC")
}

fn epoch_days_to_date(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve;
    use crate::serve::test_support::spawn_server_with_setup;
    use crate::transport::BOOTSTRAP_TOKEN_ENV;
    use crate::transport::test_support::TRANSPORT_ENV_LOCK;
    use elastane_core::PrincipalType;

    /// RAII helper: holds the global transport env lock and restores
    /// `ELASTANE_API_KEY` / `ELASTANE_BOOTSTRAP_TOKEN` on drop.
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

        fn set(self, key: &'static str, value: &str) -> Self {
            unsafe { std::env::set_var(key, value) };
            self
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

    /// Seed a temp dir with a registered tier hierarchy so the server fixture
    /// (which calls `load_locked_hierarchy` via `open_manager`) can open it.
    fn seed_db(dir: &Path) {
        crate::transport::ensure_database_exists(dir).unwrap();
    }

    /// Insert an admin token directly into the registry and return the raw token.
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
    fn local_create_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_create_local(dir.path(), "local-label", "alice", "interactive").unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let tokens = registry.list_tokens().unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].label, "local-label");
        assert_eq!(tokens[0].identity, "alice");
        assert!(!tokens[0].revoked);
    }

    /// POST /admin/token/list and return the parsed response. Used by tests
    /// to inspect server state without opening the DB (which would race with
    /// the server's manager lock).
    async fn fetch_token_list(transport: &Transport) -> AdminTokenListResponse {
        let body = post_json(transport, "/admin/token/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_create_list_revoke() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        // Seed the admin token before spawning so the test can read it
        // synchronously and pass it as the bearer.
        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        // Create a new interactive token through the admin API.
        cmd_create_remote(&transport, "remote-label", "bob", "interactive")
            .await
            .unwrap();

        // Public list helper exercises cmd_list_remote's print path.
        cmd_list_remote(&transport).await.unwrap();

        // Verify via /admin/token/list (cannot open DB directly while server
        // holds the manager lock).
        let listing = fetch_token_list(&transport).await;
        assert_eq!(listing.tokens.len(), 2);
        let bob = listing
            .tokens
            .iter()
            .find(|t| t.identity == "bob")
            .expect("bob token present");
        assert_eq!(bob.label, "remote-label");
        assert!(!bob.revoked);

        // Revoke bob's token via the admin API and confirm.
        let bob_prefix = bob.token_hash[..12].to_string();
        cmd_revoke_remote(&transport, &bob_prefix).await.unwrap();

        let listing = fetch_token_list(&transport).await;
        let bob = listing.tokens.iter().find(|t| t.identity == "bob").unwrap();
        assert!(bob.revoked);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_create_uses_bootstrap_when_no_active_tokens() {
        let _env = EnvOverride::new().set(BOOTSTRAP_TOKEN_ENV, "boot-secret");
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        // Resolve through the public entry point so the bootstrap fallback in
        // connect_admin_transport actually runs.
        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        // First create succeeds via bootstrap.
        cmd_create_remote(&transport, "first", "ops", "admin").await.unwrap();

        // Second create fails: bootstrap is now inert because an active token
        // exists, and the bootstrap token does not match any registered token.
        let err = cmd_create_remote(&transport, "second", "ops", "admin")
            .await
            .unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 after bootstrap consumed, got: {reason}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_create_fails_without_credential() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        // Seed an admin token so the server is in "auth required" mode but
        // we don't know the value, simulating a fresh client with no creds.
        let _ = seed_admin_token_in(dir.path(), "someone-else");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let err = cmd_create_remote(&transport, "nope", "user", "interactive")
            .await
            .unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when no credential present, got: {reason}"
        );
    }
}
