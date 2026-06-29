use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::{ActivateScope, ReadScope, TierName, TierPolicy, WriteScope, resolve_effective_policy};
#[cfg(test)]
use elastane_engine::DatabaseManager;
use elastane_protocol::{
    AdminPolicyDeleteRequest, AdminPolicyDeleteResponse, AdminPolicyGetRequest, AdminPolicyGetResponse,
    AdminPolicyListResponse, AdminPolicySetRequest, AdminPolicySetResponse,
};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyAction {
    /// Set tier-level authorization policy (e.g., `policy set contributor read=all write=own`).
    Set {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Tier name (must exist in the database hierarchy).
        tier: String,

        /// Scope assignments in key=value format (read=all, write=own, activate=mapped).
        scopes: Vec<String>,
    },

    /// Show the current authorization policy for a tier.
    Get {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Tier name.
        tier: String,
    },

    /// List all tier authorization policies.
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

    /// Remove a tier-level authorization policy (reverts to defaults).
    Delete {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Tier name.
        tier: String,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_policy(action: PolicyAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_policy_async(action))
}

async fn run_policy_async(action: PolicyAction) -> CliResult<()> {
    match action {
        PolicyAction::Set {
            db_dir,
            project,
            instance,
            tier,
            scopes,
        } => {
            let parsed = parse_scopes(&scopes)?;
            if let Some(dir) = db_dir {
                return cmd_set_local(&dir, &tier, &parsed);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_set_local(&db_dir, &tier, &parsed),
                AdminTarget::Remote(transport) => cmd_set_remote(&transport, &tier, &parsed).await,
            }
        }
        PolicyAction::Get {
            db_dir,
            project,
            instance,
            tier,
        } => {
            if let Some(dir) = db_dir {
                return cmd_get_local(&dir, &tier);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_get_local(&db_dir, &tier),
                AdminTarget::Remote(transport) => cmd_get_remote(&transport, &tier).await,
            }
        }
        PolicyAction::List {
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
        PolicyAction::Delete {
            db_dir,
            project,
            instance,
            tier,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_local(&dir, &tier);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_local(&db_dir, &tier),
                AdminTarget::Remote(transport) => cmd_delete_remote(&transport, &tier).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Scope parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct ScopeAssignments {
    activate: Option<String>,
    read: Option<String>,
    write: Option<String>,
}

fn parse_scopes(scopes: &[String]) -> CliResult<ScopeAssignments> {
    if scopes.is_empty() {
        return Err(CliError::Validation {
            reason: "at least one scope assignment required (e.g., read=all)".to_string(),
        });
    }

    let mut out = ScopeAssignments::default();
    for scope in scopes {
        let (key, value) = scope.split_once('=').ok_or_else(|| CliError::Validation {
            reason: format!("scope must be in key=value format (e.g., read=all), got `{scope}`"),
        })?;
        match key {
            "activate" => out.activate = Some(value.to_string()),
            "read" => out.read = Some(value.to_string()),
            "write" => out.write = Some(value.to_string()),
            _ => {
                return Err(CliError::Validation {
                    reason: format!("unknown scope key `{key}` (expected: read, write, activate)"),
                });
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_set_local(db_dir: &Path, tier: &str, scopes: &ScopeAssignments) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| CliError::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?
        .clone();
    if !hierarchy.contains(&tier_name) {
        return Err(CliError::Validation {
            reason: format!("tier `{tier}` does not exist in the database hierarchy"),
        });
    }

    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let identity_tier = hierarchy.iter().last().cloned().unwrap_or_else(|| tier_name.clone());
    let auth_required = registry.has_active_tokens().map_err(CliError::Core)?;
    let existing = registry.load_tier_policy(&tier_name).map_err(CliError::Core)?;
    let mut policy = resolve_effective_policy(&tier_name, existing.as_ref(), &identity_tier, auth_required);

    if let Some(value) = scopes.activate.as_deref() {
        policy.activate_scope = value.parse::<ActivateScope>().map_err(CliError::Core)?;
    }
    if let Some(value) = scopes.read.as_deref() {
        policy.read_scope = value.parse::<ReadScope>().map_err(CliError::Core)?;
    }
    if let Some(value) = scopes.write.as_deref() {
        policy.write_scope = value.parse::<WriteScope>().map_err(CliError::Core)?;
    }

    registry.store_tier_policy(&policy).map_err(CliError::Core)?;
    print_policy_summary(
        tier,
        &policy.activate_scope.to_string(),
        &policy.read_scope.to_string(),
        &policy.write_scope.to_string(),
    );
    Ok(())
}

fn cmd_get_local(db_dir: &Path, tier: &str) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| CliError::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?
        .clone();
    if !hierarchy.contains(&tier_name) {
        return Err(CliError::Validation {
            reason: format!("tier `{tier}` does not exist in the database hierarchy"),
        });
    }

    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let explicit = registry.load_tier_policy(&tier_name).map_err(CliError::Core)?;
    let identity_tier = hierarchy.iter().last().cloned().unwrap_or_else(|| tier_name.clone());
    let auth_required = registry.has_active_tokens().map_err(CliError::Core)?;
    let effective = resolve_effective_policy(&tier_name, explicit.as_ref(), &identity_tier, auth_required);

    print_policy_get(
        tier,
        explicit.is_some(),
        &effective.activate_scope.to_string(),
        &effective.read_scope.to_string(),
        &effective.write_scope.to_string(),
    );
    Ok(())
}

fn cmd_list_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let hierarchy = manager
        .hierarchy()
        .ok_or_else(|| CliError::UninitializedDatabase {
            path: db_dir.display().to_string(),
        })?
        .clone();
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let explicit_policies = registry.load_all_tier_policies().map_err(CliError::Core)?;
    let explicit_map: HashMap<TierName, TierPolicy> = explicit_policies
        .into_iter()
        .map(|p| (p.tier_name.clone(), p))
        .collect();

    let identity_tier = hierarchy.iter().last().cloned();
    let auth_required = registry.has_active_tokens().map_err(CliError::Core)?;

    print_policy_list_header();
    for tier_name in hierarchy.iter() {
        let explicit = explicit_map.get(tier_name);
        let id_tier = identity_tier.as_ref().unwrap_or(tier_name);
        let effective = resolve_effective_policy(tier_name, explicit, id_tier, auth_required);
        print_policy_list_row(
            tier_name.as_ref(),
            &effective.activate_scope.to_string(),
            &effective.read_scope.to_string(),
            &effective.write_scope.to_string(),
            explicit.is_some(),
        );
    }
    Ok(())
}

fn cmd_delete_local(db_dir: &Path, tier: &str) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let deleted = registry.delete_tier_policy(&tier_name).map_err(CliError::Core)?;
    report_delete(deleted, tier)
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_set_remote(transport: &Transport, tier: &str, scopes: &ScopeAssignments) -> CliResult<()> {
    let request = AdminPolicySetRequest {
        tier: tier.to_string(),
        activate_scope: scopes.activate.clone(),
        read_scope: scopes.read.clone(),
        write_scope: scopes.write.clone(),
    };
    let body = post_json(transport, "/admin/policy/set", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminPolicySetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin policy-set response: {e}"),
    })?;

    print_policy_summary(
        tier,
        &response.policy.activate_scope,
        &response.policy.read_scope,
        &response.policy.write_scope,
    );
    Ok(())
}

async fn cmd_get_remote(transport: &Transport, tier: &str) -> CliResult<()> {
    let request = AdminPolicyGetRequest { tier: tier.to_string() };
    let body = post_json(transport, "/admin/policy/get", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminPolicyGetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin policy-get response: {e}"),
    })?;

    print_policy_get(
        &response.tier,
        response.explicit.is_some(),
        &response.effective.activate_scope,
        &response.effective.read_scope,
        &response.effective.write_scope,
    );
    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/policy/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminPolicyListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin policy-list response: {e}"),
    })?;

    print_policy_list_header();
    for entry in &response.policies {
        print_policy_list_row(
            &entry.tier,
            &entry.effective.activate_scope,
            &entry.effective.read_scope,
            &entry.effective.write_scope,
            entry.explicit.is_some(),
        );
    }
    Ok(())
}

async fn cmd_delete_remote(transport: &Transport, tier: &str) -> CliResult<()> {
    let request = AdminPolicyDeleteRequest { tier: tier.to_string() };
    let body = post_json(transport, "/admin/policy/delete", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminPolicyDeleteResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin policy-delete response: {e}"),
    })?;

    report_delete(response.deleted, tier)
}

// ---------------------------------------------------------------------------
// Shared rendering helpers
// ---------------------------------------------------------------------------

fn print_policy_summary(tier: &str, activate: &str, read: &str, write: &str) {
    eprintln!("Policy set for tier `{tier}`:");
    eprintln!("  activate: {activate}");
    eprintln!("  read:     {read}");
    eprintln!("  write:    {write}");
}

fn print_policy_get(tier: &str, has_explicit: bool, activate: &str, read: &str, write: &str) {
    let source = if has_explicit { "explicit" } else { "default" };
    println!("Tier:     {tier}");
    println!("Source:   {source}");
    println!("Activate: {activate}");
    println!("Read:     {read}");
    println!("Write:    {write}");
}

fn print_policy_list_header() {
    println!(
        "{:<20} {:<12} {:<12} {:<14} SOURCE",
        "TIER", "ACTIVATE", "READ", "WRITE"
    );
}

fn print_policy_list_row(tier: &str, activate: &str, read: &str, write: &str, has_explicit: bool) {
    let source = if has_explicit { "explicit" } else { "default" };
    println!("{tier:<20} {activate:<12} {read:<12} {write:<14} {source}");
}

// "miss" path exits the process to preserve the long-standing CLI exit-code
// contract; it is intentionally not exercised by unit tests.
fn report_delete(deleted: bool, tier: &str) -> CliResult<()> {
    if deleted {
        eprintln!("Deleted policy for tier `{tier}` (reverted to defaults).");
        Ok(())
    } else {
        eprintln!("No explicit policy found for tier `{tier}`.");
        std::process::exit(1);
    }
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

    fn first_tier(_dir: &Path) -> String {
        // `seed_db` provisions the slug from the "personal" starter template,
        // so the first tier is derived from that template rather than by
        // opening the registry: a single-file database is held under an
        // exclusive lock by any running test server, so an out-of-band open
        // would conflict with it.
        elastane_core::StarterTemplate::from_name("personal")
            .expect("personal template exists")
            .tier_hierarchy()
            .iter()
            .next()
            .expect("hierarchy has at least one tier")
            .to_string()
    }

    async fn fetch_get(transport: &Transport, tier: &str) -> AdminPolicyGetResponse {
        let body = post_json(
            transport,
            "/admin/policy/get",
            &AdminPolicyGetRequest { tier: tier.to_string() },
            None,
        )
        .await
        .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn fetch_list(transport: &Transport) -> AdminPolicyListResponse {
        let body = post_json(transport, "/admin/policy/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn local_set_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tier = first_tier(dir.path());

        let scopes = ScopeAssignments {
            activate: None,
            read: Some("all".to_string()),
            write: Some("own".to_string()),
        };
        cmd_set_local(dir.path(), &tier, &scopes).unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let stored = registry
            .load_tier_policy(&TierName::new(&tier).unwrap())
            .unwrap()
            .expect("policy stored");
        assert_eq!(stored.read_scope.to_string(), "all");
        assert_eq!(stored.write_scope.to_string(), "own");
    }

    #[test]
    fn local_get_reports_default_when_unset() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tier = first_tier(dir.path());

        // Should not panic / error when no explicit policy is set.
        cmd_get_local(dir.path(), &tier).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_set_get_list_delete() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));
        let tier = first_tier(dir.path());

        let scopes = ScopeAssignments {
            activate: None,
            read: Some("all".to_string()),
            write: Some("own".to_string()),
        };
        cmd_set_remote(&transport, &tier, &scopes).await.unwrap();

        let got = fetch_get(&transport, &tier).await;
        assert!(got.explicit.is_some(), "explicit policy should exist after set");
        assert_eq!(got.effective.read_scope, "all");
        assert_eq!(got.effective.write_scope, "own");

        // Exercise the print paths.
        cmd_get_remote(&transport, &tier).await.unwrap();
        cmd_list_remote(&transport).await.unwrap();

        cmd_delete_remote(&transport, &tier).await.unwrap();
        let got = fetch_get(&transport, &tier).await;
        assert!(got.explicit.is_none(), "explicit policy should be cleared after delete");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_partial_scope_preserves_others() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));
        let tier = first_tier(dir.path());

        let read_only = ScopeAssignments {
            activate: None,
            read: Some("all".to_string()),
            write: None,
        };
        cmd_set_remote(&transport, &tier, &read_only).await.unwrap();

        let after_read = fetch_get(&transport, &tier).await;
        let read_value_initial = after_read.effective.read_scope.clone();
        let write_value_initial = after_read.effective.write_scope.clone();
        assert_eq!(read_value_initial, "all");

        let write_only = ScopeAssignments {
            activate: None,
            read: None,
            write: Some(write_value_initial.clone()),
        };
        cmd_set_remote(&transport, &tier, &write_only).await.unwrap();

        let after_write = fetch_get(&transport, &tier).await;
        assert_eq!(
            after_write.effective.read_scope, read_value_initial,
            "read scope should be preserved across partial update"
        );
        assert_eq!(after_write.effective.write_scope, write_value_initial);

        // Listing should include the tier with explicit source.
        let list = fetch_list(&transport).await;
        let entry = list.policies.iter().find(|e| e.tier == tier).expect("tier in list");
        assert!(entry.explicit.is_some(), "tier should have explicit policy");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_bootstrap_token() {
        // Bootstrap is honored only on /admin/token/create when no active
        // tokens exist; policy writes must reject the bootstrap token.
        let _env = EnvOverride::new().set(BOOTSTRAP_TOKEN_ENV, "boot-secret");
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let tier = first_tier(dir.path());
        let scopes = ScopeAssignments {
            activate: None,
            read: Some("all".to_string()),
            write: None,
        };
        let err = cmd_set_remote(&transport, &tier, &scopes).await.unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when bootstrap token used outside token-create, got: {reason}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_fails_without_credential() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let _ = seed_admin_token_in(dir.path(), "someone-else");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let tier = first_tier(dir.path());
        let scopes = ScopeAssignments {
            activate: None,
            read: Some("all".to_string()),
            write: None,
        };
        let err = cmd_set_remote(&transport, &tier, &scopes).await.unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when no credential present, got: {reason}"
        );
    }

    #[test]
    fn parse_scopes_rejects_empty() {
        let err = parse_scopes(&[]).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("at least one scope"));
    }

    #[test]
    fn parse_scopes_rejects_unknown_key() {
        let err = parse_scopes(&["bogus=value".to_string()]).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("unknown scope key"));
    }

    #[test]
    fn parse_scopes_rejects_missing_equals() {
        let err = parse_scopes(&["readall".to_string()]).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("key=value"));
    }
}

// ---------------------------------------------------------------------------
// Re-export for token_cmd tests, matching identity_cmd.rs layout.
// ---------------------------------------------------------------------------

// (No public test_support exports needed — server-side admin policy tests
// already live in serve.rs.)
