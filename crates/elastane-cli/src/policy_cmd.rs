use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::{
    ActivateScope, GrantCapability, GranteeKind, LayerId, ReadScope, TierName, TierPolicy, WriteScope,
    resolve_effective_policy, resolve_operator_identity,
};
#[cfg(test)]
use elastane_engine::DatabaseManager;
use elastane_protocol::{
    AdminGrantAddRequest, AdminGrantAddResponse, AdminGrantListRequest, AdminGrantListResponse,
    AdminGrantRevokeRequest, AdminGrantRevokeResponse, AdminPolicyDeleteRequest, AdminPolicyDeleteResponse,
    AdminPolicyGetRequest, AdminPolicyGetResponse, AdminPolicyListResponse, AdminPolicySetRequest,
    AdminPolicySetResponse, LayerGrantDto,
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

    /// Grant explicit authority on a layer to an identity or attribute group
    /// (e.g. `policy grant team:infra-policy --attribute groups=infra`). Use
    /// `--capability certify` to grant the separate certification capability.
    /// Use `--capability page_publish` to let the grantee publish wiki pages into
    /// the layer, and also rename, delete and restore them there. It confers no
    /// other write.
    Grant {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// What the grant authorizes: `write` (default), `certify` or `page_publish`.
        #[arg(long, default_value = "write")]
        capability: String,

        /// Authority layer ID to grant access on.
        layer: String,

        /// Grant to a specific authenticated identity (e.g. `alice@corp.com`).
        #[arg(long, conflicts_with = "attribute")]
        identity: Option<String>,

        /// Grant to an attribute value in `key=value` form (e.g. `groups=infra`).
        #[arg(long)]
        attribute: Option<String>,
    },

    /// List the grants on an authority layer.
    Grants {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Authority layer ID.
        layer: String,
    },

    /// Revoke a grant on an authority layer.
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

        /// Which capability grant to revoke: `write` (default), `certify` or `page_publish`.
        #[arg(long, default_value = "write")]
        capability: String,

        /// Authority layer ID.
        layer: String,

        /// Revoke a specific identity grant (e.g. `alice@corp.com`).
        #[arg(long, conflicts_with = "attribute")]
        identity: Option<String>,

        /// Revoke an attribute grant in `key=value` form (e.g. `groups=infra`).
        #[arg(long)]
        attribute: Option<String>,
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
        PolicyAction::Grant {
            db_dir,
            project,
            instance,
            capability,
            layer,
            identity,
            attribute,
        } => {
            let capability = parse_capability(&capability)?;
            let grantee = resolve_grantee(identity.as_deref(), attribute.as_deref())?;
            if let Some(dir) = db_dir {
                return cmd_grant_local(&dir, capability, &layer, &grantee);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_grant_local(&db_dir, capability, &layer, &grantee),
                AdminTarget::Remote(transport) => cmd_grant_remote(&transport, capability, &layer, &grantee).await,
            }
        }
        PolicyAction::Grants {
            db_dir,
            project,
            instance,
            layer,
        } => {
            if let Some(dir) = db_dir {
                return cmd_grants_local(&dir, &layer);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_grants_local(&db_dir, &layer),
                AdminTarget::Remote(transport) => cmd_grants_remote(&transport, &layer).await,
            }
        }
        PolicyAction::Revoke {
            db_dir,
            project,
            instance,
            capability,
            layer,
            identity,
            attribute,
        } => {
            let capability = parse_capability(&capability)?;
            let grantee = resolve_grantee(identity.as_deref(), attribute.as_deref())?;
            if let Some(dir) = db_dir {
                return cmd_revoke_local(&dir, capability, &layer, &grantee);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_revoke_local(&db_dir, capability, &layer, &grantee),
                AdminTarget::Remote(transport) => cmd_revoke_remote(&transport, capability, &layer, &grantee).await,
            }
        }
    }
}

/// Parses the `--capability` flag into a [`GrantCapability`], surfacing an
/// invalid value as a validation error.
fn parse_capability(value: &str) -> CliResult<GrantCapability> {
    value.parse::<GrantCapability>().map_err(|_| CliError::Validation {
        reason: format!("unknown capability `{value}` (expected: write, certify, page_publish)"),
    })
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
// Grantee parsing
// ---------------------------------------------------------------------------

/// A resolved grantee for a write grant: an identity or an attribute key/value.
#[derive(Debug, Clone)]
struct Grantee {
    kind: GranteeKind,
    key: String,
    value: String,
}

/// Resolves the grantee from the mutually exclusive `--identity` / `--attribute`
/// flags. Exactly one must be supplied. An identity uses the reserved key
/// `identity`; an attribute is given as `key=value`.
fn resolve_grantee(identity: Option<&str>, attribute: Option<&str>) -> CliResult<Grantee> {
    match (identity, attribute) {
        (Some(_), Some(_)) => Err(CliError::Validation {
            reason: "--identity and --attribute are mutually exclusive".to_string(),
        }),
        (None, None) => Err(CliError::Validation {
            reason: "one of --identity or --attribute is required".to_string(),
        }),
        (Some(value), None) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(CliError::Validation {
                    reason: "--identity must not be empty".to_string(),
                });
            }
            Ok(Grantee {
                kind: GranteeKind::Identity,
                key: "identity".to_string(),
                value: value.to_string(),
            })
        }
        (None, Some(pair)) => {
            let (key, value) = pair.split_once('=').ok_or_else(|| CliError::Validation {
                reason: format!("--attribute must be in key=value format (e.g., groups=infra), got `{pair}`"),
            })?;
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(CliError::Validation {
                    reason: format!("--attribute key and value must not be empty, got `{pair}`"),
                });
            }
            Ok(Grantee {
                kind: GranteeKind::Attribute,
                key: key.trim().to_string(),
                value: value.trim().to_string(),
            })
        }
    }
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

fn cmd_grant_local(db_dir: &Path, capability: GrantCapability, layer: &str, grantee: &Grantee) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    if registry.get_layer(&layer_id).map_err(CliError::Core)?.is_none() {
        return Err(CliError::Validation {
            reason: format!("layer `{layer}` does not exist in the database"),
        });
    }

    let created_by = resolve_operator_identity(None).identity;
    let grant = registry
        .store_layer_grant(
            &layer_id,
            capability,
            grantee.kind,
            &grantee.key,
            &grantee.value,
            &created_by,
        )
        .map_err(CliError::Core)?;

    print_grant_added(&layer_grant_dto_from_core(&grant));
    Ok(())
}

fn cmd_grants_local(db_dir: &Path, layer: &str) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let grants = registry.load_layer_grants(&layer_id).map_err(CliError::Core)?;
    let dtos: Vec<LayerGrantDto> = grants.iter().map(layer_grant_dto_from_core).collect();
    print_grants_list(layer, &dtos);
    Ok(())
}

fn cmd_revoke_local(db_dir: &Path, capability: GrantCapability, layer: &str, grantee: &Grantee) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let removed = registry
        .delete_layer_grant(&layer_id, capability, grantee.kind, &grantee.key, &grantee.value)
        .map_err(CliError::Core)?;
    report_revoke(layer, grantee, removed.map(|g| g.grant_id))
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

async fn cmd_grant_remote(
    transport: &Transport,
    capability: GrantCapability,
    layer: &str,
    grantee: &Grantee,
) -> CliResult<()> {
    let request = AdminGrantAddRequest {
        layer: layer.to_string(),
        capability: capability.to_string(),
        grantee_kind: grantee.kind.to_string(),
        grantee_key: grantee.key.clone(),
        grantee_value: grantee.value.clone(),
    };
    let body = post_json(transport, "/admin/grant/add", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminGrantAddResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin grant-add response: {e}"),
    })?;

    print_grant_added(&response.grant);
    Ok(())
}

async fn cmd_grants_remote(transport: &Transport, layer: &str) -> CliResult<()> {
    let request = AdminGrantListRequest {
        layer: layer.to_string(),
    };
    let body = post_json(transport, "/admin/grant/list", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminGrantListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin grant-list response: {e}"),
    })?;

    print_grants_list(layer, &response.grants);
    Ok(())
}

async fn cmd_revoke_remote(
    transport: &Transport,
    capability: GrantCapability,
    layer: &str,
    grantee: &Grantee,
) -> CliResult<()> {
    let request = AdminGrantRevokeRequest {
        layer: layer.to_string(),
        capability: capability.to_string(),
        grantee_kind: grantee.kind.to_string(),
        grantee_key: grantee.key.clone(),
        grantee_value: grantee.value.clone(),
    };
    let body = post_json(transport, "/admin/grant/revoke", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminGrantRevokeResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin grant-revoke response: {e}"),
    })?;

    report_revoke(layer, grantee, if response.revoked { response.grant_id } else { None })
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

fn layer_grant_dto_from_core(grant: &elastane_core::LayerGrant) -> LayerGrantDto {
    LayerGrantDto {
        grant_id: grant.grant_id.clone(),
        layer_id: grant.layer_id.as_str().to_owned(),
        capability: grant.capability.to_string(),
        grantee_kind: grant.grantee_kind.to_string(),
        grantee_key: grant.grantee_key.clone(),
        grantee_value: grant.grantee_value.clone(),
        created_at: grant.created_at,
        created_by: grant.created_by.clone(),
    }
}

fn print_grant_added(grant: &LayerGrantDto) {
    eprintln!("Grant added on layer `{}`:", grant.layer_id);
    eprintln!("  grant id:   {}", grant.grant_id);
    eprintln!("  capability: {}", grant.capability);
    eprintln!("  grantee:    {}={}", grant.grantee_key, grant.grantee_value);
    eprintln!("  kind:       {}", grant.grantee_kind);
}

fn print_grants_list(layer: &str, grants: &[LayerGrantDto]) {
    if grants.is_empty() {
        println!("No grants on layer `{layer}`.");
        return;
    }
    println!(
        "{:<38} {:<9} {:<10} {:<20} GRANTEE",
        "GRANT ID", "CAPABILITY", "KIND", "CREATED BY"
    );
    for grant in grants {
        println!(
            "{:<38} {:<9} {:<10} {:<20} {}={}",
            grant.grant_id,
            grant.capability,
            grant.grantee_kind,
            grant.created_by,
            grant.grantee_key,
            grant.grantee_value
        );
    }
}

// "miss" path exits the process to preserve the CLI exit-code contract, matching
// `report_delete`; it is intentionally not exercised by unit tests.
fn report_revoke(layer: &str, grantee: &Grantee, grant_id: Option<String>) -> CliResult<()> {
    match grant_id {
        Some(id) => {
            eprintln!(
                "Revoked grant `{id}` ({}={}) on layer `{layer}`.",
                grantee.key, grantee.value
            );
            Ok(())
        }
        None => {
            eprintln!(
                "No grant matching {}={} found on layer `{layer}`.",
                grantee.key, grantee.value
            );
            std::process::exit(1);
        }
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

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_grant_grants_revoke_roundtrip() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tier = first_tier(dir.path());
        // Seed the target layer before the server takes the exclusive lock.
        seed_layer(dir.path(), "infra-policy", &tier);

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let grantee = resolve_grantee(None, Some("groups=infra")).unwrap();
        cmd_grant_remote(&transport, GrantCapability::Write, "infra-policy", &grantee)
            .await
            .unwrap();

        // List reflects the grant.
        let body = post_json(
            &transport,
            "/admin/grant/list",
            &AdminGrantListRequest {
                layer: "infra-policy".to_string(),
            },
            None,
        )
        .await
        .unwrap();
        let listed: AdminGrantListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed.grants.len(), 1);
        assert_eq!(listed.grants[0].grantee_value, "infra");

        // Print path runs without error.
        cmd_grants_remote(&transport, "infra-policy").await.unwrap();

        // Revoke empties the list.
        cmd_revoke_remote(&transport, GrantCapability::Write, "infra-policy", &grantee)
            .await
            .unwrap();
        let body = post_json(
            &transport,
            "/admin/grant/list",
            &AdminGrantListRequest {
                layer: "infra-policy".to_string(),
            },
            None,
        )
        .await
        .unwrap();
        let after: AdminGrantListResponse = serde_json::from_slice(&body).unwrap();
        assert!(after.grants.is_empty());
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

    #[test]
    fn resolve_grantee_identity() {
        let g = resolve_grantee(Some("alice@corp.com"), None).unwrap();
        assert_eq!(g.kind, GranteeKind::Identity);
        assert_eq!(g.key, "identity");
        assert_eq!(g.value, "alice@corp.com");
    }

    #[test]
    fn resolve_grantee_attribute() {
        let g = resolve_grantee(None, Some("groups=infra")).unwrap();
        assert_eq!(g.kind, GranteeKind::Attribute);
        assert_eq!(g.key, "groups");
        assert_eq!(g.value, "infra");
    }

    #[test]
    fn resolve_grantee_rejects_both() {
        let err = resolve_grantee(Some("alice"), Some("groups=infra")).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("mutually exclusive"));
    }

    #[test]
    fn resolve_grantee_rejects_neither() {
        let err = resolve_grantee(None, None).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("required"));
    }

    #[test]
    fn resolve_grantee_rejects_attribute_without_equals() {
        let err = resolve_grantee(None, Some("groups")).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("key=value"));
    }

    /// Registers a layer so grant commands have a real target to attach to.
    fn seed_layer(dir: &Path, layer_id: &str, tier: &str) {
        let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        manager
            .create_layer(
                &LayerId::new(layer_id).unwrap(),
                layer_id,
                &TierName::new(tier).unwrap(),
                None,
                &std::collections::BTreeMap::new(),
            )
            .unwrap();
    }

    #[test]
    fn local_grant_grants_revoke_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tier = first_tier(dir.path());
        seed_layer(dir.path(), "infra-policy", &tier);

        let grantee = resolve_grantee(None, Some("groups=infra")).unwrap();
        cmd_grant_local(dir.path(), GrantCapability::Write, "infra-policy", &grantee).unwrap();

        // The grant is persisted and idempotent.
        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let layer_id = LayerId::new("infra-policy").unwrap();
        let grants = registry.load_layer_grants(&layer_id).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].grantee_value, "infra");
        drop(manager);

        // grants/list path runs without error.
        cmd_grants_local(dir.path(), "infra-policy").unwrap();

        // Revoke removes it.
        cmd_revoke_local(dir.path(), GrantCapability::Write, "infra-policy", &grantee).unwrap();
        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        assert!(registry.load_layer_grants(&layer_id).unwrap().is_empty());
    }

    #[test]
    fn capability_flag_accepts_page_publish_and_names_it_when_refusing() {
        assert_eq!(parse_capability("page_publish").unwrap(), GrantCapability::PagePublish);
        let CliError::Validation { reason } = parse_capability("owner").unwrap_err() else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("page_publish"), "{reason}");
    }

    #[test]
    fn local_page_publish_grant_roundtrip_leaves_a_write_grant_alone() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tier = first_tier(dir.path());
        seed_layer(dir.path(), "infra-policy", &tier);

        let grantee = resolve_grantee(Some("alice@corp.com"), None).unwrap();
        cmd_grant_local(dir.path(), GrantCapability::Write, "infra-policy", &grantee).unwrap();
        cmd_grant_local(dir.path(), GrantCapability::PagePublish, "infra-policy", &grantee).unwrap();

        let layer_id = LayerId::new("infra-policy").unwrap();
        let capabilities = |dir: &Path| {
            let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
            let manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
            let mut found: Vec<String> = manager
                .registry()
                .unwrap()
                .load_layer_grants(&layer_id)
                .unwrap()
                .iter()
                .map(|g| g.capability.to_string())
                .collect();
            found.sort();
            found
        };
        assert_eq!(capabilities(dir.path()), vec!["page_publish", "write"]);

        cmd_revoke_local(dir.path(), GrantCapability::PagePublish, "infra-policy", &grantee).unwrap();
        assert_eq!(capabilities(dir.path()), vec!["write"]);
    }

    #[test]
    fn local_grant_rejects_unknown_layer() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let grantee = resolve_grantee(Some("alice@corp.com"), None).unwrap();
        let err = cmd_grant_local(dir.path(), GrantCapability::Write, "does-not-exist", &grantee).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error, got {err:?}");
        };
        assert!(reason.contains("does not exist"));
    }
}

// ---------------------------------------------------------------------------
// Re-export for token_cmd tests, matching identity_cmd.rs layout.
// ---------------------------------------------------------------------------

// (No public test_support exports needed — server-side admin policy tests
// already live in serve.rs.)
