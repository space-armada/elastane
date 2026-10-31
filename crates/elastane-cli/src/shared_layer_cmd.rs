//! `elastane shared-layer`: create, list, and delete layers outside the identity tier.
//!
//! Identity-tier layers are created on a principal's first write. Shared-tier layers come into existence only here,
//! through the admin plane.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::{LayerId, TierName};
use elastane_protocol::{
    AdminSharedLayerCreateRequest, AdminSharedLayerCreateResponse, AdminSharedLayerDeleteRequest,
    AdminSharedLayerDeleteResponse, AdminSharedLayerListResponse, SharedLayerDto,
};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

#[derive(Debug, Subcommand)]
pub(crate) enum SharedLayerAction {
    /// Create a layer in a shared tier. Its ID is derived from the tier and selectors.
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

        /// Tier of the new layer (must not be the identity tier).
        tier: String,

        /// Selector in key=value form. Repeat for several. Omit for a layer that matches every repo.
        #[arg(long = "selector", value_name = "KEY=VALUE")]
        selectors: Vec<String>,

        /// Parent layer ID, in the next more-authoritative tier.
        #[arg(long)]
        parent: Option<String>,

        /// Validate and report without creating anything.
        #[arg(long)]
        dry_run: bool,

        /// Confirm a creation that locks the tier hierarchy (the first layer in the database).
        #[arg(long)]
        confirm: bool,
    },

    /// List the layers outside the identity tier.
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

    /// Delete a shared-tier layer that holds no data.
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

        /// Layer ID, as `shared-layer list` shows it.
        layer: String,

        /// Validate and report without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
}

pub(crate) fn run_shared_layer(action: SharedLayerAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_shared_layer_async(action))
}

async fn run_shared_layer_async(action: SharedLayerAction) -> CliResult<()> {
    match action {
        SharedLayerAction::Create {
            db_dir,
            project,
            instance,
            tier,
            selectors,
            parent,
            dry_run,
            confirm,
        } => {
            let selectors = parse_selectors(&selectors)?;
            if let Some(dir) = db_dir {
                return cmd_create_local(&dir, &tier, &selectors, parent.as_deref(), dry_run, confirm);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => {
                    cmd_create_local(&db_dir, &tier, &selectors, parent.as_deref(), dry_run, confirm)
                }
                AdminTarget::Remote(transport) => {
                    cmd_create_remote(&transport, &tier, &selectors, parent.as_deref(), dry_run, confirm).await
                }
            }
        }
        SharedLayerAction::List {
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
        SharedLayerAction::Delete {
            db_dir,
            project,
            instance,
            layer,
            dry_run,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_local(&dir, &layer, dry_run);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_local(&db_dir, &layer, dry_run),
                AdminTarget::Remote(transport) => cmd_delete_remote(&transport, &layer, dry_run).await,
            }
        }
    }
}

/// Parses repeated `key=value` flags. A repeated key is an error: layer
/// selectors are single-valued.
fn parse_selectors(pairs: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut selectors = BTreeMap::new();
    for pair in pairs {
        let (key, value) = pair.split_once('=').ok_or_else(|| CliError::Validation {
            reason: format!("selector must be in key=value form, got `{pair}`"),
        })?;
        if key.trim().is_empty() || value.trim().is_empty() {
            return Err(CliError::Validation {
                reason: format!("selector key and value must not be empty, got `{pair}`"),
            });
        }
        if selectors.insert(key.to_string(), value.to_string()).is_some() {
            return Err(CliError::Validation {
                reason: format!("selector key `{key}` given twice. Layer selectors are single-valued"),
            });
        }
    }
    Ok(selectors)
}

fn cmd_create_local(
    db_dir: &Path,
    tier: &str,
    selectors: &BTreeMap<String, String>,
    parent: Option<&str>,
    dry_run: bool,
    confirm: bool,
) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;
    let parent = parent.map(LayerId::new).transpose().map_err(CliError::Core)?;
    let mut manager = open_existing(db_dir)?;

    let plan = if dry_run {
        manager.plan_shared_layer(&tier_name, selectors, parent.as_ref())?
    } else {
        manager
            .create_shared_layer(&tier_name, selectors, parent.as_ref(), confirm)?
            .0
    };

    print_created(&AdminSharedLayerCreateResponse {
        layer_id: plan.layer_id.to_string(),
        tier: plan.tier.to_string(),
        parent: plan.parent_layer_id.map(|p| p.to_string()),
        selectors: plan.selectors,
        dry_run,
        fires_tier_lock: plan.fires_tier_lock,
        warnings: plan.warnings,
    });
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
    let layers = registry
        .list_layers()
        .map_err(CliError::Core)?
        .into_iter()
        .filter(|layer| layer.tier != *hierarchy.identity_tier())
        .map(|layer| SharedLayerDto {
            layer_id: layer.layer_id.to_string(),
            tier: layer.tier.to_string(),
            parent: layer.parent_layer_id.map(|p| p.to_string()),
            selectors: layer.selectors,
        })
        .collect();
    let reserved_collisions = registry.reserved_namespace_collisions().map_err(CliError::Core)?;
    print_list(&AdminSharedLayerListResponse {
        layers,
        reserved_collisions,
    });
    Ok(())
}

fn cmd_delete_local(db_dir: &Path, layer: &str, dry_run: bool) -> CliResult<()> {
    let layer_id = LayerId::new(layer).map_err(CliError::Core)?;
    let mut manager = open_existing(db_dir)?;
    let removal = if dry_run {
        manager.plan_shared_layer_removal(&layer_id)?
    } else {
        manager.remove_shared_layer(&layer_id)?
    };
    print_deleted(&AdminSharedLayerDeleteResponse {
        layer_id: removal.registration.layer_id.to_string(),
        tier: removal.registration.tier.to_string(),
        dry_run,
        warnings: removal.warnings,
    });
    Ok(())
}

async fn cmd_create_remote(
    transport: &Transport,
    tier: &str,
    selectors: &BTreeMap<String, String>,
    parent: Option<&str>,
    dry_run: bool,
    confirm: bool,
) -> CliResult<()> {
    let request = AdminSharedLayerCreateRequest {
        tier: tier.to_string(),
        selectors: selectors.clone(),
        parent: parent.map(str::to_string),
        dry_run,
        confirm,
    };
    let body = post_json(transport, "/admin/shared-layer/create", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminSharedLayerCreateResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin shared-layer-create response: {e}"),
    })?;
    print_created(&response);
    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/shared-layer/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminSharedLayerListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin shared-layer-list response: {e}"),
    })?;
    print_list(&response);
    Ok(())
}

async fn cmd_delete_remote(transport: &Transport, layer: &str, dry_run: bool) -> CliResult<()> {
    let request = AdminSharedLayerDeleteRequest {
        layer: layer.to_string(),
        dry_run,
    };
    let body = post_json(transport, "/admin/shared-layer/delete", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminSharedLayerDeleteResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin shared-layer-delete response: {e}"),
    })?;
    print_deleted(&response);
    Ok(())
}

fn selectors_text(selectors: &BTreeMap<String, String>) -> String {
    if selectors.is_empty() {
        return "{}".to_string();
    }
    selectors
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn print_created(response: &AdminSharedLayerCreateResponse) {
    let verb = if response.dry_run { "Would create" } else { "Created" };
    eprintln!("{verb} layer `{}` in tier `{}`.", response.layer_id, response.tier);
    eprintln!("  selectors: {}", selectors_text(&response.selectors));
    if let Some(parent) = &response.parent {
        eprintln!("  parent:    {parent}");
    }
    if response.fires_tier_lock {
        eprintln!(
            "  this is the first layer in the database, so it locks the tier hierarchy{}",
            if response.dry_run {
                ". A real create needs --confirm."
            } else {
                "."
            }
        );
    }
    for warning in &response.warnings {
        eprintln!("warning: {warning}");
    }
}

fn print_deleted(response: &AdminSharedLayerDeleteResponse) {
    let verb = if response.dry_run { "Would delete" } else { "Deleted" };
    eprintln!("{verb} layer `{}` in tier `{}`.", response.layer_id, response.tier);
    for warning in &response.warnings {
        eprintln!("warning: {warning}");
    }
}

fn print_list(response: &AdminSharedLayerListResponse) {
    if !response.reserved_collisions.is_empty() {
        eprintln!(
            "warning: identities already use the reserved `@shared/` ID prefix. `shared-layer create` refuses until \
             each is resolved:"
        );
        for collision in &response.reserved_collisions {
            eprintln!("  - {collision}");
        }
    }
    if response.layers.is_empty() {
        println!("No layers outside the identity tier.");
        return;
    }
    println!("{:<12} {:<40} SELECTORS", "TIER", "LAYER");
    for layer in &response.layers {
        println!(
            "{:<12} {:<40} {}",
            layer.tier,
            layer.layer_id,
            selectors_text(&layer.selectors)
        );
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

    fn seed_admin_token_in(dir: &Path) -> String {
        let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
        let manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        let registry = manager.registry().expect("registry");
        let raw = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw);
        registry
            .store_token(&hash, "admin-test", "admin@test", PrincipalType::Admin)
            .unwrap();
        raw
    }

    /// The personal template's tiers, most authoritative first.
    fn tiers() -> Vec<String> {
        elastane_core::StarterTemplate::from_name("personal")
            .expect("personal template exists")
            .tier_hierarchy()
            .iter()
            .map(|t| t.to_string())
            .collect()
    }

    fn sel(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn selectors_parse_and_reject_bad_input() {
        let parsed = parse_selectors(&["project=web".to_string(), "team=core".to_string()]).unwrap();
        assert_eq!(parsed, sel(&[("project", "web"), ("team", "core")]));
        assert!(parse_selectors(&["project".to_string()]).is_err());
        assert!(parse_selectors(&["=web".to_string()]).is_err());
        assert!(parse_selectors(&["project=".to_string()]).is_err());
        let err = parse_selectors(&["project=a".to_string(), "project=b".to_string()]).unwrap_err();
        assert!(err.to_string().contains("single-valued"), "{err}");
    }

    #[test]
    fn local_create_needs_confirmation_for_the_first_layer() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        let selectors = sel(&[("project", "web")]);

        let err = cmd_create_local(dir.path(), top, &selectors, None, false, false).unwrap_err();
        assert!(err.to_string().contains("confirmation required"), "{err}");

        // Dry run reports the lock and creates nothing.
        cmd_create_local(dir.path(), top, &selectors, None, true, false).unwrap();
        let manager = open_existing(dir.path()).unwrap();
        assert!(manager.registry().unwrap().list_layers().unwrap().is_empty());
        drop(manager);

        cmd_create_local(dir.path(), top, &selectors, None, false, true).unwrap();
        let manager = open_existing(dir.path()).unwrap();
        let layers = manager.registry().unwrap().list_layers().unwrap();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].layer_id.as_str(), format!("@shared/{top}/project=web"));
        assert_eq!(layers[0].selectors, selectors);
    }

    #[test]
    fn local_create_refuses_the_identity_tier() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let identity = tiers.last().unwrap();
        let err = cmd_create_local(dir.path(), identity, &sel(&[("project", "web")]), None, false, true).unwrap_err();
        assert!(err.to_string().contains("identity tier"), "{err}");
    }

    #[test]
    fn local_create_refuses_overlap_and_duplicates_even_in_a_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();

        cmd_create_local(dir.path(), top, &sel(&[("project", "api")]), None, false, true).unwrap();

        // `{}` overlaps every layer.
        let err = cmd_create_local(dir.path(), top, &sel(&[]), None, true, false).unwrap_err();
        assert!(err.to_string().contains("overlaps"), "{err}");
        // The same selectors again.
        let err = cmd_create_local(dir.path(), top, &sel(&[("project", "api")]), None, true, false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        // A different value does not overlap.
        cmd_create_local(dir.path(), top, &sel(&[("project", "web")]), None, false, false).unwrap();
    }

    #[test]
    fn local_create_warns_on_user_and_language_keys() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        let manager = open_existing(dir.path()).unwrap();
        let plan = manager
            .plan_shared_layer(
                &TierName::new(top).unwrap(),
                &sel(&[("user", "x"), ("language", "rust")]),
                None,
            )
            .unwrap();
        assert_eq!(plan.warnings.len(), 2);
    }

    #[test]
    fn local_create_refuses_while_an_identity_uses_the_reserved_prefix() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        {
            let manager = open_existing(dir.path()).unwrap();
            let registry = manager.registry().unwrap();
            // Written below the guard, as a database from before the reservation would hold it.
            registry
                .db()
                .session()
                .execute("INSERT (:_IdentityMapEntry {identity: 'alice', selector_key: 'user', selector_value: '@shared/x/', created_at: 1})")
                .unwrap();
        }
        let err = cmd_create_local(dir.path(), top, &sel(&[("project", "web")]), None, false, true).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("reserved") && text.contains("alice"), "{text}");
        cmd_list_local(dir.path()).unwrap();
    }

    #[test]
    fn local_delete_removes_an_empty_layer_and_its_file() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        cmd_create_local(dir.path(), top, &sel(&[("project", "web")]), None, false, true).unwrap();
        let id = format!("@shared/{top}/project=web");

        cmd_delete_local(dir.path(), &id, true).unwrap();
        assert_eq!(
            open_existing(dir.path())
                .unwrap()
                .registry()
                .unwrap()
                .list_layers()
                .unwrap()
                .len(),
            1
        );

        cmd_delete_local(dir.path(), &id, false).unwrap();
        let manager = open_existing(dir.path()).unwrap();
        assert!(manager.registry().unwrap().list_layers().unwrap().is_empty());
        assert!(manager.layer_ids().is_empty());
    }

    #[test]
    fn deleting_a_shared_layer_drops_its_catch_up_records_and_a_recreated_layer_inherits_none() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        let selectors = sel(&[("project", "web")]);
        cmd_create_local(dir.path(), top, &selectors, None, false, true).unwrap();
        let id = LayerId::new(format!("@shared/{top}/project=web")).unwrap();
        {
            let manager = open_existing(dir.path()).unwrap();
            let registry = manager.registry().unwrap();
            registry
                .add_ingest_tip(&id, "github.com/o/r", &"a".repeat(40), &[], &[])
                .unwrap();
            registry
                .store_doc_skip(
                    &id,
                    &[elastane_core::DocSkipRecord {
                        key: "docs".to_string(),
                        relative_path: "a.md".to_string(),
                        entry: elastane_core::DocSkipEntry {
                            hash: "h".to_string(),
                            form: None,
                            coordinate_version: None,
                        },
                    }],
                )
                .unwrap();
        }

        cmd_delete_local(dir.path(), id.as_str(), false).unwrap();
        cmd_create_local(dir.path(), top, &selectors, None, false, true).unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let registry = manager.registry().unwrap();
        assert!(registry.list_ingest_tips(&id, "github.com/o/r").unwrap().is_empty());
        assert!(registry.load_doc_skip(&id, "docs").unwrap().is_empty());
    }

    #[test]
    fn local_delete_refuses_a_layer_that_holds_data() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        cmd_create_local(dir.path(), top, &sel(&[("project", "web")]), None, false, true).unwrap();
        let id = format!("@shared/{top}/project=web");
        {
            let manager = open_existing(dir.path()).unwrap();
            let db = manager.get_layer(&LayerId::new(&id).unwrap()).unwrap();
            db.session().execute("INSERT (:Memory {body: 'x'})").unwrap();
        }
        let err = cmd_delete_local(dir.path(), &id, false).unwrap_err();
        assert!(err.to_string().contains("holds"), "{err}");
    }

    #[test]
    fn local_delete_of_the_last_layer_warns_naming_the_rule() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();
        cmd_create_local(dir.path(), top, &sel(&[("project", "web")]), None, false, true).unwrap();
        let manager = open_existing(dir.path()).unwrap();
        manager
            .registry()
            .unwrap()
            .add_routing_rule(
                None,
                elastane_core::RoutePattern::CatchAll,
                &TierName::new(top).unwrap(),
            )
            .unwrap();
        let removal = manager
            .plan_shared_layer_removal(&LayerId::new(format!("@shared/{top}/project=web")).unwrap())
            .unwrap();
        assert_eq!(removal.warnings.len(), 1);
        assert!(removal.warnings[0].contains("rule 1"), "{:?}", removal.warnings);
    }

    #[test]
    fn local_delete_refuses_identity_tier_layers() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let identity = TierName::new(tiers.last().unwrap()).unwrap();
        {
            let mut manager = open_existing(dir.path()).unwrap();
            let id = LayerId::new("alice").unwrap();
            manager
                .ensure_writable_layer(
                    &id,
                    "alice",
                    &identity,
                    None,
                    &sel(&[(identity.as_str(), "alice")]),
                    true,
                )
                .unwrap();
        }
        let err = cmd_delete_local(dir.path(), "alice", false).unwrap_err();
        assert!(err.to_string().contains("identity tier"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_create_list_delete() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let bearer = seed_admin_token_in(dir.path());
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(bearer));
        let tiers = tiers();
        let top = tiers.first().unwrap();
        let selectors = sel(&[("project", "web")]);

        let err = cmd_create_remote(&transport, top, &selectors, None, false, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("409"), "{err}");

        cmd_create_remote(&transport, top, &selectors, None, true, false)
            .await
            .unwrap();
        cmd_create_remote(&transport, top, &selectors, None, false, true)
            .await
            .unwrap();
        cmd_list_remote(&transport).await.unwrap();

        let body = post_json(&transport, "/admin/shared-layer/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        let listed: AdminSharedLayerListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed.layers.len(), 1);

        let err = cmd_create_remote(&transport, top, &sel(&[]), None, false, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("overlaps"), "{err}");

        let id = format!("@shared/{top}/project=web");
        cmd_delete_remote(&transport, &id, true).await.unwrap();
        cmd_delete_remote(&transport, &id, false).await.unwrap();
        let err = cmd_delete_remote(&transport, &id, false).await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }
}
