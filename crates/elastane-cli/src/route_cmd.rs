//! `elastane route`: manage the ordered branch-to-tier routing rules.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::{RoutePattern, RoutingRule, TierName};
use elastane_protocol::{
    AdminRouteAddRequest, AdminRouteAddResponse, AdminRouteDeleteRequest, AdminRouteDeleteResponse,
    AdminRouteListResponse, RoutingRuleDto,
};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

#[derive(Debug, Subcommand)]
pub(crate) enum RouteAction {
    /// Add a rule that sends ingestion runs on matching branches to a tier.
    ///
    /// Rules are checked in order and the first match wins. Without a match,
    /// a run goes to the principal's own identity layer.
    #[command(group = clap::ArgGroup::new("pattern").required(true).args(["branch", "default_branch", "catch_all"]))]
    Add {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Tier that receives matching runs (must exist in the hierarchy).
        tier: String,

        /// Match one literal branch name. Globs are not supported.
        #[arg(long)]
        branch: Option<String>,

        /// Match the default branch each repo names in its `.elastane.toml`.
        #[arg(long)]
        default_branch: bool,

        /// Match every named branch. Detached and non-git runs never match.
        #[arg(long)]
        catch_all: bool,

        /// Insert at this 1-based position instead of appending.
        #[arg(long)]
        position: Option<usize>,
    },

    /// List the routing rules in evaluation order.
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

    /// Delete the rule at a 1-based position.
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

        /// Position of the rule, as `route list` shows it.
        position: usize,
    },
}

pub(crate) fn run_route(action: RouteAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_route_async(action))
}

async fn run_route_async(action: RouteAction) -> CliResult<()> {
    match action {
        RouteAction::Add {
            db_dir,
            project,
            instance,
            tier,
            branch,
            default_branch,
            catch_all,
            position,
        } => {
            let pattern = pattern_from_flags(branch.as_deref(), default_branch, catch_all)?;
            if let Some(dir) = db_dir {
                return cmd_add_local(&dir, &tier, pattern, position);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_add_local(&db_dir, &tier, pattern, position),
                AdminTarget::Remote(transport) => cmd_add_remote(&transport, &tier, &pattern, position).await,
            }
        }
        RouteAction::List {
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
        RouteAction::Delete {
            db_dir,
            project,
            instance,
            position,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_local(&dir, position);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_local(&db_dir, position),
                AdminTarget::Remote(transport) => cmd_delete_remote(&transport, position).await,
            }
        }
    }
}

/// Builds the pattern from the mutually exclusive flags. Clap already
/// guarantees exactly one is set.
fn pattern_from_flags(branch: Option<&str>, default_branch: bool, catch_all: bool) -> CliResult<RoutePattern> {
    match (branch, default_branch, catch_all) {
        (Some(name), false, false) => RoutePattern::branch(name).map_err(CliError::Core),
        (None, true, false) => Ok(RoutePattern::DefaultBranch),
        (None, false, true) => Ok(RoutePattern::CatchAll),
        _ => Err(CliError::Validation {
            reason: "give exactly one of --branch, --default-branch, or --catch-all".to_string(),
        }),
    }
}

fn cmd_add_local(db_dir: &Path, tier: &str, pattern: RoutePattern, position: Option<usize>) -> CliResult<()> {
    let tier_name = TierName::new(tier).map_err(CliError::Core)?;
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let added = registry
        .add_routing_rule(position, pattern, &tier_name)
        .map_err(CliError::Core)?;

    print_added(&dto_from_rule(&added.rule), &added.warnings);
    Ok(())
}

fn cmd_list_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let rules = registry.list_routing_rules().map_err(CliError::Core)?;
    print_rules(&rules.iter().map(dto_from_rule).collect::<Vec<_>>());
    Ok(())
}

fn cmd_delete_local(db_dir: &Path, position: usize) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let deleted = registry.delete_routing_rule(position).map_err(CliError::Core)?;
    print_deleted(&dto_from_rule(&deleted));
    Ok(())
}

async fn cmd_add_remote(
    transport: &Transport,
    tier: &str,
    pattern: &RoutePattern,
    position: Option<usize>,
) -> CliResult<()> {
    let request = AdminRouteAddRequest {
        kind: pattern.kind().to_string(),
        branch: pattern.branch_name().map(str::to_string),
        target_tier: tier.to_string(),
        position,
    };
    let body = post_json(transport, "/admin/route/add", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminRouteAddResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin route-add response: {e}"),
    })?;

    print_added(&response.rule, &response.warnings);
    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/route/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminRouteListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin route-list response: {e}"),
    })?;

    print_rules(&response.rules);
    Ok(())
}

async fn cmd_delete_remote(transport: &Transport, position: usize) -> CliResult<()> {
    let request = AdminRouteDeleteRequest { position };
    let body = post_json(transport, "/admin/route/delete", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminRouteDeleteResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin route-delete response: {e}"),
    })?;

    print_deleted(&response.deleted);
    Ok(())
}

fn dto_from_rule(rule: &RoutingRule) -> RoutingRuleDto {
    RoutingRuleDto {
        position: rule.position,
        kind: rule.pattern.kind().to_string(),
        branch: rule.pattern.branch_name().map(str::to_string),
        target_tier: rule.target_tier.to_string(),
    }
}

fn describe_pattern(rule: &RoutingRuleDto) -> String {
    match &rule.branch {
        Some(branch) => format!("{} {branch}", rule.kind),
        None => rule.kind.clone(),
    }
}

fn print_added(rule: &RoutingRuleDto, warnings: &[String]) {
    eprintln!(
        "Rule {} added: {} -> tier `{}`.",
        rule.position,
        describe_pattern(rule),
        rule.target_tier
    );
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

fn print_deleted(rule: &RoutingRuleDto) {
    eprintln!(
        "Rule {} deleted: {} -> tier `{}`. Later rules moved up by one.",
        rule.position,
        describe_pattern(rule),
        rule.target_tier
    );
}

fn print_rules(rules: &[RoutingRuleDto]) {
    if rules.is_empty() {
        println!("No routing rules. Every run goes to the principal's identity layer.");
        return;
    }
    println!("{:<4} {:<28} TIER", "#", "MATCH");
    for rule in rules {
        println!(
            "{:<4} {:<28} {}",
            rule.position,
            describe_pattern(rule),
            rule.target_tier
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

    /// The personal template's tiers, without opening the database a test
    /// server may hold locked.
    fn tiers() -> Vec<String> {
        elastane_core::StarterTemplate::from_name("personal")
            .expect("personal template exists")
            .tier_hierarchy()
            .iter()
            .map(|t| t.to_string())
            .collect()
    }

    #[test]
    fn flags_build_one_pattern() {
        assert_eq!(
            pattern_from_flags(Some("main"), false, false).unwrap(),
            RoutePattern::Branch("main".to_string())
        );
        assert_eq!(
            pattern_from_flags(None, true, false).unwrap(),
            RoutePattern::DefaultBranch
        );
        assert_eq!(pattern_from_flags(None, false, true).unwrap(), RoutePattern::CatchAll);
        assert!(pattern_from_flags(None, false, false).is_err());
        assert!(pattern_from_flags(Some("main"), true, false).is_err());
    }

    #[test]
    fn globs_and_invalid_names_are_refused_before_any_write() {
        for bad in ["release/*", "", "HEAD", "a b"] {
            assert!(pattern_from_flags(Some(bad), false, false).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn local_add_list_delete_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let tiers = tiers();
        let top = tiers.first().unwrap();

        cmd_add_local(dir.path(), top, RoutePattern::DefaultBranch, None).unwrap();
        cmd_add_local(dir.path(), top, RoutePattern::Branch("trunk".to_string()), Some(1)).unwrap();
        cmd_list_local(dir.path()).unwrap();

        let manager = open_existing(dir.path()).unwrap();
        let rules = manager.registry().unwrap().list_routing_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].pattern, RoutePattern::Branch("trunk".to_string()));
        assert_eq!(rules[1].pattern, RoutePattern::DefaultBranch);
        drop(manager);

        cmd_delete_local(dir.path(), 1).unwrap();
        let manager = open_existing(dir.path()).unwrap();
        let rules = manager.registry().unwrap().list_routing_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].position, 1);
        assert_eq!(rules[0].pattern, RoutePattern::DefaultBranch);
    }

    #[test]
    fn local_add_rejects_a_tier_outside_the_hierarchy() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let err = cmd_add_local(dir.path(), "nonesuch", RoutePattern::CatchAll, None).unwrap_err();
        assert!(err.to_string().contains("not in the hierarchy"), "{err}");
    }

    #[test]
    fn local_delete_of_a_missing_position_fails_loudly() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let err = cmd_delete_local(dir.path(), 3).unwrap_err();
        assert!(err.to_string().contains("no routing rule at position 3"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_add_list_delete() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let bearer = seed_admin_token_in(dir.path());
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(bearer));
        let tiers = tiers();
        let top = tiers.first().unwrap();

        cmd_add_remote(&transport, top, &RoutePattern::Branch("main".to_string()), None)
            .await
            .unwrap();
        cmd_list_remote(&transport).await.unwrap();

        let body = post_json(&transport, "/admin/route/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        let listed: AdminRouteListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed.rules.len(), 1);
        assert_eq!(listed.rules[0].kind, "branch");
        assert_eq!(listed.rules[0].branch.as_deref(), Some("main"));

        let err = cmd_add_remote(&transport, "nonesuch", &RoutePattern::CatchAll, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("400"), "{err}");

        cmd_delete_remote(&transport, 1).await.unwrap();
        let err = cmd_delete_remote(&transport, 1).await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_add_to_a_shared_tier_returns_the_set_rule_warnings() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let bearer = seed_admin_token_in(dir.path());
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(bearer));
        let tiers = tiers();
        let top = tiers.first().unwrap();

        let request = AdminRouteAddRequest {
            kind: "default-branch".to_string(),
            branch: None,
            target_tier: top.clone(),
            position: None,
        };
        let body = post_json(&transport, "/admin/route/add", &request, None).await.unwrap();
        let response: AdminRouteAddResponse = serde_json::from_slice(&body).unwrap();
        let joined = response.warnings.join("\n");
        assert!(joined.contains("default_branch"), "{joined}");
        assert!(joined.contains("Pre-routing CLIs"), "{joined}");
        assert!(joined.contains("--branch"), "{joined}");
    }
}
