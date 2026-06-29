use std::path::{Path, PathBuf};

use clap::Subcommand;

#[cfg(test)]
use elastane_engine::DatabaseManager;
use elastane_protocol::{
    AdminIdentityDeleteAttributeRequest, AdminIdentityDeleteAttributeResponse, AdminIdentityDeleteMapRequest,
    AdminIdentityDeleteMapResponse, AdminIdentityListResponse, AdminIdentityMapAttributeRequest,
    AdminIdentityMapAttributeResponse, AdminIdentityMapRequest, AdminIdentityMapResponse, AttributeMappingDto,
    IdentityMappingDto,
};

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum IdentityAction {
    /// Map an identity to a layer selector override (e.g., `alice@corp.com user=alice`).
    Map {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// Identity string (e.g., "alice@corp.com").
        identity: String,

        /// Selector in key=value format (e.g., "user=alice").
        selector: String,
    },

    /// Map an auth attribute to a selector key (e.g., `groups team`).
    MapAttribute {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Auth attribute name (e.g., "groups").
        attribute: String,

        /// Selector key to map to (e.g., "team").
        selector_key: String,
    },

    /// List all identity and attribute mappings.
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

    /// Delete an identity-to-selector mapping.
    DeleteMap {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Identity string.
        identity: String,

        /// Selector key to remove.
        selector_key: String,
    },

    /// Delete an attribute-to-selector mapping.
    DeleteAttribute {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Attribute name to remove.
        attribute: String,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_identity(action: IdentityAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_identity_async(action))
}

async fn run_identity_async(action: IdentityAction) -> CliResult<()> {
    match action {
        IdentityAction::Map {
            db_dir,
            project,
            instance,
            identity,
            selector,
        } => {
            let (key, value) = parse_selector(&selector)?;
            if let Some(dir) = db_dir {
                return cmd_map_local(&dir, &identity, key, value);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_map_local(&db_dir, &identity, key, value),
                AdminTarget::Remote(transport) => cmd_map_remote(&transport, &identity, key, value).await,
            }
        }
        IdentityAction::MapAttribute {
            db_dir,
            project,
            instance,
            attribute,
            selector_key,
        } => {
            if let Some(dir) = db_dir {
                return cmd_map_attribute_local(&dir, &attribute, &selector_key);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_map_attribute_local(&db_dir, &attribute, &selector_key),
                AdminTarget::Remote(transport) => cmd_map_attribute_remote(&transport, &attribute, &selector_key).await,
            }
        }
        IdentityAction::List {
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
        IdentityAction::DeleteMap {
            db_dir,
            project,
            instance,
            identity,
            selector_key,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_map_local(&dir, &identity, &selector_key);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_map_local(&db_dir, &identity, &selector_key),
                AdminTarget::Remote(transport) => cmd_delete_map_remote(&transport, &identity, &selector_key).await,
            }
        }
        IdentityAction::DeleteAttribute {
            db_dir,
            project,
            instance,
            attribute,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_attribute_local(&dir, &attribute);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_attribute_local(&db_dir, &attribute),
                AdminTarget::Remote(transport) => cmd_delete_attribute_remote(&transport, &attribute).await,
            }
        }
    }
}

fn parse_selector(selector: &str) -> CliResult<(&str, &str)> {
    let (key, value) = selector.split_once('=').ok_or_else(|| CliError::Validation {
        reason: "selector must be in key=value format (e.g., user=alice)".to_string(),
    })?;
    if key.is_empty() || value.is_empty() {
        return Err(CliError::Validation {
            reason: "selector key and value must not be empty".to_string(),
        });
    }
    Ok((key, value))
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_map_local(db_dir: &Path, identity: &str, selector_key: &str, selector_value: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    registry
        .store_identity_mapping(identity, selector_key, selector_value)
        .map_err(CliError::Core)?;
    eprintln!("Mapped identity `{identity}` → {selector_key}={selector_value}");
    Ok(())
}

fn cmd_map_attribute_local(db_dir: &Path, attribute: &str, selector_key: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    registry
        .store_attribute_mapping(attribute, selector_key)
        .map_err(CliError::Core)?;
    eprintln!("Mapped attribute `{attribute}` → selector `{selector_key}`");
    Ok(())
}

fn cmd_list_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let id_mappings: Vec<IdentityMappingDto> = registry
        .list_all_identity_mappings()
        .map_err(CliError::Core)?
        .into_iter()
        .map(|m| IdentityMappingDto {
            identity: m.identity,
            selector_key: m.selector_key,
            selector_value: m.selector_value,
        })
        .collect();
    let attr_mappings: Vec<AttributeMappingDto> = registry
        .list_attribute_mappings()
        .map_err(CliError::Core)?
        .into_iter()
        .map(|m| AttributeMappingDto {
            attribute_name: m.attribute_name,
            selector_key: m.selector_key,
        })
        .collect();

    print_identity_listing(&id_mappings, &attr_mappings);
    Ok(())
}

fn cmd_delete_map_local(db_dir: &Path, identity: &str, selector_key: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let deleted = registry
        .delete_identity_mapping(identity, selector_key)
        .map_err(CliError::Core)?;
    report_delete_map(deleted, identity, selector_key)
}

fn cmd_delete_attribute_local(db_dir: &Path, attribute: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let deleted = registry.delete_attribute_mapping(attribute).map_err(CliError::Core)?;
    report_delete_attribute(deleted, attribute)
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_map_remote(
    transport: &Transport,
    identity: &str,
    selector_key: &str,
    selector_value: &str,
) -> CliResult<()> {
    let request = AdminIdentityMapRequest {
        identity: identity.to_string(),
        selector_key: selector_key.to_string(),
        selector_value: selector_value.to_string(),
    };
    let body = post_json(transport, "/admin/identity/map", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdentityMapResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin identity-map response: {e}"),
    })?;

    eprintln!(
        "Mapped identity `{}` → {}={}",
        response.identity, response.selector_key, response.selector_value
    );
    Ok(())
}

async fn cmd_map_attribute_remote(transport: &Transport, attribute: &str, selector_key: &str) -> CliResult<()> {
    let request = AdminIdentityMapAttributeRequest {
        attribute_name: attribute.to_string(),
        selector_key: selector_key.to_string(),
    };
    let body = post_json(transport, "/admin/identity/map-attribute", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdentityMapAttributeResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin identity-map-attribute response: {e}"),
    })?;

    eprintln!(
        "Mapped attribute `{}` → selector `{}`",
        response.attribute_name, response.selector_key
    );
    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/identity/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdentityListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin identity-list response: {e}"),
    })?;

    print_identity_listing(&response.identity_mappings, &response.attribute_mappings);
    Ok(())
}

async fn cmd_delete_map_remote(transport: &Transport, identity: &str, selector_key: &str) -> CliResult<()> {
    let request = AdminIdentityDeleteMapRequest {
        identity: identity.to_string(),
        selector_key: selector_key.to_string(),
    };
    let body = post_json(transport, "/admin/identity/delete-map", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdentityDeleteMapResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin identity-delete-map response: {e}"),
    })?;

    report_delete_map(response.deleted, identity, selector_key)
}

async fn cmd_delete_attribute_remote(transport: &Transport, attribute: &str) -> CliResult<()> {
    let request = AdminIdentityDeleteAttributeRequest {
        attribute_name: attribute.to_string(),
    };
    let body = post_json(transport, "/admin/identity/delete-attribute", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdentityDeleteAttributeResponse =
        serde_json::from_slice(&body).map_err(|e| CliError::Server {
            reason: format!("failed to parse admin identity-delete-attribute response: {e}"),
        })?;

    report_delete_attribute(response.deleted, attribute)
}

// ---------------------------------------------------------------------------
// Shared rendering helpers
// ---------------------------------------------------------------------------

fn print_identity_listing(id_mappings: &[IdentityMappingDto], attr_mappings: &[AttributeMappingDto]) {
    if id_mappings.is_empty() && attr_mappings.is_empty() {
        println!("No identity or attribute mappings configured.");
        return;
    }

    if !id_mappings.is_empty() {
        println!("Identity mappings:");
        for m in id_mappings {
            println!("  {} → {}={}", m.identity, m.selector_key, m.selector_value);
        }
    }

    if !attr_mappings.is_empty() {
        if !id_mappings.is_empty() {
            println!();
        }
        println!("Attribute mappings:");
        for m in attr_mappings {
            println!("  {} → {}", m.attribute_name, m.selector_key);
        }
    }
}

// "miss" paths exit the process to preserve the long-standing CLI exit-code
// contract; they are intentionally not exercised by unit tests.
fn report_delete_map(deleted: bool, identity: &str, selector_key: &str) -> CliResult<()> {
    if deleted {
        eprintln!("Deleted mapping for identity `{identity}`, selector `{selector_key}`.");
        Ok(())
    } else {
        eprintln!("No mapping found for identity `{identity}`, selector `{selector_key}`.");
        std::process::exit(1);
    }
}

fn report_delete_attribute(deleted: bool, attribute: &str) -> CliResult<()> {
    if deleted {
        eprintln!("Deleted attribute mapping for `{attribute}`.");
        Ok(())
    } else {
        eprintln!("No attribute mapping found for `{attribute}`.");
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

    async fn fetch_listing(transport: &Transport) -> AdminIdentityListResponse {
        let body = post_json(transport, "/admin/identity/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn local_map_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_map_local(dir.path(), "alice@x", "user", "alice").unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let mappings = registry.list_all_identity_mappings().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].identity, "alice@x");
        assert_eq!(mappings[0].selector_key, "user");
        assert_eq!(mappings[0].selector_value, "alice");
    }

    #[test]
    fn local_map_attribute_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_map_attribute_local(dir.path(), "groups", "team").unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let mappings = registry.list_attribute_mappings().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].attribute_name, "groups");
        assert_eq!(mappings[0].selector_key, "team");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_map_list_delete_map() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        cmd_map_remote(&transport, "alice@x", "user", "alice").await.unwrap();
        cmd_map_remote(&transport, "bob@x", "user", "bob").await.unwrap();

        // Exercise the print path.
        cmd_list_remote(&transport).await.unwrap();

        let listing = fetch_listing(&transport).await;
        assert_eq!(listing.identity_mappings.len(), 2);
        assert!(
            listing
                .identity_mappings
                .iter()
                .any(|m| m.identity == "alice@x" && m.selector_value == "alice")
        );

        cmd_delete_map_remote(&transport, "alice@x", "user").await.unwrap();

        let listing = fetch_listing(&transport).await;
        assert_eq!(listing.identity_mappings.len(), 1);
        assert_eq!(listing.identity_mappings[0].identity, "bob@x");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_map_attribute_list_delete_attribute() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        cmd_map_attribute_remote(&transport, "groups", "team").await.unwrap();
        cmd_map_attribute_remote(&transport, "department", "org").await.unwrap();

        let listing = fetch_listing(&transport).await;
        assert_eq!(listing.attribute_mappings.len(), 2);

        cmd_delete_attribute_remote(&transport, "groups").await.unwrap();

        let listing = fetch_listing(&transport).await;
        assert_eq!(listing.attribute_mappings.len(), 1);
        assert_eq!(listing.attribute_mappings[0].attribute_name, "department");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_map_rejects_bootstrap_token() {
        // Bootstrap is honored only on /admin/token/create when no active
        // tokens exist; identity writes must reject the bootstrap token.
        let _env = EnvOverride::new().set(BOOTSTRAP_TOKEN_ENV, "boot-secret");
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let err = cmd_map_remote(&transport, "alice@x", "user", "alice")
            .await
            .unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when bootstrap token used outside token-create, got: {reason}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_map_fails_without_credential() {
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

        let err = cmd_map_remote(&transport, "alice@x", "user", "alice")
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

    #[test]
    fn parse_selector_rejects_missing_equals() {
        let err = parse_selector("invalid").unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("key=value"));
    }

    #[test]
    fn parse_selector_rejects_empty_value() {
        let err = parse_selector("user=").unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("must not be empty"));
    }
}
