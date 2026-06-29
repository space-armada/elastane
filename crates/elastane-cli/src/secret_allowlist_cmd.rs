use std::fs;
use std::io::Read as IoRead;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use elastane_core::{AllowlistRecord, AllowlistScope};
use elastane_protocol::{
    AdminAllowlistAddRequest, AdminAllowlistAddResponse, AdminAllowlistImportRequest, AdminAllowlistImportResponse,
    AdminAllowlistListResponse, AdminAllowlistRemoveRequest, AdminAllowlistRemoveResponse, AllowlistEntryDto,
    AllowlistEntryInputDto,
};
use elastane_secret_scanner::AllowlistPatternKind;

use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq)]
pub(crate) enum ListFormat {
    #[default]
    Table,
    Json,
    Toml,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub(crate) enum PatternKindArg {
    Literal,
    Regex,
}

impl From<PatternKindArg> for AllowlistPatternKind {
    fn from(v: PatternKindArg) -> Self {
        match v {
            PatternKindArg::Literal => AllowlistPatternKind::Literal,
            PatternKindArg::Regex => AllowlistPatternKind::Regex,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum SecretAllowlistAction {
    /// Add an allowlist entry to suppress a confirmed false-positive hit.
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

        /// Scanner rule id this entry suppresses (e.g., `aws-access-token`).
        rule_id: String,

        /// Pattern: literal string (default) or regex when `--kind regex`.
        pattern: String,

        /// How `pattern` is interpreted.
        #[arg(long, value_enum, default_value_t = PatternKindArg::Literal)]
        kind: PatternKindArg,

        /// Scope: `instance`, `layer:<id>`, or `canonical_id:<id>`.
        #[arg(long, default_value = "instance")]
        scope: String,

        /// Required rationale recorded with the entry for later review.
        #[arg(long)]
        reason: String,

        /// Optional expiry time in epoch milliseconds. Omit for permanent.
        #[arg(long)]
        expires_at_ms: Option<i64>,
    },

    /// Remove an allowlist entry by its `entry_id` (UUID minted by `add`).
    Remove {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Entry id to remove.
        entry_id: String,
    },

    /// List allowlist entries.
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

        /// Output format.
        #[arg(long, value_enum, default_value_t = ListFormat::Table)]
        format: ListFormat,
    },

    /// Export every allowlist entry to TOML for sharing or backup. Output
    /// is informational; re-import to apply.
    Export {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Path to write the TOML to. Use `-` or omit for stdout.
        #[arg(long)]
        file: Option<PathBuf>,
    },

    /// Import allowlist entries from a TOML file produced by `export` or
    /// `list --format toml`.
    Import {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,

        /// Path to read the TOML from. Use `-` for stdin.
        #[arg(long)]
        file: PathBuf,

        /// Wipe existing entries before insert. Without this flag, the
        /// imported entries are appended (fresh `entry_id` per row).
        #[arg(long, default_value_t = false)]
        replace: bool,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_secret_allowlist(action: SecretAllowlistAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_secret_allowlist_async(action))
}

async fn run_secret_allowlist_async(action: SecretAllowlistAction) -> CliResult<()> {
    match action {
        SecretAllowlistAction::Add {
            db_dir,
            project,
            instance,
            rule_id,
            pattern,
            kind,
            scope,
            reason,
            expires_at_ms,
        } => {
            let scope_parsed: AllowlistScope = scope.parse().map_err(CliError::Core)?;
            validate_reason(&reason)?;
            if let Some(dir) = db_dir {
                return cmd_add_local(
                    &dir,
                    &rule_id,
                    &pattern,
                    kind.into(),
                    scope_parsed,
                    &reason,
                    expires_at_ms,
                );
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_add_local(
                    &db_dir,
                    &rule_id,
                    &pattern,
                    kind.into(),
                    scope_parsed,
                    &reason,
                    expires_at_ms,
                ),
                AdminTarget::Remote(transport) => {
                    cmd_add_remote(
                        &transport,
                        &rule_id,
                        &pattern,
                        kind.into(),
                        &scope,
                        &reason,
                        expires_at_ms,
                    )
                    .await
                }
            }
        }
        SecretAllowlistAction::Remove {
            db_dir,
            project,
            instance,
            entry_id,
        } => {
            if let Some(dir) = db_dir {
                return cmd_remove_local(&dir, &entry_id);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_remove_local(&db_dir, &entry_id),
                AdminTarget::Remote(transport) => cmd_remove_remote(&transport, &entry_id).await,
            }
        }
        SecretAllowlistAction::List {
            db_dir,
            project,
            instance,
            format,
        } => {
            if let Some(dir) = db_dir {
                return cmd_list_local(&dir, format);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_list_local(&db_dir, format),
                AdminTarget::Remote(transport) => cmd_list_remote(&transport, format).await,
            }
        }
        SecretAllowlistAction::Export {
            db_dir,
            project,
            instance,
            file,
        } => {
            if let Some(dir) = db_dir {
                return cmd_export_local(&dir, file.as_deref());
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_export_local(&db_dir, file.as_deref()),
                AdminTarget::Remote(transport) => cmd_export_remote(&transport, file.as_deref()).await,
            }
        }
        SecretAllowlistAction::Import {
            db_dir,
            project,
            instance,
            file,
            replace,
        } => {
            let entries = read_import_file(&file)?;
            if let Some(dir) = db_dir {
                return cmd_import_local(&dir, &entries, replace);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_import_local(&db_dir, &entries, replace),
                AdminTarget::Remote(transport) => cmd_import_remote(&transport, entries, replace).await,
            }
        }
    }
}

fn validate_reason(reason: &str) -> CliResult<()> {
    if reason.trim().is_empty() {
        return Err(CliError::Validation {
            reason: "--reason must not be empty (record why the entry exists)".to_string(),
        });
    }
    Ok(())
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_add_local(
    db_dir: &Path,
    rule_id: &str,
    pattern: &str,
    kind: AllowlistPatternKind,
    scope: AllowlistScope,
    reason: &str,
    expires_at_ms: Option<i64>,
) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    let record = AllowlistRecord {
        entry_id: uuid::Uuid::new_v4().to_string(),
        rule_id: rule_id.to_owned(),
        pattern: pattern.to_owned(),
        pattern_kind: kind,
        scope,
        reason: reason.to_owned(),
        created_at_ms: now_epoch_ms(),
        expires_at_ms,
    };

    registry.add_allowlist_entry(&record).map_err(CliError::Core)?;
    print_added(&record);
    Ok(())
}

fn cmd_remove_local(db_dir: &Path, entry_id: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let deleted = registry.remove_allowlist_entry(entry_id).map_err(CliError::Core)?;
    report_remove(deleted, entry_id)
}

fn cmd_list_local(db_dir: &Path, format: ListFormat) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let entries: Vec<AllowlistEntryDto> = registry
        .list_allowlist_entries()
        .map_err(CliError::Core)?
        .iter()
        .map(record_to_dto)
        .collect();
    print_list(&entries, format);
    Ok(())
}

fn cmd_export_local(db_dir: &Path, file: Option<&Path>) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let entries: Vec<AllowlistEntryDto> = registry
        .list_allowlist_entries()
        .map_err(CliError::Core)?
        .iter()
        .map(record_to_dto)
        .collect();
    write_export(&entries, file)
}

fn cmd_import_local(db_dir: &Path, entries: &[AllowlistEntryInputDto], replace: bool) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;

    if replace {
        // Wipe existing entries one-by-one so we keep using the typed
        // `remove_allowlist_entry` API rather than reaching into the registry's
        // session for a bulk DELETE.
        let existing = registry.list_allowlist_entries().map_err(CliError::Core)?;
        for entry in existing {
            registry
                .remove_allowlist_entry(&entry.entry_id)
                .map_err(CliError::Core)?;
        }
    }

    let now = now_epoch_ms();
    for input in entries {
        let record = input_to_record(input, now)?;
        registry.add_allowlist_entry(&record).map_err(CliError::Core)?;
    }
    eprintln!(
        "Imported {} entr{}{}.",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" },
        if replace { " (existing entries replaced)" } else { "" },
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn cmd_add_remote(
    transport: &Transport,
    rule_id: &str,
    pattern: &str,
    kind: AllowlistPatternKind,
    scope: &str,
    reason: &str,
    expires_at_ms: Option<i64>,
) -> CliResult<()> {
    let request = AdminAllowlistAddRequest {
        rule_id: rule_id.to_owned(),
        pattern: pattern.to_owned(),
        pattern_kind: kind.as_str().to_owned(),
        scope: scope.to_owned(),
        reason: reason.to_owned(),
        expires_at_ms,
    };
    let body = post_json(transport, "/admin/allowlist/add", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminAllowlistAddResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin allowlist-add response: {e}"),
    })?;
    print_added_dto(&response.entry);
    Ok(())
}

async fn cmd_remove_remote(transport: &Transport, entry_id: &str) -> CliResult<()> {
    let request = AdminAllowlistRemoveRequest {
        entry_id: entry_id.to_owned(),
    };
    let body = post_json(transport, "/admin/allowlist/remove", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminAllowlistRemoveResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin allowlist-remove response: {e}"),
    })?;
    report_remove(response.deleted, entry_id)
}

async fn cmd_list_remote(transport: &Transport, format: ListFormat) -> CliResult<()> {
    let body = post_json(transport, "/admin/allowlist/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminAllowlistListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin allowlist-list response: {e}"),
    })?;
    print_list(&response.entries, format);
    Ok(())
}

async fn cmd_export_remote(transport: &Transport, file: Option<&Path>) -> CliResult<()> {
    let body = post_json(transport, "/admin/allowlist/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminAllowlistListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin allowlist-list response: {e}"),
    })?;
    write_export(&response.entries, file)
}

async fn cmd_import_remote(
    transport: &Transport,
    entries: Vec<AllowlistEntryInputDto>,
    replace: bool,
) -> CliResult<()> {
    let count = entries.len();
    let request = AdminAllowlistImportRequest { entries, replace };
    let body = post_json(transport, "/admin/allowlist/import", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminAllowlistImportResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin allowlist-import response: {e}"),
    })?;
    eprintln!(
        "Imported {} entr{}{}.",
        response.imported,
        if response.imported == 1 { "y" } else { "ies" },
        if response.replaced {
            " (existing entries replaced)"
        } else {
            ""
        },
    );
    let _ = count;
    Ok(())
}

// ---------------------------------------------------------------------------
// TOML / DTO helpers
// ---------------------------------------------------------------------------

/// On-disk TOML shape for allowlist entries. `entry_id` is informational only
/// — `import` mints fresh UUIDs so the same export can be re-applied across
/// instances without colliding on the registry's primary key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowlistFile {
    #[serde(default)]
    entries: Vec<AllowlistFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowlistFileEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry_id: Option<String>,
    rule_id: String,
    pattern: String,
    pattern_kind: String,
    scope: String,
    reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
}

fn record_to_dto(record: &AllowlistRecord) -> AllowlistEntryDto {
    AllowlistEntryDto {
        entry_id: record.entry_id.clone(),
        rule_id: record.rule_id.clone(),
        pattern: record.pattern.clone(),
        pattern_kind: record.pattern_kind.as_str().to_owned(),
        scope: record.scope.to_string(),
        reason: record.reason.clone(),
        created_at_ms: record.created_at_ms,
        expires_at_ms: record.expires_at_ms,
    }
}

fn dto_to_file_entry(dto: &AllowlistEntryDto) -> AllowlistFileEntry {
    AllowlistFileEntry {
        entry_id: Some(dto.entry_id.clone()),
        rule_id: dto.rule_id.clone(),
        pattern: dto.pattern.clone(),
        pattern_kind: dto.pattern_kind.clone(),
        scope: dto.scope.clone(),
        reason: dto.reason.clone(),
        created_at_ms: Some(dto.created_at_ms),
        expires_at_ms: dto.expires_at_ms,
    }
}

fn render_toml(entries: &[AllowlistEntryDto]) -> String {
    let file = AllowlistFile {
        entries: entries.iter().map(dto_to_file_entry).collect(),
    };
    let body = toml::to_string_pretty(&file).expect("AllowlistFile serializes infallibly");
    format!(
        "# elastane secret-allowlist export — informational, not authoritative.\n\
         # Apply with: elastane secret-allowlist import --file <this-file>\n\
         \n{body}"
    )
}

fn input_to_record(input: &AllowlistEntryInputDto, now_ms: i64) -> CliResult<AllowlistRecord> {
    validate_reason(&input.reason)?;
    let pattern_kind: AllowlistPatternKind = input.pattern_kind.parse().map_err(|_| CliError::Validation {
        reason: format!(
            "unrecognized pattern_kind `{}`; expected one of literal, regex",
            input.pattern_kind
        ),
    })?;
    let scope: AllowlistScope = input.scope.parse().map_err(CliError::Core)?;
    Ok(AllowlistRecord {
        entry_id: uuid::Uuid::new_v4().to_string(),
        rule_id: input.rule_id.clone(),
        pattern: input.pattern.clone(),
        pattern_kind,
        scope,
        reason: input.reason.clone(),
        created_at_ms: now_ms,
        expires_at_ms: input.expires_at_ms,
    })
}

fn read_import_file(path: &Path) -> CliResult<Vec<AllowlistEntryInputDto>> {
    let body = if path == Path::new("-") {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::Validation {
                reason: format!("failed to read stdin: {e}"),
            })?;
        buf
    } else {
        fs::read_to_string(path).map_err(|e| CliError::Validation {
            reason: format!("failed to read import file `{}`: {e}", path.display()),
        })?
    };
    let parsed: AllowlistFile = toml::from_str(&body).map_err(|e| CliError::Validation {
        reason: format!("invalid allowlist TOML: {e}"),
    })?;
    Ok(parsed
        .entries
        .into_iter()
        .map(|fe| AllowlistEntryInputDto {
            rule_id: fe.rule_id,
            pattern: fe.pattern,
            pattern_kind: fe.pattern_kind,
            scope: fe.scope,
            reason: fe.reason,
            expires_at_ms: fe.expires_at_ms,
        })
        .collect())
}

fn write_export(entries: &[AllowlistEntryDto], file: Option<&Path>) -> CliResult<()> {
    let rendered = render_toml(entries);
    match file {
        None => {
            print!("{rendered}");
            Ok(())
        }
        Some(p) if p == Path::new("-") => {
            print!("{rendered}");
            Ok(())
        }
        Some(p) => fs::write(p, rendered.as_bytes()).map_err(|e| CliError::Validation {
            reason: format!("failed to write export file `{}`: {e}", p.display()),
        }),
    }
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn print_added(record: &AllowlistRecord) {
    eprintln!(
        "Added allowlist entry:\n  entry_id:     {}\n  rule_id:      {}\n  pattern_kind: {}\n  scope:        {}",
        record.entry_id,
        record.rule_id,
        record.pattern_kind.as_str(),
        record.scope,
    );
    if let Some(expires) = record.expires_at_ms {
        eprintln!("  expires_at:   {expires} (epoch ms)");
    }
}

fn print_added_dto(dto: &AllowlistEntryDto) {
    eprintln!(
        "Added allowlist entry:\n  entry_id:     {}\n  rule_id:      {}\n  pattern_kind: {}\n  scope:        {}",
        dto.entry_id, dto.rule_id, dto.pattern_kind, dto.scope,
    );
    if let Some(expires) = dto.expires_at_ms {
        eprintln!("  expires_at:   {expires} (epoch ms)");
    }
}

fn print_list(entries: &[AllowlistEntryDto], format: ListFormat) {
    match format {
        ListFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(entries).expect("DTOs serialize infallibly")
        ),
        ListFormat::Toml => print!("{}", render_toml(entries)),
        ListFormat::Table => print_list_table(entries),
    }
}

fn print_list_table(entries: &[AllowlistEntryDto]) {
    if entries.is_empty() {
        println!("No allowlist entries.");
        return;
    }
    println!(
        "{:<38} {:<24} {:<8} {:<24} REASON",
        "ENTRY_ID", "RULE_ID", "KIND", "SCOPE"
    );
    for e in entries {
        println!(
            "{:<38} {:<24} {:<8} {:<24} {}",
            e.entry_id, e.rule_id, e.pattern_kind, e.scope, e.reason
        );
    }
}

// "miss" path exits the process to preserve the long-standing CLI exit-code
// contract; it is intentionally not exercised by unit tests.
fn report_remove(deleted: bool, entry_id: &str) -> CliResult<()> {
    if deleted {
        eprintln!("Removed allowlist entry `{entry_id}`.");
        Ok(())
    } else {
        eprintln!("No allowlist entry found for `{entry_id}`.");
        std::process::exit(1);
    }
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
    fn local_add_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_add_local(
            dir.path(),
            "aws-access-token",
            "AKIAIOSFODNN7EXAMPLE",
            AllowlistPatternKind::Literal,
            AllowlistScope::Instance,
            "documented gitleaks fixture",
            None,
        )
        .unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let entries = registry.list_allowlist_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rule_id, "aws-access-token");
        assert_eq!(entries[0].pattern, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(entries[0].reason, "documented gitleaks fixture");
        assert_eq!(entries[0].pattern_kind, AllowlistPatternKind::Literal);
    }

    #[test]
    fn local_add_rejects_malformed_regex() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let err = cmd_add_local(
            dir.path(),
            "rule",
            "(unclosed",
            AllowlistPatternKind::Regex,
            AllowlistScope::Instance,
            "test",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Core(_)), "expected Core, got {err:?}");

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        assert!(registry.list_allowlist_entries().unwrap().is_empty());
    }

    #[test]
    fn local_remove_returns_false_on_miss() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());
        let manager =
            DatabaseManager::open_with_registry(dir.path(), serve::load_locked_hierarchy(dir.path()).unwrap()).unwrap();
        let registry = manager.registry().unwrap();
        let deleted = registry.remove_allowlist_entry("does-not-exist").unwrap();
        assert!(!deleted);
    }

    #[test]
    fn validate_reason_rejects_blank() {
        let err = validate_reason("   ").unwrap_err();
        match err {
            CliError::Validation { reason } => assert!(reason.contains("--reason")),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[test]
    fn list_toml_round_trips_export_import() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        // Seed two entries.
        cmd_add_local(
            dir.path(),
            "aws-access-token",
            "AKIAIOSFODNN7EXAMPLE",
            AllowlistPatternKind::Literal,
            AllowlistScope::Instance,
            "documented test fixture",
            None,
        )
        .unwrap();
        cmd_add_local(
            dir.path(),
            "github-pat",
            "ghp_[A-Za-z0-9]+EXAMPLE",
            AllowlistPatternKind::Regex,
            AllowlistScope::Instance,
            "doc snippet",
            Some(now_epoch_ms() + 3_600_000),
        )
        .unwrap();

        // Render TOML, parse it back through the import path.
        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let dtos: Vec<AllowlistEntryDto> = registry
            .list_allowlist_entries()
            .unwrap()
            .iter()
            .map(record_to_dto)
            .collect();
        let toml_str = render_toml(&dtos);
        // Comment header is preserved on round-trip.
        assert!(toml_str.contains("informational, not authoritative"));
        // toml::from_str ignores leading comments, so the TOML body itself must parse.
        let parsed: AllowlistFile = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        let inputs: Vec<AllowlistEntryInputDto> = parsed
            .entries
            .into_iter()
            .map(|fe| AllowlistEntryInputDto {
                rule_id: fe.rule_id,
                pattern: fe.pattern,
                pattern_kind: fe.pattern_kind,
                scope: fe.scope,
                reason: fe.reason,
                expires_at_ms: fe.expires_at_ms,
            })
            .collect();

        // Drop the manager handle before re-opening through the registry path.
        drop(manager);

        // Import with replace: entries are wiped and re-added with fresh ids.
        cmd_import_local(dir.path(), &inputs, true).unwrap();
        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let after = registry.list_allowlist_entries().unwrap();
        assert_eq!(after.len(), 2);
        // Fresh ids, but the (rule_id, pattern, pattern_kind_str) tuples match.
        let mut tuples: Vec<(String, String, String)> = after
            .iter()
            .map(|r| (r.rule_id.clone(), r.pattern.clone(), r.pattern_kind.as_str().to_owned()))
            .collect();
        tuples.sort();
        assert_eq!(
            tuples,
            vec![
                (
                    "aws-access-token".to_owned(),
                    "AKIAIOSFODNN7EXAMPLE".to_owned(),
                    "literal".to_owned(),
                ),
                (
                    "github-pat".to_owned(),
                    "ghp_[A-Za-z0-9]+EXAMPLE".to_owned(),
                    "regex".to_owned(),
                ),
            ],
        );
    }

    #[test]
    fn import_without_replace_appends() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_add_local(
            dir.path(),
            "aws-access-token",
            "AKIAIOSFODNN7EXAMPLE",
            AllowlistPatternKind::Literal,
            AllowlistScope::Instance,
            "fixture",
            None,
        )
        .unwrap();

        let extra = vec![AllowlistEntryInputDto {
            rule_id: "github-pat".to_owned(),
            pattern: "ghp_TESTING".to_owned(),
            pattern_kind: "literal".to_owned(),
            scope: "instance".to_owned(),
            reason: "extra".to_owned(),
            expires_at_ms: None,
        }];
        cmd_import_local(dir.path(), &extra, false).unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let entries = registry.list_allowlist_entries().unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_add_list_remove() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        cmd_add_remote(
            &transport,
            "aws-access-token",
            "AKIAIOSFODNN7EXAMPLE",
            AllowlistPatternKind::Literal,
            "instance",
            "documented gitleaks fixture",
            None,
        )
        .await
        .unwrap();

        // Exercise list (table format).
        cmd_list_remote(&transport, ListFormat::Table).await.unwrap();

        // Pull the listing directly to grab the entry_id for remove.
        let body = post_json(&transport, "/admin/allowlist/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        let listing: AdminAllowlistListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(listing.entries.len(), 1);
        let entry_id = listing.entries[0].entry_id.clone();

        cmd_remove_remote(&transport, &entry_id).await.unwrap();

        let body = post_json(&transport, "/admin/allowlist/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        let listing: AdminAllowlistListResponse = serde_json::from_slice(&body).unwrap();
        assert!(listing.entries.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_import_replace_clears_existing() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        // Seed an entry so import --replace has something to wipe.
        cmd_add_remote(
            &transport,
            "old-rule",
            "OLD-PATTERN",
            AllowlistPatternKind::Literal,
            "instance",
            "to be replaced",
            None,
        )
        .await
        .unwrap();

        let new_entries = vec![
            AllowlistEntryInputDto {
                rule_id: "github-pat".to_owned(),
                pattern: "ghp_NEW".to_owned(),
                pattern_kind: "literal".to_owned(),
                scope: "instance".to_owned(),
                reason: "fresh".to_owned(),
                expires_at_ms: None,
            },
            AllowlistEntryInputDto {
                rule_id: "aws-access-token".to_owned(),
                pattern: "AKIA-NEW".to_owned(),
                pattern_kind: "literal".to_owned(),
                scope: "instance".to_owned(),
                reason: "fresh too".to_owned(),
                expires_at_ms: None,
            },
        ];
        cmd_import_remote(&transport, new_entries, true).await.unwrap();

        let body = post_json(&transport, "/admin/allowlist/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        let listing: AdminAllowlistListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(listing.entries.len(), 2);
        assert!(
            !listing.entries.iter().any(|e| e.rule_id == "old-rule"),
            "old-rule should be wiped by --replace"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_add_rejects_bootstrap_token() {
        // Bootstrap is honored only on /admin/token/create when no active
        // tokens exist; allowlist writes must reject the bootstrap token.
        let _env = EnvOverride::new();
        unsafe { std::env::set_var(BOOTSTRAP_TOKEN_ENV, "boot-secret") };
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let err = cmd_add_remote(
            &transport,
            "aws-access-token",
            "AKIA-TEST",
            AllowlistPatternKind::Literal,
            "instance",
            "test",
            None,
        )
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
}
