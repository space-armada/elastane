use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use elastane_core::LayerId;
use elastane_engine::{SyncConflictStrategy, SyncEndpoint, SyncMode, SyncRequest};

use crate::instance;
use crate::{CliError, CliResult};

const DEFAULT_SYNC_CONFIG_PATH: &str = "~/.config/elastane/sync.toml";

#[derive(Debug, Deserialize)]
struct SyncConfigFile {
    #[serde(default, rename = "sync")]
    rules: Vec<SyncRuleFile>,
}

#[derive(Debug, Deserialize)]
struct SyncRuleFile {
    id: Option<String>,
    from: SyncEndpointFile,
    to: SyncEndpointFile,
    conflict: Option<SyncConflictArgFile>,
    schedule: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SyncEndpointFile {
    instance: String,
    layer: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::enum_variant_names)]
enum SyncConflictArgFile {
    SourceWins,
    TargetWins,
    NewestWins,
}

impl From<SyncConflictArgFile> for SyncConflictStrategy {
    fn from(value: SyncConflictArgFile) -> Self {
        match value {
            SyncConflictArgFile::SourceWins => SyncConflictStrategy::SourceWins,
            SyncConflictArgFile::TargetWins => SyncConflictStrategy::TargetWins,
            SyncConflictArgFile::NewestWins => SyncConflictStrategy::NewestWins,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncRule {
    pub id: String,
    pub source_instance: String,
    pub source_layer: LayerId,
    pub target_instance: String,
    pub target_layer: LayerId,
    pub conflict: SyncConflictStrategy,
    pub schedule: SyncSchedule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncSchedule {
    Hourly,
    Daily,
    Every(Duration),
}

impl SyncSchedule {
    pub(crate) fn interval(self) -> Duration {
        match self {
            SyncSchedule::Hourly => Duration::from_secs(60 * 60),
            SyncSchedule::Daily => Duration::from_secs(60 * 60 * 24),
            SyncSchedule::Every(duration) => duration,
        }
    }
}

impl SyncRule {
    pub(crate) fn sync_request(&self) -> CliResult<SyncRequest> {
        Ok(SyncRequest {
            source: resolve_instance_uri(&self.source_instance)?,
            source_layer: self.source_layer.clone(),
            target: resolve_instance_uri(&self.target_instance)?,
            target_layer: self.target_layer.clone(),
            rule_id: Some(self.id.clone()),
            conflict: self.conflict,
            mode: SyncMode::Incremental,
        })
    }
}

pub(crate) fn default_sync_config_path() -> PathBuf {
    instance::expand_tilde(DEFAULT_SYNC_CONFIG_PATH)
}

pub(crate) fn lock_sync_rule(directory: &Path, rule_id: &str) -> CliResult<fs::File> {
    fs::create_dir_all(directory).map_err(|e| CliError::ConfigRead {
        path: directory.display().to_string(),
        reason: format!("cannot create sync lock directory: {e}"),
    })?;
    let key = format!("{:x}", Sha256::digest(rule_id.as_bytes()));
    let path = directory.join(format!("{key}.lock"));
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| CliError::ConfigRead {
            path: path.display().to_string(),
            reason: format!("cannot open sync rule lock: {e}"),
        })?;
    fs2::FileExt::try_lock_exclusive(&file).map_err(|e| CliError::Validation {
        reason: if e.kind() == std::io::ErrorKind::WouldBlock {
            format!("sync rule `{rule_id}` is already running; wait for that run to finish, then retry")
        } else {
            format!("cannot lock sync rule `{rule_id}` at `{}`: {e}", path.display())
        },
    })?;
    Ok(file)
}

pub(crate) fn load_sync_rules(path: &Path) -> CliResult<Vec<SyncRule>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: SyncConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    if raw.rules.is_empty() {
        return Err(CliError::Validation {
            reason: format!(
                "sync config `{}` must contain at least one [[sync]] rule",
                path.display()
            ),
        });
    }

    let rules: Vec<_> = raw
        .rules
        .into_iter()
        .enumerate()
        .map(|(index, rule)| parse_rule(path, index, rule))
        .collect::<CliResult<_>>()?;
    validate_unique_rule_ids(path, &rules)?;
    Ok(rules)
}

fn parse_rule(path: &Path, index: usize, rule: SyncRuleFile) -> CliResult<SyncRule> {
    let rule_num = index + 1;
    let schedule = rule.schedule.ok_or_else(|| CliError::Validation {
        reason: format!("sync config `{}` rule {} must set `schedule`", path.display(), rule_num),
    })?;

    let source_layer = LayerId::new(&rule.from.layer).map_err(|e| CliError::Validation {
        reason: format!(
            "sync config `{}` rule {} has invalid source layer `{}`: {}",
            path.display(),
            rule_num,
            rule.from.layer,
            e
        ),
    })?;
    let target_layer = LayerId::new(&rule.to.layer).map_err(|e| CliError::Validation {
        reason: format!(
            "sync config `{}` rule {} has invalid target layer `{}`: {}",
            path.display(),
            rule_num,
            rule.to.layer,
            e
        ),
    })?;
    let id = match rule.id {
        Some(id) if id.trim().is_empty() => {
            return Err(CliError::Validation {
                reason: format!("sync config `{}` rule {} has empty `id`", path.display(), rule_num),
            });
        }
        Some(id) => id,
        None => format!("sync-{}", rule_num),
    };

    Ok(SyncRule {
        id,
        source_instance: validate_instance_uri(path, rule_num, &rule.from.instance)?,
        source_layer,
        target_instance: validate_instance_uri(path, rule_num, &rule.to.instance)?,
        target_layer,
        conflict: rule.conflict.unwrap_or(SyncConflictArgFile::SourceWins).into(),
        schedule: parse_schedule(path, rule_num, &schedule)?,
    })
}

fn validate_unique_rule_ids(path: &Path, rules: &[SyncRule]) -> CliResult<()> {
    let mut seen = std::collections::HashSet::new();
    for rule in rules {
        if !seen.insert(rule.id.clone()) {
            return Err(CliError::Validation {
                reason: format!(
                    "sync config `{}` contains duplicate rule id `{}`",
                    path.display(),
                    rule.id
                ),
            });
        }
    }
    Ok(())
}

fn validate_instance_uri(path: &Path, rule_num: usize, value: &str) -> CliResult<String> {
    if value.starts_with("local://") {
        let slug = value.trim_start_matches("local://");
        if slug.is_empty() {
            return Err(CliError::Validation {
                reason: format!(
                    "sync config `{}` rule {} has invalid local instance `{}`",
                    path.display(),
                    rule_num,
                    value
                ),
            });
        }
        return Ok(value.to_string());
    }

    if value.starts_with("http://") || value.starts_with("https://") {
        return Ok(value.to_string());
    }

    Err(CliError::Validation {
        reason: format!(
            "sync config `{}` rule {} uses unsupported instance URI `{}`; use local://..., http://..., or https://...",
            path.display(),
            rule_num,
            value
        ),
    })
}

fn parse_schedule(path: &Path, rule_num: usize, value: &str) -> CliResult<SyncSchedule> {
    match value {
        "hourly" => Ok(SyncSchedule::Hourly),
        "daily" => Ok(SyncSchedule::Daily),
        _ => parse_every_schedule(value).ok_or_else(|| CliError::Validation {
            reason: format!(
                "sync config `{}` rule {} has invalid schedule `{}`; use `hourly`, `daily`, or `every:<n><s|m|h>`",
                path.display(),
                rule_num,
                value
            ),
        }),
    }
}

fn parse_every_schedule(value: &str) -> Option<SyncSchedule> {
    let raw = value.strip_prefix("every:")?;
    let (number, unit) = raw.split_at(raw.len().checked_sub(1)?);
    let quantity: u64 = number.parse().ok()?;
    if quantity == 0 {
        return None;
    }

    let seconds = match unit {
        "s" => quantity,
        "m" => quantity.checked_mul(60)?,
        "h" => quantity.checked_mul(60 * 60)?,
        _ => return None,
    };

    Some(SyncSchedule::Every(Duration::from_secs(seconds)))
}

pub(crate) fn resolve_instance_uri(instance: &str) -> CliResult<SyncEndpoint> {
    if let Some(slug) = instance.strip_prefix("local://") {
        return Ok(SyncEndpoint::Local {
            db_dir: instance::resolve_local_db_dir(slug),
        });
    }

    if instance.starts_with("http://") || instance.starts_with("https://") {
        let credential = crate::credential::resolve_remote_credential(instance);
        let bearer_token = credential.map(|c| match c {
            elastane_core::Credential::BearerToken(t) => t,
        });
        return Ok(SyncEndpoint::Remote {
            base_url: instance.to_string(),
            bearer_token,
        });
    }

    Err(CliError::Validation {
        reason: format!("unsupported instance URI `{instance}`; use local://..., http://..., or https://..."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_locks_exclude_the_same_rule_and_release_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let first = lock_sync_rule(&locks, "../../arbitrary rule").unwrap();
        let error = lock_sync_rule(&locks, "../../arbitrary rule").unwrap_err();
        assert!(error.to_string().contains("already running"));
        let other = lock_sync_rule(&locks, "other-rule").unwrap();
        assert_eq!(fs::read_dir(&locks).unwrap().count(), 2);
        drop(first);
        let _again = lock_sync_rule(&locks, "../../arbitrary rule").unwrap();
        drop(other);
    }

    #[test]
    fn parses_sync_rules_with_default_conflict_and_custom_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.toml");
        fs::write(
            &path,
            r#"
[[sync]]
from = { instance = "local://personal", layer = "language:golang" }
to = { instance = "local://work", layer = "user:ripta" }
schedule = "every:15m"
"#,
        )
        .unwrap();

        let rules = load_sync_rules(&path).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "sync-1");
        assert_eq!(rules[0].source_instance, "local://personal");
        assert_eq!(rules[0].target_instance, "local://work");
        assert_eq!(rules[0].conflict, SyncConflictStrategy::SourceWins);
        assert_eq!(rules[0].schedule.interval(), Duration::from_secs(15 * 60));
    }

    #[test]
    fn rejects_missing_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.toml");
        fs::write(
            &path,
            r#"
[[sync]]
from = { instance = "local://personal", layer = "language:golang" }
to = { instance = "local://work", layer = "user:ripta" }
"#,
        )
        .unwrap();

        let err = load_sync_rules(&path).unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
    }

    #[test]
    fn parses_explicit_sync_rule_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.toml");
        fs::write(
            &path,
            r#"
[[sync]]
id = "personal-to-work"
from = { instance = "local://personal", layer = "language:golang" }
to = { instance = "local://work", layer = "user:ripta" }
schedule = "daily"
"#,
        )
        .unwrap();

        let rules = load_sync_rules(&path).unwrap();
        assert_eq!(rules[0].id, "personal-to-work");
        assert_eq!(
            rules[0].sync_request().unwrap().rule_id,
            Some("personal-to-work".to_string())
        );
    }

    #[test]
    fn rejects_duplicate_sync_rule_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.toml");
        fs::write(
            &path,
            r#"
[[sync]]
id = "dup"
from = { instance = "local://personal", layer = "language:golang" }
to = { instance = "local://work", layer = "user:ripta" }
schedule = "daily"

[[sync]]
id = "dup"
from = { instance = "local://team", layer = "shared:golang" }
to = { instance = "local://work", layer = "shared:ripta" }
schedule = "daily"
"#,
        )
        .unwrap();

        let err = load_sync_rules(&path).unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
    }

    #[test]
    fn resolves_local_instance_uri() {
        let resolved = resolve_instance_uri("local://team-db").unwrap();
        assert!(matches!(resolved, SyncEndpoint::Local { db_dir } if db_dir.ends_with("elastane/dbs/team-db")));
    }

    #[test]
    fn resolves_remote_instance_uri() {
        let resolved = resolve_instance_uri("https://team.example.com").unwrap();
        assert!(matches!(
            resolved,
            SyncEndpoint::Remote { base_url, .. } if base_url == "https://team.example.com"
        ));
    }
}
