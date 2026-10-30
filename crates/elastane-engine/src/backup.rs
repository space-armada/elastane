//! Server-managed Grafeo backup chains: hot full and incremental snapshots
//! plus cold point-in-time restore.
//!
//! Single-file `.grafeo` databases each have a file manager, which unlocks
//! Grafeo's native per-database backup API (`backup_full`,
//! `backup_incremental`, `restore_to_epoch`). This module drives that API
//! across every database in a slug — the registry, the timeline, and one per
//! layer — and reconciles the per-database epoch counters into a single
//! consistent restore point.
//!
//! # Why a chain manifest
//!
//! Grafeo's `EpochId` is per-`GrafeoDB`: the registry, the timeline, and each
//! layer advance their epochs independently, so no single Grafeo epoch
//! describes the whole slug. Each backup *round* therefore records the
//! end-epoch every database reached, keyed by a monotonic round number, in an
//! elastane-level [`ChainManifest`] (`elastane-chain.toml`). "Restore to round
//! N" maps to a coherent per-database epoch vector; restoring each database to
//! its round-N epoch reconstructs a slug consistent as of that round.
//!
//! # On-disk layout
//!
//! ```text
//! <backup-root>/
//!   elastane-chain.toml        # round -> per-db epoch map (this module)
//!   _registry/                 # Grafeo's own chain dir for the registry db
//!     backup_full_0000.grafeo
//!     backup_incr_0001.wal
//!     backup_manifest.json     # Grafeo's per-db manifest
//!   _timeline/  ...
//!   <md5>/      ...            # one per layer; dir name = db filename stem
//! ```
//!
//! The directory name for each database is its `.grafeo` filename stem
//! (`_registry`, `_timeline`, or the layer's md5), and a restored database
//! lands back at exactly that `<stem>.grafeo` name — so no registry rewrite is
//! needed on restore.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use elastane_core::Database as GrafeoDB;
use grafeo_common::types::EpochId;
use serde::{Deserialize, Serialize};

use crate::DatabaseManager;
use crate::error::{Error, Result};

/// Filename of the elastane-level chain manifest within a backup root.
pub const CHAIN_MANIFEST_FILENAME: &str = "elastane-chain.toml";

/// Current chain-manifest schema version. Bumped only on incompatible changes.
pub const CHAIN_FORMAT_VERSION: u32 = 1;

/// Temp name for the chain manifest during an atomic rewrite.
const CHAIN_MANIFEST_PARTIAL: &str = ".elastane-chain.toml.partial";

/// The advisory-lock filename, preserved across a restore swap.
const LOCK_FILENAME: &str = ".lock";

/// Whether a round captured a full snapshot of every database or only the
/// incremental WAL since the previous round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoundKind {
    /// Every database was snapshotted in full.
    Full,
    /// Only WAL since the previous round was captured (per database).
    Incremental,
}

/// One backup round across every database in the slug.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainRound {
    /// Monotonic round number (1-based).
    pub round: u64,
    /// Whether this round was full or incremental.
    pub kind: RoundKind,
    /// Round creation time, seconds since the Unix epoch.
    pub created_at_unix: i64,
    /// Elastane version that produced the round (informational).
    pub elastane_version: String,
    /// Per-database end epoch reached at this round, keyed by db name
    /// (`_registry`, `_timeline`, `<md5>`). Every database in the slug appears,
    /// including any skipped this round (carried-forward epoch), so the round
    /// describes a complete, consistent restore point.
    pub epochs: BTreeMap<String, u64>,
}

/// The elastane-level manifest tracking a slug's backup chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainManifest {
    /// Schema version (see [`CHAIN_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Slug the chain was taken from (the data-directory name).
    pub source_slug: String,
    /// Rounds in order, oldest first.
    pub rounds: Vec<ChainRound>,
}

impl ChainManifest {
    fn new(source_slug: String) -> Self {
        Self {
            format_version: CHAIN_FORMAT_VERSION,
            source_slug,
            rounds: Vec::new(),
        }
    }

    /// The most recent round, if any.
    #[must_use]
    pub fn latest_round(&self) -> Option<&ChainRound> {
        self.rounds.last()
    }

    /// The round with the given number, if present.
    #[must_use]
    pub fn round(&self, round: u64) -> Option<&ChainRound> {
        self.rounds.iter().find(|r| r.round == round)
    }

    fn next_round_number(&self) -> u64 {
        self.rounds.iter().map(|r| r.round).max().map_or(1, |m| m + 1)
    }
}

/// Per-database result of one backup round.
#[derive(Debug, Clone)]
pub struct DbBackupOutcome {
    /// Database name (`_registry`, `_timeline`, `<md5>`).
    pub db_name: String,
    /// What was actually written for this database this round (a database
    /// created after the last full round is bootstrapped with a `Full` segment
    /// even inside an incremental round).
    pub kind: RoundKind,
    /// Start epoch of the captured segment.
    pub start_epoch: u64,
    /// End epoch reached.
    pub end_epoch: u64,
    /// Bytes written for this database's segment (0 when skipped).
    pub size_bytes: u64,
    /// True when an incremental round found no new WAL for this database.
    pub skipped: bool,
}

/// The result of one backup round across the whole slug.
#[derive(Debug, Clone)]
pub struct BackupRoundReport {
    /// Round number assigned to this round.
    pub round: u64,
    /// Whether the round was requested as full or incremental.
    pub kind: RoundKind,
    /// Round creation time, seconds since the Unix epoch.
    pub created_at_unix: i64,
    /// Per-database outcomes.
    pub databases: Vec<DbBackupOutcome>,
}

/// The result of a cold restore from a backup chain.
#[derive(Debug, Clone)]
pub struct ChainRestoreReport {
    /// Round the slug was restored to.
    pub round: u64,
    /// Number of databases reconstructed.
    pub databases_restored: usize,
}

/// Reads the chain manifest from `backup_root`, or `None` if no chain exists.
pub fn read_chain_manifest(backup_root: &Path) -> Result<Option<ChainManifest>> {
    let path = backup_root.join(CHAIN_MANIFEST_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).map_err(|e| Error::BackupIoFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let manifest = toml::from_str(&text).map_err(|e| Error::BackupChainCorrupt {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    Ok(Some(manifest))
}

/// Atomically writes the chain manifest under `backup_root` (temp + rename).
fn write_chain_manifest(backup_root: &Path, manifest: &ChainManifest) -> Result<()> {
    create_dir_all(backup_root)?;
    let text = toml::to_string_pretty(manifest).map_err(|e| Error::BackupIoFailed {
        path: backup_root.join(CHAIN_MANIFEST_FILENAME).display().to_string(),
        reason: format!("failed to serialize chain manifest: {e}"),
    })?;
    let tmp = backup_root.join(CHAIN_MANIFEST_PARTIAL);
    fs::write(&tmp, text).map_err(|e| Error::BackupIoFailed {
        path: tmp.display().to_string(),
        reason: e.to_string(),
    })?;
    fs::rename(&tmp, backup_root.join(CHAIN_MANIFEST_FILENAME)).map_err(|e| Error::BackupIoFailed {
        path: backup_root.join(CHAIN_MANIFEST_FILENAME).display().to_string(),
        reason: format!("failed to finalize chain manifest: {e}"),
    })
}

/// Runs one backup round across `dbs`, appends it to the chain manifest, and
/// returns a per-database report.
///
/// `dbs` pairs each database's chain name with an open handle. Full rounds call
/// `backup_full` on every database; incremental rounds call `backup_incremental`
/// and treat "no new WAL records" as a skip (carrying the prior round's epoch
/// forward) and a missing per-db base (a layer created after the last full) as
/// a bootstrap full for that database.
pub(crate) fn run_round(
    backup_root: &Path,
    source_slug: &str,
    kind: RoundKind,
    dbs: &[(String, &GrafeoDB)],
) -> Result<BackupRoundReport> {
    create_dir_all(backup_root)?;

    let mut manifest = read_chain_manifest(backup_root)?.unwrap_or_else(|| ChainManifest::new(source_slug.to_owned()));
    let previous = manifest.latest_round().cloned();
    if kind == RoundKind::Incremental && previous.is_none() {
        return Err(Error::NoBackupChain {
            path: backup_root.display().to_string(),
        });
    }

    let round = manifest.next_round_number();
    let created_at_unix = now_unix();
    let mut outcomes = Vec::with_capacity(dbs.len());
    let mut epochs = BTreeMap::new();

    for (name, db) in dbs {
        let dir = backup_root.join(name);
        create_dir_all(&dir)?;
        let outcome = match kind {
            RoundKind::Full => full_one(name, db, &dir)?,
            RoundKind::Incremental => incremental_one(name, db, &dir, previous.as_ref())?,
        };
        epochs.insert(name.clone(), outcome.end_epoch);
        outcomes.push(outcome);
    }

    manifest.rounds.push(ChainRound {
        round,
        kind,
        created_at_unix,
        elastane_version: env!("CARGO_PKG_VERSION").to_owned(),
        epochs,
    });
    write_chain_manifest(backup_root, &manifest)?;

    Ok(BackupRoundReport {
        round,
        kind,
        created_at_unix,
        databases: outcomes,
    })
}

fn full_one(name: &str, db: &GrafeoDB, dir: &Path) -> Result<DbBackupOutcome> {
    db.ensure_writable().map_err(elastane_core::Error::from)?;
    let seg = db.backup_full(dir).map_err(|e| {
        db.observe_error(&e);
        Error::BackupFailed {
            db: name.to_owned(),
            reason: e.to_string(),
        }
    })?;
    Ok(DbBackupOutcome {
        db_name: name.to_owned(),
        kind: RoundKind::Full,
        start_epoch: seg.start_epoch.0,
        end_epoch: seg.end_epoch.0,
        size_bytes: seg.size_bytes,
        skipped: false,
    })
}

fn incremental_one(name: &str, db: &GrafeoDB, dir: &Path, previous: Option<&ChainRound>) -> Result<DbBackupOutcome> {
    db.ensure_writable().map_err(elastane_core::Error::from)?;
    let result = db.backup_incremental(dir);
    if let Err(error) = &result {
        db.observe_error(error);
    }
    match result {
        Ok(seg) => Ok(DbBackupOutcome {
            db_name: name.to_owned(),
            kind: RoundKind::Incremental,
            start_epoch: seg.start_epoch.0,
            end_epoch: seg.end_epoch.0,
            size_bytes: seg.size_bytes,
            skipped: false,
        }),
        Err(e) if is_no_new_records(&e) => {
            // Nothing changed for this database: carry its prior epoch forward so
            // the round still describes a complete, consistent restore point.
            let carried = previous
                .and_then(|r| r.epochs.get(name).copied())
                .ok_or_else(|| Error::BackupFailed {
                    db: name.to_owned(),
                    reason: "incremental skipped but no prior epoch is recorded for this database".to_owned(),
                })?;
            Ok(DbBackupOutcome {
                db_name: name.to_owned(),
                kind: RoundKind::Incremental,
                start_epoch: carried,
                end_epoch: carried,
                size_bytes: 0,
                skipped: true,
            })
        }
        Err(e) if needs_full_base(&e) => {
            // A database created after the last full round has no base in its
            // chain dir; bootstrap one so the round is complete.
            full_one(name, db, dir)
        }
        Err(e) => Err(Error::BackupFailed {
            db: name.to_owned(),
            reason: e.to_string(),
        }),
    }
}

/// Cold-restores a slug from its backup chain to a consistent round.
///
/// Acquires the slug's advisory lock (refusing loudly if a server holds it),
/// reads the chain manifest, and restores each database to the per-database
/// epoch recorded for `round` (the latest round when `round` is `None`). Each
/// database is reconstructed into a sibling staging directory and verified to
/// open before the verified set is swapped into the slug; an existing non-empty
/// slug is refused unless `force` is set.
pub fn restore_chain_to_round(
    backup_root: &Path,
    round: Option<u64>,
    slug_dir: &Path,
    force: bool,
) -> Result<ChainRestoreReport> {
    // Refuses with `LockHeld` if a server is attached to the target slug.
    let (slug_dir, _lock) = DatabaseManager::acquire_lock(slug_dir)?;

    let manifest = read_chain_manifest(backup_root)?.ok_or_else(|| Error::NoBackupChain {
        path: backup_root.display().to_string(),
    })?;
    let target = match round {
        Some(n) => manifest.round(n).ok_or_else(|| Error::BackupRoundNotFound {
            round: n,
            path: backup_root.display().to_string(),
        })?,
        None => manifest.latest_round().ok_or_else(|| Error::NoBackupChain {
            path: backup_root.display().to_string(),
        })?,
    };

    if !force && slug_has_data(&slug_dir)? {
        return Err(Error::RestoreTargetNotEmpty {
            path: slug_dir.display().to_string(),
        });
    }

    let staging = sibling_staging(&slug_dir);
    remove_dir_if_exists(&staging)?;
    create_dir_all(&staging)?;

    for (db_name, epoch) in &target.epochs {
        let chain_dir = backup_root.join(db_name);
        let out = staging.join(format!("{db_name}.grafeo"));
        grafeo::GrafeoDB::restore_to_epoch(&chain_dir, EpochId(*epoch), &out).map_err(|e| Error::RestoreFailed {
            db: db_name.clone(),
            reason: e.to_string(),
        })?;
        // Open read-write so the trimmed WAL replays, proving the reconstructed
        // database is usable, not merely a valid container.
        let db = elastane_core::open_database(&out).map_err(|e| Error::RestoreFailed {
            db: db_name.clone(),
            reason: format!("restored database failed to open: {e}"),
        })?;
        drop(db);
    }

    finalize_into_slug(&slug_dir, &staging)?;

    Ok(ChainRestoreReport {
        round: target.round,
        databases_restored: target.epochs.len(),
    })
}

/// Maps a database's `.grafeo` filename to its chain directory name (the stem).
pub(crate) fn db_name_from_filename(filename: &str) -> String {
    filename.strip_suffix(".grafeo").unwrap_or(filename).to_owned()
}

/// `Error::Internal("no new WAL records since last backup")`.
fn is_no_new_records(err: &grafeo::Error) -> bool {
    err.to_string().contains("no new WAL records")
}

/// True when an incremental cannot proceed and a fresh full base is the right
/// fallback: either the per-database chain has no full yet (a layer created
/// after the last full round) or the live backup cursor is gone. The cursor
/// lives in the database's WAL sidecar, which Grafeo removes when the database
/// closes — so a *cold* incremental (a fresh process that reopened the slug)
/// always lands here and degrades to a full snapshot for that database. A
/// *hot* incremental against a continuously-open server keeps the cursor and
/// takes a true incremental.
fn needs_full_base(err: &grafeo::Error) -> bool {
    let msg = err.to_string();
    msg.contains("no backup manifest found") || msg.contains("no full backup") || msg.contains("no backup cursor")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// True when `slug_dir` holds any entry other than the advisory lock.
fn slug_has_data(slug_dir: &Path) -> Result<bool> {
    let entries = fs::read_dir(slug_dir).map_err(|e| Error::BackupIoFailed {
        path: slug_dir.display().to_string(),
        reason: e.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::BackupIoFailed {
            path: slug_dir.display().to_string(),
            reason: e.to_string(),
        })?;
        if entry.file_name() != LOCK_FILENAME {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Clears `slug_dir` (preserving the advisory lock), then moves every staged
/// entry into it and removes the staging directory.
fn finalize_into_slug(slug_dir: &Path, staging: &Path) -> Result<()> {
    let entries = fs::read_dir(slug_dir).map_err(|e| Error::BackupIoFailed {
        path: slug_dir.display().to_string(),
        reason: e.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::BackupIoFailed {
            path: slug_dir.display().to_string(),
            reason: e.to_string(),
        })?;
        if entry.file_name() == LOCK_FILENAME {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            remove_dir_if_exists(&path)?;
        } else {
            remove_file_if_exists(&path)?;
        }
    }

    let staged = fs::read_dir(staging).map_err(|e| Error::BackupIoFailed {
        path: staging.display().to_string(),
        reason: e.to_string(),
    })?;
    for entry in staged {
        let entry = entry.map_err(|e| Error::BackupIoFailed {
            path: staging.display().to_string(),
            reason: e.to_string(),
        })?;
        let from = entry.path();
        let to = slug_dir.join(entry.file_name());
        fs::rename(&from, &to).map_err(|e| Error::BackupIoFailed {
            path: to.display().to_string(),
            reason: format!("failed to move restored `{}`: {e}", from.display()),
        })?;
    }

    remove_dir_if_exists(staging)
}

/// `<slug_dir>` → sibling `<slug_dir>.restore-partial`.
fn sibling_staging(slug_dir: &Path) -> PathBuf {
    let mut s = slug_dir.as_os_str().to_owned();
    s.push(".restore-partial");
    PathBuf::from(s)
}

fn create_dir_all(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|e| Error::BackupIoFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).map_err(|e| Error::BackupIoFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|e| Error::BackupIoFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use elastane_core::{LayerId, TierHierarchy, TierName};
    use grafeo::Value;
    use tempfile::tempdir;

    use super::*;

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![TierName::new("shared").unwrap(), TierName::new("user").unwrap()]).unwrap()
    }

    fn insert_thing(db: &GrafeoDB, name: &str) {
        let mut params = HashMap::new();
        params.insert("n".to_owned(), Value::String(name.into()));
        db.session()
            .execute_with_params("INSERT (:Thing {name: $n})", params)
            .unwrap();
    }

    fn thing_names(db: &GrafeoDB) -> Vec<String> {
        let result = db.session().execute("MATCH (n:Thing) RETURN n.name").unwrap();
        let mut names: Vec<String> = result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn full_then_incremental_then_restore_round_trips_contents() {
        let source = tempdir().unwrap();
        let backup_root = tempdir().unwrap();
        let id = LayerId::new("notes").unwrap();

        {
            let mut mgr = DatabaseManager::open_with_registry(source.path(), hierarchy()).unwrap();
            let db = mgr
                .create_layer(&id, "notes", &TierName::new("user").unwrap(), None, &BTreeMap::new())
                .unwrap();
            insert_thing(&db, "one");

            let full = mgr.backup_full(backup_root.path()).unwrap();
            assert_eq!(full.round, 1);
            assert_eq!(full.kind, RoundKind::Full);
            assert!(full.databases.iter().all(|d| !d.skipped), "a full round skips nothing");

            insert_thing(&db, "two");
            let incr = mgr.backup_incremental(backup_root.path()).unwrap();
            assert_eq!(incr.round, 2);
            assert_eq!(incr.kind, RoundKind::Incremental);
        }

        let manifest = read_chain_manifest(backup_root.path()).unwrap().unwrap();
        assert_eq!(manifest.rounds.len(), 2);
        assert_eq!(manifest.latest_round().unwrap().round, 2);

        // Restore the latest round into a fresh slug and confirm both writes
        // (the full's `one` and the incremental's `two`) are present.
        let target = tempdir().unwrap();
        let report = restore_chain_to_round(backup_root.path(), None, target.path(), false).unwrap();
        assert_eq!(report.round, 2);

        let mgr = DatabaseManager::open_existing(target.path()).unwrap();
        let db = mgr.get_layer(&id).expect("restored layer should be open");
        assert_eq!(thing_names(&db), vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn incremental_without_a_full_is_refused() {
        let source = tempdir().unwrap();
        let backup_root = tempdir().unwrap();
        let id = LayerId::new("notes").unwrap();

        let mut mgr = DatabaseManager::open_with_registry(source.path(), hierarchy()).unwrap();
        mgr.create_layer(&id, "notes", &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();

        let err = mgr.backup_incremental(backup_root.path()).unwrap_err();
        assert!(matches!(err, Error::NoBackupChain { .. }), "got: {err}");
    }

    #[test]
    fn restore_refuses_non_empty_target_without_force() {
        let source = tempdir().unwrap();
        let backup_root = tempdir().unwrap();
        let id = LayerId::new("notes").unwrap();
        {
            let mut mgr = DatabaseManager::open_with_registry(source.path(), hierarchy()).unwrap();
            let db = mgr
                .create_layer(&id, "notes", &TierName::new("user").unwrap(), None, &BTreeMap::new())
                .unwrap();
            insert_thing(&db, "one");
            mgr.backup_full(backup_root.path()).unwrap();
        }

        // The source slug is already populated; restoring over it without force
        // is refused.
        let err = restore_chain_to_round(backup_root.path(), None, source.path(), false).unwrap_err();
        assert!(matches!(err, Error::RestoreTargetNotEmpty { .. }), "got: {err}");
    }
}
