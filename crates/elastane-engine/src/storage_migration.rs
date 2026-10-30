//! Cold, verified, idempotent conversion of a slug from Grafeo's WAL-directory
//! storage format (`.db` directories) to the single-file format (`.grafeo`).
//!
//! WAL-directory databases have no file manager, which makes Grafeo's native
//! backup/restore primitives unreachable. Converting every database in a slug
//! to single-file format unblocks them. The conversion is data-preserving
//! (graph contents, canonical IDs, embeddings, and the embedding-config lock
//! are untouched) but format-breaking and one-way: a `.db` directory and a
//! `.grafeo` file are mutually unreadable.
//!
//! # Strategy: copy-then-swap, registry renamed last
//!
//! 1. Convert every layer + the timeline to `.grafeo`, keeping the `.db`
//!    originals (so any failure before the commit is a cheap "abort, nothing
//!    changed").
//! 2. Stage a rewritten registry under a probe-invisible temp name: copy the
//!    live `_registry.db` into memory, rewrite its per-layer filenames from
//!    `<md5>.db` to `<md5>.grafeo`, and save it as a single file. The live
//!    `_registry.db` is never mutated, so its container shape and its stored
//!    filenames never disagree.
//! 3. Verify the staged registry opens and every database it references is on
//!    disk, then commit by renaming it into place (`_registry.grafeo`) and
//!    removing `_registry.db/`.
//! 4. Sweep the leftover `.db` directories.
//!
//! The commit deliberately passes through the **both-present** state
//! (`_registry.grafeo` + `_registry.db/`) and never the **neither-present**
//! state: a crash between the rename and the directory removal is a resumable
//! interrupted migration, not an apparently-uninitialised slug. A re-run is
//! idempotent — both-present finishes the cleanup; a stale staged temp is
//! discarded and re-staged.

use elastane_core::Database as GrafeoDB;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use elastane_core::LayerRegistry;

use crate::DatabaseManager;
use crate::database_manager::{LEGACY_REGISTRY_FILENAME, LEGACY_TIMELINE_FILENAME, REGISTRY_FILENAME};
use crate::error::{Error, Result};

/// Probe-invisible name for the staged single-file registry. Ends in `.grafeo`
/// so `GrafeoDB::save` writes a complete single file, but is distinct from
/// `_registry.grafeo` so the structural format probe never mistakes it for the
/// live registry.
const STAGED_REGISTRY_FILENAME: &str = ".migrate-registry.grafeo";

/// The on-disk storage format of a slug, determined by probing the registry
/// container — the one database present in every slug and itself migrated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlugStorage {
    /// `_registry.grafeo` present, no `_registry.db/` — fully single-file.
    SingleFile,
    /// `_registry.db/` present, no `_registry.grafeo` — legacy WAL-directory.
    WalDirectory,
    /// Both present — an interrupted migration (or corruption). Resumable.
    Interrupted,
    /// Neither present — no initialised database.
    Uninitialized,
}

/// What `migrate_to_single_file` actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// A WAL-directory slug was converted end-to-end.
    Migrated,
    /// An interrupted migration (both-present) was finished: `_registry.db/`
    /// removed and leftover `.db` directories swept.
    Resumed,
    /// The slug was already single-file; nothing to do.
    AlreadySingleFile,
}

/// The result of a migration attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    pub outcome: MigrationOutcome,
    /// Number of per-layer and timeline databases converted to single-file
    /// (zero for a resume or an already-migrated slug).
    pub databases_converted: usize,
}

/// Probes a slug's on-disk storage format from its registry container shape.
///
/// Adds no marker file: the probed artifact (the registry's container) is the
/// authoritative one, so there is no second source of truth that can drift.
pub fn probe_slug_storage(base_dir: &Path) -> SlugStorage {
    let single = base_dir.join(REGISTRY_FILENAME).exists();
    let wal = base_dir.join(LEGACY_REGISTRY_FILENAME).exists();
    match (single, wal) {
        (true, true) => SlugStorage::Interrupted,
        (true, false) => SlugStorage::SingleFile,
        (false, true) => SlugStorage::WalDirectory,
        (false, false) => SlugStorage::Uninitialized,
    }
}

/// Migrates the slug at `base_dir` from WAL-directory to single-file format.
///
/// Acquires the project advisory lock for the whole operation, refusing loudly
/// if a server already holds it. Idempotent: safe to re-run after an
/// interruption. See the module docs for the copy-then-swap sequence.
pub fn migrate_to_single_file(base_dir: &Path) -> Result<MigrationReport> {
    // Hold the same advisory lock every other write path uses, for the whole
    // migration. Refuses loudly (LockHeld) if a server is attached.
    let (base_dir, _lock) = DatabaseManager::acquire_lock(base_dir)?;

    // Re-probe under the lock: this is the authoritative read.
    match probe_slug_storage(&base_dir) {
        SlugStorage::SingleFile => Ok(MigrationReport {
            outcome: MigrationOutcome::AlreadySingleFile,
            databases_converted: 0,
        }),
        SlugStorage::Uninitialized => Err(Error::NothingToMigrate {
            path: base_dir.display().to_string(),
        }),
        SlugStorage::Interrupted => {
            finish_commit(&base_dir)?;
            Ok(MigrationReport {
                outcome: MigrationOutcome::Resumed,
                databases_converted: 0,
            })
        }
        SlugStorage::WalDirectory => convert_slug(&base_dir),
    }
}

/// Full WAL-directory → single-file conversion. Caller holds the lock and has
/// confirmed the slug is in WAL-directory state.
fn convert_slug(base_dir: &Path) -> Result<MigrationReport> {
    free_space_preflight(base_dir)?;

    // Discard any staged temp left by a prior crashed run before re-staging.
    remove_file_if_exists(&base_dir.join(STAGED_REGISTRY_FILENAME))?;
    remove_dir_if_exists(&staged_wal_sidecar(base_dir))?;

    // Read the live registry's layer list to learn which `.db` databases exist.
    let registry_db_path = base_dir.join(LEGACY_REGISTRY_FILENAME);
    let source_registry_db = open_db(&registry_db_path)?;
    let layers = LayerRegistry::from_db(Arc::new(source_registry_db.to_memory().map_err(|e| {
        Error::StorageConversionFailed {
            path: registry_db_path.display().to_string(),
            reason: e.to_string(),
        }
    })?))
    .list_layers()?;

    // 1. Convert each layer database, keeping the `.db` originals.
    let mut converted = 0;
    for reg in &layers {
        convert_db(base_dir, &reg.filename)?;
        converted += 1;
    }

    // The timeline is created lazily, so it may not exist in every slug.
    if base_dir.join(LEGACY_TIMELINE_FILENAME).exists() {
        convert_db(base_dir, LEGACY_TIMELINE_FILENAME)?;
        converted += 1;
    }

    // 2. Stage the rewritten registry off to the side. Copy the live registry
    //    into memory so the mutation never touches `_registry.db` on disk, then
    //    save the mutated copy as a complete single file.
    let staged_path = base_dir.join(STAGED_REGISTRY_FILENAME);
    let staged_mem = source_registry_db
        .to_memory()
        .map_err(|e| Error::StorageConversionFailed {
            path: registry_db_path.display().to_string(),
            reason: e.to_string(),
        })?;
    let staged_registry = LayerRegistry::from_db(Arc::new(staged_mem));
    staged_registry.rewrite_layer_filenames_to_single_file()?;
    staged_registry
        .db()
        .save(&staged_path)
        .map_err(|e| Error::StorageConversionFailed {
            path: staged_path.display().to_string(),
            reason: e.to_string(),
        })?;
    drop(staged_registry);
    drop(source_registry_db);

    // 3. Verify the staged registry opens and references only present files.
    verify_staged_registry(base_dir, &staged_path)?;

    // 4. Commit: rename the staged registry into place (passing through the
    //    guarded both-present state), then remove the old `_registry.db/` and
    //    sweep the leftover `.db` directories.
    rename(&staged_path, &base_dir.join(REGISTRY_FILENAME))?;
    finish_commit(base_dir)?;

    Ok(MigrationReport {
        outcome: MigrationOutcome::Migrated,
        databases_converted: converted,
    })
}

/// Finishes a committed (or resumed) migration: removes `_registry.db/` and
/// sweeps every remaining `.db` directory. Idempotent — already-absent paths
/// are not an error.
fn finish_commit(base_dir: &Path) -> Result<()> {
    remove_dir_if_exists(&base_dir.join(LEGACY_REGISTRY_FILENAME))?;
    sweep_wal_directories(base_dir)
}

/// Converts a single `<stem>.db` database to `<stem>.grafeo`, keeping the
/// original, and verifies the result re-opens.
fn convert_db(base_dir: &Path, legacy_filename: &str) -> Result<()> {
    let Some(stem) = legacy_filename.strip_suffix(".db") else {
        // Already single-file (e.g. a re-run after a partial conversion); the
        // converted file must still be present.
        let single = base_dir.join(legacy_filename);
        if single.exists() {
            return Ok(());
        }
        return Err(Error::StorageConversionFailed {
            path: single.display().to_string(),
            reason: "expected a `.db` database to convert but found neither it nor its `.grafeo` form".to_owned(),
        });
    };
    let src_path = base_dir.join(legacy_filename);
    let dst_path = base_dir.join(format!("{stem}.grafeo"));

    // Clean any stale destination from a prior crashed run so `save` writes a
    // fresh, self-contained file.
    remove_file_if_exists(&dst_path)?;
    remove_dir_if_exists(&with_wal_suffix(&dst_path))?;

    let src = open_db(&src_path)?;
    src.save(&dst_path).map_err(|e| Error::StorageConversionFailed {
        path: dst_path.display().to_string(),
        reason: e.to_string(),
    })?;
    drop(src);

    // Verify the converted file opens read-only (single-file format, no WAL
    // replay) before we rely on it.
    elastane_core::open_database_read_only(&dst_path).map_err(|e| Error::StorageConversionFailed {
        path: dst_path.display().to_string(),
        reason: format!("converted file failed to re-open: {e}"),
    })?;
    Ok(())
}

/// Opens the staged single-file registry and confirms every layer it lists now
/// names a `.grafeo` database that exists on disk. Aborts the migration (before
/// any rename) if not.
fn verify_staged_registry(base_dir: &Path, staged_path: &Path) -> Result<()> {
    let db = elastane_core::open_database_read_only(staged_path).map_err(|e| Error::StagedRegistryInvalid {
        reason: format!("staged registry failed to open: {e}"),
    })?;
    let registry = LayerRegistry::from_db(Arc::new(db));
    for reg in registry.list_layers()? {
        if !reg.filename.ends_with(".grafeo") {
            return Err(Error::StagedRegistryInvalid {
                reason: format!(
                    "layer `{}` still names a non-single-file database `{}`",
                    reg.layer_id.as_str(),
                    reg.filename
                ),
            });
        }
        if !base_dir.join(&reg.filename).exists() {
            return Err(Error::StagedRegistryInvalid {
                reason: format!(
                    "layer `{}` references `{}`, which is not on disk",
                    reg.layer_id.as_str(),
                    reg.filename
                ),
            });
        }
    }
    Ok(())
}

/// Removes every remaining `*.db` directory under `base_dir` (converted layers
/// and the timeline). `_registry.db/` is removed separately by the commit.
fn sweep_wal_directories(base_dir: &Path) -> Result<()> {
    let entries = fs::read_dir(base_dir).map_err(|e| Error::MigrationIoFailed {
        path: base_dir.display().to_string(),
        reason: e.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::MigrationIoFailed {
            path: base_dir.display().to_string(),
            reason: e.to_string(),
        })?;
        let path = entry.path();
        let is_db_dir = path.is_dir()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".db"));
        if is_db_dir {
            remove_dir_if_exists(&path)?;
        }
    }
    Ok(())
}

/// Pre-flight free-space check. Copy-then-swap keeps the `.db` originals while
/// it writes the `.grafeo` copies, so the conversion needs room for roughly one
/// more full copy of the slug (a peak footprint of ~2x). Refuses loudly if that
/// headroom is not available.
fn free_space_preflight(base_dir: &Path) -> Result<()> {
    let slug_size = dir_size(base_dir)?;
    let available = fs2::available_space(base_dir).map_err(|e| Error::MigrationIoFailed {
        path: base_dir.display().to_string(),
        reason: format!("failed to check free space: {e}"),
    })?;
    if available < slug_size {
        return Err(Error::InsufficientFreeSpace {
            path: base_dir.display().to_string(),
            slug_size,
            available,
            needed: slug_size,
        });
    }
    Ok(())
}

/// Recursively sums the byte size of every regular file under `dir`.
fn dir_size(dir: &Path) -> Result<u64> {
    let mut total = 0;
    let entries = fs::read_dir(dir).map_err(|e| Error::MigrationIoFailed {
        path: dir.display().to_string(),
        reason: e.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::MigrationIoFailed {
            path: dir.display().to_string(),
            reason: e.to_string(),
        })?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|e| Error::MigrationIoFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        if meta.is_dir() {
            total += dir_size(&path)?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

/// Opens a legacy source read-only.
///
/// A read-write open of a WAL-directory database would migrate it in place, which replaces the
/// directory with a file and moves the original aside. A read-only open reads it where it is and
/// changes nothing, so a failed conversion leaves the source as it was.
fn open_db(path: &Path) -> Result<GrafeoDB> {
    elastane_core::open_database_read_only(path).map_err(|e| Error::DatabaseOpenFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to).map_err(|e| Error::MigrationIoFailed {
        path: to.display().to_string(),
        reason: format!("failed to rename `{}`: {e}", from.display()),
    })
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).map_err(|e| Error::MigrationIoFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|e| Error::MigrationIoFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

/// `<path>` → `<path>.wal` (the single-file format's runtime WAL sidecar dir).
fn with_wal_suffix(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".wal");
    PathBuf::from(s)
}

fn staged_wal_sidecar(base_dir: &Path) -> PathBuf {
    with_wal_suffix(&base_dir.join(STAGED_REGISTRY_FILENAME))
}
