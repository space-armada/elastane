//! The one place a persistent database is opened.
//!
//! Grafeo arms a spill directory beside every file it opens and may drain the
//! vector store into it. A drained `embedding` column is gone from the file, so
//! search, backup and storage migration would lose it. Every persistent open
//! goes through here so the vector store stays pinned to RAM.

use std::path::{Path, PathBuf};

use crate::Database as GrafeoDB;
use grafeo::Config;
use grafeo_common::storage::{SectionType, TierOverride};

use crate::{Error, Result};

/// The spill directory for the database at `db_path`.
///
/// Matches grafeo's own default (`<parent>/<filename>.spill`). Setting it
/// explicitly keeps the check below and the open looking at the same place.
pub fn spill_dir_for(db_path: &Path) -> PathBuf {
    let name = db_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = db_path.parent().unwrap_or_else(|| Path::new(""));
    parent.join(format!("{name}.spill"))
}

/// Opens a persistent database read-write with the vector store pinned to RAM.
///
/// A sidecar write-ahead log beside the file means the last process did not
/// close cleanly, or that a backup chain still needs the log. Grafeo replays the
/// log on open, then truncates a torn tail and fsyncs the cut. Records an unclean
/// exit left uncommitted therefore stay uncommitted after a second one.
///
/// The caller must hold the project's advisory lock.
///
/// This does not cover an unclean exit while the returned handle is open.
pub fn open_database(db_path: &Path) -> Result<GrafeoDB> {
    let created = !db_path.exists();
    let db = open_with(db_path, Config::persistent(db_path))?;
    if created
        && let Err(error) = std::fs::File::open(db_path.parent().unwrap_or_else(|| Path::new(".")))
            .and_then(|directory| directory.sync_all())
    {
        db.fence(format!("database parent directory sync failed: {error}"));
    }
    Ok(db)
}

/// Opens a persistent database read-only with the vector store pinned to RAM.
pub fn open_database_read_only(db_path: &Path) -> Result<GrafeoDB> {
    open_with(db_path, Config::read_only(db_path))
}

/// Serves a failed layer open read-only without losing acknowledged log contents.
pub fn open_database_or_fenced(db_path: &Path) -> Result<GrafeoDB> {
    match open_database(db_path) {
        Ok(db) => Ok(db),
        Err(error) => {
            let db = open_database_read_only(db_path)?;
            db.fence(format!("read-write open failed: {error}"));
            Ok(db)
        }
    }
}

fn open_with(db_path: &Path, config: Config) -> Result<GrafeoDB> {
    let spill_dir = spill_dir_for(db_path);
    refuse_leftover_spill(db_path, &spill_dir)?;
    let config = config
        .with_section_tier(SectionType::VectorStore, TierOverride::ForceRam)
        .with_spill_path(spill_dir);
    Ok(GrafeoDB::with_config(config)?)
}

/// Refuses when the spill directory holds `vectors_*.bin` files.
///
/// Grafeo restores them inside its open, before the pin applies. Per-query
/// spill directories are not vector spills and do not count.
fn refuse_leftover_spill(db_path: &Path, spill_dir: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(spill_dir) else {
        return Ok(());
    };
    let count = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("vectors_") && name.ends_with(".bin") && entry.path().is_file()
        })
        .count();
    if count == 0 {
        return Ok(());
    }
    Err(Error::VectorSpillLeftover {
        db_path: db_path.display().to_string(),
        spill_dir: spill_dir.display().to_string(),
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_opened_database_pins_the_vector_store_and_spills_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pinned.grafeo");
        let db = open_database(&path).unwrap();
        assert!(db.buffer_manager().is_force_ram("section:VectorStore"));

        let embedding = vec![0.1_f32, 0.2, 0.3];
        db.execute_with_params(
            "INSERT (:Memory {embedding: $embedding})",
            std::collections::HashMap::from([("embedding".into(), grafeo::Value::from(embedding.as_slice()))]),
        )
        .unwrap();
        drop(db);

        let spill = spill_dir_for(&path);
        let leftovers = std::fs::read_dir(&spill)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("vectors_"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn read_only_open_pins_the_vector_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ro.grafeo");
        drop(open_database(&path).unwrap());
        let db = open_database_read_only(&path).unwrap();
        assert!(db.buffer_manager().is_force_ram("section:VectorStore"));
    }

    #[test]
    fn leftover_vector_spill_files_refuse_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spilled.grafeo");
        drop(open_database(&path).unwrap());

        let spill = spill_dir_for(&path);
        std::fs::create_dir_all(&spill).unwrap();
        std::fs::write(spill.join("vectors_Memory%3Aembedding.bin"), b"x").unwrap();

        let Err(err) = open_database(&path) else {
            panic!("expected the open to be refused");
        };
        assert!(matches!(err, Error::VectorSpillLeftover { count: 1, .. }), "{err}");
        let message = err.to_string();
        assert!(message.contains("move the spill directory aside"), "{message}");
        assert!(message.contains("reembed"), "{message}");
        assert!(open_database_read_only(&path).is_err());
    }

    #[test]
    fn per_query_spill_directories_do_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queries.grafeo");
        drop(open_database(&path).unwrap());

        let spill = spill_dir_for(&path);
        std::fs::create_dir_all(spill.join("query_1234")).unwrap();
        std::fs::write(spill.join("query_1234").join("part.bin"), b"x").unwrap();
        std::fs::write(spill.join("notes.txt"), b"x").unwrap();

        open_database(&path).unwrap();
    }
}
