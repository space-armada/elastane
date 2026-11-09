//! `elastane db backfill-commit-sources` gives stored commits the source key their own properties derive.
//!
//! The same backfill runs when a database opens, gated by a marker on each layer. This command ignores the marker. An
//! operator runs it after a rollback and a roll-forward between builds where only one build knows the marker, since
//! the open-time pass sees a current marker then and skips the layer.
//!
//! It runs cold, with no server attached, under the exclusive advisory lock. It opens through the unconverted entry,
//! so the preview sees the counts as the database holds them, before any open-time pass has changed them.

use elastane_core::LayerId;
use elastane_engine::DatabaseManager;
use elastane_engine::commit_source_backfill::{BackfillReport, backfill_layer, preview_layer};

use crate::{CliError, CliResult, instance, transport};

/// The most IDs a report names per list before it points at the rest.
const NAMED_IDS: usize = 20;

pub(crate) fn run_backfill_commit_sources(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    dry_run: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = DatabaseManager::open_existing_unconverted(&db_dir).map_err(transport::map_local_open_error)?;
    let targets = select_layers(&manager, name, layer_filter, all_layers)?;

    let mut failed_layers = Vec::new();
    for (layer_id, report) in backfill_layers(&manager, &targets, dry_run)? {
        print_layer(&layer_id, &report, dry_run);
        if !report.is_clean() {
            failed_layers.push(layer_id.as_str().to_owned());
        }
    }

    if dry_run {
        println!("\nDry run complete. Nothing was changed.");
    }
    if failed_layers.is_empty() {
        return Ok(());
    }
    Err(CliError::Server {
        reason: format!(
            "the backfill left commits unstamped in layer(s) {}. Fix the cause and run it again",
            failed_layers.join(", ")
        ),
    })
}

/// Runs the backfill over each target, or previews it. A layer's marker is neither read nor required: the pass runs
/// whatever the layer records, and a clean apply leaves the marker at this build's version.
fn backfill_layers(
    manager: &DatabaseManager,
    targets: &[LayerId],
    dry_run: bool,
) -> CliResult<Vec<(LayerId, BackfillReport)>> {
    let mut reports = Vec::with_capacity(targets.len());
    for layer_id in targets {
        let db = manager.get_layer(layer_id).ok_or_else(|| CliError::Server {
            reason: format!("layer `{layer_id}` is registered but not open"),
        })?;
        let report = if dry_run {
            preview_layer(&db)?
        } else {
            backfill_layer(&db, layer_id, true, || manager.build_layer_stack())?
        };
        reports.push((layer_id.clone(), report));
    }
    Ok(reports)
}

fn select_layers(
    manager: &DatabaseManager,
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
) -> CliResult<Vec<LayerId>> {
    if let Some(id) = layer_filter {
        let layer_id = LayerId::new(id).map_err(elastane_engine::Error::from)?;
        if manager.get_layer(&layer_id).is_none() {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        return Ok(vec![layer_id]);
    }

    debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
    let mut names = manager.layer_ids();
    names.sort_unstable();
    let mut ids = Vec::with_capacity(names.len());
    for id in names {
        ids.push(LayerId::new(id).map_err(elastane_engine::Error::from)?);
    }
    Ok(ids)
}

fn print_layer(layer_id: &LayerId, report: &BackfillReport, dry_run: bool) {
    let (set, corrected, removed) = if dry_run {
        ("would be set", "would be corrected", "would lose their key")
    } else {
        ("set", "corrected", "lost their key")
    };
    println!("Layer {layer_id}: {} live commit(s) read", report.scanned);
    println!("  {} {set}", report.set);
    println!("  {} {corrected}", report.corrected);
    println!("  {} {removed}", report.removed);
    println!(
        "  {} already hold the key they derive, or derive none",
        report.unchanged
    );
    println!(
        "  {} of those {} synced cop{}, filed audit-only",
        report.synced_audit_only,
        if dry_run { "would be" } else { "were" },
        if report.synced_audit_only == 1 { "y" } else { "ies" }
    );

    println!(
        "  {} unmatched: no source can be derived, so the source retire does not reach them",
        report.unmatched.len()
    );
    for unmatched in report.unmatched.iter().take(NAMED_IDS) {
        println!("    {} ({})", unmatched.canonical_id, unmatched.reason.describe());
    }
    if report.unmatched.len() > NAMED_IDS {
        println!("    and {} more", report.unmatched.len() - NAMED_IDS);
    }

    if !report.failed.is_empty() {
        println!("  {} failed", report.failed.len());
        for failed in &report.failed {
            println!("    {}: {}", failed.canonical_id, failed.reason);
        }
    }
    if let Some(stopped) = &report.stopped {
        println!("  stopped early: {stopped}");
    }
    if !dry_run {
        if report.marked {
            println!("  layer marked as backfilled");
        } else {
            println!("  layer left unmarked, so the next open runs the backfill again");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use elastane_core::{COMMIT_SOURCE_BACKFILL_VERSION, TierHierarchy, TierName};
    use elastane_engine::commit_source_backfill::read_backfill_marker;
    use grafeo::Value;

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn alice() -> LayerId {
        LayerId::new("alice").unwrap()
    }

    /// A database whose only layer holds one commit with no source key, under a marker that is already current.
    fn marked_database_with_an_unstamped_commit(dir: &std::path::Path) -> String {
        let names = ["shared", "user"].map(|t| TierName::new(t).unwrap());
        let mut manager =
            DatabaseManager::open_with_registry(dir, TierHierarchy::new(names.to_vec()).unwrap()).unwrap();
        manager
            .create_layer(
                &alice(),
                "Alice",
                &TierName::new("user").unwrap(),
                None,
                &BTreeMap::from([("handle".to_owned(), "alice".to_owned())]),
            )
            .unwrap();

        let id = format!("ingest:commit:github.com/org/a:{SHA}");
        let db = manager.get_layer(&alice()).unwrap();
        db.session()
            .execute_with_params(
                "INSERT (:Memory {canonical_id: $id, repository: 'github.com/org/a', commit_sha: $sha})",
                HashMap::from([
                    ("id".to_owned(), Value::String(id.as_str().into())),
                    ("sha".to_owned(), Value::String(SHA.into())),
                ]),
            )
            .unwrap();
        id
    }

    fn source_of(manager: &DatabaseManager, id: &str) -> Option<Value> {
        let db = manager.get_layer(&alice()).unwrap();
        let result = db
            .session()
            .execute_with_params(
                "MATCH (n) WHERE n.canonical_id = $id RETURN n._coord_source",
                HashMap::from([("id".to_owned(), Value::String(id.into()))]),
            )
            .unwrap();
        match result.rows().first().and_then(|row| row.first()) {
            Some(Value::Null) | None => None,
            Some(value) => Some(value.clone()),
        }
    }

    /// Catches a command that skips a layer whose marker is current, which is the one case it exists for.
    #[test]
    fn the_command_ignores_a_current_marker_and_a_dry_run_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let id = marked_database_with_an_unstamped_commit(dir.path());
        let manager = DatabaseManager::open_existing_unconverted(dir.path()).unwrap();
        let db = manager.get_layer(&alice()).unwrap();
        assert_eq!(read_backfill_marker(&db).unwrap(), Some(COMMIT_SOURCE_BACKFILL_VERSION));
        let targets = select_layers(&manager, "default", None, true).unwrap();

        let preview = backfill_layers(&manager, &targets, true).unwrap();

        assert_eq!(
            preview[0].1.set, 1,
            "the preview sees the commit under a current marker"
        );
        assert_eq!(source_of(&manager, &id), None);

        let applied = backfill_layers(&manager, &targets, false).unwrap();

        assert_eq!(applied[0].1.set, 1);
        assert!(applied[0].1.marked);
        assert_eq!(
            source_of(&manager, &id),
            Some(Value::String("@repo/github.com/org/a".into()))
        );
    }

    #[test]
    fn a_layer_that_is_not_registered_is_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        marked_database_with_an_unstamped_commit(dir.path());
        let manager = DatabaseManager::open_existing_unconverted(dir.path()).unwrap();

        let error = select_layers(&manager, "default", Some("nobody"), false).unwrap_err();

        assert!(
            matches!(error, CliError::Validation { ref reason } if reason.contains("`nobody`")),
            "{error:?}"
        );
    }
}
