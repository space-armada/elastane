//! `elastane db revert-fingerprints` — restores the earlier certification
//! fingerprint rule ahead of a downgrade.
//!
//! The current binary converts every layer's certification fingerprints when it
//! opens a database. A binary from before that change reads the converted
//! fingerprints as stale. This command writes the earlier fingerprints back and
//! clears each layer's marker. It runs cold, with no server attached.
//!
//! Any later command from the current binary converts again. Run this as the
//! last act before the downgrade.

use elastane_core::LayerId;
use elastane_engine::DatabaseManager;
use elastane_engine::certification_rule::{revert_layer, write_rule_marker};

use crate::{CliError, CliResult, instance, transport};

/// What the command did to one layer.
#[derive(Debug, PartialEq, Eq)]
struct LayerOutcome {
    layer_id: String,
    reverted: u64,
}

pub(crate) fn run_revert_fingerprints(name: &str) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    // The ordinary open would convert the fingerprints this command is about to
    // restore.
    let manager = DatabaseManager::open_existing_unconverted(&db_dir).map_err(transport::map_local_open_error)?;
    let outcomes = revert_all(&manager)?;

    for outcome in &outcomes {
        println!(
            "Layer {}: restored {} certification fingerprint(s)",
            outcome.layer_id, outcome.reverted
        );
    }
    let total: u64 = outcomes.iter().map(|o| o.reverted).sum();
    println!(
        "\nRestored {total} certification fingerprint(s) across {} layer(s).",
        outcomes.len()
    );
    println!(
        "Any later command from this binary converts them again. \
         Make this the last command before the downgrade."
    );
    Ok(())
}

/// Restores the earlier fingerprints in every open layer and clears each
/// layer's marker.
fn revert_all(manager: &DatabaseManager) -> CliResult<Vec<LayerOutcome>> {
    let mut outcomes = Vec::new();
    for layer_id in manager.layer_ids() {
        let id = LayerId::new(layer_id).map_err(elastane_engine::Error::from)?;
        let db = manager.get_layer(&id).ok_or_else(|| CliError::Server {
            reason: format!("layer `{layer_id}` is registered but not open"),
        })?;
        let reverted = revert_layer(&db)?;
        write_rule_marker(&db, None)?;
        outcomes.push(LayerOutcome {
            layer_id: layer_id.to_owned(),
            reverted,
        });
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use elastane_core::{
        FINGERPRINT_RULE_VERSION, TierHierarchy, TierName, content_fingerprint, legacy_content_fingerprint,
    };
    use elastane_engine::certification_rule::read_rule_marker;
    use grafeo::Value;

    use super::*;

    fn hierarchy() -> TierHierarchy {
        let names = ["shared", "user"].map(|t| TierName::new(t).unwrap());
        TierHierarchy::new(names.to_vec()).unwrap()
    }

    /// Seeds a certified node whose fingerprint follows the current rule and
    /// whose properties include a recomputed key.
    fn seed_certified(manager: &DatabaseManager, layer: &LayerId) -> HashMap<String, Value> {
        let db = manager.get_layer(layer).unwrap();
        let mut content = HashMap::new();
        content.insert("body".to_owned(), Value::String("db failover".into()));
        content.insert("last_ingested_at".to_owned(), Value::Int64(30));
        let fingerprint = content_fingerprint("Memory", &content);

        let mut params = HashMap::new();
        params.insert("fp".to_owned(), Value::String(fingerprint.into()));
        params.insert("by".to_owned(), Value::String("alice".into()));
        db.session()
            .execute_with_params(
                "INSERT (:Memory {canonical_id: 'cert-1', body: 'db failover', last_ingested_at: 30, \
                 _certification_fingerprint: $fp, _certification_certified_by: $by, \
                 _certification_certified_at: 1})",
                params,
            )
            .unwrap();
        content
    }

    fn stored_fingerprint(manager: &DatabaseManager, layer: &LayerId) -> String {
        let db = manager.get_layer(layer).unwrap();
        let result = db
            .session()
            .execute("MATCH (n {canonical_id: 'cert-1'}) RETURN n._certification_fingerprint")
            .unwrap();
        match result.rows().first().and_then(|row| row.first()) {
            Some(Value::String(s)) => s.to_string(),
            other => panic!("no fingerprint: {other:?}"),
        }
    }

    #[test]
    fn revert_restores_the_earlier_fingerprint_and_clears_the_marker() {
        let dir = tempfile::tempdir().unwrap();
        let layer = LayerId::new("alice").unwrap();
        let content = {
            let mut manager = DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
            manager
                .create_layer(
                    &layer,
                    "alice",
                    &TierName::new("user").unwrap(),
                    None,
                    &Default::default(),
                )
                .unwrap();
            let content = seed_certified(&manager, &layer);
            let db = manager.get_layer(&layer).unwrap();
            assert_eq!(read_rule_marker(&db).unwrap(), Some(FINGERPRINT_RULE_VERSION));
            content
        };

        let manager = DatabaseManager::open_existing_unconverted(dir.path()).unwrap();
        let outcomes = revert_all(&manager).unwrap();
        assert_eq!(
            outcomes,
            vec![LayerOutcome {
                layer_id: "alice".to_owned(),
                reverted: 1
            }]
        );
        assert_eq!(
            stored_fingerprint(&manager, &layer),
            legacy_content_fingerprint("Memory", &content)
        );
        assert_eq!(read_rule_marker(&manager.get_layer(&layer).unwrap()).unwrap(), None);
        assert_ne!(
            stored_fingerprint(&manager, &layer),
            content_fingerprint("Memory", &content)
        );
        drop(manager);

        // The next ordinary open converts it again, which is why the command
        // must be the last act before a downgrade.
        let manager = DatabaseManager::open_existing(dir.path()).unwrap();
        assert_eq!(
            stored_fingerprint(&manager, &layer),
            content_fingerprint("Memory", &content)
        );
        assert_eq!(
            read_rule_marker(&manager.get_layer(&layer).unwrap()).unwrap(),
            Some(FINGERPRINT_RULE_VERSION)
        );
    }
}
