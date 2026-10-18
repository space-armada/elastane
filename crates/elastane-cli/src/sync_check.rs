use std::collections::HashMap;
use std::path::{Path, PathBuf};

use elastane_core::{EmbeddingConfig, Layer, LayerId, LayerRegistry};
use elastane_engine::LayerStack;
use grafeo::{QueryResult, Value};

use crate::instance;
use crate::sync_config::SyncRule;
use crate::transport;
use crate::{CliError, CliResult};

/// A warning about an unmigrated or unverifiable sync source for a layer
/// that is about to be reembedded.
#[derive(Debug)]
pub(crate) struct SourceWarning {
    pub rule_id: String,
    pub source_instance: String,
    pub source_layer: LayerId,
    pub target_layer: LayerId,
    pub kind: SourceWarningKind,
}

#[derive(Debug)]
pub(crate) enum SourceWarningKind {
    /// Source layer has nodes whose embedding config does not match the
    /// target's current `(provider, model, dimensions)`. `count` is the number
    /// of such nodes.
    Unmigrated { count: u64 },
    /// Source DB cannot be inspected (remote instance, missing path, unreadable
    /// registry, etc.). The operator must acknowledge with `--force`.
    Unverifiable { reason: String },
}

impl SourceWarning {
    /// Renders a human-readable warning line, suitable for stderr output.
    pub(crate) fn render(&self) -> String {
        match &self.kind {
            SourceWarningKind::Unmigrated { count } => format!(
                "sync rule `{}` source `{}` (layer {}) has {} node(s) using a different embedding config than the target; \
the next sync would overwrite migrated vectors. Migrate that source first or pass --force.",
                self.rule_id, self.source_instance, self.source_layer, count,
            ),
            SourceWarningKind::Unverifiable { reason } => format!(
                "sync rule `{}` source `{}` (layer {}) cannot be verified: {}. Pass --force to proceed without verification.",
                self.rule_id, self.source_instance, self.source_layer, reason,
            ),
        }
    }
}

/// Inspects every sync rule whose target is `(current_db_dir, target_layer_id)`
/// and reports any source that would overwrite freshly migrated vectors.
///
/// `same_db_stack` and `same_db_registry` describe the database the operator
/// is migrating; they are reused when a rule's source instance resolves to the
/// same directory. Cross-instance local sources are opened on demand and
/// closed when this function returns. Remote sources cannot be inspected
/// from the migration tool and emit an `Unverifiable` warning.
pub(crate) fn check_sync_sources_for_layer(
    sync_rules: &[SyncRule],
    current_db_dir: &Path,
    target_layer_id: &LayerId,
    target_config: &EmbeddingConfig,
    same_db_stack: &LayerStack,
    same_db_registry: &LayerRegistry,
) -> CliResult<Vec<SourceWarning>> {
    let mut warnings = Vec::new();

    for rule in sync_rules {
        if &rule.target_layer != target_layer_id {
            continue;
        }
        if !instance_matches_db_dir(&rule.target_instance, current_db_dir) {
            continue;
        }

        let warning = match resolve_source_warning(rule, current_db_dir, target_config, same_db_stack, same_db_registry)
        {
            Ok(Some(kind)) => Some(SourceWarning {
                rule_id: rule.id.clone(),
                source_instance: rule.source_instance.clone(),
                source_layer: rule.source_layer.clone(),
                target_layer: rule.target_layer.clone(),
                kind,
            }),
            Ok(None) => None,
            Err(reason) => Some(SourceWarning {
                rule_id: rule.id.clone(),
                source_instance: rule.source_instance.clone(),
                source_layer: rule.source_layer.clone(),
                target_layer: rule.target_layer.clone(),
                kind: SourceWarningKind::Unverifiable { reason },
            }),
        };
        if let Some(w) = warning {
            warnings.push(w);
        }
    }

    Ok(warnings)
}

/// Returns `Ok(None)` if the source is fully aligned with the target config,
/// `Ok(Some(kind))` for an actionable warning, or `Err(reason)` to wrap an
/// otherwise-fatal error as an `Unverifiable` warning.
fn resolve_source_warning(
    rule: &SyncRule,
    current_db_dir: &Path,
    target_config: &EmbeddingConfig,
    same_db_stack: &LayerStack,
    same_db_registry: &LayerRegistry,
) -> Result<Option<SourceWarningKind>, String> {
    let source_slug = match local_slug(&rule.source_instance) {
        Some(slug) => slug,
        None => {
            return Ok(Some(SourceWarningKind::Unverifiable {
                reason: "remote instance; admin API verification not yet supported".to_string(),
            }));
        }
    };

    let source_db_dir = instance::resolve_local_db_dir(source_slug);

    if same_dir(&source_db_dir, current_db_dir) {
        let layer = same_db_stack
            .get_layer(rule.source_layer.as_str())
            .ok_or_else(|| format!("source layer `{}` is not present in this database", rule.source_layer))?;
        let count =
            count_incompatible_nodes_in_source(layer, same_db_registry, target_config).map_err(|e| e.to_string())?;
        if count == 0 {
            return Ok(None);
        }
        return Ok(Some(SourceWarningKind::Unmigrated { count }));
    }

    if !source_db_dir.exists() {
        return Ok(Some(SourceWarningKind::Unverifiable {
            reason: format!("database directory `{}` not found", source_db_dir.display()),
        }));
    }

    let manager = transport::open_existing(&source_db_dir).map_err(|e| match e {
        CliError::UninitializedDatabase { .. } => "source database has no locked tier hierarchy".to_string(),
        other => format!("failed to open source database: {other}"),
    })?;
    let source_registry = manager
        .registry()
        .ok_or_else(|| "source database registry unavailable after open".to_string())?;
    let stack = manager
        .build_layer_stack()
        .map_err(|e| format!("failed to build source layer stack: {e}"))?;
    let layer = stack.get_layer(rule.source_layer.as_str()).ok_or_else(|| {
        format!(
            "source layer `{}` not registered in `{}`",
            rule.source_layer,
            source_db_dir.display()
        )
    })?;

    let count = count_incompatible_nodes_in_source(layer, source_registry, target_config).map_err(|e| e.to_string())?;
    if count == 0 {
        Ok(None)
    } else {
        Ok(Some(SourceWarningKind::Unmigrated { count }))
    }
}

/// Counts non-retired Memory nodes in `source_layer` whose embedding config
/// does not match `target_config`'s `(provider, model, dimensions, digest)`
/// identity as recorded in `source_registry`.
///
/// The lookup uses the registry's read-only resolver, so the source registry
/// is never written. If the source registry has no entry for the target
/// identity, every non-retired Memory node counts as incompatible.
pub(crate) fn count_incompatible_nodes_in_source(
    source_layer: &dyn Layer,
    source_registry: &LayerRegistry,
    target_config: &EmbeddingConfig,
) -> CliResult<u64> {
    let entry_id = source_registry.resolve_embedding_config_entry(
        &target_config.provider,
        &target_config.model,
        target_config.dimensions,
        target_config.digest.as_deref(),
    )?;

    let result = match entry_id {
        Some(entry_id) => {
            let mut params = HashMap::new();
            params.insert("compat_id".to_owned(), Value::Int64(entry_id));
            source_layer.execute_query_with_params(
                "MATCH (n:Memory) \
                 WHERE n.retired_at IS NULL \
                   AND (n.embedding_config_id IS NULL OR n.embedding_config_id <> $compat_id) \
                 RETURN count(n)",
                params,
            )?
        }
        None => source_layer.execute_query("MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN count(n)")?,
    };

    Ok(extract_count(&result))
}

/// Folds a non-empty list of warnings into a single `CliError::Validation`
/// for callers that want to abort the migration.
pub(crate) fn warnings_to_validation_error(warnings: &[SourceWarning]) -> CliError {
    let mut lines = Vec::with_capacity(warnings.len() + 2);
    lines.push("sync source verification failed; refusing to reembed:".to_string());
    for w in warnings {
        lines.push(format!("  - target layer {}: {}", w.target_layer, w.render()));
    }
    lines.push("re-run with --force to proceed anyway.".to_string());
    CliError::Validation {
        reason: lines.join("\n"),
    }
}

fn extract_count(result: &QueryResult) -> u64 {
    result
        .rows()
        .first()
        .and_then(|row| row.first())
        .and_then(|v| match v {
            Value::Int64(n) => Some(*n as u64),
            _ => None,
        })
        .unwrap_or(0)
}

fn local_slug(instance: &str) -> Option<&str> {
    instance.strip_prefix("local://")
}

fn instance_matches_db_dir(instance: &str, db_dir: &Path) -> bool {
    let Some(slug) = local_slug(instance) else {
        return false;
    };
    let resolved = instance::resolve_local_db_dir(slug);
    same_dir(&resolved, db_dir)
}

fn same_dir(a: &Path, b: &Path) -> bool {
    canonicalize_or_self(a) == canonicalize_or_self(b)
}

fn canonicalize_or_self(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use elastane_core::Priority;
    use elastane_engine::SyncConflictStrategy;
    use elastane_layer::SeparateDbLayer;

    use crate::sync_config::SyncSchedule;

    fn cfg(provider: &str, model: &str, dims: usize) -> EmbeddingConfig {
        EmbeddingConfig {
            provider: provider.to_string(),
            model: model.to_string(),
            dimensions: dims,
            api_key_env: "X".to_string(),
            digest: None,
        }
    }

    fn insert_memory(layer: &dyn Layer, cid: &str, config_id: i64) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String("body".into()));
        props.insert("embedding".to_owned(), Value::from(vec![0.0f32, 0.0, 0.0].as_slice()));
        props.insert("embedding_config_id".to_owned(), Value::Int64(config_id));
        layer.insert_node("Memory", props).unwrap();
    }

    fn insert_retired_memory(layer: &dyn Layer, cid: &str, config_id: i64) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String("body".into()));
        props.insert("embedding".to_owned(), Value::from(vec![0.0f32, 0.0, 0.0].as_slice()));
        props.insert("embedding_config_id".to_owned(), Value::Int64(config_id));
        props.insert("retired_at".to_owned(), Value::Int64(1));
        layer.insert_node("Memory", props).unwrap();
    }

    fn make_layer(name: &str) -> SeparateDbLayer {
        let id = LayerId::new(name).unwrap();
        SeparateDbLayer::new_in_memory(id, Priority::new(0))
    }

    fn registry_with_entry(provider: &str, model: &str, dims: usize) -> (LayerRegistry, i64) {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = reg.store_embedding_config_entry(&cfg(provider, model, dims)).unwrap();
        (reg, id)
    }

    fn empty_registry() -> LayerRegistry {
        LayerRegistry::in_memory().unwrap()
    }

    #[test]
    fn count_zero_when_all_nodes_match_compatible_id() {
        let (registry, id) = registry_with_entry("openai", "new-model", 3072);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", id);
        insert_memory(&layer, "n-2", id);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &cfg("openai", "new-model", 3072)).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn count_excludes_retired_nodes() {
        let (registry, id) = registry_with_entry("openai", "new-model", 3072);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", id);
        insert_retired_memory(&layer, "n-2", id + 999);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &cfg("openai", "new-model", 3072)).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn count_when_some_nodes_use_old_config_id() {
        let (registry, new_id) = registry_with_entry("openai", "new-model", 3072);
        let old_id = registry
            .store_embedding_config_entry(&cfg("openai", "old-model", 1536))
            .unwrap();
        assert_ne!(new_id, old_id);

        let layer = make_layer("source");
        insert_memory(&layer, "n-1", new_id);
        insert_memory(&layer, "n-2", old_id);
        insert_memory(&layer, "n-3", old_id);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &cfg("openai", "new-model", 3072)).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn count_when_registry_has_no_matching_entry() {
        let registry = empty_registry();
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 7);
        insert_memory(&layer, "n-2", 7);
        insert_memory(&layer, "n-3", 9);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &cfg("openai", "new-model", 3072)).unwrap();
        assert_eq!(count, 3);
    }

    fn legacy_registry(config: &EmbeddingConfig, id: i64) -> LayerRegistry {
        // Entry and recorded config as an older build wrote them: the entry
        // has no `digest` property.
        let reg = LayerRegistry::in_memory().unwrap();
        let session = reg.db().session();
        session
            .execute(&format!(
                "INSERT (:_EmbeddingConfigEntry {{id: {id}, provider: '{}', model: '{}', dimensions: {}}})",
                config.provider, config.model, config.dimensions
            ))
            .unwrap();
        session
            .execute(&format!(
                "INSERT (:_EmbeddingConfig {{provider: '{}', model: '{}', dimensions: {}, api_key_env: 'X', \
                 digest: '{}'}})",
                config.provider,
                config.model,
                config.dimensions,
                config.digest.as_deref().unwrap_or_default()
            ))
            .unwrap();
        reg
    }

    #[test]
    fn count_zero_for_legacy_source_entry_without_digest_property() {
        let target = cfg("openai", "new-model", 3072);
        let registry = legacy_registry(&target, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);
        insert_memory(&layer, "n-2", 4);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn count_zero_for_legacy_source_entry_when_recorded_digest_matches_target() {
        let mut target = cfg("ollama", "nomic-embed-text", 768);
        target.digest = Some("sha256:aaaa".to_string());
        let registry = legacy_registry(&target, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);

        let count = count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn count_all_for_legacy_source_entry_when_target_digest_differs() {
        let mut source = cfg("ollama", "nomic-embed-text", 768);
        source.digest = Some("sha256:aaaa".to_string());
        let registry = legacy_registry(&source, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);
        insert_memory(&layer, "n-2", 4);

        let mut target = source.clone();
        target.digest = Some("sha256:bbbb".to_string());
        let count = count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn count_all_for_digestless_target_against_legacy_source_with_recorded_digest() {
        let mut source = cfg("ollama", "nomic-embed-text", 768);
        source.digest = Some("sha256:aaaa".to_string());
        let registry = legacy_registry(&source, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);
        insert_memory(&layer, "n-2", 4);

        let mut target = source.clone();
        target.digest = None;
        let count = count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn count_does_not_write_the_source_registry() {
        let mut target = cfg("ollama", "nomic-embed-text", 768);
        target.digest = Some("sha256:aaaa".to_string());
        let registry = legacy_registry(&target, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);

        count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap();

        let entries = registry.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].digest, None);
    }

    #[test]
    fn legacy_source_stays_compatible_after_the_same_config_is_saved_again() {
        // A source that last saved its config before entries carried a digest, and then
        // runs `db embedding` again with the same config. Its nodes must still verify.
        let mut target = cfg("ollama", "nomic-embed-text", 768);
        target.digest = Some("sha256:aaaa".to_string());
        let registry = legacy_registry(&target, 4);
        let layer = make_layer("source");
        insert_memory(&layer, "n-1", 4);
        insert_memory(&layer, "n-2", 4);

        let saved_id = registry.store_embedding_config(&target).unwrap();

        assert_eq!(saved_id, 4, "the sole legacy entry keeps its identity");
        assert_eq!(registry.load_embedding_config_entries().unwrap().len(), 1);
        assert_eq!(count_incompatible_nodes_in_source(&layer, &registry, &target).unwrap(), 0);
    }

    #[test]
    fn count_separates_digest_variants_of_one_tuple() {
        let mut a = cfg("ollama", "nomic-embed-text", 768);
        a.digest = Some("sha256:aaaa".to_string());
        let mut b = a.clone();
        b.digest = Some("sha256:bbbb".to_string());
        let registry = empty_registry();
        let id_a = registry.store_embedding_config_entry(&a).unwrap();
        let id_b = registry.store_embedding_config_entry(&b).unwrap();

        let layer = make_layer("source");
        insert_memory(&layer, "n-1", id_a);
        insert_memory(&layer, "n-2", id_b);

        assert_eq!(count_incompatible_nodes_in_source(&layer, &registry, &a).unwrap(), 1);
        assert_eq!(count_incompatible_nodes_in_source(&layer, &registry, &b).unwrap(), 1);
    }

    #[test]
    fn local_slug_strips_prefix() {
        assert_eq!(local_slug("local://team"), Some("team"));
        assert_eq!(local_slug("https://x"), None);
        assert_eq!(local_slug("local://"), Some(""));
    }

    fn rule(id: &str, src_instance: &str, src_layer: &str, tgt_instance: &str, tgt_layer: &str) -> SyncRule {
        SyncRule {
            id: id.to_string(),
            source_instance: src_instance.to_string(),
            source_layer: LayerId::new(src_layer).unwrap(),
            target_instance: tgt_instance.to_string(),
            target_layer: LayerId::new(tgt_layer).unwrap(),
            conflict: SyncConflictStrategy::SourceWins,
            schedule: SyncSchedule::Every(Duration::from_secs(60)),
        }
    }

    #[test]
    fn check_returns_empty_for_no_rules() {
        let stack = LayerStack::new();
        let registry = empty_registry();
        let warnings = check_sync_sources_for_layer(
            &[],
            &instance::resolve_local_db_dir("current"),
            &LayerId::new("layer-b").unwrap(),
            &cfg("openai", "new-model", 3072),
            &stack,
            &registry,
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn check_filters_rules_whose_target_is_a_different_db() {
        let stack = LayerStack::new();
        let registry = empty_registry();
        let rules = vec![rule("r1", "local://source", "layer-a", "local://other-db", "layer-b")];
        let warnings = check_sync_sources_for_layer(
            &rules,
            &instance::resolve_local_db_dir("current"),
            &LayerId::new("layer-b").unwrap(),
            &cfg("openai", "new-model", 3072),
            &stack,
            &registry,
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn check_filters_rules_with_different_target_layer() {
        let stack = LayerStack::new();
        let registry = empty_registry();
        let rules = vec![rule(
            "r1",
            "local://source",
            "layer-a",
            "local://current",
            "layer-c", // not the layer we're migrating
        )];
        let warnings = check_sync_sources_for_layer(
            &rules,
            &instance::resolve_local_db_dir("current"),
            &LayerId::new("layer-b").unwrap(),
            &cfg("openai", "new-model", 3072),
            &stack,
            &registry,
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn check_emits_unverifiable_for_remote_source() {
        let stack = LayerStack::new();
        let registry = empty_registry();
        let rules = vec![rule(
            "r1",
            "https://team.example.com",
            "layer-a",
            "local://current",
            "layer-b",
        )];
        let warnings = check_sync_sources_for_layer(
            &rules,
            &instance::resolve_local_db_dir("current"),
            &LayerId::new("layer-b").unwrap(),
            &cfg("openai", "new-model", 3072),
            &stack,
            &registry,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(matches!(warnings[0].kind, SourceWarningKind::Unverifiable { .. }));
        assert_eq!(warnings[0].rule_id, "r1");
    }

    #[test]
    fn check_emits_unverifiable_when_source_db_dir_missing() {
        let stack = LayerStack::new();
        let registry = empty_registry();
        // A slug that almost certainly does not resolve to an existing dir.
        let rules = vec![rule(
            "r1",
            "local://__elastane_test_missing_db__",
            "layer-a",
            "local://current",
            "layer-b",
        )];
        let warnings = check_sync_sources_for_layer(
            &rules,
            &instance::resolve_local_db_dir("current"),
            &LayerId::new("layer-b").unwrap(),
            &cfg("openai", "new-model", 3072),
            &stack,
            &registry,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        match &warnings[0].kind {
            SourceWarningKind::Unverifiable { reason } => {
                assert!(reason.contains("not found"), "reason: {reason}");
            }
            other => panic!("expected Unverifiable, got {other:?}"),
        }
    }

    #[test]
    fn warnings_to_validation_error_lists_each_warning() {
        let warnings = vec![SourceWarning {
            rule_id: "r1".to_string(),
            source_instance: "local://source".to_string(),
            source_layer: LayerId::new("layer-a").unwrap(),
            target_layer: LayerId::new("layer-b").unwrap(),
            kind: SourceWarningKind::Unmigrated { count: 5 },
        }];
        let err = warnings_to_validation_error(&warnings);
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("layer-b"));
        assert!(reason.contains("layer-a"));
        assert!(reason.contains("5"));
        assert!(reason.contains("--force"));
    }
}
