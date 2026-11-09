use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use elastane_core::Database as GrafeoDB;
use fs2::FileExt;
use grafeo::Value;

use elastane_core::{
    ActivationContext, COMMIT_SOURCE_BACKFILL_MARKER, COMMIT_SOURCE_BACKFILL_VERSION, FINGERPRINT_RULE_MARKER,
    FINGERPRINT_RULE_VERSION, LayerId, LayerRegistration, LayerRegistry, ProjectActivationConfig, ResolvedActivation,
    SyncCursor, TierConfig, TierConfigMap, TierHierarchy, TierName, resolve_activation,
};
use elastane_layer::SeparateDbLayer;

use crate::error::{Error, Result};
use crate::storage_migration::{SlugStorage, probe_slug_storage};
use crate::timeline_source::TimelineSource;
use crate::write_transaction::{AUDIT_ONLY_OUTBOX_LABEL, OUTBOX_LABEL};
use crate::{AuditMode, LayerStack};

/// The filename used for the advisory lock within the project database directory.
const LOCK_FILENAME: &str = ".lock";

/// The filename used for the timeline database in newly-created slugs.
///
/// The `.grafeo` extension makes Grafeo's `StorageFormat::Auto` select the
/// single-file format. Pre-existing slugs may still hold the legacy
/// WAL-directory [`LEGACY_TIMELINE_FILENAME`]; the open path prefers whichever
/// container is actually present.
pub(crate) const TIMELINE_FILENAME: &str = "_timeline.grafeo";

/// The legacy WAL-directory timeline filename, opened when a slug predates the
/// single-file format and has not yet been migrated.
pub(crate) const LEGACY_TIMELINE_FILENAME: &str = "_timeline.db";

/// The filename used for the layer registry database in newly-created slugs.
///
/// See [`TIMELINE_FILENAME`] for the format-selection rationale.
pub(crate) const REGISTRY_FILENAME: &str = "_registry.grafeo";

/// The legacy WAL-directory registry filename, opened when a slug predates the
/// single-file format and has not yet been migrated.
pub(crate) const LEGACY_REGISTRY_FILENAME: &str = "_registry.db";

/// The label used for sentinel metadata nodes inside each layer database.
pub(crate) const SENTINEL_LABEL: &str = "_ElastaneMeta";

/// Why a sync copy is retired, which decides whether its deletion entry reaches the change feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncRetirement {
    /// The removal pass of a sync run. The entry is fed.
    RemovalPass,
    /// An overwrite that replaces the copy. The entry is audit-only.
    Overwrite,
}

/// Manages the lifecycle of per-layer and timeline [`GrafeoDB`] instances.
///
/// `DatabaseManager` creates the project database directory, opens per-layer
/// databases eagerly, and holds an advisory file lock to prevent multi-process
/// corruption.
///
/// When opened with [`open_with_registry`](Self::open_with_registry), layer
/// databases use MD5-hashed filenames looked up from the registry. The plain
/// [`open`](Self::open) constructor uses the `{layer_id}.grafeo` naming.
pub struct DatabaseManager {
    base_dir: PathBuf,
    fence_group: Arc<elastane_core::FenceGroup>,
    _lock_file: File,
    databases: HashMap<String, Arc<GrafeoDB>>,
    timeline: Arc<TimelineSource>,
    registry: Option<LayerRegistry>,
    hierarchy: Option<TierHierarchy>,
    tier_configs: TierConfigMap,
}

/// A validated shared-tier layer creation, ready to apply or to show as a
/// dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedLayerPlan {
    pub layer_id: LayerId,
    pub tier: TierName,
    pub parent_layer_id: Option<LayerId>,
    pub selectors: BTreeMap<String, String>,
    /// Whether creating this layer is the first layer in the database, which
    /// fires the one-way tier lock.
    pub fires_tier_lock: bool,
    pub warnings: Vec<String>,
}

/// A validated shared-tier layer removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedLayerRemoval {
    pub registration: LayerRegistration,
    pub warnings: Vec<String>,
}

/// Renders a selector set as JSON for an error message.
fn selectors_text(selectors: &BTreeMap<String, String>) -> String {
    serde_json::to_string(selectors).expect("BTreeMap<String, String> serialization cannot fail")
}

/// The outcome of [`DatabaseManager::ensure_writable_layer`].
///
/// Distinguishes a layer that already existed from one created by the call, and
/// reports the would-be target for a dry-run that creates nothing.
pub enum EnsuredLayer {
    /// The layer was already registered; resolved to its open database.
    Existing { layer_id: LayerId, db: Arc<GrafeoDB> },
    /// The layer was created by this call, which also locked the tier hierarchy
    /// on first use.
    Created {
        layer_id: LayerId,
        tier: TierName,
        db: Arc<GrafeoDB>,
    },
    /// `create_if_missing` was false and the layer is absent: nothing was
    /// created. Reports the would-be target for a dry-run preview.
    WouldCreate { layer_id: LayerId, tier: TierName },
}

impl EnsuredLayer {
    /// The resolved (or would-be) writable layer's id.
    pub fn layer_id(&self) -> &LayerId {
        match self {
            Self::Existing { layer_id, .. } | Self::Created { layer_id, .. } | Self::WouldCreate { layer_id, .. } => {
                layer_id
            }
        }
    }

    /// The open layer database, or `None` for a dry-run that created nothing.
    pub fn db(&self) -> Option<&Arc<GrafeoDB>> {
        match self {
            Self::Existing { db, .. } | Self::Created { db, .. } => Some(db),
            Self::WouldCreate { .. } => None,
        }
    }

    /// Whether this call created the layer.
    pub fn was_created(&self) -> bool {
        matches!(self, Self::Created { .. })
    }
}

impl DatabaseManager {
    /// Opens (or creates) the project database directory and acquires an
    /// advisory file lock.
    ///
    /// This constructor does **not** load a registry. Layer databases use the
    /// `{layer_id}.grafeo` naming scheme. Use
    /// [`open_with_registry`](Self::open_with_registry) for registry-aware
    /// operation.
    pub fn open(base_dir: &Path) -> Result<Self> {
        let (base_dir, lock_file) = Self::acquire_lock(base_dir)?;
        let fence_group = Arc::new(elastane_core::FenceGroup::default());

        Ok(Self {
            timeline: Arc::new(TimelineSource::new(base_dir.clone(), Arc::clone(&fence_group))),
            base_dir,
            _lock_file: lock_file,
            fence_group,
            databases: HashMap::new(),
            registry: None,
            hierarchy: None,
            tier_configs: TierConfigMap::new(),
        })
    }

    /// Opens (or creates) the project database directory with registry support.
    ///
    /// Loads the layer registry (`_registry.grafeo`, or a legacy
    /// `_registry.db` for an unmigrated slug), validates the provided
    /// tier hierarchy against any persisted (locked) hierarchy, and opens all
    /// registered layer databases using their MD5-hashed filenames.
    ///
    /// Use this constructor at initialisation time when the caller supplies a
    /// fresh hierarchy. Post-initialisation paths should use
    /// [`open_existing`](Self::open_existing), which reads the persisted
    /// hierarchy under the lock and avoids the redundant second open.
    pub fn open_with_registry(base_dir: &Path, hierarchy: TierHierarchy) -> Result<Self> {
        let (base_dir, lock_file) = Self::acquire_lock(base_dir)?;

        // Open (or create) the registry inside the lock scope.
        let registry = Self::open_registry(&base_dir)?;

        // Validate the configured hierarchy against the locked one and load
        // per-tier configuration.
        let mut tier_configs = TierConfigMap::new();
        if let Some((locked, configs)) = registry.load_hierarchy()? {
            let tiers_with_data = registry.tiers_with_data()?;
            hierarchy.validate_against(&locked, &tiers_with_data)?;
            tier_configs = configs;
        }

        let databases = Self::open_registered_layers(&base_dir, &registry)?;
        let fence_group = Arc::new(elastane_core::FenceGroup::default());

        let mut manager = Self {
            timeline: Arc::new(TimelineSource::new(base_dir.clone(), Arc::clone(&fence_group))),
            base_dir,
            _lock_file: lock_file,
            fence_group,
            databases,
            registry: Some(registry),
            hierarchy: Some(hierarchy),
            tier_configs,
        };
        manager.bring_layers_to_current_fingerprint_rule()?;
        manager.backfill_commit_sources();
        Ok(manager)
    }

    /// Opens an already-initialised project database directory.
    ///
    /// Acquires the advisory lock, reads the persisted tier hierarchy and
    /// per-tier configuration from the registry under the lock, and opens
    /// every registered per-layer database. Errors with
    /// [`Error::UninitializedDatabase`] when no hierarchy has been persisted
    /// yet — that case belongs to
    /// [`open_with_registry`](Self::open_with_registry) (init time, with a
    /// caller-supplied hierarchy).
    ///
    /// This is the canonical entry point for CLI commands operating on an
    /// existing database: a single advisory-lock acquisition that covers
    /// both the registry read and any subsequent registry/per-layer write.
    ///
    /// Each layer whose marker does not record the current certification
    /// fingerprint rule is converted before this returns. Layer databases are
    /// only ever opened read-write, so there is no read-only open to spare.
    ///
    /// Each layer whose marker does not record this build's commit-source
    /// backfill is backfilled too. That runs here, before any caller can serve a
    /// request, and never under a request handler's lock.
    pub fn open_existing(base_dir: &Path) -> Result<Self> {
        let mut manager = Self::open_existing_unconverted(base_dir)?;
        manager.bring_layers_to_current_fingerprint_rule()?;
        manager.backfill_commit_sources();
        Ok(manager)
    }

    /// Opens like [`open_existing`](Self::open_existing) but leaves
    /// certification fingerprints and commit sources as they are.
    ///
    /// Only the commands that restore the earlier fingerprint rule or run the
    /// commit-source backfill by hand call this. Any other caller would find
    /// its work undone by the next ordinary open, or would run the backfill
    /// before the command could preview it.
    pub fn open_existing_unconverted(base_dir: &Path) -> Result<Self> {
        let (base_dir, lock_file) = Self::acquire_lock(base_dir)?;

        let registry = Self::open_registry(&base_dir)?;

        let (hierarchy, tier_configs) = registry.load_hierarchy()?.ok_or_else(|| Error::UninitializedDatabase {
            path: base_dir.display().to_string(),
        })?;

        let databases = Self::open_registered_layers(&base_dir, &registry)?;
        let fence_group = Arc::new(elastane_core::FenceGroup::default());

        Ok(Self {
            timeline: Arc::new(TimelineSource::new(base_dir.clone(), Arc::clone(&fence_group))),
            base_dir,
            _lock_file: lock_file,
            fence_group,
            databases,
            registry: Some(registry),
            hierarchy: Some(hierarchy),
            tier_configs,
        })
    }

    /// Converts each open layer to the current certification fingerprint rule.
    ///
    /// Runs once per layer, recorded by a marker on the layer's sentinel. The
    /// step is idempotent, so a crash between the work and the marker only
    /// costs a repeat. The timeline is opened only for a layer that holds a
    /// certification that conversion cannot fix, and only when one exists.
    fn bring_layers_to_current_fingerprint_rule(&mut self) -> Result<()> {
        self.connect_fences();
        let mut layer_ids: Vec<String> = self.databases.keys().cloned().collect();
        layer_ids.sort();
        for id in layer_ids {
            let layer_id = LayerId::new(&id)?;
            let db = Arc::clone(&self.databases[&id]);
            if db.fence_cause().is_some() {
                continue;
            }
            let report = match crate::certification_rule::bring_layer_current(
                &db,
                &layer_id,
                || self.timeline.existing(),
                || self.build_layer_stack(),
            ) {
                Ok(report) => report,
                Err(error) => {
                    db.fence(format!("startup write failed: {error}"));
                    continue;
                }
            };
            if report.left_stale > 0 || report.recovery_failed {
                tracing::warn!(
                    layer = %layer_id,
                    converted = report.converted,
                    recovered = report.recovered,
                    left_stale = report.left_stale,
                    recovery_failed = report.recovery_failed,
                    "certifications were left stale, re-certify them after review",
                );
            }
        }
        Ok(())
    }

    /// Gives each open layer's stored commits the source their own properties derive.
    ///
    /// Runs once per layer, recorded by a marker on the layer's sentinel that holds the backfill version. A build that
    /// finds another version runs the pass again. Each stamp commits before the marker is written, so a pass that
    /// stops partway resumes.
    ///
    /// A failure never fences a layer and never fails the open. A missed stamp costs only coverage, which the source
    /// retire reports. The pass logs each failed node and a summary that names the count and the first IDs, leaves
    /// the marker unwritten, and the next open retries.
    ///
    /// A fenced layer is skipped. A layer with nothing to stamp opens no stack and creates no timeline.
    fn backfill_commit_sources(&mut self) {
        self.connect_fences();
        let mut layer_ids: Vec<String> = self.databases.keys().cloned().collect();
        layer_ids.sort();
        for id in layer_ids {
            let Ok(layer_id) = LayerId::new(&id) else {
                continue;
            };
            let db = Arc::clone(&self.databases[&id]);
            if db.fence_cause().is_some() {
                continue;
            }
            match crate::commit_source_backfill::bring_layer_current(&db, &layer_id, || self.build_layer_stack()) {
                Ok(Some(report)) => {
                    crate::commit_source_backfill::warn_when_incomplete(&layer_id, &report);
                    if report.changed() > 0 || !report.unmatched.is_empty() {
                        tracing::info!(
                            layer = %layer_id,
                            set = report.set,
                            corrected = report.corrected,
                            removed = report.removed,
                            synced_audit_only = report.synced_audit_only,
                            unmatched = report.unmatched.len(),
                            marked = report.marked,
                            "commit sources backfilled",
                        );
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        layer = %layer_id,
                        %error,
                        "commit source backfill failed and the layer is unmarked, so the next open retries it",
                    );
                }
            }
        }
    }

    /// Acquires the project advisory lock and opens the registry for a
    /// pre-flight read of the persisted hierarchy.
    ///
    /// Returns a manager populated with `registry`, `hierarchy`, and
    /// `tier_configs`, but with no per-layer databases opened. Use this for
    /// pure read paths that only need to inspect registry metadata; use
    /// [`open_existing`](Self::open_existing) when the same scope will also
    /// touch per-layer data, since it opens both inside one lock acquisition.
    /// Errors with [`Error::UninitializedDatabase`] when no hierarchy has
    /// been persisted yet.
    pub fn open_locked(base_dir: &Path) -> Result<Self> {
        let (base_dir, lock_file) = Self::acquire_lock(base_dir)?;

        let registry = Self::open_registry(&base_dir)?;

        let (hierarchy, tier_configs) = registry.load_hierarchy()?.ok_or_else(|| Error::UninitializedDatabase {
            path: base_dir.display().to_string(),
        })?;

        let fence_group = Arc::new(elastane_core::FenceGroup::default());

        Ok(Self {
            timeline: Arc::new(TimelineSource::new(base_dir.clone(), Arc::clone(&fence_group))),
            base_dir,
            _lock_file: lock_file,
            fence_group,
            databases: HashMap::new(),
            registry: Some(registry),
            hierarchy: Some(hierarchy),
            tier_configs,
        })
    }

    fn open_registry(base_dir: &Path) -> Result<LayerRegistry> {
        // Refuse loudly before touching any database: a single-file binary never
        // operates on a legacy WAL-directory slug implicitly, and never guesses
        // which registry is live when an interrupted migration left both behind.
        ensure_openable_storage_format(base_dir)?;

        let registry_path = resolve_db_path(base_dir, REGISTRY_FILENAME, LEGACY_REGISTRY_FILENAME);
        let db = Arc::new(
            elastane_core::open_database(&registry_path).map_err(|e| Error::DatabaseOpenFailed {
                path: registry_path.display().to_string(),
                reason: e.to_string(),
            })?,
        );
        let registry = LayerRegistry::from_db(db);
        registry.ensure_database_id()?;
        Ok(registry)
    }

    /// Opens every layer database recorded in the registry, keyed by
    /// `layer_id`. Each path is checked for containment under `base_dir`
    /// before the file is opened.
    fn open_registered_layers(base_dir: &Path, registry: &LayerRegistry) -> Result<HashMap<String, Arc<GrafeoDB>>> {
        let mut databases = HashMap::new();
        for reg in registry.list_layers()? {
            let db_path = base_dir.join(&reg.filename);
            Self::validate_path_containment(base_dir, &db_path)?;
            let db =
                Arc::new(
                    elastane_core::open_database_or_fenced(&db_path).map_err(|e| Error::DatabaseOpenFailed {
                        path: db_path.display().to_string(),
                        reason: e.to_string(),
                    })?,
                );
            databases.insert(reg.layer_id.as_str().to_owned(), db);
        }
        Ok(databases)
    }

    /// Creates a new layer in the registry and opens its database.
    ///
    /// Requires a registry (i.e. the manager was opened via
    /// [`open_with_registry`](Self::open_with_registry)). On the first call,
    /// the tier hierarchy is persisted to the registry (lock-on-first-use).
    ///
    /// The layer database is named `{md5(layer_id)}.grafeo` and a sentinel
    /// `_ElastaneMeta` node is written for disaster recovery.
    pub fn create_layer(
        &mut self,
        layer_id: &LayerId,
        name: &str,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
        selectors: &BTreeMap<String, String>,
    ) -> Result<Arc<GrafeoDB>> {
        self.connect_fences();
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        registry.db().ensure_writable().map_err(elastane_core::Error::from)?;

        // Lock-on-first-use: persist hierarchy if not yet stored.
        if let Some(ref hierarchy) = self.hierarchy
            && registry.load_hierarchy()?.is_none()
        {
            registry.store_hierarchy(hierarchy, &self.tier_configs)?;
        }

        // Register (validates tier, checks collision, computes MD5 filename).
        let registration = registry.register_layer(layer_id, name, tier, parent_layer_id, selectors)?;

        // Path containment.
        let db_path = self.base_dir.join(&registration.filename);
        Self::validate_path_containment(&self.base_dir, &db_path)?;

        // Publish the registration durably before attempting the layer's first write. A cut-back sentinel failure must
        // not leave an acknowledged retry pointing at a registration that can disappear on restart.
        registry.db().sync_log().map_err(elastane_core::Error::from)?;

        // Open database.
        let db = Arc::new(
            elastane_core::open_database(&db_path).map_err(|e| Error::DatabaseOpenFailed {
                path: db_path.display().to_string(),
                reason: e.to_string(),
            })?,
        );

        db.attach_fence_group(Arc::clone(&self.fence_group), false);
        Self::initialize_layer(
            &mut self.databases,
            Arc::clone(&db),
            layer_id,
            name,
            registration.created_at,
        )?;
        db.sync_log().map_err(elastane_core::Error::from)?;
        Ok(db)
    }

    /// Resolves the writable layer identified by `layer_id`, creating it when
    /// absent and `create_if_missing` is set.
    ///
    /// This is the single get-or-create seam every write path shares so they
    /// cannot drift apart: a write to a freshly initialised database (which has
    /// a tier hierarchy but no layers) resolves the principal's own writable
    /// layer and creates it lazily on first write.
    ///
    /// `create_if_missing` is the create gate at the engine boundary — callers
    /// pass `true` only after their own write-authorization check, and `false`
    /// for a dry-run, which previews the would-be target without any side
    /// effect (no creation, so the tier hierarchy stays unlocked).
    ///
    /// Resolution is by `layer_id`, which callers derive deterministically from
    /// the identity convention, so re-running the same write resolves the same
    /// id and never creates a duplicate. Creation delegates to
    /// [`create_layer`](Self::create_layer), inheriting lock-on-first-use, the
    /// sentinel node, path containment, and the loud
    /// [`TierNotInHierarchy`](elastane_core::Error::TierNotInHierarchy) error for
    /// a tier absent from the hierarchy.
    ///
    /// A layer found under that ID must be the identity-tier layer the caller describes: the same tier and the same
    /// selectors. Anything else fails with [`NotAnIdentityLayer`](Error::NotAnIdentityLayer) instead of resolving.
    pub fn ensure_writable_layer(
        &mut self,
        layer_id: &LayerId,
        name: &str,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
        selectors: &BTreeMap<String, String>,
        create_if_missing: bool,
    ) -> Result<EnsuredLayer> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;

        // Resolve by layer id. `get_layer` returns an owned Option, so the
        // immutable registry borrow ends here before any mutable use of `self`.
        if let Some(found) = registry.get_layer(layer_id)? {
            // The seam serves the principal's own layer only. A layer found
            // under this ID in another tier or with other selectors is not
            // that layer, so fail instead of writing into it.
            if found.tier != *tier || found.selectors != *selectors {
                return Err(Error::NotAnIdentityLayer {
                    id: layer_id.as_str().to_owned(),
                    found_tier: found.tier.as_str().to_owned(),
                    found_selectors: selectors_text(&found.selectors),
                    expected_tier: tier.as_str().to_owned(),
                    expected_selectors: selectors_text(selectors),
                });
            }
            let db = if create_if_missing {
                self.complete_layer_initialization(layer_id)?
            } else {
                self.get_layer(layer_id).ok_or_else(|| Error::LayerNotRegistered {
                    id: layer_id.to_string(),
                })?
            };
            return Ok(EnsuredLayer::Existing {
                layer_id: layer_id.clone(),
                db,
            });
        }

        // Absent. Dry-run previews the would-be target without side effects.
        if !create_if_missing {
            return Ok(EnsuredLayer::WouldCreate {
                layer_id: layer_id.clone(),
                tier: tier.clone(),
            });
        }

        let db = self.create_layer(layer_id, name, tier, parent_layer_id, selectors)?;
        Ok(EnsuredLayer::Created {
            layer_id: layer_id.clone(),
            tier: tier.clone(),
            db,
        })
    }

    /// Finishes provisioning before an actual write to a registered layer.
    /// A prior refusal can leave a registration without an opened database or
    /// sentinel. Retrying is safe and does not create another registration.
    pub fn complete_layer_initialization(&mut self, layer_id: &LayerId) -> Result<Arc<GrafeoDB>> {
        self.connect_fences();
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let found = registry.get_layer(layer_id)?.ok_or_else(|| Error::LayerNotRegistered {
            id: layer_id.to_string(),
        })?;
        registry.db().ensure_writable().map_err(elastane_core::Error::from)?;
        registry.db().sync_log().map_err(elastane_core::Error::from)?;
        let db = match self.get_layer(layer_id) {
            Some(db) => db,
            None => {
                let db = self.open_db(&found.filename)?;
                self.databases.insert(layer_id.to_string(), Arc::clone(&db));
                db
            }
        };
        db.ensure_writable().map_err(elastane_core::Error::from)?;
        if db
            .execute("MATCH (n:_ElastaneMeta) RETURN n LIMIT 1")
            .map_err(elastane_core::Error::from)?
            .is_empty()
        {
            Self::create_sentinel_node(&db, layer_id, &found.name, found.created_at)?;
            db.sync_log().map_err(elastane_core::Error::from)?;
        }
        Ok(db)
    }

    /// Validates a shared-tier layer creation without applying it.
    ///
    /// This is the one place the create command's rules live, so a dry run and
    /// a real create cannot disagree. It refuses:
    ///
    /// - a tier outside the hierarchy, or the identity tier, which keeps
    ///   get-or-create on first write;
    /// - any existing identity that already uses the reserved ID prefix, until
    ///   the operator resolves it;
    /// - a missing parent, an existing layer, or a selector overlap in the tier.
    pub fn plan_shared_layer(
        &self,
        tier: &TierName,
        selectors: &BTreeMap<String, String>,
        parent_layer_id: Option<&LayerId>,
    ) -> Result<SharedLayerPlan> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let hierarchy = self.hierarchy.as_ref().ok_or(Error::RegistryNotLoaded)?;

        if !hierarchy.contains(tier) {
            return Err(Error::Core(elastane_core::Error::TierNotInHierarchy {
                tier: tier.as_str().to_owned(),
            }));
        }
        if tier == hierarchy.identity_tier() {
            return Err(Error::SharedLayerInvalid {
                reason: format!(
                    "tier `{tier}` is the identity tier. Identity-tier layers are created on a principal's first \
                     write, not by this command"
                ),
            });
        }
        for (key, value) in selectors {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(Error::SharedLayerInvalid {
                    reason: "selector keys and values must not be empty".to_owned(),
                });
            }
        }

        let collisions = registry.reserved_namespace_collisions()?;
        if !collisions.is_empty() {
            return Err(Error::SharedLayerConflict {
                reason: format!(
                    "the `{}` ID prefix is reserved for shared-tier layers, but {} existing identity use it: {}. \
                     Resolve each one first: delete the identity-mapping override or rename the token identity",
                    elastane_core::SHARED_LAYER_ID_PREFIX,
                    collisions.len(),
                    collisions.join("; ")
                ),
            });
        }

        if let Some(parent) = parent_layer_id
            && registry.get_layer(parent)?.is_none()
        {
            return Err(Error::Core(elastane_core::Error::ParentLayerNotFound {
                id: parent.as_str().to_owned(),
            }));
        }

        let layer_id = elastane_core::shared_layer_id(tier, selectors);
        if registry.get_layer(&layer_id)?.is_some() {
            return Err(Error::SharedLayerConflict {
                reason: format!("layer `{layer_id}` already exists"),
            });
        }
        registry.check_layer_placement(&layer_id, tier, parent_layer_id, selectors, None)?;

        let warnings = elastane_core::ROUTING_EXCLUDED_SELECTOR_KEYS
            .iter()
            .filter(|key| selectors.contains_key(**key))
            .map(|key| {
                format!(
                    "selector key `{key}` is never used when a routed run picks a layer, so this layer can never \
                     be a routing target"
                )
            })
            .collect();

        Ok(SharedLayerPlan {
            layer_id,
            tier: tier.clone(),
            parent_layer_id: parent_layer_id.cloned(),
            selectors: selectors.clone(),
            fires_tier_lock: registry.tiers_with_data()?.is_empty(),
            warnings,
        })
    }

    /// Creates a shared-tier layer, after [`plan_shared_layer`](Self::plan_shared_layer).
    ///
    /// The first layer in a database fires the tier lock, a one-way door. That
    /// needs `confirmed`.
    pub fn create_shared_layer(
        &mut self,
        tier: &TierName,
        selectors: &BTreeMap<String, String>,
        parent_layer_id: Option<&LayerId>,
        confirmed: bool,
    ) -> Result<(SharedLayerPlan, Arc<GrafeoDB>)> {
        let plan = self.plan_shared_layer(tier, selectors, parent_layer_id)?;
        if plan.fires_tier_lock && !confirmed {
            return Err(Error::ConfirmationRequired {
                reason: "this is the first layer in the database. Creating it locks the tier hierarchy: afterwards \
                         a tier that holds a layer can no longer be dropped or reordered. Pass --confirm to proceed, \
                         or --dry-run to preview"
                    .to_owned(),
            });
        }
        let db = self.create_layer(
            &plan.layer_id,
            plan.layer_id.as_str(),
            &plan.tier,
            plan.parent_layer_id.as_ref(),
            &plan.selectors,
        )?;
        Ok((plan, db))
    }

    /// Validates a shared-tier layer removal without applying it.
    ///
    /// A layer is removable while it holds no data: no node besides the
    /// `_ElastaneMeta` sentinel. It must also have no child layers. Removing
    /// the last layer of a tier that a routing rule targets succeeds with a
    /// warning that names the rule.
    pub fn plan_shared_layer_removal(&self, layer_id: &LayerId) -> Result<SharedLayerRemoval> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let hierarchy = self.hierarchy.as_ref().ok_or(Error::RegistryNotLoaded)?;

        let registration = registry.get_layer(layer_id)?.ok_or_else(|| Error::LayerNotFound {
            id: layer_id.as_str().to_owned(),
        })?;
        if registration.tier == *hierarchy.identity_tier() {
            return Err(Error::SharedLayerInvalid {
                reason: format!(
                    "layer `{layer_id}` is in the identity tier `{}`. This command removes shared-tier layers only",
                    registration.tier
                ),
            });
        }

        let children: Vec<String> = registry
            .list_layers()?
            .into_iter()
            .filter(|layer| layer.parent_layer_id.as_ref() == Some(layer_id))
            .map(|layer| layer.layer_id.as_str().to_owned())
            .collect();
        if !children.is_empty() {
            return Err(Error::SharedLayerConflict {
                reason: format!(
                    "layer `{layer_id}` is the parent of {}. Remove or move them first",
                    children.join(", ")
                ),
            });
        }

        let db = self.get_layer(layer_id).ok_or_else(|| Error::LayerNotRegistered {
            id: layer_id.as_str().to_owned(),
        })?;
        let sentinels = db
            .session()
            .execute(&format!("MATCH (n:{SENTINEL_LABEL}) RETURN n.layer_id"))
            .map_err(|e| Error::Core(e.into()))?
            .rows()
            .len();
        let mut outbox = 0;
        for label in [OUTBOX_LABEL, AUDIT_ONLY_OUTBOX_LABEL] {
            outbox += db
                .session()
                .execute(&format!("MATCH (n:{label}) RETURN n"))
                .map_err(elastane_core::Error::from)?
                .rows()
                .len();
        }
        let held = db
            .node_count()
            .map_err(|e| Error::Core(e.into()))?
            .saturating_sub(sentinels)
            .saturating_sub(outbox);
        if held > 0 {
            return Err(Error::SharedLayerConflict {
                reason: format!("layer `{layer_id}` holds {held} node(s). Only a layer with no data can be removed"),
            });
        }

        let mut warnings = Vec::new();
        let others_in_tier = registry
            .list_layers_by_tier(&registration.tier)?
            .iter()
            .any(|layer| layer.layer_id != *layer_id);
        if !others_in_tier {
            for rule in registry.routing_rules_targeting(&registration.tier)? {
                warnings.push(format!(
                    "this is the last layer in tier `{}`, and {rule} targets it. Routed runs fail until a layer exists there again",
                    registration.tier
                ));
            }
        }

        Ok(SharedLayerRemoval { registration, warnings })
    }

    /// Removes an empty shared-tier layer: its grants, its registration, its
    /// open handle, and its file.
    pub fn remove_shared_layer(&mut self, layer_id: &LayerId) -> Result<SharedLayerRemoval> {
        let removal = self.plan_shared_layer_removal(layer_id)?;
        self.drain_layer_outbox(layer_id)?;
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        registry.delete_layer_grants(layer_id)?;
        registry.delete_layer_registration(layer_id)?;
        drop(self.databases.remove(layer_id.as_str()));

        let path = self.base_dir.join(&removal.registration.filename);
        Self::validate_path_containment(&self.base_dir, &path)?;
        if let Err(remove_err) = fs::remove_file(&path) {
            // Keep the file out of the way when it cannot be deleted. The
            // registration is already gone, so a stale file must not linger
            // under a name a later layer could reuse.
            let mut tombstone = path.clone().into_os_string();
            tombstone.push(".deleted");
            fs::rename(&path, PathBuf::from(tombstone)).map_err(|rename_err| Error::LayerFileRemoval {
                path: path.display().to_string(),
                reason: format!("remove failed: {remove_err}; rename to tombstone failed: {rename_err}"),
            })?;
        }
        Ok(removal)
    }

    /// Builds a [`LayerStack`] from all registered layers.
    ///
    /// Each layer's priority is derived from its tier position in the
    /// hierarchy. Requires a registry and hierarchy.
    ///
    /// The stack is audited: it carries the manager's timeline source, and every write records its entry. A caller
    /// that must not record builds through [`build_unaudited_layer_stack`](Self::build_unaudited_layer_stack). A
    /// caller whose entries the change feed must not serve builds through
    /// [`build_audit_only_layer_stack`](Self::build_audit_only_layer_stack).
    pub fn build_layer_stack(&self) -> Result<LayerStack> {
        self.build_stack(AuditMode::Audited, None)
    }

    /// As [`build_layer_stack`](Self::build_layer_stack), but the stack records audit-only entries. The change feed
    /// never serves them.
    pub fn build_audit_only_layer_stack(&self) -> Result<LayerStack> {
        self.build_stack(AuditMode::AuditOnly, None)
    }

    /// As [`build_layer_stack`](Self::build_layer_stack), but the stack records nothing. Each caller names this
    /// constructor to declare an exemption, so review and grep find every one.
    pub fn build_unaudited_layer_stack(&self) -> Result<LayerStack> {
        self.build_stack(AuditMode::Unaudited, None)
    }

    fn build_stack(
        &self,
        mode: AuditMode,
        active: Option<(&ActivationContext, &ProjectActivationConfig)>,
    ) -> Result<LayerStack> {
        self.connect_fences();
        let hierarchy = self.hierarchy.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let registrations = match active {
            Some((activation, project)) => self.resolve_active_layers(activation, project)?.active_layers,
            None => registry.list_layers()?,
        };

        let mut stack = LayerStack::with_audit_mode(mode);
        stack.set_timeline_source(Arc::clone(&self.timeline));
        stack.set_tier_configs(self.tier_configs.clone());

        for reg in registrations {
            let priority = hierarchy.priority_of(&reg.tier).ok_or_else(|| {
                Error::Core(elastane_core::Error::TierNotInHierarchy {
                    tier: reg.tier.as_str().to_owned(),
                })
            })?;

            let db = self
                .databases
                .get(reg.layer_id.as_str())
                .ok_or_else(|| Error::LayerNotRegistered {
                    id: reg.layer_id.as_str().to_owned(),
                })?;

            stack.set_layer_seed(reg.layer_id.as_str(), &reg.name, reg.created_at);
            let layer = SeparateDbLayer::from_db(Arc::clone(db), reg.layer_id, priority);
            stack.add_layer_with_tier(Box::new(layer), reg.tier.clone());
        }

        Ok(stack)
    }

    /// Resolves the active layers for the given activation input.
    pub fn resolve_active_layers(
        &self,
        activation: &ActivationContext,
        project: &ProjectActivationConfig,
    ) -> Result<ResolvedActivation> {
        let hierarchy = self.hierarchy.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let layers = registry.list_layers()?;

        Ok(resolve_activation(hierarchy, &layers, activation, project)?)
    }

    /// Builds a [`LayerStack`] containing only the layers active for the given
    /// activation input.
    ///
    /// The stack is audited, as for [`build_layer_stack`](Self::build_layer_stack).
    pub fn build_active_layer_stack(
        &self,
        activation: &ActivationContext,
        project: &ProjectActivationConfig,
    ) -> Result<LayerStack> {
        self.build_stack(AuditMode::Audited, Some((activation, project)))
    }

    /// Opens a layer database at `{base_dir}/{id}.grafeo` and registers it.
    ///
    /// Returns an error if the layer is already managed or the database cannot
    /// be opened.
    pub fn open_layer(&mut self, id: &LayerId) -> Result<Arc<GrafeoDB>> {
        let key = id.as_str().to_owned();
        if self.databases.contains_key(&key) {
            return Err(Error::LayerAlreadyExists { id: key });
        }

        let db = self.open_db(&format!("{}.grafeo", id.as_str()))?;
        self.databases.insert(key, Arc::clone(&db));
        Ok(db)
    }

    /// Returns the database for a managed layer, or `None` if not yet opened.
    pub fn get_layer(&self, id: &LayerId) -> Option<Arc<GrafeoDB>> {
        self.connect_fences();
        self.databases.get(id.as_str()).cloned()
    }

    /// Returns the database for a managed layer, opening it if necessary.
    pub fn get_or_open_layer(&mut self, id: &LayerId) -> Result<Arc<GrafeoDB>> {
        if let Some(db) = self.databases.get(id.as_str()) {
            return Ok(Arc::clone(db));
        }
        self.open_layer(id)
    }

    /// The manager's one timeline, created on first use. Every caller gets the same instance, so one counter mints
    /// every entry ID.
    ///
    /// New slugs use the single-file `_timeline.grafeo`. A slug predating the single-file format opens its legacy
    /// `_timeline.db` directory. This creates the file when the slug has none. A caller that only reads must use
    /// [`existing_timeline`](Self::existing_timeline).
    pub fn timeline(&self) -> Result<Arc<elastane_timeline::Timeline>> {
        self.connect_fences();
        self.timeline.create()
    }

    /// The manager's timeline when the slug already has one. This never creates the file.
    pub fn existing_timeline(&self) -> Result<Option<Arc<elastane_timeline::Timeline>>> {
        self.connect_fences();
        self.timeline.existing()
    }

    /// The bytes the timeline database holds on disk, or `None` when the slug has none yet.
    ///
    /// The single-file `_timeline.grafeo` is one file. The legacy `_timeline.db` is a directory, summed over its files.
    /// Every write stores before and after snapshots here, so this is the figure to watch as agents rewrite pages.
    pub fn timeline_size_bytes(&self) -> Option<u64> {
        let path = resolve_db_path(&self.base_dir, TIMELINE_FILENAME, LEGACY_TIMELINE_FILENAME);
        path_size_bytes(&path)
    }

    /// Returns the IDs of all managed layer databases.
    pub fn layer_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.databases.keys().map(|s| s.as_str()).collect();
        ids.sort();
        ids
    }

    /// Returns the base directory managed by this `DatabaseManager`.
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Returns the layer registry, or `None` if opened without one.
    pub fn registry(&self) -> Option<&LayerRegistry> {
        self.connect_fences();
        self.registry.as_ref()
    }

    /// The stable registry identity of this database.
    pub fn database_id(&self) -> Result<String> {
        Ok(self
            .registry
            .as_ref()
            .ok_or(Error::RegistryNotLoaded)?
            .ensure_database_id()?)
    }

    /// Gives a copied database its own source identity. Existing provenance stays unchanged.
    pub fn regenerate_database_id(&self) -> Result<String> {
        Ok(self
            .registry
            .as_ref()
            .ok_or(Error::RegistryNotLoaded)?
            .regenerate_database_id()?)
    }

    /// Retires a sync copy and commits its deletion entry with the retirement.
    ///
    /// The removal pass records the fed form, so a chain still passes deletes on. An overwrite records the audit-only
    /// form, since a fed delete beside a replacement live copy would remove the replacement downstream.
    ///
    /// A copy of the entry that fails after the commit is [`Error::AuditEntriesPending`]. The copy stays retired.
    pub fn retire_sync_node(&mut self, layer: &LayerId, id: &str, actor: &str, form: SyncRetirement) -> Result<bool> {
        Ok(!self
            .retire_sync_nodes(layer, std::slice::from_ref(&id.to_owned()), actor, form, None)?
            .is_empty())
    }

    /// Retires sync copies in bounded transactions and returns the IDs that had a live copy to retire.
    ///
    /// Each chunk commits its entries with its retirements. A chunk that fails rolls back, and earlier chunks stay
    /// committed. `operator` names who ran the request. Only the audit-only form records it, because a fed entry is
    /// served over the change feed and keeps the shape it had.
    pub fn retire_sync_nodes(
        &mut self,
        layer: &LayerId,
        ids: &[String],
        actor: &str,
        form: SyncRetirement,
        operator: Option<elastane_timeline::EntryOperator>,
    ) -> Result<Vec<String>> {
        self.retire_sync_nodes_in_chunks_of(crate::WRITE_CHUNK_SIZE, layer, ids, actor, form, operator)
    }

    pub(crate) fn retire_sync_nodes_in_chunks_of(
        &mut self,
        chunk_size: usize,
        layer: &LayerId,
        ids: &[String],
        actor: &str,
        form: SyncRetirement,
        operator: Option<elastane_timeline::EntryOperator>,
    ) -> Result<Vec<String>> {
        let mut stack = match form {
            SyncRetirement::RemovalPass => self.build_layer_stack()?,
            SyncRetirement::Overwrite => {
                let mut stack = self.build_audit_only_layer_stack()?;
                stack.set_operator(operator);
                stack
            }
        };
        let mut retired = Vec::new();
        stack.write_in_chunks_of(chunk_size, layer.as_str(), ids, |transaction, _, id| {
            if transaction.remove_node(layer.as_str(), id, actor)? {
                retired.push(id.clone());
            }
            Ok(())
        })?;
        Ok(retired)
    }

    pub fn get_database_sync_cursor(
        &self,
        key: &elastane_core::SyncKey,
    ) -> Result<Option<elastane_core::DatabaseSyncCursor>> {
        let key = format!("cursor:{}", serde_json::to_string(key)?);
        self.registry
            .as_ref()
            .ok_or(Error::RegistryNotLoaded)?
            .sync_state(&key)?
            .map(|value| serde_json::from_str(&value).map_err(Error::from))
            .transpose()
    }

    pub fn get_sync_watermark(&self, source: &str, layer: &LayerId) -> Result<Option<elastane_core::SyncCheckpoint>> {
        let key = format!("watermark:{}", serde_json::to_string(&(source, layer))?);
        let value = self
            .registry
            .as_ref()
            .ok_or(Error::RegistryNotLoaded)?
            .sync_state(&key)?;
        match value {
            Some(value) => Ok(serde_json::from_str(&value)?),
            None => Ok(None),
        }
    }

    /// Saves the stream cursor and advances the shared source watermark, unless explicitly reset after a fork.
    pub fn save_database_sync_cursor(&self, cursor: &elastane_core::DatabaseSyncCursor, reset: bool) -> Result<()> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        let old = self.get_sync_watermark(&cursor.key.source_db_id, &cursor.key.source_layer)?;
        let next = cursor.checkpoint.as_ref().filter(|p| p.entry_id != 0);
        if reset || next.is_some_and(|next| old.as_ref().is_none_or(|old| next.entry_id > old.entry_id)) {
            let key = format!(
                "watermark:{}",
                serde_json::to_string(&(&cursor.key.source_db_id, &cursor.key.source_layer))?
            );
            registry.set_sync_state(&key, &serde_json::to_string(&next)?)?;
        }
        let key = format!("cursor:{}", serde_json::to_string(&cursor.key)?);
        registry.set_sync_state(&key, &serde_json::to_string(cursor)?)?;
        Ok(())
    }

    /// Returns the persisted sync cursor for a source/target pair.
    pub fn get_sync_cursor(
        &self,
        source_db_dir: &str,
        source_layer: &LayerId,
        target_db_dir: &str,
        target_layer: &LayerId,
    ) -> Result<Option<SyncCursor>> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        Ok(registry.get_sync_cursor(source_db_dir, source_layer, target_db_dir, target_layer)?)
    }

    /// Inserts or replaces the sync cursor for a source/target pair.
    pub fn upsert_sync_cursor(&self, cursor: &SyncCursor) -> Result<()> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        Ok(registry.upsert_sync_cursor(cursor)?)
    }

    /// Returns the per-tier configuration loaded from the registry.
    pub fn tier_configs(&self) -> &TierConfigMap {
        &self.tier_configs
    }

    /// Persists a per-tier configuration change to the registry and refreshes
    /// the in-memory cache in the same call.
    ///
    /// The cache update matters for a live server: the on-write materialization
    /// gate reads [`tier_configs`](Self::tier_configs) directly, so updating the
    /// registry without also updating the cache would leave the running process
    /// acting on the old value until a reopen. Requires a registry and a locked
    /// hierarchy — an unknown `tier` surfaces the registry's not-found error.
    pub fn update_tier_config(&mut self, tier: &TierName, config: TierConfig) -> Result<()> {
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        registry.update_tier_config(tier, config)?;
        self.tier_configs.insert(tier.clone(), config);
        Ok(())
    }

    /// Returns the tier hierarchy, or `None` if opened without a registry.
    pub fn hierarchy(&self) -> Option<&TierHierarchy> {
        self.hierarchy.as_ref()
    }

    /// Takes a full native backup of every database in the slug — the registry,
    /// the timeline, and one per layer — into `backup_root`, appending a round
    /// to the chain manifest.
    ///
    /// Each database is checkpointed and its `.grafeo` copied via Grafeo's
    /// `backup_full`. A caller operating a live server holds the manager mutex
    /// for the duration, which is the brief write pause the hot path trades for
    /// not stopping the server.
    pub fn backup_full(&mut self, backup_root: &Path) -> Result<crate::backup::BackupRoundReport> {
        self.ensure_timeline_for_backup()?;
        self.run_backup_round(backup_root, crate::backup::RoundKind::Full)
    }

    /// Takes an incremental native backup of every database into `backup_root`,
    /// appending a round to the chain manifest. Requires a prior full round.
    ///
    /// A database with no new WAL since the last round is recorded as skipped
    /// (its prior epoch carried forward); a layer created after the last full
    /// round is bootstrapped with a full backup so the round stays complete.
    pub fn backup_incremental(&mut self, backup_root: &Path) -> Result<crate::backup::BackupRoundReport> {
        self.ensure_timeline_for_backup()?;
        self.run_backup_round(backup_root, crate::backup::RoundKind::Incremental)
    }

    /// Opens the timeline for inclusion in a backup, but only if it already
    /// exists on disk — backing up must not create an empty timeline in a slug
    /// that never had one.
    fn ensure_timeline_for_backup(&mut self) -> Result<()> {
        self.timeline.existing()?;
        Ok(())
    }

    /// Collects every open database with its chain name and runs one round.
    fn run_backup_round(
        &self,
        backup_root: &Path,
        kind: crate::backup::RoundKind,
    ) -> Result<crate::backup::BackupRoundReport> {
        self.connect_fences();
        for db in self.databases.values() {
            db.ensure_writable().map_err(elastane_core::Error::from)?;
        }
        let timeline = self.timeline.opened();
        if let Some(timeline) = &timeline {
            timeline.db().ensure_writable().map_err(elastane_core::Error::from)?;
        }
        let registry = self.registry.as_ref().ok_or(Error::RegistryNotLoaded)?;
        registry.db().ensure_writable().map_err(elastane_core::Error::from)?;

        let mut dbs: Vec<(String, &GrafeoDB)> = Vec::new();
        dbs.push((crate::backup::db_name_from_filename(REGISTRY_FILENAME), registry.db()));
        if let Some(timeline) = &timeline {
            dbs.push((crate::backup::db_name_from_filename(TIMELINE_FILENAME), timeline.db()));
        }
        for reg in registry.list_layers()? {
            let db = self
                .databases
                .get(reg.layer_id.as_str())
                .ok_or_else(|| Error::LayerNotRegistered {
                    id: reg.layer_id.as_str().to_owned(),
                })?;
            dbs.push((crate::backup::db_name_from_filename(&reg.filename), db.as_ref()));
        }

        let source_slug = self
            .base_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        crate::backup::run_round(backup_root, &source_slug, kind, &dbs)
    }

    fn connect_fences(&self) {
        if let Some(registry) = &self.registry {
            registry.db().attach_fence_group(Arc::clone(&self.fence_group), true);
        }
        for db in self.databases.values() {
            db.attach_fence_group(Arc::clone(&self.fence_group), false);
        }
        self.timeline.connect_fence();
    }

    pub fn fenced_layers(&self) -> Vec<String> {
        self.connect_fences();
        let mut ids: Vec<_> = self
            .databases
            .iter()
            .filter(|(_, db)| db.fence_cause().is_some())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    pub fn drain_layer_outbox(&mut self, id: &LayerId) -> Result<u64> {
        let db = self
            .get_layer(id)
            .ok_or_else(|| Error::LayerNotFound { id: id.to_string() })?;
        db.ensure_writable().map_err(elastane_core::Error::from)?;
        let layer = SeparateDbLayer::from_db(db, id.clone(), elastane_core::Priority::new(0));
        if crate::pending_outbox_count(&layer)? == 0 {
            return Ok(0);
        }
        let timeline = self.timeline()?;
        crate::drain_outbox(&layer, &timeline)
    }

    /// Server startup alone drains outboxes; backup and other offline opens never do.
    pub fn drain_page_outboxes(&mut self) -> Result<()> {
        if let Some(timeline) = self.existing_timeline()? {
            timeline.db().ensure_writable().map_err(elastane_core::Error::from)?;
        }
        let mut ids: Vec<_> = self.databases.keys().cloned().collect();
        ids.sort();
        for id in &ids {
            let db = Arc::clone(&self.databases[id]);
            if db.fence_cause().is_some() {
                continue;
            }
            let layer = SeparateDbLayer::from_db(db, LayerId::new(id)?, elastane_core::Priority::new(0));
            if crate::pending_outbox_count(&layer)? > 0 {
                self.timeline()?
                    .db()
                    .ensure_writable()
                    .map_err(elastane_core::Error::from)?;
                break;
            }
        }
        for id in ids {
            if let Err(error) = self.drain_layer_outbox(&LayerId::new(&id).expect("registered layer ID")) {
                tracing::error!(layer = %id, error = %error, "page audit outbox remains pending");
            }
        }
        Ok(())
    }

    // ── Private helpers ───────────────────────────────────────────────

    /// Creates the project directory and acquires the advisory file lock.
    ///
    /// Exposed to the crate so the storage-format migration can hold the same
    /// advisory lock that every other write path uses, keeping it the sole
    /// mechanism preventing multi-process corruption.
    pub(crate) fn acquire_lock(base_dir: &Path) -> Result<(PathBuf, File)> {
        fs::create_dir_all(base_dir).map_err(|e| Error::DirectoryCreationFailed {
            path: base_dir.display().to_string(),
            reason: e.to_string(),
        })?;

        let lock_path = base_dir.join(LOCK_FILENAME);
        // Deliberately not `File::create`, which truncates on open: that would
        // erase the owner's PID from a lock file another process is actively
        // holding, before we learn whether we can take it ourselves.
        let mut lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| Error::LockAcquisitionFailed {
                path: lock_path.display().to_string(),
                reason: e.to_string(),
            })?;

        lock_file.try_lock_exclusive().map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                Error::LockHeld {
                    path: lock_path.display().to_string(),
                    holder: read_lock_holder(&lock_path),
                }
            } else {
                Error::LockAcquisitionFailed {
                    path: lock_path.display().to_string(),
                    reason: e.to_string(),
                }
            }
        })?;

        // Stamp the owner under the lock so a blocked acquirer can name the
        // process holding it. Best-effort: failing to record the PID costs a
        // diagnostic, and must not fail an acquisition that already succeeded.
        let _ = write_lock_holder(&mut lock_file);

        Ok((base_dir.to_path_buf(), lock_file))
    }

    fn open_db(&self, filename: &str) -> Result<Arc<GrafeoDB>> {
        self.open_db_at(&self.base_dir.join(filename))
    }

    fn open_db_at(&self, db_path: &Path) -> Result<Arc<GrafeoDB>> {
        let db = elastane_core::open_database(db_path).map_err(|e| Error::DatabaseOpenFailed {
            path: db_path.display().to_string(),
            reason: e.to_string(),
        })?;
        db.attach_fence_group(Arc::clone(&self.fence_group), false);
        Ok(Arc::new(db))
    }

    /// Validates that `db_path` resolves to a location inside `base_dir`.
    fn validate_path_containment(base_dir: &Path, db_path: &Path) -> Result<()> {
        let canonical_base = base_dir.canonicalize().map_err(|e| Error::DirectoryCreationFailed {
            path: base_dir.display().to_string(),
            reason: e.to_string(),
        })?;

        // The database file may not exist yet, so canonicalize its parent
        // directory and re-append the filename.
        let parent = db_path.parent().unwrap_or(db_path);
        let canonical_parent = parent.canonicalize().map_err(|e| Error::DirectoryCreationFailed {
            path: parent.display().to_string(),
            reason: e.to_string(),
        })?;

        let file_name = db_path.file_name().expect("db_path must have a filename component");
        let canonical_path = canonical_parent.join(file_name);

        if !canonical_path.starts_with(&canonical_base) {
            return Err(Error::PathContainmentViolation {
                resolved: canonical_path.display().to_string(),
                base_dir: canonical_base.display().to_string(),
            });
        }

        Ok(())
    }

    fn initialize_layer(
        databases: &mut HashMap<String, Arc<GrafeoDB>>,
        db: Arc<GrafeoDB>,
        layer_id: &LayerId,
        name: &str,
        created_at: i64,
    ) -> Result<()> {
        databases.insert(layer_id.as_str().to_owned(), Arc::clone(&db));
        Self::create_sentinel_node(&db, layer_id, name, created_at)
    }

    /// Inserts a sentinel `_ElastaneMeta` node into a layer database.
    fn create_sentinel_node(db: &GrafeoDB, layer_id: &LayerId, layer_name: &str, created_at: i64) -> Result<()> {
        let session = db.session();
        let mut params = HashMap::new();
        params.insert("lid".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("lname".to_owned(), Value::String(layer_name.into()));
        params.insert("cat".to_owned(), Value::Int64(created_at));
        // A new layer holds no fingerprints from the earlier rule, and no commits that lack their source.
        params.insert("rule".to_owned(), Value::Int64(FINGERPRINT_RULE_VERSION));
        params.insert("backfill".to_owned(), Value::Int64(COMMIT_SOURCE_BACKFILL_VERSION));

        session
            .execute_with_params(
                &format!(
                    "INSERT (:{SENTINEL_LABEL} {{layer_id: $lid, layer_name: $lname, created_at: $cat, \
                     {FINGERPRINT_RULE_MARKER}: $rule, {COMMIT_SOURCE_BACKFILL_MARKER}: $backfill}})"
                ),
                params,
            )
            .map_err(|e| Error::DatabaseOpenFailed {
                path: "<sentinel>".to_string(),
                reason: e.to_string(),
            })?;

        Ok(())
    }
}

/// Reads the PID stamped into a lock file by its current owner.
///
/// Returns `None` when the file is unreadable, empty, or does not parse. An
/// owner writes its PID just after taking the lock, so a reader that arrives
/// inside that window sees an empty file. Treating every such case as "not
/// known" keeps a diagnostic detail from failing the error path it decorates.
fn read_lock_holder(lock_path: &Path) -> Option<u32> {
    fs::read_to_string(lock_path).ok()?.trim().parse().ok()
}

/// Stamps the current PID into the lock file. Callers must already hold the
/// lock, since this rewrites the file from the start.
fn write_lock_holder(lock_file: &mut File) -> std::io::Result<()> {
    lock_file.set_len(0)?;
    lock_file.seek(SeekFrom::Start(0))?;
    write!(lock_file, "{}", std::process::id())?;
    lock_file.flush()
}

/// Returns `true` when `base_dir` already holds an initialised layer registry,
/// in either the single-file (`_registry.grafeo`) or the legacy WAL-directory
/// (`_registry.db`) format.
///
/// Callers use this as a pre-lock "is this slug initialised?" probe — for
/// example to decide between creating a fresh database and refusing a
/// duplicate. It recognises both formats so a freshly-created single-file slug
/// and an unmigrated legacy slug are both reported as present.
pub fn registry_present(base_dir: &Path) -> bool {
    base_dir.join(REGISTRY_FILENAME).exists() || base_dir.join(LEGACY_REGISTRY_FILENAME).exists()
}

/// Resolves which on-disk container to open for a database that has both a
/// single-file and a legacy WAL-directory name.
///
/// Prefers an existing single-file `{base_dir}/{filename}`, falls back to an
/// existing legacy `{base_dir}/{legacy_filename}`, and otherwise returns the
/// single-file path so a brand-new database is born in single-file format.
///
/// When both are present (an interrupted migration) this prefers the
/// single-file container. On the registry-aware open paths the structural format
/// probe in [`ensure_openable_storage_format`] refuses both the legacy and the
/// both-present states before this is reached, so the legacy fallback here only
/// ever serves a single-file slug's `.grafeo` container.
pub(crate) fn resolve_db_path(base_dir: &Path, filename: &str, legacy_filename: &str) -> PathBuf {
    let primary = base_dir.join(filename);
    if primary.exists() {
        return primary;
    }
    let legacy = base_dir.join(legacy_filename);
    if legacy.exists() {
        return legacy;
    }
    primary
}

/// The size of a file, or of every file under a directory. `None` when the path does not exist.
fn path_size_bytes(path: &Path) -> Option<u64> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_dir() {
        return Some(metadata.len());
    }
    let mut total = 0;
    for entry in std::fs::read_dir(path).ok()?.flatten() {
        total += path_size_bytes(&entry.path()).unwrap_or(0);
    }
    Some(total)
}

/// Refuses to open a slug whose on-disk storage format a single-file binary must
/// not touch implicitly.
///
/// Anchored on the registry container shape via [`probe_slug_storage`]: a
/// single-file or as-yet-uninitialised slug is openable; a legacy WAL-directory
/// slug demands an explicit operator-run conversion first; and the both-present
/// "interrupted migration" state is refused rather than guessed.
fn ensure_openable_storage_format(base_dir: &Path) -> Result<()> {
    match probe_slug_storage(base_dir) {
        SlugStorage::SingleFile | SlugStorage::Uninitialized => Ok(()),
        SlugStorage::WalDirectory => Err(Error::LegacyStorageFormat {
            path: base_dir.display().to_string(),
        }),
        SlugStorage::Interrupted => Err(Error::InterruptedMigration {
            path: base_dir.display().to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_lock_stamps_the_owning_pid() {
        let dir = tempfile::tempdir().unwrap();
        let (_base, _guard) = DatabaseManager::acquire_lock(dir.path()).expect("acquire lock");

        let stamped = read_lock_holder(&dir.path().join(LOCK_FILENAME));
        assert_eq!(
            stamped,
            Some(std::process::id()),
            "the lock file should name its owner while the lock is held"
        );
    }

    #[test]
    fn contending_within_one_process_reports_self_as_the_holder() {
        // `flock` scopes a lock to the open file description, not the process,
        // so a second handle in the same process is refused exactly like a
        // rival process. Without the PID an operator cannot tell the two apart,
        // and the distinction decides where to go looking.
        let dir = tempfile::tempdir().unwrap();
        let (_base, _guard) = DatabaseManager::acquire_lock(dir.path()).expect("acquire lock");

        let err = DatabaseManager::acquire_lock(dir.path()).expect_err("second acquisition must be refused");
        match err {
            Error::LockHeld { holder, .. } => assert_eq!(
                holder,
                Some(std::process::id()),
                "a same-process conflict should name our own pid"
            ),
            other => panic!("expected LockHeld, got {other:?}"),
        }
    }

    #[test]
    fn a_refused_acquisition_leaves_the_owners_pid_intact() {
        // The refused caller opens the same file the owner is using. If that
        // open truncated, it would wipe the owner's PID and every later
        // contender would report an unknown holder.
        let dir = tempfile::tempdir().unwrap();
        let (_base, _guard) = DatabaseManager::acquire_lock(dir.path()).expect("acquire lock");

        let _ = DatabaseManager::acquire_lock(dir.path()).expect_err("second acquisition must be refused");

        assert_eq!(
            read_lock_holder(&dir.path().join(LOCK_FILENAME)),
            Some(std::process::id()),
            "a refused acquisition must not disturb the recorded owner"
        );
    }

    #[test]
    fn releasing_the_lock_lets_the_next_acquisition_through() {
        let dir = tempfile::tempdir().unwrap();
        let (_base, guard) = DatabaseManager::acquire_lock(dir.path()).expect("acquire lock");
        drop(guard);

        DatabaseManager::acquire_lock(dir.path()).expect("lock should be free once the owner drops it");
    }

    #[test]
    fn an_unparseable_lock_file_reads_as_an_unknown_holder() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(LOCK_FILENAME);
        fs::write(&lock_path, b"not-a-pid").unwrap();

        assert_eq!(read_lock_holder(&lock_path), None);
    }

    #[test]
    fn an_empty_lock_file_reads_as_an_unknown_holder() {
        // An owner writes its PID just after taking the lock. A contender that
        // arrives inside that window sees an empty file and must degrade to
        // "not known" rather than failing the error path it decorates.
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(LOCK_FILENAME);
        fs::write(&lock_path, b"").unwrap();

        assert_eq!(read_lock_holder(&lock_path), None);
    }

    #[test]
    fn an_existing_layer_retry_finishes_its_sentinel_initialization() {
        let directory = tempfile::tempdir().unwrap();
        let tier = TierName::new("user").unwrap();
        let mut manager =
            DatabaseManager::open_with_registry(directory.path(), TierHierarchy::new(vec![tier.clone()]).unwrap())
                .unwrap();
        let id = LayerId::new("alice").unwrap();
        let selectors = BTreeMap::from([("user".into(), "alice".into())]);
        let registration = manager
            .registry()
            .unwrap()
            .register_layer(&id, "alice", &tier, None, &selectors)
            .unwrap();
        let db = Arc::new(elastane_core::open_database(&directory.path().join(registration.filename)).unwrap());
        let mut interruption = db.session();
        interruption.begin_transaction().unwrap();
        assert!(
            DatabaseManager::initialize_layer(
                &mut manager.databases,
                Arc::clone(&db),
                &id,
                "alice",
                registration.created_at
            )
            .is_err()
        );
        interruption.rollback().unwrap();
        manager
            .ensure_writable_layer(&id, "alice", &tier, None, &selectors, true)
            .unwrap();
        assert_eq!(db.execute("MATCH (n:_ElastaneMeta) RETURN n").unwrap().rows().len(), 1);
        manager
            .ensure_writable_layer(&id, "alice", &tier, None, &selectors, true)
            .unwrap();
        assert_eq!(db.execute("MATCH (n:_ElastaneMeta) RETURN n").unwrap().rows().len(), 1);
        manager.registry().unwrap().db().fence("registry durability failed");
        assert!(
            manager
                .ensure_writable_layer(&id, "alice", &tier, None, &selectors, true)
                .is_err()
        );
    }

    #[test]
    fn a_post_open_timeline_query_failure_keeps_startup_reads_and_pending_audit() {
        let directory = tempfile::tempdir().unwrap();
        let mut manager = DatabaseManager::open(directory.path()).unwrap();
        let id = LayerId::new("pages").unwrap();
        let db = Arc::new(GrafeoDB::new_in_memory());
        manager.databases.insert(id.to_string(), Arc::clone(&db));
        let mut stack = crate::LayerStack::new();
        stack.add_layer(Box::new(SeparateDbLayer::from_db(
            Arc::clone(&db),
            id.clone(),
            elastane_core::Priority::new(0),
        )));
        let timeline = manager.timeline().unwrap();
        stack.set_timeline(Arc::clone(&timeline));
        let write = stack.begin_write("pages").unwrap();
        let write_time = write.write_time();
        write
            .insert_node_at(
                "pages",
                "Memory",
                HashMap::from([
                    ("canonical_id".into(), Value::String("section".into())),
                    ("body".into(), Value::String("readable".into())),
                ]),
                "actor",
                Some(write_time),
            )
            .unwrap();
        write.commit().unwrap();
        timeline
            .db()
            .execute("INSERT (:ChangelogEntry {entry_id: 1, entity_id: 'section', layer: 'pages', action: 'invalid'})")
            .unwrap();
        assert!(manager.drain_page_outboxes().is_ok());
        let layer = stack.get_layer("pages").unwrap();
        assert_eq!(crate::pending_outbox_count(layer).unwrap(), 1);
        assert!(layer.node_by_canonical_id("section").unwrap().is_some());
    }

    #[test]
    fn a_failed_shared_timeline_open_stops_startup_outbox_recovery() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(TIMELINE_FILENAME), b"invalid database image").unwrap();
        let mut manager = DatabaseManager::open(directory.path()).unwrap();
        assert!(manager.drain_page_outboxes().is_err());
    }

    /// A shared layer that holds no data but one committed audit event that no one has copied.
    fn shared_layer_with_pending_audit(
        audit_only: bool,
    ) -> (
        tempfile::TempDir,
        DatabaseManager,
        LayerId,
        Arc<elastane_timeline::Timeline>,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let org = TierName::new("org").unwrap();
        let user = TierName::new("user").unwrap();
        let mut manager =
            DatabaseManager::open_with_registry(directory.path(), TierHierarchy::new(vec![org.clone(), user]).unwrap())
                .unwrap();
        let id = LayerId::new("shared").unwrap();
        let db = manager
            .create_layer(&id, "shared", &org, None, &BTreeMap::new())
            .unwrap();
        let timeline = manager.timeline().unwrap();
        let mut stack = crate::LayerStack::new();
        stack.add_layer(Box::new(SeparateDbLayer::from_db(
            db,
            id.clone(),
            elastane_core::Priority::new(0),
        )));
        stack.set_timeline(Arc::clone(&timeline));
        let write = stack.begin_write("shared").unwrap();
        write.outbox.as_ref().unwrap().record_as(
            audit_only,
            write.get_layer("shared").unwrap(),
            "actor",
            elastane_timeline::ChangeAction::Delete,
            "gone",
            None,
            None,
            None,
        );
        write.commit().unwrap();
        (directory, manager, id, timeline)
    }

    #[test]
    fn removing_a_shared_layer_copies_its_pending_audit_first() {
        for audit_only in [false, true] {
            let (_directory, mut manager, id, timeline) = shared_layer_with_pending_audit(audit_only);
            manager.remove_shared_layer(&id).unwrap();
            let entries = timeline.query_entity("gone").unwrap();
            assert_eq!(entries.len(), 1, "audit_only = {audit_only}");
            assert_eq!(entries[0].actor, "actor");
            assert_eq!(entries[0].audit_only, audit_only);
            assert!(manager.get_layer(&id).is_none());
        }
    }

    #[test]
    fn a_shared_layer_is_kept_when_its_pending_audit_cannot_be_copied() {
        for audit_only in [false, true] {
            let (_directory, mut manager, id, timeline) = shared_layer_with_pending_audit(audit_only);
            timeline.db().fence("timeline sync failed");
            assert!(manager.remove_shared_layer(&id).is_err());
            assert!(manager.registry().unwrap().get_layer(&id).unwrap().is_some());
            let db = manager.get_layer(&id).expect("the handle stays open");
            let layer = SeparateDbLayer::from_db(db, id, elastane_core::Priority::new(0));
            assert_eq!(
                crate::pending_outbox_count(&layer).unwrap(),
                1,
                "audit_only = {audit_only}"
            );
        }
    }

    #[test]
    fn a_shared_layer_with_a_pending_row_still_counts_as_empty_data() {
        let (_directory, manager, id, _timeline) = shared_layer_with_pending_audit(true);
        assert!(manager.plan_shared_layer_removal(&id).is_ok());
    }

    #[test]
    fn a_failed_initial_layer_write_keeps_the_fenced_handle() {
        let directory = tempfile::tempdir().unwrap();
        let mut manager = DatabaseManager::open(directory.path()).unwrap();
        let id = LayerId::new("failed").unwrap();
        let db = Arc::new(GrafeoDB::new_in_memory());
        db.fence("database parent directory sync failed");
        assert!(DatabaseManager::initialize_layer(&mut manager.databases, db, &id, "failed", 1).is_err());
        let retained = manager
            .get_layer(&id)
            .expect("a failed initial write must retain its handle");
        assert!(retained.fence_cause().unwrap().contains("parent directory"));
        assert!(retained.execute("MATCH (n) RETURN n").unwrap().is_empty());
        assert!(retained.execute("INSERT (:Memory {canonical_id: 'refused'})").is_err());
    }
}
