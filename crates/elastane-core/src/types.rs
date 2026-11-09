use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use grafeo::Value;
use serde::{Deserialize, Serialize};

use crate::{Error, MetadataFilter};

/// Unique identifier for a layer. Also serves as the Grafeo named-graph name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LayerId(String);

impl LayerId {
    /// Creates a new `LayerId`, rejecting empty strings.
    pub fn new(id: impl Into<String>) -> crate::Result<Self> {
        let id = id.into();
        if id.is_empty() {
            return Err(Error::InvalidLayerId {
                id,
                reason: "layer ID must not be empty".to_string(),
            });
        }
        Ok(Self(id))
    }

    /// Returns the layer ID as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LayerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for LayerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Layer priority for conflict resolution. Lower values indicate higher priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Priority(i32);

impl Priority {
    /// Creates a new priority value.
    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    /// Returns the underlying priority value.
    pub const fn value(&self) -> i32 {
        self.0
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A tier name within a hierarchy. Restricted to lowercase ASCII alphanumeric,
/// hyphens, and underscores.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TierName(String);

impl TierName {
    /// Creates a new `TierName`, validating that it is non-empty and contains
    /// only lowercase ASCII letters, digits, hyphens, and underscores.
    pub fn new(name: impl Into<String>) -> crate::Result<Self> {
        let name = name.into();
        if name.is_empty() {
            return Err(Error::InvalidTierName {
                name,
                reason: "tier name must not be empty".to_string(),
            });
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(Error::InvalidTierName {
                name,
                reason: "tier name must contain only lowercase ASCII letters, digits, hyphens, and underscores"
                    .to_string(),
            });
        }
        Ok(Self(name))
    }

    /// Returns the tier name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TierName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TierName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// An ordered list of tier names defining the authority hierarchy.
///
/// The first tier is the most authoritative (lowest priority number). Priority
/// values are derived from position: index 0 gets `Priority(0)`, index 1 gets
/// `Priority(1)`, and so on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierHierarchy {
    tiers: Vec<TierName>,
}

impl TierHierarchy {
    /// Creates a new tier hierarchy, validating that it contains at least one
    /// tier and has no duplicates.
    pub fn new(tiers: Vec<TierName>) -> crate::Result<Self> {
        if tiers.is_empty() {
            return Err(Error::InvalidTierHierarchy {
                reason: "hierarchy must contain at least one tier".to_string(),
            });
        }
        let mut seen = HashSet::with_capacity(tiers.len());
        for tier in &tiers {
            if !seen.insert(tier) {
                return Err(Error::InvalidTierHierarchy {
                    reason: format!("duplicate tier name '{}'", tier),
                });
            }
        }
        Ok(Self { tiers })
    }

    /// Returns the priority for a tier name, or `None` if the tier is not in
    /// the hierarchy. Position 0 (most authoritative) maps to `Priority(0)`.
    pub fn priority_of(&self, name: &TierName) -> Option<Priority> {
        self.tiers
            .iter()
            .position(|t| t == name)
            .map(|i| Priority::new(i as i32))
    }

    /// Returns whether the hierarchy contains the given tier name.
    pub fn contains(&self, name: &TierName) -> bool {
        self.tiers.contains(name)
    }

    /// Returns the ordered slice of tier names.
    pub fn tiers(&self) -> &[TierName] {
        &self.tiers
    }

    /// Returns the identity tier: the least-authoritative tier, where each
    /// principal's own layer lives.
    pub fn identity_tier(&self) -> &TierName {
        self.tiers.last().expect("hierarchy is non-empty after construction")
    }

    /// Returns the number of tiers in the hierarchy.
    pub fn len(&self) -> usize {
        self.tiers.len()
    }

    /// Returns whether the hierarchy is empty (always false after construction).
    pub fn is_empty(&self) -> bool {
        self.tiers.is_empty()
    }

    /// Returns an iterator over the tier names.
    pub fn iter(&self) -> impl Iterator<Item = &TierName> {
        self.tiers.iter()
    }

    /// Validates this (proposed) hierarchy against a locked (persisted)
    /// hierarchy, given the set of tier names that currently have data.
    ///
    /// Rules:
    /// - A locked tier with data that is missing from this hierarchy is an error.
    /// - Reordering locked tiers that have data is an error.
    /// - Adding new tiers or removing empty (no-data) tiers is allowed.
    pub fn validate_against(&self, locked: &TierHierarchy, tiers_with_data: &HashSet<TierName>) -> crate::Result<()> {
        // Check for missing tiers that have data.
        for tier in &locked.tiers {
            if tiers_with_data.contains(tier) && !self.contains(tier) {
                return Err(Error::TierHierarchyConflict {
                    reason: format!("tier '{}' has data but is not in the configured hierarchy", tier),
                });
            }
        }

        // Check that the relative ordering of tiers with data is preserved.
        let locked_data_order: Vec<&TierName> = locked.tiers.iter().filter(|t| tiers_with_data.contains(*t)).collect();
        let proposed_data_order: Vec<&TierName> = self.tiers.iter().filter(|t| tiers_with_data.contains(*t)).collect();

        if locked_data_order != proposed_data_order {
            return Err(Error::TierHierarchyConflict {
                reason: "tiers with data have been reordered".to_string(),
            });
        }

        Ok(())
    }
}

/// Content strategy for materialized entities.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MaterializationStrategy {
    /// Use the version from the highest-priority agreeing layer.
    #[default]
    CopyWinner,
    /// Call a [`ContentSynthesizer`](crate::ContentSynthesizer) to merge
    /// agreeing versions into a single synthesized entry.
    LlmSynthesis,
}

/// Per-tier configuration stored in the layer registry alongside the tier
/// hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierConfig {
    /// How many layers of this tier must agree before materialization is
    /// triggered.
    pub consensus_threshold: usize,
    /// Content strategy used when materializing entities at this tier.
    pub materialization_strategy: MaterializationStrategy,
    /// Whether automatic consensus materialization is enabled for this tier.
    ///
    /// Gates the on-write promotion trigger. Defaults off. Manual
    /// materialization stays available regardless of this value.
    pub auto_materialize: bool,
}

impl Default for TierConfig {
    fn default() -> Self {
        Self {
            consensus_threshold: 2,
            materialization_strategy: MaterializationStrategy::default(),
            auto_materialize: false,
        }
    }
}

impl TierConfig {
    /// Converts this tier config into a [`ConsensusConfig`] suitable for
    /// consensus evaluation, setting both `quorum_k` and `min_layers` to
    /// the consensus threshold.
    pub fn to_consensus_config(self) -> ConsensusConfig {
        ConsensusConfig {
            quorum_k: self.consensus_threshold,
            min_layers: self.consensus_threshold,
        }
    }
}

/// Maps tier names to their per-tier configuration.
///
/// Tiers not present in the map fall back to [`TierConfig::default()`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TierConfigMap {
    configs: HashMap<TierName, TierConfig>,
}

impl TierConfigMap {
    /// Creates an empty map (all tiers use defaults).
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the config for a tier, falling back to the default if not
    /// explicitly configured.
    pub fn get(&self, tier: &TierName) -> TierConfig {
        self.configs.get(tier).copied().unwrap_or_default()
    }

    /// Inserts or replaces the config for a tier.
    pub fn insert(&mut self, tier: TierName, config: TierConfig) {
        self.configs.insert(tier, config);
    }

    /// Returns an iterator over all explicitly configured tiers.
    pub fn iter(&self) -> impl Iterator<Item = (&TierName, &TierConfig)> {
        self.configs.iter()
    }
}

/// Metadata for a registered layer, as stored in the layer registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerRegistration {
    /// The unique layer identifier.
    pub layer_id: LayerId,
    /// Human-readable name for the layer.
    pub name: String,
    /// The tier this layer belongs to.
    pub tier: TierName,
    /// When the layer was created (UTC seconds since Unix epoch).
    pub created_at: i64,
    /// The parent layer ID (next more-authoritative tier), or `None` for root layers.
    pub parent_layer_id: Option<LayerId>,
    /// The MD5-hashed filename (`{md5(layer_id)}.db`).
    pub filename: String,
    /// Selector attributes for activation and routing (e.g., `"user"` → `"bob"`).
    pub selectors: BTreeMap<String, String>,
}

/// Persisted high-water mark for a one-way sync rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    /// Canonicalized source database directory path.
    pub source_db_dir: String,
    /// Source layer ID.
    pub source_layer: LayerId,
    /// Canonicalized target database directory path.
    pub target_db_dir: String,
    /// Target layer ID.
    pub target_layer: LayerId,
    /// Last successfully applied source timeline entry ID.
    pub last_entry_id: u64,
    /// Timestamp of the last successfully applied source timeline entry.
    pub last_timestamp_ms: i64,
    /// When this cursor was last updated.
    pub updated_at_ms: i64,
}

/// Tracks the origin and transfer history of an entity across layers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    /// The layer this entity was originally created in.
    pub origin_layer: LayerId,
    /// Who created this entity.
    pub created_by: String,
    /// When this entity was created (UTC milliseconds since Unix epoch).
    pub created_at: i64,
    /// If promoted, which layer it came from.
    pub promoted_from: Option<LayerId>,
    /// If promoted, who performed the promotion.
    pub promoted_by: Option<String>,
    /// If demoted, which layer it came from.
    pub demoted_from: Option<LayerId>,
    /// If demoted, who performed the demotion.
    pub demoted_by: Option<String>,
    /// If internalized, the canonical ID of the source entity that was copied.
    pub internalized_from_entity: Option<String>,
    /// If internalized, the layer the source entity lives in.
    pub internalized_from_layer: Option<LayerId>,
    /// When the internalization occurred (UTC milliseconds since Unix epoch).
    pub internalized_at: Option<i64>,
    /// Who performed the internalization.
    pub internalized_by: Option<String>,
    /// When the transfer (promotion or demotion) occurred.
    pub transferred_at: Option<i64>,
    /// Layers that agreed during consensus-driven promotion.
    pub agreeing_layers: Vec<LayerId>,
    /// Layers that dissented during consensus-driven promotion.
    pub dissenting_layers: Vec<LayerId>,
    /// Source layers that contributed to a materialized entity.
    pub materialized_from: Vec<LayerId>,
    /// The type of materialization (e.g. `"consensus"`).
    pub materialization_type: Option<String>,
    /// If this entity was internalized from an advisory decree, the strength of
    /// the source decree (e.g. `"advisory"`). The `_decree_*` properties are
    /// stripped from the derived copy, so this mark is what keeps the derivation
    /// auditable.
    pub derived_from_decree: Option<String>,
    /// If this entity is a published copy of a page section, the layer the page was published from.
    #[serde(default)]
    pub published_from_layer: Option<LayerId>,
    /// If this entity is a published copy of a page section, who published it.
    #[serde(default)]
    pub published_by: Option<String>,
    /// When the page was published (UTC milliseconds since Unix epoch).
    #[serde(default)]
    pub published_at: Option<i64>,
}

impl Provenance {
    /// Creates a new provenance record with no transfer history.
    pub fn new(origin_layer: LayerId, created_by: impl Into<String>, created_at: i64) -> Self {
        Self {
            origin_layer,
            created_by: created_by.into(),
            created_at,
            promoted_from: None,
            promoted_by: None,
            demoted_from: None,
            demoted_by: None,
            internalized_from_entity: None,
            internalized_from_layer: None,
            internalized_at: None,
            internalized_by: None,
            transferred_at: None,
            agreeing_layers: Vec::new(),
            dissenting_layers: Vec::new(),
            materialized_from: Vec::new(),
            materialization_type: None,
            derived_from_decree: None,
            published_from_layer: None,
            published_by: None,
            published_at: None,
        }
    }

    /// Creates a provenance record for an internalized (derived) entity.
    pub fn internalized(
        origin_layer: LayerId,
        created_by: impl Into<String>,
        created_at: i64,
        source_entity: impl Into<String>,
        source_layer: LayerId,
        actor: impl Into<String>,
        internalized_at: i64,
    ) -> Self {
        Self {
            origin_layer,
            created_by: created_by.into(),
            created_at,
            promoted_from: None,
            promoted_by: None,
            demoted_from: None,
            demoted_by: None,
            internalized_from_entity: Some(source_entity.into()),
            internalized_from_layer: Some(source_layer),
            internalized_at: Some(internalized_at),
            internalized_by: Some(actor.into()),
            transferred_at: None,
            agreeing_layers: Vec::new(),
            dissenting_layers: Vec::new(),
            materialized_from: Vec::new(),
            materialization_type: None,
            derived_from_decree: None,
            published_from_layer: None,
            published_by: None,
            published_at: None,
        }
    }

    /// Returns `true` if this provenance represents an internalized entity.
    pub fn is_internalized(&self) -> bool {
        self.internalized_from_entity.is_some()
    }
}

/// Sync-specific provenance envelope for cross-database imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMetadata {
    /// Stable source database identity; absent on legacy imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_db_id: Option<String>,
    /// Source instance identifier or URI used for the sync import.
    pub source_instance: String,
    /// Source layer that exported the entity.
    pub source_layer: LayerId,
    /// Config rule identifier when the import came from a persisted sync rule.
    pub rule_id: Option<String>,
    /// When the sync import occurred (UTC milliseconds since Unix epoch).
    pub imported_at: i64,
}

/// Metadata applied when importing a subgraph into a layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportMetadata {
    /// Derivation provenance to apply to the imported entity, if any.
    pub provenance: Option<Provenance>,
    /// Sync provenance envelope to apply to the imported entity, if any.
    pub sync: Option<SyncMetadata>,
}

impl ImportMetadata {
    /// Creates import metadata with no provenance overlays.
    pub fn empty() -> Self {
        Self {
            provenance: None,
            sync: None,
        }
    }
}

/// A user-provided conflict resolution function.
pub type ConflictResolver = Arc<dyn Fn(&[LayeredEntity]) -> LayeredEntity + Send + Sync>;

/// Policy for resolving conflicts when the same entity exists in multiple layers.
pub enum ConflictPolicy {
    /// Return the entity from the highest-priority (lowest value) layer.
    HigherPriorityWins,
    /// Return the entity with the most recent `updated_at` timestamp.
    MostRecentWins,
    /// Return all versions, each tagged with its source layer.
    ReturnAll,
    /// Call a user-provided function to resolve conflicts.
    Custom(ConflictResolver),
}

#[allow(clippy::derivable_impls)]
impl Default for ConflictPolicy {
    fn default() -> Self {
        Self::HigherPriorityWins
    }
}

impl Clone for ConflictPolicy {
    fn clone(&self) -> Self {
        match self {
            Self::HigherPriorityWins => Self::HigherPriorityWins,
            Self::MostRecentWins => Self::MostRecentWins,
            Self::ReturnAll => Self::ReturnAll,
            Self::Custom(f) => Self::Custom(Arc::clone(f)),
        }
    }
}

impl fmt::Debug for ConflictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HigherPriorityWins => write!(f, "HigherPriorityWins"),
            Self::MostRecentWins => write!(f, "MostRecentWins"),
            Self::ReturnAll => write!(f, "ReturnAll"),
            Self::Custom(_) => write!(f, "Custom(<closure>)"),
        }
    }
}

impl PartialEq for ConflictPolicy {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::HigherPriorityWins, Self::HigherPriorityWins)
                | (Self::MostRecentWins, Self::MostRecentWins)
                | (Self::ReturnAll, Self::ReturnAll)
        )
    }
}

impl Eq for ConflictPolicy {}

impl Hash for ConflictPolicy {
    fn hash<H: Hasher>(&self, state: &mut H) {
        core::mem::discriminant(self).hash(state);
    }
}

/// A single outgoing edge within a [`Subgraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubgraphEdge {
    /// The canonical ID of the target node.
    pub target_canonical_id: String,
    /// The edge type (relationship label).
    pub edge_type: String,
    /// Edge properties.
    pub properties: HashMap<String, Value>,
}

/// One copy's outgoing edges, completed only while its insertion stamp still matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncEdgeCompletion {
    pub inserted_at: Option<i64>,
    pub edges: Vec<SubgraphEdge>,
}

/// A portable representation of a node, its properties, and its immediate
/// outgoing edges. Used as the transfer unit for promotion and demotion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subgraph {
    /// The canonical ID of the node.
    pub canonical_id: String,
    /// The node's label.
    pub label: String,
    /// Node properties (excludes `canonical_id`, which is stored separately).
    pub properties: HashMap<String, Value>,
    /// Outgoing edges from this node.
    pub edges: Vec<SubgraphEdge>,
}

/// The strength of a decreed (pinned) fact.
///
/// A decree is a normal fact node carrying a reserved `_decree_strength`
/// property. Its presence marks the node as a decree; its value grades it.
/// The strength governs whether a contradicting copy may exist, not whether the
/// decree wins resolution (both strengths win).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecreeStrength {
    /// Wins resolution, but a contradicting lower-authority copy may be kept.
    Advisory,
    /// Wins resolution, and a contradicting copy is refused at operation time.
    Binding,
}

impl DecreeStrength {
    /// Returns the canonical string stored in the `_decree_strength` property.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::Binding => "binding",
        }
    }

    /// Parses a decree strength from its canonical string form.
    ///
    /// Accepts only `"advisory"` and `"binding"`. Any other value is a loud
    /// error, so a caller validating an incoming strength (e.g. a write
    /// handler) rejects a bad value at the boundary rather than storing it and
    /// tripping the read-boundary check later.
    pub fn parse(value: &str) -> crate::Result<Self> {
        match value {
            "advisory" => Ok(Self::Advisory),
            "binding" => Ok(Self::Binding),
            other => Err(Error::InvalidDecreeStrength {
                value: other.to_owned(),
            }),
        }
    }
}

/// Reads and validates the decree strength from a fact node's property map.
///
/// Returns `Ok(None)` when the node carries no `_decree_strength` property. A
/// present property with an unknown string or a non-string value is a loud
/// error at the read boundary, rather than being silently ignored.
///
/// Callers holding a `SearchHit` or `RankedHit` should use the accessors on
/// those types; this is for reading the strength off a raw property map, such
/// as a node subgraph exported during query resolution.
pub fn decree_strength_from(properties: &HashMap<String, Value>) -> crate::Result<Option<DecreeStrength>> {
    match properties.get("_decree_strength") {
        None => Ok(None),
        Some(Value::String(s)) if s == "advisory" => Ok(Some(DecreeStrength::Advisory)),
        Some(Value::String(s)) if s == "binding" => Ok(Some(DecreeStrength::Binding)),
        Some(Value::String(s)) => Err(Error::InvalidDecreeStrength { value: s.to_string() }),
        Some(other) => Err(Error::InvalidDecreeStrength {
            value: format!("{other:?}"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Certification: a reviewed-and-validated attestation about a fact.
//
// A certification records that a specific fact was independently reviewed and
// confirmed correct. It is orthogonal to authority: it does not change who wins
// a conflict and is inert to resolution. Following the `_decree_*` convention,
// it is one or more reserved flat scalar `_certification_*` properties on an
// ordinary fact node, marked by the presence of `_certification_fingerprint`
// and read back through presence-check accessors. No new node kind is
// introduced.
// ---------------------------------------------------------------------------

/// The certifier identity that stamped the certification (server-derived).
pub const CERTIFICATION_CERTIFIED_BY: &str = "_certification_certified_by";
/// When the certification was stamped (UTC milliseconds since Unix epoch).
pub const CERTIFICATION_CERTIFIED_AT: &str = "_certification_certified_at";
/// SHA-256 hex fingerprint of the reviewed semantic content. Its presence marks
/// the node as certified; a mismatch against the current content means stale.
pub const CERTIFICATION_FINGERPRINT: &str = "_certification_fingerprint";
/// Optional non-secret external review reference (a ticket ID or URL).
pub const CERTIFICATION_REF: &str = "_certification_ref";
/// Optional source instance a certification arrived from over cross-database
/// sync, so a remote certifier is not presented as locally authorized.
pub const CERTIFICATION_SOURCE_INSTANCE: &str = "_certification_source_instance";

/// A parsed certification read off a fact node's reserved `_certification_*`
/// properties.
///
/// A certification is an attestation that a fact was independently reviewed and
/// validated. It is inert to resolution — retrieval, ranking, dedup, consensus,
/// and decree behavior are unchanged whether or not a fact is certified. The
/// `fingerprint` pins the reviewed content: a certification is *current* while
/// the fact's content still hashes to it and *stale* once the content changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certification {
    /// Server-derived identity of the certifier.
    pub certified_by: String,
    /// When the certification was stamped (UTC milliseconds since Unix epoch).
    pub certified_at: i64,
    /// SHA-256 hex fingerprint of the reviewed semantic content.
    pub fingerprint: String,
    /// Optional non-secret external review reference (a ticket ID or URL).
    pub reference: Option<String>,
    /// Optional source instance recorded when the certification arrived over
    /// cross-database sync.
    pub source_instance: Option<String>,
}

/// Reads and validates the certification off a fact node's property map.
///
/// Returns `Ok(None)` when the node carries no `_certification_fingerprint`
/// (the presence marker). A present marker with a missing or wrong-typed field
/// is a loud error at the read boundary, not a silently-dropped certification.
///
/// Callers holding a [`SearchHit`] or [`RankedHit`] should use the accessors on
/// those types; this reads the certification off a raw property map, such as a
/// node subgraph exported during query resolution.
pub fn certification_from(properties: &HashMap<String, Value>) -> crate::Result<Option<Certification>> {
    let fingerprint = match properties.get(CERTIFICATION_FINGERPRINT) {
        None => return Ok(None),
        Some(Value::String(s)) => s.to_string(),
        Some(other) => {
            return Err(Error::InvalidCertification {
                reason: format!("`{CERTIFICATION_FINGERPRINT}` is not a string: {other:?}"),
            });
        }
    };

    let certified_by = match properties.get(CERTIFICATION_CERTIFIED_BY) {
        Some(Value::String(s)) => s.to_string(),
        Some(other) => {
            return Err(Error::InvalidCertification {
                reason: format!("`{CERTIFICATION_CERTIFIED_BY}` is not a string: {other:?}"),
            });
        }
        None => {
            return Err(Error::InvalidCertification {
                reason: format!("`{CERTIFICATION_CERTIFIED_BY}` is missing"),
            });
        }
    };

    let certified_at = match properties.get(CERTIFICATION_CERTIFIED_AT) {
        Some(Value::Int64(n)) => *n,
        Some(other) => {
            return Err(Error::InvalidCertification {
                reason: format!("`{CERTIFICATION_CERTIFIED_AT}` is not an integer: {other:?}"),
            });
        }
        None => {
            return Err(Error::InvalidCertification {
                reason: format!("`{CERTIFICATION_CERTIFIED_AT}` is missing"),
            });
        }
    };

    let reference = optional_certification_string(properties, CERTIFICATION_REF)?;
    let source_instance = optional_certification_string(properties, CERTIFICATION_SOURCE_INSTANCE)?;

    Ok(Some(Certification {
        certified_by,
        certified_at,
        fingerprint,
        reference,
        source_instance,
    }))
}

/// Reads an optional string-valued certification property, erroring loudly if
/// it is present with a non-string value.
fn optional_certification_string(properties: &HashMap<String, Value>, key: &str) -> crate::Result<Option<String>> {
    match properties.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.to_string())),
        Some(other) => Err(Error::InvalidCertification {
            reason: format!("`{key}` is not a string: {other:?}"),
        }),
    }
}

/// The fingerprint rule the engine writes today. A layer's metadata sentinel
/// records it once the layer's stored fingerprints follow it.
pub const FINGERPRINT_RULE_VERSION: i64 = 2;

/// The sentinel property that records [`FINGERPRINT_RULE_VERSION`]. A layer
/// without it still holds fingerprints from the earlier rule.
pub const FINGERPRINT_RULE_MARKER: &str = "fingerprint_rule";

/// The commit-source backfill the engine runs today. A layer's metadata sentinel records it once every live commit in
/// the layer has been brought to the source its own properties derive.
///
/// The marker test is equality. A build that finds another version runs the pass again, so a rollback and a
/// roll-forward re-cover whatever the other build wrote.
pub const COMMIT_SOURCE_BACKFILL_VERSION: i64 = 2;

/// The sentinel property that records [`COMMIT_SOURCE_BACKFILL_VERSION`]. A layer without it has not been backfilled.
pub const COMMIT_SOURCE_BACKFILL_MARKER: &str = "commit_source_backfill";

/// The actor on timeline entries the commit-source backfill writes.
pub const COMMIT_SOURCE_BACKFILL_ACTOR: &str = "backfill:commit-source";

/// The actor on the timeline entry that records a recovered certification.
pub const CERTIFICATION_RECOVERY_ACTOR: &str = "system:certification:recover";

/// Returns `true` when a property key or value is excluded from the earlier
/// content fingerprint. Excluded are every reserved (`_`-prefixed) property,
/// the non-prefixed engine metadata (`canonical_id` and the lifecycle
/// timestamps), and embedding vectors (engine-derived, and floats hash poorly).
///
/// Kept so conversion, recovery and the reverse command can still compute the
/// earlier fingerprint.
fn is_legacy_fingerprint_excluded(key: &str, value: &Value) -> bool {
    key.starts_with('_')
        || matches!(
            key,
            "canonical_id" | "created_at" | "updated_at" | "retired_at" | "inserted_at"
        )
        || matches!(value, Value::Vector(_))
}

/// Returns `true` when a property key or value is excluded from the content
/// fingerprint. Everything the earlier rule excluded stays excluded. The keys
/// the server recomputes on a write are excluded too, since a write that
/// changes no content must not turn a certification stale.
fn is_fingerprint_excluded(key: &str, value: &Value) -> bool {
    is_legacy_fingerprint_excluded(key, value) || crate::server_keys::is_recomputed_key(key)
}

/// Computes a deterministic SHA-256 hex fingerprint of a fact's reviewed
/// semantic content.
///
/// The fingerprint excludes engine metadata and the certification properties
/// themselves (see [`is_fingerprint_excluded`]), so stamping, re-stamping, or
/// revoking a certification never changes it, and neither do provenance, decree,
/// or embedding edits. It also excludes the recomputed keys, so a re-ingest of
/// identical content keeps a certification current. Included properties are
/// hashed in sorted key order (via a `BTreeMap`) so insertion order does not
/// matter. A change to any content property changes the fingerprint, which is
/// what makes a stored certification go stale.
pub fn content_fingerprint(label: &str, properties: &HashMap<String, Value>) -> String {
    fingerprint_with(label, properties, is_fingerprint_excluded)
}

/// Computes the fingerprint under the earlier rule, which also counted the
/// recomputed keys.
///
/// Only conversion, recovery and the reverse command call this. Nothing stamps
/// a certification with it.
pub fn legacy_content_fingerprint(label: &str, properties: &HashMap<String, Value>) -> String {
    fingerprint_with(label, properties, is_legacy_fingerprint_excluded)
}

/// Reads the stored certification fingerprint, or `None` when the node has no
/// string fingerprint.
fn stored_fingerprint(properties: &HashMap<String, Value>) -> Option<&str> {
    match properties.get(CERTIFICATION_FINGERPRINT) {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// Returns the fingerprint a certification should hold under the current rule,
/// when it holds one computed under the earlier rule.
///
/// This is the one pure conversion step. It returns `Some` only when the stored
/// fingerprint equals the earlier rule over these exact properties and differs
/// from the current rule. Any other stored value means the content changed or
/// the fingerprint is already current, so the certification is left alone. That
/// keeps every guard failing toward stale, never toward a false current.
pub fn converted_fingerprint(label: &str, properties: &HashMap<String, Value>) -> Option<String> {
    let stored = stored_fingerprint(properties)?;
    let current = content_fingerprint(label, properties);
    (stored != current && stored == legacy_content_fingerprint(label, properties)).then_some(current)
}

/// Returns the fingerprint a certification should hold under the earlier rule,
/// when it holds one computed under the current rule.
///
/// The mirror of [`converted_fingerprint`], for the reverse command.
pub fn reverted_fingerprint(label: &str, properties: &HashMap<String, Value>) -> Option<String> {
    let stored = stored_fingerprint(properties)?;
    let legacy = legacy_content_fingerprint(label, properties);
    (stored != legacy && stored == content_fingerprint(label, properties)).then_some(legacy)
}

/// Returns the fingerprint to re-stamp on a certification that is stale under
/// both rules, when its last certified snapshot proves the content is
/// unchanged.
///
/// The stored fingerprint must equal the earlier rule over the snapshot. The
/// current rule over the snapshot must equal the current rule over the node's
/// properties as they stand. Both must hold, or the certification stays stale.
pub fn recovered_fingerprint(
    label: &str,
    properties: &HashMap<String, Value>,
    snapshot: &HashMap<String, Value>,
) -> Option<String> {
    let stored = stored_fingerprint(properties)?;
    let current = content_fingerprint(label, properties);
    if stored == current || stored == legacy_content_fingerprint(label, properties) {
        return None;
    }
    if stored != legacy_content_fingerprint(label, snapshot) {
        return None;
    }
    (content_fingerprint(label, snapshot) == current).then_some(current)
}

/// Converts a received subgraph's certification fingerprint to the current
/// rule, in place. Returns `true` when it changed the fingerprint.
///
/// An import path calls this against the subgraph as received, before anything
/// adds or rewrites properties.
pub fn convert_subgraph_fingerprint(subgraph: &mut Subgraph) -> bool {
    let Some(fingerprint) = converted_fingerprint(&subgraph.label, &subgraph.properties) else {
        return false;
    };
    subgraph
        .properties
        .insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String(fingerprint.into()));
    true
}

fn fingerprint_with(label: &str, properties: &HashMap<String, Value>, excluded: fn(&str, &Value) -> bool) -> String {
    use sha2::{Digest, Sha256};

    let included: BTreeMap<&str, &Value> = properties
        .iter()
        .filter(|(k, v)| !excluded(k, v))
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    for (key, value) in included {
        hasher.update(b"\n");
        hasher.update(key.as_bytes());
        hasher.update(b"\x00");
        // grafeo `Value::Map` serializes from a `BTreeMap`, so JSON output is
        // stable across runs; excluded vectors keep floats out of the digest.
        let encoded = serde_json::to_vec(value).unwrap_or_default();
        hasher.update(&encoded);
    }
    format!("{:x}", hasher.finalize())
}

/// A single search result from vector, text, or hybrid search.
///
/// Score semantics differ by search type: distance for vector search,
/// BM25 score for text search, fused score for hybrid search. Scores
/// are not normalized across search types.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// The canonical ID of the matched node, if present.
    pub canonical_id: Option<String>,
    /// The Grafeo node ID of the matched node.
    pub node_id: grafeo::NodeId,
    /// The relevance/similarity score.
    pub score: f64,
    /// The node's label.
    pub label: String,
    /// The node's properties.
    pub properties: HashMap<String, Value>,
}

impl SearchHit {
    /// Returns `true` if this hit represents a materialized entity (one created
    /// by consensus materialization rather than direct user input).
    pub fn is_materialized(&self) -> bool {
        matches!(
            self.properties.get("_provenance_materialization_type"),
            Some(Value::String(_))
        )
    }

    /// Returns `true` if this hit represents an internalized entity (a
    /// user-initiated derived copy from a higher-authority layer).
    pub fn is_internalized(&self) -> bool {
        matches!(
            self.properties.get("_provenance_internalized_from_entity"),
            Some(Value::String(_))
        )
    }

    /// Returns `true` if this hit represents a decreed (pinned) fact.
    pub fn is_decree(&self) -> bool {
        matches!(self.properties.get("_decree_strength"), Some(Value::String(_)))
    }

    /// Returns the decree strength of this hit, or `None` if it is not a decree.
    ///
    /// A present but unrecognized `_decree_strength` value is a loud error.
    pub fn decree_strength(&self) -> crate::Result<Option<DecreeStrength>> {
        decree_strength_from(&self.properties)
    }

    /// Returns `true` if this hit is a binding decree.
    ///
    /// Fallible so an unrecognized `_decree_strength` surfaces loudly rather
    /// than silently answering `false`.
    pub fn is_binding(&self) -> crate::Result<bool> {
        Ok(matches!(self.decree_strength()?, Some(DecreeStrength::Binding)))
    }

    /// Returns `true` if this hit carries a certification (the reviewed-and-
    /// validated attestation), regardless of whether it is current or stale.
    pub fn is_certified(&self) -> bool {
        matches!(self.properties.get(CERTIFICATION_FINGERPRINT), Some(Value::String(_)))
    }

    /// Returns the parsed certification, or `None` if this hit is not certified.
    ///
    /// A present but malformed certification is a loud error.
    pub fn certification(&self) -> crate::Result<Option<Certification>> {
        certification_from(&self.properties)
    }

    /// Returns `true` when this hit is certified and its stored fingerprint
    /// still matches the current content — i.e. the certification is current,
    /// not stale. Recomputes the fingerprint from this hit's own content.
    ///
    /// Fallible so a malformed certification surfaces loudly rather than
    /// silently answering `false`.
    pub fn certification_is_current(&self) -> crate::Result<bool> {
        match self.certification()? {
            Some(cert) => Ok(cert.fingerprint == content_fingerprint(&self.label, &self.properties)),
            None => Ok(false),
        }
    }
}

/// Parameters for a vector similarity search.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorQuery {
    /// The property containing the vector index.
    pub property: String,
    /// The query vector to search for similar vectors.
    pub query_vector: Vec<f32>,
    /// Optional HNSW ef parameter for search quality.
    pub ef: Option<usize>,
}

/// Parameters for a text (BM25) search.
#[derive(Debug, Clone, PartialEq)]
pub struct TextQuery {
    /// The property containing the text index.
    pub property: String,
    /// The query text to search for.
    pub query_text: String,
}

/// Policy for fusing search results across layers and search types.
///
/// Determines how per-layer result lists are combined into a single ranked
/// result set during stage-2 (cross-layer) fusion.
pub enum RankingPolicy {
    /// Reciprocal Rank Fusion across layers. Each layer's result list is a
    /// source. Entities appearing in multiple layers get boosted.
    /// Deduplicates by `canonical_id`, keeping the highest-fused-score version.
    Rrf { k: usize },

    /// Weighted fusion across layers. Each layer's scores are normalized to
    /// \[0, 1\], then weighted by layer priority. The highest-priority layer
    /// gets `base_weight`; remaining weight is distributed proportionally.
    PriorityWeighted { base_weight: f64 },

    /// Pure relevance ranking. Scores normalized per-layer, sorted together.
    /// Layer priority is ignored. Deduplicates by `canonical_id`, keeping the
    /// highest-scoring version.
    RelevanceOnly,

    /// Backward compatibility fallback using conflict policy dedup semantics.
    ConflictPolicy(ConflictPolicy),
}

impl Default for RankingPolicy {
    fn default() -> Self {
        Self::Rrf { k: 60 }
    }
}

impl Clone for RankingPolicy {
    fn clone(&self) -> Self {
        match self {
            Self::Rrf { k } => Self::Rrf { k: *k },
            Self::PriorityWeighted { base_weight } => Self::PriorityWeighted {
                base_weight: *base_weight,
            },
            Self::RelevanceOnly => Self::RelevanceOnly,
            Self::ConflictPolicy(p) => Self::ConflictPolicy(p.clone()),
        }
    }
}

impl fmt::Debug for RankingPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rrf { k } => f.debug_struct("Rrf").field("k", k).finish(),
            Self::PriorityWeighted { base_weight } => f
                .debug_struct("PriorityWeighted")
                .field("base_weight", base_weight)
                .finish(),
            Self::RelevanceOnly => write!(f, "RelevanceOnly"),
            Self::ConflictPolicy(p) => f.debug_tuple("ConflictPolicy").field(p).finish(),
        }
    }
}

impl PartialEq for RankingPolicy {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Rrf { k: a }, Self::Rrf { k: b }) => a == b,
            (Self::PriorityWeighted { base_weight: a }, Self::PriorityWeighted { base_weight: b }) => a == b,
            (Self::RelevanceOnly, Self::RelevanceOnly) => true,
            (Self::ConflictPolicy(a), Self::ConflictPolicy(b)) => a == b,
            _ => false,
        }
    }
}

/// Policy for fusing text and vector results within a single layer (stage-1).
///
/// Only takes effect for hybrid searches (both `vector` and `text` set).
/// When only one search type is active, this is silently ignored.
pub enum PerLayerFusion {
    /// Reciprocal Rank Fusion. Text and vector result lists are fused using
    /// RRF with the given `k` parameter.
    Rrf { k: usize },

    /// Weighted fusion. Text and vector scores are normalized and combined
    /// using the given weights.
    Weighted { text_weight: f64, vector_weight: f64 },
}

impl Clone for PerLayerFusion {
    fn clone(&self) -> Self {
        match self {
            Self::Rrf { k } => Self::Rrf { k: *k },
            Self::Weighted {
                text_weight,
                vector_weight,
            } => Self::Weighted {
                text_weight: *text_weight,
                vector_weight: *vector_weight,
            },
        }
    }
}

impl fmt::Debug for PerLayerFusion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rrf { k } => f.debug_struct("Rrf").field("k", k).finish(),
            Self::Weighted {
                text_weight,
                vector_weight,
            } => f
                .debug_struct("Weighted")
                .field("text_weight", text_weight)
                .field("vector_weight", vector_weight)
                .finish(),
        }
    }
}

impl PartialEq for PerLayerFusion {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Rrf { k: a }, Self::Rrf { k: b }) => a == b,
            (
                Self::Weighted {
                    text_weight: tw_a,
                    vector_weight: vw_a,
                },
                Self::Weighted {
                    text_weight: tw_b,
                    vector_weight: vw_b,
                },
            ) => tw_a == tw_b && vw_a == vw_b,
            _ => false,
        }
    }
}

/// Policy for post-fusion diversity reranking using Maximal Marginal Relevance.
///
/// When set on a [`SearchRequest`], the fused result set is reranked to balance
/// relevance with diversity. Requires a vector query — requests with diversity
/// but no vector query are rejected.
#[derive(Debug, Clone, PartialEq)]
pub struct DiversityPolicy {
    /// Balance between relevance (1.0) and diversity (0.0).
    /// Default: 0.5.
    pub lambda: f64,
    /// Number of candidates to consider before MMR selection.
    /// When set, each layer returns `fetch_k` candidates instead of `k`.
    /// Default (when `None`): `k * 4`.
    pub fetch_k: Option<usize>,
}

impl Default for DiversityPolicy {
    fn default() -> Self {
        Self {
            lambda: 0.5,
            fetch_k: None,
        }
    }
}

/// Policy for post-fusion one-hop graph expansion.
///
/// After cross-layer fusion, each surviving hit's layer-local `MENTIONS` /
/// `RELATES_TO` neighbors are injected as discounted candidates
/// (`decay` × the anchor's fused score), capped at `max_per_anchor` per anchor
/// and deduped by `canonical_id`. Expansion runs pre-MMR, so diversity reranks
/// the union of direct hits and injected neighbors.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpansionPolicy {
    /// Multiplier applied to an anchor's fused score to score its neighbors
    /// (0.0–1.0). Lower values rank neighbors further below direct hits.
    pub decay: f64,
    /// Maximum number of neighbors injected per anchoring hit.
    pub max_per_anchor: usize,
}

/// Per-instance graph-expansion configuration, cached on the running server
/// and persisted as a singleton registry node.
///
/// `enabled` is the gate; `decay` / `max_per_anchor` are the [`ExpansionPolicy`]
/// parameters applied when the gate is on. The default is ON with `decay` and
/// `max_per_anchor` chosen by the validation harness
/// (`benches/expansion_validation.rs`), which measured expansion as net-positive
/// on recall (and precision) within the latency bound before the gate was
/// flipped — so the on-by-default values are validated, not hand-picked.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphExpansionConfig {
    /// Whether search-time graph expansion runs by default on this instance.
    pub enabled: bool,
    /// Decay multiplier for injected neighbors (0.0–1.0).
    pub decay: f64,
    /// Maximum neighbors injected per anchoring hit.
    pub max_per_anchor: usize,
}

impl Default for GraphExpansionConfig {
    fn default() -> Self {
        // ON by default. The decay/cap come from the validation harness's
        // recommended grid point, and the gate was flipped on only because that
        // run was net-positive on recall within the precision/latency bounds.
        Self {
            enabled: true,
            decay: 0.3,
            max_per_anchor: 3,
        }
    }
}

impl GraphExpansionConfig {
    /// Resolves the instance config into an [`ExpansionPolicy`], or `None` when
    /// expansion is disabled.
    pub fn to_policy(&self) -> Option<ExpansionPolicy> {
        self.enabled.then_some(ExpansionPolicy {
            decay: self.decay,
            max_per_anchor: self.max_per_anchor,
        })
    }
}

/// A per-request override of the instance graph-expansion config.
///
/// When present on a [`SearchRequest`] it is authoritative (precedence:
/// per-request override > instance config > convention default).
/// `enabled=false` forces expansion off for this request; `enabled=true` forces
/// it on, using the supplied `decay` / `max_per_anchor` or falling back to the
/// instance config's values for any omitted field.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpansionRequest {
    /// Whether expansion runs for this request.
    pub enabled: bool,
    /// Decay override; falls back to the instance config when `None`.
    pub decay: Option<f64>,
    /// Per-anchor cap override; falls back to the instance config when `None`.
    pub max_per_anchor: Option<usize>,
}

impl ExpansionRequest {
    /// Resolves this override into an effective [`ExpansionPolicy`] against the
    /// instance config, or `None` when the request disables expansion.
    pub fn resolve(&self, config: &GraphExpansionConfig) -> Option<ExpansionPolicy> {
        self.enabled.then(|| ExpansionPolicy {
            decay: self.decay.unwrap_or(config.decay),
            max_per_anchor: self.max_per_anchor.unwrap_or(config.max_per_anchor),
        })
    }
}

/// A composable search request specifying what to search and how to rank.
///
/// At least one of `vector` or `text` must be set. When both are set, the
/// search is hybrid: each layer runs both searches internally and fuses them
/// before cross-layer ranking.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchRequest {
    /// Label to search (e.g., "Memory", "Fact").
    pub label: String,
    /// Optional vector similarity query.
    pub vector: Option<VectorQuery>,
    /// Optional text (BM25) query.
    pub text: Option<TextQuery>,
    /// Maximum results to return.
    pub k: usize,
    /// How to fuse results across layers (stage-2).
    pub ranking: RankingPolicy,
    /// How to fuse text and vector results within each layer (stage-1).
    /// `None` uses the default (RRF k=60). Silently ignored for non-hybrid searches.
    pub per_layer_fusion: Option<PerLayerFusion>,
    /// When `true`, bypass provenance-chain dedup and return all authority
    /// levels (materialized entities and their source entities) as independent
    /// hits. Useful for audit and debugging. Default: `false`.
    pub include_derivations: bool,
    /// Optional post-fusion diversity reranking. When set, the fused result set
    /// is reranked using MMR to balance relevance with diversity. Runs after
    /// stage-2 cross-layer fusion and provenance dedup.
    pub diversity: Option<DiversityPolicy>,
    /// Optional per-request override of the instance graph-expansion config.
    /// When `None`, the instance config decides. When set, it is authoritative
    /// and can force expansion on (with its own decay/cap) or off.
    pub expansion: Option<ExpansionRequest>,
    /// Optional property filter. Both the text and the vector leg score only nodes that match it.
    pub filter: Option<MetadataFilter>,
}

/// A single search result with cross-layer fused score and source layer info.
///
/// Unlike [`SearchHit`], the `score` is always the fused score (not a raw
/// per-index score), so it is comparable across all hits in the result set.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedHit {
    /// The canonical ID of the matched node, if present.
    pub canonical_id: Option<String>,
    /// The Grafeo node ID of the matched node.
    pub node_id: grafeo::NodeId,
    /// The fused relevance score, comparable across all hits.
    pub score: f64,
    /// The node's label.
    pub label: String,
    /// The node's properties.
    pub properties: HashMap<String, Value>,
    /// The layer this hit came from.
    pub source_layer: LayerId,
    /// The priority of the source layer.
    pub source_priority: Priority,
}

impl RankedHit {
    /// Returns `true` if this hit represents a materialized entity (one created
    /// by consensus materialization rather than direct user input).
    pub fn is_materialized(&self) -> bool {
        matches!(
            self.properties.get("_provenance_materialization_type"),
            Some(Value::String(_))
        )
    }

    /// Returns `true` if this hit represents an internalized entity (a
    /// user-initiated derived copy from a higher-authority layer).
    pub fn is_internalized(&self) -> bool {
        matches!(
            self.properties.get("_provenance_internalized_from_entity"),
            Some(Value::String(_))
        )
    }

    /// Returns `true` if this hit represents a decreed (pinned) fact.
    pub fn is_decree(&self) -> bool {
        matches!(self.properties.get("_decree_strength"), Some(Value::String(_)))
    }

    /// Returns the decree strength of this hit, or `None` if it is not a decree.
    ///
    /// A present but unrecognized `_decree_strength` value is a loud error.
    pub fn decree_strength(&self) -> crate::Result<Option<DecreeStrength>> {
        decree_strength_from(&self.properties)
    }

    /// Returns `true` if this hit is a binding decree.
    ///
    /// Fallible so an unrecognized `_decree_strength` surfaces loudly rather
    /// than silently answering `false`.
    pub fn is_binding(&self) -> crate::Result<bool> {
        Ok(matches!(self.decree_strength()?, Some(DecreeStrength::Binding)))
    }

    /// Returns `true` if this hit carries a certification (the reviewed-and-
    /// validated attestation), regardless of whether it is current or stale.
    pub fn is_certified(&self) -> bool {
        matches!(self.properties.get(CERTIFICATION_FINGERPRINT), Some(Value::String(_)))
    }

    /// Returns the parsed certification, or `None` if this hit is not certified.
    ///
    /// A present but malformed certification is a loud error.
    pub fn certification(&self) -> crate::Result<Option<Certification>> {
        certification_from(&self.properties)
    }

    /// Returns `true` when this hit is certified and its stored fingerprint
    /// still matches the current content — i.e. the certification is current,
    /// not stale. Recomputes the fingerprint from this hit's own content.
    ///
    /// Fallible so a malformed certification surfaces loudly rather than
    /// silently answering `false`.
    pub fn certification_is_current(&self) -> crate::Result<bool> {
        match self.certification()? {
            Some(cert) => Ok(cert.fingerprint == content_fingerprint(&self.label, &self.properties)),
            None => Ok(false),
        }
    }
}

// ---------------------------------------------------------------------------
// Search explain: per-stage scoring breakdown, populated only when a search
// is run with explain requested.
// ---------------------------------------------------------------------------

/// Classifies how a search-explain hit relates to the query, relative to the
/// fused direct-search result set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitClassification {
    /// Matched directly by the search query and cross-layer fusion.
    Direct,
    /// A consensus-materialized or internalized derivative of a source entity
    /// (see [`RankedHit::is_materialized`] / [`RankedHit::is_internalized`]).
    Derived,
    /// Injected by search-time graph expansion; not matched by the query itself.
    Expanded,
}

/// Stage-1 (within-layer) fusion breakdown for one hit, captured during the
/// actual scoring pass. Carries the fusion method and params actually in
/// force — an RRF/Weighted contribution is uninterpretable without them.
///
/// `*_contribution` is `None` when that source produced no results (missing
/// index, or the request didn't query it) and `Some` otherwise, including
/// `Some(0.0)` for "queried but contributed nothing to the fused score."
#[derive(Debug, Clone, PartialEq)]
pub enum PerLayerFusionExplain {
    Rrf {
        k: usize,
        text_contribution: Option<f64>,
        vector_contribution: Option<f64>,
    },
    Weighted {
        text_weight: f64,
        vector_weight: f64,
        text_contribution: Option<f64>,
        vector_contribution: Option<f64>,
    },
}

/// Stage-2 (cross-layer) fusion breakdown for one hit, captured during the
/// actual scoring pass. `layer_contributions` lists only the layers that
/// actually carried this hit's `canonical_id`, each with that layer's
/// contribution to the fused score.
#[derive(Debug, Clone, PartialEq)]
pub enum CrossLayerFusionExplain {
    Rrf {
        k: usize,
        layer_contributions: Vec<(LayerId, f64)>,
    },
    PriorityWeighted {
        base_weight: f64,
        layer_contributions: Vec<(LayerId, f64)>,
    },
    RelevanceOnly {
        layer_contributions: Vec<(LayerId, f64)>,
    },
    /// [`RankingPolicy::ConflictPolicy`] has no per-source decomposition (it's
    /// a priority/recency winner-take-all dedup, not a summed score) — the
    /// winning hit's own score is reported as-is.
    ConflictPolicy {
        contribution: f64,
    },
}

/// Graph-expansion provenance for an [`HitClassification::Expanded`] hit.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpansionExplain {
    /// The `canonical_id` of the fused hit used as the expansion anchor.
    pub anchor_canonical_id: String,
    /// The decay multiplier applied to the anchor's fused score.
    pub decay: f64,
    /// The resulting score: `decay * anchor.score`.
    pub discount: f64,
}

/// Per-stage scoring breakdown for one search hit, returned only when
/// explain is requested.
#[derive(Debug, Clone, PartialEq)]
pub struct HitExplain {
    /// Raw BM25 text score, when a text query was part of the search.
    pub text_score: Option<f64>,
    /// Raw vector similarity score, when a vector query was part of the search.
    pub vector_score: Option<f64>,
    /// Stage-1 fusion breakdown. `None` when the search was not hybrid (only
    /// one of text/vector was queried, so no within-layer fusion happened).
    pub per_layer_fusion: Option<PerLayerFusionExplain>,
    /// Stage-2 (cross-layer) fusion breakdown. `None` for an
    /// [`HitClassification::Expanded`] hit — expansion neighbors are injected
    /// by graph traversal after cross-layer fusion runs, so they never go
    /// through it.
    pub cross_layer_fusion: Option<CrossLayerFusionExplain>,
    /// Anchor/decay/discount, present only for [`HitClassification::Expanded`] hits.
    pub expansion: Option<ExpansionExplain>,
    /// Whether this hit was matched directly, is a derived entity, or was
    /// injected by graph expansion.
    pub classification: HitClassification,
}

/// Decomposes a fused score into each source's contribution, using the exact
/// formula [`grafeo_core::index::text::fuse_results`] applies for `method`.
///
/// Given the same `sources` and `method` already passed to `fuse_results`,
/// summing the per-source contributions for a given node reproduces its
/// fused score exactly (same arithmetic, same inputs) — this is what lets
/// explain mode report a faithful per-source breakdown rather than an
/// approximation. Returns one map per source (same order/length as
/// `sources`), keyed by `NodeId`, holding that source's contribution to each
/// node's fused score.
pub fn decompose_fusion_contributions(
    sources: &[Vec<(grafeo::NodeId, f64)>],
    method: &grafeo_core::index::text::FusionMethod,
) -> Vec<HashMap<grafeo::NodeId, f64>> {
    use grafeo_core::index::text::FusionMethod;

    match method {
        FusionMethod::Rrf { k } => sources
            .iter()
            .map(|source| {
                source
                    .iter()
                    .enumerate()
                    .map(|(rank, (node_id, _score))| (*node_id, 1.0 / (*k as f64 + (rank + 1) as f64)))
                    .collect()
            })
            .collect(),
        FusionMethod::Weighted { weights } => sources
            .iter()
            .enumerate()
            .map(|(i, source)| {
                if source.is_empty() {
                    return HashMap::new();
                }
                let weight = weights.get(i).copied().unwrap_or(1.0 / sources.len() as f64);
                let min_score = source.iter().map(|(_, s)| *s).fold(f64::INFINITY, f64::min);
                let max_score = source.iter().map(|(_, s)| *s).fold(f64::NEG_INFINITY, f64::max);
                let range = max_score - min_score;
                source
                    .iter()
                    .map(|(node_id, score)| {
                        let normalized = if range > f64::EPSILON {
                            (score - min_score) / range
                        } else {
                            1.0
                        };
                        (*node_id, weight * normalized)
                    })
                    .collect()
            })
            .collect(),
        // FusionMethod is #[non_exhaustive]; fall back to the raw per-source
        // score as its own "contribution" for any future variant.
        _ => sources.iter().map(|source| source.iter().copied().collect()).collect(),
    }
}

/// Result of importing a [`Subgraph`] into a layer.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportResult {
    /// The canonical ID of the imported node.
    pub canonical_id: String,
    /// Number of edges successfully imported.
    pub edges_imported: usize,
    /// Edges dropped because their target canonical IDs were not found in the
    /// destination layer. Each entry is `(target_canonical_id, edge_type)`.
    pub dropped_edges: Vec<(String, String)>,
    /// How many commit copies arrived carrying a `_coord_source` that the copy did not keep, because it was dropped or
    /// replaced by the value the copy's own properties derive. It is 0 or 1 for one node.
    pub discarded_commit_sources: usize,
}

/// A single result row from a federated query, annotated with its source layer.
#[derive(Debug, Clone, PartialEq)]
pub struct LayeredEntity {
    /// The layer this row came from.
    pub layer: LayerId,
    /// The priority of the source layer.
    pub priority: Priority,
    /// The row values (column order matches [`LayeredQueryResult::columns`]).
    pub row: Vec<Value>,
}

/// A single layer-local candidate for consensus evaluation.
///
/// Produced by scanning user layers for one `canonical_id`. The properties
/// match the exported node properties for that layer and therefore exclude the
/// top-level `canonical_id` field.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsensusCandidate {
    /// The layer the candidate was found in.
    pub layer: LayerId,
    /// The priority of the source layer.
    pub priority: Priority,
    /// The canonical ID shared by all candidates in the scan.
    pub canonical_id: String,
    /// The node label in the source layer.
    pub label: String,
    /// Node properties exported from the source layer.
    pub properties: HashMap<String, Value>,
}

/// Configuration for consensus quorum evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusConfig {
    /// Minimum number of agreeing layers required to form consensus.
    pub quorum_k: usize,
    /// Minimum number of matching layers required before consensus is evaluated.
    pub min_layers: usize,
}

impl Default for ConsensusConfig {
    fn default() -> Self {
        Self {
            quorum_k: 2,
            min_layers: 2,
        }
    }
}

/// The outcome of evaluating consensus for a single canonical ID.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsensusDecision {
    /// The canonical ID that was evaluated.
    pub canonical_id: String,
    /// The total number of matching user layers that contained the entity.
    pub total_layers: usize,
    /// The quorum threshold used for evaluation.
    pub quorum_k: usize,
    /// The minimum layer count required before quorum is considered.
    pub min_layers: usize,
    /// Whether the winning agreement group satisfied the configured quorum.
    pub quorum_met: bool,
    /// The label shared by the winning agreement group, if any candidates existed.
    pub label: Option<String>,
    /// The normalized properties for the winning agreement group when quorum is met.
    pub properties: Option<HashMap<String, Value>>,
    /// The layers that belong to the winning agreement group.
    pub agreeing_layers: Vec<LayerId>,
    /// The layers that disagree with the winning agreement group when quorum is met.
    pub dissenting_layers: Vec<LayerId>,
}

/// A group of layers that agree on the same label and normalized properties
/// for a single `canonical_id`.
///
/// Produced by [`ConflictReport`] to expose all agreement groups, not just the
/// deterministic winner.
#[derive(Debug, Clone, PartialEq)]
pub struct AgreementGroup {
    /// The node label shared by all members of this group.
    pub label: String,
    /// The normalized properties shared by all members (system fields excluded).
    pub properties: HashMap<String, Value>,
    /// The layers in this group, ordered by priority (highest first).
    pub layers: Vec<LayerId>,
    /// Number of layers in this group.
    pub layer_count: usize,
    /// Whether this group is the deterministic winner.
    pub is_winner: bool,
}

/// A structured conflict report for a single `canonical_id` across all
/// non-shared layers.
///
/// Unlike [`ConsensusDecision`], which only exposes the winning group and
/// dissenting layer IDs, a `ConflictReport` breaks down every agreement group
/// with its label, normalized properties, and member layers. This enables
/// callers to answer "what does each faction believe?"
#[derive(Debug, Clone, PartialEq)]
pub struct ConflictReport {
    /// The canonical ID that was evaluated.
    pub canonical_id: String,
    /// Total user layers that contained the entity.
    pub total_layers: usize,
    /// The quorum configuration used.
    pub config: ConsensusConfig,
    /// Whether the winning group met quorum.
    pub quorum_met: bool,
    /// All agreement groups, sorted by the deterministic tiebreaker.
    /// `groups[0]` is always the winner (if any groups exist).
    pub groups: Vec<AgreementGroup>,
    /// The flat consensus decision for backward compatibility.
    pub decision: ConsensusDecision,
}

/// Results from a cascading materialization. Contains one entry per tier
/// where materialization occurred, ordered from lowest (most-specific)
/// tier to highest (most-general).
#[derive(Debug, Clone)]
pub struct CascadeMaterializationResult {
    /// One `(decision, import_result)` per tier that materialized.
    pub tiers: Vec<(ConsensusDecision, ImportResult)>,
}

/// Outcome of re-evaluating consensus after a source entity update.
#[derive(Debug, Clone)]
pub enum RematerializationOutcome {
    /// Consensus still holds; materialized entity updated. May cascade.
    Updated(CascadeMaterializationResult),
    /// Consensus broke; materialized entity retired at each listed layer.
    Retired(Vec<LayerId>),
    /// No prior materialized entity existed for this canonical_id.
    NoChange,
}

/// The result of a federated query across multiple layers.
#[derive(Debug, Clone)]
pub struct LayeredQueryResult {
    /// Column names from the RETURN clause (shared across all entities).
    pub columns: Vec<String>,
    /// Deduplicated, layer-annotated result entities.
    pub entities: Vec<LayeredEntity>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_id_rejects_empty() {
        let result = LayerId::new("");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("must not be empty"));
    }

    #[test]
    fn layer_id_accepts_valid() {
        let id = LayerId::new("alice").unwrap();
        assert_eq!(id.as_str(), "alice");
        assert_eq!(id.to_string(), "alice");
    }

    #[test]
    fn layer_id_equality_and_hash() {
        use std::collections::HashSet;
        let a = LayerId::new("shared").unwrap();
        let b = LayerId::new("shared").unwrap();
        assert_eq!(a, b);

        let mut set = HashSet::new();
        set.insert(a);
        assert!(set.contains(&b));
    }

    #[test]
    fn priority_ordering() {
        let high = Priority::new(0);
        let low = Priority::new(10);
        assert!(high < low);
    }

    #[test]
    fn priority_default_is_zero() {
        assert_eq!(Priority::default().value(), 0);
    }

    #[test]
    fn conflict_policy_default() {
        assert_eq!(ConflictPolicy::default(), ConflictPolicy::HigherPriorityWins);
    }

    #[test]
    fn ranking_policy_default_is_rrf() {
        assert_eq!(RankingPolicy::default(), RankingPolicy::Rrf { k: 60 });
    }

    #[test]
    fn graph_expansion_config_default_is_on() {
        let cfg = GraphExpansionConfig::default();
        assert!(cfg.enabled);
        assert_eq!(
            cfg.to_policy(),
            Some(ExpansionPolicy {
                decay: 0.3,
                max_per_anchor: 3,
            })
        );
    }

    #[test]
    fn graph_expansion_config_enabled_yields_policy() {
        let cfg = GraphExpansionConfig {
            enabled: true,
            decay: 0.4,
            max_per_anchor: 6,
        };
        assert_eq!(
            cfg.to_policy(),
            Some(ExpansionPolicy {
                decay: 0.4,
                max_per_anchor: 6,
            })
        );
    }

    #[test]
    fn expansion_request_disabled_overrides_enabled_config() {
        let cfg = GraphExpansionConfig {
            enabled: true,
            decay: 0.5,
            max_per_anchor: 3,
        };
        let req = ExpansionRequest {
            enabled: false,
            decay: None,
            max_per_anchor: None,
        };
        assert_eq!(req.resolve(&cfg), None);
    }

    #[test]
    fn expansion_request_enabled_overrides_disabled_config_and_falls_back() {
        let cfg = GraphExpansionConfig {
            enabled: false,
            decay: 0.5,
            max_per_anchor: 3,
        };
        // enabled with no params: falls back to the config's decay/cap.
        let req = ExpansionRequest {
            enabled: true,
            decay: None,
            max_per_anchor: None,
        };
        assert_eq!(
            req.resolve(&cfg),
            Some(ExpansionPolicy {
                decay: 0.5,
                max_per_anchor: 3,
            })
        );
        // explicit params win over the config fallback.
        let req = ExpansionRequest {
            enabled: true,
            decay: Some(0.9),
            max_per_anchor: Some(1),
        };
        assert_eq!(
            req.resolve(&cfg),
            Some(ExpansionPolicy {
                decay: 0.9,
                max_per_anchor: 1,
            })
        );
    }

    #[test]
    fn search_request_hybrid() {
        let req = SearchRequest {
            label: "Memory".to_string(),
            vector: Some(VectorQuery {
                property: "embedding".to_string(),
                query_vector: vec![0.1, 0.2, 0.3],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "content".to_string(),
                query_text: "hello world".to_string(),
            }),
            k: 10,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        };
        assert!(req.vector.is_some());
        assert!(req.text.is_some());
        assert_eq!(req.k, 10);
    }

    #[test]
    fn search_request_vector_only() {
        let req = SearchRequest {
            label: "Fact".to_string(),
            vector: Some(VectorQuery {
                property: "embedding".to_string(),
                query_vector: vec![1.0, 2.0],
                ef: Some(128),
            }),
            text: None,
            k: 5,
            ranking: RankingPolicy::RelevanceOnly,
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        };
        assert!(req.vector.is_some());
        assert!(req.text.is_none());
    }

    #[test]
    fn search_request_text_only() {
        let req = SearchRequest {
            label: "Fact".to_string(),
            vector: None,
            text: Some(TextQuery {
                property: "content".to_string(),
                query_text: "search term".to_string(),
            }),
            k: 20,
            ranking: RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            per_layer_fusion: None,
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        };
        assert!(req.text.is_some());
        assert!(req.vector.is_none());
    }

    #[test]
    fn ranked_hit_includes_source_info() {
        let layer = LayerId::new("private").unwrap();
        let priority = Priority::new(10);
        let hit = RankedHit {
            canonical_id: Some("entity-1".to_string()),
            node_id: grafeo::NodeId(42),
            score: 0.85,
            label: "Memory".to_string(),
            properties: HashMap::new(),
            source_layer: layer.clone(),
            source_priority: priority,
        };
        assert_eq!(hit.source_layer, layer);
        assert_eq!(hit.source_priority, priority);
        assert_eq!(hit.score, 0.85);
    }

    #[test]
    fn per_layer_fusion_rrf_clone_debug_eq() {
        let a = PerLayerFusion::Rrf { k: 30 };
        let b = a.clone();
        assert_eq!(a, b);
        let dbg = format!("{:?}", a);
        assert!(dbg.contains("Rrf"));
        assert!(dbg.contains("30"));
    }

    #[test]
    fn per_layer_fusion_weighted_clone_debug_eq() {
        let a = PerLayerFusion::Weighted {
            text_weight: 0.7,
            vector_weight: 0.3,
        };
        let b = a.clone();
        assert_eq!(a, b);
        let dbg = format!("{:?}", a);
        assert!(dbg.contains("Weighted"));
        assert!(dbg.contains("0.7"));
        assert!(dbg.contains("0.3"));
    }

    #[test]
    fn per_layer_fusion_variants_not_equal() {
        let rrf = PerLayerFusion::Rrf { k: 60 };
        let weighted = PerLayerFusion::Weighted {
            text_weight: 0.5,
            vector_weight: 0.5,
        };
        assert_ne!(rrf, weighted);
    }

    #[test]
    fn search_request_with_per_layer_fusion() {
        let req = SearchRequest {
            label: "Memory".to_string(),
            vector: Some(VectorQuery {
                property: "embedding".to_string(),
                query_vector: vec![0.1, 0.2],
                ef: None,
            }),
            text: Some(TextQuery {
                property: "content".to_string(),
                query_text: "test".to_string(),
            }),
            k: 10,
            ranking: RankingPolicy::default(),
            per_layer_fusion: Some(PerLayerFusion::Weighted {
                text_weight: 0.8,
                vector_weight: 0.2,
            }),
            include_derivations: false,
            diversity: None,
            expansion: None,
            filter: None,
        };
        assert!(req.per_layer_fusion.is_some());
        assert_eq!(
            req.per_layer_fusion,
            Some(PerLayerFusion::Weighted {
                text_weight: 0.8,
                vector_weight: 0.2,
            })
        );
    }

    // ── DiversityPolicy tests ────────────────────────────────────────

    #[test]
    fn diversity_policy_default() {
        let dp = DiversityPolicy::default();
        assert_eq!(dp.lambda, 0.5);
        assert_eq!(dp.fetch_k, None);
    }

    #[test]
    fn diversity_policy_clone_eq() {
        let a = DiversityPolicy {
            lambda: 0.7,
            fetch_k: Some(40),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn search_request_with_diversity() {
        let req = SearchRequest {
            label: "Memory".to_string(),
            vector: Some(VectorQuery {
                property: "embedding".to_string(),
                query_vector: vec![0.1, 0.2],
                ef: None,
            }),
            text: None,
            k: 10,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: Some(DiversityPolicy::default()),
            expansion: None,
            filter: None,
        };
        let cloned = req.clone();
        assert_eq!(req, cloned);
        assert_eq!(req.diversity.unwrap().lambda, 0.5);
    }

    // ── TierName tests ──────────────────────────────────────────────

    #[test]
    fn tier_name_rejects_empty() {
        let result = TierName::new("");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("must not be empty"));
    }

    #[test]
    fn tier_name_rejects_invalid_chars() {
        assert!(TierName::new("has space").is_err());
        assert!(TierName::new("has/slash").is_err());
        assert!(TierName::new("Uppercase").is_err());
        assert!(TierName::new("dot.name").is_err());
    }

    #[test]
    fn tier_name_accepts_valid() {
        assert!(TierName::new("user").is_ok());
        assert!(TierName::new("my-tier").is_ok());
        assert!(TierName::new("tier_2").is_ok());
        assert!(TierName::new("shared").is_ok());
    }

    #[test]
    fn tier_name_display() {
        let name = TierName::new("shared").unwrap();
        assert_eq!(name.to_string(), "shared");
        assert_eq!(name.as_str(), "shared");
    }

    // ── TierHierarchy construction tests ────────────────────────────

    #[test]
    fn hierarchy_rejects_empty() {
        let result = TierHierarchy::new(vec![]);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("at least one tier"));
    }

    #[test]
    fn hierarchy_rejects_duplicates() {
        let shared = TierName::new("shared").unwrap();
        let result = TierHierarchy::new(vec![shared.clone(), shared]);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("duplicate"));
    }

    #[test]
    fn hierarchy_accepts_single_tier() {
        let h = TierHierarchy::new(vec![TierName::new("shared").unwrap()]).unwrap();
        assert_eq!(h.len(), 1);
        assert!(!h.is_empty());
    }

    #[test]
    fn hierarchy_accepts_multi_tier() {
        let h = TierHierarchy::new(vec![
            TierName::new("shared").unwrap(),
            TierName::new("language").unwrap(),
            TierName::new("project").unwrap(),
            TierName::new("user").unwrap(),
        ])
        .unwrap();
        assert_eq!(h.len(), 4);
    }

    // ── Priority derivation tests ───────────────────────────────────

    #[test]
    fn hierarchy_priority_of_first_is_zero() {
        let shared = TierName::new("shared").unwrap();
        let h = TierHierarchy::new(vec![shared.clone(), TierName::new("user").unwrap()]).unwrap();
        assert_eq!(h.priority_of(&shared), Some(Priority::new(0)));
    }

    #[test]
    fn hierarchy_priority_of_last() {
        let user = TierName::new("user").unwrap();
        let h = TierHierarchy::new(vec![
            TierName::new("shared").unwrap(),
            TierName::new("language").unwrap(),
            TierName::new("project").unwrap(),
            user.clone(),
        ])
        .unwrap();
        assert_eq!(h.priority_of(&user), Some(Priority::new(3)));
    }

    #[test]
    fn hierarchy_priority_of_absent_is_none() {
        let h = TierHierarchy::new(vec![TierName::new("shared").unwrap()]).unwrap();
        let unknown = TierName::new("unknown").unwrap();
        assert_eq!(h.priority_of(&unknown), None);
    }

    // ── Lock-on-first-use validation tests ──────────────────────────

    fn tier(name: &str) -> TierName {
        TierName::new(name).unwrap()
    }

    fn hierarchy(names: &[&str]) -> TierHierarchy {
        TierHierarchy::new(names.iter().map(|n| tier(n)).collect()).unwrap()
    }

    fn data_set(names: &[&str]) -> HashSet<TierName> {
        names.iter().map(|n| tier(n)).collect()
    }

    #[test]
    fn validate_identical_hierarchies_ok() {
        let locked = hierarchy(&["shared", "language", "project", "user"]);
        let proposed = hierarchy(&["shared", "language", "project", "user"]);
        let data = data_set(&["shared", "language", "project", "user"]);
        assert!(proposed.validate_against(&locked, &data).is_ok());
    }

    #[test]
    fn validate_adding_new_empty_tier_ok() {
        let locked = hierarchy(&["shared", "user"]);
        let proposed = hierarchy(&["shared", "language", "user"]);
        let data = data_set(&["shared", "user"]);
        assert!(proposed.validate_against(&locked, &data).is_ok());
    }

    #[test]
    fn validate_removing_empty_tier_ok() {
        let locked = hierarchy(&["shared", "language", "user"]);
        let proposed = hierarchy(&["shared", "user"]);
        let data = data_set(&["shared", "user"]);
        assert!(proposed.validate_against(&locked, &data).is_ok());
    }

    #[test]
    fn validate_missing_tier_with_data_fails() {
        let locked = hierarchy(&["shared", "language", "user"]);
        let proposed = hierarchy(&["shared", "user"]);
        let data = data_set(&["shared", "language", "user"]);
        let err = proposed.validate_against(&locked, &data).unwrap_err();
        assert!(err.to_string().contains("language"));
        assert!(err.to_string().contains("has data"));
    }

    #[test]
    fn validate_reordered_tiers_with_data_fails() {
        let locked = hierarchy(&["shared", "language", "project", "user"]);
        let proposed = hierarchy(&["shared", "project", "language", "user"]);
        let data = data_set(&["language", "project"]);
        let err = proposed.validate_against(&locked, &data).unwrap_err();
        assert!(err.to_string().contains("reordered"));
    }

    #[test]
    fn validate_reordering_tier_without_data_ok() {
        let locked = hierarchy(&["shared", "language", "project", "user"]);
        let proposed = hierarchy(&["shared", "project", "language", "user"]);
        // Only "shared" and "user" have data; "language" and "project" are empty.
        let data = data_set(&["shared", "user"]);
        assert!(proposed.validate_against(&locked, &data).is_ok());
    }

    #[test]
    fn validate_no_tiers_with_data_allows_anything() {
        let locked = hierarchy(&["shared", "language", "user"]);
        let proposed = hierarchy(&["org", "team", "contributor"]);
        let data = data_set(&[]);
        assert!(proposed.validate_against(&locked, &data).is_ok());
    }

    #[test]
    fn validate_missing_tier_error_message() {
        let locked = hierarchy(&["shared", "project", "user"]);
        let proposed = hierarchy(&["shared", "user"]);
        let data = data_set(&["project"]);
        let err = proposed.validate_against(&locked, &data).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("project"));
        assert!(msg.contains("has data but is not in the configured hierarchy"));
    }

    #[test]
    fn provenance_new_has_no_transfer_history() {
        let layer = LayerId::new("alice").unwrap();
        let prov = Provenance::new(layer, "alice", 1_000_000);
        assert!(prov.promoted_from.is_none());
        assert!(prov.promoted_by.is_none());
        assert!(prov.demoted_from.is_none());
        assert!(prov.demoted_by.is_none());
        assert!(prov.transferred_at.is_none());
        assert!(prov.agreeing_layers.is_empty());
        assert!(prov.dissenting_layers.is_empty());
    }

    #[test]
    fn provenance_new_has_no_internalization_history() {
        let layer = LayerId::new("alice").unwrap();
        let prov = Provenance::new(layer, "alice", 1_000_000);
        assert!(prov.internalized_from_entity.is_none());
        assert!(prov.internalized_from_layer.is_none());
        assert!(prov.internalized_at.is_none());
        assert!(prov.internalized_by.is_none());
        assert!(!prov.is_internalized());
    }

    #[test]
    fn provenance_internalized_constructor() {
        let origin = LayerId::new("user-alice").unwrap();
        let source = LayerId::new("team-shared").unwrap();
        let prov = Provenance::internalized(
            origin.clone(),
            "alice",
            2_000_000,
            "fact-123",
            source.clone(),
            "alice",
            2_000_100,
        );
        assert_eq!(prov.origin_layer, origin);
        assert_eq!(prov.created_by, "alice");
        assert_eq!(prov.created_at, 2_000_000);
        assert_eq!(prov.internalized_from_entity.as_deref(), Some("fact-123"));
        assert_eq!(prov.internalized_from_layer, Some(source));
        assert_eq!(prov.internalized_at, Some(2_000_100));
        assert_eq!(prov.internalized_by.as_deref(), Some("alice"));
        assert!(prov.is_internalized());
        // Promotion, demotion, and materialization fields remain unset.
        assert!(prov.promoted_from.is_none());
        assert!(prov.promoted_by.is_none());
        assert!(prov.demoted_from.is_none());
        assert!(prov.demoted_by.is_none());
        assert!(prov.transferred_at.is_none());
        assert!(prov.materialized_from.is_empty());
        assert!(prov.materialization_type.is_none());
    }

    #[test]
    fn provenance_is_internalized_false_for_plain() {
        let layer = LayerId::new("alice").unwrap();
        let prov = Provenance::new(layer, "alice", 1_000_000);
        assert!(!prov.is_internalized());
    }

    #[test]
    fn search_hit_is_internalized() {
        let mut props = HashMap::new();
        props.insert(
            "_provenance_internalized_from_entity".to_owned(),
            Value::String("fact-123".into()),
        );
        let hit = SearchHit {
            canonical_id: Some("c1".to_owned()),
            node_id: grafeo::NodeId(1),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: props,
        };
        assert!(hit.is_internalized());
        assert!(!hit.is_materialized());

        let plain = SearchHit {
            canonical_id: Some("c2".to_owned()),
            node_id: grafeo::NodeId(2),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: HashMap::new(),
        };
        assert!(!plain.is_internalized());
    }

    #[test]
    fn ranked_hit_is_internalized() {
        let mut props = HashMap::new();
        props.insert(
            "_provenance_internalized_from_entity".to_owned(),
            Value::String("fact-456".into()),
        );
        let hit = RankedHit {
            canonical_id: Some("c1".to_owned()),
            node_id: grafeo::NodeId(1),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: props,
            source_layer: LayerId::new("alice").unwrap(),
            source_priority: Priority(0),
        };
        assert!(hit.is_internalized());
        assert!(!hit.is_materialized());

        let plain = RankedHit {
            canonical_id: Some("c2".to_owned()),
            node_id: grafeo::NodeId(2),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: HashMap::new(),
            source_layer: LayerId::new("alice").unwrap(),
            source_priority: Priority(0),
        };
        assert!(!plain.is_internalized());
    }

    fn search_hit_with_props(props: HashMap<String, Value>) -> SearchHit {
        SearchHit {
            canonical_id: Some("c1".to_owned()),
            node_id: grafeo::NodeId(1),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: props,
        }
    }

    fn ranked_hit_with_props(props: HashMap<String, Value>) -> RankedHit {
        RankedHit {
            canonical_id: Some("c1".to_owned()),
            node_id: grafeo::NodeId(1),
            score: 1.0,
            label: "Memory".to_owned(),
            properties: props,
            source_layer: LayerId::new("alice").unwrap(),
            source_priority: Priority(0),
        }
    }

    fn props_with_strength(value: Value) -> HashMap<String, Value> {
        let mut props = HashMap::new();
        props.insert("_decree_strength".to_owned(), value);
        props
    }

    #[test]
    fn decree_strength_as_str() {
        assert_eq!(DecreeStrength::Advisory.as_str(), "advisory");
        assert_eq!(DecreeStrength::Binding.as_str(), "binding");
    }

    #[test]
    fn search_hit_binding_decree() {
        let hit = search_hit_with_props(props_with_strength(Value::String("binding".into())));
        assert!(hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), Some(DecreeStrength::Binding));
        assert!(hit.is_binding().unwrap());
    }

    #[test]
    fn search_hit_advisory_decree() {
        let hit = search_hit_with_props(props_with_strength(Value::String("advisory".into())));
        assert!(hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), Some(DecreeStrength::Advisory));
        assert!(!hit.is_binding().unwrap());
    }

    #[test]
    fn search_hit_plain_is_not_a_decree() {
        let hit = search_hit_with_props(HashMap::new());
        assert!(!hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), None);
        assert!(!hit.is_binding().unwrap());
    }

    #[test]
    fn ranked_hit_binding_decree() {
        let hit = ranked_hit_with_props(props_with_strength(Value::String("binding".into())));
        assert!(hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), Some(DecreeStrength::Binding));
        assert!(hit.is_binding().unwrap());
    }

    #[test]
    fn ranked_hit_advisory_decree() {
        let hit = ranked_hit_with_props(props_with_strength(Value::String("advisory".into())));
        assert!(hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), Some(DecreeStrength::Advisory));
        assert!(!hit.is_binding().unwrap());
    }

    #[test]
    fn ranked_hit_plain_is_not_a_decree() {
        let hit = ranked_hit_with_props(HashMap::new());
        assert!(!hit.is_decree());
        assert_eq!(hit.decree_strength().unwrap(), None);
        assert!(!hit.is_binding().unwrap());
    }

    #[test]
    fn unknown_decree_strength_is_a_loud_error() {
        let hit = search_hit_with_props(props_with_strength(Value::String("mandatory".into())));
        let err = hit.decree_strength().unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid _decree_strength value `mandatory`; expected `advisory` or `binding`"
        );
        assert!(hit.is_binding().is_err());
    }

    #[test]
    fn non_string_decree_strength_is_a_loud_error() {
        let hit = ranked_hit_with_props(props_with_strength(Value::Int64(1)));
        // A non-string value in the reserved slot is corruption, not a decree.
        assert!(!hit.is_decree());
        assert!(hit.decree_strength().is_err());
        assert!(hit.is_binding().is_err());
    }

    // ── Certification tests ─────────────────────────────────────────

    /// Builds a content-only property map plus a matching certification stamp,
    /// with the fingerprint computed over just the content (label + content
    /// props), mirroring what a `certify` handler would store.
    fn certified_props(label: &str, content: &[(&str, Value)], certified_by: &str, at: i64) -> HashMap<String, Value> {
        let mut props: HashMap<String, Value> = content.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        let fingerprint = content_fingerprint(label, &props);
        props.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String(fingerprint.into()));
        props.insert(
            CERTIFICATION_CERTIFIED_BY.to_owned(),
            Value::String(certified_by.into()),
        );
        props.insert(CERTIFICATION_CERTIFIED_AT.to_owned(), Value::Int64(at));
        props
    }

    #[test]
    fn plain_hit_is_not_certified() {
        let hit = search_hit_with_props(HashMap::new());
        assert!(!hit.is_certified());
        assert_eq!(hit.certification().unwrap(), None);
        assert!(!hit.certification_is_current().unwrap());
    }

    #[test]
    fn search_hit_reads_current_certification() {
        let props = certified_props(
            "Memory",
            &[("content", Value::String("failover runbook".into()))],
            "alice",
            1_700,
        );
        let hit = search_hit_with_props(props);
        assert!(hit.is_certified());
        let cert = hit.certification().unwrap().unwrap();
        assert_eq!(cert.certified_by, "alice");
        assert_eq!(cert.certified_at, 1_700);
        assert_eq!(cert.reference, None);
        assert_eq!(cert.source_instance, None);
        assert!(hit.certification_is_current().unwrap());
    }

    #[test]
    fn ranked_hit_reads_optional_certification_fields() {
        let mut props = certified_props(
            "Memory",
            &[("content", Value::String("api contract".into()))],
            "bob",
            2_000,
        );
        props.insert(
            CERTIFICATION_REF.to_owned(),
            Value::String("https://tracker/REVIEW-1".into()),
        );
        props.insert(
            CERTIFICATION_SOURCE_INSTANCE.to_owned(),
            Value::String("https://elastane.corp".into()),
        );
        let hit = ranked_hit_with_props(props);
        let cert = hit.certification().unwrap().unwrap();
        assert_eq!(cert.reference.as_deref(), Some("https://tracker/REVIEW-1"));
        assert_eq!(cert.source_instance.as_deref(), Some("https://elastane.corp"));
        assert!(hit.certification_is_current().unwrap());
    }

    #[test]
    fn certification_goes_stale_when_content_changes() {
        let mut props = certified_props(
            "Memory",
            &[("content", Value::String("old claim".into()))],
            "alice",
            1_700,
        );
        // The certification is current as stamped.
        let hit = search_hit_with_props(props.clone());
        assert!(hit.certification_is_current().unwrap());
        // Edit the content: the stored fingerprint no longer matches, so the
        // certification is retained but stale.
        props.insert("content".to_owned(), Value::String("new claim".into()));
        let edited = search_hit_with_props(props);
        assert!(edited.is_certified());
        assert!(!edited.certification_is_current().unwrap());
    }

    #[test]
    fn missing_required_certification_field_is_a_loud_error() {
        let mut props = HashMap::new();
        props.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String("abc".into()));
        // `_certification_certified_by` and `_certification_certified_at` are absent.
        let hit = search_hit_with_props(props);
        assert!(hit.is_certified());
        let err = hit.certification().unwrap_err();
        assert!(err.to_string().contains("_certification_certified_by"));
        assert!(hit.certification_is_current().is_err());
    }

    #[test]
    fn wrong_typed_certification_field_is_a_loud_error() {
        let mut props = HashMap::new();
        props.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String("abc".into()));
        props.insert(CERTIFICATION_CERTIFIED_BY.to_owned(), Value::String("alice".into()));
        // Timestamp stored as a string, not an integer.
        props.insert(CERTIFICATION_CERTIFIED_AT.to_owned(), Value::String("nope".into()));
        let hit = ranked_hit_with_props(props);
        let err = hit.certification().unwrap_err();
        assert!(err.to_string().contains("_certification_certified_at"));
    }

    #[test]
    fn non_string_fingerprint_is_not_read_as_certified() {
        let mut props = HashMap::new();
        // A non-string value in the presence slot is corruption, not a marker.
        props.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::Int64(1));
        let hit = search_hit_with_props(props);
        assert!(!hit.is_certified());
        assert!(hit.certification().is_err());
    }

    #[test]
    fn content_fingerprint_ignores_insertion_order() {
        let mut a = HashMap::new();
        a.insert("content".to_owned(), Value::String("x".into()));
        a.insert("memory_type".to_owned(), Value::String("semantic".into()));
        let mut b = HashMap::new();
        b.insert("memory_type".to_owned(), Value::String("semantic".into()));
        b.insert("content".to_owned(), Value::String("x".into()));
        assert_eq!(content_fingerprint("Memory", &a), content_fingerprint("Memory", &b));
    }

    #[test]
    fn content_fingerprint_excludes_engine_metadata() {
        let mut base = HashMap::new();
        base.insert("content".to_owned(), Value::String("db failover".into()));
        let baseline = content_fingerprint("Memory", &base);

        // Reserved, timestamp, canonical_id, and embedding-vector edits must not
        // move the fingerprint — only semantic content does.
        let mut decorated = base.clone();
        decorated.insert("canonical_id".to_owned(), Value::String("fact-1".into()));
        decorated.insert("created_at".to_owned(), Value::Int64(10));
        decorated.insert("updated_at".to_owned(), Value::Int64(20));
        decorated.insert("inserted_at".to_owned(), Value::Int64(15));
        decorated.insert("_provenance_origin_layer".to_owned(), Value::String("alice".into()));
        decorated.insert("_decree_strength".to_owned(), Value::String("binding".into()));
        decorated.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String("stamp".into()));
        decorated.insert(CERTIFICATION_CERTIFIED_BY.to_owned(), Value::String("alice".into()));
        decorated.insert("embedding".to_owned(), Value::Vector(vec![0.1, 0.2, 0.3].into()));
        assert_eq!(content_fingerprint("Memory", &decorated), baseline);

        // The keys a write recomputes must not move it either.
        decorated.insert("last_ingested_at".to_owned(), Value::Int64(30));
        decorated.insert("embedding_config_id".to_owned(), Value::Int64(4));
        decorated.insert("secret_scan_action".to_owned(), Value::String("flag".into()));
        decorated.insert("secret_scan_hits_json".to_owned(), Value::String("[]".into()));
        assert_eq!(content_fingerprint("Memory", &decorated), baseline);

        // A real content change does move it.
        let mut changed = base.clone();
        changed.insert("content".to_owned(), Value::String("db recovery".into()));
        assert_ne!(content_fingerprint("Memory", &changed), baseline);

        // The label is part of the fingerprint.
        assert_ne!(content_fingerprint("Fact", &base), baseline);
    }

    #[test]
    fn content_fingerprint_is_sha256_hex() {
        let mut props = HashMap::new();
        props.insert("content".to_owned(), Value::String("x".into()));
        let fp = content_fingerprint("Memory", &props);
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// A change to the excluded set changes the fingerprint of every node
    /// already certified. This test fails on such a change so it is planned,
    /// with a conversion, and not discovered as a wave of stale certifications.
    #[test]
    fn fingerprint_rule_is_pinned() {
        assert_eq!(FINGERPRINT_RULE_VERSION, 2);
        assert_eq!(
            crate::server_keys::RECOMPUTED_KEYS,
            ["last_ingested_at", "embedding_config_id"]
        );
        assert_eq!(crate::server_keys::RECOMPUTED_KEY_PREFIXES, ["secret_scan_"]);

        let fixture = pinned_fixture();
        assert_eq!(
            content_fingerprint("Memory", &fixture),
            "b6bfcc148cd0caad6437b320af48aec75234984bdb9eb9f3abac2f00847476d9"
        );
        // The earlier rule counted the recomputed keys, so it disagrees.
        assert_ne!(
            legacy_content_fingerprint("Memory", &fixture),
            content_fingerprint("Memory", &fixture)
        );
    }

    /// The pinned fixture: two content keys, plus every kind of excluded key.
    fn pinned_fixture() -> HashMap<String, Value> {
        let mut props = HashMap::new();
        props.insert("content".to_owned(), Value::String("db failover".into()));
        props.insert("memory_type".to_owned(), Value::String("semantic".into()));
        props.insert("canonical_id".to_owned(), Value::String("fact-1".into()));
        props.insert("created_at".to_owned(), Value::Int64(10));
        props.insert("_provenance_origin_layer".to_owned(), Value::String("alice".into()));
        props.insert("embedding".to_owned(), Value::Vector(vec![0.1, 0.2, 0.3].into()));
        props.insert("embedding_config_id".to_owned(), Value::Int64(4));
        props.insert("last_ingested_at".to_owned(), Value::Int64(30));
        props.insert("secret_scan_action".to_owned(), Value::String("flag".into()));
        props
    }

    /// Stamps a certification fingerprint onto `props`.
    fn stamped(props: &HashMap<String, Value>, fingerprint: String) -> HashMap<String, Value> {
        let mut stamped = props.clone();
        stamped.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::String(fingerprint.into()));
        stamped
    }

    #[test]
    fn conversion_rewrites_an_earlier_rule_fingerprint() {
        let content = pinned_fixture();
        let node = stamped(&content, legacy_content_fingerprint("Memory", &content));

        let converted = converted_fingerprint("Memory", &node).expect("the earlier fingerprint converts");
        assert_eq!(converted, content_fingerprint("Memory", &content));

        // Converted, the node reads current and converting again does nothing.
        let node = stamped(&content, converted);
        assert_eq!(converted_fingerprint("Memory", &node), None);
    }

    #[test]
    fn conversion_leaves_stale_and_foreign_fingerprints_alone() {
        let content = pinned_fixture();

        // The content changed after certification: the stored value matches neither rule.
        let mut edited = content.clone();
        edited.insert("content".to_owned(), Value::String("db recovery".into()));
        let node = stamped(&edited, legacy_content_fingerprint("Memory", &content));
        assert_eq!(converted_fingerprint("Memory", &node), None);

        // A fingerprint that is not a hash of anything we know stays as it is.
        let node = stamped(&content, "abc".to_owned());
        assert_eq!(converted_fingerprint("Memory", &node), None);

        // No fingerprint, or one of the wrong type, is not a certification.
        assert_eq!(converted_fingerprint("Memory", &content), None);
        let mut wrong = content.clone();
        wrong.insert(CERTIFICATION_FINGERPRINT.to_owned(), Value::Int64(1));
        assert_eq!(converted_fingerprint("Memory", &wrong), None);

        // A different label is different content.
        let node = stamped(&content, legacy_content_fingerprint("Memory", &content));
        assert_eq!(
            converted_fingerprint("Fact", &node),
            None,
            "the stored fingerprint was taken over another label"
        );
    }

    #[test]
    fn reversal_restores_the_earlier_rule_only_for_current_fingerprints() {
        let content = pinned_fixture();
        let node = stamped(&content, content_fingerprint("Memory", &content));
        let reverted = reverted_fingerprint("Memory", &node).expect("a current fingerprint reverts");
        assert_eq!(reverted, legacy_content_fingerprint("Memory", &content));

        let node = stamped(&content, reverted);
        assert_eq!(reverted_fingerprint("Memory", &node), None);

        // A stale certification stays stale in both directions.
        let node = stamped(&content, "abc".to_owned());
        assert_eq!(reverted_fingerprint("Memory", &node), None);
    }

    #[test]
    fn recovery_needs_both_rules_to_agree_with_the_snapshot() {
        // The node carried a recomputed key when it was certified.
        let mut snapshot = HashMap::new();
        snapshot.insert("content".to_owned(), Value::String("db failover".into()));
        snapshot.insert("last_ingested_at".to_owned(), Value::Int64(20));
        let certified = legacy_content_fingerprint("Memory", &snapshot);

        // A later re-ingest moved last_ingested_at, so the stored value matches
        // neither rule over the current properties.
        let mut current = snapshot.clone();
        current.insert("last_ingested_at".to_owned(), Value::Int64(30));
        let node = stamped(&current, certified.clone());
        assert_eq!(converted_fingerprint("Memory", &node), None);
        assert_eq!(
            recovered_fingerprint("Memory", &node, &snapshot),
            Some(content_fingerprint("Memory", &current))
        );

        // A content edit since certification: the snapshot no longer proves it.
        let mut edited = current.clone();
        edited.insert("content".to_owned(), Value::String("db recovery".into()));
        let node = stamped(&edited, certified.clone());
        assert_eq!(recovered_fingerprint("Memory", &node, &snapshot), None);

        // A snapshot that does not hash to the stored value proves nothing.
        let mut other = snapshot.clone();
        other.insert("content".to_owned(), Value::String("other".into()));
        let node = stamped(&current, certified.clone());
        assert_eq!(recovered_fingerprint("Memory", &node, &other), None);

        // A certification that already reads current needs no recovery.
        let node = stamped(&current, content_fingerprint("Memory", &current));
        assert_eq!(recovered_fingerprint("Memory", &node, &snapshot), None);
    }

    #[test]
    fn subgraph_conversion_uses_the_subgraph_as_received() {
        let content = pinned_fixture();
        let mut subgraph = Subgraph {
            canonical_id: "fact-1".to_owned(),
            label: "Memory".to_owned(),
            properties: stamped(&content, legacy_content_fingerprint("Memory", &content)),
            edges: Vec::new(),
        };
        assert!(convert_subgraph_fingerprint(&mut subgraph));
        assert_eq!(
            subgraph.properties.get(CERTIFICATION_FINGERPRINT),
            Some(&Value::String(content_fingerprint("Memory", &content).into()))
        );
        assert!(!convert_subgraph_fingerprint(&mut subgraph));
    }

    #[test]
    fn internalized_and_materialized_are_mutually_exclusive() {
        let origin = LayerId::new("user-alice").unwrap();
        let source = LayerId::new("team-shared").unwrap();
        let internalized = Provenance::internalized(origin, "alice", 2_000_000, "fact-123", source, "alice", 2_000_100);
        assert!(internalized.is_internalized());
        assert!(internalized.materialization_type.is_none());
        // A plain internalization is not decree-derived until the engine marks it.
        assert!(internalized.derived_from_decree.is_none());

        let mut materialized = Provenance::new(LayerId::new("team-shared").unwrap(), "system", 3_000_000);
        materialized.materialization_type = Some("consensus".to_owned());
        assert!(!materialized.is_internalized());
    }
}
