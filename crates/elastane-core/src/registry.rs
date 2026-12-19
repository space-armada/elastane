use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Database as GrafeoDB;
use elastane_secret_scanner::{
    Allowlist, AllowlistPatternKind, CompiledAllowlistEntry, DEFAULT_CONTEXT_CHARS, SecretScanPolicy,
};
use grafeo::{Config, Value};

use crate::routing::{
    SHARED_LAYER_ID_PREFIX, first_rule_targeting_missing_tier, is_shared_layer_id, rule_set_warnings, selectors_overlap,
};
use crate::{
    ActivateScope, Error, GraphExpansionConfig, LayerId, LayerRegistration, ReadScope, Result, RoutePattern,
    RoutingRule, SyncCursor, TierConfig, TierConfigMap, TierHierarchy, TierName, TierPolicy, TokenRecord, WriteScope,
};

mod listing;
mod listing_history;

pub use listing::{ListingEntryRow, ListingHead, MAX_LISTING_ENTRIES, PENDING_RUN_TTL_MS, PendingRun};
pub use listing_history::{
    AbsenceRecord, CompletionInputs, EntryState, FullScope, GitInputs, GitLineage, HistoryAnswer, HistoryQuery,
    MAX_HISTORY_GIT, MAX_HISTORY_LINEAR, MAX_PROTECTING_PER_SCOPE, RenameCandidate, RetainedListing, path_under,
    protects, scope_covers,
};

/// An explicit identity-to-selector override stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMapping {
    pub identity: String,
    pub selector_key: String,
    pub selector_value: String,
}

/// An attribute-to-selector mapping rule stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeMapping {
    pub attribute_name: String,
    pub selector_key: String,
}

/// How a layer write grant identifies its grantee.
///
/// An `Identity` grant matches the authenticated identity directly. An
/// `Attribute` grant matches a value under a named attribute key (e.g. a
/// `groups` claim), which only carries values once an attribute-providing auth
/// protocol is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GranteeKind {
    Identity,
    Attribute,
}

impl std::fmt::Display for GranteeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity => f.write_str("identity"),
            Self::Attribute => f.write_str("attribute"),
        }
    }
}

impl std::str::FromStr for GranteeKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "identity" => Ok(Self::Identity),
            "attribute" => Ok(Self::Attribute),
            _ => Err(Error::InvalidPolicyScope {
                field: "grantee_kind".to_string(),
                value: s.to_string(),
            }),
        }
    }
}

/// What a layer grant authorizes its grantee to do.
///
/// `Write` is ordinary content authorship (create/update/delete). `Certify` is
/// the separate attestation capability: it permits certifying and revoking the
/// certification of a fact in the layer, and grants no content-write authority.
/// `PagePublish` permits the page tools on the layer: publishing a page into it,
/// and renaming, deleting and restoring a page in it. It grants no other write,
/// so a holder cannot add or update a memory there. The three are independent —
/// a grantee may hold any, all, or none of them on a given layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GrantCapability {
    #[default]
    Write,
    Certify,
    PagePublish,
}

impl std::fmt::Display for GrantCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write => f.write_str("write"),
            Self::Certify => f.write_str("certify"),
            Self::PagePublish => f.write_str("page_publish"),
        }
    }
}

impl std::str::FromStr for GrantCapability {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "write" => Ok(Self::Write),
            "certify" => Ok(Self::Certify),
            "page_publish" => Ok(Self::PagePublish),
            _ => Err(Error::InvalidPolicyScope {
                field: "capability".to_string(),
                value: s.to_string(),
            }),
        }
    }
}

/// An explicit grant on a single layer, stored in the registry.
///
/// A grant authorizes its `capability` on `layer_id` for a principal that
/// matches its grantee. The uniqueness tuple is
/// `(layer_id, capability, grantee_kind, grantee_key, grantee_value)`; the
/// `grant_id` is a stable UUID that survives revocation so historical audit
/// records stay intelligible. For an `Identity` grant, `grantee_key` is the
/// reserved value `"identity"` and `grantee_value` is the identity string. For
/// an `Attribute` grant, `grantee_key` is the attribute key (e.g. `"groups"`)
/// and `grantee_value` is the value to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerGrant {
    pub grant_id: String,
    pub layer_id: LayerId,
    pub capability: GrantCapability,
    pub grantee_kind: GranteeKind,
    pub grantee_key: String,
    pub grantee_value: String,
    pub created_at: i64,
    pub created_by: String,
}

/// A principal-type elevation rule within an OIDC issuer trust config.
///
/// The `principal_type` is the canonical string form (e.g. `interactive`,
/// `service`, `admin`); the CLI/server side validates and parses it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OidcPrincipalTypeRuleRecord {
    pub claim: String,
    pub value: String,
    pub principal_type: String,
}

/// An allow-listed claim copied into the user's attributes, within an OIDC
/// issuer trust config.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OidcAttributeClaimRecord {
    pub claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<String>,
}

/// Per-issuer OIDC trust configuration persisted in the registry.
///
/// The nested collections are JSON-encoded into string columns when stored, so
/// this carries only std/serde types — the `jsonwebtoken::Algorithm` and
/// `PrincipalType` parsing lives with the validator that consumes the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIssuerRecord {
    /// The expected `iss` claim value; also this record's key.
    pub issuer: String,
    /// `"discovery"` or `"jwks"`.
    pub key_source_kind: String,
    /// The OIDC discovery document or direct JWKS URL.
    pub key_source_url: String,
    /// Accepted `aud` values.
    pub audiences: Vec<String>,
    /// Whether an `aud` claim is required.
    pub audience_required: bool,
    /// Accepted signing-algorithm names (e.g. `"RS256"`).
    pub algorithms: Vec<String>,
    /// Tolerated clock skew, in seconds.
    pub leeway_secs: u64,
    /// Which claim becomes the identity (`"email"` / `"sub"` / `"preferred_username"`).
    pub identity_claim: String,
    /// Ordered principal-type elevation rules.
    pub principal_type_rules: Vec<OidcPrincipalTypeRuleRecord>,
    /// Allow-listed attribute claims.
    pub attribute_claims: Vec<OidcAttributeClaimRecord>,
    /// Hard maximum accepted token lifetime, in seconds. When set, the validator
    /// rejects a token whose `exp - iat` exceeds this bound, capping the exposure
    /// window even if the IdP issues long-lived tokens. `None` means no cap.
    /// Applies to local-JWT validation only; introspection delegates validity to
    /// the IdP.
    pub max_token_lifetime_secs: Option<u64>,
    /// How this issuer's tokens are validated: `"local_jwt"` (default — verify the
    /// JWT signature against `key_source`) or `"introspection"` (delegate to the
    /// IdP's RFC 7662 endpoint). An older record without this column reads back as
    /// `"local_jwt"`.
    pub validation_mode: String,
    /// RFC 7662 introspection endpoint URL. Meaningful only when `validation_mode`
    /// is `"introspection"`; empty otherwise.
    pub introspection_endpoint: String,
    /// Client identifier the resource server presents to the introspection
    /// endpoint. An identifier, not a secret, so it lives in config.
    pub introspection_client_id: Option<String>,
    /// Name of the environment variable holding the introspection client secret.
    /// The *name* is config; the secret itself is never stored plaintext on disk
    /// and is resolved from the environment or keychain at request time.
    pub introspection_client_secret_env: Option<String>,
    /// Upper bound, in seconds, on how long an introspection response is cached.
    /// The effective TTL is the lesser of this and the token's remaining `exp`.
    /// `None` means the engine default applies.
    pub introspection_cache_max_secs: Option<u64>,
    /// OAuth 2.0 client identifier for the browser Authorization Code login flow.
    /// `None` unless the operator configured browser login for this issuer. An
    /// older record without this column reads back as `None`.
    pub client_id: Option<String>,
    /// Name of the environment variable holding the Authorization Code client
    /// secret. The *name* is config; the secret itself is never stored plaintext
    /// and is resolved from the environment or keychain at request time.
    pub client_secret_env: Option<String>,
    /// Absolute redirect URL registered at the IdP (the server's `…/ui/callback`).
    /// `None` falls back to the request origin at flow time.
    pub redirect_url: Option<String>,
    /// OAuth scopes requested in the Authorization Code flow. Empty selects the
    /// engine default (`openid email profile`).
    pub scopes: Vec<String>,
    /// Recommended bearer token for `elastane login` against this issuer:
    /// `"access"` (the default when `None`) or `"id"`. Advertised to the CLI by the
    /// login-hints endpoint so an opaque-access IdP (e.g. Google) is zero-config.
    /// An older record without this column reads back as `None`.
    pub login_bearer_type: Option<String>,
}

/// A revoked-token denylist entry persisted in the registry.
///
/// Bounded to revoked-but-not-yet-expired `jti`s: an entry is reclaimed once
/// `expires_at` passes, since the token's own `exp` rejects it thereafter. Keyed
/// by `(issuer, jti)` so the same `jti` minted by two issuers stays independent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcJtiRevocationRecord {
    /// The issuer (`iss`) that minted the revoked token.
    pub issuer: String,
    /// The token's `jti` claim.
    pub jti: String,
    /// Epoch seconds after which the entry may be garbage-collected; should be
    /// at least the revoked token's `exp` so the denylist covers its whole life.
    pub expires_at: i64,
    /// Epoch seconds the revocation was recorded.
    pub revoked_at: i64,
    /// Operator-supplied note explaining the revocation; may be empty.
    pub reason: String,
}

/// Extraction (LLM) provider configuration stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionConfig {
    /// Backend provider name (e.g. "openai").
    pub provider: String,
    /// Model identifier (e.g. "gpt-4o-mini").
    pub model: String,
    /// Name of the environment variable holding the API key.
    pub api_key_env: String,
}

/// Embedding provider configuration stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddingConfig {
    /// Backend provider name (e.g. "openai", "mistral", "voyage", "bedrock").
    pub provider: String,
    /// Model identifier (e.g. "text-embedding-3-small").
    pub model: String,
    /// Embedding vector dimensions.
    pub dimensions: usize,
    /// Name of the environment variable holding the API key.
    pub api_key_env: String,
    /// Content digest of the served model artifact, for providers whose
    /// artifacts are locally mutable (e.g. Ollama). Recorded identity only —
    /// not part of the lock tuple. Absent for remote providers, and absence
    /// skips serve-start verification.
    pub digest: Option<String>,
}

/// An entry in the embedding config mapping table, associating a monotonic
/// integer ID with a (provider, model, dimensions, digest) identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddingConfigEntry {
    /// Monotonically increasing integer, unique per database.
    pub id: i64,
    /// Backend provider name (e.g. "openai", "mistral").
    pub provider: String,
    /// Model identifier (e.g. "text-embedding-3-small").
    pub model: String,
    /// Embedding vector dimensions.
    pub dimensions: usize,
    /// Content digest of the served model artifact, or `None` when the provider has no locally
    /// mutable artifact. Rows store `''` for `None`. Rows written before entries carried a digest
    /// have no property at all, and read back as `None` too.
    pub digest: Option<String>,
}

/// Scope of a single secret-scan allowlist entry.
///
/// `Display` and `FromStr` round-trip the canonical wire form
/// (`instance` / `layer:<id>` / `canonical_id:<id>`) and are the only
/// representation persisted in `_registry.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistScope {
    /// Applies to every scan on this Elastane instance.
    Instance,
    /// Applies only when scanning content destined for this layer.
    Layer(LayerId),
    /// Applies only to this single canonical id.
    CanonicalId(String),
}

impl std::fmt::Display for AllowlistScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Instance => f.write_str("instance"),
            Self::Layer(id) => write!(f, "layer:{}", id.as_str()),
            Self::CanonicalId(id) => write!(f, "canonical_id:{id}"),
        }
    }
}

impl std::str::FromStr for AllowlistScope {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s == "instance" {
            return Ok(Self::Instance);
        }
        if let Some(rest) = s.strip_prefix("layer:") {
            let layer_id = LayerId::new(rest).map_err(|_| Error::InvalidAllowlistScope { value: s.to_owned() })?;
            return Ok(Self::Layer(layer_id));
        }
        if let Some(rest) = s.strip_prefix("canonical_id:") {
            if rest.is_empty() {
                return Err(Error::InvalidAllowlistScope { value: s.to_owned() });
            }
            return Ok(Self::CanonicalId(rest.to_owned()));
        }
        Err(Error::InvalidAllowlistScope { value: s.to_owned() })
    }
}

/// A persisted secret-scan allowlist entry.
///
/// Stored as a `_SecretAllowlistEntry` node per record; one row per
/// `entry_id`. Callers (the CLI in 49.2) mint the UUIDv4 `entry_id` so
/// `remove` can target a single row unambiguously when two entries share
/// `(rule_id, pattern, scope)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistRecord {
    pub entry_id: String,
    pub rule_id: String,
    pub pattern: String,
    pub pattern_kind: AllowlistPatternKind,
    pub scope: AllowlistScope,
    pub reason: String,
    pub created_at_ms: i64,
    /// Epoch milliseconds at which the entry expires; `None` means permanent.
    pub expires_at_ms: Option<i64>,
}

/// The result of adding a routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRuleAdded {
    /// The rule as stored, with its final position.
    pub rule: RoutingRule,
    /// Every rule after the insert, in evaluation order.
    pub rules: Vec<RoutingRule>,
    /// What the operator should know before relying on the rule.
    pub warnings: Vec<String>,
}

/// The labels of the records a layer registration owns for ingestion. Deleting the registration deletes them all, and
/// sync, which never reads the registry, copies none.
const INGEST_STATE_LABELS: [&str; 6] = [
    "_IngestTip",
    "_DocSkip",
    "_PendingRun",
    "_ListingPage",
    "_Listing",
    "_AbsencePage",
];

/// Most ingested tips kept per (layer registration, repo identity). The oldest are evicted first.
pub const MAX_INGEST_TIPS: usize = 128;

/// Most known-missing commits one tip add may name.
pub const MAX_KNOWN_MISSING: usize = 1000;

/// An ingested commit tip and the commits behind it that never landed.
///
/// A secret-rejected commit fails alone inside a successful run. Its tip is still recorded, so the rejected SHAs ride
/// along as `known_missing` and every later run sends them again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestTip {
    pub sha: String,
    pub known_missing: Vec<String>,
}

/// A document file's skip entry: the content hash its chunks landed with, and the alias form they carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocSkipEntry {
    pub hash: String,
    /// The first segment of the `path_alias` the chunks were minted with. `None` for a path-form file, and for an
    /// entry written before the form was recorded.
    pub form: Option<String>,
    /// The coordinate version the chunks were sent with. `None` for an entry written before coordinates existed, which
    /// a run that writes coordinates reads as changed.
    pub coordinate_version: Option<u32>,
}

/// A skip entry to write: the doc key and relative path it is filed under, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocSkipRecord {
    pub key: String,
    pub relative_path: String,
    pub entry: DocSkipEntry,
}

/// Manages the layer registry database (`_registry.db`).
///
/// Stores tier hierarchy as `_TierEntry` nodes and layer metadata as
/// `_LayerEntry` nodes in a dedicated Grafeo database. The registry is the
/// source of truth for what layers exist, what tiers they belong to, and
/// the locked tier hierarchy.
pub struct LayerRegistry {
    db: Arc<GrafeoDB>,
}

impl LayerRegistry {
    /// Constructs a registry from an already-opened `GrafeoDB`.
    ///
    /// In production code the only legitimate caller is
    /// `elastane_engine::DatabaseManager`, which opens the underlying
    /// database inside the project advisory lock scope before constructing
    /// the registry.
    pub fn from_db(db: Arc<GrafeoDB>) -> Self {
        Self { db }
    }

    /// Creates a registry backed by an in-memory database (for tests).
    pub fn in_memory() -> Result<Self> {
        let db = Arc::new(GrafeoDB::with_config(Config::in_memory().with_cdc())?);
        Ok(Self { db })
    }

    /// Returns a reference to the underlying database.
    pub fn db(&self) -> &GrafeoDB {
        &self.db
    }

    // ── Tier hierarchy operations ──────────────────────────────────

    /// Persists the tier hierarchy and per-tier configuration in the registry.
    ///
    /// Inserts one `_TierEntry` node per tier with its name, position, and
    /// consensus threshold. Tiers not present in `tier_configs` use the
    /// default threshold. Returns an error if a hierarchy has already been
    /// persisted.
    pub fn store_hierarchy(&self, hierarchy: &TierHierarchy, tier_configs: &TierConfigMap) -> Result<()> {
        // Check if tiers already exist.
        let session = self.db.session();
        let existing = session.execute("MATCH (n:_TierEntry) RETURN n.tier_name")?;
        if !existing.is_empty() {
            return Err(Error::HierarchyAlreadyPersisted);
        }

        for (position, tier) in hierarchy.iter().enumerate() {
            let config = tier_configs.get(tier);
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::String(tier.as_str().into()));
            params.insert("p1".to_owned(), Value::Int64(position as i64));
            params.insert("p2".to_owned(), Value::Int64(config.consensus_threshold as i64));
            params.insert("p3".to_owned(), Value::Bool(config.auto_materialize));

            session.execute_with_params(
                "INSERT (:_TierEntry {tier_name: $p0, position: $p1, consensus_threshold: $p2, auto_materialize: $p3})",
                params,
            )?;
        }

        Ok(())
    }

    /// Loads the persisted tier hierarchy and per-tier configuration, or
    /// `None` if none has been stored.
    ///
    /// Missing `consensus_threshold` and `auto_materialize` values (from
    /// registries created before those fields were added) default to
    /// [`TierConfig::default()`] — a threshold of 2 and automatic
    /// materialization off.
    pub fn load_hierarchy(&self) -> Result<Option<(TierHierarchy, TierConfigMap)>> {
        let session = self.db.session();
        let result = session.execute(
            "MATCH (n:_TierEntry) RETURN n.tier_name, n.position, n.consensus_threshold, n.auto_materialize ORDER BY n.position",
        )?;

        if result.is_empty() {
            return Ok(None);
        }

        let mut tiers = Vec::new();
        let mut configs = TierConfigMap::new();
        for row in result.rows() {
            let name_str = value_as_str(&row[0]).unwrap_or_default();
            let tier_name = TierName::new(name_str)?;

            let threshold = match &row[2] {
                Value::Int64(n) => *n as usize,
                _ => TierConfig::default().consensus_threshold,
            };

            let auto_materialize = match &row[3] {
                Value::Bool(b) => *b,
                _ => TierConfig::default().auto_materialize,
            };

            configs.insert(
                tier_name.clone(),
                TierConfig {
                    consensus_threshold: threshold,
                    auto_materialize,
                    ..TierConfig::default()
                },
            );
            tiers.push(tier_name);
        }

        Ok(Some((TierHierarchy::new(tiers)?, configs)))
    }

    /// Updates the consensus threshold for an existing tier.
    ///
    /// Returns an error if the tier does not exist in the persisted hierarchy.
    pub fn update_tier_config(&self, tier: &TierName, config: TierConfig) -> Result<()> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(tier.as_str().into()));
        params.insert("p1".to_owned(), Value::Int64(config.consensus_threshold as i64));
        params.insert("p2".to_owned(), Value::Bool(config.auto_materialize));

        let result = session.execute_with_params(
            "MATCH (n:_TierEntry WHERE n.tier_name = $p0) SET n.consensus_threshold = $p1, n.auto_materialize = $p2 RETURN n.tier_name",
            params,
        )?;

        if result.is_empty() {
            return Err(Error::TierNotInHierarchy {
                tier: tier.as_str().to_string(),
            });
        }

        Ok(())
    }

    /// Replaces the persisted hierarchy and per-tier config with a new one.
    ///
    /// Existing `_TierEntry` nodes are deleted before the new hierarchy is
    /// stored. Layer registrations are not modified by this method.
    ///
    /// Refused, before anything is deleted, when a routing rule targets a tier
    /// the new hierarchy drops. The error names the rule.
    pub fn replace_hierarchy(&self, hierarchy: &TierHierarchy, tier_configs: &TierConfigMap) -> Result<()> {
        self.ensure_rules_survive_hierarchy(hierarchy)?;
        let session = self.db.session();
        session.execute("MATCH (n:_TierEntry) DELETE n")?;
        self.store_hierarchy(hierarchy, tier_configs)
    }

    /// Returns the set of tier names that have at least one registered layer.
    pub fn tiers_with_data(&self) -> Result<HashSet<TierName>> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_LayerEntry) RETURN n.tier")?;

        let mut tiers = HashSet::new();
        for row in result.rows() {
            if let Some(name_str) = value_as_str(&row[0]) {
                tiers.insert(TierName::new(name_str)?);
            }
        }

        Ok(tiers)
    }

    // ── Layer registration operations ──────────────────────────────

    /// Registers a new layer in the registry.
    ///
    /// Computes the MD5 filename, checks for collision, validates the tier
    /// exists in the persisted hierarchy (if one exists), and inserts a
    /// `_LayerEntry` node. Selectors are stored as a JSON string.
    pub fn register_layer(
        &self,
        layer_id: &LayerId,
        name: &str,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
        selectors: &BTreeMap<String, String>,
    ) -> Result<LayerRegistration> {
        let filename = md5_filename(layer_id.as_str());

        // Check for filename collision.
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(filename.as_str().into()));

        let collision =
            session.execute_with_params("MATCH (n:_LayerEntry WHERE n.filename = $p0) RETURN n.layer_id", params)?;

        if !collision.is_empty() {
            let existing_id = value_as_str(&collision.rows()[0][0]).unwrap_or_default().to_string();
            return Err(Error::FilenameCollision {
                new_layer_id: layer_id.as_str().to_string(),
                existing_layer_id: existing_id,
                filename,
            });
        }

        // Validate tier exists in persisted hierarchy (if one exists).
        if let Some((hierarchy, _)) = self.load_hierarchy()?
            && !hierarchy.contains(tier)
        {
            return Err(Error::TierNotInHierarchy {
                tier: tier.as_str().to_string(),
            });
        }

        self.check_layer_placement(layer_id, tier, parent_layer_id, selectors, None)?;

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_secs() as i64;

        // Build the INSERT query using parameterized properties.
        let mut params = HashMap::new();
        let mut param_idx = 0usize;
        let mut prop_parts = Vec::new();

        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "layer_id",
            Value::String(layer_id.as_str().into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "name",
            Value::String(name.into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "tier",
            Value::String(tier.as_str().into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "created_at",
            Value::Int64(created_at),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "filename",
            Value::String(filename.as_str().into()),
        );

        if let Some(parent) = parent_layer_id {
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "parent_layer_id",
                Value::String(parent.as_str().into()),
            );
        }

        let selectors_json =
            serde_json::to_string(selectors).expect("BTreeMap<String, String> serialization cannot fail");
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "selectors_json",
            Value::String(selectors_json.into()),
        );

        let props_str = prop_parts.join(", ");
        let query = format!("INSERT (:_LayerEntry {{{props_str}}})");

        session.execute_with_params(&query, params)?;

        Ok(LayerRegistration {
            layer_id: layer_id.clone(),
            name: name.to_string(),
            tier: tier.clone(),
            created_at,
            parent_layer_id: parent_layer_id.cloned(),
            filename,
            selectors: selectors.clone(),
        })
    }

    /// Returns the registration for a layer, or `None` if not found.
    pub fn get_layer(&self, layer_id: &LayerId) -> Result<Option<LayerRegistration>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));

        let result = session.execute_with_params(
            &format!("MATCH (n:_LayerEntry WHERE n.layer_id = $p0) RETURN {LAYER_RETURN_COLUMNS}"),
            params,
        )?;

        if result.is_empty() {
            return Ok(None);
        }

        Ok(Some(registration_from_row(&result.rows()[0])?))
    }

    /// Returns all registered layers, ordered by creation time.
    pub fn list_layers(&self) -> Result<Vec<LayerRegistration>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_LayerEntry) RETURN {LAYER_RETURN_COLUMNS} ORDER BY n.created_at"
        ))?;

        result.rows().iter().map(|row| registration_from_row(row)).collect()
    }

    /// Returns registered layers for the given tier, ordered by creation time.
    pub fn list_layers_by_tier(&self, tier: &TierName) -> Result<Vec<LayerRegistration>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(tier.as_str().into()));

        let result = session.execute_with_params(
            &format!("MATCH (n:_LayerEntry WHERE n.tier = $p0) RETURN {LAYER_RETURN_COLUMNS} ORDER BY n.created_at"),
            params,
        )?;

        result.rows().iter().map(|row| registration_from_row(row)).collect()
    }

    /// Returns the filename for a layer, or `None` if not registered.
    pub fn filename_for(&self, layer_id: &LayerId) -> Result<Option<String>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));

        let result =
            session.execute_with_params("MATCH (n:_LayerEntry WHERE n.layer_id = $p0) RETURN n.filename", params)?;

        if result.is_empty() {
            return Ok(None);
        }

        Ok(Some(value_as_str(&result.rows()[0][0]).unwrap_or_default().to_string()))
    }

    /// Updates the tier and parent metadata for an existing layer registration.
    ///
    /// The target tier must exist in the persisted hierarchy if one has been
    /// stored. If `parent_layer_id` is provided, it must refer to an existing
    /// registered layer.
    pub fn update_layer_registration(
        &self,
        layer_id: &LayerId,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
    ) -> Result<LayerRegistration> {
        let existing = self.get_layer(layer_id)?.ok_or_else(|| Error::LayerNotFound {
            id: layer_id.as_str().to_string(),
        })?;

        if let Some((hierarchy, _)) = self.load_hierarchy()?
            && !hierarchy.contains(tier)
        {
            return Err(Error::TierNotInHierarchy {
                tier: tier.as_str().to_string(),
            });
        }

        if let Some(parent_id) = parent_layer_id
            && self.get_layer(parent_id)?.is_none()
        {
            return Err(Error::ParentLayerNotFound {
                id: parent_id.as_str().to_string(),
            });
        }

        self.check_layer_placement(
            layer_id,
            tier,
            parent_layer_id,
            &existing.selectors,
            Some(&existing.tier),
        )?;

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(tier.as_str().into()));
        params.insert(
            "p2".to_owned(),
            match parent_layer_id {
                Some(parent_id) => Value::String(parent_id.as_str().into()),
                None => Value::String("".into()),
            },
        );

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_LayerEntry WHERE n.layer_id = $p0) \
                 SET n.tier = $p1, n.parent_layer_id = $p2 \
                 RETURN {LAYER_RETURN_COLUMNS}"
            ),
            params,
        )?;

        if result.is_empty() {
            return Err(Error::LayerNotFound {
                id: layer_id.as_str().to_string(),
            });
        }

        registration_from_row(&result.rows()[0])
    }

    /// Checks every placement invariant for a layer entering `tier`.
    ///
    /// `register_layer` and `update_layer_registration` both call it, so migrations and the shared-layer command
    /// cannot bypass it. A dry run may call it too. `previous_tier` is the layer's tier before an update, and `None`
    /// for a new layer.
    pub fn check_layer_placement(
        &self,
        layer_id: &LayerId,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
        selectors: &BTreeMap<String, String>,
        previous_tier: Option<&TierName>,
    ) -> Result<()> {
        self.ensure_unique_branch_identity(layer_id, tier, parent_layer_id, selectors)?;
        self.ensure_shared_tier_invariants(layer_id, tier, selectors, previous_tier)
    }

    /// Enforces the shared-tier layer invariants.
    ///
    /// - No identity-tier layer may carry an ID in the reserved shared namespace.
    /// - An identity-tier layer may not move out to a shared tier.
    /// - Two layers in one tier may not overlap on selectors. An update that keeps the tier cannot change overlap, so
    ///   it is not rechecked.
    ///
    /// Existing legacy layers with bare IDs outside the identity tier stay valid, so migrations can still move them.
    fn ensure_shared_tier_invariants(
        &self,
        layer_id: &LayerId,
        tier: &TierName,
        selectors: &BTreeMap<String, String>,
        previous_tier: Option<&TierName>,
    ) -> Result<()> {
        if let Some((hierarchy, _)) = self.load_hierarchy()? {
            let identity_tier = hierarchy.identity_tier();
            if tier == identity_tier && is_shared_layer_id(layer_id.as_str()) {
                return Err(Error::LayerInvariantViolation {
                    reason: format!(
                        "layer `{layer_id}` cannot sit in identity tier `{tier}`: the `{SHARED_LAYER_ID_PREFIX}` \
                         ID prefix is reserved for shared-tier layers"
                    ),
                });
            }
            // An identity layer follows the convention: it sits in the identity tier, selected by
            // `<identity tier> = <its own ID>`. Layers that merely sit in the last tier without the convention
            // selectors, such as legacy layers awaiting migration, may still move.
            let follows_identity_convention =
                *selectors == BTreeMap::from([(identity_tier.as_str().to_string(), layer_id.as_str().to_string())]);
            if previous_tier == Some(identity_tier) && tier != identity_tier && follows_identity_convention {
                return Err(Error::LayerInvariantViolation {
                    reason: format!(
                        "layer `{layer_id}` is an identity-tier layer in `{identity_tier}`. Moving it to tier \
                         `{tier}` would put an identity-named layer in a shared tier"
                    ),
                });
            }
        }

        if previous_tier.is_some_and(|previous| previous == tier) {
            return Ok(());
        }
        for existing in self.list_layers_by_tier(tier)? {
            if existing.layer_id == *layer_id {
                continue;
            }
            if selectors_overlap(&existing.selectors, selectors) {
                return Err(Error::LayerInvariantViolation {
                    reason: format!(
                        "layer `{layer_id}` with selectors {} overlaps layer `{}` with selectors {} in tier `{tier}`. \
                         Layers in one tier must not both match a single repo. Two layers overlap when no selector \
                         key they both define has different values, and a layer with no selectors overlaps every layer",
                        selectors_json(selectors),
                        existing.layer_id,
                        selectors_json(&existing.selectors),
                    ),
                });
            }
        }
        Ok(())
    }

    /// Lists every place the reserved shared-layer ID prefix is already in use by an identity: identity-tier layers,
    /// identity-mapping overrides, and token identities.
    ///
    /// The shared-layer create command refuses to run while this list is non-empty, because an identity that resolves
    /// to a reserved ID can never write.
    pub fn reserved_namespace_collisions(&self) -> Result<Vec<String>> {
        let mut collisions = Vec::new();

        if let Some((hierarchy, _)) = self.load_hierarchy()? {
            for layer in self.list_layers_by_tier(hierarchy.identity_tier())? {
                if is_shared_layer_id(layer.layer_id.as_str()) {
                    collisions.push(format!(
                        "identity-tier layer `{}` in tier `{}`",
                        layer.layer_id, layer.tier
                    ));
                }
            }
        }
        for mapping in self.list_all_identity_mappings()? {
            if is_shared_layer_id(&mapping.selector_value) {
                collisions.push(format!(
                    "identity mapping of `{}` to {}=`{}`",
                    mapping.identity, mapping.selector_key, mapping.selector_value
                ));
            }
        }
        for token in self.list_tokens()? {
            if is_shared_layer_id(&token.identity) {
                collisions.push(format!("token `{}` with identity `{}`", token.label, token.identity));
            }
        }
        Ok(collisions)
    }

    fn ensure_unique_branch_identity(
        &self,
        layer_id: &LayerId,
        tier: &TierName,
        parent_layer_id: Option<&LayerId>,
        selectors: &BTreeMap<String, String>,
    ) -> Result<()> {
        for existing in self.list_layers_by_tier(tier)? {
            if existing.layer_id == *layer_id {
                continue;
            }

            if existing.parent_layer_id.as_ref() == parent_layer_id && existing.selectors == *selectors {
                return Err(Error::DuplicateLayerBranchIdentity {
                    layer_id: layer_id.as_str().to_string(),
                    conflicting_layer_id: existing.layer_id.as_str().to_string(),
                    tier: tier.as_str().to_string(),
                    parent_layer_id: parent_layer_id
                        .map(|parent| parent.as_str().to_string())
                        .unwrap_or_else(|| "<root>".to_string()),
                    selectors_json: selectors_json(selectors),
                });
            }
        }

        Ok(())
    }

    /// Deletes a layer registration and returns the removed metadata.
    ///
    /// The layer's catch-up records go first, here and not in each caller. A layer created again under the same
    /// derived ID then cannot inherit tips or skip entries that describe content the old layer held. A crash between
    /// the two deletes leaves a layer with no records, which only costs one full walk. The reverse order could leave
    /// records behind with no layer.
    pub fn delete_layer_registration(&self, layer_id: &LayerId) -> Result<LayerRegistration> {
        let existing = self.get_layer(layer_id)?.ok_or_else(|| Error::LayerNotFound {
            id: layer_id.as_str().to_string(),
        })?;

        self.delete_ingest_state(layer_id)?;

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        session.execute_with_params("MATCH (n:_LayerEntry WHERE n.layer_id = $p0) DELETE n", params)?;

        Ok(existing)
    }

    /// Rewrites every `_LayerEntry.filename` from the legacy WAL-directory
    /// extension (`<stem>.db`) to the single-file extension (`<stem>.grafeo`),
    /// returning the number of entries changed.
    ///
    /// Used by the storage-format migration to stage a registry whose recorded
    /// per-layer filenames match the converted single-file databases. It is the
    /// caller's responsibility to run this only on a staged copy of the
    /// registry — never the live one — so the live registry's container shape
    /// and its stored filenames never disagree (the migration's ordering
    /// invariant). Entries whose filename does not end in `.db` are left as-is,
    /// making the rewrite idempotent.
    pub fn rewrite_layer_filenames_to_single_file(&self) -> Result<usize> {
        let mut rewritten = 0;
        for reg in self.list_layers()? {
            let Some(stem) = reg.filename.strip_suffix(".db") else {
                continue;
            };
            let new_filename = format!("{stem}.grafeo");

            let session = self.db.session();
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::String(reg.layer_id.as_str().into()));
            params.insert("p1".to_owned(), Value::String(new_filename.into()));
            session.execute_with_params(
                "MATCH (n:_LayerEntry WHERE n.layer_id = $p0) SET n.filename = $p1",
                params,
            )?;
            rewritten += 1;
        }
        Ok(rewritten)
    }

    // ── Embedding configuration operations ─────────────────────────

    /// Persists embedding provider configuration in the registry.
    ///
    /// Replaces any existing `_EmbeddingConfig` node. Only one embedding configuration is stored per
    /// database instance. Returns the id of the config's mapping entry.
    ///
    /// The steps run in a fixed order so that no crash point can label a node with an id whose
    /// weights did not produce its vector. First the previous config's digest is backfilled onto its
    /// entry. Then the target entry is resolved or minted. Last, the recorded config is swapped. An
    /// interrupted write leaves at worst a backfilled entry or an orphan entry.
    pub fn store_embedding_config(&self, config: &EmbeddingConfig) -> Result<i64> {
        self.backfill_previous_entry_digest()?;
        let config_id = self.store_embedding_config_entry(config)?;
        self.swap_embedding_config(config)?;
        Ok(config_id)
    }

    /// Replaces the recorded `_EmbeddingConfig` node without touching entries.
    fn swap_embedding_config(&self, config: &EmbeddingConfig) -> Result<()> {
        let session = self.db.session();

        // Remove any existing config.
        session.execute("MATCH (n:_EmbeddingConfig) DELETE n")?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(config.provider.as_str().into()));
        params.insert("p1".to_owned(), Value::String(config.model.as_str().into()));
        params.insert("p2".to_owned(), Value::Int64(config.dimensions as i64));
        params.insert("p3".to_owned(), Value::String(config.api_key_env.as_str().into()));
        // Empty string stands in for "no digest"; `load` maps it back to None.
        params.insert(
            "p4".to_owned(),
            Value::String(config.digest.as_deref().unwrap_or_default().into()),
        );

        session.execute_with_params(
            "INSERT (:_EmbeddingConfig {provider: $p0, model: $p1, dimensions: $p2, api_key_env: $p3, digest: $p4})",
            params,
        )?;
        Ok(())
    }

    /// Stamps the recorded config's digest onto its entry when that entry's row has no `digest`
    /// property. Writes `''` when the recorded config has no digest.
    ///
    /// This must run before the recorded config is swapped. A legacy row inherits the recorded
    /// config's digest, so a swapped config would let it resolve to the new digest.
    fn backfill_previous_entry_digest(&self) -> Result<()> {
        let Some(previous) = self.load_embedding_config()? else {
            return Ok(());
        };
        let Some((entry, absent)) = self.resolve_entry(
            &previous.provider,
            &previous.model,
            previous.dimensions,
            previous.digest.as_deref(),
        )?
        else {
            return Ok(());
        };
        if !absent {
            return Ok(());
        }

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(entry.id));
        params.insert(
            "p1".to_owned(),
            Value::String(previous.digest.as_deref().unwrap_or_default().into()),
        );
        self.db.session().execute_with_params(
            "MATCH (n:_EmbeddingConfigEntry WHERE n.id = $p0) SET n.digest = $p1",
            params,
        )?;
        Ok(())
    }

    /// Loads the persisted embedding configuration, or `None` if not configured.
    pub fn load_embedding_config(&self) -> Result<Option<EmbeddingConfig>> {
        let session = self.db.session();
        let result = session
            .execute("MATCH (n:_EmbeddingConfig) RETURN n.provider, n.model, n.dimensions, n.api_key_env, n.digest")?;

        if result.is_empty() {
            return Ok(None);
        }

        let row = &result.rows()[0];
        let provider = value_as_str(&row[0]).unwrap_or_default().to_string();
        let model = value_as_str(&row[1]).unwrap_or_default().to_string();
        let dimensions = match &row[2] {
            Value::Int64(n) => *n as usize,
            _ => 0,
        };
        let api_key_env = value_as_str(&row[3]).unwrap_or_default().to_string();
        // Nodes written before the digest field existed have no `digest`
        // property; both absence and the empty-string sentinel mean None.
        let digest = row
            .get(4)
            .and_then(value_as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        Ok(Some(EmbeddingConfig {
            provider,
            model,
            dimensions,
            api_key_env,
            digest,
        }))
    }

    // ── Embedding config mapping table operations ──────────────────

    /// Loads all embedding config mapping entries, ordered by ID.
    pub fn load_embedding_config_entries(&self) -> Result<Vec<EmbeddingConfigEntry>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_EmbeddingConfigEntry) \
                 RETURN {EMBEDDING_CONFIG_ENTRY_RETURN_COLUMNS} ORDER BY n.id"
        ))?;

        Ok(result
            .rows()
            .iter()
            .map(|row| embedding_config_entry_from_row(row))
            .collect())
    }

    /// Resolves a (provider, model, dimensions, digest) identity to its mapping entry id. Never
    /// writes. Every entry lookup goes through this function.
    ///
    /// A row that stores a digest, or stores `''`, has exactly that digest. A row with no `digest`
    /// property predates entry digests. Its effective digest is the recorded config's digest when
    /// it is the sole entry for the tuple and the recorded config has the same tuple. Otherwise its
    /// effective digest is `None`. A lookup returns the entry whose effective digest equals the
    /// looked-up digest, or `None`.
    pub fn resolve_embedding_config_entry(
        &self,
        provider: &str,
        model: &str,
        dimensions: usize,
        digest: Option<&str>,
    ) -> Result<Option<i64>> {
        Ok(self
            .resolve_entry(provider, model, dimensions, digest)?
            .map(|(entry, _)| entry.id))
    }

    /// Returns the resolved entry and whether its row lacks a `digest` property.
    fn resolve_entry(
        &self,
        provider: &str,
        model: &str,
        dimensions: usize,
        digest: Option<&str>,
    ) -> Result<Option<(EmbeddingConfigEntry, bool)>> {
        // The digest is compared here rather than in the query, because a plain
        // `n.digest = ''` match would miss rows that have no digest property.
        let mut candidates = self.embedding_config_entries_for_tuple(provider, model, dimensions)?;

        // Only a sole legacy row can inherit the recorded digest.
        let inherited = if candidates.len() == 1 && candidates[0].1 {
            self.load_embedding_config()?
                .filter(|c| c.provider == provider && c.model == model && c.dimensions == dimensions)
                .and_then(|c| c.digest)
        } else {
            None
        };

        let pos = candidates.iter().position(|(entry, absent)| {
            let effective = if *absent {
                inherited.as_deref()
            } else {
                entry.digest.as_deref()
            };
            effective == digest
        });
        Ok(pos.map(|pos| candidates.swap_remove(pos)))
    }

    /// Loads every mapping entry sharing a (provider, model, dimensions) tuple.
    /// Each entry is paired with whether its row has no `digest` property.
    fn embedding_config_entries_for_tuple(
        &self,
        provider: &str,
        model: &str,
        dimensions: usize,
    ) -> Result<Vec<(EmbeddingConfigEntry, bool)>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(provider.into()));
        params.insert("p1".to_owned(), Value::String(model.into()));
        params.insert("p2".to_owned(), Value::Int64(dimensions as i64));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_EmbeddingConfigEntry WHERE n.provider = $p0 AND n.model = $p1 AND n.dimensions = $p2) \
                 RETURN {EMBEDDING_CONFIG_ENTRY_RETURN_COLUMNS} ORDER BY n.id"
            ),
            params,
        )?;

        Ok(result
            .rows()
            .iter()
            .map(|row| {
                let absent = !matches!(row.get(4), Some(Value::String(_)));
                (embedding_config_entry_from_row(row), absent)
            })
            .collect())
    }

    /// Returns the next available mapping entry ID (max existing + 1, or 1).
    fn next_embedding_config_id(&self) -> Result<i64> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_EmbeddingConfigEntry) RETURN n.id ORDER BY n.id DESC")?;

        if result.is_empty() {
            return Ok(1);
        }
        match &result.rows()[0][0] {
            Value::Int64(n) => Ok(n + 1),
            _ => Ok(1),
        }
    }

    /// Ensures a mapping entry exists for the given config's (provider, model,
    /// dimensions, digest) identity. Returns the entry's integer ID.
    ///
    /// If the resolver finds a matching entry, its ID is returned without
    /// creating a duplicate. Otherwise a new entry is inserted with a
    /// monotonically increasing ID.
    pub fn store_embedding_config_entry(&self, config: &EmbeddingConfig) -> Result<i64> {
        if let Some(id) = self.resolve_embedding_config_entry(
            &config.provider,
            &config.model,
            config.dimensions,
            config.digest.as_deref(),
        )? {
            return Ok(id);
        }

        let id = self.next_embedding_config_id()?;
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(id));
        params.insert("p1".to_owned(), Value::String(config.provider.as_str().into()));
        params.insert("p2".to_owned(), Value::String(config.model.as_str().into()));
        params.insert("p3".to_owned(), Value::Int64(config.dimensions as i64));
        // Empty string stands in for "no digest", as on `_EmbeddingConfig`.
        params.insert(
            "p4".to_owned(),
            Value::String(config.digest.as_deref().unwrap_or_default().into()),
        );

        session.execute_with_params(
            "INSERT (:_EmbeddingConfigEntry {id: $p0, provider: $p1, model: $p2, dimensions: $p3, digest: $p4})",
            params,
        )?;

        Ok(id)
    }

    /// Returns the mapping entry ID for the current embedding configuration,
    /// or `None` if no embedding config is stored.
    pub fn current_embedding_config_id(&self) -> Result<Option<i64>> {
        let config = match self.load_embedding_config()? {
            Some(c) => c,
            None => return Ok(None),
        };
        self.resolve_embedding_config_entry(
            &config.provider,
            &config.model,
            config.dimensions,
            config.digest.as_deref(),
        )
    }

    // ── Extraction configuration operations ────────────────────────

    /// Persists extraction provider configuration in the registry.
    ///
    /// Replaces any existing `_ExtractionConfig` node. Only one extraction
    /// configuration is stored per database instance.
    pub fn store_extraction_config(&self, config: &ExtractionConfig) -> Result<()> {
        let session = self.db.session();

        // Remove any existing config.
        session.execute("MATCH (n:_ExtractionConfig) DELETE n")?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(config.provider.as_str().into()));
        params.insert("p1".to_owned(), Value::String(config.model.as_str().into()));
        params.insert("p2".to_owned(), Value::String(config.api_key_env.as_str().into()));

        session.execute_with_params(
            "INSERT (:_ExtractionConfig {provider: $p0, model: $p1, api_key_env: $p2})",
            params,
        )?;

        Ok(())
    }

    /// Loads the persisted extraction configuration, or `None` if not configured.
    pub fn load_extraction_config(&self) -> Result<Option<ExtractionConfig>> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_ExtractionConfig) RETURN n.provider, n.model, n.api_key_env")?;

        if result.is_empty() {
            return Ok(None);
        }

        let row = &result.rows()[0];
        let provider = value_as_str(&row[0]).unwrap_or_default().to_string();
        let model = value_as_str(&row[1]).unwrap_or_default().to_string();
        let api_key_env = value_as_str(&row[2]).unwrap_or_default().to_string();

        Ok(Some(ExtractionConfig {
            provider,
            model,
            api_key_env,
        }))
    }

    // ── Secret-scan policy operations ──────────────────────────────

    /// Persists the per-instance secret-scan action policy.
    ///
    /// Stored as a singleton `_SecretScanConfig` node carrying the policy as
    /// its lowercase string form (`"reject"` | `"redact"` | `"flag"`), the
    /// elision context size as an i64, and the sync-import scan opt-in as
    /// an i64 boolean. Replaces any existing config; one policy node per
    /// database instance. Preserves the previously-stored context_chars and
    /// scan_on_sync values so callers that only set the policy don't reset
    /// the sibling fields as a side effect of the DELETE+INSERT.
    pub fn store_secret_scan_policy(&self, policy: SecretScanPolicy) -> Result<()> {
        let existing_chars = self.load_secret_scan_context_chars()?;
        let existing_sync = self.load_sync_scan_enabled()?;
        self.upsert_secret_scan_config(policy, existing_chars, existing_sync)
    }

    /// Loads the persisted secret-scan policy, defaulting to
    /// [`SecretScanPolicy::Reject`] when no config node exists. Operators
    /// must opt out of the safe default explicitly via
    /// [`store_secret_scan_policy`].
    pub fn load_secret_scan_policy(&self) -> Result<SecretScanPolicy> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_SecretScanConfig) RETURN n.policy")?;
        if result.is_empty() {
            return Ok(SecretScanPolicy::default());
        }
        let row = &result.rows()[0];
        let raw = value_as_str(&row[0]).unwrap_or_default();
        // An unrecognized value in storage falls back to the safe default
        // rather than failing loudly: a registry-corruption scenario should
        // not block ingest behind a parser error.
        Ok(raw.parse().unwrap_or_default())
    }

    /// Persists the per-instance elision context size in characters,
    /// preserving the existing policy and scan_on_sync values. See
    /// [`store_secret_scan_policy`] for the storage shape.
    pub fn store_secret_scan_context_chars(&self, chars: usize) -> Result<()> {
        let existing_policy = self.load_secret_scan_policy()?;
        let existing_sync = self.load_sync_scan_enabled()?;
        self.upsert_secret_scan_config(existing_policy, chars, existing_sync)
    }

    /// Loads the persisted elision context size in characters, defaulting to
    /// [`DEFAULT_CONTEXT_CHARS`] when no config node exists or the column is
    /// absent / non-positive. A non-positive stored value falls back to the
    /// default rather than producing a degenerate empty window.
    pub fn load_secret_scan_context_chars(&self) -> Result<usize> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_SecretScanConfig) RETURN n.context_chars")?;
        if result.is_empty() {
            return Ok(DEFAULT_CONTEXT_CHARS);
        }
        let row = &result.rows()[0];
        match &row[0] {
            Value::Int64(n) if *n >= 0 => Ok(*n as usize),
            // Missing column or unexpected type — fall back to the default.
            _ => Ok(DEFAULT_CONTEXT_CHARS),
        }
    }

    /// Persists the per-instance sync-import scan opt-in, preserving the
    /// existing policy and context_chars values. See
    /// [`store_secret_scan_policy`] for the storage shape.
    pub fn store_sync_scan_enabled(&self, enabled: bool) -> Result<()> {
        let existing_policy = self.load_secret_scan_policy()?;
        let existing_chars = self.load_secret_scan_context_chars()?;
        self.upsert_secret_scan_config(existing_policy, existing_chars, enabled)
    }

    /// Loads the persisted sync-import scan opt-in, defaulting to `false`
    /// when no config node exists or the property is absent. The default
    /// is the proposal's safe stance (Q6): trust the peer's scanner unless
    /// the operator explicitly opts in to defense-in-depth.
    pub fn load_sync_scan_enabled(&self) -> Result<bool> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_SecretScanConfig) RETURN n.scan_on_sync")?;
        if result.is_empty() {
            return Ok(false);
        }
        let row = &result.rows()[0];
        match &row[0] {
            Value::Int64(n) => Ok(*n != 0),
            // Missing property or unexpected type — fall back to the default.
            _ => Ok(false),
        }
    }

    /// Internal helper that does the DELETE+INSERT for the singleton
    /// `_SecretScanConfig` node, writing the policy, context size, and
    /// sync-import opt-in in one atomic-from-the-caller's-perspective pair
    /// of statements.
    fn upsert_secret_scan_config(
        &self,
        policy: SecretScanPolicy,
        context_chars: usize,
        scan_on_sync: bool,
    ) -> Result<()> {
        let session = self.db.session();
        session.execute("MATCH (n:_SecretScanConfig) DELETE n")?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(policy.as_str().into()));
        params.insert("p1".to_owned(), Value::Int64(context_chars as i64));
        params.insert("p2".to_owned(), Value::Int64(if scan_on_sync { 1 } else { 0 }));
        session.execute_with_params(
            "INSERT (:_SecretScanConfig {policy: $p0, context_chars: $p1, scan_on_sync: $p2})",
            params,
        )?;
        Ok(())
    }

    // ── Graph-expansion config operations ─────────────────────────

    /// Persists the per-instance graph-expansion config.
    ///
    /// Stored as a singleton `_GraphExpansionConfig` node carrying the enabled
    /// gate as an i64 boolean, the decay multiplier as an f64, and the
    /// per-anchor cap as an i64. Replaces any existing config; one config node
    /// per database instance.
    pub fn store_graph_expansion_config(&self, config: GraphExpansionConfig) -> Result<()> {
        let session = self.db.session();
        session.execute("MATCH (n:_GraphExpansionConfig) DELETE n")?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(if config.enabled { 1 } else { 0 }));
        params.insert("p1".to_owned(), Value::Float64(config.decay));
        params.insert("p2".to_owned(), Value::Int64(config.max_per_anchor as i64));
        session.execute_with_params(
            "INSERT (:_GraphExpansionConfig {enabled: $p0, decay: $p1, max_per_anchor: $p2})",
            params,
        )?;
        Ok(())
    }

    /// Loads the persisted graph-expansion config, defaulting to
    /// [`GraphExpansionConfig::default`] (expansion ON) when no config node
    /// exists. A missing or wrongly-typed property falls back to the field
    /// default rather than failing loudly: a registry-corruption scenario
    /// should not block search behind a parser error.
    pub fn load_graph_expansion_config(&self) -> Result<GraphExpansionConfig> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_GraphExpansionConfig) RETURN n.enabled, n.decay, n.max_per_anchor")?;
        if result.is_empty() {
            return Ok(GraphExpansionConfig::default());
        }
        let defaults = GraphExpansionConfig::default();
        let row = &result.rows()[0];
        let enabled = match &row[0] {
            Value::Int64(n) => *n != 0,
            _ => defaults.enabled,
        };
        let decay = match &row[1] {
            Value::Float64(f) => *f,
            _ => defaults.decay,
        };
        let max_per_anchor = match &row[2] {
            Value::Int64(n) if *n > 0 => *n as usize,
            _ => defaults.max_per_anchor,
        };
        Ok(GraphExpansionConfig {
            enabled,
            decay,
            max_per_anchor,
        })
    }

    // ── Secret-scan allowlist operations ──────────────────────────

    /// Inserts a secret-scan allowlist entry.
    ///
    /// `pattern_kind = Regex` patterns are compiled before insert so a
    /// malformed pattern fails loudly here rather than at scan time on every
    /// future request. The caller (CLI in 49.2) mints `entry_id` as UUIDv4.
    pub fn add_allowlist_entry(&self, record: &AllowlistRecord) -> Result<()> {
        if record.pattern_kind == AllowlistPatternKind::Regex {
            CompiledAllowlistEntry::regex(&record.rule_id, &record.pattern)
                .map_err(|source| Error::AllowlistPatternCompile { source })?;
        }

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(record.entry_id.clone().into()));
        params.insert("p1".to_owned(), Value::String(record.rule_id.clone().into()));
        params.insert("p2".to_owned(), Value::String(record.pattern.clone().into()));
        params.insert("p3".to_owned(), Value::String(record.pattern_kind.as_str().into()));
        params.insert("p4".to_owned(), Value::String(record.scope.to_string().into()));
        params.insert("p5".to_owned(), Value::String(record.reason.clone().into()));
        params.insert("p6".to_owned(), Value::Int64(record.created_at_ms));
        // Sentinel `-1` encodes "no expiry"; load_active_allowlist treats
        // expires_at == -1 as never-expiring. Avoids dealing with NULL in
        // cypher and keeps the property's stored type uniform.
        params.insert(
            "p7".to_owned(),
            Value::Int64(record.expires_at_ms.unwrap_or(NO_EXPIRY_SENTINEL)),
        );

        session.execute_with_params(
            "INSERT (:_SecretAllowlistEntry {\
                entry_id: $p0, rule_id: $p1, pattern: $p2, pattern_kind: $p3, \
                scope: $p4, reason: $p5, created_at: $p6, expires_at: $p7\
             })",
            params,
        )?;
        Ok(())
    }

    /// Removes the allowlist entry with the given `entry_id`. Returns `true`
    /// when an entry was deleted, `false` when no such entry existed.
    pub fn remove_allowlist_entry(&self, entry_id: &str) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(entry_id.into()));

        let existed = session.execute_with_params(
            "MATCH (n:_SecretAllowlistEntry WHERE n.entry_id = $p0) RETURN n.entry_id",
            params,
        )?;
        if existed.is_empty() {
            return Ok(false);
        }

        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(entry_id.into()));
        session.execute_with_params(
            "MATCH (n:_SecretAllowlistEntry WHERE n.entry_id = $p0) DELETE n",
            delete_params,
        )?;
        Ok(true)
    }

    /// Lists every allowlist entry, including expired ones, ordered by
    /// `created_at`. Used by the operator-facing `list` CLI (49.2); for the
    /// scan path use [`load_active_allowlist`].
    pub fn list_allowlist_entries(&self) -> Result<Vec<AllowlistRecord>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_SecretAllowlistEntry) RETURN {ALLOWLIST_RETURN_COLUMNS} ORDER BY n.created_at"
        ))?;
        result.rows().iter().map(|row| allowlist_record_from_row(row)).collect()
    }

    /// Returns the subset of allowlist entries that are still active at
    /// `now_epoch_ms` — entries with `expires_at_ms == None` or
    /// `expires_at_ms > now`. Ordered by `created_at`.
    pub fn load_active_allowlist(&self, now_epoch_ms: i64) -> Result<Vec<AllowlistRecord>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(now_epoch_ms));
        params.insert("p1".to_owned(), Value::Int64(NO_EXPIRY_SENTINEL));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_SecretAllowlistEntry \
                 WHERE n.expires_at = $p1 OR n.expires_at > $p0) \
                 RETURN {ALLOWLIST_RETURN_COLUMNS} ORDER BY n.created_at"
            ),
            params,
        )?;
        result.rows().iter().map(|row| allowlist_record_from_row(row)).collect()
    }

    /// Returns the stable identity, minting it only for a registry without one.
    pub fn ensure_database_id(&self) -> Result<String> {
        if let Some(id) = self.sync_state("database-id")? {
            return Ok(id);
        }
        let id = uuid::Uuid::new_v4().to_string();
        self.set_sync_state("database-id", &id)?;
        self.sync_state("database-id")?
            .ok_or_else(|| crate::Error::InvalidSyncState {
                reason: "database identity was not persisted".into(),
            })
    }

    pub fn regenerate_database_id(&self) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        self.set_sync_state("database-id", &id)?;
        Ok(id)
    }

    /// Reads registry-owned sync metadata under the database manager's lock.
    pub fn sync_state(&self, key: &str) -> Result<Option<String>> {
        let result = self.db.session().execute_with_params(
            "MATCH (n:_DatabaseSyncState {key: $key}) RETURN n.value",
            HashMap::from([("key".into(), Value::String(key.into()))]),
        )?;
        match result.rows().first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.to_string())),
            _ => Err(crate::Error::InvalidSyncState {
                reason: format!("invalid value for {key}"),
            }),
        }
    }

    /// Inserts or updates one sync metadata record without deleting its old value first.
    pub fn set_sync_state(&self, key: &str, value: &str) -> Result<()> {
        let exists = self.sync_state(key)?.is_some();
        self.db.session().execute_with_params(
            if exists {
                "MATCH (n:_DatabaseSyncState {key: $key}) SET n.value = $value"
            } else {
                "INSERT (:_DatabaseSyncState {key: $key, value: $value})"
            },
            HashMap::from([
                ("key".into(), Value::String(key.into())),
                ("value".into(), Value::String(value.into())),
            ]),
        )?;
        Ok(())
    }

    // ── Sync cursor operations ─────────────────────────────────────

    /// Returns the persisted sync cursor for a source/target pair, if present.
    pub fn get_sync_cursor(
        &self,
        source_db_dir: &str,
        source_layer: &LayerId,
        target_db_dir: &str,
        target_layer: &LayerId,
    ) -> Result<Option<SyncCursor>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(source_db_dir.into()));
        params.insert("p1".to_owned(), Value::String(source_layer.as_str().into()));
        params.insert("p2".to_owned(), Value::String(target_db_dir.into()));
        params.insert("p3".to_owned(), Value::String(target_layer.as_str().into()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_SyncCursorEntry \
                 WHERE n.source_db_dir = $p0 AND n.source_layer = $p1 \
                   AND n.target_db_dir = $p2 AND n.target_layer = $p3) \
                 RETURN {SYNC_CURSOR_RETURN_COLUMNS}"
            ),
            params,
        )?;

        if result.is_empty() {
            return Ok(None);
        }

        Ok(Some(sync_cursor_from_row(&result.rows()[0])?))
    }

    /// Inserts or replaces the sync cursor for a source/target pair.
    pub fn upsert_sync_cursor(&self, cursor: &SyncCursor) -> Result<()> {
        let session = self.db.session();
        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(cursor.source_db_dir.clone().into()));
        delete_params.insert("p1".to_owned(), Value::String(cursor.source_layer.as_str().into()));
        delete_params.insert("p2".to_owned(), Value::String(cursor.target_db_dir.clone().into()));
        delete_params.insert("p3".to_owned(), Value::String(cursor.target_layer.as_str().into()));
        session.execute_with_params(
            "MATCH (n:_SyncCursorEntry \
             WHERE n.source_db_dir = $p0 AND n.source_layer = $p1 \
               AND n.target_db_dir = $p2 AND n.target_layer = $p3) \
             DELETE n",
            delete_params,
        )?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(cursor.source_db_dir.clone().into()));
        params.insert("p1".to_owned(), Value::String(cursor.source_layer.as_str().into()));
        params.insert("p2".to_owned(), Value::String(cursor.target_db_dir.clone().into()));
        params.insert("p3".to_owned(), Value::String(cursor.target_layer.as_str().into()));
        params.insert("p4".to_owned(), Value::Int64(cursor.last_entry_id as i64));
        params.insert("p5".to_owned(), Value::Int64(cursor.last_timestamp_ms));
        params.insert("p6".to_owned(), Value::Int64(cursor.updated_at_ms));

        session.execute_with_params(
            "INSERT (:_SyncCursorEntry {\
                source_db_dir: $p0, source_layer: $p1, \
                target_db_dir: $p2, target_layer: $p3, \
                last_entry_id: $p4, last_timestamp_ms: $p5, updated_at_ms: $p6\
             })",
            params,
        )?;

        Ok(())
    }

    // ── Token operations ──────────────────────────────────────────

    /// Stores a hashed API token in the registry.
    pub fn store_token(
        &self,
        hash: &str,
        label: &str,
        identity: &str,
        principal_type: crate::auth::PrincipalType,
    ) -> Result<()> {
        let created_at = crate::auth::now_epoch_secs();

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(hash.into()));
        params.insert("p1".to_owned(), Value::String(label.into()));
        params.insert("p2".to_owned(), Value::String(identity.into()));
        params.insert("p3".to_owned(), Value::Int64(created_at));
        params.insert("p4".to_owned(), Value::String(principal_type.to_string().into()));

        session.execute_with_params(
            "INSERT (:_TokenEntry {\
                token_hash: $p0, label: $p1, identity: $p2, \
                created_at: $p3, revoked: 0, principal_type: $p4\
             })",
            params,
        )?;

        Ok(())
    }

    /// Looks up a non-revoked token by its SHA-256 hash.
    pub fn lookup_token_by_hash(&self, hash: &str) -> Result<Option<TokenRecord>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(hash.into()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_TokenEntry WHERE n.token_hash = $p0 AND n.revoked = 0) \
                 RETURN {TOKEN_RETURN_COLUMNS}"
            ),
            params,
        )?;

        if result.is_empty() {
            return Ok(None);
        }

        Ok(Some(token_record_from_row(&result.rows()[0])))
    }

    /// Lists all token records (active and revoked).
    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_TokenEntry) RETURN {TOKEN_RETURN_COLUMNS} ORDER BY n.created_at"
        ))?;

        Ok(result.rows().iter().map(|row| token_record_from_row(row)).collect())
    }

    /// Returns true if any non-revoked token exists in the registry.
    pub fn has_active_tokens(&self) -> Result<bool> {
        let session = self.db.session();
        let result = session.execute("MATCH (n:_TokenEntry WHERE n.revoked = 0) RETURN n.token_hash")?;
        Ok(!result.is_empty())
    }

    /// Revokes a token identified by a hash prefix. Returns true if a token
    /// was found and revoked.
    pub fn revoke_token(&self, hash_prefix: &str) -> Result<bool> {
        let tokens = self.list_tokens()?;
        let matches: Vec<&TokenRecord> = tokens
            .iter()
            .filter(|t| t.token_hash.starts_with(hash_prefix) && !t.revoked)
            .collect();

        if matches.is_empty() {
            return Ok(false);
        }

        if matches.len() > 1 {
            return Err(Error::AmbiguousTokenPrefix {
                prefix: hash_prefix.to_string(),
                count: matches.len(),
            });
        }

        let full_hash = &matches[0].token_hash;
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(full_hash.as_str().into()));

        session.execute_with_params(
            "MATCH (n:_TokenEntry WHERE n.token_hash = $p0) SET n.revoked = 1 RETURN n.token_hash",
            params,
        )?;

        Ok(true)
    }

    // ── Routing rule operations ──────────────────────────────────

    /// Lists the routing rules in evaluation order.
    pub fn list_routing_rules(&self) -> Result<Vec<RoutingRule>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_RoutingRule) RETURN {ROUTING_RULE_RETURN_COLUMNS} ORDER BY n.position"
        ))?;
        result.rows().iter().map(|row| routing_rule_from_row(row)).collect()
    }

    /// Inserts a rule at a 1-based position, or at the end when `position` is
    /// `None`. Later rules shift down by one.
    ///
    /// Refuses a target tier outside the persisted hierarchy. The outcome
    /// carries the warnings the operator should read before relying on the rule.
    pub fn add_routing_rule(
        &self,
        position: Option<usize>,
        pattern: RoutePattern,
        target_tier: &TierName,
    ) -> Result<RoutingRuleAdded> {
        let (hierarchy, _) = self.load_hierarchy()?.ok_or_else(|| Error::InvalidRoutingRule {
            reason: "the database has no tier hierarchy yet".to_string(),
        })?;
        if !hierarchy.contains(target_tier) {
            let known: Vec<&str> = hierarchy.iter().map(TierName::as_str).collect();
            return Err(Error::InvalidRoutingRule {
                reason: format!(
                    "tier `{target_tier}` is not in the hierarchy (tiers: {})",
                    known.join(", ")
                ),
            });
        }

        let mut rules = self.list_routing_rules()?;
        let position = position.unwrap_or(rules.len() + 1);
        if position == 0 || position > rules.len() + 1 {
            return Err(Error::InvalidRoutingRule {
                reason: format!(
                    "position {position} is out of range: rules are numbered from 1, and the next free position is {}",
                    rules.len() + 1
                ),
            });
        }

        rules.insert(
            position - 1,
            RoutingRule {
                position,
                pattern,
                target_tier: target_tier.clone(),
            },
        );
        for (index, rule) in rules.iter_mut().enumerate() {
            rule.position = index + 1;
        }
        self.rewrite_routing_rules(&rules)?;

        let rule = rules[position - 1].clone();
        let tier_has_layers = !self.list_layers_by_tier(target_tier)?.is_empty();
        let warnings = rule_set_warnings(&rules, &rule, hierarchy.identity_tier(), tier_has_layers);
        Ok(RoutingRuleAdded { rule, rules, warnings })
    }

    /// Deletes the rule at a 1-based position and closes the gap.
    pub fn delete_routing_rule(&self, position: usize) -> Result<RoutingRule> {
        let mut rules = self.list_routing_rules()?;
        if position == 0 || position > rules.len() {
            return Err(Error::RoutingRuleNotFound { position });
        }
        let removed = rules.remove(position - 1);
        for (index, rule) in rules.iter_mut().enumerate() {
            rule.position = index + 1;
        }
        self.rewrite_routing_rules(&rules)?;
        Ok(removed)
    }

    /// Whether any rule targets a tier other than the identity tier. This is
    /// the trigger for the old-client gate and the detached-run gate.
    pub fn has_non_identity_routing_rule(&self) -> Result<bool> {
        let Some((hierarchy, _)) = self.load_hierarchy()? else {
            return Ok(false);
        };
        Ok(self
            .list_routing_rules()?
            .iter()
            .any(|rule| rule.target_tier != *hierarchy.identity_tier()))
    }

    /// The rules that target `tier`, in evaluation order.
    pub fn routing_rules_targeting(&self, tier: &TierName) -> Result<Vec<RoutingRule>> {
        Ok(self
            .list_routing_rules()?
            .into_iter()
            .filter(|rule| rule.target_tier == *tier)
            .collect())
    }

    /// Refuses a hierarchy that drops a tier some rule targets.
    fn ensure_rules_survive_hierarchy(&self, hierarchy: &TierHierarchy) -> Result<()> {
        let rules = self.list_routing_rules()?;
        if let Some(rule) = first_rule_targeting_missing_tier(&rules, hierarchy.tiers()) {
            return Err(Error::TierHierarchyConflict {
                reason: format!(
                    "{rule} targets tier `{}`, which the new hierarchy drops. Delete the rule first with \
                     `elastane route delete {}`",
                    rule.target_tier, rule.position
                ),
            });
        }
        Ok(())
    }

    /// Replaces the whole rule list. The list is small, so a rewrite is the
    /// simplest way to keep positions contiguous.
    fn rewrite_routing_rules(&self, rules: &[RoutingRule]) -> Result<()> {
        let session = self.db.session();
        session.execute("MATCH (n:_RoutingRule) DELETE n")?;
        for rule in rules {
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::Int64(rule.position as i64));
            params.insert("p1".to_owned(), Value::String(rule.pattern.kind().into()));
            params.insert(
                "p2".to_owned(),
                Value::String(rule.pattern.branch_name().unwrap_or_default().into()),
            );
            params.insert("p3".to_owned(), Value::String(rule.target_tier.as_str().into()));
            session.execute_with_params(
                "INSERT (:_RoutingRule {position: $p0, kind: $p1, branch: $p2, target_tier: $p3})",
                params,
            )?;
        }
        Ok(())
    }

    // ── Catch-up state operations ────────────────────────────────

    /// Lists the ingested tips of one repo in one layer, oldest first.
    pub fn list_ingest_tips(&self, layer_id: &LayerId, repo: &str) -> Result<Vec<IngestTip>> {
        Ok(self
            .load_tip_rows(layer_id, repo)?
            .into_iter()
            .map(|row| IngestTip {
                sha: row.sha,
                known_missing: row.missing,
            })
            .collect())
    }

    /// Adds `sha` to the repo's tip set in a layer and returns the size of the set.
    ///
    /// The add is a union, so concurrent runs cannot lose each other's tips and a repeated add changes nothing but the
    /// tip's age. `rejected` joins the tip's known-missing list. `resolved` leaves every tip's list, since the run
    /// sent those commits again and they landed. When the set grows past [`MAX_INGEST_TIPS`], the oldest tips go
    /// first. The newest tip never goes. An evicted tip hands its known-missing commits to the oldest survivor, so
    /// they are still sent.
    ///
    /// The layer must be registered. The caller has already authorized the write.
    pub fn add_ingest_tip(
        &self,
        layer_id: &LayerId,
        repo: &str,
        sha: &str,
        rejected: &[String],
        resolved: &[String],
    ) -> Result<usize> {
        if repo.is_empty() {
            return Err(Error::InvalidIngestState {
                reason: "the repo identity is empty".to_string(),
            });
        }
        check_commit_sha(sha)?;
        for list in [rejected, resolved] {
            if list.len() > MAX_KNOWN_MISSING {
                return Err(Error::InvalidIngestState {
                    reason: format!(
                        "{} commit SHAs exceed the limit of {MAX_KNOWN_MISSING} per tip",
                        list.len()
                    ),
                });
            }
            list.iter().try_for_each(|s| check_commit_sha(s))?;
        }
        self.require_registered(layer_id)?;

        let mut rows = self.load_tip_rows(layer_id, repo)?;
        let next_seq = rows.iter().map(|row| row.seq).max().unwrap_or(0) + 1;

        for row in &mut rows {
            let before = row.missing.len();
            row.missing.retain(|missing| !resolved.contains(missing));
            row.dirty |= row.missing.len() != before;
            if row.sha == sha {
                for missing in rejected {
                    if !row.missing.contains(missing) {
                        row.missing.push(missing.clone());
                    }
                }
                row.seq = next_seq;
                row.dirty = true;
            }
        }
        if !rows.iter().any(|row| row.sha == sha) {
            rows.push(TipRow {
                sha: sha.to_string(),
                seq: next_seq,
                missing: rejected.to_vec(),
                stored: false,
                dirty: true,
            });
        }

        rows.sort_by_key(|row| row.seq);
        let mut evicted_shas = Vec::new();
        while rows.len() > MAX_INGEST_TIPS {
            let evicted = rows.remove(0);
            let heir = &mut rows[0];
            for missing in evicted.missing {
                if !heir.missing.contains(&missing) {
                    heir.missing.push(missing);
                }
            }
            heir.dirty = true;
            evicted_shas.push(evicted.sha);
        }

        // The heir is written before the evicted tips go, so a failure between the two loses no known-missing commit.
        for row in rows.iter().filter(|row| row.dirty) {
            self.write_tip_row(layer_id, repo, row)?;
        }
        for sha in &evicted_shas {
            self.delete_tip_row(layer_id, repo, sha)?;
        }
        Ok(rows.len())
    }

    fn load_tip_rows(&self, layer_id: &LayerId, repo: &str) -> Result<Vec<TipRow>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(repo.into()));
        let result = session.execute_with_params(
            "MATCH (n:_IngestTip WHERE n.layer_id = $p0 AND n.repo = $p1) \
             RETURN n.sha, n.seq, n.missing_json ORDER BY n.seq",
            params,
        )?;
        result
            .rows()
            .iter()
            .map(|row| {
                let seq = match &row[1] {
                    Value::Int64(n) => *n,
                    other => {
                        return Err(Error::InvalidIngestState {
                            reason: format!("stored tip has an invalid sequence {other:?}"),
                        });
                    }
                };
                let missing: Vec<String> =
                    serde_json::from_str(value_as_str(&row[2]).unwrap_or("[]")).map_err(|e| {
                        Error::InvalidIngestState {
                            reason: format!("stored tip has a corrupt known-missing list: {e}"),
                        }
                    })?;
                Ok(TipRow {
                    sha: value_as_str(&row[0]).unwrap_or_default().to_string(),
                    seq,
                    missing,
                    stored: true,
                    dirty: false,
                })
            })
            .collect()
    }

    fn delete_tip_row(&self, layer_id: &LayerId, repo: &str, sha: &str) -> Result<()> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(repo.into()));
        params.insert("p2".to_owned(), Value::String(sha.into()));
        self.db.session().execute_with_params(
            "MATCH (n:_IngestTip WHERE n.layer_id = $p0 AND n.repo = $p1 AND n.sha = $p2) DELETE n",
            params,
        )?;
        Ok(())
    }

    /// Inserts a tip row, or updates it in place when the row is stored and changed.
    fn write_tip_row(&self, layer_id: &LayerId, repo: &str, row: &TipRow) -> Result<()> {
        let missing_json = serde_json::to_string(&row.missing).expect("Vec<String> serialization cannot fail");
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(repo.into()));
        params.insert("p2".to_owned(), Value::String(row.sha.as_str().into()));
        params.insert("p3".to_owned(), Value::Int64(row.seq));
        params.insert("p4".to_owned(), Value::String(missing_json.into()));
        let session = self.db.session();
        if row.stored {
            session.execute_with_params(
                "MATCH (n:_IngestTip WHERE n.layer_id = $p0 AND n.repo = $p1 AND n.sha = $p2) \
                 SET n.seq = $p3, n.missing_json = $p4",
                params,
            )?;
        } else {
            session.execute_with_params(
                "INSERT (:_IngestTip {layer_id: $p0, repo: $p1, sha: $p2, seq: $p3, missing_json: $p4})",
                params,
            )?;
        }
        Ok(())
    }

    /// Returns the doc skip entries of one key in a layer, by relative path.
    ///
    /// The key is the first segment of a doc ID, marker included.
    pub fn load_doc_skip(&self, layer_id: &LayerId, key: &str) -> Result<BTreeMap<String, DocSkipEntry>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(key.into()));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_DocSkip WHERE n.layer_id = $p0 AND n.key = $p1) \
             RETURN n.relpath, n.hash, n.form, n.coord_version",
            params,
        )?;
        Ok(result
            .rows()
            .iter()
            .map(|row| {
                (
                    value_as_str(&row[0]).unwrap_or_default().to_string(),
                    DocSkipEntry {
                        hash: value_as_str(&row[1]).unwrap_or_default().to_string(),
                        form: value_as_str(&row[2]).map(str::to_string),
                        coordinate_version: match &row[3] {
                            Value::Int64(version) => u32::try_from(*version).ok(),
                            _ => None,
                        },
                    },
                )
            })
            .collect())
    }

    /// Records the content hash and alias form of files whose chunks all landed, and returns how many entries it wrote.
    ///
    /// An entry replaces the earlier one for the same key and path. The layer must be registered. The caller has
    /// already authorized the write.
    pub fn store_doc_skip(&self, layer_id: &LayerId, records: &[DocSkipRecord]) -> Result<usize> {
        self.require_registered(layer_id)?;
        for record in records {
            if record.key.is_empty()
                || record.relative_path.is_empty()
                || record.entry.hash.is_empty()
                || record.entry.form.as_deref().is_some_and(str::is_empty)
            {
                return Err(Error::InvalidIngestState {
                    reason: "a doc skip entry needs a key, a path, and a hash, and no empty form".to_string(),
                });
            }
        }
        // The registry has no property index, so every MATCH scans the label. Read each key's entries once, then
        // delete only the rows that change. A first run over N files deletes nothing, and a repeat run deletes only
        // the files that changed.
        let mut held: HashMap<&str, BTreeMap<String, DocSkipEntry>> = HashMap::new();
        let session = self.db.session();
        for DocSkipRecord {
            key,
            relative_path,
            entry,
        } in records
        {
            if !held.contains_key(key.as_str()) {
                held.insert(key.as_str(), self.load_doc_skip(layer_id, key)?);
            }
            let existing = held.get_mut(key.as_str()).expect("loaded above");
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
            params.insert("p1".to_owned(), Value::String(key.as_str().into()));
            params.insert("p2".to_owned(), Value::String(relative_path.as_str().into()));
            match existing.get(relative_path) {
                Some(stored) if stored == entry => continue,
                Some(_) => {
                    session.execute_with_params(
                        "MATCH (n:_DocSkip WHERE n.layer_id = $p0 AND n.key = $p1 AND n.relpath = $p2) DELETE n",
                        params.clone(),
                    )?;
                }
                None => {}
            }
            existing.insert(relative_path.clone(), entry.clone());
            params.insert("p3".to_owned(), Value::String(entry.hash.as_str().into()));
            // A missing form or version is a missing property, so a row stays the shape it always had.
            let mut insert = "INSERT (:_DocSkip {layer_id: $p0, key: $p1, relpath: $p2, hash: $p3".to_owned();
            if let Some(form) = &entry.form {
                params.insert("p4".to_owned(), Value::String(form.as_str().into()));
                insert.push_str(", form: $p4");
            }
            if let Some(version) = entry.coordinate_version {
                params.insert("p5".to_owned(), Value::Int64(i64::from(version)));
                insert.push_str(", coord_version: $p5");
            }
            insert.push_str("})");
            session.execute_with_params(&insert, params)?;
        }
        Ok(records.len())
    }

    /// Removes the skip entries of some files under one key, and returns how many were there.
    ///
    /// The key's entries are read once, so the cost is one scan of the label plus one delete for each entry found. Each
    /// file is then read as changed by the next catch-up run. The caller has already authorized the write.
    pub fn delete_doc_skips(&self, layer_id: &LayerId, key: &str, relative_paths: &[String]) -> Result<usize> {
        self.require_registered(layer_id)?;
        let held = self.load_doc_skip(layer_id, key)?;
        let session = self.db.session();
        let mut deleted = 0usize;
        let mut seen = std::collections::BTreeSet::new();
        for relative_path in relative_paths {
            if !held.contains_key(relative_path) || !seen.insert(relative_path) {
                continue;
            }
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
            params.insert("p1".to_owned(), Value::String(key.into()));
            params.insert("p2".to_owned(), Value::String(relative_path.as_str().into()));
            session.execute_with_params(
                "MATCH (n:_DocSkip WHERE n.layer_id = $p0 AND n.key = $p1 AND n.relpath = $p2) DELETE n",
                params,
            )?;
            deleted += 1;
        }
        Ok(deleted)
    }

    /// Removes the skip entries that could stand for a file at one of `relative_paths`, and returns how many it removed.
    ///
    /// A doc source's entries sit under its own key, or under a connector-style key for a page-ID file, which the
    /// caller cannot name. So with `any_legacy_key` this drops an entry under `source`, and an entry under any key that
    /// is not a path-form key (`@repo/…`, `@corpus/…`). It may drop an entry of an unrelated legacy-form source that
    /// has the same path. That costs one re-send of the file and nothing else.
    ///
    /// Without `any_legacy_key`, only the source's own entries go: those under `source`, and those of a page-ID file
    /// whose recorded alias form is `source`. That is how a path judged again finds its page-ID file without touching
    /// an unrelated source. An entry written before forms were recorded has no form and is not found this way.
    ///
    /// The registry has no property index, so this reads the layer's skip entries once and filters them in memory.
    /// It then deletes the matches through `delete_doc_skips`, once for each key found. The work is bounded by the
    /// layer's skip set, plus one more scan for each key and each entry removed. It returns at once for an empty set.
    /// The caller has already authorized the write.
    pub fn delete_doc_skips_at_paths(
        &self,
        layer_id: &LayerId,
        source: &str,
        relative_paths: &std::collections::BTreeSet<String>,
        any_legacy_key: bool,
    ) -> Result<usize> {
        if relative_paths.is_empty() {
            return Ok(0);
        }
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_DocSkip WHERE n.layer_id = $p0) RETURN n.key, n.relpath, n.form",
            params,
        )?;
        let mut matches: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in result.rows() {
            let (Some(key), Some(relative_path)) = (value_as_str(&row[0]), value_as_str(&row[1])) else {
                continue;
            };
            if !relative_paths.contains(relative_path) {
                continue;
            }
            let path_form = key.starts_with("@repo/") || key.starts_with("@corpus/");
            let ours = key == source || value_as_str(&row[2]) == Some(source);
            if ours || (any_legacy_key && !path_form) {
                matches
                    .entry(key.to_owned())
                    .or_default()
                    .push(relative_path.to_owned());
            }
        }
        let mut deleted = 0usize;
        for (key, paths) in &matches {
            deleted += self.delete_doc_skips(layer_id, key, paths)?;
        }
        Ok(deleted)
    }

    /// Removes every tip, doc skip entry and listing record of a layer.
    fn delete_ingest_state(&self, layer_id: &LayerId) -> Result<()> {
        let session = self.db.session();
        for label in INGEST_STATE_LABELS {
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
            session.execute_with_params(&format!("MATCH (n:{label} WHERE n.layer_id = $p0) DELETE n"), params)?;
        }
        Ok(())
    }

    fn require_registered(&self, layer_id: &LayerId) -> Result<()> {
        match self.get_layer(layer_id)? {
            Some(_) => Ok(()),
            None => Err(Error::InvalidIngestState {
                reason: format!("layer `{layer_id}` is not registered"),
            }),
        }
    }

    // ── Identity mapping operations ──────────────────────────────

    /// Stores an identity-to-selector override mapping. Upserts: if an entry
    /// for the same (identity, selector_key) exists, it is replaced.
    ///
    /// Refuses an override in the reserved shared-layer namespace. The override
    /// can become the principal's own layer ID, and no identity may take that
    /// prefix.
    pub fn store_identity_mapping(&self, identity: &str, selector_key: &str, selector_value: &str) -> Result<()> {
        if is_shared_layer_id(selector_value) {
            return Err(Error::InvalidLayerId {
                id: selector_value.to_string(),
                reason: format!(
                    "the `{SHARED_LAYER_ID_PREFIX}` prefix is reserved for shared-tier layers and cannot be an identity override"
                ),
            });
        }
        let session = self.db.session();

        // Delete existing entry for this (identity, selector_key) pair.
        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(identity.into()));
        delete_params.insert("p1".to_owned(), Value::String(selector_key.into()));
        session.execute_with_params(
            "MATCH (n:_IdentityMapEntry WHERE n.identity = $p0 AND n.selector_key = $p1) DELETE n",
            delete_params,
        )?;

        let created_at = crate::auth::now_epoch_secs();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(identity.into()));
        params.insert("p1".to_owned(), Value::String(selector_key.into()));
        params.insert("p2".to_owned(), Value::String(selector_value.into()));
        params.insert("p3".to_owned(), Value::Int64(created_at));

        session.execute_with_params(
            "INSERT (:_IdentityMapEntry {\
                identity: $p0, selector_key: $p1, selector_value: $p2, created_at: $p3\
             })",
            params,
        )?;

        Ok(())
    }

    /// Loads all selector overrides for a given identity.
    pub fn load_identity_mappings(&self, identity: &str) -> Result<BTreeMap<String, String>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(identity.into()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_IdentityMapEntry WHERE n.identity = $p0) \
                 RETURN {IDENTITY_MAP_RETURN_COLUMNS}"
            ),
            params,
        )?;

        let mut mappings = BTreeMap::new();
        for row in result.rows() {
            let key = value_as_str(&row[1]).unwrap_or_default().to_string();
            let value = value_as_str(&row[2]).unwrap_or_default().to_string();
            mappings.insert(key, value);
        }

        Ok(mappings)
    }

    /// Lists all identity-to-selector override mappings.
    pub fn list_all_identity_mappings(&self) -> Result<Vec<IdentityMapping>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_IdentityMapEntry) RETURN {IDENTITY_MAP_RETURN_COLUMNS} \
                 ORDER BY n.identity, n.selector_key"
        ))?;

        Ok(result
            .rows()
            .iter()
            .map(|row| IdentityMapping {
                identity: value_as_str(&row[0]).unwrap_or_default().to_string(),
                selector_key: value_as_str(&row[1]).unwrap_or_default().to_string(),
                selector_value: value_as_str(&row[2]).unwrap_or_default().to_string(),
            })
            .collect())
    }

    /// Deletes a specific identity-to-selector mapping. Returns true if it existed.
    pub fn delete_identity_mapping(&self, identity: &str, selector_key: &str) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(identity.into()));
        params.insert("p1".to_owned(), Value::String(selector_key.into()));

        let result = session.execute_with_params(
            "MATCH (n:_IdentityMapEntry WHERE n.identity = $p0 AND n.selector_key = $p1) \
             DELETE n RETURN n.identity",
            params,
        )?;

        Ok(!result.is_empty())
    }

    // ── Attribute mapping operations ─────────────────────────────

    /// Stores an attribute-to-selector mapping rule. Upserts on attribute_name.
    pub fn store_attribute_mapping(&self, attribute_name: &str, selector_key: &str) -> Result<()> {
        let session = self.db.session();

        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(attribute_name.into()));
        session.execute_with_params(
            "MATCH (n:_AttributeMapEntry WHERE n.attribute_name = $p0) DELETE n",
            delete_params,
        )?;

        let created_at = crate::auth::now_epoch_secs();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(attribute_name.into()));
        params.insert("p1".to_owned(), Value::String(selector_key.into()));
        params.insert("p2".to_owned(), Value::Int64(created_at));

        session.execute_with_params(
            "INSERT (:_AttributeMapEntry {\
                attribute_name: $p0, selector_key: $p1, created_at: $p2\
             })",
            params,
        )?;

        Ok(())
    }

    /// Loads all attribute-to-selector mapping rules.
    pub fn load_attribute_mappings(&self) -> Result<BTreeMap<String, String>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_AttributeMapEntry) RETURN {ATTRIBUTE_MAP_RETURN_COLUMNS} \
                 ORDER BY n.attribute_name"
        ))?;

        let mut mappings = BTreeMap::new();
        for row in result.rows() {
            let attr = value_as_str(&row[0]).unwrap_or_default().to_string();
            let key = value_as_str(&row[1]).unwrap_or_default().to_string();
            mappings.insert(attr, key);
        }

        Ok(mappings)
    }

    /// Lists all attribute-to-selector mapping rules.
    pub fn list_attribute_mappings(&self) -> Result<Vec<AttributeMapping>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_AttributeMapEntry) RETURN {ATTRIBUTE_MAP_RETURN_COLUMNS} \
                 ORDER BY n.attribute_name"
        ))?;

        Ok(result
            .rows()
            .iter()
            .map(|row| AttributeMapping {
                attribute_name: value_as_str(&row[0]).unwrap_or_default().to_string(),
                selector_key: value_as_str(&row[1]).unwrap_or_default().to_string(),
            })
            .collect())
    }

    /// Deletes an attribute-to-selector mapping rule. Returns true if it existed.
    pub fn delete_attribute_mapping(&self, attribute_name: &str) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(attribute_name.into()));

        let result = session.execute_with_params(
            "MATCH (n:_AttributeMapEntry WHERE n.attribute_name = $p0) \
             DELETE n RETURN n.attribute_name",
            params,
        )?;

        Ok(!result.is_empty())
    }

    // ── Tier policy operations ───────────────────────────────────

    /// Stores a tier-level authorization policy. Upserts on tier_name.
    pub fn store_tier_policy(&self, policy: &TierPolicy) -> Result<()> {
        let session = self.db.session();

        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(policy.tier_name.as_str().into()));
        session.execute_with_params("MATCH (n:_TierPolicy WHERE n.tier_name = $p0) DELETE n", delete_params)?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(policy.tier_name.as_str().into()));
        params.insert("p1".to_owned(), Value::String(policy.activate_scope.to_string().into()));
        params.insert("p2".to_owned(), Value::String(policy.read_scope.to_string().into()));
        params.insert("p3".to_owned(), Value::String(policy.write_scope.to_string().into()));

        session.execute_with_params(
            "INSERT (:_TierPolicy {\
                tier_name: $p0, activate_scope: $p1, read_scope: $p2, write_scope: $p3\
             })",
            params,
        )?;

        Ok(())
    }

    /// Loads the tier-level authorization policy for a specific tier.
    pub fn load_tier_policy(&self, tier_name: &TierName) -> Result<Option<TierPolicy>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(tier_name.as_str().into()));

        let result = session.execute_with_params(
            &format!("MATCH (n:_TierPolicy WHERE n.tier_name = $p0) RETURN {TIER_POLICY_RETURN_COLUMNS}"),
            params,
        )?;

        match result.rows().first() {
            Some(row) => Ok(Some(tier_policy_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Loads all tier-level authorization policies.
    pub fn load_all_tier_policies(&self) -> Result<Vec<TierPolicy>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_TierPolicy) RETURN {TIER_POLICY_RETURN_COLUMNS} ORDER BY n.tier_name"
        ))?;

        result.rows().iter().map(|row| tier_policy_from_row(row)).collect()
    }

    /// Deletes a tier-level authorization policy. Returns true if it existed.
    pub fn delete_tier_policy(&self, tier_name: &TierName) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(tier_name.as_str().into()));

        let result = session.execute_with_params(
            "MATCH (n:_TierPolicy WHERE n.tier_name = $p0) \
             DELETE n RETURN n.tier_name",
            params,
        )?;

        Ok(!result.is_empty())
    }

    // ── Layer write grant operations ─────────────────────────────

    /// Stores an explicit write grant on a layer. Idempotent on the tuple
    /// `(layer_id, grantee_kind, grantee_key, grantee_value)`: if a grant with
    /// the same tuple already exists it is returned unchanged, preserving its
    /// stable `grant_id`. Otherwise a new grant with a fresh UUID is inserted.
    ///
    /// Grafeo has no unique-constraint mechanism, so the tuple is enforced with
    /// a read-before-write check.
    pub fn store_layer_grant(
        &self,
        layer_id: &LayerId,
        capability: GrantCapability,
        grantee_kind: GranteeKind,
        grantee_key: &str,
        grantee_value: &str,
        created_by: &str,
    ) -> Result<LayerGrant> {
        if let Some(existing) = self.find_layer_grant(layer_id, capability, grantee_kind, grantee_key, grantee_value)? {
            return Ok(existing);
        }

        let grant = LayerGrant {
            grant_id: uuid::Uuid::new_v4().to_string(),
            layer_id: layer_id.clone(),
            capability,
            grantee_kind,
            grantee_key: grantee_key.to_string(),
            grantee_value: grantee_value.to_string(),
            created_at: crate::auth::now_epoch_secs(),
            created_by: created_by.to_string(),
        };

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(grant.grant_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(grant.layer_id.as_str().into()));
        params.insert("p2".to_owned(), Value::String(grant.grantee_kind.to_string().into()));
        params.insert("p3".to_owned(), Value::String(grant.grantee_key.as_str().into()));
        params.insert("p4".to_owned(), Value::String(grant.grantee_value.as_str().into()));
        params.insert("p5".to_owned(), Value::Int64(grant.created_at));
        params.insert("p6".to_owned(), Value::String(grant.created_by.as_str().into()));
        params.insert("p7".to_owned(), Value::String(grant.capability.to_string().into()));

        session.execute_with_params(
            "INSERT (:_LayerGrantEntry {\
                grant_id: $p0, layer_id: $p1, grantee_kind: $p2, \
                grantee_key: $p3, grantee_value: $p4, created_at: $p5, created_by: $p6, \
                capability: $p7\
             })",
            params,
        )?;

        Ok(grant)
    }

    /// Loads every grant attached to a layer whose capability this build knows.
    ///
    /// A row with an unknown capability is skipped with a warning. It is never treated as authority.
    pub fn load_layer_grants(&self, layer_id: &LayerId) -> Result<Vec<LayerGrant>> {
        Ok(self.load_layer_grant_rows(layer_id)?.into_iter().flatten().collect())
    }

    /// Loads one entry per grant row on a layer, `None` for a row with an unknown capability.
    fn load_layer_grant_rows(&self, layer_id: &LayerId) -> Result<Vec<Option<LayerGrant>>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_LayerGrantEntry WHERE n.layer_id = $p0) \
                 RETURN {LAYER_GRANT_RETURN_COLUMNS} ORDER BY n.created_at"
            ),
            params,
        )?;

        result.rows().iter().map(|row| layer_grant_from_row(row)).collect()
    }

    /// Returns the grant matching the uniqueness tuple, if one exists.
    ///
    /// The grantee tuple is matched in the query; the capability is filtered in
    /// memory so a grant row written before the capability column existed still
    /// resolves as a `Write` grant (see [`layer_grant_from_row`]).
    fn find_layer_grant(
        &self,
        layer_id: &LayerId,
        capability: GrantCapability,
        grantee_kind: GranteeKind,
        grantee_key: &str,
        grantee_value: &str,
    ) -> Result<Option<LayerGrant>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        params.insert("p1".to_owned(), Value::String(grantee_kind.to_string().into()));
        params.insert("p2".to_owned(), Value::String(grantee_key.into()));
        params.insert("p3".to_owned(), Value::String(grantee_value.into()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_LayerGrantEntry WHERE n.layer_id = $p0 AND n.grantee_kind = $p1 \
                 AND n.grantee_key = $p2 AND n.grantee_value = $p3) \
                 RETURN {LAYER_GRANT_RETURN_COLUMNS}"
            ),
            params,
        )?;

        for row in result.rows() {
            let Some(grant) = layer_grant_from_row(row)? else {
                continue;
            };
            if grant.capability == capability {
                return Ok(Some(grant));
            }
        }
        Ok(None)
    }

    /// Removes the grant matching the uniqueness tuple. Returns the removed
    /// grant so the caller can report its stable `grant_id`, or `None` if no
    /// grant matched.
    pub fn delete_layer_grant(
        &self,
        layer_id: &LayerId,
        capability: GrantCapability,
        grantee_kind: GranteeKind,
        grantee_key: &str,
        grantee_value: &str,
    ) -> Result<Option<LayerGrant>> {
        let existing = match self.find_layer_grant(layer_id, capability, grantee_kind, grantee_key, grantee_value)? {
            Some(g) => g,
            None => return Ok(None),
        };

        // Delete by the stable grant_id so a sibling grant for the same grantee
        // under a different capability is left intact.
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(existing.grant_id.as_str().into()));

        session.execute_with_params("MATCH (n:_LayerGrantEntry WHERE n.grant_id = $p0) DELETE n", params)?;

        Ok(Some(existing))
    }

    /// Removes every grant attached to a layer and returns the count
    /// removed. Used to keep authorization records from orphaning when a layer
    /// is deleted. A row with an unknown capability is removed and counted too.
    pub fn delete_layer_grants(&self, layer_id: &LayerId) -> Result<usize> {
        let count = self.load_layer_grant_rows(layer_id)?.len();
        if count == 0 {
            return Ok(0);
        }

        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer_id.as_str().into()));
        session.execute_with_params("MATCH (n:_LayerGrantEntry WHERE n.layer_id = $p0) DELETE n", params)?;

        Ok(count)
    }

    // ── OIDC issuer trust config operations ──────────────────────

    /// Stores per-issuer OIDC trust configuration. Upserts on issuer.
    pub fn store_oidc_issuer(&self, record: &OidcIssuerRecord) -> Result<()> {
        let session = self.db.session();

        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(record.issuer.as_str().into()));
        session.execute_with_params(
            "MATCH (n:_OidcIssuerEntry WHERE n.issuer = $p0) DELETE n",
            delete_params,
        )?;

        let audiences_json = serde_json::to_string(&record.audiences).expect("Vec<String> serialization cannot fail");
        let algorithms_json = serde_json::to_string(&record.algorithms).expect("Vec<String> serialization cannot fail");
        let rules_json = serde_json::to_string(&record.principal_type_rules).expect("rule serialization cannot fail");
        let attrs_json =
            serde_json::to_string(&record.attribute_claims).expect("attribute-claim serialization cannot fail");
        let scopes_json = serde_json::to_string(&record.scopes).expect("Vec<String> serialization cannot fail");
        let created_at = crate::auth::now_epoch_secs();

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(record.issuer.as_str().into()));
        params.insert("p1".to_owned(), Value::String(record.key_source_kind.as_str().into()));
        params.insert("p2".to_owned(), Value::String(record.key_source_url.as_str().into()));
        params.insert("p3".to_owned(), Value::String(audiences_json.into()));
        params.insert("p4".to_owned(), Value::Int64(i64::from(record.audience_required)));
        params.insert("p5".to_owned(), Value::String(algorithms_json.into()));
        params.insert("p6".to_owned(), Value::Int64(record.leeway_secs as i64));
        params.insert("p7".to_owned(), Value::String(record.identity_claim.as_str().into()));
        params.insert("p8".to_owned(), Value::String(rules_json.into()));
        params.insert("p9".to_owned(), Value::String(attrs_json.into()));
        params.insert("p10".to_owned(), Value::Int64(created_at));
        // Sentinel `-1` encodes "no cap"; oidc_issuer_from_row maps -1 (and a
        // missing column on a pre-87.1 record) back to `None`.
        params.insert(
            "p11".to_owned(),
            Value::Int64(
                record
                    .max_token_lifetime_secs
                    .map(|s| s as i64)
                    .unwrap_or(NO_EXPIRY_SENTINEL),
            ),
        );
        params.insert("p12".to_owned(), Value::String(record.validation_mode.as_str().into()));
        params.insert(
            "p13".to_owned(),
            Value::String(record.introspection_endpoint.as_str().into()),
        );
        params.insert(
            "p14".to_owned(),
            Value::String(record.introspection_client_id.clone().unwrap_or_default().into()),
        );
        params.insert(
            "p15".to_owned(),
            Value::String(
                record
                    .introspection_client_secret_env
                    .clone()
                    .unwrap_or_default()
                    .into(),
            ),
        );
        // Sentinel `-1` encodes "use the engine default"; oidc_issuer_from_row maps
        // -1 (and a missing column on an older record) back to `None`.
        params.insert(
            "p16".to_owned(),
            Value::Int64(
                record
                    .introspection_cache_max_secs
                    .map(|s| s as i64)
                    .unwrap_or(NO_EXPIRY_SENTINEL),
            ),
        );
        // Browser Authorization Code login fields. Optional; stored as `""` when
        // unset and mapped back to `None` on read, mirroring the introspection
        // client columns. `scopes_json` is an empty array when unset.
        params.insert(
            "p17".to_owned(),
            Value::String(record.client_id.clone().unwrap_or_default().into()),
        );
        params.insert(
            "p18".to_owned(),
            Value::String(record.client_secret_env.clone().unwrap_or_default().into()),
        );
        params.insert(
            "p19".to_owned(),
            Value::String(record.redirect_url.clone().unwrap_or_default().into()),
        );
        params.insert("p20".to_owned(), Value::String(scopes_json.into()));
        // Recommended CLI login bearer. Optional; stored as `""` when unset and
        // mapped back to `None` on read, mirroring the other optional login columns.
        params.insert(
            "p21".to_owned(),
            Value::String(record.login_bearer_type.clone().unwrap_or_default().into()),
        );

        session.execute_with_params(
            "INSERT (:_OidcIssuerEntry {\
                issuer: $p0, key_source_kind: $p1, key_source_url: $p2, \
                audiences_json: $p3, audience_required: $p4, algorithms_json: $p5, \
                leeway_secs: $p6, identity_claim: $p7, principal_type_rules_json: $p8, \
                attribute_claims_json: $p9, created_at: $p10, max_token_lifetime_secs: $p11, \
                validation_mode: $p12, introspection_endpoint: $p13, introspection_client_id: $p14, \
                introspection_client_secret_env: $p15, introspection_cache_max_secs: $p16, \
                client_id: $p17, client_secret_env: $p18, redirect_url: $p19, scopes_json: $p20, \
                login_bearer_type: $p21\
             })",
            params,
        )?;

        Ok(())
    }

    /// Loads the OIDC trust configuration for a single issuer.
    pub fn load_oidc_issuer(&self, issuer: &str) -> Result<Option<OidcIssuerRecord>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(issuer.into()));

        let result = session.execute_with_params(
            &format!("MATCH (n:_OidcIssuerEntry WHERE n.issuer = $p0) RETURN {OIDC_ISSUER_RETURN_COLUMNS}"),
            params,
        )?;

        match result.rows().first() {
            Some(row) => Ok(Some(oidc_issuer_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Lists all OIDC issuer trust configurations.
    pub fn list_oidc_issuers(&self) -> Result<Vec<OidcIssuerRecord>> {
        let session = self.db.session();
        let result = session.execute(&format!(
            "MATCH (n:_OidcIssuerEntry) RETURN {OIDC_ISSUER_RETURN_COLUMNS} ORDER BY n.issuer"
        ))?;

        result.rows().iter().map(|row| oidc_issuer_from_row(row)).collect()
    }

    /// Deletes the OIDC trust configuration for an issuer. Returns true if it existed.
    pub fn delete_oidc_issuer(&self, issuer: &str) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(issuer.into()));

        let result = session.execute_with_params(
            "MATCH (n:_OidcIssuerEntry WHERE n.issuer = $p0) \
             DELETE n RETURN n.issuer",
            params,
        )?;

        Ok(!result.is_empty())
    }

    // ── OIDC jti revocation denylist operations ──────────────────

    /// Revokes a token by its `(issuer, jti)`. Upserts: an existing entry for the
    /// same pair is replaced. Expired entries are pruned first so the denylist
    /// stays bounded to revoked-but-not-yet-expired tokens without a background
    /// task. `expires_at` should be at least the token's `exp`.
    pub fn revoke_jti(&self, issuer: &str, jti: &str, expires_at: i64, reason: &str) -> Result<()> {
        let now = crate::auth::now_epoch_secs();
        self.gc_expired_jti(now)?;

        let session = self.db.session();

        let mut delete_params = HashMap::new();
        delete_params.insert("p0".to_owned(), Value::String(issuer.into()));
        delete_params.insert("p1".to_owned(), Value::String(jti.into()));
        session.execute_with_params(
            "MATCH (n:_OidcJtiDenylistEntry WHERE n.issuer = $p0 AND n.jti = $p1) DELETE n",
            delete_params,
        )?;

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(issuer.into()));
        params.insert("p1".to_owned(), Value::String(jti.into()));
        params.insert("p2".to_owned(), Value::Int64(expires_at));
        params.insert("p3".to_owned(), Value::Int64(now));
        params.insert("p4".to_owned(), Value::String(reason.into()));

        session.execute_with_params(
            "INSERT (:_OidcJtiDenylistEntry {\
                issuer: $p0, jti: $p1, expires_at: $p2, revoked_at: $p3, reason: $p4\
             })",
            params,
        )?;

        Ok(())
    }

    /// Returns true if `(issuer, jti)` is on the active denylist. An entry whose
    /// `expires_at` has passed is not considered active (the token's own `exp`
    /// rejects it anyway), so a not-yet-pruned row never blocks.
    pub fn is_jti_revoked(&self, issuer: &str, jti: &str) -> Result<bool> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(issuer.into()));
        params.insert("p1".to_owned(), Value::String(jti.into()));
        params.insert("p2".to_owned(), Value::Int64(crate::auth::now_epoch_secs()));

        let result = session.execute_with_params(
            "MATCH (n:_OidcJtiDenylistEntry \
             WHERE n.issuer = $p0 AND n.jti = $p1 AND n.expires_at > $p2) \
             RETURN n.jti",
            params,
        )?;

        Ok(!result.is_empty())
    }

    /// Lists every active (not-yet-expired) revocation, ordered by `expires_at`.
    pub fn list_jti_revocations(&self) -> Result<Vec<OidcJtiRevocationRecord>> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(crate::auth::now_epoch_secs()));

        let result = session.execute_with_params(
            &format!(
                "MATCH (n:_OidcJtiDenylistEntry WHERE n.expires_at > $p0) \
                 RETURN {OIDC_JTI_RETURN_COLUMNS} ORDER BY n.expires_at"
            ),
            params,
        )?;

        Ok(result.rows().iter().map(|row| oidc_jti_from_row(row)).collect())
    }

    /// Deletes revocation entries whose `expires_at` is at or before `now`.
    /// Returns the number removed. Called before each [`revoke_jti`] so the
    /// denylist stays bounded.
    pub fn gc_expired_jti(&self, now: i64) -> Result<usize> {
        let session = self.db.session();
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(now));

        let result = session.execute_with_params(
            "MATCH (n:_OidcJtiDenylistEntry WHERE n.expires_at <= $p0) DELETE n RETURN n.jti",
            params,
        )?;

        Ok(result.rows().len())
    }
}

// ── Helpers ────────────────────────────────────────────────────────

/// Columns returned by layer queries, in fixed order.
const LAYER_RETURN_COLUMNS: &str =
    "n.layer_id, n.name, n.tier, n.created_at, n.parent_layer_id, n.filename, n.selectors_json";

/// Columns returned by sync cursor queries, in fixed order.
const SYNC_CURSOR_RETURN_COLUMNS: &str = "n.source_db_dir, n.source_layer, n.target_db_dir, n.target_layer, n.last_entry_id, n.last_timestamp_ms, n.updated_at_ms";

/// Columns returned by token queries, in fixed order.
const TOKEN_RETURN_COLUMNS: &str = "n.token_hash, n.label, n.identity, n.created_at, n.revoked, n.principal_type";

/// Columns returned by identity mapping queries, in fixed order.
const IDENTITY_MAP_RETURN_COLUMNS: &str = "n.identity, n.selector_key, n.selector_value";

/// Columns returned by attribute mapping queries, in fixed order.
const ATTRIBUTE_MAP_RETURN_COLUMNS: &str = "n.attribute_name, n.selector_key";

/// Columns returned by embedding config entry queries, in fixed order.
const EMBEDDING_CONFIG_ENTRY_RETURN_COLUMNS: &str = "n.id, n.provider, n.model, n.dimensions, n.digest";

/// Columns returned by routing rule queries, in fixed order.
const ROUTING_RULE_RETURN_COLUMNS: &str = "n.position, n.kind, n.branch, n.target_tier";

/// Columns returned by tier policy queries, in fixed order.
const TIER_POLICY_RETURN_COLUMNS: &str = "n.tier_name, n.activate_scope, n.read_scope, n.write_scope";

/// Columns returned by OIDC issuer queries, in fixed order.
const OIDC_ISSUER_RETURN_COLUMNS: &str = "n.issuer, n.key_source_kind, n.key_source_url, n.audiences_json, \
     n.audience_required, n.algorithms_json, n.leeway_secs, n.identity_claim, \
     n.principal_type_rules_json, n.attribute_claims_json, n.max_token_lifetime_secs, \
     n.validation_mode, n.introspection_endpoint, n.introspection_client_id, \
     n.introspection_client_secret_env, n.introspection_cache_max_secs, \
     n.client_id, n.client_secret_env, n.redirect_url, n.scopes_json, n.login_bearer_type";

/// Columns returned by OIDC jti-revocation queries, in fixed order.
const OIDC_JTI_RETURN_COLUMNS: &str = "n.issuer, n.jti, n.expires_at, n.revoked_at, n.reason";

/// Columns returned by layer grant queries, in fixed order.
const LAYER_GRANT_RETURN_COLUMNS: &str =
    "n.grant_id, n.layer_id, n.grantee_kind, n.grantee_key, n.grantee_value, n.created_at, n.created_by, n.capability";

/// Columns returned by allowlist queries, in fixed order.
const ALLOWLIST_RETURN_COLUMNS: &str =
    "n.entry_id, n.rule_id, n.pattern, n.pattern_kind, n.scope, n.reason, n.created_at, n.expires_at";

/// Sentinel `expires_at` value meaning "no expiry"; lets the cypher filter
/// stay in pure-Int64 territory (no NULLs in WHERE clauses).
const NO_EXPIRY_SENTINEL: i64 = -1;

/// A tip as stored, with its age and whether it needs writing.
struct TipRow {
    sha: String,
    /// Orders tips by age. Higher is newer.
    seq: i64,
    missing: Vec<String>,
    /// True when the row exists in the registry.
    stored: bool,
    /// True when the row differs from what is stored.
    dirty: bool,
}

/// Whether `sha` is 40 or 64 lowercase hex digits.
pub fn is_full_commit_sha(sha: &str) -> bool {
    let hex = sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (sha.len() == 40 || sha.len() == 64) && hex
}

/// Refuses a commit SHA that is not 40 or 64 lowercase hex digits.
fn check_commit_sha(sha: &str) -> Result<()> {
    if is_full_commit_sha(sha) {
        Ok(())
    } else {
        Err(Error::InvalidIngestState {
            reason: format!("`{sha}` is not a full lowercase commit SHA"),
        })
    }
}

/// Computes the MD5-hashed filename for a layer ID.
fn md5_filename(layer_id: &str) -> String {
    format!("{:x}.grafeo", md5::compute(layer_id))
}

/// Adds a parameterized property to a query builder.
fn add_param(props: &mut Vec<String>, params: &mut HashMap<String, Value>, idx: &mut usize, key: &str, value: Value) {
    let param_name = format!("p{idx}");
    props.push(format!("{key}: ${param_name}"));
    params.insert(param_name, value);
    *idx += 1;
}

/// Extracts a `&str` from a `Value::String`, returning `None` for other variants.
fn value_as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s.as_ref()),
        _ => None,
    }
}

fn selectors_json(selectors: &BTreeMap<String, String>) -> String {
    serde_json::to_string(selectors).expect("BTreeMap<String, String> serialization cannot fail")
}

/// Reconstructs a [`RoutingRule`] from a query result row.
///
/// Expects columns in the order defined by [`ROUTING_RULE_RETURN_COLUMNS`].
fn routing_rule_from_row(row: &[Value]) -> Result<RoutingRule> {
    let position = match &row[0] {
        Value::Int64(n) if *n >= 1 => *n as usize,
        other => {
            return Err(Error::InvalidRoutingRule {
                reason: format!("stored rule has an invalid position {other:?}"),
            });
        }
    };
    let branch = value_as_str(&row[2]).filter(|name| !name.is_empty());
    let pattern = RoutePattern::from_parts(value_as_str(&row[1]).unwrap_or_default(), branch)?;
    let target_tier = TierName::new(value_as_str(&row[3]).unwrap_or_default())?;
    Ok(RoutingRule {
        position,
        pattern,
        target_tier,
    })
}

/// Reconstructs a [`TierPolicy`] from a query result row.
///
/// Expects columns in the order defined by [`TIER_POLICY_RETURN_COLUMNS`].
fn tier_policy_from_row(row: &[Value]) -> Result<TierPolicy> {
    let tier_name = TierName::new(value_as_str(&row[0]).unwrap_or_default())?;
    let activate_scope: ActivateScope = value_as_str(&row[1]).unwrap_or("mapped").parse()?;
    let read_scope: ReadScope = value_as_str(&row[2]).unwrap_or("ancestors").parse()?;
    let write_scope: WriteScope = value_as_str(&row[3]).unwrap_or("own").parse()?;

    Ok(TierPolicy {
        tier_name,
        activate_scope,
        read_scope,
        write_scope,
    })
}

/// Reconstructs a [`LayerGrant`] from a query result row.
///
/// Expects columns in the order defined by [`LAYER_GRANT_RETURN_COLUMNS`].
///
/// Returns `None` for a row whose capability this build does not know, after a
/// warning. A newer build can write such a row, and a rollback must not fail
/// every grant read on the layer. The row is never authority. Any other
/// malformed column is still an error.
fn layer_grant_from_row(row: &[Value]) -> Result<Option<LayerGrant>> {
    let grant_id = value_as_str(&row[0]).unwrap_or_default().to_string();
    let layer_id = LayerId::new(value_as_str(&row[1]).unwrap_or_default())?;
    let grantee_kind: GranteeKind = value_as_str(&row[2]).unwrap_or_default().parse()?;
    let grantee_key = value_as_str(&row[3]).unwrap_or_default().to_string();
    let grantee_value = value_as_str(&row[4]).unwrap_or_default().to_string();
    let created_at = match &row[5] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let created_by = value_as_str(&row[6]).unwrap_or_default().to_string();
    // A grant row written before the capability column existed reads as a
    // `Write` grant, preserving its original meaning.
    let capability = match value_as_str(&row[7]) {
        Some(s) if !s.is_empty() => match s.parse() {
            Ok(capability) => capability,
            Err(_) => {
                tracing::warn!(
                    grant_id = %grant_id,
                    layer_id = %layer_id,
                    capability = s,
                    "skipping a layer grant with an unknown capability; it confers no authority",
                );
                return Ok(None);
            }
        },
        _ => GrantCapability::Write,
    };

    Ok(Some(LayerGrant {
        grant_id,
        layer_id,
        capability,
        grantee_kind,
        grantee_key,
        grantee_value,
        created_at,
        created_by,
    }))
}

/// Parses a JSON-array column into a `Vec`, treating an empty/missing column as
/// an empty vector and a decode failure as a corrupt record.
fn parse_oidc_json_vec<T: serde::de::DeserializeOwned>(value: Option<&str>, issuer: &str) -> Result<Vec<T>> {
    match value {
        Some(s) if !s.is_empty() => serde_json::from_str(s).map_err(|e| Error::InvalidOidcIssuerRecord {
            issuer: issuer.to_string(),
            reason: e.to_string(),
        }),
        _ => Ok(Vec::new()),
    }
}

/// Reconstructs an [`OidcIssuerRecord`] from a query result row.
///
/// Expects columns in the order defined by [`OIDC_ISSUER_RETURN_COLUMNS`].
fn oidc_issuer_from_row(row: &[Value]) -> Result<OidcIssuerRecord> {
    let issuer = value_as_str(&row[0]).unwrap_or_default().to_string();
    let key_source_kind = value_as_str(&row[1]).unwrap_or_default().to_string();
    let key_source_url = value_as_str(&row[2]).unwrap_or_default().to_string();
    let audiences = parse_oidc_json_vec(value_as_str(&row[3]), &issuer)?;
    let audience_required = matches!(&row[4], Value::Int64(n) if *n != 0);
    let algorithms = parse_oidc_json_vec(value_as_str(&row[5]), &issuer)?;
    let leeway_secs = match &row[6] {
        Value::Int64(n) if *n >= 0 => *n as u64,
        _ => 0,
    };
    let identity_claim = value_as_str(&row[7]).unwrap_or_default().to_string();
    let principal_type_rules = parse_oidc_json_vec(value_as_str(&row[8]), &issuer)?;
    let attribute_claims = parse_oidc_json_vec(value_as_str(&row[9]), &issuer)?;
    // Backward-compatible: an older record has no column here, and the `-1`
    // sentinel means "no cap"; both map to `None`.
    let max_token_lifetime_secs = match row.get(10) {
        Some(Value::Int64(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    };
    // Introspection columns are absent on records written before introspection
    // support, in which case the issuer is local-JWT and the fields are empty.
    let validation_mode = match row.get(11) {
        Some(Value::String(s)) if !s.is_empty() => s.to_string(),
        _ => "local_jwt".to_string(),
    };
    let introspection_endpoint = value_as_str(row.get(12).unwrap_or(&Value::Null))
        .unwrap_or_default()
        .to_string();
    let introspection_client_id = non_empty_string(row.get(13));
    let introspection_client_secret_env = non_empty_string(row.get(14));
    let introspection_cache_max_secs = match row.get(15) {
        Some(Value::Int64(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    };
    // Browser Authorization Code login columns are absent on records written
    // before browser-login support; they read back as `None`/empty there.
    let client_id = non_empty_string(row.get(16));
    let client_secret_env = non_empty_string(row.get(17));
    let redirect_url = non_empty_string(row.get(18));
    let scopes = parse_oidc_json_vec(value_as_str(row.get(19).unwrap_or(&Value::Null)), &issuer)?;
    // Absent on records written before login-hints support; reads back as `None`.
    let login_bearer_type = non_empty_string(row.get(20));

    Ok(OidcIssuerRecord {
        issuer,
        key_source_kind,
        key_source_url,
        audiences,
        audience_required,
        algorithms,
        leeway_secs,
        identity_claim,
        principal_type_rules,
        attribute_claims,
        max_token_lifetime_secs,
        validation_mode,
        introspection_endpoint,
        introspection_client_id,
        introspection_client_secret_env,
        introspection_cache_max_secs,
        client_id,
        client_secret_env,
        redirect_url,
        scopes,
        login_bearer_type,
    })
}

/// Reads a non-empty `String` column, returning `None` for an absent, empty, or
/// non-string value. Used for optional introspection fields stored as `""` when
/// unset.
fn non_empty_string(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(s.to_string()),
        _ => None,
    }
}

/// Reconstructs an [`OidcJtiRevocationRecord`] from a query result row.
///
/// Expects columns in the order defined by [`OIDC_JTI_RETURN_COLUMNS`].
fn oidc_jti_from_row(row: &[Value]) -> OidcJtiRevocationRecord {
    let issuer = value_as_str(&row[0]).unwrap_or_default().to_string();
    let jti = value_as_str(&row[1]).unwrap_or_default().to_string();
    let expires_at = match &row[2] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let revoked_at = match &row[3] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let reason = value_as_str(&row[4]).unwrap_or_default().to_string();

    OidcJtiRevocationRecord {
        issuer,
        jti,
        expires_at,
        revoked_at,
        reason,
    }
}

/// Reconstructs a [`LayerRegistration`] from a query result row.
///
/// Expects columns in the order defined by [`LAYER_RETURN_COLUMNS`].
fn registration_from_row(row: &[Value]) -> Result<LayerRegistration> {
    let layer_id = LayerId::new(value_as_str(&row[0]).unwrap_or_default())?;
    let name = value_as_str(&row[1]).unwrap_or_default().to_string();
    let tier = TierName::new(value_as_str(&row[2]).unwrap_or_default())?;
    let created_at = match &row[3] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let parent_layer_id = match value_as_str(&row[4]) {
        Some(s) if !s.is_empty() => Some(LayerId::new(s)?),
        _ => None,
    };
    let filename = value_as_str(&row[5]).unwrap_or_default().to_string();
    let selectors: BTreeMap<String, String> = match value_as_str(&row[6]) {
        Some(s) if !s.is_empty() => serde_json::from_str(s).unwrap_or_default(),
        _ => BTreeMap::new(),
    };

    Ok(LayerRegistration {
        layer_id,
        name,
        tier,
        created_at,
        parent_layer_id,
        filename,
        selectors,
    })
}

/// Reconstructs a [`TokenRecord`] from a query result row.
///
/// Expects columns in the order defined by [`TOKEN_RETURN_COLUMNS`].
fn token_record_from_row(row: &[Value]) -> TokenRecord {
    let token_hash = value_as_str(&row[0]).unwrap_or_default().to_string();
    let label = value_as_str(&row[1]).unwrap_or_default().to_string();
    let identity = value_as_str(&row[2]).unwrap_or_default().to_string();
    let created_at = match &row[3] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let revoked = match &row[4] {
        Value::Int64(n) => *n != 0,
        _ => false,
    };
    // Backward-compatible: missing or unrecognized principal_type defaults to Interactive.
    let principal_type = row
        .get(5)
        .and_then(|v| value_as_str(v))
        .and_then(|s| s.parse::<crate::auth::PrincipalType>().ok())
        .unwrap_or_default();

    TokenRecord {
        token_hash,
        label,
        identity,
        principal_type,
        created_at,
        revoked,
    }
}

/// Reconstructs an [`EmbeddingConfigEntry`] from a query result row.
///
/// Expects columns in the order defined by [`EMBEDDING_CONFIG_ENTRY_RETURN_COLUMNS`].
fn embedding_config_entry_from_row(row: &[Value]) -> EmbeddingConfigEntry {
    let id = match &row[0] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let provider = value_as_str(&row[1]).unwrap_or_default().to_string();
    let model = value_as_str(&row[2]).unwrap_or_default().to_string();
    let dimensions = match &row[3] {
        Value::Int64(n) => *n as usize,
        _ => 0,
    };
    // Absence (legacy rows) and the empty-string sentinel both mean None.
    let digest = row
        .get(4)
        .and_then(value_as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    EmbeddingConfigEntry {
        id,
        provider,
        model,
        dimensions,
        digest,
    }
}

/// Reconstructs a [`SyncCursor`] from a query result row.
fn sync_cursor_from_row(row: &[Value]) -> Result<SyncCursor> {
    let source_db_dir = value_as_str(&row[0]).unwrap_or_default().to_string();
    let source_layer = LayerId::new(value_as_str(&row[1]).unwrap_or_default())?;
    let target_db_dir = value_as_str(&row[2]).unwrap_or_default().to_string();
    let target_layer = LayerId::new(value_as_str(&row[3]).unwrap_or_default())?;
    let last_entry_id = match &row[4] {
        Value::Int64(n) if *n >= 0 => *n as u64,
        _ => 0,
    };
    let last_timestamp_ms = match &row[5] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let updated_at_ms = match &row[6] {
        Value::Int64(n) => *n,
        _ => 0,
    };

    Ok(SyncCursor {
        source_db_dir,
        source_layer,
        target_db_dir,
        target_layer,
        last_entry_id,
        last_timestamp_ms,
        updated_at_ms,
    })
}

/// Reconstructs an [`AllowlistRecord`] from a query result row.
///
/// Expects columns in the order defined by [`ALLOWLIST_RETURN_COLUMNS`].
fn allowlist_record_from_row(row: &[Value]) -> Result<AllowlistRecord> {
    let entry_id = value_as_str(&row[0]).unwrap_or_default().to_string();
    let rule_id = value_as_str(&row[1]).unwrap_or_default().to_string();
    let pattern = value_as_str(&row[2]).unwrap_or_default().to_string();
    let pattern_kind: AllowlistPatternKind = value_as_str(&row[3])
        .unwrap_or("literal")
        .parse()
        .unwrap_or(AllowlistPatternKind::Literal);
    let scope: AllowlistScope = value_as_str(&row[4]).unwrap_or("instance").parse()?;
    let reason = value_as_str(&row[5]).unwrap_or_default().to_string();
    let created_at_ms = match &row[6] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let expires_at_ms = match &row[7] {
        Value::Int64(n) if *n == NO_EXPIRY_SENTINEL => None,
        Value::Int64(n) => Some(*n),
        _ => None,
    };

    Ok(AllowlistRecord {
        entry_id,
        rule_id,
        pattern,
        pattern_kind,
        scope,
        reason,
        created_at_ms,
        expires_at_ms,
    })
}

/// Builds a compiled [`Allowlist`] from records that already passed scope
/// filtering. Caller is responsible for filtering `records` to only those
/// in scope for the current scan; this helper just compiles each entry's
/// pattern (literals are zero-cost; regexes compile once).
pub fn compile_in_scope_allowlist(records: &[AllowlistRecord]) -> Result<Allowlist> {
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        let entry = match record.pattern_kind {
            AllowlistPatternKind::Literal => CompiledAllowlistEntry::literal(&record.rule_id, &record.pattern),
            AllowlistPatternKind::Regex => CompiledAllowlistEntry::regex(&record.rule_id, &record.pattern)
                .map_err(|source| Error::AllowlistPatternCompile { source })?,
        };
        entries.push(entry);
    }
    Ok(Allowlist::from_entries(entries))
}

/// Returns true when the entry's scope applies to a scan with the given
/// optional layer and canonical-id context.
///
/// Scope semantics:
/// - `Instance` always applies.
/// - `Layer(id)` applies when `layer_id == Some(id)`.
/// - `CanonicalId(id)` applies when `canonical_id == Some(id)`.
///
/// `None` means the context isn't known at this scan point (e.g., the
/// document-level pass runs before the deterministic canonical_id is
/// computed), so canonical_id-scoped entries don't apply yet.
pub fn allowlist_scope_applies(scope: &AllowlistScope, layer_id: Option<&LayerId>, canonical_id: Option<&str>) -> bool {
    match scope {
        AllowlistScope::Instance => true,
        AllowlistScope::Layer(id) => layer_id == Some(id),
        AllowlistScope::CanonicalId(id) => canonical_id == Some(id.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TierConfigMap;

    fn tier(name: &str) -> TierName {
        TierName::new(name).unwrap()
    }

    fn hierarchy(names: &[&str]) -> TierHierarchy {
        TierHierarchy::new(names.iter().map(|n| tier(n)).collect()).unwrap()
    }

    fn default_configs() -> TierConfigMap {
        TierConfigMap::new()
    }

    fn layer_id(name: &str) -> LayerId {
        LayerId::new(name).unwrap()
    }

    // ── md5_filename tests ─────────────────────────────────────────

    #[test]
    fn md5_filename_deterministic() {
        let a = md5_filename("shared");
        let b = md5_filename("shared");
        assert_eq!(a, b);
        // md5("shared") = 9e81e7b963c71363e2fb3eefcfecfc0e
        assert_eq!(a, "9e81e7b963c71363e2fb3eefcfecfc0e.grafeo");
    }

    #[test]
    fn md5_filename_length() {
        let f = md5_filename("alice");
        // 32 hex chars + ".grafeo" = 39
        assert_eq!(f.len(), 39);
        assert!(f.ends_with(".grafeo"));
    }

    // ── Tier hierarchy tests ───────────────────────────────────────

    #[test]
    fn load_hierarchy_when_empty_returns_none() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.load_hierarchy().unwrap().is_none());
    }

    #[test]
    fn store_and_load_hierarchy() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "language", "project", "user"]);

        reg.store_hierarchy(&h, &default_configs()).unwrap();

        let (loaded, configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(loaded, h);
        // All tiers should have the default threshold (2).
        for t in loaded.iter() {
            assert_eq!(configs.get(t).consensus_threshold, 2);
        }
    }

    #[test]
    fn store_hierarchy_twice_fails() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);

        reg.store_hierarchy(&h, &default_configs()).unwrap();
        let err = reg.store_hierarchy(&h, &default_configs()).unwrap_err();
        assert!(matches!(err, Error::HierarchyAlreadyPersisted));
    }

    // ── Layer registration tests ───────────────────────────────────

    #[test]
    fn register_layer_basic() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = layer_id("shared");
        let t = tier("shared");

        let entry = reg
            .register_layer(&id, "Shared Knowledge", &t, None, &BTreeMap::new())
            .unwrap();

        assert_eq!(entry.layer_id, id);
        assert_eq!(entry.name, "Shared Knowledge");
        assert_eq!(entry.tier, t);
        assert!(entry.parent_layer_id.is_none());
        assert_eq!(entry.filename, "9e81e7b963c71363e2fb3eefcfecfc0e.grafeo");
        assert!(entry.selectors.is_empty());
        assert!(entry.created_at > 0);
    }

    #[test]
    fn register_layer_with_parent_and_selectors() {
        let reg = LayerRegistry::in_memory().unwrap();
        let parent_id = layer_id("shared");
        let parent_tier = tier("shared");
        let child_id = layer_id("alice");
        let child_tier = tier("user");

        reg.register_layer(&parent_id, "Shared", &parent_tier, None, &BTreeMap::new())
            .unwrap();

        let mut selectors = BTreeMap::new();
        selectors.insert("user".to_string(), "alice".to_string());
        selectors.insert("project".to_string(), "web-app".to_string());

        let entry = reg
            .register_layer(&child_id, "Alice", &child_tier, Some(&parent_id), &selectors)
            .unwrap();

        assert_eq!(entry.parent_layer_id, Some(parent_id));
        assert_eq!(entry.selectors.len(), 2);
        assert_eq!(entry.selectors["user"], "alice");
        assert_eq!(entry.selectors["project"], "web-app");
    }

    #[test]
    fn get_layer_not_found() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = layer_id("nonexistent");
        assert!(reg.get_layer(&id).unwrap().is_none());
    }

    #[test]
    fn get_layer_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = layer_id("shared");
        let t = tier("shared");

        let mut selectors = BTreeMap::new();
        selectors.insert("scope".to_string(), "global".to_string());

        let registered = reg.register_layer(&id, "Shared", &t, None, &selectors).unwrap();

        let retrieved = reg.get_layer(&id).unwrap().unwrap();
        assert_eq!(retrieved.layer_id, registered.layer_id);
        assert_eq!(retrieved.name, registered.name);
        assert_eq!(retrieved.tier, registered.tier);
        assert_eq!(retrieved.created_at, registered.created_at);
        assert_eq!(retrieved.parent_layer_id, registered.parent_layer_id);
        assert_eq!(retrieved.filename, registered.filename);
        assert_eq!(retrieved.selectors, registered.selectors);
    }

    #[test]
    fn get_layer_with_parent_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let parent = layer_id("shared");
        let child = layer_id("alice");

        reg.register_layer(&parent, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();
        reg.register_layer(&child, "Alice", &tier("user"), Some(&parent), &BTreeMap::new())
            .unwrap();

        let retrieved = reg.get_layer(&child).unwrap().unwrap();
        assert_eq!(retrieved.parent_layer_id, Some(parent));
    }

    // ── List operations ────────────────────────────────────────────

    #[test]
    fn list_layers_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.list_layers().unwrap().is_empty());
    }

    #[test]
    fn list_layers_returns_all() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.register_layer(&layer_id("shared"), "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();
        let mut alice_selectors = BTreeMap::new();
        alice_selectors.insert("user".to_string(), "alice".to_string());
        reg.register_layer(&layer_id("alice"), "Alice", &tier("user"), None, &alice_selectors)
            .unwrap();
        let mut bob_selectors = BTreeMap::new();
        bob_selectors.insert("user".to_string(), "bob".to_string());
        reg.register_layer(&layer_id("bob"), "Bob", &tier("user"), None, &bob_selectors)
            .unwrap();

        let layers = reg.list_layers().unwrap();
        assert_eq!(layers.len(), 3);
    }

    #[test]
    fn list_layers_by_tier_filters() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.register_layer(&layer_id("shared"), "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();
        let mut alice_selectors = BTreeMap::new();
        alice_selectors.insert("user".to_string(), "alice".to_string());
        reg.register_layer(&layer_id("alice"), "Alice", &tier("user"), None, &alice_selectors)
            .unwrap();
        let mut bob_selectors = BTreeMap::new();
        bob_selectors.insert("user".to_string(), "bob".to_string());
        reg.register_layer(&layer_id("bob"), "Bob", &tier("user"), None, &bob_selectors)
            .unwrap();

        let user_layers = reg.list_layers_by_tier(&tier("user")).unwrap();
        assert_eq!(user_layers.len(), 2);
        assert!(user_layers.iter().all(|l| l.tier == tier("user")));

        let shared_layers = reg.list_layers_by_tier(&tier("shared")).unwrap();
        assert_eq!(shared_layers.len(), 1);
    }

    // ── Filename lookup ────────────────────────────────────────────

    #[test]
    fn filename_for_known_layer() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = layer_id("shared");

        reg.register_layer(&id, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();

        let filename = reg.filename_for(&id).unwrap().unwrap();
        assert_eq!(filename, "9e81e7b963c71363e2fb3eefcfecfc0e.grafeo");
    }

    #[test]
    fn filename_for_unknown_layer() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.filename_for(&layer_id("nope")).unwrap().is_none());
    }

    // ── Collision detection ────────────────────────────────────────

    #[test]
    fn duplicate_layer_id_rejected() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = layer_id("shared");
        let t = tier("shared");

        reg.register_layer(&id, "Shared", &t, None, &BTreeMap::new()).unwrap();

        let err = reg
            .register_layer(&id, "Shared Again", &t, None, &BTreeMap::new())
            .unwrap_err();

        match err {
            Error::FilenameCollision {
                ref new_layer_id,
                ref existing_layer_id,
                ..
            } => {
                assert_eq!(new_layer_id, "shared");
                assert_eq!(existing_layer_id, "shared");
            }
            _ => panic!("expected FilenameCollision, got {err:?}"),
        }
    }

    #[test]
    fn duplicate_branch_identity_rejected_for_same_parent_tier_and_selectors() {
        let reg = LayerRegistry::in_memory().unwrap();
        let shared = layer_id("shared");
        reg.register_layer(&shared, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();

        let mut selectors = BTreeMap::new();
        selectors.insert("project".to_string(), "web-frontend".to_string());

        reg.register_layer(
            &layer_id("layer-123"),
            "Web Frontend",
            &tier("project"),
            Some(&shared),
            &selectors,
        )
        .unwrap();

        let err = reg
            .register_layer(
                &layer_id("layer-987"),
                "Frontend Copy",
                &tier("project"),
                Some(&shared),
                &selectors,
            )
            .unwrap_err();

        assert!(matches!(err, Error::DuplicateLayerBranchIdentity { .. }));
    }

    #[test]
    fn same_selectors_under_different_parents_are_refused_as_overlap() {
        let reg = LayerRegistry::in_memory().unwrap();
        let shared = layer_id("shared");
        let ts = layer_id("typescript");
        let go = layer_id("golang");

        reg.register_layer(&shared, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();

        let mut ts_selectors = BTreeMap::new();
        ts_selectors.insert("language".to_string(), "typescript".to_string());
        reg.register_layer(&ts, "TypeScript", &tier("language"), Some(&shared), &ts_selectors)
            .unwrap();

        let mut go_selectors = BTreeMap::new();
        go_selectors.insert("language".to_string(), "golang".to_string());
        reg.register_layer(&go, "Go", &tier("language"), Some(&shared), &go_selectors)
            .unwrap();

        let mut selectors = BTreeMap::new();
        selectors.insert("project".to_string(), "web-frontend".to_string());

        reg.register_layer(
            &layer_id("frontend-ts"),
            "Frontend TS",
            &tier("project"),
            Some(&ts),
            &selectors,
        )
        .unwrap();
        let second = reg.register_layer(
            &layer_id("frontend-go"),
            "Frontend Go",
            &tier("project"),
            Some(&go),
            &selectors,
        );
        // Same selectors under another parent still overlap: routing matches selectors and ignores the parent.
        let second = second.unwrap_err();
        assert!(matches!(second, Error::LayerInvariantViolation { .. }), "{second:?}");
    }

    // ── shared-tier layer invariants ───────────────────────────────

    fn sel(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn registry_with_hierarchy(names: &[&str]) -> LayerRegistry {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(names), &default_configs()).unwrap();
        reg
    }

    /// Registers a layer under its derived shared-namespace ID.
    fn register_shared(reg: &LayerRegistry, t: &str, selectors: &[(&str, &str)]) -> Result<LayerRegistration> {
        let selectors = sel(selectors);
        let id = crate::shared_layer_id(&tier(t), &selectors);
        reg.register_layer(&id, id.as_str(), &tier(t), None, &selectors)
    }

    #[test]
    fn overlap_is_refused_within_a_tier() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        register_shared(&reg, "project", &[("project", "api")]).unwrap();
        register_shared(&reg, "project", &[("project", "web")]).unwrap();

        let err = register_shared(&reg, "project", &[]).unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
        assert!(err.to_string().contains("overlaps"), "{err}");

        // A layer on another key overlaps too: no shared key differs.
        let err = register_shared(&reg, "project", &[("team", "x")]).unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn empty_selector_layer_refuses_every_later_layer_in_its_tier() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        register_shared(&reg, "project", &[]).unwrap();
        let err = register_shared(&reg, "project", &[("project", "api")]).unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn a_shared_layer_may_not_overlap_a_legacy_layer_and_the_reverse() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let project = tier("project");
        reg.register_layer(
            &layer_id("legacy"),
            "legacy",
            &project,
            None,
            &sel(&[("project", "api"), ("team", "x")]),
        )
        .unwrap();
        let err = register_shared(&reg, "project", &[("project", "api")]).unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
        register_shared(&reg, "project", &[("project", "web")]).unwrap();
        let err = reg
            .register_layer(
                &layer_id("legacy2"),
                "legacy2",
                &project,
                None,
                &sel(&[("project", "web"), ("team", "y")]),
            )
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn bare_id_layers_overlap_like_any_other() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let project = tier("project");
        reg.register_layer(&layer_id("a"), "a", &project, None, &BTreeMap::new())
            .unwrap();
        let err = reg
            .register_layer(&layer_id("b"), "b", &project, None, &sel(&[("project", "x")]))
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn an_identity_layer_beside_an_empty_selector_layer_is_refused() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let user = tier("user");
        reg.register_layer(&layer_id("legacy"), "legacy", &user, None, &BTreeMap::new())
            .unwrap();
        let err = reg
            .register_layer(&layer_id("alice"), "alice", &user, None, &sel(&[("user", "alice")]))
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn identity_tier_refuses_the_reserved_shared_prefix() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let err = reg
            .register_layer(
                &layer_id("@shared/user/user=x"),
                "x",
                &tier("user"),
                None,
                &sel(&[("user", "x")]),
            )
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
        assert!(err.to_string().contains("@shared/"), "{err}");

        // The same ID is fine in a shared tier.
        reg.register_layer(
            &layer_id("@shared/project/project=x"),
            "x",
            &tier("project"),
            None,
            &sel(&[("project", "x")]),
        )
        .unwrap();
    }

    #[test]
    fn identity_layer_cannot_move_out_to_a_shared_tier() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        reg.register_layer(
            &layer_id("alice"),
            "alice",
            &tier("user"),
            None,
            &sel(&[("user", "alice")]),
        )
        .unwrap();
        let err = reg
            .update_layer_registration(&layer_id("alice"), &tier("project"), None)
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
        assert!(err.to_string().contains("identity-tier layer"), "{err}");
    }

    #[test]
    fn shared_layer_cannot_move_into_the_identity_tier_under_a_reserved_id() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        reg.register_layer(
            &layer_id("@shared/project/project=x"),
            "x",
            &tier("project"),
            None,
            &sel(&[("project", "x")]),
        )
        .unwrap();
        let err = reg
            .update_layer_registration(&layer_id("@shared/project/project=x"), &tier("user"), None)
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn legacy_bare_id_layers_outside_the_identity_tier_stay_movable() {
        let reg = registry_with_hierarchy(&["org", "project", "user"]);
        reg.register_layer(
            &layer_id("legacy-web"),
            "web",
            &tier("org"),
            None,
            &sel(&[("project", "web")]),
        )
        .unwrap();
        let moved = reg
            .update_layer_registration(&layer_id("legacy-web"), &tier("project"), None)
            .unwrap();
        assert_eq!(moved.tier, tier("project"));
    }

    #[test]
    fn a_move_that_creates_an_overlap_is_refused() {
        let reg = registry_with_hierarchy(&["org", "project", "user"]);
        reg.register_layer(&layer_id("a"), "a", &tier("org"), None, &sel(&[("project", "web")]))
            .unwrap();
        register_shared(&reg, "project", &[("team", "x")]).unwrap();
        let err = reg
            .update_layer_registration(&layer_id("a"), &tier("project"), None)
            .unwrap_err();
        assert!(matches!(err, Error::LayerInvariantViolation { .. }), "{err:?}");
    }

    #[test]
    fn identity_mapping_override_in_the_reserved_namespace_is_refused() {
        let reg = LayerRegistry::in_memory().unwrap();
        let err = reg
            .store_identity_mapping("alice", "user", "@shared/project/project=web")
            .unwrap_err();
        assert!(matches!(err, Error::InvalidLayerId { .. }), "{err:?}");
        reg.store_identity_mapping("alice", "user", "@acme/alice").unwrap();
    }

    #[test]
    fn reserved_namespace_collisions_lists_every_kind() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        assert!(reg.reserved_namespace_collisions().unwrap().is_empty());
        reg.db()
            .session()
            .execute(
                "INSERT (:_IdentityMapEntry {identity: 'bob', selector_key: 'user', \
                 selector_value: '@shared/x/', created_at: 1})",
            )
            .unwrap();
        let found = reg.reserved_namespace_collisions().unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("bob"), "{found:?}");
    }

    // ── routing rules ──────────────────────────────────────────────

    #[test]
    fn rules_start_empty_and_append_in_order() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        assert!(reg.list_routing_rules().unwrap().is_empty());
        assert!(!reg.has_non_identity_routing_rule().unwrap());

        reg.add_routing_rule(None, RoutePattern::DefaultBranch, &tier("project"))
            .unwrap();
        reg.add_routing_rule(None, RoutePattern::CatchAll, &tier("user"))
            .unwrap();
        let rules = reg.list_routing_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].position, 1);
        assert_eq!(rules[0].pattern, RoutePattern::DefaultBranch);
        assert_eq!(rules[1].position, 2);
        assert_eq!(rules[1].target_tier, tier("user"));
        assert!(reg.has_non_identity_routing_rule().unwrap());
    }

    #[test]
    fn insert_at_a_position_shifts_later_rules_down() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        reg.add_routing_rule(None, RoutePattern::CatchAll, &tier("user"))
            .unwrap();
        let added = reg
            .add_routing_rule(Some(1), RoutePattern::Branch("main".to_string()), &tier("project"))
            .unwrap();
        assert_eq!(added.rule.position, 1);
        let rules = reg.list_routing_rules().unwrap();
        assert_eq!(rules[0].pattern, RoutePattern::Branch("main".to_string()));
        assert_eq!(rules[1].pattern, RoutePattern::CatchAll);
        assert_eq!(rules[1].position, 2);
    }

    #[test]
    fn position_out_of_range_is_refused() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        for bad in [0, 2] {
            let err = reg
                .add_routing_rule(Some(bad), RoutePattern::CatchAll, &tier("user"))
                .unwrap_err();
            assert!(matches!(err, Error::InvalidRoutingRule { .. }), "{err:?}");
        }
    }

    #[test]
    fn target_tier_outside_the_hierarchy_is_refused_loudly() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let err = reg
            .add_routing_rule(None, RoutePattern::CatchAll, &tier("nonesuch"))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidRoutingRule { .. }), "{err:?}");
        assert!(err.to_string().contains("project, user"), "{err}");
        assert!(reg.list_routing_rules().unwrap().is_empty());
    }

    #[test]
    fn rule_without_a_stored_hierarchy_is_refused() {
        let reg = LayerRegistry::in_memory().unwrap();
        let err = reg
            .add_routing_rule(None, RoutePattern::CatchAll, &tier("user"))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidRoutingRule { .. }), "{err:?}");
    }

    #[test]
    fn delete_closes_the_gap_and_missing_positions_fail() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        reg.add_routing_rule(None, RoutePattern::Branch("main".to_string()), &tier("project"))
            .unwrap();
        reg.add_routing_rule(None, RoutePattern::CatchAll, &tier("user"))
            .unwrap();
        let removed = reg.delete_routing_rule(1).unwrap();
        assert_eq!(removed.pattern, RoutePattern::Branch("main".to_string()));
        let rules = reg.list_routing_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].position, 1);
        assert!(matches!(
            reg.delete_routing_rule(5).unwrap_err(),
            Error::RoutingRuleNotFound { position: 5 }
        ));
    }

    #[test]
    fn identity_only_rules_do_not_count_as_a_non_identity_rule() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let added = reg
            .add_routing_rule(None, RoutePattern::CatchAll, &tier("user"))
            .unwrap();
        assert!(added.warnings.is_empty(), "{:?}", added.warnings);
        assert!(!reg.has_non_identity_routing_rule().unwrap());
    }

    #[test]
    fn non_identity_rule_returns_the_set_rule_warnings() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let added = reg
            .add_routing_rule(None, RoutePattern::DefaultBranch, &tier("project"))
            .unwrap();
        let joined = added.warnings.join("\n");
        assert!(joined.contains("default_branch"), "{joined}");
        assert!(joined.contains("Pre-routing CLIs"), "{joined}");
        assert!(joined.contains("--branch"), "{joined}");
        assert!(joined.contains("has no layers"), "{joined}");
    }

    #[test]
    fn replace_hierarchy_refuses_to_drop_a_targeted_tier_naming_the_rule() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        reg.add_routing_rule(None, RoutePattern::Branch("main".to_string()), &tier("project"))
            .unwrap();
        let err = reg
            .replace_hierarchy(&hierarchy(&["user"]), &default_configs())
            .unwrap_err();
        assert!(matches!(err, Error::TierHierarchyConflict { .. }), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("rule 1") && text.contains("project"), "{text}");
        // The refusal leaves the stored hierarchy alone.
        let (kept, _) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(kept.len(), 2);

        reg.delete_routing_rule(1).unwrap();
        reg.replace_hierarchy(&hierarchy(&["user"]), &default_configs())
            .unwrap();
    }

    // ── tiers_with_data ────────────────────────────────────────────

    #[test]
    fn tiers_with_data_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.tiers_with_data().unwrap().is_empty());
    }

    #[test]
    fn tiers_with_data_reflects_registered_layers() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.register_layer(&layer_id("shared"), "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();
        reg.register_layer(&layer_id("alice"), "Alice", &tier("user"), None, &BTreeMap::new())
            .unwrap();

        let tiers = reg.tiers_with_data().unwrap();
        assert_eq!(tiers.len(), 2);
        assert!(tiers.contains(&tier("shared")));
        assert!(tiers.contains(&tier("user")));
    }

    // ── Tier validation ────────────────────────────────────────────

    #[test]
    fn register_validates_tier_in_hierarchy() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "user"]), &default_configs())
            .unwrap();

        // Tier "project" is not in the hierarchy.
        let err = reg
            .register_layer(
                &layer_id("my-project"),
                "My Project",
                &tier("project"),
                None,
                &BTreeMap::new(),
            )
            .unwrap_err();

        match err {
            Error::TierNotInHierarchy { ref tier } => {
                assert_eq!(tier, "project");
            }
            _ => panic!("expected TierNotInHierarchy, got {err:?}"),
        }
    }

    #[test]
    fn register_allows_tier_in_hierarchy() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "user"]), &default_configs())
            .unwrap();

        // Tier "user" is in the hierarchy — should succeed.
        let entry = reg
            .register_layer(&layer_id("alice"), "Alice", &tier("user"), None, &BTreeMap::new())
            .unwrap();
        assert_eq!(entry.tier, tier("user"));
    }

    #[test]
    fn register_without_hierarchy_allows_any_tier() {
        let reg = LayerRegistry::in_memory().unwrap();

        // No hierarchy persisted — any tier is accepted.
        let entry = reg
            .register_layer(
                &layer_id("anything"),
                "Anything",
                &tier("custom"),
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(entry.tier, tier("custom"));
    }

    // ── Per-tier config tests ─────────────────────────────────────

    #[test]
    fn store_and_load_custom_thresholds() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);
        let mut configs = TierConfigMap::new();
        configs.insert(
            tier("user"),
            TierConfig {
                consensus_threshold: 3,
                ..TierConfig::default()
            },
        );

        reg.store_hierarchy(&h, &configs).unwrap();

        let (_, loaded_configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(loaded_configs.get(&tier("user")).consensus_threshold, 3);
        // "shared" was not in configs — should get the default (2).
        assert_eq!(loaded_configs.get(&tier("shared")).consensus_threshold, 2);
    }

    #[test]
    fn update_tier_config_modifies_threshold() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);
        reg.store_hierarchy(&h, &default_configs()).unwrap();

        reg.update_tier_config(
            &tier("user"),
            TierConfig {
                consensus_threshold: 5,
                ..TierConfig::default()
            },
        )
        .unwrap();

        let (_, configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(configs.get(&tier("user")).consensus_threshold, 5);
        assert_eq!(configs.get(&tier("shared")).consensus_threshold, 2);
    }

    #[test]
    fn store_and_load_auto_materialize() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);
        let mut configs = TierConfigMap::new();
        configs.insert(
            tier("shared"),
            TierConfig {
                auto_materialize: true,
                ..TierConfig::default()
            },
        );

        reg.store_hierarchy(&h, &configs).unwrap();

        let (_, loaded_configs) = reg.load_hierarchy().unwrap().unwrap();
        assert!(loaded_configs.get(&tier("shared")).auto_materialize);
        // "user" was not in configs — should get the default (off).
        assert!(!loaded_configs.get(&tier("user")).auto_materialize);
    }

    #[test]
    fn update_tier_config_persists_auto_materialize() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);
        reg.store_hierarchy(&h, &default_configs()).unwrap();

        reg.update_tier_config(
            &tier("shared"),
            TierConfig {
                auto_materialize: true,
                ..TierConfig::default()
            },
        )
        .unwrap();

        let (_, configs) = reg.load_hierarchy().unwrap().unwrap();
        assert!(configs.get(&tier("shared")).auto_materialize);
        assert!(!configs.get(&tier("user")).auto_materialize);
    }

    #[test]
    fn load_hierarchy_defaults_missing_auto_materialize() {
        // Simulate a legacy registry where _TierEntry nodes lack
        // auto_materialize by inserting nodes without the property.
        let reg = LayerRegistry::in_memory().unwrap();
        let session = reg.db().session();
        session
            .execute("INSERT (:_TierEntry {tier_name: 'shared', position: 0, consensus_threshold: 2})")
            .unwrap();
        session
            .execute("INSERT (:_TierEntry {tier_name: 'user', position: 1, consensus_threshold: 2})")
            .unwrap();

        let (h, configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(h.tiers().len(), 2);
        assert!(!configs.get(&tier("shared")).auto_materialize);
        assert!(!configs.get(&tier("user")).auto_materialize);
    }

    #[test]
    fn update_tier_config_nonexistent_tier_fails() {
        let reg = LayerRegistry::in_memory().unwrap();
        let h = hierarchy(&["shared", "user"]);
        reg.store_hierarchy(&h, &default_configs()).unwrap();

        let err = reg
            .update_tier_config(
                &tier("project"),
                TierConfig {
                    consensus_threshold: 3,
                    ..TierConfig::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::TierNotInHierarchy { .. }));
    }

    #[test]
    fn load_hierarchy_defaults_missing_threshold() {
        // Simulate a legacy registry where _TierEntry nodes lack
        // consensus_threshold by inserting nodes without the property.
        let reg = LayerRegistry::in_memory().unwrap();
        let session = reg.db().session();
        session
            .execute("INSERT (:_TierEntry {tier_name: 'shared', position: 0})")
            .unwrap();
        session
            .execute("INSERT (:_TierEntry {tier_name: 'user', position: 1})")
            .unwrap();

        let (h, configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(h.tiers().len(), 2);
        assert_eq!(configs.get(&tier("shared")).consensus_threshold, 2);
        assert_eq!(configs.get(&tier("user")).consensus_threshold, 2);
    }

    #[test]
    fn replace_hierarchy_overwrites_existing_entries() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "user"]), &default_configs())
            .unwrap();

        let mut configs = TierConfigMap::new();
        configs.insert(
            tier("project"),
            TierConfig {
                consensus_threshold: 3,
                ..TierConfig::default()
            },
        );
        reg.replace_hierarchy(&hierarchy(&["shared", "project"]), &configs)
            .unwrap();

        let (loaded, loaded_configs) = reg.load_hierarchy().unwrap().unwrap();
        assert_eq!(loaded, hierarchy(&["shared", "project"]));
        assert_eq!(loaded_configs.get(&tier("project")).consensus_threshold, 3);
        assert_eq!(loaded_configs.get(&tier("shared")).consensus_threshold, 2);
    }

    #[test]
    fn update_layer_registration_changes_tier_and_parent() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "project", "user"]), &default_configs())
            .unwrap();

        let shared = layer_id("shared");
        let project = layer_id("web");
        let user = layer_id("alice");
        reg.register_layer(&shared, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();
        reg.register_layer(&project, "Web", &tier("project"), Some(&shared), &BTreeMap::new())
            .unwrap();
        reg.register_layer(&user, "Alice", &tier("user"), Some(&shared), &BTreeMap::new())
            .unwrap();

        let updated = reg
            .update_layer_registration(&user, &tier("user"), Some(&project))
            .unwrap();
        assert_eq!(updated.parent_layer_id, Some(project.clone()));

        let retrieved = reg.get_layer(&user).unwrap().unwrap();
        assert_eq!(retrieved.tier, tier("user"));
        assert_eq!(retrieved.parent_layer_id, Some(project));
    }

    #[test]
    fn update_layer_registration_clears_parent_when_none() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "user"]), &default_configs())
            .unwrap();

        let shared = layer_id("shared");
        reg.register_layer(&shared, "Shared", &tier("shared"), None, &sel(&[("scope", "base")]))
            .unwrap();

        let alice = layer_id("alice");
        let mut alice_selectors = BTreeMap::new();
        alice_selectors.insert("scope".to_string(), "alice".to_string());
        reg.register_layer(&alice, "Alice", &tier("user"), Some(&shared), &alice_selectors)
            .unwrap();

        let updated = reg.update_layer_registration(&alice, &tier("shared"), None).unwrap();
        assert_eq!(updated.tier, tier("shared"));
        assert!(updated.parent_layer_id.is_none());
    }

    #[test]
    fn update_layer_registration_missing_parent_fails() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "user"]), &default_configs())
            .unwrap();

        let alice = layer_id("alice");
        reg.register_layer(&alice, "Alice", &tier("user"), None, &BTreeMap::new())
            .unwrap();

        let err = reg
            .update_layer_registration(&alice, &tier("user"), Some(&layer_id("missing")))
            .unwrap_err();
        assert!(matches!(err, Error::ParentLayerNotFound { .. }));
    }

    #[test]
    fn update_layer_registration_rejects_duplicate_branch_identity() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_hierarchy(&hierarchy(&["shared", "project"]), &default_configs())
            .unwrap();

        let shared = layer_id("shared");
        reg.register_layer(&shared, "Shared", &tier("shared"), None, &BTreeMap::new())
            .unwrap();

        let mut selectors = BTreeMap::new();
        selectors.insert("project".to_string(), "web-frontend".to_string());

        reg.register_layer(
            &layer_id("frontend"),
            "Frontend",
            &tier("project"),
            Some(&shared),
            &selectors,
        )
        .unwrap();
        // Registration now refuses the overlap, so seed the legacy layout the update check still guards.
        reg.db()
            .session()
            .execute(
                "INSERT (:_LayerEntry {layer_id: 'docs', name: 'Docs', tier: 'project', created_at: 1, \
                 filename: 'docs.grafeo', selectors_json: '{\"project\":\"web-frontend\"}'})",
            )
            .unwrap();

        let err = reg
            .update_layer_registration(&layer_id("docs"), &tier("project"), Some(&shared))
            .unwrap_err();
        assert!(matches!(err, Error::DuplicateLayerBranchIdentity { .. }));
    }

    #[test]
    fn delete_layer_registration_removes_entry() {
        let reg = LayerRegistry::in_memory().unwrap();
        let alice = layer_id("alice");
        reg.register_layer(&alice, "Alice", &tier("user"), None, &BTreeMap::new())
            .unwrap();

        let deleted = reg.delete_layer_registration(&alice).unwrap();
        assert_eq!(deleted.layer_id, alice);
        assert!(reg.get_layer(&layer_id("alice")).unwrap().is_none());
    }

    // ── Catch-up state tests ───────────────────────────────────────

    /// A full SHA built from one digit, so tests can name commits at a glance.
    fn sha(digit: char) -> String {
        digit.to_string().repeat(40)
    }

    fn sha_n(n: usize) -> String {
        format!("{n:040x}")
    }

    fn registry_with_layer(name: &str) -> (LayerRegistry, LayerId) {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let id = layer_id(name);
        reg.register_layer(&id, name, &tier("user"), None, &sel(&[("user", name)]))
            .unwrap();
        (reg, id)
    }

    #[test]
    fn tips_are_a_union_that_keeps_every_tip() {
        let (reg, layer) = registry_with_layer("alice");
        assert!(reg.list_ingest_tips(&layer, "github.com/o/r").unwrap().is_empty());

        reg.add_ingest_tip(&layer, "github.com/o/r", &sha('a'), &[], &[])
            .unwrap();
        reg.add_ingest_tip(&layer, "github.com/o/r", &sha('b'), &[], &[])
            .unwrap();
        // The same tip twice changes nothing.
        let size = reg
            .add_ingest_tip(&layer, "github.com/o/r", &sha('a'), &[], &[])
            .unwrap();
        assert_eq!(size, 2);

        let shas: Vec<String> = reg
            .list_ingest_tips(&layer, "github.com/o/r")
            .unwrap()
            .into_iter()
            .map(|tip| tip.sha)
            .collect();
        // Re-adding `a` made it the youngest.
        assert_eq!(shas, vec![sha('b'), sha('a')]);
    }

    #[test]
    fn tips_are_keyed_by_repo_and_by_layer() {
        let (reg, alice) = registry_with_layer("alice");
        let bob = layer_id("bob");
        reg.register_layer(&bob, "bob", &tier("user"), None, &sel(&[("user", "bob")]))
            .unwrap();
        reg.add_ingest_tip(&alice, "repo-one", &sha('a'), &[], &[]).unwrap();

        assert!(reg.list_ingest_tips(&alice, "repo-two").unwrap().is_empty());
        assert!(reg.list_ingest_tips(&bob, "repo-one").unwrap().is_empty());
    }

    #[test]
    fn known_missing_commits_round_trip_and_clear_when_resolved() {
        let (reg, layer) = registry_with_layer("alice");
        reg.add_ingest_tip(&layer, "r", &sha('a'), &[sha('1'), sha('2')], &[])
            .unwrap();
        reg.add_ingest_tip(&layer, "r", &sha('b'), &[sha('3')], &[]).unwrap();

        let tips = reg.list_ingest_tips(&layer, "r").unwrap();
        assert_eq!(tips[0].known_missing, vec![sha('1'), sha('2')]);
        assert_eq!(tips[1].known_missing, vec![sha('3')]);

        // A later run sent `1` and `3` again and they landed. `2` was rejected again.
        reg.add_ingest_tip(&layer, "r", &sha('c'), &[], &[sha('1'), sha('3')])
            .unwrap();
        let tips = reg.list_ingest_tips(&layer, "r").unwrap();
        assert_eq!(tips[0].known_missing, vec![sha('2')]);
        assert!(tips[1].known_missing.is_empty());
        assert!(tips[2].known_missing.is_empty());
    }

    #[test]
    fn the_cap_evicts_oldest_first_and_never_the_newest() {
        let (reg, layer) = registry_with_layer("alice");
        for n in 0..MAX_INGEST_TIPS + 5 {
            reg.add_ingest_tip(&layer, "r", &sha_n(n + 1), &[], &[]).unwrap();
        }

        let tips = reg.list_ingest_tips(&layer, "r").unwrap();
        assert_eq!(tips.len(), MAX_INGEST_TIPS);
        assert_eq!(tips.first().unwrap().sha, sha_n(6), "the five oldest are gone");
        assert_eq!(
            tips.last().unwrap().sha,
            sha_n(MAX_INGEST_TIPS + 5),
            "the newest tip stays"
        );
    }

    #[test]
    fn an_evicted_tip_hands_its_known_missing_commits_to_the_oldest_survivor() {
        let (reg, layer) = registry_with_layer("alice");
        reg.add_ingest_tip(&layer, "r", &sha_n(1), &[sha('9')], &[]).unwrap();
        for n in 1..=MAX_INGEST_TIPS {
            reg.add_ingest_tip(&layer, "r", &sha_n(n + 1), &[], &[]).unwrap();
        }

        let tips = reg.list_ingest_tips(&layer, "r").unwrap();
        assert_eq!(tips.len(), MAX_INGEST_TIPS);
        assert_eq!(tips[0].sha, sha_n(2));
        assert_eq!(tips[0].known_missing, vec![sha('9')]);
    }

    #[test]
    fn a_tip_add_refuses_bad_input_and_unregistered_layers() {
        let (reg, layer) = registry_with_layer("alice");
        for bad in ["abc", &"A".repeat(40), &"g".repeat(40)] {
            let err = reg.add_ingest_tip(&layer, "r", bad, &[], &[]).unwrap_err();
            assert!(matches!(err, Error::InvalidIngestState { .. }), "{err:?}");
        }
        let err = reg.add_ingest_tip(&layer, "", &sha('a'), &[], &[]).unwrap_err();
        assert!(matches!(err, Error::InvalidIngestState { .. }), "{err:?}");
        let err = reg
            .add_ingest_tip(&layer_id("nobody"), "r", &sha('a'), &[], &[])
            .unwrap_err();
        assert!(matches!(err, Error::InvalidIngestState { .. }), "{err:?}");

        let too_many: Vec<String> = (0..=MAX_KNOWN_MISSING).map(sha_n).collect();
        let err = reg.add_ingest_tip(&layer, "r", &sha('a'), &too_many, &[]).unwrap_err();
        assert!(matches!(err, Error::InvalidIngestState { .. }), "{err:?}");
    }

    #[test]
    fn doc_skip_entries_replace_by_key_and_path() {
        let (reg, layer) = registry_with_layer("alice");
        let entry = |key: &str, path: &str, hash: &str| skip_record(key, path, hash, None);
        reg.store_doc_skip(
            &layer,
            &[
                entry("docs", "a.md", "h1"),
                entry("docs", "b.md", "h2"),
                entry("other", "a.md", "h9"),
            ],
        )
        .unwrap();
        reg.store_doc_skip(&layer, &[entry("docs", "a.md", "h3")]).unwrap();

        let docs = reg.load_doc_skip(&layer, "docs").unwrap();
        assert_eq!(docs.get("a.md").map(|e| e.hash.as_str()), Some("h3"));
        assert_eq!(docs.get("b.md").map(|e| e.hash.as_str()), Some("h2"));
        assert_eq!(reg.load_doc_skip(&layer, "other").unwrap().len(), 1);
        assert!(reg.load_doc_skip(&layer, "missing").unwrap().is_empty());
    }

    fn skip_record(key: &str, path: &str, hash: &str, form: Option<&str>) -> DocSkipRecord {
        DocSkipRecord {
            key: key.to_string(),
            relative_path: path.to_string(),
            entry: DocSkipEntry {
                hash: hash.to_string(),
                form: form.map(str::to_string),
                coordinate_version: None,
            },
        }
    }

    #[test]
    fn a_skip_entry_keeps_its_coordinate_version_and_a_new_version_replaces_it() {
        let (reg, layer) = registry_with_layer("alice");
        let with_version = |path: &str, version: Option<u32>| {
            let mut record = skip_record("docs", path, "h1", None);
            record.entry.coordinate_version = version;
            record
        };
        reg.store_doc_skip(&layer, &[with_version("a.md", Some(1)), with_version("b.md", None)])
            .unwrap();
        let held = reg.load_doc_skip(&layer, "docs").unwrap();
        assert_eq!(held["a.md"].coordinate_version, Some(1));
        assert_eq!(held["b.md"].coordinate_version, None, "an old row has no version");

        // The same hash under a newer version is a different entry.
        reg.store_doc_skip(&layer, &[with_version("b.md", Some(2))]).unwrap();
        let held = reg.load_doc_skip(&layer, "docs").unwrap();
        assert_eq!(held["b.md"].coordinate_version, Some(2));
        assert_eq!(held.len(), 2);
    }

    #[test]
    fn a_skip_entry_keeps_its_form_and_a_changed_form_replaces_it() {
        let (reg, layer) = registry_with_layer("alice");
        reg.store_doc_skip(&layer, &[skip_record("wiki", "a.md", "h1", Some("docs"))])
            .unwrap();
        reg.store_doc_skip(&layer, &[skip_record("wiki", "b.md", "h2", None)])
            .unwrap();
        let held = reg.load_doc_skip(&layer, "wiki").unwrap();
        assert_eq!(held["a.md"].form.as_deref(), Some("docs"));
        assert_eq!(held["b.md"].form, None, "a path-form row stores no form");

        // The same hash under another form is a different entry, so a new `--repo-name` rewrites it.
        reg.store_doc_skip(
            &layer,
            &[skip_record("wiki", "a.md", "h1", Some("@repo/github.com/o/r"))],
        )
        .unwrap();
        let held = reg.load_doc_skip(&layer, "wiki").unwrap();
        assert_eq!(held["a.md"].form.as_deref(), Some("@repo/github.com/o/r"));
        assert_eq!(held.len(), 2);
    }

    #[test]
    fn deleting_skip_entries_leaves_the_rest() {
        let (reg, layer) = registry_with_layer("alice");
        reg.store_doc_skip(
            &layer,
            &[
                skip_record("docs", "a.md", "h1", None),
                skip_record("docs", "b.md", "h2", None),
                skip_record("docs", "c.md", "h4", None),
                skip_record("other", "a.md", "h3", None),
            ],
        )
        .unwrap();
        let paths = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();

        // A missing path and a repeated one are not counted.
        assert_eq!(
            reg.delete_doc_skips(&layer, "docs", &paths(&["a.md", "c.md", "a.md", "gone.md"]))
                .unwrap(),
            2
        );
        assert_eq!(
            reg.delete_doc_skips(&layer, "docs", &paths(&["a.md"])).unwrap(),
            0,
            "nothing left to delete"
        );
        let docs = reg.load_doc_skip(&layer, "docs").unwrap();
        assert_eq!(docs.keys().collect::<Vec<_>>(), ["b.md"]);
        assert_eq!(reg.load_doc_skip(&layer, "other").unwrap().len(), 1);
        assert!(
            reg.delete_doc_skips(&layer_id("nobody"), "docs", &paths(&["a.md"]))
                .is_err()
        );
    }

    #[test]
    fn a_doc_skip_write_refuses_an_unregistered_layer() {
        let (reg, _) = registry_with_layer("alice");
        let err = reg
            .store_doc_skip(&layer_id("nobody"), &[skip_record("docs", "a.md", "h", None)])
            .unwrap_err();
        assert!(matches!(err, Error::InvalidIngestState { .. }), "{err:?}");
    }

    #[test]
    fn deleting_a_layer_deletes_its_catch_up_records() {
        let (reg, alice) = registry_with_layer("alice");
        let bob = layer_id("bob");
        reg.register_layer(&bob, "bob", &tier("user"), None, &sel(&[("user", "bob")]))
            .unwrap();
        for layer in [&alice, &bob] {
            reg.add_ingest_tip(layer, "r", &sha('a'), &[sha('1')], &[]).unwrap();
            reg.store_doc_skip(layer, &[skip_record("docs", "a.md", "h", None)])
                .unwrap();
        }

        reg.delete_layer_registration(&alice).unwrap();

        assert!(reg.list_ingest_tips(&alice, "r").unwrap().is_empty());
        assert!(reg.load_doc_skip(&alice, "docs").unwrap().is_empty());
        assert_eq!(
            reg.list_ingest_tips(&bob, "r").unwrap().len(),
            1,
            "other layers keep theirs"
        );
        assert_eq!(reg.load_doc_skip(&bob, "docs").unwrap().len(), 1);
    }

    fn listing_row(path: &str, tracked: Option<bool>) -> ListingEntryRow {
        ListingEntryRow {
            path: path.to_string(),
            tracked,
        }
    }

    fn listing_head(
        run_uuid: &str,
        principal: &str,
        source: &str,
        scope: &str,
        pages: u32,
        entries: u64,
    ) -> ListingHead {
        ListingHead {
            run_uuid: run_uuid.to_string(),
            principal: principal.to_string(),
            kind: "doc".to_string(),
            source: source.to_string(),
            scope: scope.to_string(),
            revision: None,
            base_url: None,
            pages,
            entries,
            started_at_ms: 0,
            completed_at_ms: 0,
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn a_listing_is_stored_in_pages_and_stamped_when_complete() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "run-1", "alice", 1_000).unwrap();
        // A page sent twice replaces itself.
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", Some(true))])
            .unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", Some(true))])
            .unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 1, &[listing_row("b.md", Some(false))])
            .unwrap();

        let head = reg
            .complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "docs", 2, 2), 5_000)
            .unwrap();
        assert_eq!(head.started_at_ms, 1_000, "the start is the pending record's");
        assert_eq!(head.completed_at_ms, 5_000);
        assert!(reg.pending_run(&layer, "run-1").unwrap().is_none());
        assert_eq!(
            reg.load_listing_entries(&layer, "run-1").unwrap(),
            [listing_row("a.md", Some(true)), listing_row("b.md", Some(false))]
        );

        // The stamp sent again changes nothing.
        let again = reg
            .complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "docs", 2, 2), 9_000)
            .unwrap();
        assert_eq!(again.completed_at_ms, 5_000);
        assert_eq!(reg.list_listing_heads(&layer).unwrap().len(), 1);
    }

    fn finish_listing(
        reg: &LayerRegistry,
        layer: &LayerId,
        run: &str,
        scope: &str,
        paths: &[(&str, Option<bool>)],
        at: i64,
    ) {
        reg.start_pending_run(layer, run, "alice", at).unwrap();
        let rows: Vec<ListingEntryRow> = paths
            .iter()
            .map(|(path, tracked)| listing_row(path, *tracked))
            .collect();
        reg.store_listing_page(layer, run, "alice", 0, &rows).unwrap();
        reg.complete_listing(
            layer,
            listing_head(run, "alice", "@corpus/x", scope, 1, rows.len() as u64),
            at + 1,
        )
        .unwrap();
    }

    fn protecting_runs(reg: &LayerRegistry, layer: &LayerId) -> Vec<String> {
        reg.list_listing_heads(layer)
            .unwrap()
            .into_iter()
            .filter(|head| head.state().protecting)
            .map(|head| head.run_uuid)
            .collect()
    }

    #[test]
    fn a_newer_corpus_listing_releases_the_older_one_of_its_scope_and_keeps_it_as_history() {
        let (reg, layer) = registry_with_layer("alice");
        finish_listing(&reg, &layer, "r1", "docs", &[("docs/a.md", None)], 10);
        finish_listing(&reg, &layer, "r2", "other", &[("other/b.md", None)], 20);
        finish_listing(&reg, &layer, "r3", "docs", &[("docs/c.md", None)], 30);
        assert_eq!(protecting_runs(&reg, &layer), ["r2", "r3"]);
        assert_eq!(reg.list_listing_heads(&layer).unwrap().len(), 3, "r1 stays as history");

        // Only one released listing is kept per scope, so the next one in `docs` evicts r1.
        finish_listing(&reg, &layer, "r4", "docs", &[("docs/c.md", None)], 40);
        let runs: Vec<String> = reg
            .list_listing_heads(&layer)
            .unwrap()
            .into_iter()
            .map(|head| head.run_uuid)
            .collect();
        assert_eq!(runs, ["r2", "r3", "r4"]);
        assert!(
            reg.load_listing_entries(&layer, "r1").unwrap().is_empty(),
            "the pruned listing's pages go with it"
        );
    }

    #[test]
    fn a_corpus_listing_judges_the_paths_the_one_before_it_had_and_a_later_listing_clears_them() {
        let (reg, layer) = registry_with_layer("alice");
        finish_listing(&reg, &layer, "r1", "", &[("a.md", None), ("b.md", None)], 10);
        finish_listing(&reg, &layer, "r2", "", &[("a.md", None)], 20);
        let records = reg.absence_records(&layer, "@corpus/x").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].path.as_str(), records[0].scope.as_str()), ("b.md", ""));
        assert_eq!(records[0].started_at_ms, 20, "the judging run's start");

        // A later listing that lists the path clears the record.
        finish_listing(&reg, &layer, "r3", "", &[("a.md", None), ("b.md", None)], 30);
        assert!(reg.absence_records(&layer, "@corpus/x").unwrap().is_empty());
    }

    #[test]
    fn a_nested_corpus_listing_judges_only_under_its_scope_and_overrides_the_broader_entry_there() {
        let (reg, layer) = registry_with_layer("alice");
        finish_listing(
            &reg,
            &layer,
            "top",
            "",
            &[("sub/a.md", None), ("sub/b.md", None), ("c.md", None)],
            10,
        );
        finish_listing(&reg, &layer, "sub", "sub", &[("sub/a.md", None)], 20);
        let records = reg.absence_records(&layer, "@corpus/x").unwrap();
        let paths: Vec<&str> = records.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, ["sub/b.md"], "c.md is outside the nested scope");
        let top = reg.listing_head(&layer, "top").unwrap().unwrap();
        assert_eq!(top.state().overridden_under, ["sub"]);
        assert!(protects(&top, "c.md"));
        assert!(!protects(&top, "sub/b.md"), "the nested listing overrides it there");
    }

    #[test]
    fn a_toplevel_corpus_listing_releases_a_nested_entry() {
        let (reg, layer) = registry_with_layer("alice");
        finish_listing(&reg, &layer, "sub", "sub", &[("sub/a.md", None)], 10);
        finish_listing(&reg, &layer, "top", "", &[("sub/a.md", None)], 20);
        assert_eq!(protecting_runs(&reg, &layer), ["top"]);
    }

    #[test]
    fn dropping_a_listing_removes_it_and_a_second_drop_finds_nothing() {
        let (reg, layer) = registry_with_layer("alice");
        finish_listing(&reg, &layer, "r1", "", &[("a.md", None)], 10);
        assert!(reg.drop_listing(&layer, "r1").unwrap().is_some());
        assert!(reg.list_listing_heads(&layer).unwrap().is_empty());
        assert!(reg.load_listing_entries(&layer, "r1").unwrap().is_empty());
        assert!(reg.drop_listing(&layer, "r1").unwrap().is_none());
    }

    #[test]
    fn a_scope_over_its_protecting_limit_is_reported_full_until_an_entry_is_dropped() {
        let (reg, layer) = registry_with_layer("alice");
        let git = |n: usize| CompletionInputs {
            git: Some(GitInputs {
                lineage: GitLineage {
                    remote: "r".to_string(),
                    branch: format!("b{n}"),
                },
                ancestors: Vec::new(),
                closeouts: Vec::new(),
            }),
            default_branch: None,
        };
        for n in 0..=MAX_PROTECTING_PER_SCOPE {
            let run = format!("run-{n}");
            reg.start_pending_run(&layer, &run, "alice", 10 + n as i64).unwrap();
            reg.store_listing_page(&layer, &run, "alice", 0, &[listing_row("a.md", Some(true))])
                .unwrap();
            let mut head = listing_head(&run, "alice", "@repo/x", "", 1, 1);
            head.revision = Some(format!("{n:040}"));
            reg.complete_listing_with(&layer, head, 100 + n as i64, &git(n))
                .unwrap();
            let full = reg.full_listing_scopes(&layer).unwrap();
            assert_eq!(full.is_empty(), n < MAX_PROTECTING_PER_SCOPE, "after entry {n}");
        }
        assert_eq!(
            protecting_runs(&reg, &layer).len(),
            MAX_PROTECTING_PER_SCOPE + 1,
            "none was evicted"
        );
        reg.drop_listing(&layer, "run-0").unwrap();
        assert!(reg.full_listing_scopes(&layer).unwrap().is_empty());
    }

    #[test]
    fn a_git_listing_that_descends_judges_a_deleted_tracked_path_and_one_that_does_not_judges_nothing() {
        let (reg, layer) = registry_with_layer("alice");
        let main = GitLineage {
            remote: "r".to_string(),
            branch: "main".to_string(),
        };
        let complete = |run: &str, revision: &str, ancestors: &[&str], paths: &[(&str, Option<bool>)], at: i64| {
            reg.start_pending_run(&layer, run, "alice", at).unwrap();
            let rows: Vec<ListingEntryRow> = paths.iter().map(|(p, t)| listing_row(p, *t)).collect();
            reg.store_listing_page(&layer, run, "alice", 0, &rows).unwrap();
            let mut head = listing_head(run, "alice", "@repo/x", "", 1, rows.len() as u64);
            head.revision = Some(revision.to_string());
            reg.complete_listing_with(
                &layer,
                head,
                at + 1,
                &CompletionInputs {
                    git: Some(GitInputs {
                        lineage: main.clone(),
                        ancestors: ancestors.iter().map(|a| (*a).to_string()).collect(),
                        closeouts: Vec::new(),
                    }),
                    default_branch: Some("main".to_string()),
                },
            )
            .unwrap();
        };
        complete(
            "c1",
            "c1",
            &[],
            &[("a.md", Some(true)), ("b.md", Some(true)), ("n.md", Some(false))],
            10,
        );
        // A rerun of an unrelated history lists less, and judges nothing.
        complete("other", "zz", &[], &[("a.md", Some(true))], 20);
        assert!(reg.absence_records(&layer, "@repo/x").unwrap().is_empty());
        // A descendant lists less: b.md was tracked in the ancestor and is gone. n.md was never tracked.
        complete("c2", "c2", &["c1"], &[("a.md", Some(true))], 30);
        let paths: Vec<String> = reg
            .absence_records(&layer, "@repo/x")
            .unwrap()
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(paths, ["b.md"]);
        // c1 is released by c2 and kept as history. The unrelated entry still protects.
        assert_eq!(protecting_runs(&reg, &layer), ["other", "c2"]);
    }

    /// Completes a git listing of `@repo/x` on `main`. Pass smaller budgets to test the limits.
    #[allow(clippy::too_many_arguments)]
    fn git_listing(
        reg: &LayerRegistry,
        layer: &LayerId,
        run: &str,
        scope: &str,
        revision: &str,
        ancestors: &[&str],
        closeouts: &[&str],
        paths: &[&str],
        at: i64,
        budgets: Option<listing_history::Budgets>,
    ) -> ListingHead {
        reg.start_pending_run(layer, run, "alice", at).unwrap();
        let rows: Vec<ListingEntryRow> = paths.iter().map(|p| listing_row(p, Some(true))).collect();
        reg.store_listing_page(layer, run, "alice", 0, &rows).unwrap();
        let mut head = listing_head(run, "alice", "@repo/x", scope, 1, rows.len() as u64);
        head.revision = Some(revision.to_string());
        let inputs = CompletionInputs {
            git: Some(GitInputs {
                lineage: GitLineage {
                    remote: "r".to_string(),
                    branch: "main".to_string(),
                },
                ancestors: ancestors.iter().map(|a| (*a).to_string()).collect(),
                closeouts: closeouts.iter().map(|c| (*c).to_string()).collect(),
            }),
            default_branch: Some("main".to_string()),
        };
        match budgets {
            Some(budgets) => reg.complete_listing_budgeted(layer, head, at + 1, &inputs, budgets),
            None => reg.complete_listing_with(layer, head, at + 1, &inputs),
        }
        .unwrap()
    }

    #[test]
    fn a_run_at_an_entrys_own_commit_with_a_file_missing_does_not_take_its_protection() {
        let (reg, layer) = registry_with_layer("alice");
        // Machine 1 has a clean checkout of c1.
        git_listing(&reg, &layer, "clean", "", "c1", &[], &[], &["a.md", "p.md"], 10, None);
        // Machine 2 is at c1 too, with p.md deleted and not committed. It judges p.md absent, but it is no successor.
        git_listing(&reg, &layer, "dirty", "", "c1", &["c1"], &[], &["a.md"], 20, None);
        assert_eq!(protecting_runs(&reg, &layer), ["clean", "dirty"]);
        let clean = reg.listing_head(&layer, "clean").unwrap().unwrap();
        assert!(protects(&clean, "p.md"), "machine 1's checkout still has p.md");
        assert_eq!(reg.absence_records(&layer, "@repo/x").unwrap().len(), 1);

        // The same dirty state again replaces the earlier dirty listing, so entries do not pile up.
        git_listing(&reg, &layer, "dirty2", "", "c1", &["c1"], &[], &["a.md"], 30, None);
        assert_eq!(protecting_runs(&reg, &layer), ["clean", "dirty2"]);

        // A listing that lists everything both listed takes over from both.
        git_listing(
            &reg,
            &layer,
            "full",
            "",
            "c1",
            &["c1"],
            &[],
            &["a.md", "p.md", "n.md"],
            40,
            None,
        );
        assert_eq!(protecting_runs(&reg, &layer), ["full"]);
        assert!(
            reg.absence_records(&layer, "@repo/x").unwrap().is_empty(),
            "listing p.md clears its record"
        );
    }

    #[test]
    fn a_closeout_scope_that_overlaps_the_listings_own_is_ignored_by_the_server() {
        let (reg, layer) = registry_with_layer("alice");
        git_listing(
            &reg,
            &layer,
            "top",
            "",
            "c1",
            &[],
            &[],
            &["docs/a.md", "docs/api/x.md"],
            10,
            None,
        );
        git_listing(
            &reg,
            &layer,
            "docs",
            "docs",
            "c2",
            &["c1"],
            &["docs/api", "docs"],
            &["docs/a.md", "docs/api/x.md"],
            20,
            None,
        );
        assert!(
            reg.absence_records(&layer, "@repo/x").unwrap().is_empty(),
            "a close-out of docs/api would have judged the present docs/api/x.md absent"
        );
    }

    #[test]
    fn a_comparison_over_budget_judges_nothing_and_the_head_says_so_and_the_entries_keep_protecting() {
        let (reg, layer) = registry_with_layer("alice");
        git_listing(
            &reg,
            &layer,
            "c1",
            "",
            "c1",
            &[],
            &[],
            &["a.md", "b.md", "c.md"],
            10,
            None,
        );
        let small = listing_history::Budgets {
            compare_rows: 1,
            absence_records: 100,
        };
        let head = git_listing(&reg, &layer, "c2", "", "c2", &["c1"], &[], &["a.md"], 20, Some(small));
        assert!(reg.absence_records(&layer, "@repo/x").unwrap().is_empty());
        assert!(head.state().judgment_skipped.unwrap().contains("over the budget"));

        // At the same commit an unread entry counts as not covered, so it keeps protecting.
        git_listing(&reg, &layer, "c3", "", "c3", &["c2"], &[], &["a.md", "b.md"], 30, None);
        let head = git_listing(
            &reg,
            &layer,
            "c3b",
            "",
            "c3",
            &["c3"],
            &[],
            &["a.md", "b.md"],
            40,
            Some(small),
        );
        assert!(head.state().judgment_skipped.is_some());
        assert_eq!(protecting_runs(&reg, &layer), ["c3", "c3b"]);
    }

    #[test]
    fn judgments_past_the_absence_record_limit_are_dropped_and_the_head_says_so() {
        let (reg, layer) = registry_with_layer("alice");
        git_listing(
            &reg,
            &layer,
            "c1",
            "",
            "c1",
            &[],
            &[],
            &["a.md", "b.md", "c.md"],
            10,
            None,
        );
        let tight = listing_history::Budgets {
            compare_rows: 1_000,
            absence_records: 1,
        };
        let head = git_listing(&reg, &layer, "c2", "", "c2", &["c1"], &[], &[], 20, Some(tight));
        assert_eq!(reg.absence_records(&layer, "@repo/x").unwrap().len(), 1);
        assert!(
            head.state()
                .judgment_skipped
                .unwrap()
                .contains("2 judgment(s) were not recorded")
        );
    }

    #[test]
    fn judging_a_path_absent_drops_its_skip_entry_so_a_restore_is_sent_again() {
        let (reg, layer) = registry_with_layer("alice");
        let skip = |key: &str, path: &str| DocSkipRecord {
            key: key.to_string(),
            relative_path: path.to_string(),
            entry: DocSkipEntry {
                hash: "h".to_string(),
                form: None,
                coordinate_version: Some(1),
            },
        };
        reg.store_doc_skip(
            &layer,
            &[
                skip("@repo/x", "a.md"),
                skip("@repo/x", "b.md"),
                skip("wiki", "b.md"),
                skip("@repo/other", "b.md"),
            ],
        )
        .unwrap();
        git_listing(&reg, &layer, "c1", "", "c1", &[], &[], &["a.md", "b.md"], 10, None);
        assert_eq!(
            reg.load_doc_skip(&layer, "@repo/x").unwrap().len(),
            2,
            "a listing alone drops none"
        );

        git_listing(&reg, &layer, "c2", "", "c2", &["c1"], &[], &["a.md"], 20, None);

        let held = reg.load_doc_skip(&layer, "@repo/x").unwrap();
        assert_eq!(
            held.keys().collect::<Vec<_>>(),
            ["a.md"],
            "the judged path lost its entry"
        );
        assert!(
            reg.load_doc_skip(&layer, "wiki").unwrap().is_empty(),
            "a page-ID key cannot be told apart"
        );
        assert_eq!(
            reg.load_doc_skip(&layer, "@repo/other").unwrap().len(),
            1,
            "another path-form source keeps its entry"
        );
    }

    #[test]
    fn judging_a_path_absent_again_leaves_an_unrelated_legacy_entry_alone() {
        let (reg, layer) = registry_with_layer("alice");
        let skip = |key: &str, path: &str| DocSkipRecord {
            key: key.to_string(),
            relative_path: path.to_string(),
            entry: DocSkipEntry {
                hash: "h".to_string(),
                form: None,
                coordinate_version: Some(1),
            },
        };
        git_listing(&reg, &layer, "c1", "", "c1", &[], &[], &["a.md", "b.md"], 10, None);
        git_listing(&reg, &layer, "c2", "", "c2", &["c1"], &[], &["a.md"], 20, None);
        assert_eq!(reg.absence_records(&layer, "@repo/x").unwrap().len(), 1);

        reg.store_doc_skip(&layer, &[skip("wiki", "b.md"), skip("@repo/x", "b.md")])
            .unwrap();
        git_listing(&reg, &layer, "c3", "", "c3", &["c1"], &[], &["a.md"], 30, None);

        let records = reg.absence_records(&layer, "@repo/x").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].started_at_ms, 30, "the later judgment took the start");
        assert_eq!(
            reg.load_doc_skip(&layer, "wiki").unwrap().len(),
            1,
            "an unrelated legacy-form entry at the same path survives a re-judgment"
        );
        assert!(
            reg.load_doc_skip(&layer, "@repo/x").unwrap().is_empty(),
            "the source's own entry goes"
        );
    }

    #[test]
    fn a_path_restored_twice_without_a_listing_has_its_own_entries_dropped_by_the_second_judgment() {
        let (reg, layer) = registry_with_layer("alice");
        let skip = |key: &str, path: &str, form: Option<&str>| DocSkipRecord {
            key: key.to_string(),
            relative_path: path.to_string(),
            entry: DocSkipEntry {
                hash: "h".to_string(),
                form: form.map(str::to_string),
                coordinate_version: Some(1),
            },
        };
        git_listing(&reg, &layer, "c1", "", "c1", &[], &[], &["a.md", "b.md"], 10, None);
        git_listing(&reg, &layer, "c2", "", "c2", &["c1"], &[], &["a.md"], 20, None);

        // The first restore runs without a listing and is sent, so the file earns its entries again. The file is
        // then deleted and judged a second time, which re-dates the record.
        reg.store_doc_skip(
            &layer,
            &[
                skip("@repo/x", "b.md", None),
                skip("wiki", "b.md", Some("@repo/x")),
                skip("legacy", "b.md", None),
                skip("other", "b.md", Some("@repo/other")),
            ],
        )
        .unwrap();
        git_listing(&reg, &layer, "c3", "", "c3", &["c1"], &[], &["a.md"], 30, None);

        assert!(
            reg.load_doc_skip(&layer, "@repo/x").unwrap().is_empty(),
            "the source's own entry went"
        );
        assert!(
            reg.load_doc_skip(&layer, "wiki").unwrap().is_empty(),
            "a page-ID file whose recorded form names the source went"
        );
        assert_eq!(
            reg.load_doc_skip(&layer, "legacy").unwrap().len(),
            1,
            "an unrelated legacy-form entry survives"
        );
        assert_eq!(
            reg.load_doc_skip(&layer, "other").unwrap().len(),
            1,
            "a page-ID file of another source survives"
        );
    }

    #[test]
    fn a_pending_run_cannot_store_more_entries_than_one_listing_may_hold() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "run", "alice", 10).unwrap();
        let rows = |n: usize| {
            (0..n)
                .map(|i| listing_row(&format!("{i}.md"), Some(true)))
                .collect::<Vec<_>>()
        };
        reg.store_listing_page_within(&layer, "run", "alice", 0, &rows(3), 5)
            .unwrap();
        reg.store_listing_page_within(&layer, "run", "alice", 1, &rows(2), 5)
            .unwrap();
        let over = reg
            .store_listing_page_within(&layer, "run", "alice", 2, &rows(1), 5)
            .unwrap_err();
        assert!(over.to_string().contains("more than the 5 entries"), "{over}");
        // A page sent again replaces itself, so it counts once.
        reg.store_listing_page_within(&layer, "run", "alice", 1, &rows(2), 5)
            .unwrap();
    }

    #[test]
    fn listing_history_reports_overlapping_and_same_lineage_entries_and_the_rename_candidates_of_a_new_source() {
        let (reg, layer) = registry_with_layer("alice");
        let main = GitLineage {
            remote: "r".to_string(),
            branch: "main".to_string(),
        };
        let take = |run: &str, source: &str, scope: &str, revision: &str, at: i64| {
            reg.start_pending_run(&layer, run, "alice", at).unwrap();
            reg.store_listing_page(&layer, run, "alice", 0, &[listing_row("a.md", Some(true))])
                .unwrap();
            let mut head = listing_head(run, "alice", source, scope, 1, 1);
            head.revision = Some(revision.to_string());
            reg.complete_listing_with(
                &layer,
                head,
                at + 1,
                &CompletionInputs {
                    git: Some(GitInputs {
                        lineage: main.clone(),
                        ancestors: Vec::new(),
                        closeouts: Vec::new(),
                    }),
                    default_branch: None,
                },
            )
            .unwrap();
        };
        take("a", "@repo/old", "", "c1", 10);
        take("b", "@repo/new", "docs", "c2", 20);
        take("c", "@repo/new", "src", "c3", 30);
        let query = |scope: &str| HistoryQuery {
            source: "@repo/new".to_string(),
            scope: scope.to_string(),
            lineage: main.clone(),
        };
        let answer = reg.listing_history(&layer, &query("docs")).unwrap();
        let revisions: Vec<&str> = answer.retained.iter().map(|r| r.revision.as_str()).collect();
        assert_eq!(revisions, ["c3", "c2"], "the same lineage reports every scope");
        assert!(answer.rename_candidates.is_empty(), "the source has listings already");

        let first = reg
            .listing_history(
                &layer,
                &HistoryQuery {
                    source: "@repo/fresh".to_string(),
                    scope: String::new(),
                    lineage: main.clone(),
                },
            )
            .unwrap();
        let candidates: Vec<(&str, &str)> = first
            .rename_candidates
            .iter()
            .map(|c| (c.source.as_str(), c.revision.as_str()))
            .collect();
        assert_eq!(candidates, [("@repo/new", "c3"), ("@repo/old", "c1")]);
    }

    #[test]
    fn a_listing_is_refused_for_another_principal_a_missing_run_and_missing_pages() {
        let (reg, layer) = registry_with_layer("alice");
        // No run was started.
        assert!(
            reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", None)])
                .is_err()
        );
        reg.start_pending_run(&layer, "run-1", "alice", 1).unwrap();
        assert!(reg.start_pending_run(&layer, "run-1", "mallory", 2).is_err());
        assert!(
            reg.store_listing_page(&layer, "run-1", "mallory", 0, &[listing_row("a.md", None)])
                .is_err()
        );
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", None)])
            .unwrap();
        assert!(
            reg.complete_listing(&layer, listing_head("run-1", "mallory", "@repo/x", "", 1, 1), 3)
                .is_err()
        );
        // A page is missing, and the entry count is wrong.
        assert!(
            reg.complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "", 2, 1), 3)
                .is_err()
        );
        assert!(
            reg.complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "", 1, 5), 3)
                .is_err()
        );
        assert!(reg.list_listing_heads(&layer).unwrap().is_empty());
    }

    #[test]
    fn a_pending_run_is_dropped_after_seven_days_with_its_pages() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "old", "alice", 1_000).unwrap();
        reg.store_listing_page(&layer, "old", "alice", 0, &[listing_row("a.md", None)])
            .unwrap();
        reg.start_pending_run(&layer, "young", "alice", PENDING_RUN_TTL_MS)
            .unwrap();

        // Exactly at the limit nothing is dropped. One millisecond past it, the oldest goes.
        reg.start_pending_run(&layer, "third", "alice", 1_000 + PENDING_RUN_TTL_MS)
            .unwrap();
        assert!(reg.pending_run(&layer, "old").unwrap().is_some());
        reg.start_pending_run(&layer, "fourth", "alice", 1_001 + PENDING_RUN_TTL_MS)
            .unwrap();
        assert!(reg.pending_run(&layer, "old").unwrap().is_none());
        assert!(reg.pending_run(&layer, "young").unwrap().is_some());
        assert!(reg.load_listing_entries(&layer, "old").unwrap().is_empty());
    }

    #[test]
    fn a_late_run_start_for_a_finished_run_arms_nothing_and_the_sweep_spares_its_pages() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "run-1", "alice", 1_000).unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", None)])
            .unwrap();
        reg.complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "", 1, 1), 2_000)
            .unwrap();

        // A duplicate start arrives after the stamp. It answers with the run's own start and records nothing.
        let again = reg.start_pending_run(&layer, "run-1", "alice", 3_000).unwrap();
        assert_eq!(again.started_at_ms, 1_000);
        assert!(reg.pending_run(&layer, "run-1").unwrap().is_none());

        // Long after, another run's start sweeps. The finished listing is whole.
        reg.start_pending_run(&layer, "run-2", "alice", 3_000 + PENDING_RUN_TTL_MS)
            .unwrap();
        assert_eq!(reg.load_listing_entries(&layer, "run-1").unwrap().len(), 1);
    }

    #[test]
    fn the_sweep_never_deletes_the_pages_of_a_run_that_has_a_head() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "run-1", "alice", 1_000).unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", None)])
            .unwrap();
        reg.complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "", 1, 1), 2_000)
            .unwrap();
        // A stale pending record for the finished run, as an older build could have left.
        let mut params = std::collections::HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer.as_str().into()));
        reg.db
            .session()
            .execute_with_params(
                "INSERT (:_PendingRun {layer_id: $p0, run_uuid: 'run-1', principal: 'alice', started_ms: 1})",
                params,
            )
            .unwrap();
        reg.start_pending_run(&layer, "run-2", "alice", 1 + PENDING_RUN_TTL_MS + 10)
            .unwrap();
        assert!(
            reg.pending_run(&layer, "run-1").unwrap().is_none(),
            "the stale record goes"
        );
        assert_eq!(reg.load_listing_entries(&layer, "run-1").unwrap().len(), 1);
    }

    #[test]
    fn a_finished_listing_with_a_missing_page_reads_as_an_error_not_an_empty_list() {
        let (reg, layer) = registry_with_layer("alice");
        reg.start_pending_run(&layer, "run-1", "alice", 1).unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 0, &[listing_row("a.md", None)])
            .unwrap();
        reg.store_listing_page(&layer, "run-1", "alice", 1, &[listing_row("b.md", None)])
            .unwrap();
        reg.complete_listing(&layer, listing_head("run-1", "alice", "@repo/x", "", 2, 2), 2)
            .unwrap();
        assert_eq!(reg.load_listing_entries(&layer, "run-1").unwrap().len(), 2);
        // A run that never finished reads as nothing.
        assert!(reg.load_listing_entries(&layer, "no-such-run").unwrap().is_empty());

        let mut params = std::collections::HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer.as_str().into()));
        reg.db
            .session()
            .execute_with_params(
                "MATCH (n:_ListingPage WHERE n.layer_id = $p0 AND n.page = 1) DELETE n",
                params,
            )
            .unwrap();
        let error = reg.load_listing_entries(&layer, "run-1").unwrap_err().to_string();
        assert!(error.contains("not whole") || error.contains("pages"), "{error}");
    }

    #[test]
    fn pending_runs_are_capped_per_layer_and_the_oldest_makes_room() {
        let (reg, layer) = registry_with_layer("alice");
        for n in 0..listing::MAX_PENDING_RUNS {
            reg.start_pending_run(&layer, &format!("run-{n}"), "alice", 10 + n as i64)
                .unwrap();
        }
        assert_eq!(reg.list_pending_runs(&layer).unwrap().len(), listing::MAX_PENDING_RUNS);
        reg.start_pending_run(&layer, "newest", "alice", 10_000).unwrap();
        let pending = reg.list_pending_runs(&layer).unwrap();
        assert_eq!(pending.len(), listing::MAX_PENDING_RUNS);
        assert!(pending.iter().any(|run| run.run_uuid == "newest"));
        assert!(
            !pending.iter().any(|run| run.run_uuid == "run-0"),
            "the oldest made room"
        );
    }

    #[test]
    fn one_start_sweeps_a_bounded_number_of_expired_runs() {
        let (reg, layer) = registry_with_layer("alice");
        for n in 0..70 {
            reg.start_pending_run(&layer, &format!("old-{n}"), "alice", 10 + n)
                .unwrap();
        }
        reg.start_pending_run(&layer, "fresh", "alice", 100 + PENDING_RUN_TTL_MS)
            .unwrap();
        // 64 of the 70 expired records went, and the other 6 wait for the next start.
        assert_eq!(reg.list_pending_runs(&layer).unwrap().len(), 70 - 64 + 1);
        reg.start_pending_run(&layer, "fresh-2", "alice", 100 + PENDING_RUN_TTL_MS)
            .unwrap();
        assert_eq!(reg.list_pending_runs(&layer).unwrap().len(), 2);
    }

    #[test]
    fn deleting_a_layer_deletes_its_listing_state_and_the_labels_are_all_listed() {
        let (reg, alice) = registry_with_layer("alice");
        let bob = layer_id("bob");
        reg.register_layer(&bob, "bob", &tier("user"), None, &sel(&[("user", "bob")]))
            .unwrap();
        for layer in [&alice, &bob] {
            reg.start_pending_run(layer, "pending", "p", 1).unwrap();
            reg.start_pending_run(layer, "done", "p", 1).unwrap();
            reg.store_listing_page(layer, "done", "p", 0, &[listing_row("a.md", None)])
                .unwrap();
            reg.complete_listing(layer, listing_head("done", "p", "@repo/x", "", 1, 1), 2)
                .unwrap();
            reg.start_pending_run(layer, "mid", "p", 1).unwrap();
            reg.store_listing_page(layer, "mid", "p", 0, &[listing_row("b.md", None)])
                .unwrap();
        }
        assert!(reg.holds_listing_state(&alice).unwrap());

        reg.delete_layer_registration(&alice).unwrap();

        assert!(!reg.holds_listing_state(&alice).unwrap());
        assert!(reg.holds_listing_state(&bob).unwrap(), "other layers keep theirs");
        for label in listing::LISTING_LABELS {
            assert!(
                INGEST_STATE_LABELS.contains(&label),
                "{label} is not deleted with a registration"
            );
        }
    }

    #[test]
    fn a_layer_created_again_under_the_same_id_inherits_nothing() {
        let (reg, layer) = registry_with_layer("alice");
        reg.add_ingest_tip(&layer, "r", &sha('a'), &[sha('1')], &[]).unwrap();
        reg.store_doc_skip(&layer, &[skip_record("docs", "a.md", "h", None)])
            .unwrap();

        reg.delete_layer_registration(&layer).unwrap();
        // Same ID, same second: `created_at` cannot tell the two registrations apart.
        reg.register_layer(&layer, "alice", &tier("user"), None, &sel(&[("user", "alice")]))
            .unwrap();

        assert!(reg.list_ingest_tips(&layer, "r").unwrap().is_empty());
        assert!(reg.load_doc_skip(&layer, "docs").unwrap().is_empty());
    }

    #[test]
    fn a_tier_move_keeps_the_catch_up_records() {
        let reg = registry_with_hierarchy(&["project", "user"]);
        let layer = layer_id("docs");
        reg.register_layer(&layer, "docs", &tier("user"), None, &BTreeMap::new())
            .unwrap();
        reg.add_ingest_tip(&layer, "r", &sha('a'), &[], &[]).unwrap();

        reg.update_layer_registration(&layer, &tier("project"), None).unwrap();

        assert_eq!(reg.list_ingest_tips(&layer, "r").unwrap().len(), 1);
    }

    // ── Embedding config tests ──────────────���─────────────────────

    #[test]
    fn load_embedding_config_when_empty_returns_none() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.load_embedding_config().unwrap().is_none());
    }

    #[test]
    fn store_and_load_embedding_config_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };

        reg.store_embedding_config(&config).unwrap();

        let loaded = reg.load_embedding_config().unwrap().unwrap();
        assert_eq!(loaded, config);
    }

    #[test]
    fn store_and_load_embedding_config_roundtrips_digest() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = EmbeddingConfig {
            provider: "ollama".to_string(),
            model: "nomic-embed-text".to_string(),
            dimensions: 768,
            api_key_env: String::new(),
            digest: Some("sha256:0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f".to_string()),
        };

        reg.store_embedding_config(&config).unwrap();

        let loaded = reg.load_embedding_config().unwrap().unwrap();
        assert_eq!(loaded, config);
    }

    #[test]
    fn load_embedding_config_without_digest_property_returns_none_digest() {
        // Registry nodes written before the digest field existed carry no
        // `digest` property at all; they must degrade to None, not error.
        let reg = LayerRegistry::in_memory().unwrap();
        reg.db()
            .session()
            .execute(
                "INSERT (:_EmbeddingConfig {provider: 'openai', model: 'text-embedding-3-small', \
                 dimensions: 1536, api_key_env: 'OPENAI_API_KEY'})",
            )
            .unwrap();

        let loaded = reg.load_embedding_config().unwrap().unwrap();
        assert_eq!(loaded.digest, None);
        assert_eq!(loaded.provider, "openai");
    }

    #[test]
    fn store_embedding_config_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();

        let first = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        reg.store_embedding_config(&first).unwrap();

        let second = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };
        reg.store_embedding_config(&second).unwrap();

        let loaded = reg.load_embedding_config().unwrap().unwrap();
        assert_eq!(loaded, second);
    }

    // ── Embedding config mapping table tests ───────────────────────

    #[test]
    fn store_embedding_config_creates_mapping_entry() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };

        let id = reg.store_embedding_config(&config).unwrap();
        assert_eq!(id, 1);

        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, 1);
        assert_eq!(entries[0].provider, "openai");
        assert_eq!(entries[0].model, "text-embedding-3-small");
        assert_eq!(entries[0].dimensions, 1536);
    }

    #[test]
    fn store_same_config_returns_same_id() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };

        let id1 = reg.store_embedding_config(&config).unwrap();
        let id2 = reg.store_embedding_config(&config).unwrap();
        assert_eq!(id1, 1);
        assert_eq!(id2, 1);

        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn store_different_config_increments_id() {
        let reg = LayerRegistry::in_memory().unwrap();
        let first = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let second = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };

        let id1 = reg.store_embedding_config(&first).unwrap();
        let id2 = reg.store_embedding_config(&second).unwrap();
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
    }

    #[test]
    fn current_embedding_config_id_when_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.current_embedding_config_id().unwrap().is_none());
    }

    #[test]
    fn current_embedding_config_id_matches_stored() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };

        reg.store_embedding_config(&config).unwrap();
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(1));
    }

    #[test]
    fn load_embedding_config_entries_ordered() {
        let reg = LayerRegistry::in_memory().unwrap();
        let first = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let second = EmbeddingConfig {
            provider: "voyage".to_string(),
            model: "voyage-3".to_string(),
            dimensions: 1024,
            api_key_env: "VOYAGE_API_KEY".to_string(),
            digest: None,
        };

        reg.store_embedding_config(&first).unwrap();
        reg.store_embedding_config(&second).unwrap();

        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, 1);
        assert_eq!(entries[0].provider, "openai");
        assert_eq!(entries[1].id, 2);
        assert_eq!(entries[1].provider, "voyage");
    }

    #[test]
    fn same_tuple_different_api_key_returns_same_id() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config_a = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        };
        let config_b = EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "DIFFERENT_KEY_ENV".to_string(),
            digest: None,
        };

        let id1 = reg.store_embedding_config(&config_a).unwrap();
        let id2 = reg.store_embedding_config(&config_b).unwrap();
        assert_eq!(id1, id2);

        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 1);
    }

    // ── Embedding config digest identity tests ─────────────────────

    const DIGEST_A: &str = "sha256:aaaa";
    const DIGEST_B: &str = "sha256:bbbb";

    fn ollama_config(digest: Option<&str>) -> EmbeddingConfig {
        EmbeddingConfig {
            provider: "ollama".to_string(),
            model: "nomic-embed-text".to_string(),
            dimensions: 768,
            api_key_env: String::new(),
            digest: digest.map(str::to_string),
        }
    }

    fn openai_config() -> EmbeddingConfig {
        EmbeddingConfig {
            provider: "openai".to_string(),
            model: "text-embedding-3-small".to_string(),
            dimensions: 1536,
            api_key_env: "OPENAI_API_KEY".to_string(),
            digest: None,
        }
    }

    fn resolve(reg: &LayerRegistry, config: &EmbeddingConfig) -> Option<i64> {
        reg.resolve_embedding_config_entry(
            &config.provider,
            &config.model,
            config.dimensions,
            config.digest.as_deref(),
        )
        .unwrap()
    }

    /// Inserts an entry the way a build without entry digests wrote it: no
    /// `digest` property at all.
    fn insert_legacy_entry(reg: &LayerRegistry, id: i64, config: &EmbeddingConfig) {
        reg.db()
            .session()
            .execute(&format!(
                "INSERT (:_EmbeddingConfigEntry {{id: {id}, provider: '{}', model: '{}', dimensions: {}}})",
                config.provider, config.model, config.dimensions
            ))
            .unwrap();
    }

    /// Inserts a recorded config row directly, bypassing the entry write.
    fn insert_recorded_config(reg: &LayerRegistry, config: &EmbeddingConfig) {
        reg.db()
            .session()
            .execute(&format!(
                "INSERT (:_EmbeddingConfig {{provider: '{}', model: '{}', dimensions: {}, api_key_env: '{}', \
                 digest: '{}'}})",
                config.provider,
                config.model,
                config.dimensions,
                config.api_key_env,
                config.digest.as_deref().unwrap_or_default()
            ))
            .unwrap();
    }

    #[test]
    fn entry_roundtrips_digest() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap();
        reg.store_embedding_config(&openai_config()).unwrap();

        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries[0].digest.as_deref(), Some(DIGEST_A));
        assert_eq!(entries[1].digest, None);
    }

    #[test]
    fn legacy_entry_without_digest_property_resolves_for_remote_provider() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = openai_config();
        insert_legacy_entry(&reg, 1, &config);
        insert_recorded_config(&reg, &config);

        assert_eq!(resolve(&reg, &config), Some(1));
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(1));

        // An identical re-run reuses the id and mints no duplicate.
        assert_eq!(reg.store_embedding_config(&config).unwrap(), 1);
        assert_eq!(reg.store_embedding_config(&config).unwrap(), 1);
        assert_eq!(reg.load_embedding_config_entries().unwrap().len(), 1);
    }

    #[test]
    fn entries_sharing_a_tuple_resolve_by_digest() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id_a = reg.store_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap();
        let id_b = reg.store_embedding_config(&ollama_config(Some(DIGEST_B))).unwrap();
        assert_ne!(id_a, id_b);

        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_A))), Some(id_a));
        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_B))), Some(id_b));
        assert_eq!(resolve(&reg, &ollama_config(Some("sha256:cccc"))), None);
        assert_eq!(resolve(&reg, &ollama_config(None)), None);
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(id_b));

        // Going back to the first digest reuses its id.
        assert_eq!(
            reg.store_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap(),
            id_a
        );
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(id_a));
        assert_eq!(reg.load_embedding_config_entries().unwrap().len(), 2);
    }

    #[test]
    fn digest_change_mints_new_id() {
        let reg = LayerRegistry::in_memory().unwrap();
        let first = reg.store_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap();
        let second = reg.store_embedding_config(&ollama_config(Some(DIGEST_B))).unwrap();
        assert_eq!((first, second), (1, 2));
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(2));

        // An identical re-run mints nothing.
        assert_eq!(reg.store_embedding_config(&ollama_config(Some(DIGEST_B))).unwrap(), 2);
        assert_eq!(reg.load_embedding_config_entries().unwrap().len(), 2);
    }

    #[test]
    fn first_recorded_digest_mints_new_id() {
        let reg = LayerRegistry::in_memory().unwrap();
        let before = reg.store_embedding_config(&ollama_config(None)).unwrap();
        let after = reg.store_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap();
        assert_ne!(before, after);
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(after));

        // The digest-less entry keeps its own identity.
        assert_eq!(resolve(&reg, &ollama_config(None)), Some(before));
        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries[0].digest, None);
        assert_eq!(entries[1].digest.as_deref(), Some(DIGEST_A));
    }

    #[test]
    fn interrupted_write_after_backfill_mislabels_nothing() {
        // A development database: the config gained a digest, but the entry
        // never did.
        let reg = LayerRegistry::in_memory().unwrap();
        let old = ollama_config(Some(DIGEST_A));
        insert_legacy_entry(&reg, 1, &old);
        insert_recorded_config(&reg, &old);

        // Step 1 of a write that moves to a new digest, then a crash.
        reg.backfill_previous_entry_digest().unwrap();

        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(1));
        assert_eq!(resolve(&reg, &old), Some(1));
        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_B))), None);
        assert_eq!(resolve(&reg, &ollama_config(None)), None);
        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].digest.as_deref(), Some(DIGEST_A));

        // Re-running the whole write completes it with a fresh id.
        assert_eq!(reg.store_embedding_config(&ollama_config(Some(DIGEST_B))).unwrap(), 2);
        assert_eq!(resolve(&reg, &old), Some(1));
    }

    #[test]
    fn interrupted_write_after_backfill_of_digestless_config_mislabels_nothing() {
        let reg = LayerRegistry::in_memory().unwrap();
        let old = ollama_config(None);
        insert_legacy_entry(&reg, 1, &old);
        insert_recorded_config(&reg, &old);

        reg.backfill_previous_entry_digest().unwrap();

        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(1));
        assert_eq!(resolve(&reg, &old), Some(1));
        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_A))), None);
    }

    #[test]
    fn interrupted_write_after_mint_leaves_orphan_entry_only() {
        let reg = LayerRegistry::in_memory().unwrap();
        let old = ollama_config(Some(DIGEST_A));
        let new = ollama_config(Some(DIGEST_B));
        let old_id = reg.store_embedding_config(&old).unwrap();

        // Steps 1 and 2 of a write that moves to a new digest, then a crash.
        reg.backfill_previous_entry_digest().unwrap();
        let new_id = reg.store_embedding_config_entry(&new).unwrap();

        assert_ne!(old_id, new_id);
        assert_eq!(reg.load_embedding_config().unwrap().unwrap(), old);
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(old_id));
        assert_eq!(resolve(&reg, &new), Some(new_id));

        // Re-running the write reuses the orphan and swaps the config.
        assert_eq!(reg.store_embedding_config(&new).unwrap(), new_id);
        assert_eq!(reg.current_embedding_config_id().unwrap(), Some(new_id));
        assert_eq!(reg.load_embedding_config_entries().unwrap().len(), 2);
    }

    #[test]
    fn resolver_fallback_fires_for_sole_legacy_entry_with_matching_recorded_config() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = ollama_config(Some(DIGEST_A));
        insert_legacy_entry(&reg, 7, &config);
        insert_recorded_config(&reg, &config);

        assert_eq!(resolve(&reg, &config), Some(7));
    }

    #[test]
    fn legacy_sole_entry_does_not_also_resolve_as_digestless() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = ollama_config(Some(DIGEST_A));
        insert_legacy_entry(&reg, 7, &config);
        insert_recorded_config(&reg, &config);

        assert_eq!(resolve(&reg, &ollama_config(None)), None);
        assert_eq!(resolve(&reg, &config), Some(7));

        // The backfill still finds the previous entry in this state.
        reg.backfill_previous_entry_digest().unwrap();
        let entries = reg.load_embedding_config_entries().unwrap();
        assert_eq!(entries[0].digest.as_deref(), Some(DIGEST_A));
        assert_eq!(resolve(&reg, &ollama_config(None)), None);
        assert_eq!(resolve(&reg, &config), Some(7));
    }

    #[test]
    fn explicit_empty_digest_entry_is_digestless_despite_recorded_digest() {
        let reg = LayerRegistry::in_memory().unwrap();
        let id = reg.store_embedding_config(&ollama_config(None)).unwrap();
        // A recorded digest that appeared without a matching entry.
        reg.swap_embedding_config(&ollama_config(Some(DIGEST_A))).unwrap();

        assert_eq!(resolve(&reg, &ollama_config(None)), Some(id));
        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_A))), None);
    }

    #[test]
    fn resolver_fallback_needs_a_recorded_config() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = ollama_config(Some(DIGEST_A));
        insert_legacy_entry(&reg, 7, &config);

        assert_eq!(resolve(&reg, &config), None);
    }

    #[test]
    fn resolver_fallback_needs_the_recorded_digest_to_match() {
        let reg = LayerRegistry::in_memory().unwrap();
        insert_legacy_entry(&reg, 7, &ollama_config(Some(DIGEST_A)));
        insert_recorded_config(&reg, &ollama_config(Some(DIGEST_A)));

        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_B))), None);
    }

    #[test]
    fn resolver_fallback_needs_the_recorded_tuple_to_match() {
        let reg = LayerRegistry::in_memory().unwrap();
        insert_legacy_entry(&reg, 7, &ollama_config(Some(DIGEST_A)));
        insert_recorded_config(&reg, &openai_config());

        assert_eq!(resolve(&reg, &ollama_config(Some(DIGEST_A))), None);
    }

    #[test]
    fn resolver_fallback_needs_the_entry_to_be_sole_for_the_tuple() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = ollama_config(Some(DIGEST_A));
        insert_legacy_entry(&reg, 7, &config);
        reg.store_embedding_config_entry(&ollama_config(Some(DIGEST_B)))
            .unwrap();
        insert_recorded_config(&reg, &config);

        assert_eq!(resolve(&reg, &config), None);
    }

    // ── Extraction config tests ──────────────────────────────────

    #[test]
    fn load_extraction_config_when_empty_returns_none() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.load_extraction_config().unwrap().is_none());
    }

    #[test]
    fn store_and_load_extraction_config_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let config = ExtractionConfig {
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            api_key_env: "OPENAI_API_KEY".to_string(),
        };

        reg.store_extraction_config(&config).unwrap();

        let loaded = reg.load_extraction_config().unwrap().unwrap();
        assert_eq!(loaded, config);
    }

    #[test]
    fn store_extraction_config_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();

        let first = ExtractionConfig {
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            api_key_env: "OPENAI_API_KEY".to_string(),
        };
        reg.store_extraction_config(&first).unwrap();

        let second = ExtractionConfig {
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            api_key_env: "OPENAI_API_KEY_V2".to_string(),
        };
        reg.store_extraction_config(&second).unwrap();

        let loaded = reg.load_extraction_config().unwrap().unwrap();
        assert_eq!(loaded, second);
    }

    // ── Graph-expansion config tests ──────────────────────────────

    #[test]
    fn load_graph_expansion_config_when_empty_returns_on_default() {
        let reg = LayerRegistry::in_memory().unwrap();
        let cfg = reg.load_graph_expansion_config().unwrap();
        assert_eq!(cfg, GraphExpansionConfig::default());
        assert!(cfg.enabled);
    }

    #[test]
    fn store_and_load_graph_expansion_config_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let cfg = GraphExpansionConfig {
            enabled: true,
            decay: 0.42,
            max_per_anchor: 7,
        };
        reg.store_graph_expansion_config(cfg.clone()).unwrap();
        assert_eq!(reg.load_graph_expansion_config().unwrap(), cfg);
    }

    #[test]
    fn store_graph_expansion_config_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_graph_expansion_config(GraphExpansionConfig {
            enabled: true,
            decay: 0.9,
            max_per_anchor: 2,
        })
        .unwrap();
        reg.store_graph_expansion_config(GraphExpansionConfig {
            enabled: false,
            decay: 0.3,
            max_per_anchor: 5,
        })
        .unwrap();

        let cfg = reg.load_graph_expansion_config().unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.decay, 0.3);
        assert_eq!(cfg.max_per_anchor, 5);
    }

    // ── Secret-scan policy tests ──────────────────────────────────

    #[test]
    fn load_secret_scan_policy_when_empty_returns_reject_default() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Reject);
    }

    #[test]
    fn store_and_load_secret_scan_policy_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        for policy in [
            SecretScanPolicy::Reject,
            SecretScanPolicy::Redact,
            SecretScanPolicy::Flag,
        ] {
            reg.store_secret_scan_policy(policy).unwrap();
            assert_eq!(reg.load_secret_scan_policy().unwrap(), policy);
        }
    }

    #[test]
    fn store_secret_scan_policy_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_secret_scan_policy(SecretScanPolicy::Flag).unwrap();
        reg.store_secret_scan_policy(SecretScanPolicy::Redact).unwrap();

        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Redact);
    }

    #[test]
    fn load_secret_scan_context_chars_defaults_when_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert_eq!(reg.load_secret_scan_context_chars().unwrap(), DEFAULT_CONTEXT_CHARS);
    }

    #[test]
    fn store_and_load_secret_scan_context_chars_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        for chars in [0usize, 1, 20, 64, 1024] {
            reg.store_secret_scan_context_chars(chars).unwrap();
            assert_eq!(reg.load_secret_scan_context_chars().unwrap(), chars);
        }
    }

    #[test]
    fn store_secret_scan_policy_preserves_context_chars() {
        // Regression: a policy update must not silently reset a previously
        // configured context window size to the default.
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_secret_scan_context_chars(64).unwrap();
        reg.store_secret_scan_policy(SecretScanPolicy::Redact).unwrap();
        assert_eq!(reg.load_secret_scan_context_chars().unwrap(), 64);
        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Redact);
    }

    #[test]
    fn store_secret_scan_context_chars_preserves_policy() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_secret_scan_policy(SecretScanPolicy::Flag).unwrap();
        reg.store_secret_scan_context_chars(40).unwrap();
        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Flag);
        assert_eq!(reg.load_secret_scan_context_chars().unwrap(), 40);
    }

    #[test]
    fn load_sync_scan_enabled_defaults_to_false() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.load_sync_scan_enabled().unwrap());
    }

    #[test]
    fn store_and_load_sync_scan_enabled_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_sync_scan_enabled(true).unwrap();
        assert!(reg.load_sync_scan_enabled().unwrap());
        reg.store_sync_scan_enabled(false).unwrap();
        assert!(!reg.load_sync_scan_enabled().unwrap());
    }

    #[test]
    fn store_sync_scan_enabled_preserves_policy_and_context_chars() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_secret_scan_policy(SecretScanPolicy::Flag).unwrap();
        reg.store_secret_scan_context_chars(64).unwrap();
        reg.store_sync_scan_enabled(true).unwrap();
        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Flag);
        assert_eq!(reg.load_secret_scan_context_chars().unwrap(), 64);
        assert!(reg.load_sync_scan_enabled().unwrap());
    }

    #[test]
    fn store_secret_scan_policy_preserves_sync_scan_enabled() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_sync_scan_enabled(true).unwrap();
        reg.store_secret_scan_policy(SecretScanPolicy::Redact).unwrap();
        assert!(reg.load_sync_scan_enabled().unwrap());
        assert_eq!(reg.load_secret_scan_policy().unwrap(), SecretScanPolicy::Redact);
    }

    #[test]
    fn store_secret_scan_context_chars_preserves_sync_scan_enabled() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_sync_scan_enabled(true).unwrap();
        reg.store_secret_scan_context_chars(40).unwrap();
        assert!(reg.load_sync_scan_enabled().unwrap());
        assert_eq!(reg.load_secret_scan_context_chars().unwrap(), 40);
    }

    // ── Allowlist tests ──────────────────────────────────────────

    fn allowlist_record(entry_id: &str, scope: AllowlistScope, expires_at_ms: Option<i64>) -> AllowlistRecord {
        AllowlistRecord {
            entry_id: entry_id.to_owned(),
            rule_id: "aws-access-token".to_owned(),
            pattern: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            pattern_kind: AllowlistPatternKind::Literal,
            scope,
            reason: "documented test fixture".to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms,
        }
    }

    #[test]
    fn allowlist_scope_round_trip() {
        for scope in [
            AllowlistScope::Instance,
            AllowlistScope::Layer(LayerId::new("alice").unwrap()),
            AllowlistScope::CanonicalId("doc-abc123".to_owned()),
        ] {
            let s = scope.to_string();
            let parsed: AllowlistScope = s.parse().unwrap();
            assert_eq!(parsed, scope);
        }
    }

    #[test]
    fn allowlist_scope_invalid_returns_typed_error() {
        let err = "namespace:foo".parse::<AllowlistScope>().unwrap_err();
        match err {
            Error::InvalidAllowlistScope { value } => assert_eq!(value, "namespace:foo"),
            other => panic!("expected InvalidAllowlistScope, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_scope_invalid_layer_id_returns_typed_error() {
        // Empty layer id after the prefix is not a valid LayerId.
        let err = "layer:".parse::<AllowlistScope>().unwrap_err();
        assert!(matches!(err, Error::InvalidAllowlistScope { .. }));
    }

    #[test]
    fn allowlist_add_list_remove_round_trip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let record = allowlist_record("entry-1", AllowlistScope::Instance, None);

        reg.add_allowlist_entry(&record).unwrap();

        let listed = reg.list_allowlist_entries().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], record);

        let removed = reg.remove_allowlist_entry("entry-1").unwrap();
        assert!(removed);
        assert!(reg.list_allowlist_entries().unwrap().is_empty());

        // Removing a non-existent entry returns false rather than erroring.
        assert!(!reg.remove_allowlist_entry("entry-1").unwrap());
    }

    #[test]
    fn allowlist_add_persists_layer_and_canonical_scopes() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer_scope = AllowlistScope::Layer(LayerId::new("alice").unwrap());
        let canonical_scope = AllowlistScope::CanonicalId("doc-abc".to_owned());

        reg.add_allowlist_entry(&allowlist_record("e1", layer_scope.clone(), None))
            .unwrap();
        reg.add_allowlist_entry(&allowlist_record("e2", canonical_scope.clone(), None))
            .unwrap();

        let listed = reg.list_allowlist_entries().unwrap();
        assert_eq!(listed.len(), 2);
        let scopes: Vec<&AllowlistScope> = listed.iter().map(|r| &r.scope).collect();
        assert!(scopes.contains(&&layer_scope));
        assert!(scopes.contains(&&canonical_scope));
    }

    #[test]
    fn load_active_allowlist_filters_expired() {
        let reg = LayerRegistry::in_memory().unwrap();
        let now = 1_700_000_000_000_i64;

        reg.add_allowlist_entry(&allowlist_record("permanent", AllowlistScope::Instance, None))
            .unwrap();
        reg.add_allowlist_entry(&allowlist_record(
            "expired",
            AllowlistScope::Instance,
            Some(now - 1_000),
        ))
        .unwrap();
        reg.add_allowlist_entry(&allowlist_record("future", AllowlistScope::Instance, Some(now + 1_000)))
            .unwrap();

        let active = reg.load_active_allowlist(now).unwrap();
        let ids: Vec<&str> = active.iter().map(|r| r.entry_id.as_str()).collect();
        assert!(ids.contains(&"permanent"));
        assert!(ids.contains(&"future"));
        assert!(!ids.contains(&"expired"));
    }

    #[test]
    fn allowlist_add_rejects_malformed_regex_pattern() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mut record = allowlist_record("bad-regex", AllowlistScope::Instance, None);
        record.pattern_kind = AllowlistPatternKind::Regex;
        record.pattern = "(unclosed".to_owned();

        let err = reg.add_allowlist_entry(&record).unwrap_err();
        assert!(matches!(err, Error::AllowlistPatternCompile { .. }));
        assert!(reg.list_allowlist_entries().unwrap().is_empty());
    }

    #[test]
    fn allowlist_record_round_trips_pattern_kind() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mut record = allowlist_record("regex-entry", AllowlistScope::Instance, None);
        record.pattern_kind = AllowlistPatternKind::Regex;
        record.pattern = r"^AKIA[A-Z0-9]+EXAMPLE$".to_owned();

        reg.add_allowlist_entry(&record).unwrap();
        let listed = reg.list_allowlist_entries().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].pattern_kind, AllowlistPatternKind::Regex);
        assert_eq!(listed[0].pattern, r"^AKIA[A-Z0-9]+EXAMPLE$");
    }

    #[test]
    fn allowlist_scope_applies_helper() {
        let layer = LayerId::new("alice").unwrap();
        let other = LayerId::new("bob").unwrap();

        // Instance scope applies regardless of context.
        assert!(allowlist_scope_applies(&AllowlistScope::Instance, None, None));
        assert!(allowlist_scope_applies(&AllowlistScope::Instance, Some(&layer), None));

        // Layer scope only applies when layer matches.
        assert!(allowlist_scope_applies(
            &AllowlistScope::Layer(layer.clone()),
            Some(&layer),
            None
        ));
        assert!(!allowlist_scope_applies(
            &AllowlistScope::Layer(layer.clone()),
            Some(&other),
            None
        ));
        assert!(!allowlist_scope_applies(
            &AllowlistScope::Layer(layer.clone()),
            None,
            None
        ));

        // Canonical_id scope only applies when canonical_id matches.
        let scope = AllowlistScope::CanonicalId("doc-abc".to_owned());
        assert!(allowlist_scope_applies(&scope, None, Some("doc-abc")));
        assert!(!allowlist_scope_applies(&scope, None, Some("doc-xyz")));
        assert!(!allowlist_scope_applies(&scope, None, None));
    }

    #[test]
    fn compile_in_scope_allowlist_compiles_regex_once() {
        let records = vec![allowlist_record("e1", AllowlistScope::Instance, None), {
            let mut r = allowlist_record("e2", AllowlistScope::Instance, None);
            r.pattern_kind = AllowlistPatternKind::Regex;
            r.pattern = r"^sk-[a-z0-9]+$".to_owned();
            r
        }];
        let allowlist = compile_in_scope_allowlist(&records).unwrap();
        assert_eq!(allowlist.len(), 2);
    }

    // ── Token operations tests ────────────────────────────────────

    #[test]
    fn store_and_lookup_token() {
        let reg = LayerRegistry::in_memory().unwrap();
        let hash = crate::hash_token("my-secret-token");

        reg.store_token(&hash, "test-label", "alice@corp.com", Default::default())
            .unwrap();

        let record = reg.lookup_token_by_hash(&hash).unwrap().unwrap();
        assert_eq!(record.token_hash, hash);
        assert_eq!(record.label, "test-label");
        assert_eq!(record.identity, "alice@corp.com");
        assert_eq!(record.principal_type, crate::auth::PrincipalType::Interactive);
        assert!(!record.revoked);
        assert!(record.created_at > 0);
    }

    #[test]
    fn lookup_token_not_found() {
        let reg = LayerRegistry::in_memory().unwrap();
        let result = reg.lookup_token_by_hash("nonexistent-hash").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn list_tokens_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.list_tokens().unwrap().is_empty());
    }

    #[test]
    fn list_tokens_returns_all() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_token("hash-aaa", "first", "alice", Default::default())
            .unwrap();
        reg.store_token("hash-bbb", "second", "bob", Default::default())
            .unwrap();

        let tokens = reg.list_tokens().unwrap();
        assert_eq!(tokens.len(), 2);
    }

    #[test]
    fn has_active_tokens_empty() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.has_active_tokens().unwrap());
    }

    #[test]
    fn has_active_tokens_with_token() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_token("hash-aaa", "test", "alice", Default::default())
            .unwrap();
        assert!(reg.has_active_tokens().unwrap());
    }

    #[test]
    fn revoke_token_by_prefix() {
        let reg = LayerRegistry::in_memory().unwrap();
        let hash = crate::hash_token("my-secret-token");
        reg.store_token(&hash, "test-label", "alice", Default::default())
            .unwrap();

        let prefix = &hash[..8];
        assert!(reg.revoke_token(prefix).unwrap());

        // Revoked token should not be returned by lookup.
        assert!(reg.lookup_token_by_hash(&hash).unwrap().is_none());

        // But should still appear in list as revoked.
        let tokens = reg.list_tokens().unwrap();
        assert_eq!(tokens.len(), 1);
        assert!(tokens[0].revoked);
    }

    #[test]
    fn revoke_nonexistent_token() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.revoke_token("nonexistent").unwrap());
    }

    #[test]
    fn has_active_tokens_false_after_revoke() {
        let reg = LayerRegistry::in_memory().unwrap();
        let hash = "full-hash-value-here";
        reg.store_token(hash, "test", "alice", Default::default()).unwrap();
        assert!(reg.has_active_tokens().unwrap());

        reg.revoke_token(hash).unwrap();
        assert!(!reg.has_active_tokens().unwrap());
    }

    #[test]
    fn store_and_lookup_service_token() {
        let reg = LayerRegistry::in_memory().unwrap();
        let hash = crate::hash_token("service-token");

        reg.store_token(&hash, "sync-bot", "sync@ci", crate::auth::PrincipalType::Service)
            .unwrap();

        let record = reg.lookup_token_by_hash(&hash).unwrap().unwrap();
        assert_eq!(record.principal_type, crate::auth::PrincipalType::Service);
        assert_eq!(record.identity, "sync@ci");
    }

    // ── Identity mapping tests ────────────────────────────────────

    #[test]
    fn store_and_load_identity_mapping() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_identity_mapping("alice@corp.com", "user", "alice").unwrap();

        let mappings = reg.load_identity_mappings("alice@corp.com").unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings["user"], "alice");
    }

    #[test]
    fn identity_mapping_upsert_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_identity_mapping("alice@corp.com", "user", "alice").unwrap();
        reg.store_identity_mapping("alice@corp.com", "user", "alice-v2")
            .unwrap();

        let mappings = reg.load_identity_mappings("alice@corp.com").unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings["user"], "alice-v2");
    }

    #[test]
    fn identity_mapping_multiple_selectors() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_identity_mapping("alice@corp.com", "user", "alice").unwrap();
        reg.store_identity_mapping("alice@corp.com", "team", "platform")
            .unwrap();

        let mappings = reg.load_identity_mappings("alice@corp.com").unwrap();
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings["user"], "alice");
        assert_eq!(mappings["team"], "platform");
    }

    #[test]
    fn load_identity_mappings_empty_for_unknown() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mappings = reg.load_identity_mappings("nobody@corp.com").unwrap();
        assert!(mappings.is_empty());
    }

    #[test]
    fn list_all_identity_mappings_returns_all() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_identity_mapping("alice@corp.com", "user", "alice").unwrap();
        reg.store_identity_mapping("bob@corp.com", "user", "bob").unwrap();

        let all = reg.list_all_identity_mappings().unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn delete_identity_mapping_removes_entry() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_identity_mapping("alice@corp.com", "user", "alice").unwrap();
        assert!(reg.delete_identity_mapping("alice@corp.com", "user").unwrap());

        let mappings = reg.load_identity_mappings("alice@corp.com").unwrap();
        assert!(mappings.is_empty());
    }

    #[test]
    fn delete_identity_mapping_returns_false_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.delete_identity_mapping("nobody@corp.com", "user").unwrap());
    }

    // ── Attribute mapping tests ───────────────────────────────────

    #[test]
    fn store_and_load_attribute_mapping() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_attribute_mapping("groups", "team").unwrap();

        let mappings = reg.load_attribute_mappings().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings["groups"], "team");
    }

    #[test]
    fn attribute_mapping_upsert_replaces_existing() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_attribute_mapping("groups", "team").unwrap();
        reg.store_attribute_mapping("groups", "department").unwrap();

        let mappings = reg.load_attribute_mappings().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings["groups"], "department");
    }

    #[test]
    fn list_attribute_mappings_returns_all() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_attribute_mapping("groups", "team").unwrap();
        reg.store_attribute_mapping("org", "organization").unwrap();

        let all = reg.list_attribute_mappings().unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn delete_attribute_mapping_removes_entry() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_attribute_mapping("groups", "team").unwrap();
        assert!(reg.delete_attribute_mapping("groups").unwrap());

        let mappings = reg.load_attribute_mappings().unwrap();
        assert!(mappings.is_empty());
    }

    #[test]
    fn delete_attribute_mapping_returns_false_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.delete_attribute_mapping("nonexistent").unwrap());
    }

    // ── Tier policy tests ────────────────────────────────────────────

    fn make_tier_policy(name: &str) -> TierPolicy {
        TierPolicy {
            tier_name: TierName::new(name).unwrap(),
            activate_scope: ActivateScope::Mapped,
            read_scope: ReadScope::Ancestors,
            write_scope: WriteScope::Own,
        }
    }

    #[test]
    fn store_and_load_tier_policy_round_trip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let policy = TierPolicy {
            tier_name: TierName::new("contributor").unwrap(),
            activate_scope: ActivateScope::All,
            read_scope: ReadScope::All,
            write_scope: WriteScope::ServiceOnly,
        };

        reg.store_tier_policy(&policy).unwrap();
        let loaded = reg
            .load_tier_policy(&TierName::new("contributor").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(loaded, policy);
    }

    #[test]
    fn store_tier_policy_upsert_replaces() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mut policy = make_tier_policy("org");

        reg.store_tier_policy(&policy).unwrap();
        policy.write_scope = WriteScope::Explicit;
        reg.store_tier_policy(&policy).unwrap();

        let loaded = reg.load_tier_policy(&TierName::new("org").unwrap()).unwrap().unwrap();
        assert_eq!(loaded.write_scope, WriteScope::Explicit);
    }

    #[test]
    fn load_tier_policy_returns_none_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        let result = reg.load_tier_policy(&TierName::new("nonexistent").unwrap()).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn load_all_tier_policies_returns_multiple() {
        let reg = LayerRegistry::in_memory().unwrap();

        reg.store_tier_policy(&make_tier_policy("org")).unwrap();
        reg.store_tier_policy(&make_tier_policy("contributor")).unwrap();

        let all = reg.load_all_tier_policies().unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn delete_tier_policy_removes_and_returns_true() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_tier_policy(&make_tier_policy("org")).unwrap();

        assert!(reg.delete_tier_policy(&TierName::new("org").unwrap()).unwrap());
        assert!(reg.load_tier_policy(&TierName::new("org").unwrap()).unwrap().is_none());
    }

    #[test]
    fn delete_tier_policy_returns_false_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(!reg.delete_tier_policy(&TierName::new("nonexistent").unwrap()).unwrap());
    }

    // ── Layer write grants ───────────────────────────────────────

    #[test]
    fn store_and_load_layer_grant_roundtrip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        let grant = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();

        assert!(!grant.grant_id.is_empty());
        assert_eq!(grant.layer_id, layer);
        assert_eq!(grant.capability, GrantCapability::Write);
        assert_eq!(grant.grantee_kind, GranteeKind::Identity);
        assert_eq!(grant.grantee_value, "alice@corp.com");
        assert_eq!(grant.created_by, "admin@corp.com");

        let loaded = reg.load_layer_grants(&layer).unwrap();
        assert_eq!(loaded, vec![grant]);
    }

    #[test]
    fn store_layer_grant_is_idempotent_on_tuple() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        let first = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
                "admin@corp.com",
            )
            .unwrap();
        let second = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
                "other@corp.com",
            )
            .unwrap();

        // Same tuple returns the original grant unchanged, including its id.
        assert_eq!(first, second);
        assert_eq!(reg.load_layer_grants(&layer).unwrap().len(), 1);
    }

    #[test]
    fn store_layer_grant_distinguishes_tuples() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        let by_identity = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        let by_group = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
                "admin@corp.com",
            )
            .unwrap();
        let other_group = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "security",
                "admin@corp.com",
            )
            .unwrap();

        assert_ne!(by_identity.grant_id, by_group.grant_id);
        assert_ne!(by_group.grant_id, other_group.grant_id);
        assert_eq!(reg.load_layer_grants(&layer).unwrap().len(), 3);
    }

    #[test]
    fn store_layer_grant_distinguishes_capabilities() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        // The same grantee may hold a write grant and a certify grant on one
        // layer independently.
        let write = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        let certify = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Certify,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();

        assert_ne!(write.grant_id, certify.grant_id);
        assert_eq!(certify.capability, GrantCapability::Certify);
        assert_eq!(reg.load_layer_grants(&layer).unwrap().len(), 2);

        // Revoking one capability leaves the other intact.
        reg.delete_layer_grant(
            &layer,
            GrantCapability::Certify,
            GranteeKind::Identity,
            "identity",
            "alice@corp.com",
        )
        .unwrap();
        let remaining = reg.load_layer_grants(&layer).unwrap();
        assert_eq!(remaining, vec![write]);
    }

    #[test]
    fn load_layer_grants_scopes_to_one_layer() {
        let reg = LayerRegistry::in_memory().unwrap();
        let infra = LayerId::new("infra-policy").unwrap();
        let security = LayerId::new("security-policy").unwrap();

        reg.store_layer_grant(
            &infra,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "infra",
            "admin@corp.com",
        )
        .unwrap();
        reg.store_layer_grant(
            &security,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "security",
            "admin@corp.com",
        )
        .unwrap();

        let infra_grants = reg.load_layer_grants(&infra).unwrap();
        assert_eq!(infra_grants.len(), 1);
        assert_eq!(infra_grants[0].grantee_value, "infra");
    }

    #[test]
    fn delete_layer_grant_removes_and_returns_grant() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        let stored = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
                "admin@corp.com",
            )
            .unwrap();

        let removed = reg
            .delete_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
            )
            .unwrap();

        assert_eq!(removed, Some(stored));
        assert!(reg.load_layer_grants(&layer).unwrap().is_empty());
    }

    #[test]
    fn delete_layer_grant_returns_none_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        let removed = reg
            .delete_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Attribute,
                "groups",
                "infra",
            )
            .unwrap();

        assert_eq!(removed, None);
    }

    #[test]
    fn delete_layer_grant_leaves_other_tuples() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();

        reg.store_layer_grant(
            &layer,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "infra",
            "admin@corp.com",
        )
        .unwrap();
        let keep = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();

        reg.delete_layer_grant(
            &layer,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "infra",
        )
        .unwrap();

        assert_eq!(reg.load_layer_grants(&layer).unwrap(), vec![keep]);
    }

    #[test]
    fn delete_layer_grants_removes_all_for_layer() {
        let reg = LayerRegistry::in_memory().unwrap();
        let infra = LayerId::new("infra-policy").unwrap();
        let security = LayerId::new("security-policy").unwrap();

        reg.store_layer_grant(
            &infra,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "infra",
            "admin@corp.com",
        )
        .unwrap();
        reg.store_layer_grant(
            &infra,
            GrantCapability::Write,
            GranteeKind::Identity,
            "identity",
            "alice@corp.com",
            "admin@corp.com",
        )
        .unwrap();
        reg.store_layer_grant(
            &security,
            GrantCapability::Write,
            GranteeKind::Attribute,
            "groups",
            "security",
            "admin@corp.com",
        )
        .unwrap();

        let removed = reg.delete_layer_grants(&infra).unwrap();

        assert_eq!(removed, 2);
        assert!(reg.load_layer_grants(&infra).unwrap().is_empty());
        // A different layer's grants are untouched.
        assert_eq!(reg.load_layer_grants(&security).unwrap().len(), 1);
    }

    #[test]
    fn delete_layer_grants_returns_zero_when_none() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();
        assert_eq!(reg.delete_layer_grants(&layer).unwrap(), 0);
    }

    /// Writes a grant row by hand, as a newer build with another capability would.
    fn insert_foreign_grant_row(reg: &LayerRegistry, layer: &LayerId, capability: &str) {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String("foreign-grant".into()));
        params.insert("p1".to_owned(), Value::String(layer.as_str().into()));
        params.insert("p2".to_owned(), Value::String("identity".into()));
        params.insert("p3".to_owned(), Value::String("identity".into()));
        params.insert("p4".to_owned(), Value::String("alice@corp.com".into()));
        params.insert("p5".to_owned(), Value::Int64(1));
        params.insert("p6".to_owned(), Value::String("admin@corp.com".into()));
        params.insert("p7".to_owned(), Value::String(capability.into()));
        reg.db
            .session()
            .execute_with_params(
                "INSERT (:_LayerGrantEntry {\
                    grant_id: $p0, layer_id: $p1, grantee_kind: $p2, \
                    grantee_key: $p3, grantee_value: $p4, created_at: $p5, created_by: $p6, \
                    capability: $p7\
                 })",
                params,
            )
            .unwrap();
    }

    #[test]
    fn unknown_capability_row_is_skipped_not_fatal() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();
        let known = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        insert_foreign_grant_row(&reg, &layer, "page_publish_from_the_future");

        // The unknown row is never authority, and the known grant still loads.
        assert_eq!(reg.load_layer_grants(&layer).unwrap(), vec![known.clone()]);

        // The same grantee tuple under a known capability resolves despite the foreign row.
        let found = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        assert_eq!(found, known);

        // Another capability for that grantee is not satisfied by the foreign row.
        let certify = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Certify,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        assert_eq!(certify.capability, GrantCapability::Certify);
        assert!(
            reg.delete_layer_grant(
                &layer,
                GrantCapability::Certify,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn delete_layer_grants_removes_and_counts_an_unknown_capability_row() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("infra-policy").unwrap();
        insert_foreign_grant_row(&reg, &layer, "page_publish_from_the_future");

        assert!(reg.load_layer_grants(&layer).unwrap().is_empty());
        assert_eq!(reg.delete_layer_grants(&layer).unwrap(), 1);
        assert_eq!(reg.delete_layer_grants(&layer).unwrap(), 0);
    }

    #[test]
    fn grant_capability_parses_and_displays() {
        assert_eq!("write".parse::<GrantCapability>().unwrap(), GrantCapability::Write);
        assert_eq!("certify".parse::<GrantCapability>().unwrap(), GrantCapability::Certify);
        assert_eq!(GrantCapability::Write.to_string(), "write");
        assert_eq!(GrantCapability::Certify.to_string(), "certify");
        assert_eq!(
            "page_publish".parse::<GrantCapability>().unwrap(),
            GrantCapability::PagePublish
        );
        assert_eq!(GrantCapability::PagePublish.to_string(), "page_publish");
        assert!("owner".parse::<GrantCapability>().is_err());
        assert!("page-publish".parse::<GrantCapability>().is_err());
    }

    #[test]
    fn a_page_publish_grant_is_stored_loaded_and_revoked_apart_from_write() {
        let reg = LayerRegistry::in_memory().unwrap();
        let layer = LayerId::new("wiki").unwrap();
        let publish = reg
            .store_layer_grant(
                &layer,
                GrantCapability::PagePublish,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        assert_eq!(publish.capability, GrantCapability::PagePublish);
        assert_eq!(reg.load_layer_grants(&layer).unwrap(), vec![publish.clone()]);

        // The same grantee holds a Write grant as a separate row.
        let write = reg
            .store_layer_grant(
                &layer,
                GrantCapability::Write,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
                "admin@corp.com",
            )
            .unwrap();
        assert_ne!(write.grant_id, publish.grant_id);

        assert!(
            reg.delete_layer_grant(
                &layer,
                GrantCapability::PagePublish,
                GranteeKind::Identity,
                "identity",
                "alice@corp.com",
            )
            .unwrap()
            .is_some()
        );
        assert_eq!(reg.load_layer_grants(&layer).unwrap(), vec![write]);
    }

    // ── OIDC issuer trust config ─────────────────────────────────

    fn make_oidc_record(issuer: &str) -> OidcIssuerRecord {
        OidcIssuerRecord {
            issuer: issuer.to_string(),
            key_source_kind: "discovery".to_string(),
            key_source_url: format!("{issuer}/.well-known/openid-configuration"),
            audiences: vec!["elastane".to_string()],
            audience_required: true,
            algorithms: vec!["RS256".to_string()],
            leeway_secs: 60,
            identity_claim: "email".to_string(),
            principal_type_rules: vec![OidcPrincipalTypeRuleRecord {
                claim: "roles".to_string(),
                value: "elastane-admin".to_string(),
                principal_type: "admin".to_string(),
            }],
            attribute_claims: vec![
                OidcAttributeClaimRecord {
                    claim: "groups".to_string(),
                    delimiter: None,
                },
                OidcAttributeClaimRecord {
                    claim: "scope".to_string(),
                    delimiter: Some(" ".to_string()),
                },
            ],
            max_token_lifetime_secs: Some(3600),
            validation_mode: "local_jwt".to_string(),
            introspection_endpoint: String::new(),
            introspection_client_id: None,
            introspection_client_secret_env: None,
            introspection_cache_max_secs: None,
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        }
    }

    fn make_oidc_introspection_record(issuer: &str) -> OidcIssuerRecord {
        OidcIssuerRecord {
            issuer: issuer.to_string(),
            key_source_kind: String::new(),
            key_source_url: String::new(),
            audiences: vec!["elastane".to_string()],
            audience_required: true,
            algorithms: Vec::new(),
            leeway_secs: 60,
            identity_claim: "email".to_string(),
            principal_type_rules: Vec::new(),
            attribute_claims: vec![OidcAttributeClaimRecord {
                claim: "scope".to_string(),
                delimiter: Some(" ".to_string()),
            }],
            max_token_lifetime_secs: None,
            validation_mode: "introspection".to_string(),
            introspection_endpoint: format!("{issuer}/oauth2/introspect"),
            introspection_client_id: Some("elastane-rs".to_string()),
            introspection_client_secret_env: Some("ELASTANE_INTROSPECT_SECRET".to_string()),
            introspection_cache_max_secs: Some(30),
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        }
    }

    #[test]
    fn store_and_load_oidc_issuer_round_trip() {
        let reg = LayerRegistry::in_memory().unwrap();
        let record = make_oidc_record("https://idp.example.com");
        reg.store_oidc_issuer(&record).unwrap();

        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert_eq!(loaded, record);
    }

    #[test]
    fn store_oidc_issuer_upsert_replaces() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_oidc_issuer(&make_oidc_record("https://idp.example.com"))
            .unwrap();

        let mut updated = make_oidc_record("https://idp.example.com");
        updated.leeway_secs = 5;
        updated.audiences = vec!["elastane".to_string(), "elastane-admin".to_string()];
        reg.store_oidc_issuer(&updated).unwrap();

        let all = reg.list_oidc_issuers().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].leeway_secs, 5);
        assert_eq!(
            all[0].audiences,
            vec!["elastane".to_string(), "elastane-admin".to_string()]
        );
    }

    #[test]
    fn load_oidc_issuer_returns_none_when_missing() {
        let reg = LayerRegistry::in_memory().unwrap();
        assert!(reg.load_oidc_issuer("https://unknown.example.com").unwrap().is_none());
    }

    #[test]
    fn list_oidc_issuers_returns_all_sorted() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_oidc_issuer(&make_oidc_record("https://b.example.com"))
            .unwrap();
        reg.store_oidc_issuer(&make_oidc_record("https://a.example.com"))
            .unwrap();

        let all = reg.list_oidc_issuers().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].issuer, "https://a.example.com");
        assert_eq!(all[1].issuer, "https://b.example.com");
    }

    #[test]
    fn delete_oidc_issuer_removes_and_reports() {
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_oidc_issuer(&make_oidc_record("https://idp.example.com"))
            .unwrap();

        assert!(reg.delete_oidc_issuer("https://idp.example.com").unwrap());
        assert!(reg.load_oidc_issuer("https://idp.example.com").unwrap().is_none());
        assert!(!reg.delete_oidc_issuer("https://idp.example.com").unwrap());
    }

    #[test]
    fn oidc_issuer_preserves_empty_collections_and_delimiters() {
        let reg = LayerRegistry::in_memory().unwrap();
        let record = OidcIssuerRecord {
            issuer: "https://minimal.example.com".to_string(),
            key_source_kind: "jwks".to_string(),
            key_source_url: "https://minimal.example.com/jwks".to_string(),
            audiences: Vec::new(),
            audience_required: false,
            algorithms: vec!["ES256".to_string()],
            leeway_secs: 0,
            identity_claim: "sub".to_string(),
            principal_type_rules: Vec::new(),
            attribute_claims: Vec::new(),
            max_token_lifetime_secs: None,
            validation_mode: "local_jwt".to_string(),
            introspection_endpoint: String::new(),
            introspection_client_id: None,
            introspection_client_secret_env: None,
            introspection_cache_max_secs: None,
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        };
        reg.store_oidc_issuer(&record).unwrap();

        let loaded = reg.load_oidc_issuer("https://minimal.example.com").unwrap().unwrap();
        assert_eq!(loaded, record);
        assert!(loaded.audiences.is_empty());
        assert!(loaded.principal_type_rules.is_empty());
        assert!(loaded.attribute_claims.is_empty());
        assert!(!loaded.audience_required);
        assert!(loaded.max_token_lifetime_secs.is_none());
    }

    #[test]
    fn oidc_issuer_round_trip_preserves_max_lifetime() {
        let reg = LayerRegistry::in_memory().unwrap();
        let record = make_oidc_record("https://idp.example.com");
        reg.store_oidc_issuer(&record).unwrap();
        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert_eq!(loaded.max_token_lifetime_secs, Some(3600));
    }

    #[test]
    fn oidc_issuer_round_trip_preserves_introspection_config() {
        let reg = LayerRegistry::in_memory().unwrap();
        let record = make_oidc_introspection_record("https://opaque.example.com");
        reg.store_oidc_issuer(&record).unwrap();

        let loaded = reg.load_oidc_issuer("https://opaque.example.com").unwrap().unwrap();
        assert_eq!(loaded, record);
        assert_eq!(loaded.validation_mode, "introspection");
        assert_eq!(
            loaded.introspection_endpoint,
            "https://opaque.example.com/oauth2/introspect"
        );
        assert_eq!(loaded.introspection_client_id.as_deref(), Some("elastane-rs"));
        assert_eq!(
            loaded.introspection_client_secret_env.as_deref(),
            Some("ELASTANE_INTROSPECT_SECRET")
        );
        assert_eq!(loaded.introspection_cache_max_secs, Some(30));
    }

    #[test]
    fn oidc_issuer_round_trip_preserves_browser_login_config() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mut record = make_oidc_record("https://idp.example.com");
        record.client_id = Some("elastane-browser".to_string());
        record.client_secret_env = Some("ELASTANE_OIDC_CLIENT_SECRET".to_string());
        record.redirect_url = Some("https://mem.example.com/ui/callback".to_string());
        record.scopes = vec!["openid".to_string(), "email".to_string(), "profile".to_string()];
        reg.store_oidc_issuer(&record).unwrap();

        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert_eq!(loaded, record);
        assert_eq!(loaded.client_id.as_deref(), Some("elastane-browser"));
        assert_eq!(loaded.client_secret_env.as_deref(), Some("ELASTANE_OIDC_CLIENT_SECRET"));
        assert_eq!(
            loaded.redirect_url.as_deref(),
            Some("https://mem.example.com/ui/callback")
        );
        assert_eq!(loaded.scopes, vec!["openid", "email", "profile"]);
    }

    #[test]
    fn oidc_issuer_round_trip_preserves_login_bearer_type() {
        let reg = LayerRegistry::in_memory().unwrap();
        let mut record = make_oidc_record("https://idp.example.com");
        record.client_id = Some("elastane-cli".to_string());
        record.login_bearer_type = Some("id".to_string());
        reg.store_oidc_issuer(&record).unwrap();

        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert_eq!(loaded, record);
        assert_eq!(loaded.login_bearer_type.as_deref(), Some("id"));
    }

    #[test]
    fn oidc_issuer_defaults_browser_login_absent() {
        // A record with no browser-login config round-trips with those fields
        // empty rather than surfacing a phantom client.
        let reg = LayerRegistry::in_memory().unwrap();
        reg.store_oidc_issuer(&make_oidc_record("https://idp.example.com"))
            .unwrap();
        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert!(loaded.client_id.is_none());
        assert!(loaded.client_secret_env.is_none());
        assert!(loaded.redirect_url.is_none());
        assert!(loaded.scopes.is_empty());
        assert!(loaded.login_bearer_type.is_none());
    }

    #[test]
    fn oidc_issuer_local_jwt_defaults_when_introspection_absent() {
        // A local-JWT record carries no introspection fields; they round-trip as
        // the local-JWT default rather than leaking an empty introspection mode.
        let reg = LayerRegistry::in_memory().unwrap();
        let record = make_oidc_record("https://idp.example.com");
        reg.store_oidc_issuer(&record).unwrap();
        let loaded = reg.load_oidc_issuer("https://idp.example.com").unwrap().unwrap();
        assert_eq!(loaded.validation_mode, "local_jwt");
        assert!(loaded.introspection_endpoint.is_empty());
        assert!(loaded.introspection_client_id.is_none());
        assert!(loaded.introspection_client_secret_env.is_none());
        assert!(loaded.introspection_cache_max_secs.is_none());
    }

    // ── OIDC jti revocation denylist ─────────────────────────────

    #[test]
    fn revoke_jti_then_is_revoked() {
        let reg = LayerRegistry::in_memory().unwrap();
        let future = crate::auth::now_epoch_secs() + 3600;
        reg.revoke_jti("https://idp.example.com", "tok-1", future, "compromised")
            .unwrap();

        assert!(reg.is_jti_revoked("https://idp.example.com", "tok-1").unwrap());
        assert!(!reg.is_jti_revoked("https://idp.example.com", "tok-2").unwrap());
    }

    #[test]
    fn jti_revocation_is_issuer_qualified() {
        let reg = LayerRegistry::in_memory().unwrap();
        let future = crate::auth::now_epoch_secs() + 3600;
        reg.revoke_jti("https://a.example.com", "shared-jti", future, "")
            .unwrap();

        assert!(reg.is_jti_revoked("https://a.example.com", "shared-jti").unwrap());
        // The same jti minted by a different issuer is independent.
        assert!(!reg.is_jti_revoked("https://b.example.com", "shared-jti").unwrap());
    }

    #[test]
    fn revoke_jti_upserts() {
        let reg = LayerRegistry::in_memory().unwrap();
        let future = crate::auth::now_epoch_secs() + 3600;
        reg.revoke_jti("https://idp.example.com", "tok-1", future, "first")
            .unwrap();
        reg.revoke_jti("https://idp.example.com", "tok-1", future + 100, "second")
            .unwrap();

        let active = reg.list_jti_revocations().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].reason, "second");
        assert_eq!(active[0].expires_at, future + 100);
    }

    #[test]
    fn expired_jti_is_not_active_and_gc_reclaims_it() {
        let reg = LayerRegistry::in_memory().unwrap();
        let past = crate::auth::now_epoch_secs() - 10;
        // revoke_jti prunes before inserting, so a past-expiry row lands in the
        // table but is already inactive.
        reg.revoke_jti("https://idp.example.com", "stale", past, "").unwrap();

        // An expired entry never counts as revoked and never lists as active.
        assert!(!reg.is_jti_revoked("https://idp.example.com", "stale").unwrap());
        assert!(reg.list_jti_revocations().unwrap().is_empty());

        // GC reclaims the lingering row.
        let now = crate::auth::now_epoch_secs();
        assert_eq!(reg.gc_expired_jti(now).unwrap(), 1);
    }

    #[test]
    fn gc_expired_jti_keeps_active_entries() {
        let reg = LayerRegistry::in_memory().unwrap();
        let future = crate::auth::now_epoch_secs() + 3600;
        reg.revoke_jti("https://idp.example.com", "live", future, "").unwrap();

        let now = crate::auth::now_epoch_secs();
        assert_eq!(reg.gc_expired_jti(now).unwrap(), 0);
        assert!(reg.is_jti_revoked("https://idp.example.com", "live").unwrap());
    }
}
