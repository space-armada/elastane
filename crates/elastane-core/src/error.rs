use thiserror::Error;

/// Alias for `Result<T, elastane_core::Error>`.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by `elastane-core`.
#[derive(Debug, Error)]
pub enum Error {
    /// The requested layer does not exist.
    #[error("layer not found: {id}")]
    LayerNotFound { id: String },

    /// A layer ID failed validation.
    #[error("invalid layer ID `{id}`: {reason}")]
    InvalidLayerId { id: String, reason: String },

    /// A canonical ID failed validation.
    #[error("invalid canonical ID: {0}")]
    InvalidCanonicalId(String),

    /// A strict insert found a node already stored under the canonical ID.
    ///
    /// The message is a server-to-bridge contract. Clients match
    /// [`NODE_ALREADY_EXISTS_MESSAGE`], so changing it breaks them.
    #[error("{}: {canonical_id}", NODE_ALREADY_EXISTS_MESSAGE)]
    NodeAlreadyExists { canonical_id: String },

    /// A revive found a live copy under the canonical ID, so reviving a retired copy would make two live nodes.
    #[error("cannot revive `{canonical_id}`: a live copy already exists, and reviving would leave two live nodes")]
    ReviveBlockedByLiveCopy { canonical_id: String },

    /// A revive found several retired copies sharing the newest retire time, so it cannot tell which one is newest.
    ///
    /// Copies retired before per-copy retire times shared one time. The operator picks a copy by hand.
    #[error(
        "cannot revive `{canonical_id}`: {copies} retired copies tie on the newest retired_at ({retired_at}), \
         so the newest copy is unknown. Pick the copy by hand"
    )]
    ReviveTiedRetiredCopies {
        canonical_id: String,
        retired_at: i64,
        copies: usize,
    },

    /// An edge end named by `(canonical_id, inserted_at)` matched several stored copies.
    #[error(
        "node instance `{canonical_id}` inserted at {inserted_at} matches {copies} copies, so an edge cannot pin one"
    )]
    AmbiguousNodeInstance {
        canonical_id: String,
        inserted_at: i64,
        copies: usize,
    },

    /// A tier name failed validation.
    #[error("invalid tier name `{name}`: {reason}")]
    InvalidTierName { name: String, reason: String },

    /// A tier hierarchy failed validation.
    #[error("invalid tier hierarchy: {reason}")]
    InvalidTierHierarchy { reason: String },

    /// The configured tier hierarchy conflicts with the locked (persisted) hierarchy.
    #[error("tier hierarchy conflict: {reason}")]
    TierHierarchyConflict { reason: String },

    /// A layer registration failed because the MD5 filename collides with an existing layer.
    #[error(
        "filename collision: layer `{new_layer_id}` maps to filename `{filename}` which is already used by layer `{existing_layer_id}`"
    )]
    FilenameCollision {
        new_layer_id: String,
        existing_layer_id: String,
        filename: String,
    },

    /// The tier hierarchy has already been persisted in the registry.
    #[error("tier hierarchy already persisted in registry")]
    HierarchyAlreadyPersisted,

    /// A layer's tier is not present in the persisted hierarchy.
    #[error("tier `{tier}` is not in the persisted hierarchy")]
    TierNotInHierarchy { tier: String },

    /// A requested layer registration update referenced an unknown parent.
    #[error("parent layer not found: {id}")]
    ParentLayerNotFound { id: String },

    /// A layer would duplicate an existing semantic branch identity.
    #[error(
        "duplicate layer branch identity: layer `{layer_id}` conflicts with existing layer `{conflicting_layer_id}` at tier `{tier}` with parent `{parent_layer_id}` and selectors {selectors_json}"
    )]
    DuplicateLayerBranchIdentity {
        layer_id: String,
        conflicting_layer_id: String,
        tier: String,
        parent_layer_id: String,
        selectors_json: String,
    },

    /// A layer registration breaks a shared-tier layer invariant: the reserved
    /// ID namespace, the identity tier, or selector overlap within a tier.
    #[error("layer registration refused: {reason}")]
    LayerInvariantViolation { reason: String },

    /// A routing rule is malformed or names an unusable tier or branch.
    #[error("invalid routing rule: {reason}")]
    InvalidRoutingRule { reason: String },

    /// No routing rule sits at the requested position.
    #[error("no routing rule at position {position}")]
    RoutingRuleNotFound { position: usize },

    /// A catch-up record (an ingested tip or a doc skip entry) is malformed or names an unregistered layer.
    #[error("invalid catch-up state: {reason}")]
    InvalidIngestState { reason: String },

    /// The project activation configuration is invalid.
    #[error("invalid project activation config: {reason}")]
    InvalidProjectActivationConfig { reason: String },

    /// Layer activation encountered inconsistent registry topology.
    #[error("activation topology inconsistency: {reason}")]
    ActivationTopologyInconsistent { reason: String },

    /// A layer in the context tree references a parent not in the active set.
    #[error(
        "context tree orphan: layer `{layer_id}` references parent `{parent_id}` which is not in the active layer set"
    )]
    ContextTreeOrphan { layer_id: String, parent_id: String },

    /// A layer ID was not found in the context tree.
    #[error("layer `{id}` is not in the context tree")]
    LayerNotInContextTree { id: String },

    /// A policy scope field value is invalid.
    #[error("invalid {field} value `{value}`")]
    InvalidPolicyScope { field: String, value: String },

    /// A principal type string is not recognized.
    #[error("invalid principal type `{0}`")]
    InvalidPrincipalType(String),

    /// An activation request violated the tier's activate_scope policy.
    #[error("activation policy violation for tier `{tier}`: {reason}")]
    ActivationPolicyViolation { tier: String, reason: String },

    /// A token hash prefix matched multiple active tokens.
    #[error("ambiguous token prefix `{prefix}`: matches {count} active tokens")]
    AmbiguousTokenPrefix { prefix: String, count: usize },

    /// An allowlist scope string is not one of the documented variants.
    #[error("invalid allowlist scope `{value}`; expected `instance`, `layer:<id>`, or `canonical_id:<id>`")]
    InvalidAllowlistScope { value: String },

    /// A persisted OIDC issuer trust-config record could not be decoded.
    #[error("invalid OIDC issuer record for `{issuer}`: {reason}")]
    InvalidOidcIssuerRecord { issuer: String, reason: String },

    /// An allowlist regex pattern failed to compile.
    #[error("allowlist regex pattern failed to compile: {source}")]
    AllowlistPatternCompile {
        #[source]
        source: elastane_secret_scanner::Error,
    },

    /// A `_decree_strength` property carried a value outside the known vocabulary.
    #[error("invalid _decree_strength value `{value}`; expected `advisory` or `binding`")]
    InvalidDecreeStrength { value: String },

    /// A `_certification_*` property was present but malformed (wrong type or a
    /// missing required field), so the certification cannot be read back.
    #[error("invalid certification: {reason}")]
    InvalidCertification { reason: String },

    /// The spill directory beside a database holds vector spill files.
    ///
    /// Opening would restore them without a write-ahead record. The open is
    /// refused so the operator can recover the embeddings deliberately.
    #[error(
        "refusing to open `{db_path}`: the spill directory `{spill_dir}` holds {count} leftover vector spill file(s). \
         Recover: move the spill directory aside and reopen. Count live `Memory` nodes with no embedding. \
         If there are none, delete the moved directory. Otherwise run `db reembed`. \
         Nodes written without an embedding provider count too, and reembed covers them"
    )]
    VectorSpillLeftover {
        db_path: String,
        spill_dir: String,
        count: usize,
    },

    /// Closing and reopening a recovered database failed.
    ///
    /// The open is refused. The handle from the first open is not safe to
    /// write through, because the log it replayed may hold orphaned records.
    #[error("cannot open `{db_path}`: dropping orphaned write-ahead records after recovery failed: {reason}")]
    WalRecoveryCleanupFailed { db_path: String, reason: String },

    /// A metadata filter could not be applied as written.
    #[error("invalid filter: {0}")]
    InvalidFilter(String),

    /// A query vector's width differs from the vector index's.
    #[error("query vector has {actual} dimensions, but the index on `{label}.{property}` holds {expected}")]
    VectorDimensionMismatch {
        label: String,
        property: String,
        expected: usize,
        actual: usize,
    },

    /// An error propagated from Grafeo.
    #[error(transparent)]
    Grafeo(#[from] grafeo::Error),
}

/// The text a strict-insert collision carries.
///
/// Defined once. The MCP bridge matches it to tell a collision from a binding
/// decree, which also returns 409. A test pins it.
pub const NODE_ALREADY_EXISTS_MESSAGE: &str = "node already exists";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_not_found_display() {
        let err = Error::LayerNotFound {
            id: "alice".to_string(),
        };
        assert_eq!(err.to_string(), "layer not found: alice");
    }

    #[test]
    fn invalid_layer_id_display() {
        let err = Error::InvalidLayerId {
            id: "".to_string(),
            reason: "must not be empty".to_string(),
        };
        assert_eq!(err.to_string(), "invalid layer ID ``: must not be empty");
    }

    #[test]
    fn invalid_canonical_id_display() {
        let err = Error::InvalidCanonicalId("bad-id".to_string());
        assert_eq!(err.to_string(), "invalid canonical ID: bad-id");
    }

    #[test]
    fn node_already_exists_keeps_its_wire_message() {
        assert_eq!(NODE_ALREADY_EXISTS_MESSAGE, "node already exists");
        let err = Error::NodeAlreadyExists {
            canonical_id: "note:a".to_string(),
        };
        assert_eq!(err.to_string(), "node already exists: note:a");
    }

    #[test]
    fn revive_blocked_by_live_copy_display() {
        let err = Error::ReviveBlockedByLiveCopy {
            canonical_id: "note:a".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "cannot revive `note:a`: a live copy already exists, and reviving would leave two live nodes"
        );
    }

    #[test]
    fn revive_tied_retired_copies_display() {
        let err = Error::ReviveTiedRetiredCopies {
            canonical_id: "note:a".to_string(),
            retired_at: 1700,
            copies: 3,
        };
        assert_eq!(
            err.to_string(),
            "cannot revive `note:a`: 3 retired copies tie on the newest retired_at (1700), so the newest copy is unknown. Pick the copy by hand"
        );
    }

    #[test]
    fn ambiguous_node_instance_display() {
        let err = Error::AmbiguousNodeInstance {
            canonical_id: "note:a".to_string(),
            inserted_at: 1700,
            copies: 2,
        };
        assert_eq!(
            err.to_string(),
            "node instance `note:a` inserted at 1700 matches 2 copies, so an edge cannot pin one"
        );
    }

    #[test]
    fn invalid_tier_name_display() {
        let err = Error::InvalidTierName {
            name: "Bad Name".to_string(),
            reason: "contains invalid characters".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid tier name `Bad Name`: contains invalid characters"
        );
    }

    #[test]
    fn invalid_tier_hierarchy_display() {
        let err = Error::InvalidTierHierarchy {
            reason: "hierarchy must contain at least one tier".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid tier hierarchy: hierarchy must contain at least one tier"
        );
    }

    #[test]
    fn tier_hierarchy_conflict_display() {
        let err = Error::TierHierarchyConflict {
            reason: "tier 'language' has data but is not in the configured hierarchy".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "tier hierarchy conflict: tier 'language' has data but is not in the configured hierarchy"
        );
    }

    #[test]
    fn filename_collision_display() {
        let err = Error::FilenameCollision {
            new_layer_id: "bob".to_string(),
            existing_layer_id: "alice".to_string(),
            filename: "abc123.db".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "filename collision: layer `bob` maps to filename `abc123.db` which is already used by layer `alice`"
        );
    }

    #[test]
    fn hierarchy_already_persisted_display() {
        let err = Error::HierarchyAlreadyPersisted;
        assert_eq!(err.to_string(), "tier hierarchy already persisted in registry");
    }

    #[test]
    fn tier_not_in_hierarchy_display() {
        let err = Error::TierNotInHierarchy {
            tier: "unknown".to_string(),
        };
        assert_eq!(err.to_string(), "tier `unknown` is not in the persisted hierarchy");
    }

    #[test]
    fn parent_layer_not_found_display() {
        let err = Error::ParentLayerNotFound {
            id: "shared".to_string(),
        };
        assert_eq!(err.to_string(), "parent layer not found: shared");
    }

    #[test]
    fn duplicate_layer_branch_identity_display() {
        let err = Error::DuplicateLayerBranchIdentity {
            layer_id: "layer-123".to_string(),
            conflicting_layer_id: "layer-987".to_string(),
            tier: "project".to_string(),
            parent_layer_id: "typescript".to_string(),
            selectors_json: r#"{"project":"web-frontend"}"#.to_string(),
        };
        assert_eq!(
            err.to_string(),
            "duplicate layer branch identity: layer `layer-123` conflicts with existing layer `layer-987` at tier `project` with parent `typescript` and selectors {\"project\":\"web-frontend\"}"
        );
    }

    #[test]
    fn invalid_project_activation_config_display() {
        let err = Error::InvalidProjectActivationConfig {
            reason: "path prefix must not be empty".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid project activation config: path prefix must not be empty"
        );
    }

    #[test]
    fn activation_topology_inconsistency_display() {
        let err = Error::ActivationTopologyInconsistent {
            reason: "layer `alice` references missing parent `shared`".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "activation topology inconsistency: layer `alice` references missing parent `shared`"
        );
    }

    #[test]
    fn context_tree_orphan_display() {
        let err = Error::ContextTreeOrphan {
            layer_id: "bob".to_string(),
            parent_id: "team-foo".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "context tree orphan: layer `bob` references parent `team-foo` which is not in the active layer set"
        );
    }

    #[test]
    fn layer_not_in_context_tree_display() {
        let err = Error::LayerNotInContextTree {
            id: "unknown".to_string(),
        };
        assert_eq!(err.to_string(), "layer `unknown` is not in the context tree");
    }

    #[test]
    fn invalid_policy_scope_display() {
        let err = Error::InvalidPolicyScope {
            field: "read_scope".to_string(),
            value: "bogus".to_string(),
        };
        assert_eq!(err.to_string(), "invalid read_scope value `bogus`");
    }

    #[test]
    fn activation_policy_violation_display() {
        let err = Error::ActivationPolicyViolation {
            tier: "contributor".to_string(),
            reason: "selector values not allowed under mapped scope: [bob]".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "activation policy violation for tier `contributor`: selector values not allowed under mapped scope: [bob]"
        );
    }

    #[test]
    fn invalid_decree_strength_display() {
        let err = Error::InvalidDecreeStrength {
            value: "mandatory".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid _decree_strength value `mandatory`; expected `advisory` or `binding`"
        );
    }

    #[test]
    fn invalid_certification_display() {
        let err = Error::InvalidCertification {
            reason: "`_certification_certified_at` is not an integer".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid certification: `_certification_certified_at` is not an integer"
        );
    }

    #[test]
    fn grafeo_error_converts() {
        let grafeo_err = grafeo::Error::Internal("test".to_string());
        let err: Error = grafeo_err.into();
        assert!(matches!(err, Error::Grafeo(_)));
    }
}
