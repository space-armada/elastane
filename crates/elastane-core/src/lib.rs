//! Core types and traits for the elastane layered knowledge system.
//!
//! This crate defines the foundational abstractions that all other elastane
//! crates depend on: layer identity, priority, provenance tracking, conflict
//! resolution policy, and the read-only [`Layer`] trait.

mod activation;
pub mod auth;
mod commit_source;
mod context;
mod database;
mod database_open;
mod error;
mod id_prefix;
mod import_properties;
mod json_value;
mod layer;
mod metadata_filter;
mod page_key;
mod page_slug;
mod policy;
mod registry;
mod routing;
mod server_keys;
mod sync_state;
mod templates;
#[cfg(feature = "testing-fault-injection")]
#[doc(hidden)]
pub mod testing;
mod types;
pub use sync_state::{DatabaseSyncCursor, SyncCheckpoint, SyncKey, SyncProvenanceFilter};

pub use activation::{
    ActivationContext, PathLanguageContext, ProjectActivationConfig, ResolvedActivation, resolve_activation,
};
pub use auth::{
    AuthenticatedUser, Credential, OperatorIdentity, OperatorIdentitySource, PrincipalType, TokenRecord,
    engine_autonomous_user, generate_token, hash_token, now_epoch_secs, reject_reserved_user_value, resolve_credential,
    resolve_identity_selectors, resolve_local_layer_actor, resolve_operator_identity,
};
pub use commit_source::{
    CommitSourceMismatch, CoordinateValueFault, MAX_COORDINATE_BYTES, RebuiltCommitId, check_coordinate_value,
    derive_commit_source,
};
pub use context::{ContextPath, ContextTree};
pub use database::{Database, DatabaseSession, FenceGroup};
pub use database_open::{open_database, open_database_or_fenced, open_database_read_only, spill_dir_for};
pub use error::{Error, NODE_ALREADY_EXISTS_MESSAGE, Result};
pub use id_prefix::{
    COMMIT_CANONICAL_ID_PREFIX, COUNTED_ID_NAMESPACES, INGEST_ID_PREFIX, MEMORY_TOOL_REFUSED_ID_PREFIXES,
    MemoryToolRefusal, OTHER_ID_NAMESPACE, PAGE_ID_PREFIX, PAGE_OWNED_ID_PREFIXES, RESERVED_CANONICAL_ID_PREFIXES,
    has_reserved_id_prefix, id_namespace, is_memory_tool_refused_id, is_page_owned_id, memory_tool_refusal,
    page_owned_remedy,
};
pub use json_value::json_to_grafeo;
pub use layer::{ContentSynthesizer, Layer, NodeInstance, NodeMatch, now_epoch_millis};
pub use metadata_filter::{FilterCondition, MetadataFilter};
pub use page_key::{
    COMMIT_CANONICAL_ID_BYTE_CAP, DOC_CANONICAL_ID_BYTE_CAP, DOC_CANONICAL_ID_PREFIX, DOC_CORPUS_MARKER,
    DOC_REPO_MARKER, PageKeyError, PageNamespace, REPO_NAME_BYTE_CAP, ROOT_SECTION_ANCHOR, SUB_CHUNK_HASH_LEN,
    SectionId, WIKI_PAGE_ID_PREFIX, WIKI_SLUG_BYTE_CAP, assemble_doc_canonical_id, assemble_wiki_section_id,
    is_scoped_first_segment, mint_commit_canonical_id, mint_doc_page_key, mint_wiki_page_key, normalize_relative_path,
    page_key_of, parse_section_id, salted_sub_chunk_hash, strip_sub_chunk_suffix, sub_chunk_hash, wiki_section_anchor,
};
pub use page_slug::{UNICODE_TABLE_VERSIONS, UnicodeTableVersions, slug_segment};
pub use policy::{
    ActivateScope, ReadScope, ReadScopeFilterResult, TierPolicy, WriteScope, evaluate_activation_selectors,
    filter_layers_by_read_scope, resolve_effective_policy,
};
pub use registry::{
    AbsenceRecord, AllowlistRecord, AllowlistScope, AttributeMapping, CompletionInputs, DocSkipEntry, DocSkipRecord,
    EmbeddingConfig, EmbeddingConfigEntry, EntryState, ExtractionConfig, FullScope, GitInputs, GitLineage,
    GrantCapability, GranteeKind, HistoryAnswer, HistoryQuery, IdentityMapping, IngestTip, LayerGrant, LayerRegistry,
    ListingEntryRow, ListingHead, MAX_HISTORY_GIT, MAX_HISTORY_LINEAR, MAX_INGEST_TIPS, MAX_KNOWN_MISSING,
    MAX_LISTING_ENTRIES, MAX_PROTECTING_PER_SCOPE, OidcAttributeClaimRecord, OidcIssuerRecord, OidcJtiRevocationRecord,
    OidcPrincipalTypeRuleRecord, PENDING_RUN_TTL_MS, PendingRun, RenameCandidate, RetainedListing, RoutingRuleAdded,
    allowlist_scope_applies, compile_in_scope_allowlist, is_full_commit_sha, path_under, protects, scope_covers,
};
pub use routing::{
    ROUTING_EXCLUDED_SELECTOR_KEYS, RoutePattern, RoutingRule, SHARED_LAYER_ID_PREFIX,
    first_rule_targeting_missing_tier, is_shared_layer_id, rule_set_warnings, selectors_overlap, shared_layer_id,
    validate_branch_name,
};
pub use server_keys::{
    BODY_DERIVED_KEYS, COORDINATE_BASE_URL_KEY, COORDINATE_KEYS, COORDINATE_PATH_KEY, COORDINATE_SCHEMA_VERSION,
    COORDINATE_SOURCE_KEY, IDENTITY_KEYS, INGESTION_STAMP_KEYS, NEVER_CARRIED_KEYS, OTHER_SERVER_KEYS,
    RECOMPUTED_KEY_PREFIXES, RECOMPUTED_KEYS, RESERVED_KEY_PREFIX, SECRET_SCAN_KEY_PREFIX, SYNC_EDGES_COMPLETE,
    ServerKeyClass, is_recomputed_key, is_server_written_key, server_key_class,
};
pub use templates::StarterTemplate;
pub use types::{
    AgreementGroup, CERTIFICATION_CERTIFIED_AT, CERTIFICATION_CERTIFIED_BY, CERTIFICATION_FINGERPRINT,
    CERTIFICATION_RECOVERY_ACTOR, CERTIFICATION_REF, CERTIFICATION_SOURCE_INSTANCE, COMMIT_SOURCE_BACKFILL_ACTOR,
    COMMIT_SOURCE_BACKFILL_MARKER, COMMIT_SOURCE_BACKFILL_VERSION, CascadeMaterializationResult, Certification,
    ConflictPolicy, ConflictReport, ConflictResolver, ConsensusCandidate, ConsensusConfig, ConsensusDecision,
    CrossLayerFusionExplain, DecreeStrength, DiversityPolicy, ExpansionExplain, ExpansionPolicy, ExpansionRequest,
    FINGERPRINT_RULE_MARKER, FINGERPRINT_RULE_VERSION, GraphExpansionConfig, HitClassification, HitExplain,
    ImportMetadata, ImportResult, LayerId, LayerRegistration, LayeredEntity, LayeredQueryResult,
    MaterializationStrategy, PerLayerFusion, PerLayerFusionExplain, Priority, Provenance, RankedHit, RankingPolicy,
    RematerializationOutcome, SearchHit, SearchRequest, Subgraph, SubgraphEdge, SyncCursor, SyncEdgeCompletion,
    SyncMetadata, TextQuery, TierConfig, TierConfigMap, TierHierarchy, TierName, VectorQuery, certification_from,
    content_fingerprint, convert_subgraph_fingerprint, converted_fingerprint, decompose_fusion_contributions,
    decree_strength_from, legacy_content_fingerprint, recovered_fingerprint, reverted_fingerprint,
};

pub use import_properties::{
    ImportProperties, PROVENANCE_PUBLISHED_AT, PROVENANCE_PUBLISHED_BY, PROVENANCE_PUBLISHED_FROM_LAYER,
    build_import_properties,
};
