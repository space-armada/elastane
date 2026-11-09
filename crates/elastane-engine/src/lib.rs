pub mod backup;
pub mod certification_rule;
pub mod commit_source_backfill;
mod database_manager;
pub mod entity_dedup;
pub mod entity_fuzzy;
pub mod entity_merge;
pub mod entity_review;
pub mod entity_semantic;
mod error;
pub mod fact_dedup;
pub mod fact_merge;
pub mod fact_reinforcement;
pub mod fact_review;
pub mod fact_semantic;
pub mod fact_verify;
pub mod form_migration;
pub mod gc;
pub mod graph_traversal;
mod layer_stack;
pub mod lineage;
pub mod lineage_embedding;
pub mod namespace_stats;
pub mod page_copies;
pub mod provenance;
pub mod provenance_trace;
pub mod reembed;
pub mod relation_review;
pub mod storage_migration;
mod sync;
mod sync_edges;
mod timeline_source;

pub use backup::{
    BackupRoundReport, ChainManifest, ChainRestoreReport, ChainRound, DbBackupOutcome, RoundKind, read_chain_manifest,
    restore_chain_to_round,
};
pub use database_manager::{
    DatabaseManager, EnsuredLayer, SharedLayerPlan, SharedLayerRemoval, SyncRetirement, registry_present,
};
pub use elastane_protocol::UpsertOutcome;
pub use entity_dedup::{DEDUP_ACTOR, DedupConfig, DedupLayerResult, dedup_layer};
pub use entity_fuzzy::{
    FuzzyCandidate, FuzzyDecision, FuzzyScanConfig, FuzzyScanResult, FuzzyThresholds, TypeBudget, WriteTimeOutcome,
    classify_pair, fuzzy_scan_layer, fuzzy_score, resolve_fuzzy_write_time,
};
pub use entity_merge::{MergeOutcome, merge_entities, merge_entities_with_survivor};
pub use entity_review::{
    NOT_DUPLICATE_EDGE_TYPE, PossibleDuplicatePair, accept_duplicate, list_possible_duplicates, not_duplicate_exists,
    reject_duplicate,
};
pub use entity_semantic::{
    ResolutionEmbeddingConfig, ResolutionEmbeddingResult, SemanticCandidate, SemanticDecision, SemanticScanConfig,
    SemanticScanResult, SemanticThresholds, classify as classify_semantic, generate_resolution_embeddings,
    semantic_scan_layer,
};
pub use error::{Error, Result};
pub use fact_dedup::{FactDedupConfig, FactDedupLayerResult, fact_dedup_layer};
pub use fact_merge::{FactMergeOutcome, merge_facts, merge_facts_with_survivor};
pub use fact_reinforcement::{FactProvenanceMember, FactReinforcement, fact_reinforcement};
pub use fact_review::{FactDuplicatePair, list_fact_duplicates};
pub use fact_semantic::{
    DEFAULT_FACT_RECALL, FactCandidate, FactRecallConfig, FactSemanticScanResult,
    METHOD_SEMANTIC as FACT_METHOD_SEMANTIC, fact_semantic_scan_layer,
};
pub use fact_verify::{
    DEFAULT_MIN_SAME_CONFIDENCE, FACT_DEDUP_ACTOR, FactVerifyConfig, FactVerifyResult, verify_fact_candidates,
};
pub use graph_traversal::{
    AggregateDirection, AggregateEntry, GraphNode, GraphPath, NeighborNode, PathEdge, RelatedQuery, TraversalAnchor,
};
pub use layer_stack::{
    AuditMode, EdgeRewrite, LayerStack, PAGE_FILTER_MAX_REFETCHES, PageShadowFilter, PendingAudit, WRITE_CHUNK_SIZE,
    carries_sync_source, changes_consensus_compared_property, diff_properties_match,
};
#[doc(hidden)]
pub use layer_stack::{LayerSearchResult, fuse_cross_layer};
pub use page_copies::{PageCopy, list_page_copies};
pub use provenance::{
    DERIVED_FROM_EDGE_TYPE, facts_derived_from, link_derived_from, source_chunks_of_fact, unlink_derived_from,
};
pub use provenance_trace::{
    ChunkCoordinate, EntityProvenance, FactProvenance, RelationProvenance, trace_entity, trace_fact, trace_relation,
};
pub use relation_review::{
    NOT_RELATES_TO_EDGE_TYPE, RelatesToEdge, accept_relation, list_relations, not_relates_to_exists, reject_relation,
};
pub use storage_migration::{
    MigrationOutcome, MigrationReport, SlugStorage, migrate_to_single_file, probe_slug_storage,
};
pub use sync::{
    PAGE_DECREE_MALFORMED_REMEDY, PAGE_DECREE_SKIP_REMEDY, PageDecreeRefusal, SyncConflictStrategy, SyncEndpoint,
    SyncMode, SyncOptions, SyncReport, SyncRequest, SyncRunOptions, apply_page_decree_rule, lookup_rule_sync_cursor,
    lookup_sync_cursor, page_decree_refusal, sync_layers, sync_layers_with_options, sync_local_layers,
    sync_local_layers_with_options,
};
pub use timeline_source::TimelineSource;

mod write_transaction;
pub use write_transaction::{LayerStackWrite, drain_outbox, pending_outbox_count};
