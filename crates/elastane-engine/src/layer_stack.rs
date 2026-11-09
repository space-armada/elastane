use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::{NodeId, QueryResult, Value};
use grafeo_core::index::text::{FusionMethod, fuse_results};
use grafeo_core::index::vector::{DistanceMetric, compute_distance, mmr_select};
use rayon::prelude::*;

use elastane_core::{
    AgreementGroup, CERTIFICATION_CERTIFIED_AT, CERTIFICATION_CERTIFIED_BY, CERTIFICATION_FINGERPRINT,
    CERTIFICATION_RECOVERY_ACTOR, CERTIFICATION_REF, CascadeMaterializationResult, Certification, ConflictPolicy,
    ConflictReport, ConflictResolver, ConsensusCandidate, ConsensusConfig, ConsensusDecision, ContentSynthesizer,
    ContextTree, CrossLayerFusionExplain, DecreeStrength, DiversityPolicy, ExpansionExplain, ExpansionPolicy,
    HitClassification, HitExplain, ImportMetadata, ImportResult, Layer, LayerId, LayeredEntity, LayeredQueryResult,
    MaterializationStrategy, MetadataFilter, NEVER_CARRIED_KEYS, NodeInstance, PerLayerFusion, Priority, Provenance,
    RankedHit, RankingPolicy, RematerializationOutcome, SearchHit, SearchRequest, TierConfigMap, TierName,
    content_fingerprint, decompose_fusion_contributions, is_page_owned_id, page_key_of,
};
use elastane_protocol::UpsertOutcome;
use elastane_timeline::{ChangeAction, EntryOperator, Timeline, WriteProvenance};
use tracing::info;

use crate::error::{Error, Result};
use crate::graph_traversal::{self, RelatedQuery, TraversalAnchor};
use crate::timeline_source::TimelineSource;
use crate::write_transaction::{SentinelSeed, stamp_write_time};

/// Picks the one write time for rewriting the live copy of `canonical_id`.
///
/// The rewrite retires the old copy and inserts a new one at this time. The time is `requested` or the current time,
/// raised to one past the latest `inserted_at` or `retired_at` on any copy of the ID. That keeps `inserted_at` unique
/// per ID, and keeps each `retired_at` above the copy's own `inserted_at` and any earlier retire time. A requested time
/// that already clears the latest stamp is used as given.
fn rewrite_time(layer: &dyn Layer, canonical_id: &str, requested: Option<i64>) -> Result<i64> {
    Ok(layer.next_write_time(canonical_id, requested)?)
}

/// Refuses a page-owned ID. This is the one check behind every manual, rematerialization and cascade entry.
///
/// Consensus compares one node at a time. A page is a set of sections, so promoting one section writes a partial page
/// into the parent layer. The scans skip these IDs as well, so a refusal here is what keeps an empty scan from reading
/// as "quorum not met".
fn ensure_not_page_owned(canonical_id: &str) -> Result<()> {
    if !is_page_owned_id(canonical_id) {
        return Ok(());
    }
    let guidance = if canonical_id.starts_with(elastane_core::DOC_CANONICAL_ID_PREFIX) {
        "ingest the source into the target layer directly"
    } else {
        "pages move between layers only by an explicit page operation"
    };
    Err(Error::PageOwnedId {
        canonical_id: canonical_id.to_owned(),
        guidance,
    })
}

/// How many times one layer's search fetch may grow to refill the hits a page filter dropped.
///
/// Each refetch doubles the number of hits asked for. At the bound the layer returns short, so the cost of a search
/// never grows with the size of the corpus.
pub const PAGE_FILTER_MAX_REFETCHES: usize = 3;

/// Decides which hits of a page the reader may see.
///
/// A page that differs between layers is read from one layer only. The filter says whether `layer_id` holds the
/// version the reader sees for `page_key`. The engine calls it inside each layer's fetch, from several threads, and
/// only for hits whose ID forms a page.
pub trait PageShadowFilter: Sync {
    /// Whether a hit of page `page_key` from layer `layer_id` is kept.
    fn keeps(&self, layer_id: &str, page_key: &str) -> Result<bool>;
}

/// Fetches one layer's hits, dropping the ones a page filter shadows.
///
/// `fetch` takes the number of hits to ask for and returns them best first. The loop refetches until it stops.
/// It stops when `effective_k` hits survive, when the layer returned fewer than asked (it is exhausted), or after
/// [`PAGE_FILTER_MAX_REFETCHES`] refetches. The survivors are cut to `effective_k`.
///
/// The count is of hits dropped from the final fetch, ahead of the last survivor kept. A hit dropped on every pass
/// counts once.
fn fetch_through_page_filter<T>(
    layer_id: &str,
    effective_k: usize,
    filter: Option<&dyn PageShadowFilter>,
    fetch: impl Fn(usize) -> Result<Vec<T>>,
    canonical_id_of: impl Fn(&T) -> Option<&str>,
) -> Result<(Vec<T>, usize)> {
    let Some(filter) = filter else {
        return Ok((fetch(effective_k)?, 0));
    };
    let mut asked = effective_k;
    let mut refetches = 0;
    loop {
        let fetched = fetch(asked)?;
        let exhausted = fetched.len() < asked;
        let mut kept = Vec::with_capacity(effective_k.min(fetched.len()));
        let mut shadowed = 0;
        for item in fetched {
            if kept.len() >= effective_k {
                break;
            }
            let drop_it = match canonical_id_of(&item).and_then(page_key_of) {
                Some(page_key) => !filter.keeps(layer_id, page_key)?,
                None => false,
            };
            if drop_it {
                shadowed += 1;
            } else {
                kept.push(item);
            }
        }
        if kept.len() >= effective_k || exhausted || refetches >= PAGE_FILTER_MAX_REFETCHES {
            return Ok((kept, shadowed));
        }
        refetches += 1;
        asked = asked.saturating_mul(2);
    }
}

/// Orchestrates cross-layer operations over a set of [`Layer`] instances.
///
/// Layers are stored by their [`LayerId`](elastane_core::LayerId) for O(1)
/// lookup. Priority ordering is not maintained here; it is only checked when
/// validating the direction of a transfer.
pub struct LayerStack {
    layers: HashMap<String, Arc<dyn Layer>>,
    conflict_policy: ConflictPolicy,
    timeline: Option<Arc<Timeline>>,
    timeline_source: Option<Arc<TimelineSource>>,
    audit_mode: AuditMode,
    operator: Option<EntryOperator>,
    layer_seeds: HashMap<String, SentinelSeed>,
    /// The one layer a write transaction covers, when this stack is a transaction's.
    transaction_layer: Option<String>,
    pub(crate) outbox: Option<crate::write_transaction::OutboxSink>,
    /// Grant provenance to stamp on the changelog entries of the next mutation,
    /// set by the caller when an explicit write grant authorized the write.
    /// Request-scoped: the stack is rebuilt per request, so this never leaks
    /// across requests.
    write_provenance: Option<WriteProvenance>,
    tier_configs: TierConfigMap,
    layer_tier_map: HashMap<String, TierName>,
    context_tree: Option<ContextTree>,
    /// Guards against re-entrant materialization at the same tier.
    /// Key is `(canonical_id, tier_name)`.
    ///
    /// A write transaction shares its owner's set. A cascade writes one tier per transaction, so a set of its own
    /// would forget the guards the cascade holds.
    materialization_guards: Arc<Mutex<HashSet<(String, String)>>>,
}

/// A committed write whose audit entries could not be copied to the timeline.
///
/// The data is durable. The entries wait in the layer's outbox for the next copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAudit {
    pub layer_id: String,
    /// Whether the layer's database is fenced, which only a restart clears.
    pub fenced: bool,
    pub cause: String,
}

impl std::fmt::Display for PendingAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "audit entries for layer `{}` remain pending: {}",
            self.layer_id, self.cause
        )
    }
}

impl From<PendingAudit> for Error {
    fn from(pending: PendingAudit) -> Self {
        Error::AuditEntriesPending {
            layer_id: pending.layer_id,
            fenced: pending.fenced,
            before_write: false,
            cause: pending.cause,
        }
    }
}

/// The most items one bulk pass writes in a transaction.
///
/// Each commit pays a layer-wide stamp scan, a drain and a log sync. So a pass commits in chunks and not per item. A
/// chunk of this size keeps the drain's copy of one chunk short.
pub const WRITE_CHUNK_SIZE: usize = 500;

/// How a stack audits the writes made through it.
///
/// A constructor sets the mode, so each exemption is a named call that review sees and grep finds. The write
/// primitives key their backstop on the mode, not on whether a timeline happens to be attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    /// Every write records an entry the change feed serves.
    Audited,
    /// Every write records an entry the change feed never serves.
    AuditOnly,
    /// No write records an entry. Each user of this mode states why in a comment.
    Unaudited,
}

impl AuditMode {
    fn name(self) -> &'static str {
        match self {
            Self::Audited => "audited",
            Self::AuditOnly => "audit-only",
            Self::Unaudited => "unaudited",
        }
    }
}

/// How one rematerialization step ended.
enum TierStep {
    Materialized(Box<(ConsensusDecision, ImportResult)>),
    NoQuorum,
    GuardHeld,
}

/// Direction of a cross-layer transfer.
#[derive(Clone, Copy)]
enum TransferDirection {
    Promote,
    Demote,
}

/// Per-layer search results collected during stage-1 fan-out.
///
/// Carries the layer metadata needed for stage-2 cross-layer fusion.
#[doc(hidden)]
pub struct LayerSearchResult {
    pub layer_id: LayerId,
    pub priority: Priority,
    pub hits: Vec<SearchHit>,
}

/// As [`LayerSearchResult`], but for the explain-mode fan-out: each hit
/// carries its stage-1 breakdown alongside it.
struct LayerSearchResultExplained {
    layer_id: LayerId,
    priority: Priority,
    hits: Vec<(SearchHit, HitExplain)>,
}

impl Default for LayerStack {
    fn default() -> Self {
        Self::new()
    }
}

impl LayerStack {
    /// Creates an empty audited `LayerStack` with no timeline.
    ///
    /// A write through it fails at the audit backstop until a timeline is attached. The database manager builds
    /// stacks that carry its timeline, and tests build theirs through [`Self::in_memory_audited`].
    pub fn new() -> Self {
        Self::with_audit_mode(AuditMode::Audited)
    }

    /// Creates an empty `LayerStack` with the given audit mode and no timeline.
    pub fn with_audit_mode(audit_mode: AuditMode) -> Self {
        Self {
            layers: HashMap::new(),
            conflict_policy: ConflictPolicy::default(),
            timeline: None,
            timeline_source: None,
            audit_mode,
            operator: None,
            layer_seeds: HashMap::new(),
            transaction_layer: None,
            outbox: None,
            write_provenance: None,
            tier_configs: TierConfigMap::new(),
            layer_tier_map: HashMap::new(),
            context_tree: None,
            materialization_guards: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Borrows the complete stack exclusively while the target layer owns a write transaction.
    ///
    /// ```compile_fail
    /// let mut stack = elastane_engine::LayerStack::new();
    /// let write = stack.begin_write("layer").unwrap();
    /// stack.get_layer("layer");
    /// write.commit().unwrap();
    /// ```
    ///
    /// The transaction mints its own write time. The mint takes the clock or one past the layer's newest stamp,
    /// whichever is later.
    ///
    /// The mint writes the result as the layer's high-water mark on its sentinel, inside the transaction.
    ///
    /// Before the transaction begins, the layer's pending audit rows are copied to the timeline. A copy that fails
    /// refuses the write with nothing written.
    ///
    /// So a layer never holds a fed row and an audit-only row together. An older build's copier cannot meet such a
    /// pair after a rollback.
    pub fn begin_write(&mut self, layer_id: &str) -> Result<crate::LayerStackWrite<'_>> {
        if self.get_layer(layer_id).is_none() {
            return Err(Error::LayerNotFound { id: layer_id.into() });
        }
        if self.audit_mode != AuditMode::Unaudited {
            self.drain_before_write(layer_id)?;
        }

        let target = self
            .get_layer(layer_id)
            .ok_or_else(|| Error::LayerNotFound { id: layer_id.into() })?
            .begin_write()?;
        let write_time = target.next_layer_write_time()?;
        let seed = self.layer_seeds.get(layer_id).cloned().unwrap_or_else(|| SentinelSeed {
            name: layer_id.into(),
            created_at: write_time,
        });
        stamp_write_time(target.as_ref(), &seed, write_time)?;

        let mut layers = self.layers.clone();
        layers.insert(layer_id.into(), Arc::from(target));
        let records =
            self.audit_mode != AuditMode::Unaudited && (self.timeline.is_some() || self.timeline_source.is_some());
        let stack = Self {
            layers,
            conflict_policy: self.conflict_policy.clone(),
            timeline: self.timeline.clone(),
            timeline_source: self.timeline_source.clone(),
            audit_mode: self.audit_mode,
            operator: self.operator.clone(),
            layer_seeds: self.layer_seeds.clone(),
            transaction_layer: Some(layer_id.into()),
            outbox: records.then(|| {
                crate::write_transaction::OutboxSink::new(
                    layer_id,
                    write_time,
                    self.audit_mode == AuditMode::AuditOnly,
                    self.operator.clone(),
                )
            }),
            write_provenance: self.write_provenance.clone(),
            tier_configs: self.tier_configs.clone(),
            layer_tier_map: self.layer_tier_map.clone(),
            context_tree: self.context_tree.clone(),
            materialization_guards: Arc::clone(&self.materialization_guards),
        };
        Ok(crate::LayerStackWrite {
            stack,
            _owner: self,
            layer_id: layer_id.into(),
            write_time,
        })
    }

    fn drain_before_write(&self, layer_id: &str) -> Result<()> {
        let layer = self
            .get_layer(layer_id)
            .ok_or_else(|| Error::LayerNotFound { id: layer_id.into() })?;
        if crate::pending_outbox_count(layer)? == 0 {
            return Ok(());
        }
        let Some(timeline) = self.timeline_to_record()? else {
            return Ok(());
        };
        crate::drain_outbox(layer, &timeline).map_err(|error| Error::AuditEntriesPending {
            layer_id: layer_id.into(),
            fenced: layer.fence_cause().is_some(),
            before_write: true,
            cause: error.to_string(),
        })?;
        Ok(())
    }

    pub fn sync_layer(&self, layer_id: &str) -> Result<()> {
        self.get_layer(layer_id)
            .ok_or_else(|| Error::LayerNotFound { id: layer_id.into() })?
            .sync_log()?;
        Ok(())
    }

    /// Copies a layer's pending audit rows to the timeline. This creates the timeline only when rows are pending.
    pub fn drain_page_outbox(&self, layer_id: &str) -> Result<u64> {
        let layer = self
            .get_layer(layer_id)
            .ok_or_else(|| Error::LayerNotFound { id: layer_id.into() })?;
        if self.timeline.is_none() && self.timeline_source.is_none() {
            return Ok(0);
        }
        let timeline = if crate::pending_outbox_count(layer)? == 0 {
            self.existing_timeline()?
        } else {
            self.timeline_to_record()?
        };
        match timeline {
            Some(timeline) => crate::drain_outbox(layer, &timeline),
            None => Ok(0),
        }
    }

    /// Copies the audit rows a committed write left, and reports a copy that fails as written with entries pending.
    ///
    /// Every transactional writer calls this once after its commit and sync. The error says what a caller reports: the
    /// data is durable and the entries wait for the next copy.
    pub fn drain_after_write(&self, layer_id: &str) -> std::result::Result<(), PendingAudit> {
        self.drain_page_outbox(layer_id)
            .map(|_| ())
            .map_err(|error| PendingAudit {
                layer_id: layer_id.into(),
                fenced: self
                    .get_layer(layer_id)
                    .is_some_and(|layer| layer.fence_cause().is_some()),
                cause: error.to_string(),
            })
    }

    /// Writes `items` to one layer in bounded transactions of at most [`WRITE_CHUNK_SIZE`] items each.
    ///
    /// Each chunk is one transaction: it commits with its audit entries, syncs the layer, and copies the entries to the
    /// timeline before the next chunk begins. An item that fails rolls its chunk back. Earlier chunks stay committed.
    /// A copy that fails after a commit stops the pass, because the next chunk would be refused.
    ///
    /// A failure after at least one item committed is [`Error::ChunkedWriteStopped`]. It carries the count of
    /// committed items and the failure as its source. A failure with nothing committed comes back as it is.
    pub fn write_in_chunks<T>(
        &mut self,
        layer_id: &str,
        items: &[T],
        write: impl FnMut(&LayerStack, i64, &T) -> Result<()>,
    ) -> Result<()> {
        self.write_in_chunks_of(WRITE_CHUNK_SIZE, layer_id, items, write)
    }

    /// As [`Self::write_in_chunks`], with the chunk size given. A test passes a small one to cross chunk boundaries.
    pub(crate) fn write_in_chunks_of<T>(
        &mut self,
        chunk_size: usize,
        layer_id: &str,
        items: &[T],
        mut write: impl FnMut(&LayerStack, i64, &T) -> Result<()>,
    ) -> Result<()> {
        for (index, chunk) in items.chunks(chunk_size).enumerate() {
            let mut landed = false;
            if let Err(source) = self.write_chunk(layer_id, chunk, &mut write, &mut landed) {
                let committed = index * chunk_size + if landed { chunk.len() } else { 0 };
                if committed == 0 {
                    return Err(source);
                }
                return Err(Error::ChunkedWriteStopped {
                    committed,
                    total: items.len(),
                    source: Box::new(source),
                });
            }
        }
        Ok(())
    }

    /// Writes one chunk in one transaction. `landed` is set once the commit has landed, so a failed sync or copy
    /// after it still counts the chunk as committed.
    fn write_chunk<T>(
        &mut self,
        layer_id: &str,
        chunk: &[T],
        write: &mut impl FnMut(&LayerStack, i64, &T) -> Result<()>,
        landed: &mut bool,
    ) -> Result<()> {
        let transaction = self.begin_write(layer_id)?;
        let write_time = transaction.write_time();
        for item in chunk {
            write(&transaction, write_time, item)?;
        }
        transaction.finish_then(|| *landed = true)
    }

    /// The timeline to record into, creating its file on the first write that needs it.
    fn timeline_to_record(&self) -> Result<Option<Arc<Timeline>>> {
        if let Some(timeline) = &self.timeline {
            return Ok(Some(Arc::clone(timeline)));
        }
        match &self.timeline_source {
            Some(source) => Ok(Some(source.create()?)),
            None => Ok(None),
        }
    }

    /// The timeline when it exists. A read never creates the file.
    pub fn existing_timeline(&self) -> Result<Option<Arc<Timeline>>> {
        if let Some(timeline) = &self.timeline {
            return Ok(Some(Arc::clone(timeline)));
        }
        match &self.timeline_source {
            Some(source) => source.existing(),
            None => Ok(None),
        }
    }

    /// The timeline, creating its file when the slug has none. Only a caller that is about to write needs this.
    pub fn timeline(&self) -> Result<Option<Arc<Timeline>>> {
        self.timeline_to_record()
    }

    /// Creates an empty audited stack that records into a fresh in-memory timeline.
    ///
    /// The one helper hand-built test stacks use to stay audited.
    #[doc(hidden)]
    pub fn in_memory_audited() -> Self {
        let mut stack = Self::new();
        stack.set_timeline(Arc::new(Timeline::in_memory().expect("in-memory timeline")));
        stack
    }

    /// The audit mode this stack's constructor chose.
    pub fn audit_mode(&self) -> AuditMode {
        self.audit_mode
    }

    /// Sets the timeline source the stack records into. The file is created on the first write that needs it.
    pub(crate) fn set_timeline_source(&mut self, source: Arc<TimelineSource>) {
        self.timeline_source = Some(source);
    }

    /// Records the name and creation time a layer's sentinel is created with when the mint finds none.
    pub(crate) fn set_layer_seed(&mut self, layer_id: &str, name: &str, created_at: i64) {
        self.layer_seeds.insert(
            layer_id.into(),
            SentinelSeed {
                name: name.into(),
                created_at,
            },
        );
    }

    /// Names the operator who ran the pass. Every entry the stack records afterwards carries it.
    pub fn set_operator(&mut self, operator: Option<EntryOperator>) {
        self.operator = operator;
    }

    /// Sets the conflict resolution policy for federated queries.
    pub fn set_conflict_policy(&mut self, policy: ConflictPolicy) {
        self.conflict_policy = policy;
    }

    /// Creates an empty stack in the given audit mode that records into a timeline the caller already holds.
    ///
    /// The database manager builds every production stack and attaches its own timeline source, so no production
    /// caller needs this. Hand-built stacks in tests use it when they must name the audit mode or share a particular
    /// timeline, such as an audit-only stack or a fault-injected one. A test that needs neither uses
    /// [`Self::in_memory_audited`].
    #[doc(hidden)]
    pub fn with_timeline(audit_mode: AuditMode, timeline: Arc<Timeline>) -> Self {
        let mut stack = Self::with_audit_mode(audit_mode);
        stack.set_timeline(timeline);
        stack
    }

    /// A view of this stack over the same layers that records nothing.
    ///
    /// This is the declared form of an exempt write that runs beside an audited writer, such as resolution embeddings,
    /// whose vector values are exempt from the audit. The view shares the layers, so it must not write a layer while a
    /// write transaction of this stack is open on it.
    pub(crate) fn unaudited_view(&self) -> Self {
        let mut view = Self::with_audit_mode(AuditMode::Unaudited);
        view.layers = self.layers.clone();
        view.layer_tier_map = self.layer_tier_map.clone();
        view
    }

    /// Attaches a ready timeline to a stack built inside this crate.
    pub(crate) fn set_timeline(&mut self, timeline: Arc<Timeline>) {
        self.timeline = Some(timeline);
    }

    /// Sets the grant provenance stamped on the changelog entries of subsequent
    /// mutations. Call before a write authorized by an explicit grant so the
    /// audit record carries the matched grant. Pass `None` to clear it.
    pub fn set_write_provenance(&mut self, provenance: Option<WriteProvenance>) {
        self.write_provenance = provenance;
    }

    /// Sets the per-tier configuration map for tier-aware consensus evaluation.
    pub fn set_tier_configs(&mut self, configs: TierConfigMap) {
        self.tier_configs = configs;
    }

    /// Returns a reference to the per-tier configuration map.
    pub fn tier_configs_for_test(&self) -> &TierConfigMap {
        &self.tier_configs
    }

    /// Sets the context tree for context-scoped consensus detection.
    pub fn set_context_tree(&mut self, tree: ContextTree) {
        self.context_tree = Some(tree);
    }

    /// Returns a reference to the context tree, if configured.
    pub fn context_tree(&self) -> Option<&ContextTree> {
        self.context_tree.as_ref()
    }

    /// Adds a layer to the stack, keyed by its layer ID.
    ///
    /// If a layer with the same ID already exists, it is replaced.
    pub fn add_layer(&mut self, layer: Box<dyn Layer>) {
        let key = layer.id().as_str().to_owned();
        self.layers.insert(key, Arc::from(layer));
    }

    /// Adds a layer to the stack with its associated tier name.
    ///
    /// This records the layer-to-tier mapping so tier-aware consensus methods
    /// can look up the correct per-tier threshold.
    pub fn add_layer_with_tier(&mut self, layer: Box<dyn Layer>, tier: TierName) {
        let key = layer.id().as_str().to_owned();
        self.layer_tier_map.insert(key.clone(), tier);
        self.layers.insert(key, Arc::from(layer));
    }

    /// Returns a reference to the layer with the given ID, if present.
    pub fn get_layer(&self, id: &str) -> Option<&dyn Layer> {
        self.layers.get(id).map(|b| b.as_ref())
    }

    /// The IDs of every layer in the stack, most authoritative first. Ties break by layer ID.
    pub fn layer_ids(&self) -> Vec<String> {
        let mut ranked: Vec<(Priority, &String)> =
            self.layers.iter().map(|(id, layer)| (layer.priority(), id)).collect();
        ranked.sort();
        ranked.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// Removes layers whose tier is not in the given set.
    ///
    /// Layers without a recorded tier (not added via [`add_layer_with_tier`])
    /// are also removed.
    pub fn retain_tiers(&mut self, tiers: &HashSet<TierName>) {
        let dominated: Vec<String> = self
            .layers
            .keys()
            .filter(|id| self.layer_tier_map.get(*id).is_none_or(|t| !tiers.contains(t)))
            .cloned()
            .collect();
        for id in dominated {
            self.layers.remove(&id);
            self.layer_tier_map.remove(&id);
        }
    }

    /// Returns a reference to the re-entrancy guard set for testing.
    pub fn materialization_guards(&self) -> &Mutex<HashSet<(String, String)>> {
        &self.materialization_guards
    }

    /// Inserts a new node and records a changelog entry when a timeline is configured.
    pub fn insert_node(
        &self,
        layer_id: &str,
        label: &str,
        properties: HashMap<String, Value>,
        actor: &str,
    ) -> Result<String> {
        self.insert_node_at(layer_id, label, properties, actor, None)
    }

    /// As [`Self::insert_node`], stamping the copy's `inserted_at` with `write_time` (epoch milliseconds).
    ///
    /// `None` stamps the current time. A caller that writes several copies as one operation passes one time to each
    /// call.
    ///
    /// A node whose ID starts with `ingest:commit:` is stamped with the `_coord_source` its own `repository` and
    /// `commit_sha` derive, after a re-mint check against its ID. A full-SHA commit that fails the check is refused with
    /// [`Error::CommitSourceMismatch`]. The same rule runs in [`Self::upsert_node_at`] and
    /// [`Self::predict_upsert_outcome`].
    pub fn insert_node_at(
        &self,
        layer_id: &str,
        label: &str,
        mut properties: HashMap<String, Value>,
        actor: &str,
        write_time: Option<i64>,
    ) -> Result<String> {
        let layer = self.writable_layer(layer_id, "insert")?;

        let canonical_id = match properties.get("canonical_id") {
            Some(Value::String(s)) => s.to_string(),
            _ => {
                return Err(Error::Core(elastane_core::Error::InvalidCanonicalId(
                    "missing canonical_id property".to_string(),
                )));
            }
        };

        if layer.node_by_canonical_id(&canonical_id)?.is_some() {
            return Err(Error::Core(elastane_core::Error::NodeAlreadyExists { canonical_id }));
        }

        if let Some(decree_layer) = self.binding_decree_above(&canonical_id, layer.priority())? {
            return Err(Error::DecreeBlocksWrite {
                canonical_id,
                decree_layer: decree_layer.as_str().to_owned(),
                target_layer: layer_id.to_owned(),
            });
        }

        apply_commit_source(&mut properties)?;

        let inserted = layer.insert_node_at(label, properties, write_time)?;
        self.record_timeline_entry(actor, layer.id(), ChangeAction::Create, &inserted, None, || {
            layer
                .export_subgraph(&inserted)
                .ok()
                .and_then(|sg| serde_json::to_value(&sg.properties).ok())
        })?;
        Ok(inserted)
    }

    /// Imports an exported subgraph into `layer_id` and records a Create, or an Update when the layer already holds a
    /// live copy.
    ///
    /// The layer's own import decides which keys the copy carries, so the rule that copies re-derive trust keys is
    /// unchanged. The entry is the fed form under `actor`. A binding decree in a higher layer is not consulted, as
    /// before.
    pub fn import_subgraph_recorded(
        &self,
        layer_id: &str,
        subgraph: &elastane_core::Subgraph,
        metadata: &ImportMetadata,
        actor: &str,
    ) -> Result<ImportResult> {
        let layer = self.writable_layer(layer_id, "import")?;
        let canonical_id = subgraph.canonical_id.as_str();

        let before = if layer.node_by_canonical_id(canonical_id)?.is_some() {
            serde_json::to_value(&layer.export_subgraph(canonical_id)?.properties).ok()
        } else {
            None
        };
        let action = if before.is_some() {
            ChangeAction::Update
        } else {
            ChangeAction::Create
        };

        let result = layer.import_subgraph(subgraph, metadata)?;
        self.record_timeline_entry(actor, layer.id(), action, canonical_id, before, || {
            layer
                .export_subgraph(canonical_id)
                .ok()
                .and_then(|sg| serde_json::to_value(&sg.properties).ok())
        })?;
        Ok(result)
    }

    /// Inserts a node when absent or replaces it when present, returning the
    /// `(canonical_id, outcome)` pair.
    ///
    /// Lookup is scoped to `layer_id` only — a node with the same
    /// `canonical_id` in a sibling layer does not match. The diff that
    /// distinguishes [`UpsertOutcome::Updated`] from [`UpsertOutcome::Unchanged`]
    /// excludes `canonical_id` and every key listed in `non_diffable` on both
    /// sides; this lets callers ping properties (e.g. `last_ingested_at`) or
    /// regenerate nondeterministic ones (e.g. `embedding`) without defeating
    /// no-op detection.
    ///
    /// Atomicity: the read, diff, and write all run inside this call.
    /// The caller must hold a per-`(layer_id, canonical_id)` lock for
    /// the call's lifetime; the server-wide manager mutex satisfies that today.
    pub fn upsert_node(
        &self,
        layer_id: &str,
        label: &str,
        properties: HashMap<String, Value>,
        non_diffable: &[&str],
        actor: &str,
    ) -> Result<(String, UpsertOutcome)> {
        self.upsert_node_at(layer_id, label, properties, non_diffable, actor, None)
    }

    /// As [`Self::upsert_node`], with one write time for the whole call.
    ///
    /// `write_time` (epoch milliseconds) stamps the new copy's `inserted_at` and the replaced copy's `retired_at`,
    /// so a replaced copy's live span ends where the new copy's begins. `None` reads the clock once and uses that
    /// time for both.
    pub fn upsert_node_at(
        &self,
        layer_id: &str,
        label: &str,
        mut properties: HashMap<String, Value>,
        non_diffable: &[&str],
        actor: &str,
        write_time: Option<i64>,
    ) -> Result<(String, UpsertOutcome)> {
        let layer = self.writable_layer(layer_id, "upsert")?;

        let canonical_id = match properties.get("canonical_id") {
            Some(Value::String(s)) => s.to_string(),
            _ => {
                return Err(Error::Core(elastane_core::Error::InvalidCanonicalId(
                    "missing canonical_id property".to_string(),
                )));
            }
        };

        if let Some(decree_layer) = self.binding_decree_above(&canonical_id, layer.priority())? {
            return Err(Error::DecreeBlocksWrite {
                canonical_id,
                decree_layer: decree_layer.as_str().to_owned(),
                target_layer: layer_id.to_owned(),
            });
        }

        apply_commit_source(&mut properties)?;

        if layer.node_by_canonical_id(&canonical_id)?.is_none() {
            let inserted = layer.insert_node_at(label, properties, write_time)?;
            self.record_timeline_entry(actor, layer.id(), ChangeAction::Create, &inserted, None, || {
                layer
                    .export_subgraph(&inserted)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            })?;
            return Ok((inserted, UpsertOutcome::Created));
        }

        let existing = layer.export_subgraph(&canonical_id)?;
        if diff_properties_match(&existing.properties, &properties, non_diffable) {
            return Ok((canonical_id, UpsertOutcome::Unchanged));
        }

        // Full overwrite: soft-delete the predecessor (sets `retired_at`),
        // then insert a fresh node carrying the new property map. Both take one time.
        let before = serde_json::to_value(&existing.properties).ok();
        let at = rewrite_time(layer.as_ref(), &canonical_id, write_time)?;
        layer.remove_node_at(&canonical_id, Some(at))?;
        layer.insert_node_at(label, properties, Some(at))?;
        self.record_timeline_entry(actor, layer.id(), ChangeAction::Update, &canonical_id, before, || {
            layer
                .export_subgraph(&canonical_id)
                .ok()
                .and_then(|sg| serde_json::to_value(&sg.properties).ok())
        })?;
        Ok((canonical_id, UpsertOutcome::Updated))
    }

    /// Refuses a write of `canonical_id` to `layer_id` that a binding decree in a higher-authority layer blocks.
    ///
    /// This is the check `insert_node` and `upsert_node` make before they write. A caller that writes a set of nodes as
    /// one unit runs it for every ID first, so a refusal leaves nothing written.
    pub fn check_binding_decree(&self, layer_id: &str, canonical_id: &str) -> Result<()> {
        let layer = self.layers.get(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;
        self.check_binding_decree_at(layer_id, layer.priority(), canonical_id)
    }

    /// Like [`Self::check_binding_decree`], for a layer that is not in the stack yet.
    ///
    /// `priority` is the priority the layer will have once created. `layer_id` only names it in the error. Nothing is
    /// written.
    pub fn check_binding_decree_at(&self, layer_id: &str, priority: Priority, canonical_id: &str) -> Result<()> {
        match self.binding_decree_above(canonical_id, priority)? {
            Some(decree_layer) => Err(Error::DecreeBlocksWrite {
                canonical_id: canonical_id.to_owned(),
                decree_layer: decree_layer.as_str().to_owned(),
                target_layer: layer_id.to_owned(),
            }),
            None => Ok(()),
        }
    }

    /// Predicts the [`UpsertOutcome`] of a hypothetical [`Self::upsert_node`]
    /// call against `(layer_id, canonical_id)` without writing anything.
    ///
    /// Runs the same read-compare logic that distinguishes the three outcomes
    /// in `upsert_node` itself, so a caller that hands matching `properties`
    /// and `non_diffable` to both methods is guaranteed to see the same
    /// classification. No node is inserted or replaced; no timeline entry is
    /// recorded.
    pub fn predict_upsert_outcome(
        &self,
        layer_id: &str,
        properties: &HashMap<String, Value>,
        non_diffable: &[&str],
    ) -> Result<(String, UpsertOutcome)> {
        let layer = self.layers.get(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;

        let canonical_id = match properties.get("canonical_id") {
            Some(Value::String(s)) => s.to_string(),
            _ => {
                return Err(Error::Core(elastane_core::Error::InvalidCanonicalId(
                    "missing canonical_id property".to_string(),
                )));
            }
        };

        check_commit_source(properties)?;

        if layer.node_by_canonical_id(&canonical_id)?.is_none() {
            return Ok((canonical_id, UpsertOutcome::Created));
        }

        let existing = layer.export_subgraph(&canonical_id)?;
        if diff_properties_match(&existing.properties, properties, non_diffable) {
            Ok((canonical_id, UpsertOutcome::Unchanged))
        } else {
            Ok((canonical_id, UpsertOutcome::Updated))
        }
    }

    /// Inserts an edge between every copy of the two IDs and records a node update entry for the source node.
    ///
    /// An insert that adds no edge records nothing. That happens when either end does not exist. On a stack that
    /// records, a source with no live copy is refused before anything is written, since no entry could carry its
    /// state. See [`Self::rewrite_retired_source_edge`].
    pub fn insert_edge(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
        actor: &str,
    ) -> Result<()> {
        let layer = self.writable_layer(layer_id, "insert edge")?;
        self.ensure_live_source(layer.as_ref(), from_canonical_id, edge_type)?;

        let before = layer
            .export_subgraph(from_canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let edges_before = count_edges(layer.as_ref(), from_canonical_id, to_canonical_id, edge_type)?;
        layer.insert_edge(from_canonical_id, to_canonical_id, edge_type, properties)?;
        if count_edges(layer.as_ref(), from_canonical_id, to_canonical_id, edge_type)? > edges_before {
            self.record_edge_update(layer.as_ref(), from_canonical_id, edge_type, actor, before)?;
        }
        Ok(())
    }

    /// Links an item to the `IngestionRun` that produced it, and records the link audit-only.
    ///
    /// An ingest run writes this edge from every item it touches, unchanged ones included, to a run node that is new
    /// each run. A fed entry on an unchanged item would re-feed it to every sync target on every run, and under a
    /// two-way `SourceWins` rule would overwrite the target's newer local edit with the source's unchanged copy. The
    /// entry is therefore audit-only whatever the transaction's mode, and the method has no branch on the upsert
    /// outcome that could route an item onto the fed form. A changed item needs no fed entry here, since its own
    /// Create or Update sits in the same transaction and the export carries the new edge.
    ///
    /// The method serves the one edge. It refuses any other edge type, and any target that is not an `IngestionRun`.
    /// An insert that adds no edge records nothing.
    pub fn insert_produced_by_edge(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        run_canonical_id: &str,
        edge_type: &str,
        actor: &str,
    ) -> Result<()> {
        const METHOD: &str = "insert_produced_by_edge";
        const RUN_LABEL: &str = "IngestionRun";
        if edge_type != "PRODUCED_BY" {
            return Err(Error::EdgeNotServed {
                method: METHOD,
                edge_type: edge_type.to_owned(),
                target: run_canonical_id.to_owned(),
                reason: "only the edge from an item to the ingestion run that produced it is served",
                instead: "insert_edge",
            });
        }

        let layer = self.writable_layer(layer_id, "insert edge")?;
        self.ensure_live_source(layer.as_ref(), from_canonical_id, edge_type)?;
        let runs = layer.execute_query_with_params(
            &format!("MATCH (r:{RUN_LABEL} {{canonical_id: $run}}) RETURN count(r)"),
            HashMap::from([("run".to_owned(), Value::String(run_canonical_id.into()))]),
        )?;
        if !matches!(runs.rows().first().and_then(|row| row.first()), Some(Value::Int64(n)) if *n > 0) {
            return Err(Error::EdgeNotServed {
                method: METHOD,
                edge_type: edge_type.to_owned(),
                target: run_canonical_id.to_owned(),
                reason: "the target is not an ingestion run in this layer",
                instead: "insert_edge",
            });
        }

        let before = layer
            .export_subgraph(from_canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let edges_before = count_edges(layer.as_ref(), from_canonical_id, run_canonical_id, edge_type)?;
        layer.insert_edge(from_canonical_id, run_canonical_id, edge_type, HashMap::new())?;
        if count_edges(layer.as_ref(), from_canonical_id, run_canonical_id, edge_type)? <= edges_before {
            return Ok(());
        }

        self.record_audit_only_in_fed_transaction(
            actor,
            layer.id(),
            ChangeAction::Update,
            from_canonical_id,
            before,
            || {
                layer
                    .export_subgraph(from_canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
            self.write_provenance.clone(),
        )
    }

    /// Refuses an edge write whose source has no live copy, before the write changes anything.
    ///
    /// An unaudited stack records nothing, so it has no entry to carry and writes freely.
    fn ensure_live_source(&self, layer: &dyn Layer, from_canonical_id: &str, edge_type: &str) -> Result<()> {
        if self.audit_mode == AuditMode::Unaudited || layer.node_by_canonical_id(from_canonical_id)?.is_some() {
            return Ok(());
        }
        Err(Error::EdgeSourceNotLive {
            layer_id: layer.id().as_str().to_owned(),
            canonical_id: from_canonical_id.to_owned(),
            edge_type: edge_type.to_owned(),
        })
    }

    /// Records the node update an edge change on `from_canonical_id` leaves, or refuses when the source has no live
    /// copy to carry the entry.
    fn record_edge_update(
        &self,
        layer: &dyn Layer,
        from_canonical_id: &str,
        edge_type: &str,
        actor: &str,
        before: Option<serde_json::Value>,
    ) -> Result<()> {
        self.ensure_live_source(layer, from_canonical_id, edge_type)?;
        self.record_timeline_entry(
            actor,
            layer.id(),
            ChangeAction::Update,
            from_canonical_id,
            before,
            || {
                layer
                    .export_subgraph(from_canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
        )
    }

    /// Adds an edge, recording the node update when the source has a live copy and rewriting raw when it has none.
    ///
    /// Merges and re-enrichment touch the edges of retired nodes too, and a retired node has nothing to record.
    pub(crate) fn insert_edge_or_rewrite(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
        actor: &str,
    ) -> Result<()> {
        if self.has_live_copy(layer_id, from_canonical_id)? {
            self.insert_edge(
                layer_id,
                from_canonical_id,
                to_canonical_id,
                edge_type,
                properties,
                actor,
            )
        } else {
            self.rewrite_retired_source_edge(
                layer_id,
                from_canonical_id,
                edge_type,
                EdgeRewrite::Insert {
                    to: to_canonical_id,
                    properties,
                },
            )
            .map(|_| ())
        }
    }

    /// Removes an edge by the same split as [`Self::insert_edge_or_rewrite`]. Returns the number of edges removed.
    pub(crate) fn remove_edge_or_rewrite(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        actor: &str,
    ) -> Result<u64> {
        if self.has_live_copy(layer_id, from_canonical_id)? {
            self.remove_edge(layer_id, from_canonical_id, to_canonical_id, edge_type, actor)
        } else {
            self.rewrite_retired_source_edge(
                layer_id,
                from_canonical_id,
                edge_type,
                EdgeRewrite::Remove { to: to_canonical_id },
            )
        }
    }

    fn has_live_copy(&self, layer_id: &str, canonical_id: &str) -> Result<bool> {
        let layer = self.layers.get(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;
        Ok(layer.node_by_canonical_id(canonical_id)?.is_some())
    }

    /// Writes an edge rewrite on a source that has no live copy in the layer, and records nothing.
    ///
    /// A merge re-anchors the edges of retired facts and entities too. A retired source has no live copy to export, and
    /// the outbox refuses a non-delete entry with no after-image. A sync target never sees a retired copy, since
    /// exports read live copies only. Readers that bypass the retired filter do see the rewrite: the provenance traces
    /// and the lineage walkers read a retired fact's edges. They see the retired source mentioning the survivor, and
    /// the timeline holds no entry for it. So the rewrite is written raw and no entry is filed.
    ///
    /// The method serves edge rewrites only, since [`EdgeRewrite`] has no node write. It refuses a source that has a
    /// live copy, since that rewrite is a change a reader sees and goes through [`Self::insert_edge`] or
    /// [`Self::remove_edge`]. Returns the number of edges written or removed.
    pub fn rewrite_retired_source_edge(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        edge_type: &str,
        rewrite: EdgeRewrite<'_>,
    ) -> Result<u64> {
        let layer = self.writable_layer(layer_id, "rewrite edge")?;
        if layer.node_by_canonical_id(from_canonical_id)?.is_some() {
            return Err(Error::LiveSourceEdgeRewrite {
                layer_id: layer_id.to_owned(),
                canonical_id: from_canonical_id.to_owned(),
            });
        }

        match rewrite {
            EdgeRewrite::Insert { to, properties } => {
                let edges_before = count_edges(layer.as_ref(), from_canonical_id, to, edge_type)?;
                layer.insert_edge(from_canonical_id, to, edge_type, properties)?;
                Ok(count_edges(layer.as_ref(), from_canonical_id, to, edge_type)?.saturating_sub(edges_before))
            }
            EdgeRewrite::Remove { to } => Ok(layer.remove_edge(from_canonical_id, to, edge_type)?),
        }
    }

    /// Hard-deletes every `from_canonical_id -[:edge_type]-> to_canonical_id`
    /// edge in `layer_id` and records a `ChangeAction::Update` timeline entry
    /// on the source node. Timeline recording is skipped when no edge was
    /// removed (policy matches [`Self::unretire_node`]: no spurious changelog
    /// entries on idempotent no-ops).
    ///
    /// Returns the number of edges removed. The underlying
    /// [`Layer::remove_edge`] does not filter on `retired_at`, so edges
    /// pointing at soft-marked targets (lineage's `SUPERSEDES` is the
    /// canonical case) are removable here.
    pub fn remove_edge(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        actor: &str,
    ) -> Result<u64> {
        let layer = self.writable_layer(layer_id, "remove edge")?;
        if count_edges(layer.as_ref(), from_canonical_id, to_canonical_id, edge_type)? == 0 {
            return Ok(0);
        }
        self.ensure_live_source(layer.as_ref(), from_canonical_id, edge_type)?;

        let before = layer
            .export_subgraph(from_canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let removed = layer.remove_edge(from_canonical_id, to_canonical_id, edge_type)?;
        if removed > 0 {
            self.record_edge_update(layer.as_ref(), from_canonical_id, edge_type, actor, before)?;
        }
        Ok(removed)
    }

    /// As [`Self::remove_edge`], removing only the edges that sit on the live copy of the source.
    ///
    /// An edge on a retired copy is history, and removing it would reach copies the caller has no reason to touch. The
    /// node update is recorded only when an edge was removed.
    pub fn remove_edge_from_live(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        actor: &str,
    ) -> Result<u64> {
        let layer = self.writable_layer(layer_id, "remove edge")?;

        let before = layer
            .export_subgraph(from_canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let removed = layer.remove_edge_from_live(from_canonical_id, to_canonical_id, edge_type)?;
        if removed > 0 {
            self.record_edge_update(layer.as_ref(), from_canonical_id, edge_type, actor, before)?;
        }
        Ok(removed)
    }

    /// Hard-deletes a single `(source_cid)-[:RELATES_TO {relation_type}]->(target_cid)`
    /// edge, matching the specific `relation_type` rather than every `RELATES_TO`
    /// edge between the pair.
    ///
    /// Unlike [`Self::remove_edge`], which matches on `(from, to, edge_type)`
    /// only, this filters on the `relation_type` edge property too: the same
    /// two entities can carry multiple `RELATES_TO` edges with distinct
    /// relation types (e.g. `OWNS` and `MANAGES`), and rejecting one must not
    /// delete the others. Records a `ChangeAction::Update` timeline entry on
    /// the source node when a matching edge was found and removed; a no-match
    /// is a silent `Ok(false)`, matching [`Self::remove_edge`]'s no-spurious-
    /// changelog-entry policy. A source with no live copy has its edge removed and records nothing.
    pub fn remove_relation_edge(
        &self,
        layer_id: &str,
        source_cid: &str,
        relation_type: &str,
        target_cid: &str,
        actor: &str,
    ) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "remove relation edge")?;

        let mut probe_params = HashMap::new();
        probe_params.insert("from_cid".to_owned(), Value::String(source_cid.into()));
        probe_params.insert("to_cid".to_owned(), Value::String(target_cid.into()));
        probe_params.insert("rt".to_owned(), Value::String(relation_type.into()));
        let probe = layer.execute_query_with_params(
            "MATCH (a {canonical_id: $from_cid})-[r:RELATES_TO]->(b {canonical_id: $to_cid}) \
             WHERE r.relation_type = $rt RETURN type(r)",
            probe_params,
        )?;
        if probe.is_empty() {
            return Ok(false);
        }
        let live = layer.node_by_canonical_id(source_cid)?.is_some();

        let before = layer
            .export_subgraph(source_cid)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());

        let mut delete_params = HashMap::new();
        delete_params.insert("from_cid".to_owned(), Value::String(source_cid.into()));
        delete_params.insert("to_cid".to_owned(), Value::String(target_cid.into()));
        delete_params.insert("rt".to_owned(), Value::String(relation_type.into()));
        layer.execute_query_with_params(
            "MATCH (a {canonical_id: $from_cid})-[r:RELATES_TO]->(b {canonical_id: $to_cid}) \
             WHERE r.relation_type = $rt DELETE r",
            delete_params,
        )?;

        // A source with no live copy has no entry to carry. This is the retired-source exemption of
        // `rewrite_retired_source_edge`, applied to a removal an operator asked for.
        if live {
            self.record_edge_update(layer.as_ref(), source_cid, "RELATES_TO", actor, before)?;
        }
        Ok(true)
    }

    /// Soft-deletes the live copy of a node and records a changelog entry when a timeline is configured.
    ///
    /// A retired copy of the same ID keeps its own `retired_at`. Returns `Ok(false)` when the ID has no live copy,
    /// and records nothing then.
    pub fn remove_node(&self, layer_id: &str, canonical_id: &str, actor: &str) -> Result<bool> {
        self.remove_node_at(layer_id, canonical_id, actor, None)
    }

    /// As [`Self::remove_node`], stamping `retired_at` with `write_time` (epoch milliseconds).
    ///
    /// `None` stamps the current time.
    pub fn remove_node_at(
        &self,
        layer_id: &str,
        canonical_id: &str,
        actor: &str,
        write_time: Option<i64>,
    ) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "remove")?;

        let before = layer
            .export_subgraph(canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let removed = layer.remove_node_at(canonical_id, write_time)?;
        if removed {
            self.record_timeline_entry(actor, layer.id(), ChangeAction::Delete, canonical_id, before, || None)?;
        }
        Ok(removed)
    }

    /// Inserts an edge between the live copies of two nodes and records a node update entry for the source node.
    ///
    /// Unlike [`Self::insert_edge`], a retired copy of either end gains no edge. Returns `Ok(false)` when either end
    /// has no live copy, and records nothing then.
    pub fn insert_edge_between_live(
        &self,
        layer_id: &str,
        from_canonical_id: &str,
        to_canonical_id: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
        actor: &str,
    ) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "insert edge")?;

        let before = layer
            .export_subgraph(from_canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let inserted = layer.insert_edge_between_live(from_canonical_id, to_canonical_id, edge_type, properties)?;
        if inserted {
            self.record_timeline_entry(
                actor,
                layer.id(),
                ChangeAction::Update,
                from_canonical_id,
                before,
                || {
                    layer
                        .export_subgraph(from_canonical_id)
                        .ok()
                        .and_then(|sg| serde_json::to_value(&sg.properties).ok())
                },
            )?;
        }
        Ok(inserted)
    }

    /// Inserts an edge between two node instances and records a node update entry for the source node.
    ///
    /// Each end is one copy named by `(canonical_id, inserted_at)`, live or retired. An older copy of either ID gains
    /// no edge. Returns `Ok(false)` when either end names no copy, and records nothing then.
    pub fn insert_edge_between_instances(
        &self,
        layer_id: &str,
        from: &NodeInstance<'_>,
        to: &NodeInstance<'_>,
        edge_type: &str,
        properties: HashMap<String, Value>,
        actor: &str,
    ) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "insert edge")?;

        let before = layer
            .export_subgraph(from.canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        let inserted = layer.insert_edge_between_instances(from, to, edge_type, properties)?;
        if inserted {
            self.record_timeline_entry(
                actor,
                layer.id(),
                ChangeAction::Update,
                from.canonical_id,
                before,
                || {
                    layer
                        .export_subgraph(from.canonical_id)
                        .ok()
                        .and_then(|sg| serde_json::to_value(&sg.properties).ok())
                },
            )?;
        }
        Ok(inserted)
    }

    /// Inverse of [`Self::remove_node`]: clears `retired_at` on the newest retired copy and records a
    /// `ChangeAction::Update` timeline entry with `actor`.
    ///
    /// Returns `Ok(true)` when a retired copy existed and was un-retired, `Ok(false)` otherwise. A live copy of the
    /// ID, or several retired copies tied on the newest retire time, is an error. The timeline entry is only recorded
    /// on success so an idempotent revive call produces no spurious changelog noise.
    pub fn unretire_node(&self, layer_id: &str, canonical_id: &str, actor: &str) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "revive")?;

        let unretired = layer.unretire_node(canonical_id)?;
        if unretired {
            self.record_timeline_entry(actor, layer.id(), ChangeAction::Update, canonical_id, None, || {
                layer
                    .export_subgraph(canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            })?;
        }
        Ok(unretired)
    }

    /// Scans all non-shared layers for a single `canonical_id`.
    ///
    /// The layer identified by `shared_layer_id` is excluded even if it
    /// contains the same node. Returned candidates are ordered by layer
    /// priority (lower value first). Retired and missing nodes are skipped.
    ///
    /// A page-owned ID is never a candidate, so the scan returns nothing for it.
    pub fn scan_consensus_candidates(
        &self,
        canonical_id: &str,
        shared_layer_id: &str,
    ) -> Result<Vec<ConsensusCandidate>> {
        if !self.layers.contains_key(shared_layer_id) {
            return Err(Error::LayerNotFound {
                id: shared_layer_id.to_owned(),
            });
        }
        if is_page_owned_id(canonical_id) {
            return Ok(Vec::new());
        }

        let mut candidates = Vec::new();

        for layer in self.layers_by_priority() {
            if layer.id().as_str() == shared_layer_id {
                continue;
            }

            let Some(_) = layer.node_by_canonical_id(canonical_id)? else {
                continue;
            };
            let subgraph = layer.export_subgraph(canonical_id)?;

            candidates.push(ConsensusCandidate {
                layer: layer.id().clone(),
                priority: layer.priority(),
                canonical_id: subgraph.canonical_id,
                label: subgraph.label,
                properties: subgraph.properties,
            });
        }

        Ok(candidates)
    }

    /// The layer a write primitive acts on, or the reason it must not write now.
    ///
    /// A transactional stack covers one layer, and a write to another would commit there on its own and file its audit
    /// entry under the wrong layer. An audited or audit-only stack writes only inside a transaction, since only the
    /// outbox commits an entry with its data. A transaction whose stack holds no timeline could not record the write
    /// either. Each refusal comes before any data changes.
    fn writable_layer(&self, layer_id: &str, operation: &str) -> Result<&Arc<dyn Layer>> {
        let layer = self.layers.get(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;
        if let Some(transaction_layer) = &self.transaction_layer
            && transaction_layer != layer_id
        {
            return Err(Error::WrongTransactionLayer {
                transaction_layer: transaction_layer.clone(),
                target_layer: layer_id.to_owned(),
            });
        }
        if self.audit_mode != AuditMode::Unaudited && self.transaction_layer.is_none() {
            return Err(Error::AuditOutsideTransaction {
                operation: operation.to_owned(),
                layer_id: layer_id.to_owned(),
                mode: self.audit_mode.name(),
            });
        }
        if self.audit_mode != AuditMode::Unaudited && self.outbox.is_none() {
            return Err(Error::AuditUnavailable {
                operation: operation.to_owned(),
                layer_id: layer_id.to_owned(),
                mode: self.audit_mode.name(),
            });
        }
        Ok(layer)
    }

    /// Records the audit entry of a write, or refuses the write when the stack cannot record it.
    ///
    /// The entry goes to the transaction layer's outbox, so it commits with the data. The transaction covers one layer
    /// only, and a write to any other layer is refused here. A stack outside a transaction has no outbox, so it
    /// refuses.
    fn record_timeline_entry<F>(
        &self,
        actor: &str,
        layer_id: &LayerId,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Option<serde_json::Value>,
    {
        self.record_entry_with(
            actor,
            layer_id,
            action,
            entity_id,
            before,
            after,
            self.write_provenance.clone(),
        )
    }

    /// As [`Self::record_timeline_entry`], with the provenance the entry carries given.
    ///
    /// The transfer family records system-autonomous entries that carry no grant provenance, whatever the stack holds.
    // The arguments are the fields of one entry. They pass straight through to the outbox sink.
    #[allow(clippy::too_many_arguments)]
    fn record_entry_with<F>(
        &self,
        actor: &str,
        layer_id: &LayerId,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: F,
        provenance: Option<WriteProvenance>,
    ) -> Result<()>
    where
        F: FnOnce() -> Option<serde_json::Value>,
    {
        self.record_entry_in(
            EntryForm::PerMode,
            actor,
            layer_id,
            action,
            entity_id,
            before,
            after,
            provenance,
        )
    }

    /// Records an entry the change feed never serves, whatever the stack's mode.
    ///
    /// This is the per-call audit-only form, for a write inside a fed transaction that must not echo over a sync rule.
    /// It is confined to two named methods that each serve one write kind: [`Self::insert_produced_by_edge`], for the
    /// ingest `PRODUCED_BY` edge, and [`Self::set_server_keys`], for a source coordinate on a copy that carries sync
    /// source stamps. No other method calls it. A third caller is a decision to make in review.
    // The arguments are the fields of one entry. They pass straight through to the outbox sink.
    #[allow(clippy::too_many_arguments)]
    fn record_audit_only_in_fed_transaction<F>(
        &self,
        actor: &str,
        layer_id: &LayerId,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: F,
        provenance: Option<WriteProvenance>,
    ) -> Result<()>
    where
        F: FnOnce() -> Option<serde_json::Value>,
    {
        self.record_entry_in(
            EntryForm::AuditOnly,
            actor,
            layer_id,
            action,
            entity_id,
            before,
            after,
            provenance,
        )
    }

    // The arguments are the fields of one entry plus its form. They pass straight through to the outbox sink.
    #[allow(clippy::too_many_arguments)]
    fn record_entry_in<F>(
        &self,
        form: EntryForm,
        actor: &str,
        layer_id: &LayerId,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: F,
        provenance: Option<WriteProvenance>,
    ) -> Result<()>
    where
        F: FnOnce() -> Option<serde_json::Value>,
    {
        if let Some(transaction_layer) = &self.transaction_layer
            && transaction_layer != layer_id.as_str()
        {
            return Err(Error::WrongTransactionLayer {
                transaction_layer: transaction_layer.clone(),
                target_layer: layer_id.as_str().to_owned(),
            });
        }
        if self.audit_mode == AuditMode::Unaudited {
            return Ok(());
        }
        let Some(sink) = &self.outbox else {
            return Err(if self.transaction_layer.is_none() {
                Error::AuditOutsideTransaction {
                    operation: action.to_string(),
                    layer_id: layer_id.as_str().to_owned(),
                    mode: self.audit_mode.name(),
                }
            } else {
                Error::AuditUnavailable {
                    operation: action.to_string(),
                    layer_id: layer_id.as_str().to_owned(),
                    mode: self.audit_mode.name(),
                }
            });
        };

        let layer = self.get_layer(&sink.layer_id).expect("outbox target exists");
        match form {
            EntryForm::AuditOnly => sink.record_as(true, layer, actor, action, entity_id, before, after(), provenance),
            EntryForm::PerMode => sink.record(layer, actor, action, entity_id, before, after(), provenance),
        }
        Ok(())
    }

    /// Records the entry of a transfer-family write into `target`, reading the after-image through the same layer.
    ///
    /// Inside a transaction `target` is the transaction's layer, so the after-image comes from its session. The entry
    /// carries no grant provenance. A failed read of the after-image fails the transaction.
    fn record_transfer(
        &self,
        target: &dyn Layer,
        actor: &str,
        action: ChangeAction,
        canonical_id: &str,
        before: Option<serde_json::Value>,
    ) -> Result<()> {
        self.record_entry_with(
            actor,
            target.id(),
            action,
            canonical_id,
            before,
            || {
                target
                    .export_subgraph(canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
            None,
        )
    }

    /// Evaluates quorum consensus for a single `canonical_id` across all
    /// non-shared layers.
    ///
    /// This method is side-effect free. It returns the strongest agreement
    /// group, whether quorum was met, and any dissenting layers when the
    /// configured quorum succeeds.
    pub fn evaluate_consensus(
        &self,
        canonical_id: &str,
        shared_layer_id: &str,
        config: ConsensusConfig,
    ) -> Result<ConsensusDecision> {
        ensure_not_page_owned(canonical_id)?;
        let candidates = self.scan_consensus_candidates(canonical_id, shared_layer_id)?;
        Ok(build_decision(canonical_id, &candidates, config))
    }

    /// Produces a structured conflict report for a single `canonical_id`,
    /// exposing every agreement group with its label, normalized properties,
    /// and member layers.
    ///
    /// This method is side-effect free. The embedded
    /// [`ConsensusDecision`] is identical to the one returned by
    /// [`evaluate_consensus`](Self::evaluate_consensus) for the same inputs.
    pub fn report_conflicts(
        &self,
        canonical_id: &str,
        shared_layer_id: &str,
        config: ConsensusConfig,
    ) -> Result<ConflictReport> {
        ensure_not_page_owned(canonical_id)?;
        let candidates = self.scan_consensus_candidates(canonical_id, shared_layer_id)?;
        let total_layers = candidates.len();
        let decision = build_decision(canonical_id, &candidates, config);

        if candidates.is_empty() {
            return Ok(ConflictReport {
                canonical_id: canonical_id.to_owned(),
                total_layers,
                config,
                quorum_met: false,
                groups: Vec::new(),
                decision,
            });
        }

        let mut groups = group_consensus_candidates(&candidates);
        sort_consensus_groups(&mut groups);

        let agreement_groups: Vec<AgreementGroup> = groups
            .into_iter()
            .enumerate()
            .map(|(i, group)| AgreementGroup {
                label: group.label,
                properties: group.properties,
                layers: group.candidates.iter().map(|c| c.layer.clone()).collect(),
                layer_count: group.candidates.len(),
                is_winner: i == 0,
            })
            .collect();

        Ok(ConflictReport {
            canonical_id: canonical_id.to_owned(),
            total_layers,
            config,
            quorum_met: decision.quorum_met,
            groups: agreement_groups,
            decision,
        })
    }

    /// Promotes a node from a higher-priority-number (lower-priority) layer to
    /// a lower-priority-number (higher-priority) layer.
    ///
    /// Uses copy semantics: the source node is not deleted. Returns an
    /// [`ImportResult`] that includes any edges dropped because their targets
    /// did not exist in the destination layer.
    pub fn promote(
        &mut self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
    ) -> Result<ImportResult> {
        self.transfer(
            canonical_id,
            source_layer_id,
            target_layer_id,
            actor,
            TransferDirection::Promote,
        )
    }

    /// Demotes a node from a lower-priority-number (higher-priority) layer to
    /// a higher-priority-number (lower-priority) layer.
    ///
    /// Uses copy semantics: the source node is not deleted. Returns an
    /// [`ImportResult`] that includes any edges dropped because their targets
    /// did not exist in the destination layer.
    pub fn demote(
        &mut self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
    ) -> Result<ImportResult> {
        self.transfer(
            canonical_id,
            source_layer_id,
            target_layer_id,
            actor,
            TransferDirection::Demote,
        )
    }

    /// Evaluates consensus for a `canonical_id` and, if quorum is met,
    /// promotes the winning version from the highest-priority agreeing layer
    /// to the shared layer.
    ///
    /// Returns `Ok(None)` when quorum is not met (no promotion performed).
    /// Returns `Ok(Some((decision, result)))` on successful promotion.
    ///
    /// The promoted node's provenance includes `_provenance_agreeing_layers`
    /// and `_provenance_dissenting_layers` for auditability.
    pub fn promote_by_consensus(
        &mut self,
        canonical_id: &str,
        shared_layer_id: &str,
        config: ConsensusConfig,
        actor: &str,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        ensure_not_page_owned(canonical_id)?;
        let decision = self.evaluate_consensus(canonical_id, shared_layer_id, config)?;
        if !decision.quorum_met {
            return Ok(None);
        }

        let write = self.begin_write(shared_layer_id)?;
        let result = write.promote_decided(canonical_id, shared_layer_id, &decision, actor)?;
        write.finish()?;
        Ok(Some((decision, result)))
    }

    /// Imports the winning version of a decided consensus into `target_layer_id` and records the promotion.
    ///
    /// The caller owns the target's write transaction. The source is read from the committed layer.
    fn promote_decided(
        &self,
        canonical_id: &str,
        target_layer_id: &str,
        decision: &ConsensusDecision,
        actor: &str,
    ) -> Result<ImportResult> {
        let target = self.writable_layer(target_layer_id, "promote by consensus")?;

        let source_layer_id = decision
            .agreeing_layers
            .first()
            .expect("quorum_met requires at least one agreeing layer");

        let source = self
            .layers
            .get(source_layer_id.as_str())
            .ok_or_else(|| Error::LayerNotFound {
                id: source_layer_id.as_str().to_owned(),
            })?;

        let subgraph = source.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: source_layer_id.as_str().to_owned(),
            },
            other => Error::Core(other),
        })?;

        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;

        let mut provenance = Provenance::new(source.id().clone(), actor, now_millis);
        provenance.promoted_from = Some(source.id().clone());
        provenance.promoted_by = Some(actor.to_owned());
        provenance.transferred_at = Some(now_millis);
        provenance.agreeing_layers = decision.agreeing_layers.clone();
        provenance.dissenting_layers = decision.dissenting_layers.clone();

        let result = target.import_subgraph(
            &subgraph,
            &ImportMetadata {
                provenance: Some(provenance),
                sync: None,
            },
        )?;

        self.record_transfer(
            target.as_ref(),
            actor,
            ChangeAction::ConsensusPromote {
                from: source.id().clone(),
                to: target.id().clone(),
            },
            canonical_id,
            serde_json::to_value(&subgraph.properties).ok(),
        )?;

        Ok(result)
    }

    // ── Tier-aware consensus methods ──────────────────────────────

    /// Evaluates consensus for a single `canonical_id` using the threshold
    /// configured for the given tier.
    ///
    /// Falls back to [`TierConfig::default()`](elastane_core::TierConfig) (K=2)
    /// when the tier has no explicit configuration.
    pub fn evaluate_consensus_for_tier(
        &self,
        canonical_id: &str,
        shared_layer_id: &str,
        tier: &TierName,
    ) -> Result<ConsensusDecision> {
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.evaluate_consensus(canonical_id, shared_layer_id, config)
    }

    /// Produces a conflict report using the threshold configured for the given
    /// tier.
    pub fn report_conflicts_for_tier(
        &self,
        canonical_id: &str,
        shared_layer_id: &str,
        tier: &TierName,
    ) -> Result<ConflictReport> {
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.report_conflicts(canonical_id, shared_layer_id, config)
    }

    /// Promotes a node by consensus using the threshold configured for the
    /// given tier.
    pub fn promote_by_consensus_for_tier(
        &mut self,
        canonical_id: &str,
        shared_layer_id: &str,
        tier: &TierName,
        actor: &str,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.promote_by_consensus(canonical_id, shared_layer_id, config, actor)
    }

    // ── Context-scoped consensus methods ─────────────────────────

    /// Returns a reference to the context tree, or an error if not configured.
    fn require_context_tree(&self) -> Result<&ContextTree> {
        self.context_tree.as_ref().ok_or(Error::ContextTreeNotConfigured)
    }

    /// Scans sibling layers in the context tree for a single `canonical_id`.
    ///
    /// Given `trigger_layer_id` (the layer where a write occurred), this
    /// method finds its siblings in the context tree (layers sharing the
    /// same parent) and scans only those siblings plus the trigger layer
    /// itself. The parent layer is excluded.
    ///
    /// Returned candidates are ordered by layer priority (lower value first).
    /// Retired and missing nodes are skipped.
    ///
    /// A page-owned ID is never a candidate, so the scan returns nothing for it.
    pub fn scan_consensus_candidates_in_context(
        &self,
        canonical_id: &str,
        trigger_layer_id: &str,
    ) -> Result<Vec<ConsensusCandidate>> {
        let tree = self.require_context_tree()?;
        let trigger_lid = LayerId::new(trigger_layer_id)?;
        if is_page_owned_id(canonical_id) {
            return Ok(Vec::new());
        }

        let siblings = tree.siblings(&trigger_lid)?;
        let mut participants: HashSet<&str> = siblings.iter().map(|id| id.as_str()).collect();
        participants.insert(trigger_layer_id);

        let mut candidates = Vec::new();

        for layer in self.layers_by_priority() {
            if !participants.contains(layer.id().as_str()) {
                continue;
            }

            let Some(_) = layer.node_by_canonical_id(canonical_id)? else {
                continue;
            };
            let subgraph = layer.export_subgraph(canonical_id)?;

            candidates.push(ConsensusCandidate {
                layer: layer.id().clone(),
                priority: layer.priority(),
                canonical_id: subgraph.canonical_id,
                label: subgraph.label,
                properties: subgraph.properties,
            });
        }

        Ok(candidates)
    }

    /// Evaluates quorum consensus for a single `canonical_id` scoped to
    /// sibling layers of the trigger layer in the context tree.
    ///
    /// This method is side-effect free.
    pub fn evaluate_consensus_in_context(
        &self,
        canonical_id: &str,
        trigger_layer_id: &str,
        config: ConsensusConfig,
    ) -> Result<ConsensusDecision> {
        let candidates = self.scan_consensus_candidates_in_context(canonical_id, trigger_layer_id)?;
        Ok(build_decision(canonical_id, &candidates, config))
    }

    /// Evaluates context-scoped consensus using the threshold configured for
    /// the trigger layer's tier (looked up from the context tree).
    ///
    /// This is the operator-facing entry (`db materialize dry-run`). It refuses a page-owned ID, so an empty scan
    /// cannot read as "quorum not met".
    pub fn evaluate_consensus_in_context_for_tier(
        &self,
        canonical_id: &str,
        trigger_layer_id: &str,
    ) -> Result<ConsensusDecision> {
        ensure_not_page_owned(canonical_id)?;
        let tree = self.require_context_tree()?;
        let trigger_lid = LayerId::new(trigger_layer_id)?;
        let tier = tree.tier_of(&trigger_lid)?;
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.evaluate_consensus_in_context(canonical_id, trigger_layer_id, config)
    }

    /// Produces a structured conflict report scoped to sibling layers
    /// in the context tree.
    pub fn report_conflicts_in_context(
        &self,
        canonical_id: &str,
        trigger_layer_id: &str,
        config: ConsensusConfig,
    ) -> Result<ConflictReport> {
        ensure_not_page_owned(canonical_id)?;
        let candidates = self.scan_consensus_candidates_in_context(canonical_id, trigger_layer_id)?;
        let total_layers = candidates.len();
        let decision = build_decision(canonical_id, &candidates, config);

        if candidates.is_empty() {
            return Ok(ConflictReport {
                canonical_id: canonical_id.to_owned(),
                total_layers,
                config,
                quorum_met: false,
                groups: Vec::new(),
                decision,
            });
        }

        let mut groups = group_consensus_candidates(&candidates);
        sort_consensus_groups(&mut groups);

        let agreement_groups: Vec<AgreementGroup> = groups
            .into_iter()
            .enumerate()
            .map(|(i, group)| AgreementGroup {
                label: group.label,
                properties: group.properties,
                layers: group.candidates.iter().map(|c| c.layer.clone()).collect(),
                layer_count: group.candidates.len(),
                is_winner: i == 0,
            })
            .collect();

        Ok(ConflictReport {
            canonical_id: canonical_id.to_owned(),
            total_layers,
            config,
            quorum_met: decision.quorum_met,
            groups: agreement_groups,
            decision,
        })
    }

    /// Produces a context-scoped conflict report using the threshold
    /// configured for the trigger layer's tier.
    ///
    /// This is the operator-facing entry (`db materialize status`). It refuses a page-owned ID, for the same reason
    /// as the evaluation above.
    pub fn report_conflicts_in_context_for_tier(
        &self,
        canonical_id: &str,
        trigger_layer_id: &str,
    ) -> Result<ConflictReport> {
        ensure_not_page_owned(canonical_id)?;
        let tree = self.require_context_tree()?;
        let trigger_lid = LayerId::new(trigger_layer_id)?;
        let tier = tree.tier_of(&trigger_lid)?;
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.report_conflicts_in_context(canonical_id, trigger_layer_id, config)
    }

    /// Resolves the materialization target for a set of agreeing layers.
    ///
    /// The target is the nearest common ancestor of all agreeing layers in the
    /// context tree. Returns the ancestor [`LayerId`], or an error if the
    /// layers have no shared ancestor (different roots in a forest) or if the
    /// ancestor is one of the agreeing layers themselves.
    pub fn resolve_materialization_target(&self, canonical_id: &str, agreeing_layers: &[LayerId]) -> Result<LayerId> {
        let tree = self.require_context_tree()?;
        let refs: Vec<&LayerId> = agreeing_layers.iter().collect();
        let ancestor = tree
            .nearest_common_ancestor(&refs)?
            .ok_or_else(|| Error::NoSharedAncestor {
                canonical_id: canonical_id.to_owned(),
            })?;

        if agreeing_layers.iter().any(|l| l == &ancestor) {
            return Err(Error::NoParentLayer {
                id: ancestor.as_str().to_owned(),
            });
        }

        if !self.layers.contains_key(ancestor.as_str()) {
            return Err(Error::LayerNotFound {
                id: ancestor.as_str().to_owned(),
            });
        }

        Ok(ancestor)
    }

    /// Evaluates context-scoped consensus and, if quorum is met, promotes
    /// the winning version to the nearest shared ancestor of the agreeing
    /// layers in the context tree.
    ///
    /// The target layer is determined by
    /// [`resolve_materialization_target`](Self::resolve_materialization_target).
    /// Returns an error if the agreeing layers have no shared ancestor.
    pub fn promote_by_consensus_in_context(
        &mut self,
        canonical_id: &str,
        trigger_layer_id: &str,
        config: ConsensusConfig,
        actor: &str,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        ensure_not_page_owned(canonical_id)?;
        let decision = self.evaluate_consensus_in_context(canonical_id, trigger_layer_id, config)?;
        if !decision.quorum_met {
            return Ok(None);
        }

        let target_lid = self.resolve_materialization_target(canonical_id, &decision.agreeing_layers)?;

        let write = self.begin_write(target_lid.as_str())?;
        let result = write.promote_decided(canonical_id, target_lid.as_str(), &decision, actor)?;
        write.finish()?;
        Ok(Some((decision, result)))
    }

    /// Promotes by context-scoped consensus using the threshold configured for
    /// the trigger layer's tier.
    pub fn promote_by_consensus_in_context_for_tier(
        &mut self,
        canonical_id: &str,
        trigger_layer_id: &str,
        actor: &str,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        let tree = self.require_context_tree()?;
        let trigger_lid = LayerId::new(trigger_layer_id)?;
        let tier = tree.tier_of(&trigger_lid)?;
        let config = self.tier_configs.get(tier).to_consensus_config();
        self.promote_by_consensus_in_context(canonical_id, trigger_layer_id, config, actor)
    }

    /// Materializes an entity by consensus: detects agreement among sibling
    /// layers, resolves the nearest shared ancestor as the target, and creates
    /// a new entity with materialization provenance.
    ///
    /// After the initial materialization, cascades upward through the tier
    /// hierarchy: the target layer becomes a trigger for consensus detection
    /// among its own siblings at the next tier up. Cascading continues until
    /// quorum is not met, the root is reached, or a re-entrancy guard blocks.
    ///
    /// Uses the tier's configured [`MaterializationStrategy`] to determine
    /// content: `CopyWinner` takes the highest-priority agreeing layer's
    /// version, `LlmSynthesis` calls the provided `synthesizer`.
    ///
    /// A per-(canonical_id, tier) re-entrancy guard prevents the same
    /// materialization from being triggered recursively at the same tier.
    ///
    /// This is the manual, on-demand entry (`elastane db materialize trigger`).
    /// It is never gated by the per-tier `auto_materialize` control; a deliberate
    /// operator action always promotes. The automatic on-write trigger is
    /// [`auto_materialize_on_write`](Self::auto_materialize_on_write).
    ///
    /// A page-owned ID is refused with [`Error::PageOwnedId`], before any scan runs.
    ///
    /// Returns `Ok(None)` when quorum is not met or the guard is already held.
    pub fn materialize_by_consensus(
        &mut self,
        canonical_id: &str,
        trigger_layer_id: &str,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
    ) -> Result<Option<CascadeMaterializationResult>> {
        self.materialize_by_consensus_inner(canonical_id, trigger_layer_id, actor, synthesizer, false)
    }

    /// Automatic on-write materialization trigger, gated by the per-tier
    /// `auto_materialize` control.
    ///
    /// Behaves like [`materialize_by_consensus`](Self::materialize_by_consensus)
    /// but every step — the initial materialization and each cascade step — is
    /// suppressed unless the tier it would promote *into* has `auto_materialize`
    /// enabled. The destination tier is the parent tier of the triggering layer,
    /// so the gate is checked before any consensus scan runs. Disabling an
    /// intermediate tier stops the cascade at that tier.
    ///
    /// A page-owned ID is skipped with a log line and returns `Ok(None)`, so the write that triggered this never fails.
    ///
    /// Returns `Ok(None)` when the gate is closed, quorum is not met, or the
    /// guard is already held.
    pub fn auto_materialize_on_write(
        &mut self,
        canonical_id: &str,
        trigger_layer_id: &str,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
    ) -> Result<Option<CascadeMaterializationResult>> {
        self.materialize_by_consensus_inner(canonical_id, trigger_layer_id, actor, synthesizer, true)
    }

    /// Returns whether automatic materialization is permitted into the tier a
    /// write to `layer` would promote toward — the tier of that layer's parent
    /// in the context tree. A root layer has no parent and nowhere to promote,
    /// so the gate reads closed.
    fn auto_gate_open(&self, tree: &ContextTree, layer: &LayerId) -> Result<bool> {
        match tree.parent_of(layer)? {
            Some(parent) => Ok(self.tier_configs.get(tree.tier_of(parent)?).auto_materialize),
            None => Ok(false),
        }
    }

    /// Shared body of the manual and automatic materialization entries.
    ///
    /// When `honor_auto_gate` is set, the initial step and each cascade step are
    /// gated by the destination tier's `auto_materialize` control; otherwise the
    /// gate is ignored and every step runs (the manual path).
    fn materialize_by_consensus_inner(
        &mut self,
        canonical_id: &str,
        trigger_layer_id: &str,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
        honor_auto_gate: bool,
    ) -> Result<Option<CascadeMaterializationResult>> {
        // A page-owned ID never promotes. This runs before the gate and before any scan, so the manual path fails loudly
        // and the automatic path never fails the write that triggered it.
        if let Err(refusal) = ensure_not_page_owned(canonical_id) {
            if honor_auto_gate {
                info!(
                    canonical_id,
                    trigger_layer_id, "skipping automatic materialization of a page-owned ID"
                );
                return Ok(None);
            }
            return Err(refusal);
        }

        // Each tier is its own transaction, so the walk reads the tree and the tier configuration from copies.
        let tree = self.require_context_tree()?.clone();
        let trigger_lid = LayerId::new(trigger_layer_id)?;

        // Gate the initial step on the destination (parent) tier before running
        // any consensus scan, so the default-off path stays cheap.
        if honor_auto_gate && !self.auto_gate_open(&tree, &trigger_lid)? {
            return Ok(None);
        }

        let config = self.tier_configs.get(tree.tier_of(&trigger_lid)?).to_consensus_config();

        let decision = self.evaluate_consensus_in_context(canonical_id, trigger_layer_id, config)?;
        if !decision.quorum_met {
            return Ok(None);
        }

        let (first_decision, first_import) =
            match self.materialize_tier(canonical_id, &tree, &trigger_lid, &decision, synthesizer, actor)? {
                Some(pair) => pair,
                None => return Ok(None),
            };

        let mut tiers = vec![(first_decision.clone(), first_import)];
        let mut current_trigger = self.resolve_materialization_target(canonical_id, &first_decision.agreeing_layers)?;

        // Cascade upward: the target of the previous materialization becomes
        // the trigger for consensus detection at the next tier up.
        loop {
            // Stop if current_trigger is a root (no parent → nowhere to cascade).
            if tree.parent_of(&current_trigger)?.is_none() {
                break;
            }

            // Gate this cascade step on the tier it would promote into.
            if honor_auto_gate && !self.auto_gate_open(&tree, &current_trigger)? {
                break;
            }

            let cascade_config = self
                .tier_configs
                .get(tree.tier_of(&current_trigger)?)
                .to_consensus_config();

            let cascade_decision =
                self.evaluate_consensus_in_context(canonical_id, current_trigger.as_str(), cascade_config)?;
            if !cascade_decision.quorum_met {
                break;
            }

            match self.materialize_tier(
                canonical_id,
                &tree,
                &current_trigger,
                &cascade_decision,
                synthesizer,
                actor,
            )? {
                Some((dec, imp)) => {
                    let next_target = self.resolve_materialization_target(canonical_id, &dec.agreeing_layers)?;
                    tiers.push((dec, imp));
                    current_trigger = next_target;
                }
                None => break,
            }
        }

        Ok(Some(CascadeMaterializationResult { tiers }))
    }

    /// Materializes one tier's decision in a transaction on the tier's target layer.
    ///
    /// Returns `None` when the tier's re-entrancy guard is already held.
    fn materialize_tier(
        &mut self,
        canonical_id: &str,
        tree: &ContextTree,
        trigger: &LayerId,
        decision: &ConsensusDecision,
        synthesizer: Option<&dyn ContentSynthesizer>,
        actor: &str,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        let tier = tree.tier_of(trigger)?.clone();
        let target_lid = self.resolve_materialization_target(canonical_id, &decision.agreeing_layers)?;

        let write = self.begin_write(target_lid.as_str())?;
        let outcome = write.guarded_materialize(canonical_id, &tier, decision, synthesizer, actor, &HashMap::new())?;
        write.finish()?;
        Ok(outcome)
    }

    /// Takes the tier's re-entrancy guard, materializes, and releases the guard however the materialization ends.
    ///
    /// Returns `None` when another materialization of the same ID already holds the guard at this tier.
    fn guarded_materialize(
        &self,
        canonical_id: &str,
        tier: &TierName,
        decision: &ConsensusDecision,
        synthesizer: Option<&dyn ContentSynthesizer>,
        actor: &str,
        preserved_certification: &HashMap<String, Value>,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        let guard_key = (canonical_id.to_owned(), tier.as_str().to_owned());
        if !self.materialization_guards.lock().unwrap().insert(guard_key.clone()) {
            return Ok(None);
        }

        let strategy = self.tier_configs.get(tier).materialization_strategy;
        let result = self.do_materialize(
            canonical_id,
            decision,
            strategy,
            synthesizer,
            actor,
            preserved_certification,
        );

        self.materialization_guards.lock().unwrap().remove(&guard_key);
        result
    }

    /// Internal helper that performs the actual materialization after consensus
    /// has been confirmed and the re-entrancy guard acquired.
    ///
    /// It writes the target through the caller's write transaction on that layer.
    fn do_materialize(
        &self,
        canonical_id: &str,
        decision: &ConsensusDecision,
        strategy: MaterializationStrategy,
        synthesizer: Option<&dyn ContentSynthesizer>,
        actor: &str,
        preserved_certification: &HashMap<String, Value>,
    ) -> Result<Option<(ConsensusDecision, ImportResult)>> {
        ensure_not_page_owned(canonical_id)?;
        let target_lid = self.resolve_materialization_target(canonical_id, &decision.agreeing_layers)?;
        self.writable_layer(target_lid.as_str(), "materialize")?;

        // Build the subgraph content based on strategy.
        let mut subgraph = match strategy {
            MaterializationStrategy::CopyWinner => {
                let source_layer_id = decision
                    .agreeing_layers
                    .first()
                    .expect("quorum_met requires at least one agreeing layer");
                let source = self
                    .layers
                    .get(source_layer_id.as_str())
                    .ok_or_else(|| Error::LayerNotFound {
                        id: source_layer_id.as_str().to_owned(),
                    })?;
                source.export_subgraph(canonical_id).map_err(|e| match e {
                    elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                        canonical_id: canonical_id.to_owned(),
                        layer_id: source_layer_id.as_str().to_owned(),
                    },
                    other => Error::Core(other),
                })?
            }
            MaterializationStrategy::LlmSynthesis => {
                let synth = synthesizer.ok_or(Error::SynthesizerRequired)?;
                let mut source_subgraphs = Vec::new();
                for layer_id in &decision.agreeing_layers {
                    let layer = self.layers.get(layer_id.as_str()).ok_or_else(|| Error::LayerNotFound {
                        id: layer_id.as_str().to_owned(),
                    })?;
                    let sg = layer.export_subgraph(canonical_id).map_err(|e| match e {
                        elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                            canonical_id: canonical_id.to_owned(),
                            layer_id: layer_id.as_str().to_owned(),
                        },
                        other => Error::Core(other),
                    })?;
                    source_subgraphs.push(sg);
                }
                let refs: Vec<&_> = source_subgraphs.iter().collect();
                synth.synthesize(&refs).map_err(Error::Core)?
            }
        };

        // A materialized fact carries only its own certification, never a
        // source's. Strip any `_certification_*` copied in from the winning
        // source, then re-apply the target's preserved certification (empty on
        // first materialization). The content fingerprint then decides whether a
        // preserved certification stays current or goes stale against the
        // refreshed content.
        subgraph.properties.retain(|k, _| !k.starts_with("_certification_"));
        for (k, v) in preserved_certification {
            subgraph.properties.insert(k.clone(), v.clone());
        }

        let target = self
            .layers
            .get(target_lid.as_str())
            .ok_or_else(|| Error::LayerNotFound {
                id: target_lid.as_str().to_owned(),
            })?;

        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;

        let mut provenance = Provenance::new(target_lid.clone(), actor, now_millis);
        provenance.transferred_at = Some(now_millis);
        provenance.agreeing_layers = decision.agreeing_layers.clone();
        provenance.dissenting_layers = decision.dissenting_layers.clone();
        provenance.materialized_from = decision.agreeing_layers.clone();
        provenance.materialization_type = Some("consensus".to_owned());

        let import_result = target.import_subgraph(
            &subgraph,
            &ImportMetadata {
                provenance: Some(provenance),
                sync: None,
            },
        )?;

        self.record_transfer(
            target.as_ref(),
            actor,
            ChangeAction::Materialize {
                sources: decision.agreeing_layers.clone(),
                target: target.id().clone(),
            },
            canonical_id,
            serde_json::to_value(&subgraph.properties).ok(),
        )?;

        Ok(Some((decision.clone(), import_result)))
    }

    /// Retires the materialized copy of `canonical_id` in `layer_id` and records a Delete.
    ///
    /// Rematerialization retires a stale copy even when no new copy follows: when consensus broke, when a cascade tier
    /// lost quorum, and when the tier's guard is held. The caller owns the layer's write transaction.
    fn retire_materialized(&self, layer_id: &str, canonical_id: &str, actor: &str) -> Result<()> {
        self.remove_node(layer_id, canonical_id, actor)?;
        Ok(())
    }

    /// Re-evaluates consensus after a source entity has been updated.
    ///
    /// When a source entity is modified, this method checks whether consensus
    /// still holds among the source layer's siblings:
    ///
    /// - **Agreement holds**: the materialized entity in the parent layer is
    ///   replaced with fresh content (using the configured content strategy)
    ///   and cascading re-materialization propagates upward.
    /// - **Agreement breaks**: the materialized entity is retired (soft delete
    ///   via `retired_at`) and retirement cascades upward through any parent
    ///   tiers where quorum is now broken.
    ///
    /// A page-owned ID is refused with [`Error::PageOwnedId`].
    ///
    /// Returns [`RematerializationOutcome::NoChange`] if no materialized entity
    /// existed for this `canonical_id` in the parent layer.
    pub fn rematerialize_on_update(
        &mut self,
        canonical_id: &str,
        updated_layer_id: &str,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
    ) -> Result<RematerializationOutcome> {
        // The scan skips page-owned IDs, so without this check a page-owned copy would read as broken consensus and be
        // removed.
        ensure_not_page_owned(canonical_id)?;
        // Each tier is its own transaction, so the walk reads the tree from a copy.
        let tree = self.require_context_tree()?.clone();
        let updated_lid = LayerId::new(updated_layer_id)?;

        // Walk upward from the updated layer, checking each parent for a
        // materialized entity that may need updating or retiring.
        let mut current_lid = updated_lid;
        let mut retired_layers = Vec::new();

        while let Some(parent) = tree.parent_of(&current_lid)?.cloned() {
            let Some(parent_layer) = self.layers.get(parent.as_str()) else {
                break;
            };

            // Check if a materialized entity exists in the parent.
            if parent_layer.node_by_canonical_id(canonical_id)?.is_none() {
                break; // no materialized entity at this level
            }

            // Re-evaluate consensus among the updated layer's tier siblings.
            let config = self.tier_configs.get(tree.tier_of(&current_lid)?).to_consensus_config();
            let decision = self.evaluate_consensus_in_context(canonical_id, current_lid.as_str(), config)?;

            if !decision.quorum_met {
                // Consensus broke — retire the materialized entity and continue
                // checking upward (retirement may cascade).
                let write = self.begin_write(parent.as_str())?;
                write.retire_materialized(parent.as_str(), canonical_id, actor)?;
                write.finish()?;
                retired_layers.push(parent.clone());
                current_lid = parent;
                continue;
            }

            // Consensus still holds — replace the materialized entity with fresh content and cascade upward.
            let (first_decision, first_import) =
                match self.rematerialize_tier(canonical_id, &tree, &current_lid, Some(decision), actor, synthesizer)? {
                    TierStep::Materialized(step) => *step,
                    TierStep::GuardHeld => return Ok(RematerializationOutcome::NoChange),
                    TierStep::NoQuorum => {
                        return Err(Error::RematerializationRaced {
                            canonical_id: canonical_id.to_owned(),
                            layer_id: parent.as_str().to_owned(),
                        });
                    }
                };

            let mut tiers = vec![(first_decision.clone(), first_import)];
            let mut cascade_trigger =
                self.resolve_materialization_target(canonical_id, &first_decision.agreeing_layers)?;

            // Cascade upward through parent tiers.
            while tree.parent_of(&cascade_trigger)?.is_some() {
                match self.rematerialize_tier(canonical_id, &tree, &cascade_trigger, None, actor, synthesizer)? {
                    TierStep::Materialized(step) => {
                        let (dec, imp) = *step;
                        let next_target = self.resolve_materialization_target(canonical_id, &dec.agreeing_layers)?;
                        tiers.push((dec, imp));
                        cascade_trigger = next_target;
                    }
                    TierStep::NoQuorum | TierStep::GuardHeld => break,
                }
            }

            return Ok(RematerializationOutcome::Updated(CascadeMaterializationResult {
                tiers,
            }));
        }

        if retired_layers.is_empty() {
            Ok(RematerializationOutcome::NoChange)
        } else {
            Ok(RematerializationOutcome::Retired(retired_layers))
        }
    }

    /// Rebuilds one tier's materialized copy in a transaction on the tier's parent layer.
    ///
    /// `decision` is the consensus already evaluated for `trigger`, or `None` for a cascade step, which evaluates it
    /// after retiring the stale copy. The retirement and the new copy share the transaction. A retirement with no new
    /// copy after it still commits.
    fn rematerialize_tier(
        &mut self,
        canonical_id: &str,
        tree: &ContextTree,
        trigger: &LayerId,
        decision: Option<ConsensusDecision>,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
    ) -> Result<TierStep> {
        let Some(parent) = tree.parent_of(trigger)?.cloned() else {
            return Ok(TierStep::NoQuorum);
        };
        let tier = tree.tier_of(trigger)?.clone();

        let write = self.begin_write(parent.as_str())?;
        let step = write.rematerialize_tier_in(canonical_id, &parent, trigger, &tier, decision, actor, synthesizer)?;
        write.finish()?;
        Ok(step)
    }

    /// The body of a rematerialization step, run on the parent layer's write transaction.
    #[allow(clippy::too_many_arguments)]
    fn rematerialize_tier_in(
        &self,
        canonical_id: &str,
        parent: &LayerId,
        trigger: &LayerId,
        tier: &TierName,
        decision: Option<ConsensusDecision>,
        actor: &str,
        synthesizer: Option<&dyn ContentSynthesizer>,
    ) -> Result<TierStep> {
        let parent_layer = self.writable_layer(parent.as_str(), "rematerialize")?;

        // Preserve this tier's own certification before retiring the materialized entity. The fingerprint then
        // decides whether the rebuilt copy stays current or goes stale.
        let mut preserved = HashMap::new();
        if parent_layer.node_by_canonical_id(canonical_id)?.is_some() {
            preserved = certification_properties(parent_layer.as_ref(), canonical_id);
            self.retire_materialized(parent.as_str(), canonical_id, actor)?;
        }

        let decision = match decision {
            Some(decision) => decision,
            None => {
                let config = self.tier_configs.get(tier).to_consensus_config();
                let decision = self.evaluate_consensus_in_context(canonical_id, trigger.as_str(), config)?;
                if !decision.quorum_met {
                    return Ok(TierStep::NoQuorum);
                }
                decision
            }
        };

        match self.guarded_materialize(canonical_id, tier, &decision, synthesizer, actor, &preserved)? {
            Some(step) => Ok(TierStep::Materialized(Box::new(step))),
            None => Ok(TierStep::GuardHeld),
        }
    }

    /// Fans out a GQL query to all layers and returns results merged according
    /// to the configured [`ConflictPolicy`].
    ///
    /// Layers are queried sequentially in priority order (highest priority
    /// first). Results are deduplicated by `canonical_id`; the conflict policy
    /// determines which version is kept when the same `canonical_id` appears
    /// in multiple layers. Rows without a `canonical_id` are always included
    /// regardless of policy.
    pub fn query(&self, gql: &str) -> Result<LayeredQueryResult> {
        match &self.conflict_policy {
            ConflictPolicy::HigherPriorityWins => self.query_higher_priority_wins(gql),
            ConflictPolicy::ReturnAll => self.query_return_all(gql),
            ConflictPolicy::MostRecentWins => self.query_most_recent_wins(gql),
            ConflictPolicy::Custom(resolver) => self.query_custom(gql, resolver.clone()),
        }
    }

    /// Searches for the k nearest neighbors of a query vector across all layers.
    ///
    /// Fans out `vector_search` to every layer in parallel, deduplicates by
    /// `canonical_id` using the configured [`ConflictPolicy`], and returns
    /// results sorted by score descending.
    pub fn vector_search(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<SearchHit>> {
        self.search_dedup_filtered(
            |layer| layer.vector_search(label, property, query, k, ef, filter),
            filter.is_some(),
        )
    }

    /// Searches a text index using BM25 scoring across all layers.
    ///
    /// Fans out `text_search` to every layer in parallel, deduplicates by
    /// `canonical_id` using the configured [`ConflictPolicy`], and returns
    /// results sorted by score descending.
    pub fn text_search(&self, label: &str, property: &str, query: &str, k: usize) -> Result<Vec<SearchHit>> {
        self.search_dedup(|layer| layer.text_search(label, property, query, k))
    }

    /// Performs hybrid search combining text (BM25) and vector similarity across
    /// all layers.
    ///
    /// Fans out `hybrid_search` to every layer in parallel, deduplicates by
    /// `canonical_id` using the configured [`ConflictPolicy`], and returns
    /// results sorted by score descending.
    #[allow(clippy::too_many_arguments)]
    pub fn hybrid_search(
        &self,
        label: &str,
        text_property: &str,
        vector_property: &str,
        query_text: &str,
        query_vector: &[f32],
        k: usize,
        fusion: Option<&PerLayerFusion>,
    ) -> Result<Vec<SearchHit>> {
        self.search_dedup(|layer| {
            layer.hybrid_search(
                label,
                text_property,
                vector_property,
                query_text,
                query_vector,
                k,
                fusion,
            )
        })
    }

    /// Searches across all layers using a composable [`SearchRequest`] and
    /// returns a unified ranked result set.
    ///
    /// This is the primary search entry point for cross-layer ranking. It
    /// runs a two-stage fusion process:
    ///
    /// 1. **Per-layer fusion (stage 1):** Each layer executes the requested
    ///    search type(s). When both `vector` and `text` queries are set, each
    ///    layer runs hybrid search internally (RRF with k=60). This produces
    ///    one ranked list per layer with internally consistent scores.
    ///
    /// 2. **Cross-layer fusion (stage 2):** The per-layer result lists are
    ///    fused using the [`RankingPolicy`] specified in the request. Scores
    ///    are normalized per-layer and deduplicated by `canonical_id`.
    ///
    /// The returned [`RankedHit`] values carry fused scores that are
    /// comparable across all hits in the result set.
    pub fn search(&self, request: &SearchRequest) -> Result<Vec<RankedHit>> {
        self.search_with_expansion(request, None)
    }

    /// As [`LayerStack::search`], but with optional one-hop graph expansion.
    ///
    /// When `expansion` is set, the fused top-K survivors are used as anchors:
    /// each survivor's layer-local `MENTIONS` / `RELATES_TO` neighbors are
    /// injected as discounted candidates (`decay` × the anchor's fused score),
    /// capped per anchor and deduped by `canonical_id` against the result set.
    /// Injection happens post-fusion / pre-MMR, so diversity reranking (when
    /// active) reranks the union of direct hits and injected neighbors.
    pub fn search_with_expansion(
        &self,
        request: &SearchRequest,
        expansion: Option<&ExpansionPolicy>,
    ) -> Result<Vec<RankedHit>> {
        Ok(self.search_with_expansion_page_filtered(request, expansion, None)?.0)
    }

    /// As [`LayerStack::search_with_expansion`], with an optional page filter.
    ///
    /// The filter runs inside each layer's fetch. See [`PageShadowFilter`]. The second value counts the hits it
    /// dropped. Hits whose ID forms no page are never touched.
    ///
    /// A hit that forms a page skips the per-ID decree pre-pass when a filter is given. The filter's choice of one
    /// page version replaces it.
    pub fn search_with_expansion_page_filtered(
        &self,
        request: &SearchRequest,
        expansion: Option<&ExpansionPolicy>,
        page_filter: Option<&dyn PageShadowFilter>,
    ) -> Result<(Vec<RankedHit>, usize)> {
        if request.diversity.is_some() && request.vector.is_none() {
            return Err(Error::DiversityRequiresVector);
        }

        // A filter matches each copy's own metadata, so ordinary priority shadowing stays
        // per-copy. A decree is the exception: it wins by fiat, even when the decreed copy fails
        // the filter, so its shadowed copies drop either way.
        let (mut layer_results, shadowed) = self.search_fan_out_for_request(request, page_filter)?;
        if decree_prepass_applies(&request.ranking, request.include_derivations) {
            let unmatched = self.decrees_the_filter_hid(
                request.filter.is_some(),
                page_filter.is_some(),
                layer_results
                    .iter()
                    .flat_map(|lr| lr.hits.iter().filter_map(|h| h.canonical_id.as_deref())),
            )?;
            layer_results = apply_decree_prepass_layer_results(layer_results, &unmatched, page_filter.is_some())?;
        }
        let mut fused = fuse_cross_layer(layer_results, &request.ranking, request.k, request.include_derivations);

        if let Some(policy) = expansion {
            // The page filter is not applied to neighbors. Expansion walks `MENTIONS` and `RELATES_TO` edges, and
            // the neighbors are the facts that mention a shared entity. Only extracted facts carry `MENTIONS`, so no
            // neighbor is a page section. Enrichment links a fact to its chunks with `DERIVED_FROM`, which expansion
            // does not walk, and crossref's `REFERENCES` edges are not walked either.
            let neighbors = self.expand_neighbors(&fused, policy, request.filter.as_ref())?;
            fused.extend(neighbors);
            fused.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        }

        if let (Some(div), Some(vq)) = (&request.diversity, &request.vector) {
            fused = rerank_mmr(fused, div, &vq.property, &vq.query_vector, request.k);
        }

        Ok((fused, shadowed))
    }

    /// As [`LayerStack::search_with_expansion`], but returns a per-hit
    /// scoring breakdown alongside each [`RankedHit`], captured during the
    /// same scoring pass rather than recomputed afterward. Pays the extra
    /// cost of independent per-source lookups where [`LayerStack::search_with_expansion`]
    /// uses a single opaque fused call — only worth it when a caller actually
    /// wants the breakdown.
    pub fn search_with_expansion_explained(
        &self,
        request: &SearchRequest,
        expansion: Option<&ExpansionPolicy>,
    ) -> Result<Vec<(RankedHit, HitExplain)>> {
        Ok(self
            .search_with_expansion_explained_page_filtered(request, expansion, None)?
            .0)
    }

    /// As [`LayerStack::search_with_expansion_explained`], with an optional page filter. See
    /// [`LayerStack::search_with_expansion_page_filtered`].
    pub fn search_with_expansion_explained_page_filtered(
        &self,
        request: &SearchRequest,
        expansion: Option<&ExpansionPolicy>,
        page_filter: Option<&dyn PageShadowFilter>,
    ) -> Result<(Vec<(RankedHit, HitExplain)>, usize)> {
        if request.diversity.is_some() && request.vector.is_none() {
            return Err(Error::DiversityRequiresVector);
        }

        // See `search_with_expansion` for how a filter meets shadowing and decrees.
        let (mut layer_results, shadowed) = self.search_fan_out_for_request_explained(request, page_filter)?;
        if decree_prepass_applies(&request.ranking, request.include_derivations) {
            let unmatched = self.decrees_the_filter_hid(
                request.filter.is_some(),
                page_filter.is_some(),
                layer_results
                    .iter()
                    .flat_map(|lr| lr.hits.iter().filter_map(|(h, _)| h.canonical_id.as_deref())),
            )?;
            layer_results = apply_decree_prepass_explained(layer_results, &unmatched, page_filter.is_some())?;
        }
        let mut fused =
            fuse_cross_layer_explained(layer_results, &request.ranking, request.k, request.include_derivations);

        if let Some(policy) = expansion {
            // No page filter on neighbors. See `search_with_expansion_page_filtered`.
            let neighbors = self.expand_neighbors_explained(&fused, policy, request.filter.as_ref())?;
            fused.extend(neighbors);
            fused.sort_by(|a, b| b.0.score.partial_cmp(&a.0.score).unwrap_or(std::cmp::Ordering::Equal));
        }

        if let (Some(div), Some(vq)) = (&request.diversity, &request.vector) {
            fused = rerank_mmr_explained(fused, div, &vq.property, &vq.query_vector, request.k);
        }

        Ok((fused, shadowed))
    }

    /// The winning decree layer for each ID in `cids`, looked up across the whole stack.
    ///
    /// A filtered search fetches only the copies that match, so a decreed copy that fails the
    /// filter never reaches the decree pre-pass. Without this lookup, a lower copy that does match
    /// would survive a decree that overrides it. Unfiltered searches see every copy already, so
    /// they skip the lookup.
    ///
    /// With `skip_pages`, an ID that forms a page is left out. A page filter chose that page's version already, and
    /// re-injecting a decreed copy from another version would bring back a section the filter dropped.
    fn decrees_the_filter_hid<'a>(
        &self,
        filtered: bool,
        skip_pages: bool,
        cids: impl Iterator<Item = &'a str>,
    ) -> Result<HashMap<String, i32>> {
        let mut winners = HashMap::new();
        if !filtered {
            return Ok(winners);
        }
        let layers = self.layers_by_priority();
        let mut seen: HashSet<&str> = HashSet::new();
        for cid in cids {
            if skip_pages && page_key_of(cid).is_some() {
                continue;
            }
            if !seen.insert(cid) {
                continue;
            }
            for layer in &layers {
                if layer.node_by_canonical_id(cid)?.is_none() {
                    continue;
                }
                let subgraph = layer.export_subgraph(cid)?;
                if elastane_core::decree_strength_from(&subgraph.properties)?.is_some() {
                    winners.insert(cid.to_owned(), layer.priority().value());
                    break;
                }
            }
        }
        Ok(winners)
    }

    /// Walks each fused survivor's layer-local edges and returns the connected
    /// facts as discounted candidates, ready to inject into the result set.
    ///
    /// Reuses [`LayerStack::related_one_hop`] per anchor (which fans across
    /// active layers, keeps the `retired_at` filter on at every hop, and
    /// collapses shared `canonical_id`s), capping at `max_per_anchor` and
    /// scoring each neighbor at `decay` × the anchor's fused score. Neighbors
    /// already present as direct hits are dropped — the direct hit represents
    /// them at full score — and a neighbor reached from several anchors keeps
    /// its highest decayed score. A neighbor that fails `filter`, when one is
    /// given, is dropped.
    fn expand_neighbors(
        &self,
        fused: &[RankedHit],
        policy: &ExpansionPolicy,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<RankedHit>> {
        let direct: HashSet<&str> = fused.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
        let mut injected: HashMap<String, RankedHit> = HashMap::new();

        for anchor in fused {
            let Some(cid) = anchor.canonical_id.as_deref() else {
                continue;
            };
            let query = RelatedQuery {
                anchor: TraversalAnchor::Fact(cid.to_string()),
                entity_type: None,
                relation_type: None,
                k: policy.max_per_anchor,
            };
            let discounted = policy.decay * anchor.score;
            for mut neighbor in self.related_one_hop(&query)? {
                let Some(ncid) = neighbor.canonical_id.clone() else {
                    continue;
                };
                if direct.contains(ncid.as_str()) {
                    continue;
                }
                // A request filter holds for neighbours too: an expanded hit must match it.
                if filter.is_some_and(|f| !f.matches_properties(&neighbor.properties)) {
                    continue;
                }
                neighbor.score = discounted;
                injected
                    .entry(ncid)
                    .and_modify(|existing| {
                        if discounted > existing.score {
                            existing.score = discounted;
                        }
                    })
                    .or_insert(neighbor);
            }
        }

        // Return in a deterministic order. The HashMap above dedupes neighbors
        // reached from several anchors, but its iteration order is arbitrary, and
        // injected neighbors routinely share a score (`decay` × a tied anchor
        // score). The caller's later sort is by score alone, so without a stable
        // ordering here the top-k truncation would pick different equal-scored
        // neighbors run to run. Ordering by descending score then `canonical_id`
        // makes expansion reproducible without changing which neighbors win.
        let mut neighbors: Vec<RankedHit> = injected.into_values().collect();
        neighbors.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.canonical_id.cmp(&b.canonical_id))
        });
        Ok(neighbors)
    }

    /// As [`LayerStack::expand_neighbors`], but pairs each injected neighbor
    /// with its [`ExpansionExplain`] (anchor, decay, discount), captured
    /// inline at injection time rather than recomputed afterward.
    fn expand_neighbors_explained(
        &self,
        fused: &[(RankedHit, HitExplain)],
        policy: &ExpansionPolicy,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<(RankedHit, HitExplain)>> {
        let direct: HashSet<&str> = fused
            .iter()
            .filter_map(|(hit, _)| hit.canonical_id.as_deref())
            .collect();
        let mut injected: HashMap<String, (RankedHit, HitExplain)> = HashMap::new();

        for (anchor, _) in fused {
            let Some(cid) = anchor.canonical_id.as_deref() else {
                continue;
            };
            let query = RelatedQuery {
                anchor: TraversalAnchor::Fact(cid.to_string()),
                entity_type: None,
                relation_type: None,
                k: policy.max_per_anchor,
            };
            let discounted = policy.decay * anchor.score;
            for mut neighbor in self.related_one_hop(&query)? {
                let Some(ncid) = neighbor.canonical_id.clone() else {
                    continue;
                };
                if direct.contains(ncid.as_str()) {
                    continue;
                }
                if filter.is_some_and(|f| !f.matches_properties(&neighbor.properties)) {
                    continue;
                }
                neighbor.score = discounted;
                let explain = HitExplain {
                    text_score: None,
                    vector_score: None,
                    per_layer_fusion: None,
                    cross_layer_fusion: None,
                    expansion: Some(ExpansionExplain {
                        anchor_canonical_id: cid.to_string(),
                        decay: policy.decay,
                        discount: discounted,
                    }),
                    classification: HitClassification::Expanded,
                };
                injected
                    .entry(ncid)
                    .and_modify(|(existing, existing_explain)| {
                        if discounted > existing.score {
                            existing.score = discounted;
                            *existing_explain = explain.clone();
                        }
                    })
                    .or_insert((neighbor, explain));
            }
        }

        // Same deterministic ordering as `expand_neighbors`: descending score,
        // then `canonical_id`, so equal-scored neighbors truncate consistently.
        let mut neighbors: Vec<(RankedHit, HitExplain)> = injected.into_values().collect();
        neighbors.sort_by(|(a, _), (b, _)| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.canonical_id.cmp(&b.canonical_id))
        });
        Ok(neighbors)
    }

    /// One-hop graph traversal: from an anchor fact (or entity), returns the
    /// facts connected through shared entities, plus one `RELATES_TO` hop.
    ///
    /// The walk is fanned across all layers in the stack (which the caller has
    /// already scoped to the session's active layers) and collapsed by
    /// `canonical_id`, so cross-layer breadth comes from federated fan-out and
    /// shared-identity fusion rather than from following an edge across a layer
    /// boundary. The `retired_at IS NULL` filter stays on at every hop, so
    /// traversal can never surface a node a direct read of the same layers
    /// would not.
    pub fn related_one_hop(&self, query: &RelatedQuery) -> Result<Vec<RankedHit>> {
        let layers = self.layers_by_priority();
        let entity_type = query.entity_type.as_deref();
        let relation_type = query.relation_type.as_deref();

        let results: Vec<Result<LayerSearchResult>> = layers
            .par_iter()
            .map(|layer| {
                let hits = graph_traversal::neighbor_hits(*layer, &query.anchor, entity_type, relation_type)?;
                Ok(LayerSearchResult {
                    layer_id: layer.id().clone(),
                    priority: layer.priority(),
                    hits,
                })
            })
            .collect();

        let mut collected = Vec::with_capacity(results.len());
        for r in results {
            collected.push(r?);
        }
        collected.sort_by_key(|r| r.priority);

        Ok(fuse_cross_layer(
            collected,
            &RankingPolicy::Rrf { k: 60 },
            query.k,
            false,
        ))
    }

    /// Node-centric multihop neighbors of `anchor`, out to `depth` hops, for the
    /// human/CI `graph neighbors` query. Fans the per-layer walk across the
    /// stack and collapses shared `canonical_id`s, keeping the **minimum depth**
    /// at which each node was reached. Edges are layer-local, so cross-layer
    /// breadth comes from this fan-out and shared-identity merge, never from
    /// following an edge across a layer boundary. The `retired_at IS NULL`
    /// filter stays on at every hop inside the per-layer walk.
    ///
    /// Results are ordered by `(depth, canonical_id)` and truncated to `limit`.
    /// Because shallower nodes sort first, truncation drops the deepest nodes
    /// and never orphans a kept node's parent.
    pub fn graph_neighbors(
        &self,
        anchor: &str,
        depth: usize,
        entity_type: Option<&str>,
        relation_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::graph_traversal::NeighborNode>> {
        let layers = self.layers_by_priority();
        let per_layer: Vec<Result<Vec<crate::graph_traversal::NeighborNode>>> = layers
            .par_iter()
            .map(|layer| graph_traversal::graph_neighbors(*layer, anchor, depth, entity_type, relation_type, limit))
            .collect();

        let mut best: HashMap<String, crate::graph_traversal::NeighborNode> = HashMap::new();
        for result in per_layer {
            for neighbor in result? {
                match best.get(&neighbor.node.canonical_id) {
                    Some(existing) if existing.depth <= neighbor.depth => {}
                    _ => {
                        best.insert(neighbor.node.canonical_id.clone(), neighbor);
                    }
                }
            }
        }

        let mut out: Vec<crate::graph_traversal::NeighborNode> = best.into_values().collect();
        out.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.node.canonical_id.cmp(&b.node.canonical_id))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Shortest connecting path from `source` to `target`, bounded by
    /// `max_depth` hops, for the human/CI `graph path` query. A path lives
    /// within a single layer (edges cannot span database files), so each layer
    /// is searched independently and the overall shortest is returned; ties
    /// keep the higher-priority layer's path. Returns `None` when the two live
    /// nodes are not connected within the bound — a legitimate answer.
    pub fn graph_shortest_path(
        &self,
        source: &str,
        target: &str,
        max_depth: usize,
    ) -> Result<Option<crate::graph_traversal::GraphPath>> {
        let mut best: Option<crate::graph_traversal::GraphPath> = None;
        for layer in self.layers_by_priority() {
            if let Some(path) = graph_traversal::shortest_path(layer, source, target, max_depth)? {
                let shorter = best.as_ref().is_none_or(|b| path.edges.len() < b.edges.len());
                if shorter {
                    best = Some(path);
                }
            }
        }
        Ok(best)
    }

    /// Live `Entity` nodes (optionally narrowed to `entity_type`) that have no
    /// edge matching `missing`, for the human/CI `graph orphans` absence query.
    /// Edges are layer-local, so a node is a *global* orphan only when it is a
    /// candidate in some layer and has the edge in **no** layer: the per-layer
    /// candidate sets and has-edge sets are unioned across the stack before the
    /// subtraction. For a `canonical_id` present in several layers the
    /// highest-priority layer's node wins. The `retired_at IS NULL` filter is on
    /// at every per-layer query. Results are ordered by `canonical_id` and
    /// truncated to `limit`.
    pub fn graph_orphans(
        &self,
        entity_type: Option<&str>,
        missing: &str,
        limit: usize,
    ) -> Result<Vec<crate::graph_traversal::GraphNode>> {
        let mut candidates: HashMap<String, crate::graph_traversal::GraphNode> = HashMap::new();
        let mut has_edge: HashSet<String> = HashSet::new();
        for layer in self.layers_by_priority() {
            let (layer_candidates, layer_has_edge) = graph_traversal::orphan_scan(layer, entity_type, missing)?;
            for node in layer_candidates {
                candidates.entry(node.canonical_id.clone()).or_insert(node);
            }
            has_edge.extend(layer_has_edge);
        }

        let mut out: Vec<crate::graph_traversal::GraphNode> = candidates
            .into_values()
            .filter(|node| !has_edge.contains(&node.canonical_id))
            .collect();
        out.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
        out.truncate(limit);
        Ok(out)
    }

    /// Ranks nodes by how many edges matching `relation` touch them in the
    /// requested `direction`, for the human/CI `graph aggregate` query. Edges are
    /// layer-local, so a node's global count is the **sum** of its per-layer
    /// counts: the per-layer maps are merged by `canonical_id` and the counts
    /// added. For a `canonical_id` present in several layers the highest-priority
    /// layer's node wins for the materialized properties. `relation = None`
    /// counts every edge type. The `retired_at IS NULL` filter is on at every
    /// per-layer query. Results are ordered by count descending, then
    /// `canonical_id` ascending for a deterministic tiebreak, and truncated to
    /// `limit`.
    pub fn graph_aggregate(
        &self,
        relation: Option<&str>,
        direction: crate::graph_traversal::AggregateDirection,
        entity_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::graph_traversal::AggregateEntry>> {
        let mut totals: HashMap<String, (crate::graph_traversal::GraphNode, u64)> = HashMap::new();
        for layer in self.layers_by_priority() {
            let per_layer = graph_traversal::aggregate_scan(layer, relation, direction, entity_type)?;
            for (cid, (node, count)) in per_layer {
                totals
                    .entry(cid)
                    .and_modify(|(_, c)| *c += count)
                    .or_insert((node, count));
            }
        }

        let mut out: Vec<crate::graph_traversal::AggregateEntry> = totals
            .into_values()
            .map(|(node, count)| crate::graph_traversal::AggregateEntry { node, count })
            .collect();
        out.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.node.canonical_id.cmp(&b.node.canonical_id))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Fans out a search to all layers in parallel, then deduplicates hits by
    /// `canonical_id` according to the configured [`ConflictPolicy`].
    ///
    /// Final results are sorted by score descending (highest relevance first).
    fn search_dedup<F>(&self, search_fn: F) -> Result<Vec<SearchHit>>
    where
        F: Fn(&dyn Layer) -> elastane_core::Result<Vec<SearchHit>> + Sync,
    {
        self.search_dedup_filtered(search_fn, false)
    }

    /// As [`LayerStack::search_dedup`]. When `filtered`, the per-layer results hold only copies
    /// that match a filter, so a decree that the filter hid is looked up across the stack.
    fn search_dedup_filtered<F>(&self, search_fn: F, filtered: bool) -> Result<Vec<SearchHit>>
    where
        F: Fn(&dyn Layer) -> elastane_core::Result<Vec<SearchHit>> + Sync,
    {
        let fan_out = self.search_fan_out(&search_fn)?;
        let fan_out = if matches!(self.conflict_policy, ConflictPolicy::ReturnAll) {
            fan_out
        } else {
            let unmatched = self.decrees_the_filter_hid(
                filtered,
                false,
                fan_out
                    .iter()
                    .flat_map(|(_, hits)| hits.iter().filter_map(|h| h.canonical_id.as_deref())),
            )?;
            apply_decree_prepass(fan_out, &unmatched, false)?
        };

        let mut hits = match &self.conflict_policy {
            ConflictPolicy::HigherPriorityWins | ConflictPolicy::Custom(_) => search_higher_priority_wins(fan_out),
            ConflictPolicy::ReturnAll => search_return_all(fan_out),
            ConflictPolicy::MostRecentWins => search_most_recent_wins(fan_out),
        };

        hits.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        Ok(hits)
    }

    /// Fans out a search closure to all layers in parallel via rayon and returns
    /// per-layer results in priority order (highest priority first).
    fn search_fan_out<F>(&self, search_fn: &F) -> Result<Vec<(i32, Vec<SearchHit>)>>
    where
        F: Fn(&dyn Layer) -> elastane_core::Result<Vec<SearchHit>> + Sync,
    {
        let layers = self.layers_by_priority();

        let results: Vec<Result<_>> = layers
            .par_iter()
            .map(|layer| {
                let hits = search_fn(*layer)?;
                Ok((layer.priority().value(), hits))
            })
            .collect();

        let mut collected = Vec::with_capacity(results.len());
        for r in results {
            collected.push(r?);
        }
        collected.sort_by_key(|(priority, _)| *priority);
        Ok(collected)
    }

    /// Fans out the appropriate search type from a [`SearchRequest`] to all
    /// layers in parallel and returns per-layer results for stage-2 fusion.
    ///
    /// Stage-1 fusion (within each layer) happens automatically when both
    /// `vector` and `text` queries are set — Grafeo's `hybrid_search` fuses
    /// them internally via RRF.
    ///
    /// With a page filter, each layer drops the hits of page versions the reader cannot see inside its own fetch. The
    /// second value counts the hits dropped that way.
    fn search_fan_out_for_request(
        &self,
        request: &SearchRequest,
        page_filter: Option<&dyn PageShadowFilter>,
    ) -> Result<(Vec<LayerSearchResult>, usize)> {
        let layers = self.layers_by_priority();
        let effective_k = effective_k_for_request(request);

        let results: Vec<Result<_>> = layers
            .par_iter()
            .map(|layer| {
                let fetch = |k: usize| -> Result<Vec<SearchHit>> {
                    let mut hits = match (&request.vector, &request.text, request.filter.as_ref()) {
                        // A filtered hybrid search fuses its two legs here, as the explain path does.
                        // Grafeo's own fused call takes no filter.
                        (Some(v), Some(t), Some(filter)) => layer
                            .hybrid_search_explained(
                                &request.label,
                                &t.property,
                                &v.property,
                                &t.query_text,
                                &v.query_vector,
                                k,
                                request.per_layer_fusion.as_ref(),
                                Some(filter),
                            )?
                            .into_iter()
                            .map(|(hit, _)| hit)
                            .collect(),
                        (Some(v), Some(t), None) => layer.hybrid_search(
                            &request.label,
                            &t.property,
                            &v.property,
                            &t.query_text,
                            &v.query_vector,
                            k,
                            request.per_layer_fusion.as_ref(),
                        )?,
                        (Some(v), None, filter) => {
                            layer.vector_search(&request.label, &v.property, &v.query_vector, k, v.ef, filter)?
                        }
                        (None, Some(t), Some(filter)) => {
                            layer.text_search_filtered(&request.label, &t.property, &t.query_text, k, filter)?
                        }
                        (None, Some(t), None) => layer.text_search(&request.label, &t.property, &t.query_text, k)?,
                        (None, None, _) => Vec::new(),
                    };

                    // Break score ties on `canonical_id` so the per-layer order — and
                    // thus the cross-layer RRF ranks and the top-k cutoff — is stable
                    // across runs. The underlying index can return equal-scored hits
                    // (e.g. BM25 ties) in an order that depends on internal node
                    // identity, which is not reproducible run to run; `canonical_id`
                    // is content-derived and stable.
                    hits.sort_by(|a, b| {
                        b.score
                            .partial_cmp(&a.score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
                    });
                    Ok(hits)
                };
                let (hits, shadowed) = fetch_through_page_filter(
                    layer.id().as_str(),
                    effective_k,
                    page_filter,
                    fetch,
                    |hit: &SearchHit| hit.canonical_id.as_deref(),
                )?;

                Ok((
                    LayerSearchResult {
                        layer_id: layer.id().clone(),
                        priority: layer.priority(),
                        hits,
                    },
                    shadowed,
                ))
            })
            .collect();

        let mut collected = Vec::with_capacity(results.len());
        let mut shadowed_total = 0;
        for r in results {
            let (layer_result, shadowed) = r?;
            shadowed_total += shadowed;
            collected.push(layer_result);
        }
        collected.sort_by_key(|r| r.priority);
        Ok((collected, shadowed_total))
    }

    /// As [`LayerStack::search_fan_out_for_request`], but calls
    /// [`Layer::hybrid_search_explained`] for the hybrid case so each hit
    /// carries its stage-1 breakdown. For a text-only or vector-only
    /// request, no stage-1 fusion happens at all, so `per_layer_fusion` is
    /// `None` and the single raw score is reported as `text_score` /
    /// `vector_score`.
    fn search_fan_out_for_request_explained(
        &self,
        request: &SearchRequest,
        page_filter: Option<&dyn PageShadowFilter>,
    ) -> Result<(Vec<LayerSearchResultExplained>, usize)> {
        let layers = self.layers_by_priority();
        let effective_k = effective_k_for_request(request);

        let results: Vec<Result<_>> = layers
            .par_iter()
            .map(|layer| {
                let fetch = |k: usize| -> Result<Vec<(SearchHit, HitExplain)>> {
                    let mut hits = match (&request.vector, &request.text) {
                        (Some(v), Some(t)) => layer.hybrid_search_explained(
                            &request.label,
                            &t.property,
                            &v.property,
                            &t.query_text,
                            &v.query_vector,
                            k,
                            request.per_layer_fusion.as_ref(),
                            request.filter.as_ref(),
                        )?,
                        (Some(v), None) => layer
                            .vector_search(
                                &request.label,
                                &v.property,
                                &v.query_vector,
                                k,
                                v.ef,
                                request.filter.as_ref(),
                            )?
                            .into_iter()
                            .map(|hit| {
                                let explain = HitExplain {
                                    text_score: None,
                                    vector_score: Some(hit.score),
                                    per_layer_fusion: None,
                                    cross_layer_fusion: None,
                                    expansion: None,
                                    classification: HitClassification::Direct,
                                };
                                (hit, explain)
                            })
                            .collect(),
                        (None, Some(t)) => match request.filter.as_ref() {
                            Some(filter) => {
                                layer.text_search_filtered(&request.label, &t.property, &t.query_text, k, filter)?
                            }
                            None => layer.text_search(&request.label, &t.property, &t.query_text, k)?,
                        }
                        .into_iter()
                        .map(|hit| {
                            let explain = HitExplain {
                                text_score: Some(hit.score),
                                vector_score: None,
                                per_layer_fusion: None,
                                cross_layer_fusion: None,
                                expansion: None,
                                classification: HitClassification::Direct,
                            };
                            (hit, explain)
                        })
                        .collect(),
                        (None, None) => Vec::new(),
                    };

                    // Same tie-break as `search_fan_out_for_request`: descending
                    // score, then `canonical_id`, for a stable per-layer order.
                    hits.sort_by(|(a, _), (b, _)| {
                        b.score
                            .partial_cmp(&a.score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
                    });
                    Ok(hits)
                };
                let (hits, shadowed) = fetch_through_page_filter(
                    layer.id().as_str(),
                    effective_k,
                    page_filter,
                    fetch,
                    |(hit, _): &(SearchHit, HitExplain)| hit.canonical_id.as_deref(),
                )?;

                Ok((
                    LayerSearchResultExplained {
                        layer_id: layer.id().clone(),
                        priority: layer.priority(),
                        hits,
                    },
                    shadowed,
                ))
            })
            .collect();

        let mut collected = Vec::with_capacity(results.len());
        let mut shadowed_total = 0;
        for r in results {
            let (layer_result, shadowed) = r?;
            shadowed_total += shadowed;
            collected.push(layer_result);
        }
        collected.sort_by_key(|r| r.priority);
        Ok((collected, shadowed_total))
    }

    /// Fans out a query to all layers in parallel via rayon and returns
    /// per-layer results in priority order (highest priority first).
    fn fan_out(&self, gql: &str) -> Result<Vec<(&dyn Layer, QueryResult)>> {
        let layers = self.layers_by_priority();

        let results: Vec<Result<_>> = layers
            .par_iter()
            .map(|layer| {
                let result = layer.execute_query(gql)?;
                Ok((*layer, result))
            })
            .collect();

        let mut collected = Vec::with_capacity(results.len());
        for r in results {
            collected.push(r?);
        }
        // Restore deterministic priority order after parallel execution.
        collected.sort_by_key(|(layer, _)| layer.priority());
        Ok(collected)
    }

    /// `HigherPriorityWins`: first-seen canonical_id wins (layers are in
    /// priority order).
    fn query_higher_priority_wins(&self, gql: &str) -> Result<LayeredQueryResult> {
        let fan_out = self.fan_out(gql)?;
        let decree_winners = self.query_decree_winners(&fan_out)?;
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut columns: Option<Vec<String>> = None;
        let mut entities: Vec<LayeredEntity> = Vec::new();

        for (layer, result) in fan_out {
            if columns.is_none() && !result.columns.is_empty() {
                columns = Some(result.columns.clone());
            }

            let cols_ref = columns.as_deref().unwrap_or(&[]);

            for row in result.into_rows() {
                match extract_canonical_id(&row, cols_ref) {
                    Some(cid) => {
                        // A decreed canonical_id resolves to its winning layer
                        // only; copies in other layers are shadowed.
                        if decree_winners
                            .get(&cid)
                            .is_some_and(|win| win.as_str() != layer.id().as_str())
                        {
                            continue;
                        }
                        if let std::collections::hash_map::Entry::Vacant(e) = seen.entry(cid) {
                            e.insert(entities.len());
                            entities.push(LayeredEntity {
                                layer: layer.id().clone(),
                                priority: layer.priority(),
                                row,
                            });
                        }
                    }
                    None => {
                        entities.push(LayeredEntity {
                            layer: layer.id().clone(),
                            priority: layer.priority(),
                            row,
                        });
                    }
                }
            }
        }

        Ok(LayeredQueryResult {
            columns: columns.unwrap_or_default(),
            entities,
        })
    }

    /// `ReturnAll`: no deduplication — every entity from every layer is
    /// included.
    fn query_return_all(&self, gql: &str) -> Result<LayeredQueryResult> {
        let fan_out = self.fan_out(gql)?;
        let mut columns: Option<Vec<String>> = None;
        let mut entities: Vec<LayeredEntity> = Vec::new();

        for (layer, result) in fan_out {
            if columns.is_none() && !result.columns.is_empty() {
                columns = Some(result.columns.clone());
            }

            for row in result.into_rows() {
                entities.push(LayeredEntity {
                    layer: layer.id().clone(),
                    priority: layer.priority(),
                    row,
                });
            }
        }

        Ok(LayeredQueryResult {
            columns: columns.unwrap_or_default(),
            entities,
        })
    }

    /// `MostRecentWins`: for each canonical_id, keep the entity with the
    /// largest `updated_at` value. Entities without `updated_at` use
    /// `i64::MIN` as a tiebreaker, so any entity with a timestamp wins.
    /// When timestamps tie, the higher-priority layer wins.
    fn query_most_recent_wins(&self, gql: &str) -> Result<LayeredQueryResult> {
        let (columns, groups, no_cid, decree_winners) = self.collect_grouped(gql)?;

        let mut entities: Vec<LayeredEntity> = Vec::new();
        let cols_ref = columns.as_deref().unwrap_or(&[]);

        for (cid, candidates) in groups {
            // A decree wins its canonical_id regardless of timestamp.
            if let Some(win) = decree_winners.get(&cid) {
                let best = candidates
                    .into_iter()
                    .find(|c| c.layer.as_str() == win.as_str())
                    .ok_or_else(|| Error::DecreeWinnerUnresolved {
                        canonical_id: cid.clone(),
                    })?;
                entities.push(best);
                continue;
            }
            let best = candidates
                .into_iter()
                .max_by(|a, b| {
                    let ts_a = extract_updated_at(&a.row, cols_ref).unwrap_or(i64::MIN);
                    let ts_b = extract_updated_at(&b.row, cols_ref).unwrap_or(i64::MIN);
                    ts_a.cmp(&ts_b).then_with(|| b.priority.cmp(&a.priority))
                })
                .expect("group is non-empty");
            entities.push(best);
        }

        entities.extend(no_cid);

        Ok(LayeredQueryResult {
            columns: columns.unwrap_or_default(),
            entities,
        })
    }

    /// `Custom`: for each canonical_id group, call the user resolver to pick
    /// the winner. Single-entity groups are passed through without calling
    /// the resolver.
    fn query_custom(&self, gql: &str, resolver: ConflictResolver) -> Result<LayeredQueryResult> {
        let (columns, groups, no_cid, decree_winners) = self.collect_grouped(gql)?;

        let mut entities: Vec<LayeredEntity> = Vec::new();

        for (cid, candidates) in groups {
            // A decree wins its canonical_id; the custom resolver is not consulted.
            if let Some(win) = decree_winners.get(&cid) {
                let best = candidates
                    .into_iter()
                    .find(|c| c.layer.as_str() == win.as_str())
                    .ok_or_else(|| Error::DecreeWinnerUnresolved {
                        canonical_id: cid.clone(),
                    })?;
                entities.push(best);
            } else if candidates.len() == 1 {
                entities.extend(candidates);
            } else {
                entities.push(resolver(&candidates));
            }
        }

        entities.extend(no_cid);

        Ok(LayeredQueryResult {
            columns: columns.unwrap_or_default(),
            entities,
        })
    }

    /// Reads the decree copies among a query fan-out and returns, per
    /// `canonical_id`, the highest-authority layer holding a decree copy.
    ///
    /// Query result rows carry only the projected columns, so `_decree_strength`
    /// is read from each candidate node's exported subgraph rather than the row.
    /// Only `canonical_id`s that appear in the fan-out are looked up, bounding
    /// the work to the result set. An unrecognized `_decree_strength` value is a
    /// loud error.
    fn query_decree_winners(&self, fan_out: &[(&dyn Layer, QueryResult)]) -> Result<HashMap<String, LayerId>> {
        let mut winners: HashMap<String, (i32, LayerId)> = HashMap::new();
        for (layer, result) in fan_out {
            let mut seen_in_layer: HashSet<String> = HashSet::new();
            for row in result.rows() {
                let Some(cid) = extract_canonical_id(row, &result.columns) else {
                    continue;
                };
                if !seen_in_layer.insert(cid.clone()) {
                    continue;
                }
                let subgraph = layer.export_subgraph(&cid).map_err(Error::Core)?;
                if elastane_core::decree_strength_from(&subgraph.properties)
                    .map_err(Error::Core)?
                    .is_some()
                {
                    let priority = layer.priority().value();
                    match winners.entry(cid) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert((priority, layer.id().clone()));
                        }
                        std::collections::hash_map::Entry::Occupied(mut e) => {
                            if priority < e.get().0 {
                                e.insert((priority, layer.id().clone()));
                            }
                        }
                    }
                }
            }
        }
        Ok(winners.into_iter().map(|(cid, (_, lid))| (cid, lid)).collect())
    }

    /// Fans out a query and groups results by canonical_id. Returns:
    /// - column names
    /// - ordered map of canonical_id -> Vec<LayeredEntity>
    /// - entities without a canonical_id (always included)
    /// - per-canonical_id decree winner (highest-authority decree layer)
    ///
    /// Insertion order is preserved via `IndexMap`-style Vec of keys.
    #[allow(clippy::type_complexity)]
    fn collect_grouped(
        &self,
        gql: &str,
    ) -> Result<(
        Option<Vec<String>>,
        Vec<(String, Vec<LayeredEntity>)>,
        Vec<LayeredEntity>,
        HashMap<String, LayerId>,
    )> {
        let fan_out = self.fan_out(gql)?;
        let decree_winners = self.query_decree_winners(&fan_out)?;
        let mut columns: Option<Vec<String>> = None;
        let mut group_order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<LayeredEntity>> = HashMap::new();
        let mut no_cid: Vec<LayeredEntity> = Vec::new();

        for (layer, result) in fan_out {
            if columns.is_none() && !result.columns.is_empty() {
                columns = Some(result.columns.clone());
            }

            let cols_ref = columns.as_deref().unwrap_or(&[]);

            for row in result.into_rows() {
                let entity = LayeredEntity {
                    layer: layer.id().clone(),
                    priority: layer.priority(),
                    row,
                };

                match extract_canonical_id(&entity.row, cols_ref) {
                    Some(cid) => {
                        if !groups.contains_key(&cid) {
                            group_order.push(cid.clone());
                        }
                        groups.entry(cid).or_default().push(entity);
                    }
                    None => {
                        no_cid.push(entity);
                    }
                }
            }
        }

        let ordered: Vec<(String, Vec<LayeredEntity>)> = group_order
            .into_iter()
            .map(|cid| {
                let entities = groups.remove(&cid).unwrap();
                (cid, entities)
            })
            .collect();

        Ok((columns, ordered, no_cid, decree_winners))
    }

    /// Returns references to all layers sorted by priority (ascending value =
    /// highest priority first).
    fn layers_by_priority(&self) -> Vec<&dyn Layer> {
        let mut layers: Vec<&dyn Layer> = self.layers.values().map(|b| b.as_ref()).collect();
        layers.sort_by_key(|l| l.priority());
        layers
    }

    /// Returns the highest-authority in-scope layer holding a *binding* decree
    /// for `canonical_id` in a layer strictly higher authority than
    /// `target_priority` (strictly lower priority value), if any.
    ///
    /// Used to refuse a contradicting lower-layer write or internalization
    /// before any copy is created. The scan is bounded to the visible stack and
    /// stops at the first layer that is not strictly higher authority, so it
    /// costs O(L) over higher-authority layers for one `canonical_id` — the same
    /// cost the consensus check already pays on a user-layer write.
    fn binding_decree_above(&self, canonical_id: &str, target_priority: Priority) -> Result<Option<LayerId>> {
        for layer in self.layers_by_priority() {
            if layer.priority() >= target_priority {
                break;
            }
            if layer.node_by_canonical_id(canonical_id)?.is_some() {
                let subgraph = layer.export_subgraph(canonical_id)?;
                if elastane_core::decree_strength_from(&subgraph.properties)?
                    == Some(elastane_core::DecreeStrength::Binding)
                {
                    return Ok(Some(layer.id().clone()));
                }
            }
        }
        Ok(None)
    }

    fn transfer(
        &mut self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
        direction: TransferDirection,
    ) -> Result<ImportResult> {
        let write = self.begin_write(target_layer_id)?;
        let result = write.transfer_in(canonical_id, source_layer_id, target_layer_id, actor, direction)?;
        write.finish()?;
        Ok(result)
    }

    /// The body of a transfer, run on the target's write transaction. The source is read from the committed layer.
    fn transfer_in(
        &self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
        direction: TransferDirection,
    ) -> Result<ImportResult> {
        let source = self.layers.get(source_layer_id).ok_or_else(|| Error::LayerNotFound {
            id: source_layer_id.to_owned(),
        })?;
        let target = self.writable_layer(target_layer_id, "transfer")?;

        let src_pri = source.priority().value();
        let tgt_pri = target.priority().value();

        match direction {
            TransferDirection::Promote => {
                if src_pri <= tgt_pri {
                    return Err(Error::InvalidTransferDirection {
                        reason: format!("promote requires source priority ({src_pri}) > target priority ({tgt_pri})"),
                    });
                }
            }
            TransferDirection::Demote => {
                if src_pri >= tgt_pri {
                    return Err(Error::InvalidTransferDirection {
                        reason: format!("demote requires source priority ({src_pri}) < target priority ({tgt_pri})"),
                    });
                }
            }
        }

        let subgraph = source.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: source_layer_id.to_owned(),
            },
            other => Error::Core(other),
        })?;

        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;

        let mut provenance = Provenance::new(source.id().clone(), actor, now_millis);
        provenance.transferred_at = Some(now_millis);

        match direction {
            TransferDirection::Promote => {
                provenance.promoted_from = Some(source.id().clone());
                provenance.promoted_by = Some(actor.to_owned());
            }
            TransferDirection::Demote => {
                provenance.demoted_from = Some(source.id().clone());
                provenance.demoted_by = Some(actor.to_owned());
            }
        }

        let result = target.import_subgraph(
            &subgraph,
            &ImportMetadata {
                provenance: Some(provenance),
                sync: None,
            },
        )?;

        let action = match direction {
            TransferDirection::Promote => ChangeAction::Promote {
                from: source.id().clone(),
                to: target.id().clone(),
            },
            TransferDirection::Demote => ChangeAction::Demote {
                from: source.id().clone(),
                to: target.id().clone(),
            },
        };
        self.record_transfer(
            target.as_ref(),
            actor,
            action,
            canonical_id,
            serde_json::to_value(&subgraph.properties).ok(),
        )?;

        Ok(result)
    }

    /// Internalizes a node from one layer into another by creating a derived
    /// copy with internalization provenance.
    ///
    /// Unlike promotion or demotion, internalization has no priority-direction
    /// constraint — the user explicitly chooses the source and target layers.
    /// The source entity is not modified. An optional `text_override` replaces
    /// the `name` property on the derived copy, allowing the user to refine
    /// content during internalization.
    pub fn internalize(
        &mut self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
        text_override: Option<&str>,
    ) -> Result<ImportResult> {
        // One section copied into another layer would form a version of its page that wins page resolution over the
        // full page there. A page moves only as a unit.
        if let Some(remedy) = elastane_core::page_owned_remedy(canonical_id) {
            return Err(Error::PageOwnedOperation {
                canonical_id: canonical_id.to_owned(),
                operation: "internalize",
                remedy,
            });
        }
        let write = self.begin_write(target_layer_id)?;
        let result = write.internalize_in(canonical_id, source_layer_id, target_layer_id, actor, text_override)?;
        write.finish()?;
        Ok(result)
    }

    /// The body of an internalize, run on the target's write transaction. The source is read from the committed layer.
    fn internalize_in(
        &self,
        canonical_id: &str,
        source_layer_id: &str,
        target_layer_id: &str,
        actor: &str,
        text_override: Option<&str>,
    ) -> Result<ImportResult> {
        let source = self.layers.get(source_layer_id).ok_or_else(|| Error::LayerNotFound {
            id: source_layer_id.to_owned(),
        })?;
        let target = self.writable_layer(target_layer_id, "internalize")?;

        let mut subgraph = source.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: source_layer_id.to_owned(),
            },
            other => Error::Core(other),
        })?;

        // A decree may not be silently copied into a personal layer. A binding
        // decree refuses the derivation outright; an advisory decree is allowed
        // but its decree status is stripped from the derived copy and recorded
        // only as a provenance mark, so it never leaks into the personal layer.
        let derived_from_decree = match elastane_core::decree_strength_from(&subgraph.properties)? {
            Some(elastane_core::DecreeStrength::Binding) if target.priority() > source.priority() => {
                return Err(Error::DecreeBlocksInternalize {
                    canonical_id: canonical_id.to_owned(),
                    decree_layer: source.id().as_str().to_owned(),
                    target_layer: target.id().as_str().to_owned(),
                });
            }
            Some(strength) => {
                subgraph.properties.retain(|k, _| !k.starts_with("_decree_"));
                Some(strength.as_str().to_owned())
            }
            None => None,
        };

        if let Some(override_text) = text_override {
            subgraph
                .properties
                .insert("name".to_owned(), Value::String(override_text.into()));
        }

        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;

        let mut provenance = Provenance::internalized(
            target.id().clone(),
            actor,
            now_millis,
            canonical_id,
            source.id().clone(),
            actor,
            now_millis,
        );
        provenance.derived_from_decree = derived_from_decree;

        let result = target.import_subgraph(
            &subgraph,
            &ImportMetadata {
                provenance: Some(provenance),
                sync: None,
            },
        )?;

        self.record_transfer(
            target.as_ref(),
            actor,
            ChangeAction::Internalize {
                from: source.id().clone(),
                to: target.id().clone(),
            },
            canonical_id,
            serde_json::to_value(&subgraph.properties).ok(),
        )?;

        Ok(result)
    }

    /// Clears the decree on a node, demoting it to an ordinary fact in its own
    /// layer. Strips every reserved `_decree_*` property, keeps all other
    /// properties (the knowledge survives — this is not a delete), and records a
    /// dedicated [`ChangeAction::ClearDecree`] timeline entry so the audit shows
    /// an explicit un-decree rather than a silent property edit.
    ///
    /// Returns the strength that was cleared. A node that carries no decree is a
    /// loud [`Error::NotADecree`]; a missing node is [`Error::NodeNotFound`].
    pub fn clear_decree(&self, canonical_id: &str, layer_id: &str, actor: &str) -> Result<DecreeStrength> {
        let layer = self.writable_layer(layer_id, "clear decree")?;

        let subgraph = layer.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: layer_id.to_owned(),
            },
            other => Error::Core(other),
        })?;

        let strength = match elastane_core::decree_strength_from(&subgraph.properties)? {
            Some(s) => s,
            None => {
                return Err(Error::NotADecree {
                    canonical_id: canonical_id.to_owned(),
                    layer_id: layer_id.to_owned(),
                });
            }
        };

        let before = serde_json::to_value(&subgraph.properties).ok();

        // Strip every reserved decree property. `canonical_id` lives outside
        // `Subgraph.properties`, so re-add it for the rewrite.
        let mut properties = subgraph.properties.clone();
        properties.retain(|k, _| !k.starts_with("_decree_"));
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));

        // Full-overwrite rewrite in place, mirroring the upsert Update path:
        // soft-delete the decree node, then insert the demoted copy. Operates on
        // the raw layer so this same-layer rewrite does not trip the
        // higher-layer binding check that guards `insert_node`.
        let at = rewrite_time(layer.as_ref(), canonical_id, None)?;
        layer.remove_node_at(canonical_id, Some(at))?;
        layer.insert_node_at(&subgraph.label, properties, Some(at))?;

        self.record_timeline_entry(
            actor,
            layer.id(),
            ChangeAction::ClearDecree,
            canonical_id,
            before,
            || {
                layer
                    .export_subgraph(canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
        )?;

        Ok(strength)
    }

    /// Certifies a fact in `layer_id`: stamps or replaces the reviewed-and-
    /// validated attestation. Writes only the reserved `_certification_*`
    /// properties, so the fact and its resolution behavior are unchanged. The
    /// stored fingerprint pins the reviewed content, so a later content edit
    /// makes the certification stale. Re-certifying overwrites the singular
    /// current certification. Records a [`ChangeAction::CertifyFact`] entry.
    ///
    /// `certified_by` is the server-derived certifier identity. A missing node
    /// is a loud [`Error::NodeNotFound`].
    pub fn certify(
        &self,
        canonical_id: &str,
        layer_id: &str,
        certified_by: &str,
        reference: Option<&str>,
    ) -> Result<Certification> {
        let layer = self.writable_layer(layer_id, "certify")?;

        let subgraph = layer.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: layer_id.to_owned(),
            },
            other => Error::Core(other),
        })?;

        let before = serde_json::to_value(&subgraph.properties).ok();

        // Fingerprint the reviewed semantic content. `content_fingerprint`
        // excludes reserved (`_`-prefixed) and engine-metadata keys, so a prior
        // certification stamp does not affect the hash.
        let fingerprint = content_fingerprint(&subgraph.label, &subgraph.properties);
        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_millis() as i64;

        // Overwrite any existing certification with the singular current one.
        let mut properties = subgraph.properties.clone();
        properties.retain(|k, _| !k.starts_with("_certification_"));
        properties.insert(
            CERTIFICATION_FINGERPRINT.to_owned(),
            Value::String(fingerprint.clone().into()),
        );
        properties.insert(
            CERTIFICATION_CERTIFIED_BY.to_owned(),
            Value::String(certified_by.into()),
        );
        properties.insert(CERTIFICATION_CERTIFIED_AT.to_owned(), Value::Int64(now_millis));
        if let Some(reference) = reference {
            properties.insert(CERTIFICATION_REF.to_owned(), Value::String(reference.into()));
        }
        // `canonical_id` lives outside `Subgraph.properties`; re-add it for the rewrite.
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));

        // Full-overwrite rewrite in place on the raw layer, mirroring
        // `clear_decree`, so this same-layer rewrite does not trip write guards.
        let at = rewrite_time(layer.as_ref(), canonical_id, None)?;
        layer.remove_node_at(canonical_id, Some(at))?;
        layer.insert_node_at(&subgraph.label, properties, Some(at))?;

        self.record_timeline_entry(
            certified_by,
            layer.id(),
            ChangeAction::CertifyFact,
            canonical_id,
            before,
            || {
                layer
                    .export_subgraph(canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
        )?;

        Ok(Certification {
            certified_by: certified_by.to_owned(),
            certified_at: now_millis,
            fingerprint,
            reference: reference.map(str::to_owned),
            source_instance: None,
        })
    }

    /// Removes the certification from a fact in `layer_id`. Strips every
    /// reserved `_certification_*` property, keeps all other properties (the
    /// fact survives — this is not a delete), and records a dedicated
    /// [`ChangeAction::RevokeCertification`] entry.
    ///
    /// A fact that carries no certification is a loud [`Error::NotCertified`];
    /// a missing node is [`Error::NodeNotFound`].
    pub fn revoke_certification(&self, canonical_id: &str, layer_id: &str, actor: &str) -> Result<()> {
        let layer = self.writable_layer(layer_id, "revoke certification")?;

        let subgraph = layer.export_subgraph(canonical_id).map_err(|e| match e {
            elastane_core::Error::InvalidCanonicalId(_) => Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: layer_id.to_owned(),
            },
            other => Error::Core(other),
        })?;

        if !subgraph.properties.contains_key(CERTIFICATION_FINGERPRINT) {
            return Err(Error::NotCertified {
                canonical_id: canonical_id.to_owned(),
                layer_id: layer_id.to_owned(),
            });
        }

        let before = serde_json::to_value(&subgraph.properties).ok();

        let mut properties = subgraph.properties.clone();
        properties.retain(|k, _| !k.starts_with("_certification_"));
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));

        let at = rewrite_time(layer.as_ref(), canonical_id, None)?;
        layer.remove_node_at(canonical_id, Some(at))?;
        layer.insert_node_at(&subgraph.label, properties, Some(at))?;

        self.record_timeline_entry(
            actor,
            layer.id(),
            ChangeAction::RevokeCertification,
            canonical_id,
            before,
            || {
                layer
                    .export_subgraph(canonical_id)
                    .ok()
                    .and_then(|sg| serde_json::to_value(&sg.properties).ok())
            },
        )?;

        Ok(())
    }

    /// Re-stamps a live node's certification fingerprint and files the recovery entry, in the caller's transaction.
    ///
    /// `node_id` is the database's own ID for the copy, since a retired copy can share the canonical ID.
    pub(crate) fn recover_certification(
        &self,
        layer_id: &LayerId,
        canonical_id: &str,
        node_id: &Value,
        fingerprint: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
    ) -> Result<()> {
        let layer = self.writable_layer(layer_id.as_str(), "recover certification")?;
        layer.execute_query_with_params(
            &format!("MATCH (n) WHERE id(n) = $id SET n.{CERTIFICATION_FINGERPRINT} = $fp"),
            HashMap::from([
                ("id".to_owned(), node_id.clone()),
                ("fp".to_owned(), Value::String(fingerprint.into())),
            ]),
        )?;
        self.record_entry_with(
            CERTIFICATION_RECOVERY_ACTOR,
            layer.id(),
            ChangeAction::CertifyFact,
            canonical_id,
            before,
            || after,
            None,
        )
    }

    /// Sets keys the server recomputes on the live copy of a node, and records nothing.
    ///
    /// This is the one per-write exemption inside an audited transaction for a recomputed key. A change to such a key
    /// never changes what a fact says, and the consensus diff and the outbox's lateness check both ignore it. Any other
    /// key is refused, so a content change cannot slip through unrecorded.
    ///
    /// The body and the embedding are never touched. The method sets the named keys and leaves every other property of
    /// the copy as it is.
    ///
    /// Returns `false` when the ID has no live copy. A retired copy is left alone.
    pub fn touch_recomputed_keys(&self, layer_id: &str, canonical_id: &str, keys: &[(&str, Value)]) -> Result<bool> {
        const METHOD: &str = "touch_recomputed_keys";
        for (key, _) in keys {
            if !elastane_core::is_recomputed_key(key) {
                return Err(Error::KeyNotServed {
                    method: METHOD,
                    key: (*key).to_owned(),
                    reason: "only keys a write recomputes may change without an entry",
                    instead: "upsert_node for content, or set_server_keys for a source coordinate",
                });
            }
            ensure_plain_key(METHOD, key)?;
        }

        let layer = self.writable_layer(layer_id, "touch")?;
        if layer.node_by_canonical_id(canonical_id)?.is_none() {
            return Ok(false);
        }
        write_live_keys(
            layer.as_ref(),
            canonical_id,
            keys.iter().map(|(k, v)| (*k, v.clone())),
            &[],
        )?;
        Ok(true)
    }

    /// Sets or removes source coordinates on the live copy of a node, and records an Update only when a value changes.
    ///
    /// Only the keys that place a chunk in its source are served. A key that is body-derived, a sync stamp, a copy
    /// stamp or `updated_at` is refused. A key a write recomputes goes through [`Self::touch_recomputed_keys`].
    ///
    /// The Update carries the node as the transaction leaves it. A native node gets the fed form. A synced copy, one
    /// that carries the sync source stamps, gets the audit-only form, since a fed write to it would replace the origin's
    /// own node over a two-way sync rule. When the transaction has already filed a fed entry for the node, the fed form
    /// follows it, so that entry is not left out of date. The audit-only form is confined to this method's
    /// server-written keys.
    /// Returns whether anything changed, and `false` for an ID with no live copy.
    pub fn set_server_keys(
        &self,
        layer_id: &str,
        canonical_id: &str,
        set: &[(&str, Value)],
        remove: &[&str],
        actor: &str,
    ) -> Result<bool> {
        const METHOD: &str = "set_server_keys";
        for key in set.iter().map(|(key, _)| *key).chain(remove.iter().copied()) {
            if elastane_core::server_key_class(key) != Some(elastane_core::ServerKeyClass::Coordinates) {
                return Err(Error::KeyNotServed {
                    method: METHOD,
                    key: key.to_owned(),
                    reason: "only source coordinates are served",
                    instead: "touch_recomputed_keys for a recomputed key, or upsert_node for content",
                });
            }
        }
        self.update_live_keys(layer_id, canonical_id, set, remove, actor, "set server keys", true)
    }

    /// Brings a stored commit's `_coord_source` to the value its own properties derive, through
    /// [`Self::set_server_keys`], and returns whether anything changed.
    ///
    /// This serves a resend that left the commit unchanged, so its body and embedding stay as they are. The value comes
    /// from the stored node, never from the caller. A commit that derives no source loses a stored key, and so does one
    /// whose values no longer rebuild its ID, since the stored node is already written and is not refused here. A node
    /// that is not a commit, or has no live copy, is left alone.
    ///
    /// A synced copy is left alone too, and this is the one place that says so. A fed write to it would replace the
    /// origin's own commit over a two-way rule.
    pub fn stamp_commit_source(&self, layer_id: &str, canonical_id: &str, actor: &str) -> Result<bool> {
        let layer = self.writable_layer(layer_id, "stamp commit source")?;
        if layer.node_by_canonical_id(canonical_id)?.is_none() {
            return Ok(false);
        }

        let mut properties = layer.export_subgraph(canonical_id)?.properties;
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));

        let key = elastane_core::COORDINATE_SOURCE_KEY;
        match commit_source_target(&properties)? {
            CommitSourceTarget::NotACommit | CommitSourceTarget::SyncedCopy => Ok(false),
            CommitSourceTarget::Source(source) => self.set_server_keys(
                layer_id,
                canonical_id,
                &[(key, Value::String(source.into()))],
                &[],
                actor,
            ),
            CommitSourceTarget::NoSource | CommitSourceTarget::Mismatch => {
                self.set_server_keys(layer_id, canonical_id, &[], &[key], actor)
            }
        }
    }

    /// Sets caller-level properties on the live copy of a node, and records an Update only when a value changes.
    ///
    /// A key the server writes is refused, since each of those has a method of its own.
    pub fn set_caller_properties(
        &self,
        layer_id: &str,
        canonical_id: &str,
        properties: &[(&str, Value)],
        actor: &str,
    ) -> Result<bool> {
        for (key, _) in properties {
            if elastane_core::is_server_written_key(key) {
                return Err(Error::KeyNotServed {
                    method: "set_caller_properties",
                    key: (*key).to_owned(),
                    reason: "the server writes this key",
                    instead: "touch_recomputed_keys, set_server_keys or upsert_node",
                });
            }
        }
        self.update_live_keys(layer_id, canonical_id, properties, &[], actor, "set properties", false)
    }

    /// Refuses a sync write on a stack that does not file its entries audit-only.
    ///
    /// The change feed is sync's source of truth, and a fed entry for a write that sync made would echo back over a
    /// two-way rule. The sync methods serve an audit-only stack only, so a fed stack cannot reach them by mistake.
    fn require_audit_only(&self, method: &'static str) -> Result<()> {
        if self.audit_mode == AuditMode::AuditOnly {
            return Ok(());
        }
        Err(Error::WrongAuditMode {
            method,
            required: "audit-only",
            mode: self.audit_mode.name(),
            reason: "a fed entry for a sync write would echo back over a two-way rule",
        })
    }

    /// Imports one node of a sync run and records a Create, or an Update when the layer already holds a live copy.
    ///
    /// With `copy_incoming_edges` the import also restores the incoming peer edges that pointed at the copy's retired
    /// predecessor, in one statement transaction, and a live copy is an error. The layer's own import decides which
    /// keys the copy carries, so the rule that copies re-derive trust keys and the completion key is never carried is
    /// unchanged. The entry is audit-only under `actor`, which names the sync rule.
    pub fn import_sync_copy(
        &self,
        layer_id: &str,
        subgraph: &elastane_core::Subgraph,
        metadata: &ImportMetadata,
        copy_incoming_edges: bool,
        actor: &str,
    ) -> Result<ImportResult> {
        self.require_audit_only("import_sync_copy")?;
        let layer = self.writable_layer(layer_id, "import")?;
        let canonical_id = subgraph.canonical_id.as_str();

        let before = if layer.node_by_canonical_id(canonical_id)?.is_some() {
            serde_json::to_value(&layer.export_subgraph(canonical_id)?.properties).ok()
        } else {
            None
        };
        let action = if before.is_some() {
            ChangeAction::Update
        } else {
            ChangeAction::Create
        };

        let result = if copy_incoming_edges {
            crate::sync_edges::import_sync_subgraph(layer.as_ref(), subgraph, metadata)?
        } else {
            layer.import_subgraph(subgraph, metadata)?
        };
        self.record_timeline_entry(actor, layer.id(), action, canonical_id, before, || {
            layer
                .export_subgraph(canonical_id)
                .ok()
                .and_then(|sg| serde_json::to_value(&sg.properties).ok())
        })?;
        Ok(result)
    }

    /// Inserts a sync copy's pinned edge list and marks the copy complete, recording an Update when an edge was written.
    ///
    /// The completion key is a server-side marker and is never carried. An edge list that was already complete writes
    /// no edge and records nothing.
    pub fn complete_sync_edges_recorded(
        &self,
        layer_id: &str,
        canonical_id: &str,
        source: &elastane_core::SyncProvenanceFilter,
        completion: &elastane_core::SyncEdgeCompletion,
        actor: &str,
    ) -> Result<()> {
        self.require_audit_only("complete_sync_edges_recorded")?;
        let layer = self.writable_layer(layer_id, "complete sync edges")?;

        let before = layer
            .export_subgraph(canonical_id)
            .ok()
            .and_then(|sg| serde_json::to_value(&sg.properties).ok());
        if crate::sync_edges::complete_sync_edges(layer.as_ref(), canonical_id, source, completion)? {
            self.record_edge_update(layer.as_ref(), canonical_id, "sync edge", actor, before)?;
        }
        Ok(())
    }

    /// Stamps a live copy with the sync source it came from, recording an Update when the stamp changed the copy.
    pub fn stamp_sync_source_recorded(
        &self,
        layer_id: &str,
        canonical_id: &str,
        source: &elastane_core::SyncProvenanceFilter,
        actor: &str,
    ) -> Result<()> {
        self.require_audit_only("stamp_sync_source_recorded")?;
        let layer = self.writable_layer(layer_id, "stamp sync source")?;

        let before = layer.export_subgraph(canonical_id).ok().map(|sg| sg.properties);
        layer.stamp_sync_source(canonical_id, source)?;
        let Some(before) = before else {
            return Ok(());
        };

        let after = layer.export_subgraph(canonical_id).ok().map(|sg| sg.properties);
        if after.as_ref() == Some(&before) {
            return Ok(());
        }
        self.record_timeline_entry(
            actor,
            layer.id(),
            ChangeAction::Update,
            canonical_id,
            serde_json::to_value(&before).ok(),
            || {
                after
                    .as_ref()
                    .and_then(|properties| serde_json::to_value(properties).ok())
            },
        )
    }

    /// Sets and removes keys on the live copy and records the Update when something changed.
    ///
    /// `audit_only_when_synced` files the Update in the audit-only form for a copy that carries the sync source
    /// stamps. A copy without them gets the fed form.
    #[allow(clippy::too_many_arguments)]
    fn update_live_keys(
        &self,
        layer_id: &str,
        canonical_id: &str,
        set: &[(&str, Value)],
        remove: &[&str],
        actor: &str,
        operation: &str,
        audit_only_when_synced: bool,
    ) -> Result<bool> {
        let layer = self.writable_layer(layer_id, operation)?;
        if layer.node_by_canonical_id(canonical_id)?.is_none() {
            return Ok(false);
        }

        let current = layer.export_subgraph(canonical_id)?;
        let changed: Vec<(&str, Value)> = set
            .iter()
            .filter(|(key, value)| current.properties.get(*key) != Some(value))
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        let dropped: Vec<&str> = remove
            .iter()
            .copied()
            .filter(|key| current.properties.contains_key(*key))
            .collect();
        if changed.is_empty() && dropped.is_empty() {
            return Ok(false);
        }

        let before = serde_json::to_value(&current.properties).ok();
        write_live_keys(layer.as_ref(), canonical_id, changed.into_iter(), &dropped)?;

        let synced = carries_sync_source(&current.properties);
        let after = || {
            layer
                .export_subgraph(canonical_id)
                .ok()
                .and_then(|sg| serde_json::to_value(&sg.properties).ok())
        };
        // A fed entry for this node is already pending in the transaction. Beside it, an audit-only entry would leave
        // that fed entry out of date for a copier that never reads the audit-only label. The fed form adds no echo
        // the pending entry does not already carry.
        let fed_pending = self
            .outbox
            .as_ref()
            .is_some_and(|sink| sink.has_fed_entry(canonical_id));
        if audit_only_when_synced && synced && !fed_pending {
            self.record_audit_only_in_fed_transaction(
                actor,
                layer.id(),
                ChangeAction::Update,
                canonical_id,
                before,
                after,
                self.write_provenance.clone(),
            )?;
        } else {
            self.record_timeline_entry(actor, layer.id(), ChangeAction::Update, canonical_id, before, after)?;
        }
        Ok(true)
    }
}

/// The stamps a sync import puts on a copy. A node that carries any of them came from another database.
const SYNC_SOURCE_KEYS: &[&str] = &[
    "_provenance_sync_source_instance",
    "_provenance_sync_source_db_id",
    "_provenance_sync_source_layer",
];

/// Whether a node carries any sync source stamp, which makes it a copy of another database's node.
pub(crate) fn carries_sync_source(properties: &HashMap<String, Value>) -> bool {
    SYNC_SOURCE_KEYS
        .iter()
        .any(|key| properties.get(*key).is_some_and(|value| !matches!(value, Value::Null)))
}

/// What stamping a stored node would do. The one place that decides it, so the stamp and the backfill's preview cannot
/// drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommitSourceTarget {
    /// The node is not a commit. The rule leaves it alone.
    NotACommit,
    /// The node is a copy of another database's commit. Until synced copies are stamped audit-only, it is left alone.
    SyncedCopy,
    /// The node derives this source.
    Source(String),
    /// The node is a commit that derives no source: no full SHA, no usable `repository`, or a marker prefix.
    NoSource,
    /// The node is a full-SHA commit whose values do not rebuild its ID. A stored node is never refused, so it derives
    /// nothing and its key goes.
    Mismatch,
}

/// Decides what stamping the stored node `properties` would do. `properties` must carry the node's `canonical_id`.
pub(crate) fn commit_source_target(properties: &HashMap<String, Value>) -> Result<CommitSourceTarget> {
    let derived = match commit_source_rule(properties) {
        Ok(None) => return Ok(CommitSourceTarget::NotACommit),
        Ok(Some(derived)) => Ok(derived),
        Err(Error::CommitSourceMismatch(_)) => Err(CommitSourceTarget::Mismatch),
        Err(other) => return Err(other),
    };

    // A synced copy is left alone whatever the rule says about it, a mismatch included. A mismatch would otherwise
    // remove a key that a later build stamped.
    if carries_sync_source(properties) {
        return Ok(CommitSourceTarget::SyncedCopy);
    }
    Ok(match derived {
        Ok(Some(source)) => CommitSourceTarget::Source(source),
        Ok(None) => CommitSourceTarget::NoSource,
        Err(mismatch) => mismatch,
    })
}

/// The form an entry is filed in.
#[derive(Clone, Copy)]
enum EntryForm {
    /// The form the stack's audit mode sets.
    PerMode,
    /// The audit-only form, whatever the stack's mode.
    AuditOnly,
}

/// One edge rewrite on a retired source. The enum is the whole write surface of
/// [`LayerStack::rewrite_retired_source_edge`], so the method cannot write a node.
#[derive(Debug, Clone)]
pub enum EdgeRewrite<'a> {
    /// Adds an edge from the source to `to`.
    Insert {
        to: &'a str,
        properties: HashMap<String, Value>,
    },
    /// Removes every edge of the type from the source to `to`.
    Remove { to: &'a str },
}

/// Counts the edges of `edge_type` from every copy of `from` to every copy of `to`.
fn count_edges(layer: &dyn Layer, from: &str, to: &str, edge_type: &str) -> Result<u64> {
    ensure_plain_key("count_edges", edge_type)?;
    let rows = layer.execute_query_with_params(
        &format!("MATCH (a {{canonical_id: $from}})-[r:{edge_type}]->(b {{canonical_id: $to}}) RETURN count(r)"),
        HashMap::from([
            ("from".to_owned(), Value::String(from.into())),
            ("to".to_owned(), Value::String(to.into())),
        ]),
    )?;
    Ok(match rows.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n as u64,
        _ => 0,
    })
}

/// Refuses a key that is not a plain identifier, since a key is spliced into the query text.
fn ensure_plain_key(method: &'static str, key: &str) -> Result<()> {
    if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Ok(());
    }
    Err(Error::KeyNotServed {
        method,
        key: key.to_owned(),
        reason: "a key is letters, digits and underscores",
        instead: "a plain property name",
    })
}

/// Sets and removes keys on the live copy of `canonical_id` through `layer`.
fn write_live_keys<'a>(
    layer: &dyn Layer,
    canonical_id: &str,
    set: impl Iterator<Item = (&'a str, Value)>,
    remove: &[&str],
) -> Result<()> {
    let mut params = HashMap::from([("cid".to_owned(), Value::String(canonical_id.into()))]);
    let mut assignments = Vec::new();
    for (n, (key, value)) in set.enumerate() {
        ensure_plain_key("write_live_keys", key)?;
        params.insert(format!("v{n}"), value);
        assignments.push(format!("n.{key} = $v{n}"));
    }
    if !assignments.is_empty() {
        layer.execute_query_with_params(
            &format!(
                "MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL SET {}",
                assignments.join(", ")
            ),
            params.clone(),
        )?;
    }
    if !remove.is_empty() {
        for key in remove {
            ensure_plain_key("write_live_keys", key)?;
        }
        let removals: Vec<String> = remove.iter().map(|key| format!("n.{key}")).collect();
        layer.execute_query_with_params(
            &format!(
                "MATCH (n) WHERE n.canonical_id = $cid AND n.retired_at IS NULL REMOVE {}",
                removals.join(", ")
            ),
            HashMap::from([("cid".to_owned(), Value::String(canonical_id.into()))]),
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
struct ConsensusGroup {
    label: String,
    properties: HashMap<String, Value>,
    normalized: Vec<(String, Value)>,
    candidates: Vec<ConsensusCandidate>,
    best_priority: elastane_core::Priority,
    best_layer_id: String,
}

/// What the commit-source rule says about a map that creates or replaces a node.
///
/// `None` is a node that is not a commit, which the rule leaves alone. `Some(None)` is a commit that derives no source.
fn commit_source_rule(properties: &HashMap<String, Value>) -> Result<Option<Option<String>>> {
    let is_commit = matches!(
        properties.get("canonical_id"),
        Some(Value::String(id)) if id.starts_with(elastane_core::COMMIT_CANONICAL_ID_PREFIX)
    );
    if !is_commit {
        return Ok(None);
    }
    elastane_core::derive_commit_source(properties)
        .map(Some)
        .map_err(Error::CommitSourceMismatch)
}

/// Sets `_coord_source` on a commit's new properties to the value they derive, or removes it when they derive none.
///
/// A key the caller's map carried forward from the stored node never survives unchecked. A commit whose full-SHA
/// `repository` and `commit_sha` do not rebuild its ID is refused.
fn apply_commit_source(properties: &mut HashMap<String, Value>) -> Result<()> {
    match commit_source_rule(properties)? {
        None => {}
        Some(Some(source)) => {
            properties.insert(
                elastane_core::COORDINATE_SOURCE_KEY.to_owned(),
                Value::String(source.into()),
            );
        }
        Some(None) => {
            properties.remove(elastane_core::COORDINATE_SOURCE_KEY);
        }
    }
    Ok(())
}

/// Refuses the commit a write of `properties` would refuse, and writes nothing.
fn check_commit_source(properties: &HashMap<String, Value>) -> Result<()> {
    commit_source_rule(properties).map(|_| ())
}

/// Returns `true` when `existing` and `incoming` are equal after dropping
/// `canonical_id`, every never-carried key and every key in `non_diffable` from each side.
///
/// `existing` comes from [`Layer::export_subgraph`], which already strips
/// `canonical_id`; `incoming` is the caller-supplied property map, which
/// carries it. Stripping it on both sides keeps the helper symmetric and the
/// caller's `non_diffable` semantics straightforward. A never-carried key such as `inserted_at` is stamped on
/// the stored copy and never present in a request, so counting it would make every upsert look changed.
///
/// An upsert uses it to tell `Unchanged` from `Updated`. A caller that reads the live node itself, for example to skip
/// an embedding for a write that will change nothing, uses it to reach the same answer.
///
/// `_coord_source` is never diffed, whatever the caller lists. The stack derives it for a commit, so a resend that
/// differs only in that key must read as unchanged, or every resend of an unstamped commit would rewrite the node and
/// risk its vector. The key lands through [`LayerStack::set_server_keys`] instead.
pub fn diff_properties_match(
    existing: &HashMap<String, Value>,
    incoming: &HashMap<String, Value>,
    non_diffable: &[&str],
) -> bool {
    let is_excluded = |key: &str| {
        key == "canonical_id"
            || key == elastane_core::COORDINATE_SOURCE_KEY
            || NEVER_CARRIED_KEYS.contains(&key)
            || non_diffable.contains(&key)
    };

    let filtered_existing: HashMap<&str, &Value> = existing
        .iter()
        .filter(|(k, _)| !is_excluded(k))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    let filtered_incoming: HashMap<&str, &Value> = incoming
        .iter()
        .filter(|(k, _)| !is_excluded(k))
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    filtered_existing == filtered_incoming
}

/// Builds a [`ConsensusDecision`] from scanned candidates and a config.
///
/// Used by both `evaluate_consensus` and `report_conflicts` to guarantee
/// identical decision logic.
fn build_decision(canonical_id: &str, candidates: &[ConsensusCandidate], config: ConsensusConfig) -> ConsensusDecision {
    let total_layers = candidates.len();

    if candidates.is_empty() {
        return ConsensusDecision {
            canonical_id: canonical_id.to_owned(),
            total_layers,
            quorum_k: config.quorum_k,
            min_layers: config.min_layers,
            quorum_met: false,
            label: None,
            properties: None,
            agreeing_layers: Vec::new(),
            dissenting_layers: Vec::new(),
        };
    }

    let mut groups = group_consensus_candidates(candidates);
    sort_consensus_groups(&mut groups);
    let winner = groups.into_iter().next().expect("candidate groups are non-empty");

    let quorum_met = total_layers >= config.min_layers && winner.candidates.len() >= config.quorum_k;
    let agreeing_layers: Vec<_> = winner
        .candidates
        .iter()
        .map(|candidate| candidate.layer.clone())
        .collect();

    let dissenting_layers = if quorum_met {
        let agreeing: HashSet<_> = agreeing_layers.iter().map(|layer| layer.as_str()).collect();
        candidates
            .iter()
            .filter(|candidate| !agreeing.contains(candidate.layer.as_str()))
            .map(|candidate| candidate.layer.clone())
            .collect()
    } else {
        Vec::new()
    };

    ConsensusDecision {
        canonical_id: canonical_id.to_owned(),
        total_layers,
        quorum_k: config.quorum_k,
        min_layers: config.min_layers,
        quorum_met,
        label: Some(winner.label),
        properties: quorum_met.then_some(winner.properties),
        agreeing_layers,
        dissenting_layers,
    }
}

/// Sorts consensus groups in deterministic winner order: largest group first,
/// then highest priority (lowest numeric value), then lexicographically
/// smallest layer ID.
fn sort_consensus_groups(groups: &mut [ConsensusGroup]) {
    groups.sort_by(|a, b| {
        a.candidates
            .len()
            .cmp(&b.candidates.len())
            .reverse()
            .then_with(|| a.best_priority.cmp(&b.best_priority))
            .then_with(|| a.best_layer_id.cmp(&b.best_layer_id))
    });
}

fn group_consensus_candidates(candidates: &[ConsensusCandidate]) -> Vec<ConsensusGroup> {
    let mut groups = Vec::new();

    for candidate in candidates {
        let normalized = consensus_properties(&candidate.label, &candidate.properties);

        if let Some(group) = groups
            .iter_mut()
            .find(|group: &&mut ConsensusGroup| group.label == candidate.label && group.normalized == normalized)
        {
            if candidate.priority < group.best_priority
                || (candidate.priority == group.best_priority
                    && candidate.layer.as_str() < group.best_layer_id.as_str())
            {
                group.best_priority = candidate.priority;
                group.best_layer_id = candidate.layer.as_str().to_owned();
            }
            group.candidates.push(candidate.clone());
            continue;
        }

        groups.push(ConsensusGroup {
            label: candidate.label.clone(),
            properties: normalized.iter().cloned().collect(),
            normalized,
            best_priority: candidate.priority,
            best_layer_id: candidate.layer.as_str().to_owned(),
            candidates: vec![candidate.clone()],
        });
    }

    groups
}

fn consensus_properties(_label: &str, properties: &HashMap<String, Value>) -> Vec<(String, Value)> {
    let mut filtered = Vec::new();

    for (key, value) in properties {
        if is_consensus_system_property(key) {
            continue;
        }
        filtered.push((key.clone(), value.clone()));
    }

    filtered.sort_by(|a, b| a.0.cmp(&b.0));
    filtered
}

fn is_consensus_system_property(key: &str) -> bool {
    matches!(
        key,
        "canonical_id" | "retired_at" | "inserted_at" | "created_at" | "updated_at"
    )
        || key.starts_with("_provenance_")
        // Certification is an attestation about a fact, not part of its content.
        // Excluding it keeps consensus inert to certification: a certified fact
        // and an uncertified sibling with the same content still agree.
        || key.starts_with("_certification_")
        // Coordinates place a chunk in its source. A moved file changes them without changing what the fact says.
        || elastane_core::COORDINATE_KEYS.contains(&key)
}

/// Returns `true` when `new` differs from `existing` in a property consensus
/// compares.
///
/// A write that returns `true` makes a node's agreement provenance false, so
/// the write drops it. The test is built from the predicate consensus uses, so
/// the two cannot drift. Keys the server recomputes on every write
/// (`last_ingested_at`, `secret_scan_*`, `embedding_config_id`) are left out,
/// as are vectors. A re-ingest of identical content, or a scan-policy change,
/// therefore keeps agreement.
pub fn changes_consensus_compared_property(existing: &HashMap<String, Value>, new: &HashMap<String, Value>) -> bool {
    fn compared(properties: &HashMap<String, Value>) -> HashMap<&str, &Value> {
        properties
            .iter()
            .filter(|(k, v)| {
                !is_consensus_system_property(k)
                    && !elastane_core::is_recomputed_key(k)
                    && !matches!(v, Value::Vector(_))
            })
            .map(|(k, v)| (k.as_str(), v))
            .collect()
    }
    compared(existing) != compared(new)
}

/// Reads a node's reserved `_certification_*` properties off `layer`, returning
/// an empty map when the node is absent or uncertified. Used to carry a
/// materialized fact's own certification across a re-materialization rebuild.
fn certification_properties(layer: &dyn Layer, canonical_id: &str) -> HashMap<String, Value> {
    layer
        .export_subgraph(canonical_id)
        .map(|sg| {
            sg.properties
                .into_iter()
                .filter(|(k, _)| k.starts_with("_certification_"))
                .collect()
        })
        .unwrap_or_default()
}

/// Attempts to extract an `updated_at` timestamp from a query result row.
///
/// Uses the same two-strategy lookup as [`extract_canonical_id`]: first by
/// column name, then by probing `Value::Map` entries. Returns the value as
/// `i64` (milliseconds since epoch).
fn extract_updated_at(row: &[Value], columns: &[String]) -> Option<i64> {
    // Strategy 1: column name match.
    for (i, col) in columns.iter().enumerate() {
        if (col == "updated_at" || col.ends_with(".updated_at"))
            && let Some(Value::Int64(ts)) = row.get(i)
        {
            return Some(*ts);
        }
    }

    // Strategy 2: look inside Value::Map entries.
    for val in row {
        if let Some(map) = val.as_map() {
            for (key, value) in map {
                if key.to_string() == "updated_at"
                    && let Value::Int64(ts) = value
                {
                    return Some(*ts);
                }
            }
        }
    }

    None
}

/// Attempts to extract a `canonical_id` from a query result row.
///
/// Tries two strategies:
/// 1. Looks for a column named `"canonical_id"` or ending in `".canonical_id"`
///    and reads the string value at that column index.
/// 2. Looks for a [`Value::Map`] in the row that contains a `"canonical_id"` key.
///
/// Returns `None` if no canonical_id is found (the row will not be deduplicated).
fn extract_canonical_id(row: &[Value], columns: &[String]) -> Option<String> {
    // Strategy 1: column name match.
    for (i, col) in columns.iter().enumerate() {
        if (col == "canonical_id" || col.ends_with(".canonical_id"))
            && let Some(Value::String(s)) = row.get(i)
        {
            return Some(s.to_string());
        }
    }

    // Strategy 2: look inside Value::Map entries.
    for val in row {
        if let Some(map) = val.as_map() {
            for (key, value) in map {
                if key.to_string() == "canonical_id"
                    && let Value::String(s) = value
                {
                    return Some(s.to_string());
                }
            }
        }
    }

    None
}

/// Computes, per `canonical_id`, the priority of the winning decree copy: the
/// lowest priority value (highest authority) among copies carrying
/// `_decree_strength`. Copies without a `canonical_id` and non-decree copies
/// are ignored.
///
/// Every hit's `_decree_strength` is validated, so an unrecognized value
/// anywhere is a loud error even when that copy is not duplicated.
///
/// `unmatched` holds decree winners that no hit carries because a search filter
/// excluded the decree copy. They count the same, so a shadowed copy that does
/// match the filter is still dropped.
fn decree_winner_priorities<'a>(
    hits: impl Iterator<Item = (i32, &'a SearchHit)>,
    unmatched: &HashMap<String, i32>,
    skip_pages: bool,
) -> Result<HashMap<String, i32>> {
    let mut winners: HashMap<String, i32> = unmatched.clone();
    for (priority, hit) in hits {
        let is_decree = hit.decree_strength().map_err(Error::Core)?.is_some();
        // A page's decree was weighed when its version was chosen, so it adds no per-ID winner.
        let in_page = skip_pages
            && hit
                .canonical_id
                .as_deref()
                .is_some_and(|cid| page_key_of(cid).is_some());
        if is_decree
            && !in_page
            && let Some(cid) = &hit.canonical_id
        {
            winners
                .entry(cid.clone())
                .and_modify(|best| {
                    if priority < *best {
                        *best = priority;
                    }
                })
                .or_insert(priority);
        }
    }
    Ok(winners)
}

/// Whether a hit survives the decree pre-pass. A copy of a decreed
/// `canonical_id` survives only when it sits in the winning (highest-authority)
/// layer, so the shadowed copies are dropped before resolution. Copies of an
/// undecreed `canonical_id`, and rows without one, always survive.
fn survives_decree_prepass(canonical_id: Option<&str>, priority: i32, winners: &HashMap<String, i32>) -> bool {
    match canonical_id {
        Some(cid) => winners.get(cid).is_none_or(|&win| win == priority),
        None => true,
    }
}

/// Drops the shadowed copies of every decreed `canonical_id` from a per-layer
/// search fan-out, keeping only the highest-authority decree copy. Undecreed
/// ids are untouched. Running this before fusion/dedup makes the surviving
/// decree copy the resolved representative regardless of ranking or conflict
/// policy. Returns the fan-out unchanged when no copy is a decree.
fn apply_decree_prepass(
    fan_out: Vec<(i32, Vec<SearchHit>)>,
    unmatched: &HashMap<String, i32>,
    skip_pages: bool,
) -> Result<Vec<(i32, Vec<SearchHit>)>> {
    let winners = decree_winner_priorities(
        fan_out.iter().flat_map(|(p, hits)| hits.iter().map(move |h| (*p, h))),
        unmatched,
        skip_pages,
    )?;
    if winners.is_empty() {
        return Ok(fan_out);
    }
    Ok(fan_out
        .into_iter()
        .map(|(p, hits)| {
            let kept = hits
                .into_iter()
                .filter(|h| survives_decree_prepass(h.canonical_id.as_deref(), p, &winners))
                .collect();
            (p, kept)
        })
        .collect())
}

/// As [`apply_decree_prepass`], for the [`LayerSearchResult`] fan-out shape used
/// by the ranked search path.
fn apply_decree_prepass_layer_results(
    layer_results: Vec<LayerSearchResult>,
    unmatched: &HashMap<String, i32>,
    skip_pages: bool,
) -> Result<Vec<LayerSearchResult>> {
    let winners = decree_winner_priorities(
        layer_results
            .iter()
            .flat_map(|lr| lr.hits.iter().map(move |h| (lr.priority.value(), h))),
        unmatched,
        skip_pages,
    )?;
    if winners.is_empty() {
        return Ok(layer_results);
    }
    Ok(layer_results
        .into_iter()
        .map(|mut lr| {
            let p = lr.priority.value();
            lr.hits
                .retain(|h| survives_decree_prepass(h.canonical_id.as_deref(), p, &winners));
            lr
        })
        .collect())
}

/// As [`apply_decree_prepass`], for the explain-mode fan-out shape, whose hits
/// carry a stage-1 breakdown alongside each [`SearchHit`].
fn apply_decree_prepass_explained(
    layer_results: Vec<LayerSearchResultExplained>,
    unmatched: &HashMap<String, i32>,
    skip_pages: bool,
) -> Result<Vec<LayerSearchResultExplained>> {
    let winners = decree_winner_priorities(
        layer_results
            .iter()
            .flat_map(|lr| lr.hits.iter().map(move |(h, _)| (lr.priority.value(), h))),
        unmatched,
        skip_pages,
    )?;
    if winners.is_empty() {
        return Ok(layer_results);
    }
    Ok(layer_results
        .into_iter()
        .map(|mut lr| {
            let p = lr.priority.value();
            lr.hits
                .retain(|(h, _)| survives_decree_prepass(h.canonical_id.as_deref(), p, &winners));
            lr
        })
        .collect())
}

/// The decree pre-pass collapses each decreed `canonical_id` to its winning
/// copy, so it is skipped for the deliberately non-deduplicating search
/// surfaces: derivation listings and the `ReturnAll` conflict policy.
fn decree_prepass_applies(ranking: &RankingPolicy, include_derivations: bool) -> bool {
    !include_derivations && !matches!(ranking, RankingPolicy::ConflictPolicy(ConflictPolicy::ReturnAll))
}

/// `HigherPriorityWins` for search hits: first-seen `canonical_id` wins
/// (layers are in priority order). Hits without `canonical_id` are always
/// included.
fn search_higher_priority_wins(fan_out: Vec<(i32, Vec<SearchHit>)>) -> Vec<SearchHit> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut hits = Vec::new();

    for (_priority, layer_hits) in fan_out {
        for hit in layer_hits {
            match &hit.canonical_id {
                Some(cid) => {
                    if seen.insert(cid.clone()) {
                        hits.push(hit);
                    }
                }
                None => {
                    hits.push(hit);
                }
            }
        }
    }

    hits
}

/// `ReturnAll` for search hits: no deduplication.
fn search_return_all(fan_out: Vec<(i32, Vec<SearchHit>)>) -> Vec<SearchHit> {
    let mut hits = Vec::new();
    for (_priority, layer_hits) in fan_out {
        hits.extend(layer_hits);
    }
    hits
}

/// `MostRecentWins` for search hits: for each `canonical_id`, keep the hit
/// with the largest `updated_at` property value. Ties broken by layer
/// priority (lower priority value wins).
///
/// Materialized entities (from consensus materialization) always win over
/// their source entities regardless of timestamp, since the materialized
/// version is the authoritative representative of the provenance chain.
fn search_most_recent_wins(fan_out: Vec<(i32, Vec<SearchHit>)>) -> Vec<SearchHit> {
    let mut groups: HashMap<String, (i32, SearchHit)> = HashMap::new();
    let mut no_cid = Vec::new();

    for (priority, layer_hits) in fan_out {
        for hit in layer_hits {
            match &hit.canonical_id {
                Some(cid) => {
                    let ts = extract_updated_at_from_properties(&hit.properties);
                    let is_mat = hit.is_materialized();
                    match groups.entry(cid.clone()) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert((priority, hit));
                        }
                        std::collections::hash_map::Entry::Occupied(mut e) => {
                            let (existing_priority, existing_hit) = e.get();
                            let existing_mat = existing_hit.is_materialized();
                            let existing_ts = extract_updated_at_from_properties(&existing_hit.properties);

                            // Materialized entities take precedence over non-materialized
                            // sources in the same provenance chain. Between two materialized
                            // entities (multi-tier cascading), prefer higher authority.
                            let cmp = is_mat
                                .cmp(&existing_mat)
                                .then_with(|| ts.unwrap_or(i64::MIN).cmp(&existing_ts.unwrap_or(i64::MIN)))
                                .then_with(|| existing_priority.cmp(&priority));
                            if cmp == std::cmp::Ordering::Greater {
                                e.insert((priority, hit));
                            }
                        }
                    }
                }
                None => {
                    no_cid.push(hit);
                }
            }
        }
    }

    let mut hits: Vec<SearchHit> = groups.into_values().map(|(_, hit)| hit).collect();
    hits.extend(no_cid);
    hits
}

/// Extracts `updated_at` as `i64` from a `SearchHit`'s properties map.
fn extract_updated_at_from_properties(properties: &HashMap<String, Value>) -> Option<i64> {
    match properties.get("updated_at") {
        Some(Value::Int64(ts)) => Some(*ts),
        _ => None,
    }
}

/// Fuses per-layer search results into a single ranked list using the given
/// [`RankingPolicy`].
///
/// This is the stage-2 (cross-layer) fusion step. Each layer's hits are
/// treated as a separate source. Scores are fused via Grafeo's
/// [`fuse_results`], then deduplicated by `canonical_id`.
#[doc(hidden)]
pub fn fuse_cross_layer(
    layer_results: Vec<LayerSearchResult>,
    policy: &RankingPolicy,
    k: usize,
    include_derivations: bool,
) -> Vec<RankedHit> {
    if layer_results.is_empty() {
        return Vec::new();
    }

    match policy {
        RankingPolicy::Rrf { k: rrf_k } => {
            fuse_with_method(layer_results, &FusionMethod::Rrf { k: *rrf_k }, k, include_derivations)
        }
        RankingPolicy::PriorityWeighted { base_weight } => {
            let weights = priority_weights(layer_results.len(), *base_weight);
            fuse_with_method(
                layer_results,
                &FusionMethod::Weighted { weights },
                k,
                include_derivations,
            )
        }
        RankingPolicy::RelevanceOnly => {
            let n = layer_results.len();
            let weight = 1.0 / n as f64;
            let weights = vec![weight; n];
            fuse_with_method(
                layer_results,
                &FusionMethod::Weighted { weights },
                k,
                include_derivations,
            )
        }
        RankingPolicy::ConflictPolicy(cp) => fuse_with_conflict_policy(layer_results, cp, k, include_derivations),
    }
}

/// Applies Grafeo's [`fuse_results`] with the given [`FusionMethod`], then
/// resolves fused results back to [`RankedHit`] values.
///
/// To enable cross-layer boosting (e.g., RRF boosting an entity found in
/// multiple layers), hits are mapped to synthetic `NodeId`s based on
/// `canonical_id` before fusion. This ensures the same entity gets the same
/// identity key across layers. Hits without a `canonical_id` each get a
/// unique synthetic ID to prevent false merging.
///
/// This also resolves provenance chains from consensus materialization: a
/// materialized entity and its source entities share the same `canonical_id`,
/// so they map to the same synthetic ID. The `best_hit` tracking keeps the
/// highest-priority (most-authoritative) version, which is the materialized
/// entity in the ancestor layer.
fn fuse_with_method(
    layer_results: Vec<LayerSearchResult>,
    method: &FusionMethod,
    k: usize,
    include_derivations: bool,
) -> Vec<RankedHit> {
    // Map canonical_id → synthetic NodeId so fuse_results can merge the
    // same entity across layers. Hits without canonical_id get unique IDs.
    // When include_derivations is true, every hit gets a unique synthetic ID
    // so provenance chains are not collapsed.
    let mut cid_to_synthetic: HashMap<String, NodeId> = HashMap::new();
    let mut next_id: u64 = 1;

    // Also track the best (highest-priority) source for each synthetic ID
    // so we can resolve back to full hit data after fusion.
    let mut best_hit: HashMap<NodeId, (&SearchHit, &LayerId, Priority)> = HashMap::new();

    let mut sources: Vec<Vec<(NodeId, f64)>> = Vec::with_capacity(layer_results.len());

    for lr in &layer_results {
        let mut source = Vec::with_capacity(lr.hits.len());
        for hit in &lr.hits {
            let synthetic = if include_derivations {
                // Every hit gets a unique ID — no merging by canonical_id.
                let id = NodeId::new(next_id);
                next_id += 1;
                id
            } else {
                match &hit.canonical_id {
                    Some(cid) => *cid_to_synthetic.entry(cid.clone()).or_insert_with(|| {
                        let id = NodeId::new(next_id);
                        next_id += 1;
                        id
                    }),
                    None => {
                        let id = NodeId::new(next_id);
                        next_id += 1;
                        id
                    }
                }
            };

            source.push((synthetic, hit.score));

            // Keep the version from the highest-priority layer.
            match best_hit.entry(synthetic) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert((hit, &lr.layer_id, lr.priority));
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if lr.priority < e.get().2 {
                        e.insert((hit, &lr.layer_id, lr.priority));
                    }
                }
            }
        }
        sources.push(source);
    }

    let fused = fuse_results(&sources, method, k);

    // Resolve fused synthetic IDs back to RankedHit.
    let mut ranked: Vec<RankedHit> = Vec::with_capacity(fused.len());
    for (synthetic, fused_score) in fused {
        if let Some((hit, layer_id, priority)) = best_hit.get(&synthetic) {
            ranked.push(RankedHit {
                canonical_id: hit.canonical_id.clone(),
                node_id: hit.node_id,
                score: fused_score,
                label: hit.label.clone(),
                properties: hit.properties.clone(),
                source_layer: (*layer_id).clone(),
                source_priority: *priority,
            });
        }
    }

    ranked
}

/// As [`fuse_cross_layer`], but returns each hit's stage-2 breakdown
/// alongside it, merged with the stage-1 breakdown already captured on its
/// input pair.
fn fuse_cross_layer_explained(
    layer_results: Vec<LayerSearchResultExplained>,
    policy: &RankingPolicy,
    k: usize,
    include_derivations: bool,
) -> Vec<(RankedHit, HitExplain)> {
    if layer_results.is_empty() {
        return Vec::new();
    }

    match policy {
        RankingPolicy::Rrf { k: rrf_k } => {
            let rrf_k = *rrf_k;
            fuse_with_method_explained(
                layer_results,
                &FusionMethod::Rrf { k: rrf_k },
                k,
                include_derivations,
                |layer_contributions| CrossLayerFusionExplain::Rrf {
                    k: rrf_k,
                    layer_contributions,
                },
            )
        }
        RankingPolicy::PriorityWeighted { base_weight } => {
            let weights = priority_weights(layer_results.len(), *base_weight);
            let base_weight = *base_weight;
            fuse_with_method_explained(
                layer_results,
                &FusionMethod::Weighted { weights },
                k,
                include_derivations,
                move |layer_contributions| CrossLayerFusionExplain::PriorityWeighted {
                    base_weight,
                    layer_contributions,
                },
            )
        }
        RankingPolicy::RelevanceOnly => {
            let n = layer_results.len();
            let weight = 1.0 / n as f64;
            let weights = vec![weight; n];
            fuse_with_method_explained(
                layer_results,
                &FusionMethod::Weighted { weights },
                k,
                include_derivations,
                |layer_contributions| CrossLayerFusionExplain::RelevanceOnly { layer_contributions },
            )
        }
        RankingPolicy::ConflictPolicy(cp) => {
            fuse_with_conflict_policy_explained(layer_results, cp, k, include_derivations)
        }
    }
}

/// As [`fuse_with_method`], but also decomposes each hit's fused score into
/// its per-layer contributions (via [`decompose_fusion_contributions`], the
/// same `sources`/`method` fed to [`fuse_results`]) and carries forward the
/// stage-1 breakdown already captured on each input hit.
///
/// `build_explain` turns a hit's `(LayerId, contribution)` list into the
/// right [`CrossLayerFusionExplain`] variant — needed because
/// [`RankingPolicy::PriorityWeighted`] and [`RankingPolicy::RelevanceOnly`]
/// both lower to the same [`FusionMethod::Weighted`], so `method` alone
/// can't tell them apart.
fn fuse_with_method_explained(
    layer_results: Vec<LayerSearchResultExplained>,
    method: &FusionMethod,
    k: usize,
    include_derivations: bool,
    build_explain: impl Fn(Vec<(LayerId, f64)>) -> CrossLayerFusionExplain,
) -> Vec<(RankedHit, HitExplain)> {
    let mut cid_to_synthetic: HashMap<String, NodeId> = HashMap::new();
    let mut next_id: u64 = 1;

    let mut best_hit: HashMap<NodeId, (&SearchHit, &HitExplain, &LayerId, Priority)> = HashMap::new();

    let mut sources: Vec<Vec<(NodeId, f64)>> = Vec::with_capacity(layer_results.len());
    let mut layer_ids: Vec<LayerId> = Vec::with_capacity(layer_results.len());

    for lr in &layer_results {
        layer_ids.push(lr.layer_id.clone());
        let mut source = Vec::with_capacity(lr.hits.len());
        for (hit, explain) in &lr.hits {
            let synthetic = if include_derivations {
                let id = NodeId::new(next_id);
                next_id += 1;
                id
            } else {
                match &hit.canonical_id {
                    Some(cid) => *cid_to_synthetic.entry(cid.clone()).or_insert_with(|| {
                        let id = NodeId::new(next_id);
                        next_id += 1;
                        id
                    }),
                    None => {
                        let id = NodeId::new(next_id);
                        next_id += 1;
                        id
                    }
                }
            };

            source.push((synthetic, hit.score));

            match best_hit.entry(synthetic) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert((hit, explain, &lr.layer_id, lr.priority));
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if lr.priority < e.get().3 {
                        e.insert((hit, explain, &lr.layer_id, lr.priority));
                    }
                }
            }
        }
        sources.push(source);
    }

    let fused = fuse_results(&sources, method, k);
    let contributions = decompose_fusion_contributions(&sources, method);

    let mut ranked: Vec<(RankedHit, HitExplain)> = Vec::with_capacity(fused.len());
    for (synthetic, fused_score) in fused {
        let Some((hit, stage_one_explain, layer_id, priority)) = best_hit.get(&synthetic) else {
            continue;
        };

        let layer_contributions: Vec<(LayerId, f64)> = layer_ids
            .iter()
            .enumerate()
            .filter_map(|(i, lid)| contributions[i].get(&synthetic).map(|c| (lid.clone(), *c)))
            .collect();

        let classification = if hit.is_materialized() || hit.is_internalized() {
            HitClassification::Derived
        } else {
            HitClassification::Direct
        };

        ranked.push((
            RankedHit {
                canonical_id: hit.canonical_id.clone(),
                node_id: hit.node_id,
                score: fused_score,
                label: hit.label.clone(),
                properties: hit.properties.clone(),
                source_layer: (*layer_id).clone(),
                source_priority: *priority,
            },
            HitExplain {
                text_score: stage_one_explain.text_score,
                vector_score: stage_one_explain.vector_score,
                per_layer_fusion: stage_one_explain.per_layer_fusion.clone(),
                cross_layer_fusion: Some(build_explain(layer_contributions)),
                expansion: None,
                classification,
            },
        ));
    }

    ranked
}

/// As [`fuse_with_conflict_policy`], but pairs each surviving hit with a
/// minimal [`HitExplain`]. [`RankingPolicy::ConflictPolicy`] is a
/// priority/recency winner-take-all dedup, not a summed score, so there is
/// no per-source decomposition to report — `cross_layer_fusion` carries the
/// winning hit's own score as-is. This delegates to the real
/// `fuse_with_conflict_policy` for the ranking itself, so the scores and
/// order are identical to the non-explain path.
fn fuse_with_conflict_policy_explained(
    layer_results: Vec<LayerSearchResultExplained>,
    cp: &ConflictPolicy,
    k: usize,
    include_derivations: bool,
) -> Vec<(RankedHit, HitExplain)> {
    let plain: Vec<LayerSearchResult> = layer_results
        .into_iter()
        .map(|lr| LayerSearchResult {
            layer_id: lr.layer_id,
            priority: lr.priority,
            hits: lr.hits.into_iter().map(|(hit, _)| hit).collect(),
        })
        .collect();

    fuse_with_conflict_policy(plain, cp, k, include_derivations)
        .into_iter()
        .map(|hit| {
            let classification = if hit.is_materialized() || hit.is_internalized() {
                HitClassification::Derived
            } else {
                HitClassification::Direct
            };
            let explain = HitExplain {
                text_score: None,
                vector_score: None,
                per_layer_fusion: None,
                cross_layer_fusion: Some(CrossLayerFusionExplain::ConflictPolicy {
                    contribution: hit.score,
                }),
                expansion: None,
                classification,
            };
            (hit, explain)
        })
        .collect()
}

/// Returns the number of candidates each layer should fetch for a search request.
///
/// When diversity reranking is enabled, layers fetch more candidates (`fetch_k`)
/// so the fused pool is large enough for MMR to trade relevance for diversity.
/// Defaults to `k * 4` when `DiversityPolicy::fetch_k` is `None`.
fn effective_k_for_request(request: &SearchRequest) -> usize {
    match &request.diversity {
        Some(div) => div.fetch_k.unwrap_or(request.k * 4),
        None => request.k,
    }
}

/// Reranks fused results using Maximal Marginal Relevance to balance relevance
/// with diversity.
///
/// Extracts embedding vectors from each [`RankedHit`]'s properties using
/// `vector_property` as the key. Candidates without a vector are excluded from
/// reranking. Delegates to Grafeo's [`mmr_select`] for the greedy MMR selection.
fn rerank_mmr(
    candidates: Vec<RankedHit>,
    policy: &DiversityPolicy,
    vector_property: &str,
    query_vector: &[f32],
    k: usize,
) -> Vec<RankedHit> {
    if candidates.is_empty() {
        return Vec::new();
    }

    // Build (NodeId, query_distance, &[f32]) triples for mmr_select.
    // Use the candidate's index as a synthetic NodeId so we can map back.
    let query_f32: Vec<f32> = query_vector.to_vec();
    let mut indexed_candidates: Vec<(usize, f32, &[f32])> = Vec::new();

    for (i, hit) in candidates.iter().enumerate() {
        if let Some(vec) = hit.properties.get(vector_property).and_then(|v| v.as_vector()) {
            let dist = compute_distance(&query_f32, vec, DistanceMetric::Cosine);
            indexed_candidates.push((i, dist, vec));
        }
    }

    if indexed_candidates.is_empty() {
        return candidates;
    }

    // Convert to the (NodeId, f32, &[f32]) format mmr_select expects.
    let mmr_input: Vec<(NodeId, f32, &[f32])> = indexed_candidates
        .iter()
        .map(|(idx, dist, vec)| (NodeId::new(*idx as u64), *dist, *vec))
        .collect();

    let selected = mmr_select(&query_f32, &mmr_input, k, policy.lambda as f32, DistanceMetric::Cosine);

    // Map selected NodeIds (which encode original indices) back to RankedHit.
    // We need to move out of candidates by index, so collect into an indexed vec.
    let mut candidates_by_idx: HashMap<usize, RankedHit> = candidates.into_iter().enumerate().collect();

    selected
        .into_iter()
        .filter_map(|(node_id, _dist)| candidates_by_idx.remove(&(node_id.as_u64() as usize)))
        .collect()
}

/// As [`rerank_mmr`], but carries each candidate's [`HitExplain`] through the
/// same selection. Reuses the candidate's *index into this call's input* —
/// not `node_id` — as the synthetic id `mmr_select` selects by, exactly as
/// `rerank_mmr` does; `RankedHit::node_id` is only unique within its source
/// layer and can collide across separate-database layers, so it cannot be
/// used to re-pair explain data after selection.
fn rerank_mmr_explained(
    candidates: Vec<(RankedHit, HitExplain)>,
    policy: &DiversityPolicy,
    vector_property: &str,
    query_vector: &[f32],
    k: usize,
) -> Vec<(RankedHit, HitExplain)> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let query_f32: Vec<f32> = query_vector.to_vec();
    let mut indexed_candidates: Vec<(usize, f32, &[f32])> = Vec::new();

    for (i, (hit, _)) in candidates.iter().enumerate() {
        if let Some(vec) = hit.properties.get(vector_property).and_then(|v| v.as_vector()) {
            let dist = compute_distance(&query_f32, vec, DistanceMetric::Cosine);
            indexed_candidates.push((i, dist, vec));
        }
    }

    if indexed_candidates.is_empty() {
        return candidates;
    }

    let mmr_input: Vec<(NodeId, f32, &[f32])> = indexed_candidates
        .iter()
        .map(|(idx, dist, vec)| (NodeId::new(*idx as u64), *dist, *vec))
        .collect();

    let selected = mmr_select(&query_f32, &mmr_input, k, policy.lambda as f32, DistanceMetric::Cosine);

    let mut candidates_by_idx: HashMap<usize, (RankedHit, HitExplain)> = candidates.into_iter().enumerate().collect();

    selected
        .into_iter()
        .filter_map(|(node_id, _dist)| candidates_by_idx.remove(&(node_id.as_u64() as usize)))
        .collect()
}

/// Falls back to the existing conflict-policy dedup semantics then wraps results as [`RankedHit`].
///
/// NodeIds can collide across separate-database layers, so hits are remapped
/// to globally-unique synthetic IDs before dedup. A reverse map resolves
/// each surviving hit back to its original (node_id, layer) pair.
fn fuse_with_conflict_policy(
    layer_results: Vec<LayerSearchResult>,
    cp: &ConflictPolicy,
    k: usize,
    include_derivations: bool,
) -> Vec<RankedHit> {
    // Build a map from priority to (LayerId, Priority) for resolution.
    let layer_meta: HashMap<i32, (&LayerId, Priority)> = layer_results
        .iter()
        .map(|lr| (lr.priority.value(), (&lr.layer_id, lr.priority)))
        .collect();

    // Remap node_ids to globally-unique synthetic IDs so the dedup helpers
    // can distinguish hits from different layers that share the same raw
    // node_id (common with separate databases).
    let mut next_id: u64 = 1;
    let mut reverse_map: HashMap<NodeId, (NodeId, i32)> = HashMap::new();

    let fan_out: Vec<(i32, Vec<SearchHit>)> = layer_results
        .iter()
        .map(|lr| {
            let pv = lr.priority.value();
            let remapped = lr
                .hits
                .iter()
                .map(|hit| {
                    let synthetic = NodeId::new(next_id);
                    next_id += 1;
                    reverse_map.insert(synthetic, (hit.node_id, pv));
                    SearchHit {
                        canonical_id: hit.canonical_id.clone(),
                        node_id: synthetic,
                        score: hit.score,
                        label: hit.label.clone(),
                        properties: hit.properties.clone(),
                    }
                })
                .collect();
            (pv, remapped)
        })
        .collect();

    let mut hits = if include_derivations {
        search_return_all(fan_out)
    } else {
        match cp {
            ConflictPolicy::HigherPriorityWins | ConflictPolicy::Custom(_) => search_higher_priority_wins(fan_out),
            ConflictPolicy::ReturnAll => search_return_all(fan_out),
            ConflictPolicy::MostRecentWins => search_most_recent_wins(fan_out),
        }
    };
    hits.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));

    // Resolve each surviving hit back to its original node_id and source layer.
    let mut ranked: Vec<RankedHit> = Vec::with_capacity(hits.len());
    for hit in hits {
        let (original_node_id, source_pv) = reverse_map[&hit.node_id];
        let (layer_id, priority) = layer_meta[&source_pv];

        ranked.push(RankedHit {
            canonical_id: hit.canonical_id,
            node_id: original_node_id,
            score: hit.score,
            label: hit.label,
            properties: hit.properties,
            source_layer: layer_id.clone(),
            source_priority: priority,
        });
    }

    ranked.truncate(k);
    ranked
}

/// Computes fusion weights from layer priorities for [`RankingPolicy::PriorityWeighted`].
///
/// The highest-priority layer (lowest priority value) gets `base_weight`.
/// The remaining `1.0 - base_weight` is distributed among the other layers
/// proportionally to their inverse priority rank.
///
/// `base_weight` is clamped to `[0.01, 0.99]` to prevent degenerate weights
/// (all-zero remaining weights or negative values). Takes the layer *count*
/// rather than the layer results themselves — the weights depend only on how
/// many layers there are and their (already priority-sorted) order, not on
/// their content, so this is reusable across both the plain and
/// explain-mode fan-out shapes.
fn priority_weights(n: usize, base_weight: f64) -> Vec<f64> {
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![1.0];
    }

    let base_weight = base_weight.clamp(0.01, 0.99);

    // Layers are already sorted by priority (ascending). The first layer
    // gets base_weight; the rest share the remainder.
    let remaining = 1.0 - base_weight;

    // Assign inverse ranks: last layer gets rank 1, second-to-last gets 2, etc.
    // This gives more weight to layers closer to the highest priority.
    let inverse_ranks: Vec<f64> = (1..n).rev().map(|r| r as f64).collect();
    let rank_sum: f64 = inverse_ranks.iter().sum();

    let mut weights = Vec::with_capacity(n);
    weights.push(base_weight);
    for rank in &inverse_ranks {
        weights.push(remaining * rank / rank_sum);
    }

    weights
}

/// Deduplicates [`RankedHit`] results by `canonical_id`, keeping the
/// highest-authority (lowest priority value) version. When two hits share the
/// same authority level, the one with the higher fused score wins.
///
/// This resolves provenance chains from consensus materialization: a materialized
/// entity in a higher-authority layer and its source entities in child layers all
/// share the same `canonical_id`, so dedup collapses them to the materialized version.
///
/// Hits without a `canonical_id` are never deduplicated.
#[cfg(test)]
fn dedup_by_canonical_id(hits: Vec<RankedHit>) -> Vec<RankedHit> {
    let mut best: HashMap<String, RankedHit> = HashMap::new();
    let mut no_cid: Vec<RankedHit> = Vec::new();

    for hit in hits {
        match &hit.canonical_id {
            Some(cid) => match best.entry(cid.clone()) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(hit);
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    let dominated = hit.source_priority < e.get().source_priority
                        || (hit.source_priority == e.get().source_priority && hit.score > e.get().score);
                    if dominated {
                        e.insert(hit);
                    }
                }
            },
            None => {
                no_cid.push(hit);
            }
        }
    }

    let mut result: Vec<RankedHit> = best.into_values().collect();
    result.extend(no_cid);
    result.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    result
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use grafeo::Value;

    use grafeo_core::index::text::{FusionMethod, fuse_results};

    use super::{
        LayerSearchResult, LayerSearchResultExplained, consensus_properties, dedup_by_canonical_id,
        effective_k_for_request, fuse_cross_layer, fuse_with_method_explained, priority_weights, rerank_mmr,
        search_higher_priority_wins, search_most_recent_wins, search_return_all,
    };
    use elastane_core::{
        CrossLayerFusionExplain, DiversityPolicy, HitClassification, HitExplain, LayerId, Priority, RankedHit,
        RankingPolicy, SearchHit, SearchRequest, decompose_fusion_contributions,
    };

    fn props(entries: &[(&str, Value)]) -> HashMap<String, Value> {
        entries.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
    }

    #[test]
    fn compared_property_change_ignores_the_recomputed_class() {
        let existing = props(&[
            ("body", Value::String("same".into())),
            ("last_ingested_at", Value::Int64(1)),
            ("embedding_config_id", Value::Int64(1)),
            ("secret_scan_action", Value::String("flagged".into())),
            ("embedding", Value::from(&[1.0_f32, 2.0][..])),
            ("_provenance_materialization_type", Value::String("consensus".into())),
        ]);
        let new = props(&[
            ("body", Value::String("same".into())),
            ("last_ingested_at", Value::Int64(2)),
            ("embedding_config_id", Value::Int64(2)),
            ("embedding", Value::from(&[3.0_f32, 4.0][..])),
        ]);
        assert!(!super::changes_consensus_compared_property(&existing, &new));
    }

    #[test]
    fn compared_property_change_sees_body_type_and_caller_keys() {
        let base = props(&[
            ("body", Value::String("a".into())),
            ("memory_type", Value::String("semantic".into())),
            ("meta.priority", Value::Int64(1)),
        ]);
        for changed in [
            props(&[
                ("body", Value::String("b".into())),
                ("memory_type", Value::String("semantic".into())),
                ("meta.priority", Value::Int64(1)),
            ]),
            props(&[
                ("body", Value::String("a".into())),
                ("memory_type", Value::String("episodic".into())),
                ("meta.priority", Value::Int64(1)),
            ]),
            props(&[
                ("body", Value::String("a".into())),
                ("memory_type", Value::String("semantic".into())),
                ("meta.priority", Value::Int64(2)),
            ]),
            props(&[
                ("body", Value::String("a".into())),
                ("memory_type", Value::String("semantic".into())),
            ]),
        ] {
            assert!(super::changes_consensus_compared_property(&base, &changed));
        }
        // Consensus itself ignores timestamps and certification.
        let stamped = props(&[
            ("body", Value::String("a".into())),
            ("memory_type", Value::String("semantic".into())),
            ("meta.priority", Value::Int64(1)),
            ("created_at", Value::Int64(5)),
            ("_certification_fingerprint", Value::String("x".into())),
        ]);
        assert!(!super::changes_consensus_compared_property(&base, &stamped));
    }

    #[test]
    fn consensus_properties_filters_system_fields() {
        let mut properties = HashMap::new();
        properties.insert("name".to_owned(), Value::String("Ada".into()));
        properties.insert("title".to_owned(), Value::String("Countess".into()));
        properties.insert("updated_at".to_owned(), Value::Int64(42));
        properties.insert("created_at".to_owned(), Value::Int64(7));
        properties.insert("retired_at".to_owned(), Value::Int64(9));
        properties.insert("inserted_at".to_owned(), Value::Int64(5));
        properties.insert("canonical_id".to_owned(), Value::String("person-1".into()));
        properties.insert("_provenance_origin_layer".to_owned(), Value::String("alice".into()));

        let normalized = consensus_properties("Person", &properties);

        assert_eq!(
            normalized,
            vec![
                ("name".to_owned(), Value::String("Ada".into())),
                ("title".to_owned(), Value::String("Countess".into())),
            ]
        );
    }

    #[test]
    fn consensus_properties_are_sorted_by_key() {
        let mut properties = HashMap::new();
        properties.insert("zeta".to_owned(), Value::Int64(1));
        properties.insert("alpha".to_owned(), Value::Int64(2));
        properties.insert("middle".to_owned(), Value::Int64(3));

        let normalized = consensus_properties("Thing", &properties);

        assert_eq!(
            normalized,
            vec![
                ("alpha".to_owned(), Value::Int64(2)),
                ("middle".to_owned(), Value::Int64(3)),
                ("zeta".to_owned(), Value::Int64(1)),
            ]
        );
    }

    fn hit(canonical_id: Option<&str>, score: f64, props: &[(&str, Value)]) -> SearchHit {
        let mut properties = HashMap::new();
        for (k, v) in props {
            properties.insert((*k).to_owned(), v.clone());
        }
        SearchHit {
            canonical_id: canonical_id.map(|s| s.to_owned()),
            node_id: grafeo::NodeId::from(0u64),
            score,
            label: "Test".to_owned(),
            properties,
        }
    }

    #[test]
    fn search_higher_priority_wins_deduplicates_by_canonical_id() {
        let fan_out = vec![
            (
                0,
                vec![hit(Some("a"), 0.9, &[("name", Value::String("shared".into()))])],
            ),
            (
                10,
                vec![hit(Some("a"), 0.95, &[("name", Value::String("private".into()))])],
            ),
        ];

        let result = search_higher_priority_wins(fan_out);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].properties.get("name"), Some(&Value::String("shared".into())));
    }

    #[test]
    fn search_higher_priority_wins_includes_hits_without_canonical_id() {
        let fan_out = vec![
            (0, vec![hit(Some("a"), 0.9, &[]), hit(None, 0.8, &[])]),
            (10, vec![hit(Some("a"), 0.95, &[]), hit(None, 0.7, &[])]),
        ];

        let result = search_higher_priority_wins(fan_out);

        // 1 deduped canonical_id + 2 without canonical_id
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn search_return_all_includes_all_hits() {
        let fan_out = vec![
            (0, vec![hit(Some("a"), 0.9, &[])]),
            (10, vec![hit(Some("a"), 0.7, &[])]),
        ];

        let result = search_return_all(fan_out);

        assert_eq!(result.len(), 2);
    }

    #[test]
    fn search_most_recent_wins_picks_newer_timestamp() {
        let fan_out = vec![
            (
                0,
                vec![hit(
                    Some("a"),
                    0.9,
                    &[
                        ("name", Value::String("old".into())),
                        ("updated_at", Value::Int64(1000)),
                    ],
                )],
            ),
            (
                10,
                vec![hit(
                    Some("a"),
                    0.7,
                    &[
                        ("name", Value::String("new".into())),
                        ("updated_at", Value::Int64(2000)),
                    ],
                )],
            ),
        ];

        let result = search_most_recent_wins(fan_out);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].properties.get("name"), Some(&Value::String("new".into())));
    }

    #[test]
    fn search_most_recent_wins_breaks_tie_by_priority() {
        let fan_out = vec![
            (
                0,
                vec![hit(
                    Some("a"),
                    0.9,
                    &[
                        ("name", Value::String("high-pri".into())),
                        ("updated_at", Value::Int64(1000)),
                    ],
                )],
            ),
            (
                10,
                vec![hit(
                    Some("a"),
                    0.7,
                    &[
                        ("name", Value::String("low-pri".into())),
                        ("updated_at", Value::Int64(1000)),
                    ],
                )],
            ),
        ];

        let result = search_most_recent_wins(fan_out);

        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0].properties.get("name"),
            Some(&Value::String("high-pri".into()))
        );
    }

    #[test]
    fn search_most_recent_wins_includes_hits_without_canonical_id() {
        let fan_out = vec![
            (
                0,
                vec![
                    hit(None, 0.9, &[]),
                    hit(Some("a"), 0.8, &[("updated_at", Value::Int64(1000))]),
                ],
            ),
            (
                10,
                vec![
                    hit(None, 0.7, &[]),
                    hit(Some("a"), 0.6, &[("updated_at", Value::Int64(500))]),
                ],
            ),
        ];

        let result = search_most_recent_wins(fan_out);

        // 1 deduped canonical_id + 2 without canonical_id
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn search_dedup_unique_canonical_ids_all_kept() {
        let fan_out = vec![
            (0, vec![hit(Some("a"), 0.9, &[]), hit(Some("b"), 0.8, &[])]),
            (10, vec![hit(Some("c"), 0.7, &[]), hit(Some("d"), 0.6, &[])]),
        ];

        let result = search_higher_priority_wins(fan_out);

        assert_eq!(result.len(), 4);
    }

    // --- Two-stage fusion helpers ---

    fn ranked_hit(cid: Option<&str>, score: f64, layer: &str, priority: i32) -> RankedHit {
        RankedHit {
            canonical_id: cid.map(|s| s.to_owned()),
            node_id: grafeo::NodeId::new(score as u64),
            score,
            label: "Doc".to_owned(),
            properties: HashMap::new(),
            source_layer: LayerId::new(layer).unwrap(),
            source_priority: Priority::new(priority),
        }
    }

    fn layer_result(layer: &str, priority: i32, hits: Vec<SearchHit>) -> LayerSearchResult {
        LayerSearchResult {
            layer_id: LayerId::new(layer).unwrap(),
            priority: Priority::new(priority),
            hits,
        }
    }

    fn search_hit(cid: Option<&str>, node_id: u64, score: f64) -> SearchHit {
        SearchHit {
            canonical_id: cid.map(|s| s.to_owned()),
            node_id: grafeo::NodeId::new(node_id),
            score,
            label: "Doc".to_owned(),
            properties: HashMap::new(),
        }
    }

    // priority_weights tests

    #[test]
    fn priority_weights_single_layer() {
        let layers = [layer_result("shared", 0, vec![])];
        let weights = priority_weights(layers.len(), 0.6);
        assert_eq!(weights, vec![1.0]);
    }

    #[test]
    fn priority_weights_two_layers() {
        let layers = [layer_result("shared", 0, vec![]), layer_result("private", 10, vec![])];
        let weights = priority_weights(layers.len(), 0.6);
        assert_eq!(weights.len(), 2);
        assert!((weights[0] - 0.6).abs() < f64::EPSILON);
        assert!((weights[1] - 0.4).abs() < f64::EPSILON);
    }

    #[test]
    fn priority_weights_three_layers_sum_to_one() {
        let layers = [
            layer_result("shared", 0, vec![]),
            layer_result("team", 10, vec![]),
            layer_result("private", 20, vec![]),
        ];
        let weights = priority_weights(layers.len(), 0.6);
        assert_eq!(weights.len(), 3);
        assert!((weights[0] - 0.6).abs() < f64::EPSILON);
        let sum: f64 = weights.iter().sum();
        assert!((sum - 1.0).abs() < 1e-10);
        // Second layer (team) should get more weight than third (private)
        assert!(weights[1] > weights[2]);
    }

    // dedup_by_canonical_id tests

    #[test]
    fn dedup_keeps_highest_score() {
        let hits = vec![
            ranked_hit(Some("a"), 0.9, "shared", 0),
            ranked_hit(Some("a"), 0.5, "private", 10),
            ranked_hit(Some("b"), 0.7, "shared", 0),
        ];
        let result = dedup_by_canonical_id(hits);
        assert_eq!(result.len(), 2);
        let a = result.iter().find(|h| h.canonical_id.as_deref() == Some("a")).unwrap();
        assert!((a.score - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn dedup_preserves_no_canonical_id() {
        let hits = vec![
            ranked_hit(None, 0.9, "shared", 0),
            ranked_hit(None, 0.8, "private", 10),
            ranked_hit(Some("a"), 0.7, "shared", 0),
        ];
        let result = dedup_by_canonical_id(hits);
        // Both None hits preserved + one "a" hit
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn dedup_empty_input() {
        let result = dedup_by_canonical_id(Vec::new());
        assert!(result.is_empty());
    }

    // fuse_cross_layer tests

    #[test]
    fn fuse_rrf_boosts_multi_layer_hits() {
        let layers = vec![
            layer_result(
                "shared",
                0,
                vec![search_hit(Some("a"), 1, 0.9), search_hit(Some("b"), 2, 0.8)],
            ),
            layer_result(
                "private",
                10,
                vec![search_hit(Some("b"), 3, 0.95), search_hit(Some("c"), 4, 0.7)],
            ),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::Rrf { k: 60 }, 10, false);

        // "b" appears in both layers and should be boosted to the top
        assert!(!result.is_empty());
        assert_eq!(result[0].canonical_id.as_deref(), Some("b"));
    }

    #[test]
    fn fuse_relevance_only_ignores_priority() {
        // Each layer needs multiple hits so min-max normalization produces
        // different normalized values (a single-element source normalizes
        // to 1.0 regardless of raw score).
        let layers = vec![
            layer_result(
                "shared",
                0,
                vec![search_hit(Some("a"), 1, 0.3), search_hit(Some("x"), 5, 0.1)],
            ),
            layer_result(
                "private",
                10,
                vec![search_hit(Some("b"), 2, 0.9), search_hit(Some("y"), 6, 0.1)],
            ),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::RelevanceOnly, 10, false);

        // "b" normalizes to 1.0 in its layer (top score), "a" normalizes
        // to 1.0 in its layer too. But "b"'s layer has a wider score range
        // (0.1 to 0.9) vs "a"'s (0.1 to 0.3). Both top hits normalize to
        // 1.0, so we verify that results from lower-priority layers aren't
        // suppressed — all hits should appear.
        assert_eq!(result.len(), 4);
    }

    #[test]
    fn fuse_cross_layer_empty_input() {
        let result = fuse_cross_layer(Vec::new(), &RankingPolicy::default(), 10, false);
        assert!(result.is_empty());
    }

    #[test]
    fn fuse_cross_layer_respects_k_limit() {
        let layers = vec![layer_result(
            "shared",
            0,
            vec![
                search_hit(Some("a"), 1, 0.9),
                search_hit(Some("b"), 2, 0.8),
                search_hit(Some("c"), 3, 0.7),
            ],
        )];

        let result = fuse_cross_layer(layers, &RankingPolicy::default(), 2, false);
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn fuse_deduplicates_canonical_id_across_layers() {
        let layers = vec![
            layer_result("shared", 0, vec![search_hit(Some("same"), 1, 0.5)]),
            layer_result("private", 10, vec![search_hit(Some("same"), 2, 0.9)]),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::Rrf { k: 60 }, 10, false);

        // Only one hit for "same" should remain after dedup
        let same_hits: Vec<_> = result
            .iter()
            .filter(|h| h.canonical_id.as_deref() == Some("same"))
            .collect();
        assert_eq!(same_hits.len(), 1);
    }

    // PriorityWeighted fuse_cross_layer tests

    #[test]
    fn fuse_priority_weighted_favors_higher_priority_layer() {
        // Shared (priority 0) gets base_weight 0.6, private (priority 10) gets 0.4.
        // Both layers have two hits so min-max normalization spreads scores.
        let layers = vec![
            layer_result(
                "shared",
                0,
                vec![search_hit(Some("a"), 1, 0.7), search_hit(Some("x"), 5, 0.1)],
            ),
            layer_result(
                "private",
                10,
                vec![search_hit(Some("b"), 2, 0.8), search_hit(Some("y"), 6, 0.1)],
            ),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::PriorityWeighted { base_weight: 0.6 }, 10, false);

        assert!(!result.is_empty());
        // "a" normalizes to 1.0 in shared (weight 0.6) → weighted 0.6
        // "b" normalizes to 1.0 in private (weight 0.4) → weighted 0.4
        // So "a" should rank above "b".
        let a_pos = result.iter().position(|h| h.canonical_id.as_deref() == Some("a"));
        let b_pos = result.iter().position(|h| h.canonical_id.as_deref() == Some("b"));
        assert!(
            a_pos.unwrap() < b_pos.unwrap(),
            "higher-priority layer's top hit should rank first"
        );
    }

    #[test]
    fn fuse_priority_weighted_high_relevance_can_outrank() {
        // Private layer has a much higher score spread, so even with lower
        // weight its top hit can outrank a weak shared-layer hit.
        let layers = vec![
            layer_result(
                "shared",
                0,
                vec![search_hit(Some("weak"), 1, 0.3), search_hit(Some("filler-s"), 5, 0.1)],
            ),
            layer_result(
                "private",
                10,
                vec![search_hit(Some("strong"), 2, 0.9), search_hit(Some("filler-p"), 6, 0.1)],
            ),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::PriorityWeighted { base_weight: 0.6 }, 10, false);

        // Both top hits normalize to 1.0 within their layer, so "weak" gets
        // 0.6 and "strong" gets 0.4. "weak" still ranks higher due to weight.
        // But importantly "strong" still appears in results — it isn't suppressed.
        let strong_present = result.iter().any(|h| h.canonical_id.as_deref() == Some("strong"));
        assert!(
            strong_present,
            "high-relevance hit from low-priority layer should not be suppressed"
        );
        assert_eq!(result.len(), 4, "all hits should be present");
    }

    #[test]
    fn fuse_priority_weighted_deduplicates_by_canonical_id() {
        let layers = vec![
            layer_result(
                "shared",
                0,
                vec![search_hit(Some("dup"), 1, 0.7), search_hit(Some("x"), 3, 0.1)],
            ),
            layer_result(
                "private",
                10,
                vec![search_hit(Some("dup"), 2, 0.9), search_hit(Some("y"), 4, 0.1)],
            ),
        ];

        let result = fuse_cross_layer(layers, &RankingPolicy::PriorityWeighted { base_weight: 0.6 }, 10, false);

        let dup_hits: Vec<_> = result
            .iter()
            .filter(|h| h.canonical_id.as_deref() == Some("dup"))
            .collect();
        assert_eq!(dup_hits.len(), 1, "duplicates should be collapsed");
    }

    // priority_weights edge-case tests

    #[test]
    fn priority_weights_clamps_negative_base_weight() {
        let layers = [layer_result("shared", 0, vec![]), layer_result("private", 10, vec![])];
        let weights = priority_weights(layers.len(), -0.5);
        assert!((weights[0] - 0.01).abs() < f64::EPSILON);
        let sum: f64 = weights.iter().sum();
        assert!((sum - 1.0).abs() < 1e-10);
    }

    #[test]
    fn priority_weights_clamps_base_weight_above_one() {
        let layers = [layer_result("shared", 0, vec![]), layer_result("private", 10, vec![])];
        let weights = priority_weights(layers.len(), 1.5);
        assert!((weights[0] - 0.99).abs() < f64::EPSILON);
        let sum: f64 = weights.iter().sum();
        assert!((sum - 1.0).abs() < 1e-10);
    }

    // decompose_fusion_contributions tests: a search-explain breakdown is
    // only faithful if the per-source contributions it reports actually sum
    // back to the fused score `fuse_results` produced for the same inputs.

    #[test]
    fn decompose_fusion_contributions_rrf_sums_to_fused_score() {
        let source_a = vec![(grafeo::NodeId::new(1), 10.0), (grafeo::NodeId::new(2), 8.0)];
        let source_b = vec![(grafeo::NodeId::new(2), 0.9), (grafeo::NodeId::new(3), 0.8)];
        let sources = vec![source_a, source_b];
        let method = FusionMethod::Rrf { k: 60 };

        let fused = fuse_results(&sources, &method, 10);
        let contributions = decompose_fusion_contributions(&sources, &method);

        assert!(!fused.is_empty());
        for (node_id, fused_score) in &fused {
            let sum: f64 = contributions.iter().filter_map(|c| c.get(node_id)).sum();
            assert!(
                (sum - fused_score).abs() < 1e-12,
                "decomposed contributions for {node_id:?} summed to {sum}, expected {fused_score}"
            );
        }

        // Node 2 appears in both sources, so it should have a contribution
        // from each — unlike node 1 and node 3, which appear in only one.
        let node2 = grafeo::NodeId::new(2);
        assert_eq!(contributions.len(), 2);
        assert!(contributions[0].contains_key(&node2));
        assert!(contributions[1].contains_key(&node2));
        assert!(!contributions[1].contains_key(&grafeo::NodeId::new(1)));
    }

    #[test]
    fn decompose_fusion_contributions_weighted_sums_to_fused_score() {
        let source_a = vec![(grafeo::NodeId::new(1), 2.5), (grafeo::NodeId::new(2), 1.0)];
        let source_b = vec![(grafeo::NodeId::new(2), 0.95), (grafeo::NodeId::new(3), 0.8)];
        let sources = vec![source_a, source_b];
        let method = FusionMethod::Weighted {
            weights: vec![0.5, 0.5],
        };

        let fused = fuse_results(&sources, &method, 10);
        let contributions = decompose_fusion_contributions(&sources, &method);

        assert!(!fused.is_empty());
        for (node_id, fused_score) in &fused {
            let sum: f64 = contributions.iter().filter_map(|c| c.get(node_id)).sum();
            assert!(
                (sum - fused_score).abs() < 1e-12,
                "decomposed contributions for {node_id:?} summed to {sum}, expected {fused_score}"
            );
        }
    }

    // fuse_with_method_explained classification tests

    fn empty_hit_explain() -> HitExplain {
        HitExplain {
            text_score: None,
            vector_score: None,
            per_layer_fusion: None,
            cross_layer_fusion: None,
            expansion: None,
            classification: HitClassification::Direct,
        }
    }

    #[test]
    fn fuse_with_method_explained_classifies_materialized_hit_as_derived() {
        let mut materialized_props = HashMap::new();
        materialized_props.insert(
            "_provenance_materialization_type".to_owned(),
            Value::String("consensus".into()),
        );
        let materialized_hit = SearchHit {
            canonical_id: Some("fact:1".to_owned()),
            node_id: grafeo::NodeId::new(1),
            score: 5.0,
            label: "Fact".to_owned(),
            properties: materialized_props,
        };
        let plain_hit = search_hit(Some("fact:2"), 2, 3.0);

        let layer_results = vec![LayerSearchResultExplained {
            layer_id: LayerId::new("shared").unwrap(),
            priority: Priority::new(0),
            hits: vec![
                (materialized_hit, empty_hit_explain()),
                (plain_hit, empty_hit_explain()),
            ],
        }];

        let fused = fuse_with_method_explained(
            layer_results,
            &FusionMethod::Rrf { k: 60 },
            10,
            false,
            |layer_contributions| CrossLayerFusionExplain::Rrf {
                k: 60,
                layer_contributions,
            },
        );

        let materialized = fused
            .iter()
            .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:1"))
            .expect("materialized hit present");
        assert_eq!(materialized.1.classification, HitClassification::Derived);
        assert!(materialized.1.cross_layer_fusion.is_some());

        let plain = fused
            .iter()
            .find(|(h, _)| h.canonical_id.as_deref() == Some("fact:2"))
            .expect("plain hit present");
        assert_eq!(plain.1.classification, HitClassification::Direct);
    }

    // Provenance-chain resolution tests

    /// Creates a SearchHit with materialization provenance properties.
    fn materialized_hit(cid: &str, node_id: u64, score: f64, source_layers: &[&str]) -> SearchHit {
        let mut properties = HashMap::new();
        properties.insert(
            "_provenance_materialization_type".to_owned(),
            Value::String("consensus".into()),
        );
        properties.insert(
            "_provenance_materialized_from".to_owned(),
            Value::String(source_layers.join(",").into()),
        );
        SearchHit {
            canonical_id: Some(cid.to_owned()),
            node_id: grafeo::NodeId::new(node_id),
            score,
            label: "Doc".to_owned(),
            properties,
        }
    }

    /// Creates a RankedHit with materialization provenance properties.
    fn materialized_ranked_hit(cid: &str, score: f64, layer: &str, priority: i32) -> RankedHit {
        let mut properties = HashMap::new();
        properties.insert(
            "_provenance_materialization_type".to_owned(),
            Value::String("consensus".into()),
        );
        RankedHit {
            canonical_id: Some(cid.to_owned()),
            node_id: grafeo::NodeId::new(score as u64),
            score,
            label: "Doc".to_owned(),
            properties,
            source_layer: LayerId::new(layer).unwrap(),
            source_priority: Priority::new(priority),
        }
    }

    #[test]
    fn provenance_dedup_rrf_collapses_to_materialized() {
        // team-foo (priority 0) has a materialized entity; alice (10) and bob (20)
        // are source entities with the same canonical_id.
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.9)]),
            layer_result("bob", 20, vec![search_hit(Some("fact-1"), 3, 0.85)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, false);

        assert_eq!(ranked.len(), 1, "should collapse to single hit");
        assert_eq!(ranked[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn provenance_dedup_priority_weighted_collapses_to_materialized() {
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.7, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.95)]),
            layer_result("bob", 20, vec![search_hit(Some("fact-1"), 3, 0.9)]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            10,
            false,
        );

        assert_eq!(ranked.len(), 1, "should collapse to single hit");
        assert_eq!(ranked[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn provenance_dedup_conflict_higher_priority_wins() {
        use elastane_core::ConflictPolicy;
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.95)]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
            10,
            false,
        );

        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn provenance_dedup_conflict_most_recent_prefers_materialized() {
        use elastane_core::ConflictPolicy;
        // Source entity has a more recent updated_at, but the materialized
        // entity should still win because it is the authoritative version.
        let mut source_hit = search_hit(Some("fact-1"), 2, 0.9);
        source_hit
            .properties
            .insert("updated_at".to_owned(), Value::Int64(2000));

        let mut mat_hit = materialized_hit("fact-1", 1, 0.8, &["alice"]);
        mat_hit.properties.insert("updated_at".to_owned(), Value::Int64(1000));

        let layer_results = vec![
            layer_result("team-foo", 0, vec![mat_hit]),
            layer_result("alice", 10, vec![source_hit]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::ConflictPolicy(ConflictPolicy::MostRecentWins),
            10,
            false,
        );

        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn provenance_dedup_conflict_return_all_preserves_all() {
        use elastane_core::ConflictPolicy;
        let layer_results = vec![
            layer_result("team-foo", 0, vec![materialized_hit("fact-1", 1, 0.8, &["alice"])]),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.9)]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::ConflictPolicy(ConflictPolicy::ReturnAll),
            10,
            false,
        );

        assert_eq!(ranked.len(), 2, "ReturnAll should not collapse");
    }

    #[test]
    fn provenance_dedup_no_false_collapse_different_canonical_ids() {
        // Two entities in parent-child layers with different canonical_ids
        // should NOT be collapsed.
        let layer_results = vec![
            layer_result("team-foo", 0, vec![materialized_hit("fact-1", 1, 0.8, &["alice"])]),
            layer_result("alice", 10, vec![search_hit(Some("fact-2"), 2, 0.9)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, false);

        assert_eq!(ranked.len(), 2, "different canonical_ids must not collapse");
    }

    #[test]
    fn provenance_dedup_multi_tier_cascade_keeps_highest_authority() {
        // org (priority 0) has a materialized entity from cascading,
        // team-foo (priority 5) has an intermediate materialized entity,
        // alice (priority 10) has the original source.
        let layer_results = vec![
            layer_result("org", 0, vec![materialized_hit("fact-1", 1, 0.7, &["team-foo"])]),
            layer_result(
                "team-foo",
                5,
                vec![materialized_hit("fact-1", 2, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 3, 0.9)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, false);

        assert_eq!(ranked.len(), 1, "should collapse to single highest-authority hit");
        assert_eq!(ranked[0].source_layer, LayerId::new("org").unwrap());
    }

    // include_derivations tests

    #[test]
    fn include_derivations_bypasses_rrf_dedup() {
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.9)]),
            layer_result("bob", 20, vec![search_hit(Some("fact-1"), 3, 0.85)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, true);

        assert_eq!(ranked.len(), 3, "include_derivations should return all hits");
    }

    #[test]
    fn include_derivations_bypasses_priority_weighted_dedup() {
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.7, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.95)]),
            layer_result("bob", 20, vec![search_hit(Some("fact-1"), 3, 0.9)]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::PriorityWeighted { base_weight: 0.6 },
            10,
            true,
        );

        assert_eq!(ranked.len(), 3, "include_derivations should return all hits");
    }

    #[test]
    fn include_derivations_bypasses_conflict_policy_dedup() {
        use elastane_core::ConflictPolicy;
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.95)]),
        ];

        let ranked = fuse_cross_layer(
            layer_results,
            &RankingPolicy::ConflictPolicy(ConflictPolicy::HigherPriorityWins),
            10,
            true,
        );

        assert_eq!(
            ranked.len(),
            2,
            "include_derivations should bypass conflict policy dedup"
        );
    }

    #[test]
    fn include_derivations_multi_tier_returns_all_levels() {
        let layer_results = vec![
            layer_result("org", 0, vec![materialized_hit("fact-1", 1, 0.7, &["team-foo"])]),
            layer_result(
                "team-foo",
                5,
                vec![materialized_hit("fact-1", 2, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 3, 0.9)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, true);

        assert_eq!(
            ranked.len(),
            3,
            "include_derivations should return all authority levels"
        );
    }

    #[test]
    fn include_derivations_false_still_deduplicates() {
        let layer_results = vec![
            layer_result(
                "team-foo",
                0,
                vec![materialized_hit("fact-1", 1, 0.8, &["alice", "bob"])],
            ),
            layer_result("alice", 10, vec![search_hit(Some("fact-1"), 2, 0.9)]),
            layer_result("bob", 20, vec![search_hit(Some("fact-1"), 3, 0.85)]),
        ];

        let ranked = fuse_cross_layer(layer_results, &RankingPolicy::Rrf { k: 60 }, 10, false);

        assert_eq!(ranked.len(), 1, "include_derivations=false should still collapse");
        assert_eq!(ranked[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn dedup_by_canonical_id_prefers_authority_over_score() {
        let hits = vec![
            ranked_hit(Some("a"), 0.95, "alice", 10),
            materialized_ranked_hit("a", 0.7, "team-foo", 0),
        ];

        let result = dedup_by_canonical_id(hits);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].source_layer, LayerId::new("team-foo").unwrap());
    }

    #[test]
    fn dedup_by_canonical_id_uses_score_tiebreaker_at_same_priority() {
        let hits = vec![
            ranked_hit(Some("a"), 0.8, "layer-1", 5),
            ranked_hit(Some("a"), 0.9, "layer-2", 5),
        ];

        let result = dedup_by_canonical_id(hits);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].score, 0.9);
    }

    #[test]
    fn most_recent_wins_prefers_materialized_over_newer_source() {
        let source = hit(Some("a"), 0.9, &[("updated_at", Value::Int64(2000))]);
        let mut mat = hit(Some("a"), 0.8, &[("updated_at", Value::Int64(1000))]);
        mat.properties.insert(
            "_provenance_materialization_type".to_owned(),
            Value::String("consensus".into()),
        );

        // Source at priority 10 (lower authority), materialized at priority 0
        let fan_out = vec![(0, vec![mat]), (10, vec![source])];

        let result = search_most_recent_wins(fan_out);

        assert_eq!(result.len(), 1);
        assert!(result[0].is_materialized());
    }

    // rerank_mmr tests

    fn search_hit_with_vector(cid: Option<&str>, node_id: u64, score: f64, vec_prop: &str, vec: Vec<f32>) -> SearchHit {
        let mut props = HashMap::new();
        props.insert(vec_prop.to_owned(), Value::from(vec.as_slice()));
        SearchHit {
            canonical_id: cid.map(|s| s.to_owned()),
            node_id: grafeo::NodeId::new(node_id),
            score,
            label: "Doc".to_owned(),
            properties: props,
        }
    }

    fn ranked_hit_with_vector(
        cid: Option<&str>,
        score: f64,
        layer: &str,
        priority: i32,
        vec_prop: &str,
        vec: Vec<f32>,
    ) -> RankedHit {
        let mut props = HashMap::new();
        props.insert(vec_prop.to_owned(), Value::from(vec.as_slice()));
        RankedHit {
            canonical_id: cid.map(|s| s.to_owned()),
            node_id: grafeo::NodeId::new(1),
            score,
            label: "Doc".to_owned(),
            properties: props,
            source_layer: LayerId::new(layer).unwrap(),
            source_priority: Priority::new(priority),
        }
    }

    #[test]
    fn mmr_rerank_empty_candidates() {
        let policy = DiversityPolicy::default();
        let result = rerank_mmr(Vec::new(), &policy, "embedding", &[1.0, 0.0, 0.0], 5);
        assert!(result.is_empty());
    }

    #[test]
    fn mmr_rerank_reduces_redundancy() {
        // Two candidates very similar to query, one distinct.
        // Pure relevance would rank a > b > c. MMR should promote c (the diverse one).
        let candidates = vec![
            ranked_hit_with_vector(Some("a"), 0.95, "l1", 0, "emb", vec![1.0, 0.0, 0.0]),
            ranked_hit_with_vector(Some("b"), 0.90, "l1", 0, "emb", vec![0.99, 0.1, 0.0]),
            ranked_hit_with_vector(Some("c"), 0.85, "l1", 0, "emb", vec![0.0, 1.0, 0.0]),
        ];

        let query = vec![1.0, 0.0, 0.0];
        let policy = DiversityPolicy {
            lambda: 0.5,
            fetch_k: None,
        };
        let result = rerank_mmr(candidates, &policy, "emb", &query, 3);

        assert_eq!(result.len(), 3);
        // First pick is "a" (highest relevance).
        assert_eq!(result[0].canonical_id.as_deref(), Some("a"));
        // Second pick should be "c" (diverse), not "b" (redundant with "a").
        assert_eq!(result[1].canonical_id.as_deref(), Some("c"));
        assert_eq!(result[2].canonical_id.as_deref(), Some("b"));
    }

    #[test]
    fn mmr_rerank_lambda_one_preserves_relevance_order() {
        let candidates = vec![
            ranked_hit_with_vector(Some("a"), 0.9, "l1", 0, "emb", vec![1.0, 0.0, 0.0]),
            ranked_hit_with_vector(Some("b"), 0.8, "l1", 0, "emb", vec![0.99, 0.1, 0.0]),
            ranked_hit_with_vector(Some("c"), 0.7, "l1", 0, "emb", vec![0.0, 1.0, 0.0]),
        ];

        let query = vec![1.0, 0.0, 0.0];
        let policy = DiversityPolicy {
            lambda: 1.0,
            fetch_k: None,
        };
        let result = rerank_mmr(candidates, &policy, "emb", &query, 3);

        assert_eq!(result.len(), 3);
        assert_eq!(result[0].canonical_id.as_deref(), Some("a"));
        assert_eq!(result[1].canonical_id.as_deref(), Some("b"));
        assert_eq!(result[2].canonical_id.as_deref(), Some("c"));
    }

    #[test]
    fn mmr_rerank_skips_hits_without_vectors() {
        let no_vec = RankedHit {
            canonical_id: Some("no-vec".to_owned()),
            node_id: grafeo::NodeId::new(99),
            score: 0.99,
            label: "Doc".to_owned(),
            properties: HashMap::new(),
            source_layer: LayerId::new("l1").unwrap(),
            source_priority: Priority::new(0),
        };
        let with_vec = ranked_hit_with_vector(Some("has-vec"), 0.5, "l1", 0, "emb", vec![1.0, 0.0, 0.0]);

        let candidates = vec![no_vec, with_vec];
        let query = vec![1.0, 0.0, 0.0];
        let policy = DiversityPolicy::default();
        let result = rerank_mmr(candidates, &policy, "emb", &query, 5);

        // Only the candidate with a vector participates in MMR.
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].canonical_id.as_deref(), Some("has-vec"));
    }

    #[test]
    fn mmr_rerank_all_missing_vectors_returns_original() {
        let candidates = vec![ranked_hit(Some("a"), 0.9, "l1", 0), ranked_hit(Some("b"), 0.8, "l1", 0)];

        let query = vec![1.0, 0.0, 0.0];
        let policy = DiversityPolicy::default();
        let result = rerank_mmr(candidates, &policy, "emb", &query, 5);

        // No vectors means MMR can't run; return candidates unchanged.
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn mmr_rerank_respects_k_limit() {
        let candidates = vec![
            ranked_hit_with_vector(Some("a"), 0.9, "l1", 0, "emb", vec![1.0, 0.0, 0.0]),
            ranked_hit_with_vector(Some("b"), 0.8, "l1", 0, "emb", vec![0.0, 1.0, 0.0]),
            ranked_hit_with_vector(Some("c"), 0.7, "l1", 0, "emb", vec![0.0, 0.0, 1.0]),
        ];

        let query = vec![1.0, 0.0, 0.0];
        let policy = DiversityPolicy::default();
        let result = rerank_mmr(candidates, &policy, "emb", &query, 2);

        assert_eq!(result.len(), 2);
    }

    #[test]
    fn search_with_diversity_applies_mmr_through_fusion() {
        // Integration: fuse_cross_layer + rerank_mmr pipeline.
        let layers = vec![LayerSearchResult {
            layer_id: LayerId::new("shared").unwrap(),
            priority: Priority::new(0),
            hits: vec![
                search_hit_with_vector(Some("a"), 1, 0.9, "emb", vec![1.0, 0.0, 0.0]),
                search_hit_with_vector(Some("b"), 2, 0.85, "emb", vec![0.99, 0.1, 0.0]),
                search_hit_with_vector(Some("c"), 3, 0.8, "emb", vec![0.0, 1.0, 0.0]),
            ],
        }];

        let fused = fuse_cross_layer(layers, &RankingPolicy::Rrf { k: 60 }, 10, false);
        assert_eq!(fused.len(), 3);

        let policy = DiversityPolicy {
            lambda: 0.5,
            fetch_k: None,
        };
        let query = vec![1.0, 0.0, 0.0];
        let result = rerank_mmr(fused, &policy, "emb", &query, 3);

        assert_eq!(result.len(), 3);
        // "a" is most relevant; "c" is most diverse relative to "a".
        assert_eq!(result[0].canonical_id.as_deref(), Some("a"));
        assert_eq!(result[1].canonical_id.as_deref(), Some("c"));
    }

    // effective_k_for_request tests

    fn minimal_search_request(k: usize, diversity: Option<DiversityPolicy>) -> SearchRequest {
        SearchRequest {
            label: "Test".to_string(),
            vector: Some(elastane_core::VectorQuery {
                property: "emb".to_string(),
                query_vector: vec![1.0, 0.0],
                ef: None,
            }),
            text: None,
            k,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity,
            expansion: None,
            filter: None,
        }
    }

    #[test]
    fn effective_k_no_diversity_uses_k() {
        let req = minimal_search_request(5, None);
        assert_eq!(effective_k_for_request(&req), 5);
    }

    #[test]
    fn effective_k_diversity_defaults_to_k_times_4() {
        let req = minimal_search_request(
            5,
            Some(DiversityPolicy {
                lambda: 0.5,
                fetch_k: None,
            }),
        );
        assert_eq!(effective_k_for_request(&req), 20);
    }

    #[test]
    fn effective_k_diversity_uses_explicit_fetch_k() {
        let req = minimal_search_request(
            5,
            Some(DiversityPolicy {
                lambda: 0.5,
                fetch_k: Some(30),
            }),
        );
        assert_eq!(effective_k_for_request(&req), 30);
    }

    // diversity-without-vector validation tests

    #[test]
    fn search_diversity_without_vector_returns_error() {
        let req = SearchRequest {
            label: "Test".to_string(),
            vector: None,
            text: Some(elastane_core::TextQuery {
                query_text: "hello".to_string(),
                property: "content".to_string(),
            }),
            k: 5,
            ranking: RankingPolicy::default(),
            per_layer_fusion: None,
            include_derivations: false,
            diversity: Some(DiversityPolicy::default()),
            expansion: None,
            filter: None,
        };

        let mut stack = super::LayerStack::in_memory_audited();
        let layer = elastane_layer::SeparateDbLayer::new_in_memory(
            elastane_core::LayerId::new("test").unwrap(),
            elastane_core::Priority::new(0),
        );
        stack.add_layer(Box::new(layer));

        let result = stack.search(&req);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("diversity reranking requires a vector query"),
            "unexpected error: {err}",
        );
    }
}
