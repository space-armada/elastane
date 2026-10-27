use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::Value;
use reqwest::Url;
use reqwest::blocking::Client;
use serde::Serialize;
use serde::de::DeserializeOwned;

use elastane_core::{
    DecreeStrength, ImportMetadata, Layer, LayerId, Subgraph, SyncCursor, SyncMetadata, decree_strength_from,
    is_page_owned_id,
};
use elastane_protocol::{
    AckResponse, CanonicalIdsResponse, InsertEdgeRequest, LatestEntryResponse, LayerExistsResponse, LayerImportRequest,
    LayerNodeRequest, LayerRequest, LayerTimelineAfterRequest, OptionalSubgraphResponse, RemovedNodeResponse,
    SyncCursorLookupRequest, SyncCursorResponse, TimelineEntriesResponse,
};
use elastane_timeline::{ChangeAction, ChangelogEntry, EntityKind, Timeline};

use crate::{DatabaseManager, Error, LayerStack, Result};

/// Conflict strategy for one-way layer sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncConflictStrategy {
    /// Source replaces any active target version.
    SourceWins,
    /// Existing target versions are preserved.
    TargetWins,
    /// Version with the newest timestamp wins; ties keep the target.
    NewestWins,
}

/// Execution mode for a one-shot local or remote layer sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Scan the full source layer and copy all eligible entities.
    Full,
    /// Replay only source timeline entries after the stored sync cursor.
    Incremental,
}

/// A sync endpoint, either a local database directory or a remote `elastane serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEndpoint {
    Local {
        db_dir: PathBuf,
    },
    Remote {
        base_url: String,
        bearer_token: Option<String>,
    },
}

/// General sync request between two endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    pub source: SyncEndpoint,
    pub source_layer: LayerId,
    pub target: SyncEndpoint,
    pub target_layer: LayerId,
    pub rule_id: Option<String>,
    pub conflict: SyncConflictStrategy,
    pub mode: SyncMode,
}

/// Options for a one-shot local layer sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOptions {
    pub source_db_dir: PathBuf,
    pub source_layer: LayerId,
    pub target_db_dir: PathBuf,
    pub target_layer: LayerId,
    pub rule_id: Option<String>,
    pub conflict: SyncConflictStrategy,
    pub mode: SyncMode,
}

/// Summary of a completed sync operation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct SyncReport {
    pub scanned: usize,
    pub imported: usize,
    pub skipped: usize,
    pub overwritten: usize,
    pub deleted: usize,
    pub edges_imported: usize,
    pub dropped_edges: Vec<(String, String)>,
    /// Page-owned nodes the run left alone because the source copy holds a binding decree. The target's copy is
    /// untouched. See [`PAGE_DECREE_SKIP_REMEDY`].
    pub page_decrees_skipped: Vec<String>,
    /// Page-owned nodes the run left alone because the source copy holds a `_decree_strength` that cannot be read. The
    /// target's copy is untouched. See [`PAGE_DECREE_MALFORMED_REMEDY`].
    pub page_decrees_malformed: Vec<String>,
}

/// Why a page-owned node may not be written with the decree it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageDecreeRefusal {
    /// The node holds a binding decree.
    Binding,
    /// The node's `_decree_strength` is not a strength. The message says what is wrong.
    Malformed(String),
}

impl PageDecreeRefusal {
    /// The refusal as a sentence about `canonical_id`, ending with what to do.
    pub fn message(&self, canonical_id: &str) -> String {
        match self {
            Self::Binding => format!(
                "`{canonical_id}` is a page section with a binding decree. A decree on a page section would win the \
                whole page and refuse every lower write to it, so it is not imported. To import it, {PAGE_DECREE_SKIP_REMEDY}"
            ),
            Self::Malformed(why) => format!(
                "`{canonical_id}` is a page section with a decree that cannot be read ({why}), so it is not imported. \
                To import it, {PAGE_DECREE_MALFORMED_REMEDY}"
            ),
        }
    }
}

/// Keeps a decree off a page-owned node that a sync import writes.
///
/// A decree on one page section wins its whole page and refuses every lower write to it. A binding decree, or one that
/// cannot be read, is refused. An advisory decree is stripped, and the copy is marked `derived_from_decree`, the rule
/// internalize follows. A node that is not page-owned is left as it is. Every sync entry point calls this one rule: the
/// receiving route and the local peer, and the client reads the same verdict through [`page_decree_refusal`].
pub fn apply_page_decree_rule(subgraph: &mut Subgraph) -> std::result::Result<(), PageDecreeRefusal> {
    if let Some(refusal) = page_decree_refusal(subgraph) {
        return Err(refusal);
    }
    if !is_page_owned_id(&subgraph.canonical_id) {
        return Ok(());
    }
    if let Ok(Some(strength)) = decree_strength_from(&subgraph.properties) {
        subgraph.properties.retain(|k, _| !k.starts_with("_decree_"));
        subgraph.properties.insert(
            "_provenance_derived_from_decree".to_owned(),
            Value::String(strength.as_str().into()),
        );
    }
    Ok(())
}

/// The refusal [`apply_page_decree_rule`] would make, without changing the node.
pub fn page_decree_refusal(subgraph: &Subgraph) -> Option<PageDecreeRefusal> {
    if !is_page_owned_id(&subgraph.canonical_id) {
        return None;
    }
    match decree_strength_from(&subgraph.properties) {
        Ok(Some(DecreeStrength::Binding)) => Some(PageDecreeRefusal::Binding),
        Ok(_) => None,
        Err(e) => Some(PageDecreeRefusal::Malformed(e.to_string())),
    }
}

/// What an operator does about a skipped page-owned node whose decree cannot be read.
pub const PAGE_DECREE_MALFORMED_REMEDY: &str =
    "fix the `_decree_strength` at the source, or clear the decree with `memory_clear_decree`";

/// What an operator does about a skipped page-owned node with a binding decree.
///
/// A decree on a page section wins the whole page and refuses every lower write to it. Clearing the decree at the
/// source is itself a change, so a later incremental sync picks the node up.
pub const PAGE_DECREE_SKIP_REMEDY: &str = "clear the decree at the source with `memory_clear_decree`, and see the legacy-decree report for every page section that holds one";

struct SyncCandidate {
    subgraph: Subgraph,
    overwrite_target: bool,
}

trait SyncPeer {
    fn instance_id(&self) -> &str;
    fn ensure_layer_exists(&mut self, layer: &LayerId) -> Result<()>;
    fn list_canonical_ids(&mut self, layer: &LayerId) -> Result<Vec<String>>;
    fn export_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Subgraph>;
    fn export_optional_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Option<Subgraph>>;
    fn latest_layer_entry_id(&mut self, layer: &LayerId) -> Result<Option<u64>>;
    fn query_layer_after_entry_id(&mut self, layer: &LayerId, after_entry_id: u64) -> Result<Vec<ChangelogEntry>>;
    fn import_subgraph(&mut self, layer: &LayerId, subgraph: &Subgraph, metadata: &ImportMetadata) -> Result<()>;
    fn insert_edge(&mut self, layer: &LayerId, canonical_id: &str, edge: &elastane_core::SubgraphEdge) -> Result<()>;
    fn remove_node(&mut self, layer: &LayerId, canonical_id: &str) -> Result<bool>;
    fn get_sync_cursor(
        &mut self,
        source_instance: &str,
        source_layer: &LayerId,
        target_instance: &str,
        target_layer: &LayerId,
    ) -> Result<Option<SyncCursor>>;
    fn upsert_sync_cursor(&mut self, cursor: &SyncCursor) -> Result<()>;
}

struct LocalSyncPeer {
    instance_id: String,
    manager: DatabaseManager,
    stack: LayerStack,
}

impl LocalSyncPeer {
    fn open(db_dir: &Path) -> Result<Self> {
        let db_dir = canonicalize_db_dir(db_dir)?;
        let manager = DatabaseManager::open_existing(&db_dir)?;
        let stack = manager.build_layer_stack()?;
        Ok(Self {
            instance_id: db_dir.display().to_string(),
            manager,
            stack,
        })
    }

    fn layer(&self, layer: &LayerId) -> Result<&dyn Layer> {
        self.stack
            .get_layer(layer.as_str())
            .ok_or_else(|| Error::LayerNotFound {
                id: layer.as_str().to_owned(),
            })
    }
}

impl SyncPeer for LocalSyncPeer {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn ensure_layer_exists(&mut self, layer: &LayerId) -> Result<()> {
        let _ = self.layer(layer)?;
        Ok(())
    }

    fn list_canonical_ids(&mut self, layer: &LayerId) -> Result<Vec<String>> {
        Ok(self.layer(layer)?.list_canonical_ids()?)
    }

    fn export_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Subgraph> {
        Ok(self.layer(layer)?.export_subgraph(canonical_id)?)
    }

    fn export_optional_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Option<Subgraph>> {
        let layer = self.layer(layer)?;
        match layer.node_by_canonical_id(canonical_id)? {
            Some(_) => Ok(Some(layer.export_subgraph(canonical_id)?)),
            None => Ok(None),
        }
    }

    fn latest_layer_entry_id(&mut self, layer: &LayerId) -> Result<Option<u64>> {
        let timeline = Timeline::from_db(self.manager.open_timeline()?)?;
        Ok(timeline.latest_layer_entry_id(layer)?)
    }

    fn query_layer_after_entry_id(&mut self, layer: &LayerId, after_entry_id: u64) -> Result<Vec<ChangelogEntry>> {
        let timeline = Timeline::from_db(self.manager.open_timeline()?)?;
        Ok(timeline.query_layer_after_entry_id(layer, after_entry_id)?)
    }

    fn import_subgraph(&mut self, layer: &LayerId, subgraph: &Subgraph, metadata: &ImportMetadata) -> Result<()> {
        // The source may hold an earlier-rule fingerprint. Convert the subgraph
        // as received, before the layer rewrites anything.
        let mut subgraph = subgraph.clone();
        elastane_core::convert_subgraph_fingerprint(&mut subgraph);
        // The client skips a refused node before it gets here. A caller that did not is refused, not trusted.
        apply_page_decree_rule(&mut subgraph).map_err(|refusal| Error::PageOwnedOperation {
            canonical_id: subgraph.canonical_id.clone(),
            operation: "import",
            remedy: match refusal {
                PageDecreeRefusal::Binding => PAGE_DECREE_SKIP_REMEDY,
                PageDecreeRefusal::Malformed(_) => PAGE_DECREE_MALFORMED_REMEDY,
            },
        })?;
        self.layer(layer)?.import_subgraph(&subgraph, metadata)?;
        Ok(())
    }

    fn insert_edge(&mut self, layer: &LayerId, canonical_id: &str, edge: &elastane_core::SubgraphEdge) -> Result<()> {
        self.layer(layer)?.insert_edge(
            canonical_id,
            &edge.target_canonical_id,
            &edge.edge_type,
            edge.properties.clone(),
        )?;
        Ok(())
    }

    fn remove_node(&mut self, layer: &LayerId, canonical_id: &str) -> Result<bool> {
        Ok(self.layer(layer)?.remove_node(canonical_id)?)
    }

    fn get_sync_cursor(
        &mut self,
        source_instance: &str,
        source_layer: &LayerId,
        target_instance: &str,
        target_layer: &LayerId,
    ) -> Result<Option<SyncCursor>> {
        self.manager
            .get_sync_cursor(source_instance, source_layer, target_instance, target_layer)
    }

    fn upsert_sync_cursor(&mut self, cursor: &SyncCursor) -> Result<()> {
        self.manager.upsert_sync_cursor(cursor)
    }
}

struct RemoteSyncPeer {
    instance_id: String,
    base_url: Url,
    client: Client,
    bearer_token: Option<String>,
}

impl RemoteSyncPeer {
    fn new(base_url: &str, bearer_token: Option<String>) -> Result<Self> {
        let base_url = Url::parse(base_url).map_err(|e| Error::InvalidRemoteEndpoint {
            endpoint: base_url.to_owned(),
            reason: e.to_string(),
        })?;
        Ok(Self {
            instance_id: base_url.as_str().trim_end_matches('/').to_owned(),
            base_url,
            client: Client::new(),
            bearer_token,
        })
    }

    fn post<Req, Res>(&self, path: &str, body: &Req) -> Result<Res>
    where
        Req: Serialize + ?Sized,
        Res: DeserializeOwned,
    {
        let url = self.base_url.join(path).map_err(|e| Error::InvalidRemoteEndpoint {
            endpoint: self.base_url.to_string(),
            reason: e.to_string(),
        })?;
        let mut req = self.client.post(url.clone());
        if let Some(ref token) = self.bearer_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let response = req.json(body).send()?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().unwrap_or_default();
            return Err(Error::RemoteSyncRequestFailed {
                url: url.to_string(),
                status,
                body,
            });
        }

        Ok(response.json()?)
    }
}

impl SyncPeer for RemoteSyncPeer {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn ensure_layer_exists(&mut self, layer: &LayerId) -> Result<()> {
        let response: LayerExistsResponse = self.post(
            "sync/layer-exists",
            &LayerRequest {
                layer_id: layer.clone(),
            },
        )?;
        if response.exists {
            Ok(())
        } else {
            Err(Error::LayerNotFound {
                id: layer.as_str().to_owned(),
            })
        }
    }

    fn list_canonical_ids(&mut self, layer: &LayerId) -> Result<Vec<String>> {
        let response: CanonicalIdsResponse = self.post(
            "sync/list-canonical-ids",
            &LayerRequest {
                layer_id: layer.clone(),
            },
        )?;
        Ok(response.canonical_ids)
    }

    fn export_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Subgraph> {
        self.export_optional_subgraph(layer, canonical_id)?
            .ok_or_else(|| Error::NodeNotFound {
                canonical_id: canonical_id.to_owned(),
                layer_id: layer.as_str().to_owned(),
            })
    }

    fn export_optional_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Option<Subgraph>> {
        let response: OptionalSubgraphResponse = self.post(
            "sync/export-subgraph",
            &LayerNodeRequest {
                layer_id: layer.clone(),
                canonical_id: canonical_id.to_owned(),
            },
        )?;
        Ok(response.subgraph)
    }

    fn latest_layer_entry_id(&mut self, layer: &LayerId) -> Result<Option<u64>> {
        let response: LatestEntryResponse = self.post(
            "sync/latest-entry-id",
            &LayerRequest {
                layer_id: layer.clone(),
            },
        )?;
        Ok(response.latest_entry_id)
    }

    fn query_layer_after_entry_id(&mut self, layer: &LayerId, after_entry_id: u64) -> Result<Vec<ChangelogEntry>> {
        let response: TimelineEntriesResponse = self.post(
            "sync/timeline-after",
            &LayerTimelineAfterRequest {
                layer_id: layer.clone(),
                after_entry_id,
            },
        )?;
        Ok(response.entries)
    }

    fn import_subgraph(&mut self, layer: &LayerId, subgraph: &Subgraph, metadata: &ImportMetadata) -> Result<()> {
        let _: AckResponse = self.post(
            "sync/import-subgraph",
            &LayerImportRequest {
                layer_id: layer.clone(),
                subgraph: subgraph.clone(),
                metadata: metadata.clone(),
            },
        )?;
        Ok(())
    }

    fn insert_edge(&mut self, layer: &LayerId, canonical_id: &str, edge: &elastane_core::SubgraphEdge) -> Result<()> {
        let _: AckResponse = self.post(
            "sync/insert-edge",
            &InsertEdgeRequest {
                layer_id: layer.clone(),
                canonical_id: canonical_id.to_owned(),
                edge: edge.clone(),
            },
        )?;
        Ok(())
    }

    fn remove_node(&mut self, layer: &LayerId, canonical_id: &str) -> Result<bool> {
        let response: RemovedNodeResponse = self.post(
            "sync/remove-node",
            &LayerNodeRequest {
                layer_id: layer.clone(),
                canonical_id: canonical_id.to_owned(),
            },
        )?;
        Ok(response.removed)
    }

    fn get_sync_cursor(
        &mut self,
        source_instance: &str,
        source_layer: &LayerId,
        target_instance: &str,
        target_layer: &LayerId,
    ) -> Result<Option<SyncCursor>> {
        let response: SyncCursorResponse = self.post(
            "sync/get-cursor",
            &SyncCursorLookupRequest {
                source_instance: source_instance.to_owned(),
                source_layer: source_layer.clone(),
                target_instance: target_instance.to_owned(),
                target_layer: target_layer.clone(),
            },
        )?;
        Ok(response.cursor)
    }

    fn upsert_sync_cursor(&mut self, cursor: &SyncCursor) -> Result<()> {
        let _: AckResponse = self.post("sync/upsert-cursor", cursor)?;
        Ok(())
    }
}

/// Performs a one-shot sync between local or remote layers.
#[tracing::instrument(level = "info", skip_all, name = "sync_layers", fields(source_layer = %request.source_layer, target_layer = %request.target_layer, mode = ?request.mode))]
pub fn sync_layers(request: &SyncRequest) -> Result<SyncReport> {
    let mut source = open_sync_peer(&request.source)?;
    let mut target = open_sync_peer(&request.target)?;
    validate_distinct_instances(source.instance_id(), target.instance_id())?;
    source.ensure_layer_exists(&request.source_layer)?;
    target.ensure_layer_exists(&request.target_layer)?;

    match request.mode {
        SyncMode::Full => sync_full_with_cursor(source.as_mut(), target.as_mut(), request),
        SyncMode::Incremental => sync_incremental(source.as_mut(), target.as_mut(), request),
    }
}

fn sync_full_with_cursor(
    source: &mut dyn SyncPeer,
    target: &mut dyn SyncPeer,
    request: &SyncRequest,
) -> Result<SyncReport> {
    let source_instance = source.instance_id().to_owned();
    let target_instance = target.instance_id().to_owned();
    let checkpoint = latest_checkpoint(source, &request.source_layer)?;
    let report = sync_full(
        source,
        &request.source_layer,
        target,
        &request.target_layer,
        request.rule_id.clone(),
        request.conflict,
    )?;
    persist_sync_cursor(
        target,
        &source_instance,
        &request.source_layer,
        &target_instance,
        &request.target_layer,
        checkpoint.0,
        checkpoint.1,
    )?;
    Ok(report)
}

/// Reads the persisted sync cursor for a source/target pair.
pub fn lookup_sync_cursor(
    source: &SyncEndpoint,
    source_layer: &LayerId,
    target: &SyncEndpoint,
    target_layer: &LayerId,
) -> Result<Option<SyncCursor>> {
    let source = open_sync_peer(source)?;
    let mut target = open_sync_peer(target)?;
    let source_instance = source.instance_id().to_owned();
    let target_instance = target.instance_id().to_owned();
    target.get_sync_cursor(&source_instance, source_layer, &target_instance, target_layer)
}

/// Performs a one-shot sync from one local database layer to another.
pub fn sync_local_layers(options: &SyncOptions) -> Result<SyncReport> {
    let source_db_dir = canonicalize_db_dir(&options.source_db_dir)?;
    let target_db_dir = canonicalize_db_dir(&options.target_db_dir)?;
    validate_distinct_instances(
        &source_db_dir.display().to_string(),
        &target_db_dir.display().to_string(),
    )?;

    sync_layers(&SyncRequest {
        source: SyncEndpoint::Local { db_dir: source_db_dir },
        source_layer: options.source_layer.clone(),
        target: SyncEndpoint::Local { db_dir: target_db_dir },
        target_layer: options.target_layer.clone(),
        rule_id: options.rule_id.clone(),
        conflict: options.conflict,
        mode: options.mode,
    })
}

fn open_sync_peer(endpoint: &SyncEndpoint) -> Result<Box<dyn SyncPeer>> {
    match endpoint {
        SyncEndpoint::Local { db_dir } => Ok(Box::new(LocalSyncPeer::open(db_dir)?)),
        SyncEndpoint::Remote { base_url, bearer_token } => {
            Ok(Box::new(RemoteSyncPeer::new(base_url, bearer_token.clone())?))
        }
    }
}

fn sync_full(
    source: &mut dyn SyncPeer,
    source_layer: &LayerId,
    target: &mut dyn SyncPeer,
    target_layer: &LayerId,
    rule_id: Option<String>,
    conflict: SyncConflictStrategy,
) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    let mut candidates = Vec::new();

    for canonical_id in source.list_canonical_ids(source_layer)? {
        report.scanned += 1;
        let source_subgraph = source.export_subgraph(source_layer, &canonical_id)?;
        let target_subgraph = target.export_optional_subgraph(target_layer, &canonical_id)?;

        match sync_decision(&source_subgraph, target_subgraph.as_ref(), conflict) {
            SyncDecision::Import { overwrite_target } => {
                candidates.push(SyncCandidate {
                    subgraph: source_subgraph,
                    overwrite_target,
                });
            }
            SyncDecision::Skip => report.skipped += 1,
        }
    }

    let metadata = sync_import_metadata(source.instance_id(), source_layer.clone(), rule_id);
    import_candidates(target, target_layer, &metadata, candidates, &mut report)?;
    Ok(report)
}

fn sync_incremental(source: &mut dyn SyncPeer, target: &mut dyn SyncPeer, request: &SyncRequest) -> Result<SyncReport> {
    let source_instance = source.instance_id().to_owned();
    let target_instance = target.instance_id().to_owned();
    let cursor = target.get_sync_cursor(
        &source_instance,
        &request.source_layer,
        &target_instance,
        &request.target_layer,
    )?;
    let latest_entry_id = source.latest_layer_entry_id(&request.source_layer)?.unwrap_or(0);

    if let Some(ref cursor) = cursor
        && cursor.last_entry_id > latest_entry_id
    {
        return Err(Error::InvalidSyncCursor {
            reason: format!(
                "stored cursor {} is ahead of source layer `{}` latest entry {}; {}",
                cursor.last_entry_id,
                request.source_layer,
                latest_entry_id,
                full_sync_recovery_command(request)
            ),
        });
    }

    if cursor.is_none() {
        return sync_full_with_cursor(source, target, request);
    }

    let cursor = cursor.expect("checked is_some above");
    let entries = source.query_layer_after_entry_id(&request.source_layer, cursor.last_entry_id)?;
    let checkpoint = entries
        .last()
        .map(|entry| (entry.id, entry_timestamp_ms(entry)))
        .unwrap_or((cursor.last_entry_id, cursor.last_timestamp_ms));
    let collapsed = collapse_entries(entries)?;
    let mut report = SyncReport::default();
    let mut candidates = Vec::new();
    let metadata = sync_import_metadata(
        source.instance_id(),
        request.source_layer.clone(),
        request.rule_id.clone(),
    );

    for entry in collapsed {
        report.scanned += 1;

        if entry.entity_kind != EntityKind::Node {
            return Err(Error::InvalidSyncCursor {
                reason: format!(
                    "incremental sync encountered unsupported edge changelog entry {} for entity `{}`; {}",
                    entry.id,
                    entry.entity_id,
                    full_sync_recovery_command(request)
                ),
            });
        }

        match entry.action {
            ChangeAction::Delete => {
                apply_delete_entry(target, &request.target_layer, &entry, request.conflict, &mut report)?;
            }
            _ => {
                let source_subgraph = source
                    .export_subgraph(&request.source_layer, &entry.entity_id)
                    .map_err(|_| Error::InvalidSyncCursor {
                        reason: format!(
                            "source changelog entry {} references missing active node `{}`; {}",
                            entry.id,
                            entry.entity_id,
                            full_sync_recovery_command(request)
                        ),
                    })?;
                let target_subgraph = target.export_optional_subgraph(&request.target_layer, &entry.entity_id)?;

                match sync_decision(&source_subgraph, target_subgraph.as_ref(), request.conflict) {
                    SyncDecision::Import { overwrite_target } => candidates.push(SyncCandidate {
                        subgraph: source_subgraph,
                        overwrite_target,
                    }),
                    SyncDecision::Skip => report.skipped += 1,
                }
            }
        }
    }

    import_candidates(target, &request.target_layer, &metadata, candidates, &mut report)?;
    persist_sync_cursor(
        target,
        &source_instance,
        &request.source_layer,
        &target_instance,
        &request.target_layer,
        checkpoint.0,
        checkpoint.1,
    )?;

    Ok(report)
}

fn apply_delete_entry(
    target: &mut dyn SyncPeer,
    target_layer: &LayerId,
    entry: &ChangelogEntry,
    conflict: SyncConflictStrategy,
    report: &mut SyncReport,
) -> Result<()> {
    let target_subgraph = target.export_optional_subgraph(target_layer, &entry.entity_id)?;
    let should_delete = match conflict {
        SyncConflictStrategy::SourceWins => true,
        SyncConflictStrategy::TargetWins => false,
        SyncConflictStrategy::NewestWins => match target_subgraph.as_ref() {
            Some(target_subgraph) => entry_timestamp_ms(entry) > extract_sync_timestamp(target_subgraph),
            None => true,
        },
    };

    if !should_delete {
        report.skipped += 1;
        return Ok(());
    }

    if target.remove_node(target_layer, &entry.entity_id)? {
        report.deleted += 1;
    } else {
        report.skipped += 1;
    }

    Ok(())
}

fn import_candidates(
    target: &mut dyn SyncPeer,
    target_layer: &LayerId,
    metadata: &ImportMetadata,
    candidates: Vec<SyncCandidate>,
    report: &mut SyncReport,
) -> Result<()> {
    // A binding decree on a page-owned root would win its whole page and refuse every lower write to it, and one that
    // cannot be read would make the page's version undecidable. The check comes before any `remove_node`, since an
    // overwrite retires the target's copy first and a refusal at import time would lose that copy and abort the run
    // ahead of the cursor.
    let mut kept = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        match page_decree_refusal(&candidate.subgraph) {
            None => kept.push(candidate),
            Some(PageDecreeRefusal::Binding) => report.page_decrees_skipped.push(candidate.subgraph.canonical_id),
            Some(PageDecreeRefusal::Malformed(_)) => {
                report.page_decrees_malformed.push(candidate.subgraph.canonical_id)
            }
        }
    }
    let candidates = kept;

    for candidate in &candidates {
        if candidate.overwrite_target {
            target.remove_node(target_layer, &candidate.subgraph.canonical_id)?;
            report.overwritten += 1;
        }

        let mut node_only = candidate.subgraph.clone();
        node_only.edges.clear();
        target.import_subgraph(target_layer, &node_only, metadata)?;
        report.imported += 1;
    }

    for candidate in &candidates {
        for edge in &candidate.subgraph.edges {
            if target
                .export_optional_subgraph(target_layer, &edge.target_canonical_id)?
                .is_some()
            {
                target.insert_edge(target_layer, &candidate.subgraph.canonical_id, edge)?;
                report.edges_imported += 1;
            } else {
                report
                    .dropped_edges
                    .push((edge.target_canonical_id.clone(), edge.edge_type.clone()));
            }
        }
    }

    Ok(())
}

fn persist_sync_cursor(
    target: &mut dyn SyncPeer,
    source_instance: &str,
    source_layer: &LayerId,
    target_instance: &str,
    target_layer: &LayerId,
    last_entry_id: u64,
    last_timestamp_ms: i64,
) -> Result<()> {
    target.upsert_sync_cursor(&SyncCursor {
        source_db_dir: source_instance.to_owned(),
        source_layer: source_layer.clone(),
        target_db_dir: target_instance.to_owned(),
        target_layer: target_layer.clone(),
        last_entry_id,
        last_timestamp_ms,
        updated_at_ms: now_millis(),
    })
}

fn sync_import_metadata(source_instance: &str, source_layer: LayerId, rule_id: Option<String>) -> ImportMetadata {
    ImportMetadata {
        provenance: None,
        sync: Some(SyncMetadata {
            source_instance: source_instance.to_owned(),
            source_layer,
            rule_id,
            imported_at: now_millis(),
        }),
    }
}

fn latest_checkpoint(source: &mut dyn SyncPeer, layer: &LayerId) -> Result<(u64, i64)> {
    let latest_entry_id = source.latest_layer_entry_id(layer)?.unwrap_or(0);
    if latest_entry_id == 0 {
        return Ok((0, 0));
    }

    source
        .query_layer_after_entry_id(layer, latest_entry_id.saturating_sub(1))?
        .into_iter()
        .find(|entry| entry.id == latest_entry_id)
        .map(|entry| (entry.id, entry_timestamp_ms(&entry)))
        .ok_or_else(|| Error::InvalidSyncCursor {
            reason: format!("source layer `{layer}` is missing its latest timeline entry {latest_entry_id}"),
        })
}

fn full_sync_recovery_command(request: &SyncRequest) -> String {
    fn quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    let command = if let Some(rule_id) = &request.rule_id {
        format!("elastane sync --run-config --full --rule {}", quote(rule_id))
    } else {
        match (&request.source, &request.target) {
            (SyncEndpoint::Local { db_dir: source }, SyncEndpoint::Local { db_dir: target }) => format!(
                "elastane sync --full --source-db-dir {} --source-layer {} --target-db-dir {} --target-layer {} --conflict {}",
                quote(&source.display().to_string()),
                quote(request.source_layer.as_str()),
                quote(&target.display().to_string()),
                quote(request.target_layer.as_str()),
                match request.conflict {
                    SyncConflictStrategy::SourceWins => "source-wins",
                    SyncConflictStrategy::TargetWins => "target-wins",
                    SyncConflictStrategy::NewestWins => "newest-wins",
                }
            ),
            _ => "elastane sync --run-config --full --rule <rule-id>".to_owned(),
        }
    };
    format!("rerun a full sync with `{command}`")
}

fn collapse_entries(entries: Vec<ChangelogEntry>) -> Result<Vec<ChangelogEntry>> {
    let mut latest_by_entity = HashMap::new();
    for entry in entries {
        if entry.entity_id.is_empty() {
            return Err(Error::InvalidSyncCursor {
                reason: "incremental sync encountered a changelog entry with an empty entity_id".to_string(),
            });
        }
        latest_by_entity.insert(entry.entity_id.clone(), entry);
    }

    let mut collapsed: Vec<_> = latest_by_entity.into_values().collect();
    collapsed.sort_by_key(|entry| entry.id);
    Ok(collapsed)
}

enum SyncDecision {
    Import { overwrite_target: bool },
    Skip,
}

fn sync_decision(source: &Subgraph, target: Option<&Subgraph>, conflict: SyncConflictStrategy) -> SyncDecision {
    let Some(target) = target else {
        return SyncDecision::Import {
            overwrite_target: false,
        };
    };

    match conflict {
        SyncConflictStrategy::SourceWins => SyncDecision::Import { overwrite_target: true },
        SyncConflictStrategy::TargetWins => SyncDecision::Skip,
        SyncConflictStrategy::NewestWins => match compare_timestamps(source, target) {
            Ordering::Greater => SyncDecision::Import { overwrite_target: true },
            Ordering::Less | Ordering::Equal => SyncDecision::Skip,
        },
    }
}

fn compare_timestamps(source: &Subgraph, target: &Subgraph) -> Ordering {
    extract_sync_timestamp(source).cmp(&extract_sync_timestamp(target))
}

fn extract_sync_timestamp(subgraph: &Subgraph) -> i64 {
    for key in ["updated_at", "created_at", "_provenance_created_at"] {
        if let Some(ts) = value_as_i64(subgraph.properties.get(key)) {
            return ts;
        }
    }
    i64::MIN
}

fn value_as_i64(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Int64(n)) => Some(*n),
        _ => None,
    }
}

fn canonicalize_db_dir(db_dir: &Path) -> Result<PathBuf> {
    db_dir.canonicalize().map_err(|e| Error::DirectoryCreationFailed {
        path: db_dir.display().to_string(),
        reason: e.to_string(),
    })
}

fn validate_distinct_instances(source_instance: &str, target_instance: &str) -> Result<()> {
    if source_instance == target_instance {
        return Err(Error::InvalidSyncEndpoints {
            reason: "source and target instances must be different".to_string(),
        });
    }

    Ok(())
}

fn entry_timestamp_ms(entry: &ChangelogEntry) -> i64 {
    entry
        .timestamp
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct AdvancingPeer {
        instance: String,
        entries: Vec<ChangelogEntry>,
        cursor: Option<SyncCursor>,
    }

    impl AdvancingPeer {
        fn entry(id: u64) -> ChangelogEntry {
            ChangelogEntry {
                id,
                timestamp: UNIX_EPOCH + Duration::from_millis(id * 100),
                actor: "test".into(),
                layer: LayerId::new("test").unwrap(),
                action: ChangeAction::Create,
                entity_kind: EntityKind::Node,
                entity_id: format!("node-{id}"),
                before: None,
                after: None,
                provenance: None,
            }
        }
    }

    impl SyncPeer for AdvancingPeer {
        fn instance_id(&self) -> &str {
            &self.instance
        }
        fn ensure_layer_exists(&mut self, _: &LayerId) -> Result<()> {
            Ok(())
        }
        fn list_canonical_ids(&mut self, _: &LayerId) -> Result<Vec<String>> {
            Ok(self.entries.iter().map(|e| e.entity_id.clone()).collect())
        }
        fn export_subgraph(&mut self, _: &LayerId, id: &str) -> Result<Subgraph> {
            self.entries.push(Self::entry(self.entries.len() as u64 + 1));
            Ok(Subgraph {
                canonical_id: id.to_owned(),
                label: "Concept".into(),
                properties: HashMap::new(),
                edges: Vec::new(),
            })
        }
        fn export_optional_subgraph(&mut self, _: &LayerId, _: &str) -> Result<Option<Subgraph>> {
            Ok(None)
        }
        fn latest_layer_entry_id(&mut self, _: &LayerId) -> Result<Option<u64>> {
            Ok(self.entries.last().map(|e| e.id))
        }
        fn query_layer_after_entry_id(&mut self, _: &LayerId, after: u64) -> Result<Vec<ChangelogEntry>> {
            Ok(self.entries.iter().filter(|e| e.id > after).cloned().collect())
        }
        fn import_subgraph(&mut self, _: &LayerId, _: &Subgraph, _: &ImportMetadata) -> Result<()> {
            Ok(())
        }
        fn insert_edge(&mut self, _: &LayerId, _: &str, _: &elastane_core::SubgraphEdge) -> Result<()> {
            Ok(())
        }
        fn remove_node(&mut self, _: &LayerId, _: &str) -> Result<bool> {
            Ok(false)
        }
        fn get_sync_cursor(&mut self, _: &str, _: &LayerId, _: &str, _: &LayerId) -> Result<Option<SyncCursor>> {
            Ok(self.cursor.clone())
        }
        fn upsert_sync_cursor(&mut self, cursor: &SyncCursor) -> Result<()> {
            self.cursor = Some(cursor.clone());
            Ok(())
        }
    }

    #[test]
    fn incremental_cursor_does_not_skip_entries_created_during_import() {
        let layer = LayerId::new("test").unwrap();
        let mut source = AdvancingPeer {
            instance: "source".into(),
            entries: vec![AdvancingPeer::entry(1), AdvancingPeer::entry(2)],
            cursor: None,
        };
        let mut target = AdvancingPeer {
            instance: "target".into(),
            entries: Vec::new(),
            cursor: Some(SyncCursor {
                source_db_dir: "source".into(),
                source_layer: layer.clone(),
                target_db_dir: "target".into(),
                target_layer: layer.clone(),
                last_entry_id: 1,
                last_timestamp_ms: 100,
                updated_at_ms: 100,
            }),
        };
        let request = SyncRequest {
            source: SyncEndpoint::Local {
                db_dir: "source".into(),
            },
            source_layer: layer.clone(),
            target: SyncEndpoint::Local {
                db_dir: "target".into(),
            },
            target_layer: layer,
            rule_id: Some("rule".into()),
            conflict: SyncConflictStrategy::SourceWins,
            mode: SyncMode::Incremental,
        };
        let report = sync_incremental(&mut source, &mut target, &request).unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(source.entries.last().unwrap().id, 3);
        let cursor = target.cursor.unwrap();
        assert_eq!(cursor.last_entry_id, 2);
        assert_eq!(cursor.last_timestamp_ms, 200);
    }

    #[test]
    fn full_cursor_is_captured_before_the_scan_advances_the_source() {
        let layer = LayerId::new("test").unwrap();
        let mut source = AdvancingPeer {
            instance: "source".into(),
            entries: vec![AdvancingPeer::entry(1)],
            cursor: None,
        };
        let mut target = AdvancingPeer {
            instance: "target".into(),
            entries: Vec::new(),
            cursor: None,
        };
        let request = SyncRequest {
            source: SyncEndpoint::Local {
                db_dir: "source".into(),
            },
            source_layer: layer.clone(),
            target: SyncEndpoint::Local {
                db_dir: "target".into(),
            },
            target_layer: layer,
            rule_id: Some("rule".into()),
            conflict: SyncConflictStrategy::SourceWins,
            mode: SyncMode::Full,
        };
        sync_full_with_cursor(&mut source, &mut target, &request).unwrap();
        assert_eq!(source.entries.last().unwrap().id, 2);
        let cursor = target.cursor.unwrap();
        assert_eq!(cursor.last_entry_id, 1);
        assert_eq!(cursor.last_timestamp_ms, 100);
    }
}
