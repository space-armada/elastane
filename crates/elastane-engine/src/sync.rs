use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use grafeo::Value;
use reqwest::Url;
use reqwest::blocking::Client;
use serde::Serialize;
use serde::de::DeserializeOwned;

use elastane_core::{
    DatabaseSyncCursor, DecreeStrength, ImportMetadata, Layer, LayerId, Subgraph, SyncCheckpoint, SyncCursor, SyncKey,
    SyncMetadata, SyncProvenanceFilter, decree_strength_from, is_page_owned_id,
};
use elastane_protocol::{
    AckResponse, CanonicalIdsResponse, LatestEntryResponse, LayerExistsResponse, LayerNodeRequest, LayerRequest,
    LayerTimelineAfterRequest, OptionalSubgraphResponse, RemovedNodeResponse, TimelineEntriesResponse,
};
use elastane_timeline::{ChangeAction, ChangelogEntry, EntityKind};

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

/// Safety controls and caller context for an explicit full run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncRunOptions {
    pub dry_run: bool,
    pub force: bool,
    pub accept_fork: bool,
    /// Full-run command supplied by callers whose configuration is not part of the sync request.
    pub recovery_command: Option<String>,
}

/// Summary of a completed sync operation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct SyncReport {
    pub dry_run: bool,
    pub removal_cap: Option<usize>,
    pub exceeds_removal_cap: bool,
    pub removed_ids: Vec<String>,
    pub imported_ids: Vec<String>,
    pub overwritten_ids: Vec<String>,
    pub edge_repairs: Vec<String>,
    pub kept_removals: Vec<String>,
    pub scanned: usize,
    pub imported: usize,
    pub skipped: usize,
    pub overwritten: usize,
    pub deleted: usize,
    pub edges_imported: usize,
    pub dropped_edges: Vec<(String, String)>,
    /// Commit copies whose carried `_coord_source` the run did not keep, because it was dropped or replaced by the value
    /// the copy's own properties derive. A remote target that did not report its count adds nothing here.
    pub discarded_commit_sources: usize,
    /// Whether a remote target imported nodes without reporting its count, which makes the count above a floor. An
    /// older server reports none.
    pub discarded_commit_sources_unreported: bool,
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
    "fix the `_decree_strength` at the source, or clear the decree with `elastane memory clear-decree`";

/// What an operator does about a skipped page-owned node with a binding decree.
///
/// A decree on a page section wins the whole page and refuses every lower write to it. Clearing the decree at the
/// source is itself a change, so a later incremental sync picks the node up.
pub const PAGE_DECREE_SKIP_REMEDY: &str = "clear the decree at the source with `elastane memory clear-decree`, and list every page section that holds one with `elastane db page-decrees`";

struct SyncCandidate {
    subgraph: Subgraph,
    overwrite_target: bool,
}

/// One node a sync run imports with no edges. An overwrite retires the target's copy first.
struct NodeImport<'a> {
    subgraph: &'a Subgraph,
    overwrite: bool,
}

/// The actor a sync run files its writes under.
fn sync_actor(rule_id: Option<&str>) -> String {
    format!("sync:{}", rule_id.unwrap_or("one-shot"))
}

/// A side of a sync run.
///
/// The three write methods take a batch, so a local peer commits it in bounded chunks. A remote peer sends one request
/// per node, since the wire carries one node per request. `actor` names the sync rule on a local peer's audit-only
/// entries. A remote peer's server derives its own.
trait SyncPeer {
    fn database_id(&mut self, layer: &LayerId) -> Result<String>;
    fn stamped_ids(&mut self, layer: &LayerId, source: &SyncProvenanceFilter) -> Result<Vec<String>>;
    fn retired_times(&mut self, layer: &LayerId, ids: &[String]) -> Result<std::collections::BTreeMap<String, i64>>;
    fn stamp_sources(
        &mut self,
        layer: &LayerId,
        ids: &[String],
        source: &SyncProvenanceFilter,
        actor: &str,
    ) -> Result<()>;
    fn exact_entry(&mut self, layer: &LayerId, id: u64) -> Result<Option<ChangelogEntry>>;
    fn cursor_state(&mut self, key: &SyncKey) -> Result<(Option<DatabaseSyncCursor>, Option<SyncCheckpoint>)>;
    fn save_cursor_state(&mut self, cursor: &DatabaseSyncCursor, reset: bool) -> Result<()>;
    /// Retires the copies the removal pass names, and returns the IDs that had a live copy. A local peer commits the
    /// fed deletes in chunks. A remote peer sends one request per delete.
    fn retire_many_for_sync(&mut self, layer: &LayerId, ids: &[String], actor: &str) -> Result<Vec<String>>;
    fn instance_id(&self) -> &str;
    fn ensure_layer_exists(&mut self, layer: &LayerId) -> Result<()>;
    fn list_canonical_ids(&mut self, layer: &LayerId) -> Result<Vec<String>>;
    fn export_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Subgraph>;
    fn export_optional_subgraph(&mut self, layer: &LayerId, canonical_id: &str) -> Result<Option<Subgraph>>;
    fn latest_layer_entry_id(&mut self, layer: &LayerId) -> Result<Option<u64>>;
    fn query_layer_after_entry_id(&mut self, layer: &LayerId, after_entry_id: u64) -> Result<Vec<ChangelogEntry>>;
    /// Imports the nodes and returns how many commit copies discarded a carried source, by dropping or replacing it. A
    /// peer that cannot tell returns `None`, which is not the same as zero.
    fn import_nodes(
        &mut self,
        layer: &LayerId,
        imports: &[NodeImport<'_>],
        metadata: &ImportMetadata,
        actor: &str,
    ) -> Result<Option<usize>>;
    fn complete_edges(
        &mut self,
        layer: &LayerId,
        source: &SyncProvenanceFilter,
        completions: &[(String, elastane_core::SyncEdgeCompletion)],
        actor: &str,
    ) -> Result<()>;
}

struct LocalSyncPeer {
    instance_id: String,
    manager: DatabaseManager,
    /// Every write of a sync run files audit-only entries, so the change feed never serves what sync wrote.
    stack: LayerStack,
    /// The most nodes one write transaction holds. A test passes a small one to cross chunk boundaries.
    chunk_size: usize,
}

impl LocalSyncPeer {
    fn open(db_dir: &Path) -> Result<Self> {
        let db_dir = canonicalize_db_dir(db_dir)?;
        let manager = DatabaseManager::open_existing(&db_dir)?;
        let stack = manager.build_audit_only_layer_stack()?;
        Ok(Self {
            instance_id: db_dir.display().to_string(),
            manager,
            stack,
            chunk_size: crate::WRITE_CHUNK_SIZE,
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
    fn database_id(&mut self, _: &LayerId) -> Result<String> {
        self.manager.database_id()
    }
    fn stamped_ids(&mut self, layer: &LayerId, source: &SyncProvenanceFilter) -> Result<Vec<String>> {
        Ok(self.layer(layer)?.sync_canonical_ids(source)?)
    }
    fn retired_times(&mut self, layer: &LayerId, ids: &[String]) -> Result<std::collections::BTreeMap<String, i64>> {
        Ok(self.layer(layer)?.sync_retired_times(ids)?)
    }
    fn stamp_sources(
        &mut self,
        layer: &LayerId,
        ids: &[String],
        source: &SyncProvenanceFilter,
        actor: &str,
    ) -> Result<()> {
        self.stack
            .write_in_chunks_of(self.chunk_size, layer.as_str(), ids, |transaction, _, id| {
                transaction.stamp_sync_source_recorded(layer.as_str(), id, source, actor)
            })
    }
    fn exact_entry(&mut self, layer: &LayerId, id: u64) -> Result<Option<ChangelogEntry>> {
        let Some(timeline) = self.manager.existing_timeline()? else {
            return Ok(None);
        };
        Ok(timeline.layer_entry(layer, id)?)
    }
    fn cursor_state(&mut self, key: &SyncKey) -> Result<(Option<DatabaseSyncCursor>, Option<SyncCheckpoint>)> {
        Ok((
            self.manager.get_database_sync_cursor(key)?,
            self.manager.get_sync_watermark(&key.source_db_id, &key.source_layer)?,
        ))
    }
    fn save_cursor_state(&mut self, cursor: &DatabaseSyncCursor, reset: bool) -> Result<()> {
        self.manager.save_database_sync_cursor(cursor, reset)
    }
    fn retire_many_for_sync(&mut self, layer: &LayerId, ids: &[String], actor: &str) -> Result<Vec<String>> {
        self.manager.retire_sync_nodes_in_chunks_of(
            self.chunk_size,
            layer,
            ids,
            actor,
            crate::SyncRetirement::RemovalPass,
            None,
        )
    }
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
        let Some(timeline) = self.manager.existing_timeline()? else {
            return Ok(None);
        };
        Ok(timeline.latest_layer_entry_id(layer)?)
    }

    fn query_layer_after_entry_id(&mut self, layer: &LayerId, after_entry_id: u64) -> Result<Vec<ChangelogEntry>> {
        let Some(timeline) = self.manager.existing_timeline()? else {
            return Ok(Vec::new());
        };
        Ok(timeline.query_layer_after_entry_id(layer, after_entry_id)?)
    }

    fn import_nodes(
        &mut self,
        layer: &LayerId,
        imports: &[NodeImport<'_>],
        metadata: &ImportMetadata,
        actor: &str,
    ) -> Result<Option<usize>> {
        // The source may hold an earlier-rule fingerprint. Convert each subgraph as received, before the layer
        // rewrites anything. The client skips a refused node before it gets here. A caller that did not is refused,
        // not trusted. Every node is checked before the first write, so a refusal leaves the layer as it was.
        let mut prepared = Vec::with_capacity(imports.len());
        for import in imports {
            let mut subgraph = import.subgraph.clone();
            elastane_core::convert_subgraph_fingerprint(&mut subgraph);
            apply_page_decree_rule(&mut subgraph).map_err(|refusal| Error::PageOwnedOperation {
                canonical_id: subgraph.canonical_id.clone(),
                operation: "import",
                remedy: match refusal {
                    PageDecreeRefusal::Binding => PAGE_DECREE_SKIP_REMEDY,
                    PageDecreeRefusal::Malformed(_) => PAGE_DECREE_MALFORMED_REMEDY,
                },
            })?;
            prepared.push((subgraph, import.overwrite));
        }

        let mut discarded_commit_sources = 0;
        self.stack.write_in_chunks_of(
            self.chunk_size,
            layer.as_str(),
            &prepared,
            |transaction, _, (subgraph, overwrite)| {
                if *overwrite {
                    transaction.remove_node(layer.as_str(), &subgraph.canonical_id, actor)?;
                }
                let imported = transaction.import_sync_copy(layer.as_str(), subgraph, metadata, true, actor)?;
                discarded_commit_sources += imported.discarded_commit_sources;
                Ok(())
            },
        )?;
        Ok(Some(discarded_commit_sources))
    }

    fn complete_edges(
        &mut self,
        layer: &LayerId,
        source: &SyncProvenanceFilter,
        completions: &[(String, elastane_core::SyncEdgeCompletion)],
        actor: &str,
    ) -> Result<()> {
        self.stack.write_in_chunks_of(
            self.chunk_size,
            layer.as_str(),
            completions,
            |transaction, _, (id, completion)| {
                transaction.complete_sync_edges_recorded(layer.as_str(), id, source, completion, actor)?;
                transaction.stamp_sync_source_recorded(layer.as_str(), id, source, actor)
            },
        )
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
                body: if status == 400 || status == 422 {
                    format!(
                        "{body}; this sync field requires a newer server; upgrade the source/target server at {url}"
                    )
                } else {
                    body
                },
            });
        }

        Ok(response.json()?)
    }
}

impl SyncPeer for RemoteSyncPeer {
    fn database_id(&mut self, layer: &LayerId) -> Result<String> {
        let response: elastane_protocol::SyncListResponse = self.post(
            "sync/list-canonical-ids",
            &elastane_protocol::SyncListRequest {
                layer_id: layer.clone(),
                provenance: None,
                retired_candidates: None,
                database_id: true,
            },
        )?;
        response.database_id.ok_or_else(|| Error::InvalidSyncCursor {
            reason: "server omitted requested database_id; upgrade the source or target server".into(),
        })
    }
    fn stamped_ids(&mut self, layer: &LayerId, source: &SyncProvenanceFilter) -> Result<Vec<String>> {
        let response: elastane_protocol::SyncListResponse = self.post(
            "sync/list-canonical-ids",
            &elastane_protocol::SyncListRequest {
                layer_id: layer.clone(),
                provenance: Some(source.clone()),
                retired_candidates: None,
                database_id: false,
            },
        )?;
        Ok(response.canonical_ids)
    }
    fn retired_times(&mut self, layer: &LayerId, ids: &[String]) -> Result<std::collections::BTreeMap<String, i64>> {
        let response: elastane_protocol::SyncListResponse = self.post(
            "sync/list-canonical-ids",
            &elastane_protocol::SyncListRequest {
                layer_id: layer.clone(),
                provenance: None,
                retired_candidates: Some(ids.to_vec()),
                database_id: false,
            },
        )?;
        response.retired_at.ok_or_else(|| Error::InvalidSyncCursor {
            reason: "source omitted requested retired_candidates; upgrade the source server".into(),
        })
    }
    fn stamp_sources(&mut self, layer: &LayerId, ids: &[String], source: &SyncProvenanceFilter, _: &str) -> Result<()> {
        for id in ids {
            let _: AckResponse = self.post(
                "sync/insert-edge",
                &elastane_protocol::SyncInsertEdgeRequest {
                    layer_id: layer.clone(),
                    canonical_id: id.clone(),
                    sync_stamp: source.clone(),
                    completion: None,
                },
            )?;
        }
        Ok(())
    }
    fn exact_entry(&mut self, layer: &LayerId, id: u64) -> Result<Option<ChangelogEntry>> {
        let response: TimelineEntriesResponse = self.post(
            "sync/timeline-after",
            &elastane_protocol::SyncTimelineRequest {
                layer_id: layer.clone(),
                after_entry_id: 0,
                exact_entry_id: Some(id),
            },
        )?;
        Ok(response.entries.into_iter().find(|entry| entry.id == id))
    }
    fn cursor_state(&mut self, key: &SyncKey) -> Result<(Option<DatabaseSyncCursor>, Option<SyncCheckpoint>)> {
        let response: elastane_protocol::DatabaseCursorResponse = self.post(
            "sync/get-cursor",
            &elastane_protocol::DatabaseCursorLookupRequest { key: key.clone() },
        )?;
        Ok((response.cursor, response.watermark))
    }
    fn save_cursor_state(&mut self, cursor: &DatabaseSyncCursor, reset: bool) -> Result<()> {
        let _: AckResponse = self.post(
            "sync/upsert-cursor",
            &elastane_protocol::DatabaseCursorUpsertRequest {
                cursor: cursor.clone(),
                reset_watermark: reset,
            },
        )?;
        Ok(())
    }
    fn retire_many_for_sync(&mut self, layer: &LayerId, ids: &[String], _: &str) -> Result<Vec<String>> {
        let mut retired = Vec::new();
        for id in ids {
            let response: RemovedNodeResponse = self.post(
                "sync/remove-node",
                &elastane_protocol::SyncRemoveRequest {
                    layer_id: layer.clone(),
                    canonical_id: id.clone(),
                    record_delete: true,
                },
            )?;
            if response.removed {
                retired.push(id.clone());
            }
        }
        Ok(retired)
    }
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

    fn import_nodes(
        &mut self,
        layer: &LayerId,
        imports: &[NodeImport<'_>],
        metadata: &ImportMetadata,
        _: &str,
    ) -> Result<Option<usize>> {
        // One reply without the count makes the whole total unknown. A partial sum would read as a real count.
        let mut discarded = Some(0);
        for import in imports {
            if import.overwrite {
                let _: RemovedNodeResponse = self.post(
                    "sync/remove-node",
                    &LayerNodeRequest {
                        layer_id: layer.clone(),
                        canonical_id: import.subgraph.canonical_id.clone(),
                    },
                )?;
            }
            let reply: elastane_protocol::SyncImportResponse = self.post(
                "sync/import-subgraph",
                &elastane_protocol::SyncImportRequest {
                    layer_id: layer.clone(),
                    subgraph: import.subgraph.clone(),
                    metadata: metadata.clone(),
                    copy_incoming_edges: true,
                },
            )?;
            discarded = discarded
                .zip(reply.discarded_commit_sources)
                .map(|(total, count)| total + count);
        }
        Ok(discarded)
    }

    fn complete_edges(
        &mut self,
        layer: &LayerId,
        source: &SyncProvenanceFilter,
        completions: &[(String, elastane_core::SyncEdgeCompletion)],
        _: &str,
    ) -> Result<()> {
        for (canonical_id, completion) in completions {
            let _: AckResponse = self.post(
                "sync/insert-edge",
                &elastane_protocol::SyncInsertEdgeRequest {
                    layer_id: layer.clone(),
                    canonical_id: canonical_id.clone(),
                    sync_stamp: source.clone(),
                    completion: Some(completion.clone()),
                },
            )?;
        }
        Ok(())
    }
}

/// Performs a one-shot sync between local or remote layers.
#[tracing::instrument(level = "info", skip_all, name = "sync_layers", fields(source_layer = %request.source_layer, target_layer = %request.target_layer, mode = ?request.mode))]
pub fn sync_layers(request: &SyncRequest) -> Result<SyncReport> {
    sync_layers_with_options(request, SyncRunOptions::default())
}

/// Runs sync after validating every removal and its safety controls.
pub fn sync_layers_with_options(request: &SyncRequest, options: SyncRunOptions) -> Result<SyncReport> {
    let mut source = open_sync_peer(&request.source)?;
    let mut target = open_sync_peer(&request.target)?;
    validate_distinct_instances(source.instance_id(), target.instance_id())?;
    source.ensure_layer_exists(&request.source_layer)?;
    target.ensure_layer_exists(&request.target_layer)?;
    run_sync(source.as_mut(), target.as_mut(), request, options)
}

struct SyncPlan {
    candidates: Vec<SyncCandidate>,
    repairs: Vec<Subgraph>,
    restamps: Vec<String>,
    removals: Vec<String>,
    report: SyncReport,
}

fn checkpoint(entry: &ChangelogEntry) -> SyncCheckpoint {
    SyncCheckpoint {
        entry_id: entry.id,
        timestamp_ms: entry_timestamp_ms(entry),
        action: serde_json::to_string(&entry.action).expect("timeline action serializes"),
        entity_id: entry.entity_id.clone(),
    }
}

fn target_write_time(subgraph: &Subgraph) -> Option<i64> {
    ["inserted_at", "_provenance_sync_imported_at"]
        .into_iter()
        .find_map(|key| match subgraph.properties.get(key) {
            Some(Value::Int64(time)) => Some(*time),
            _ => None,
        })
}

fn property_string<'a>(subgraph: &'a Subgraph, key: &str) -> Option<&'a str> {
    match subgraph.properties.get(key) {
        Some(Value::String(value)) => Some(value.as_ref()),
        _ => None,
    }
}

fn consider_import(
    plan: &mut SyncPlan,
    source: Subgraph,
    target: Option<&Subgraph>,
    conflict: SyncConflictStrategy,
    filter: &SyncProvenanceFilter,
) {
    match sync_decision(&source, target, conflict) {
        SyncDecision::Import { overwrite_target } => {
            match page_decree_refusal(&source) {
                Some(PageDecreeRefusal::Binding) => {
                    plan.report.page_decrees_skipped.push(source.canonical_id);
                    return;
                }
                Some(PageDecreeRefusal::Malformed(_)) => {
                    plan.report.page_decrees_malformed.push(source.canonical_id);
                    return;
                }
                None => {}
            }
            plan.report.imported_ids.push(source.canonical_id.clone());
            if overwrite_target {
                plan.report.overwritten_ids.push(source.canonical_id.clone());
            }
            plan.candidates.push(SyncCandidate {
                subgraph: source,
                overwrite_target,
            });
        }
        SyncDecision::Skip => {
            plan.report.skipped += 1;
            if let Some(target) = target {
                let legacy = property_string(target, "_provenance_sync_source_db_id").is_none()
                    && property_string(target, "_provenance_sync_source_instance")
                        == Some(filter.source_instance.as_str());
                let owned = property_string(target, "_provenance_sync_source_layer")
                    == Some(filter.source_layer.as_str())
                    && (legacy
                        || property_string(target, "_provenance_sync_source_db_id")
                            == Some(filter.source_db_id.as_str()));
                if owned && !target.properties.contains_key(elastane_core::SYNC_EDGES_COMPLETE) {
                    match page_decree_refusal(&source) {
                        Some(PageDecreeRefusal::Binding) => {
                            plan.report.page_decrees_skipped.push(source.canonical_id);
                            return;
                        }
                        Some(PageDecreeRefusal::Malformed(_)) => {
                            plan.report.page_decrees_malformed.push(source.canonical_id);
                            return;
                        }
                        None => {}
                    }
                    plan.report.edge_repairs.push(source.canonical_id.clone());
                    plan.repairs.push(source.clone());
                }
                if legacy && owned {
                    plan.restamps.push(source.canonical_id);
                }
            }
        }
    }
}

fn run_sync(
    source: &mut dyn SyncPeer,
    target: &mut dyn SyncPeer,
    request: &SyncRequest,
    options: SyncRunOptions,
) -> Result<SyncReport> {
    let recovery_command = options
        .recovery_command
        .as_deref()
        .map(str::to_owned)
        .unwrap_or_else(|| full_sync_command(request));
    let source_db_id = source.database_id(&request.source_layer)?;
    let target_db_id = target.database_id(&request.target_layer)?;
    if source_db_id == target_db_id {
        return Err(Error::InvalidSyncCursor {
            reason: "source and target have the same database ID; run elastane db regenerate-id on the copied database"
                .into(),
        });
    }
    let key = SyncKey {
        source_db_id: source_db_id.clone(),
        source_layer: request.source_layer.clone(),
        target_db_id,
        target_layer: request.target_layer.clone(),
        rule_id: request.rule_id.clone(),
    };
    let filter = SyncProvenanceFilter {
        source_db_id,
        source_instance: source.instance_id().into(),
        source_layer: request.source_layer.clone(),
    };
    let (cursor, watermark) = target.cursor_state(&key)?;
    if !options.accept_fork {
        for saved in [cursor.as_ref().and_then(|c| c.checkpoint.as_ref()), watermark.as_ref()]
            .into_iter()
            .flatten()
            .filter(|p| p.entry_id != 0)
        {
            let actual = source.exact_entry(&request.source_layer, saved.entry_id)?;
            if actual.as_ref().map(checkpoint).as_ref() != Some(saved) {
                return Err(Error::InvalidSyncCursor {
                    reason: format!(
                        "source timeline fork at entry {}. If this database was not restored from backup, another copy is syncing: run `elastane db regenerate-id` on the copy, then run `{} --accept-fork` here. A restore needs only `--accept-fork`",
                        saved.entry_id, recovery_command
                    ),
                });
            }
        }
    }
    let full = request.mode == SyncMode::Full || cursor.is_none() || options.accept_fork;
    let latest_id = source.latest_layer_entry_id(&request.source_layer)?.unwrap_or(0);
    let head = if latest_id == 0 {
        None
    } else {
        Some(checkpoint(
            &source
                .exact_entry(&request.source_layer, latest_id)?
                .ok_or_else(|| Error::InvalidSyncCursor {
                    reason: format!("source is missing latest entry {latest_id}"),
                })?,
        ))
    };
    let mut saved = head;
    let mut plan = SyncPlan {
        candidates: Vec::new(),
        repairs: Vec::new(),
        restamps: Vec::new(),
        removals: Vec::new(),
        report: SyncReport {
            dry_run: options.dry_run,
            ..Default::default()
        },
    };
    if full {
        let stamped = target.stamped_ids(&request.target_layer, &filter)?;
        let source_ids = source.list_canonical_ids(&request.source_layer)?;
        let live: HashSet<_> = source_ids.iter().cloned().collect();
        let absent: Vec<_> = stamped.iter().filter(|id| !live.contains(*id)).cloned().collect();
        let mut absent_targets = Vec::new();
        let mut evidence_ids = Vec::new();
        for id in absent {
            if let Some(copy) = target.export_optional_subgraph(&request.target_layer, &id)? {
                let legacy = property_string(&copy, "_provenance_sync_source_db_id").is_none();
                if legacy || request.conflict == SyncConflictStrategy::NewestWins {
                    evidence_ids.push(id.clone());
                }
                absent_targets.push((id, copy, legacy));
            }
        }
        let evidence = if evidence_ids.is_empty() {
            Default::default()
        } else {
            source.retired_times(&request.source_layer, &evidence_ids)?
        };
        for (id, copy, legacy) in absent_targets {
            let source_time = evidence.get(&id).copied();
            let remove = (!legacy || source_time.is_some())
                && match request.conflict {
                    SyncConflictStrategy::SourceWins => true,
                    SyncConflictStrategy::TargetWins => false,
                    SyncConflictStrategy::NewestWins => source_time
                        .zip(target_write_time(&copy))
                        .is_some_and(|(source, target)| source > target),
                };
            if remove {
                plan.removals.push(id);
            } else {
                tracing::warn!(canonical_id = %id, "sync kept removal candidate: conflict strategy or insufficient deletion/write-time evidence");
                plan.report.kept_removals.push(id);
                plan.report.skipped += 1;
            }
        }
        let cap = stamped.len().div_ceil(10);
        plan.report.removal_cap = Some(cap);
        plan.report.exceeds_removal_cap = plan.removals.len() > cap;
        if plan.removals.len() > cap && !options.force && !options.dry_run {
            return Err(Error::InvalidSyncCursor {
                reason: format!(
                    "sync rule `{}` would remove {} of {} stamped copies (cap {cap}). Preview with `{} --dry-run`; apply with `{} --force`",
                    key.rule_id.as_deref().unwrap_or("one-shot"),
                    plan.removals.len(),
                    stamped.len(),
                    recovery_command,
                    recovery_command
                ),
            });
        }
        for id in source_ids {
            plan.report.scanned += 1;
            let subgraph = source.export_subgraph(&request.source_layer, &id)?;
            let old = target.export_optional_subgraph(&request.target_layer, &id)?;
            consider_import(&mut plan, subgraph, old.as_ref(), request.conflict, &filter);
        }
    } else {
        let cursor = cursor.as_ref().expect("incremental cursor exists");
        let after = cursor.checkpoint.as_ref().map_or(0, |p| p.entry_id);
        let entries = source.query_layer_after_entry_id(&request.source_layer, after)?;
        saved = entries.last().map(checkpoint).or_else(|| cursor.checkpoint.clone());
        for entry in collapse_entries(entries)? {
            plan.report.scanned += 1;
            if entry.entity_kind != EntityKind::Node {
                return Err(Error::InvalidSyncCursor {
                    reason: format!(
                        "unsupported edge changelog entry {}; {}",
                        entry.id,
                        full_sync_recovery_command(&recovery_command)
                    ),
                });
            }
            let old = target.export_optional_subgraph(&request.target_layer, &entry.entity_id)?;
            if entry.action == ChangeAction::Delete {
                let remove = match request.conflict {
                    SyncConflictStrategy::SourceWins => true,
                    SyncConflictStrategy::TargetWins => false,
                    SyncConflictStrategy::NewestWins => old
                        .as_ref()
                        .and_then(target_write_time)
                        .is_some_and(|time| entry_timestamp_ms(&entry) > time),
                };
                if remove && old.is_some() {
                    plan.removals.push(entry.entity_id);
                } else {
                    plan.report.skipped += 1;
                    plan.report.kept_removals.push(entry.entity_id);
                }
            } else {
                let subgraph = source
                    .export_subgraph(&request.source_layer, &entry.entity_id)
                    .map_err(|error| Error::InvalidSyncCursor {
                        reason: format!(
                            "source entry {} references missing active node `{}`: {error}; {}",
                            entry.id,
                            entry.entity_id,
                            full_sync_recovery_command(&recovery_command)
                        ),
                    })?;
                consider_import(&mut plan, subgraph, old.as_ref(), request.conflict, &filter);
            }
        }
    }
    plan.report.removed_ids = plan.removals.clone();
    if options.dry_run {
        plan.report.imported = plan.candidates.len();
        plan.report.overwritten = plan.candidates.iter().filter(|c| c.overwrite_target).count();
        plan.report.deleted = plan.removals.len();
        return Ok(plan.report);
    }
    let mut metadata = sync_import_metadata(
        source.instance_id(),
        request.source_layer.clone(),
        request.rule_id.clone(),
    );
    metadata.sync.as_mut().expect("sync metadata").source_db_id = Some(filter.source_db_id.clone());
    let actor = sync_actor(key.rule_id.as_deref());
    let write = SyncWrite {
        metadata: &metadata,
        filter: &filter,
        actor: &actor,
    };
    import_candidates(
        target,
        &request.target_layer,
        &write,
        plan.candidates,
        plan.repairs,
        &mut plan.report,
    )?;
    target.stamp_sources(&request.target_layer, &plan.restamps, &filter, &actor)?;
    plan.report.removed_ids.clear();
    for id in target.retire_many_for_sync(&request.target_layer, &plan.removals, &actor)? {
        plan.report.deleted += 1;
        tracing::info!(rule_id = key.rule_id.as_deref().unwrap_or("one-shot"), canonical_id = %id, "sync retired target copy");
        plan.report.removed_ids.push(id);
    }
    target.save_cursor_state(
        &DatabaseSyncCursor {
            key,
            checkpoint: saved,
            updated_at_ms: now_millis(),
        },
        options.accept_fork,
    )?;
    Ok(plan.report)
}

/// Reads the persisted sync cursor for a source/target pair.
pub fn lookup_sync_cursor(
    source: &SyncEndpoint,
    source_layer: &LayerId,
    target: &SyncEndpoint,
    target_layer: &LayerId,
) -> Result<Option<SyncCursor>> {
    lookup_rule_sync_cursor(source, source_layer, target, target_layer, None)
}

/// Reads one rule's cursor without sharing it with the one-shot stream.
pub fn lookup_rule_sync_cursor(
    source: &SyncEndpoint,
    source_layer: &LayerId,
    target: &SyncEndpoint,
    target_layer: &LayerId,
    rule: Option<&str>,
) -> Result<Option<SyncCursor>> {
    let mut source = open_sync_peer(source)?;
    let mut target = open_sync_peer(target)?;
    let key = SyncKey {
        source_db_id: source.database_id(source_layer)?,
        source_layer: source_layer.clone(),
        target_db_id: target.database_id(target_layer)?,
        target_layer: target_layer.clone(),
        rule_id: rule.map(str::to_owned),
    };
    let (cursor, _) = target.cursor_state(&key)?;
    Ok(cursor.map(|cursor| SyncCursor {
        source_db_dir: source.instance_id().into(),
        source_layer: source_layer.clone(),
        target_db_dir: target.instance_id().into(),
        target_layer: target_layer.clone(),
        last_entry_id: cursor.checkpoint.as_ref().map_or(0, |p| p.entry_id),
        last_timestamp_ms: cursor.checkpoint.as_ref().map_or(0, |p| p.timestamp_ms),
        updated_at_ms: cursor.updated_at_ms,
    }))
}

/// Performs a one-shot sync from one local database layer to another.
pub fn sync_local_layers(options: &SyncOptions) -> Result<SyncReport> {
    sync_local_layers_with_options(options, SyncRunOptions::default())
}

/// Runs a local sync with preview and recovery controls.
pub fn sync_local_layers_with_options(options: &SyncOptions, run: SyncRunOptions) -> Result<SyncReport> {
    let source_db_dir = canonicalize_db_dir(&options.source_db_dir)?;
    let target_db_dir = canonicalize_db_dir(&options.target_db_dir)?;
    validate_distinct_instances(
        &source_db_dir.display().to_string(),
        &target_db_dir.display().to_string(),
    )?;

    sync_layers_with_options(
        &SyncRequest {
            source: SyncEndpoint::Local { db_dir: source_db_dir },
            source_layer: options.source_layer.clone(),
            target: SyncEndpoint::Local { db_dir: target_db_dir },
            target_layer: options.target_layer.clone(),
            rule_id: options.rule_id.clone(),
            conflict: options.conflict,
            mode: options.mode,
        },
        run,
    )
}

fn open_sync_peer(endpoint: &SyncEndpoint) -> Result<Box<dyn SyncPeer>> {
    match endpoint {
        SyncEndpoint::Local { db_dir } => Ok(Box::new(LocalSyncPeer::open(db_dir)?)),
        SyncEndpoint::Remote { base_url, bearer_token } => {
            Ok(Box::new(RemoteSyncPeer::new(base_url, bearer_token.clone())?))
        }
    }
}

/// What every write of one sync run shares: the import metadata, the source filter and the actor.
struct SyncWrite<'a> {
    metadata: &'a ImportMetadata,
    filter: &'a SyncProvenanceFilter,
    actor: &'a str,
}

fn import_candidates(
    target: &mut dyn SyncPeer,
    target_layer: &LayerId,
    write: &SyncWrite<'_>,
    candidates: Vec<SyncCandidate>,
    repairs: Vec<Subgraph>,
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

    let node_only: Vec<Subgraph> = candidates
        .iter()
        .map(|candidate| {
            let mut node = candidate.subgraph.clone();
            node.edges.clear();
            node
        })
        .collect();
    let imports: Vec<NodeImport<'_>> = candidates
        .iter()
        .zip(&node_only)
        .map(|(candidate, subgraph)| NodeImport {
            subgraph,
            overwrite: candidate.overwrite_target,
        })
        .collect();
    match target.import_nodes(target_layer, &imports, write.metadata, write.actor)? {
        Some(discarded) => report.discarded_commit_sources += discarded,
        None => report.discarded_commit_sources_unreported = true,
    }
    report.overwritten += candidates.iter().filter(|c| c.overwrite_target).count();
    report.imported += candidates.len();

    let mut completions = Vec::new();
    for subgraph in candidates
        .iter()
        .map(|candidate| &candidate.subgraph)
        .chain(repairs.iter())
    {
        let copy = target.export_subgraph(target_layer, &subgraph.canonical_id)?;
        let mut edges = Vec::new();
        for edge in &subgraph.edges {
            if target
                .export_optional_subgraph(target_layer, &edge.target_canonical_id)?
                .is_some()
            {
                edges.push(edge.clone());
                report.edges_imported += 1;
            } else {
                report
                    .dropped_edges
                    .push((edge.target_canonical_id.clone(), edge.edge_type.clone()));
            }
        }
        completions.push((
            subgraph.canonical_id.clone(),
            elastane_core::SyncEdgeCompletion {
                inserted_at: match copy.properties.get("inserted_at") {
                    Some(Value::Int64(at)) => Some(*at),
                    _ => None,
                },
                edges,
            },
        ));
    }
    target.complete_edges(target_layer, write.filter, &completions, write.actor)?;

    Ok(())
}

fn sync_import_metadata(source_instance: &str, source_layer: LayerId, rule_id: Option<String>) -> ImportMetadata {
    ImportMetadata {
        provenance: None,
        sync: Some(SyncMetadata {
            source_db_id: None,
            source_instance: source_instance.to_owned(),
            source_layer,
            rule_id,
            imported_at: now_millis(),
        }),
    }
}

fn full_sync_command(request: &SyncRequest) -> String {
    fn quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    if let Some(rule_id) = &request.rule_id {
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
    }
}

fn full_sync_recovery_command(command: &str) -> String {
    format!("preview a full sync with `{command} --dry-run`, then rerun with --force if needed")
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
                operator: None,
                audit_only: false,
                outbox_key: None,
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
        fn database_id(&mut self, _: &LayerId) -> Result<String> {
            Ok(self.instance.clone())
        }
        fn stamped_ids(&mut self, _: &LayerId, _: &SyncProvenanceFilter) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn retired_times(&mut self, _: &LayerId, _: &[String]) -> Result<std::collections::BTreeMap<String, i64>> {
            Ok(Default::default())
        }
        fn stamp_sources(&mut self, _: &LayerId, _: &[String], _: &SyncProvenanceFilter, _: &str) -> Result<()> {
            Ok(())
        }
        fn exact_entry(&mut self, _: &LayerId, id: u64) -> Result<Option<ChangelogEntry>> {
            Ok(self.entries.iter().find(|e| e.id == id).cloned())
        }
        fn cursor_state(&mut self, key: &SyncKey) -> Result<(Option<DatabaseSyncCursor>, Option<SyncCheckpoint>)> {
            Ok((
                self.cursor.as_ref().map(|c| DatabaseSyncCursor {
                    key: key.clone(),
                    checkpoint: Some(checkpoint(&Self::entry(c.last_entry_id))),
                    updated_at_ms: c.updated_at_ms,
                }),
                None,
            ))
        }
        fn save_cursor_state(&mut self, c: &DatabaseSyncCursor, _: bool) -> Result<()> {
            self.cursor = Some(SyncCursor {
                source_db_dir: c.key.source_db_id.clone(),
                source_layer: c.key.source_layer.clone(),
                target_db_dir: c.key.target_db_id.clone(),
                target_layer: c.key.target_layer.clone(),
                last_entry_id: c.checkpoint.as_ref().map_or(0, |p| p.entry_id),
                last_timestamp_ms: c.checkpoint.as_ref().map_or(0, |p| p.timestamp_ms),
                updated_at_ms: c.updated_at_ms,
            });
            Ok(())
        }
        fn retire_many_for_sync(&mut self, _: &LayerId, _: &[String], _: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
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
        fn import_nodes(
            &mut self,
            _: &LayerId,
            _: &[NodeImport<'_>],
            _: &ImportMetadata,
            _: &str,
        ) -> Result<Option<usize>> {
            Ok(Some(0))
        }
        fn complete_edges(
            &mut self,
            _: &LayerId,
            _: &SyncProvenanceFilter,
            _: &[(String, elastane_core::SyncEdgeCompletion)],
            _: &str,
        ) -> Result<()> {
            Ok(())
        }
    }

    /// Catches a local peer that commits a whole import in one transaction, or one node per transaction. Each
    /// transaction stamps its entries with its own write time, so five nodes in chunks of two show three write times.
    /// It cannot show the fixed chunk size a real run uses.
    #[test]
    fn a_local_peer_commits_its_imports_in_chunks_of_the_given_size() {
        let (_dir, peer, layer, _ids) = peer_holding_five_imported_nodes();

        let timeline = peer.manager.existing_timeline().unwrap().unwrap();
        let entries = timeline.query_layer(&layer, UNIX_EPOCH).unwrap();
        assert_eq!(entries.len(), 5);
        assert!(
            entries
                .iter()
                .all(|entry| entry.audit_only && entry.actor == "sync:rule")
        );
        let write_times: std::collections::BTreeSet<_> = entries.iter().map(|entry| entry.timestamp).collect();
        assert_eq!(write_times.len(), 3, "chunks of 2, 2 and 1");
    }

    /// Catches a removal pass that commits one delete per transaction, or all of them in one. Five copies retired in
    /// chunks of two commit in three transactions, and each stamps its fed deletes with its own write time. The fed form
    /// and the `sync:` actor stay.
    #[test]
    fn a_local_peer_commits_its_removal_pass_in_chunks_of_the_given_size() {
        let (_dir, mut peer, layer, ids) = peer_holding_five_imported_nodes();

        let retired = peer.retire_many_for_sync(&layer, &ids, "sync:rule").unwrap();

        assert_eq!(retired, ids);
        let timeline = peer.manager.existing_timeline().unwrap().unwrap();
        let deletes: Vec<_> = timeline
            .query_layer(&layer, UNIX_EPOCH)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action == ChangeAction::Delete)
            .collect();
        assert_eq!(deletes.len(), 5);
        assert!(
            deletes
                .iter()
                .all(|entry| !entry.audit_only && entry.actor == "sync:rule")
        );
        let write_times: std::collections::BTreeSet<_> = deletes.iter().map(|entry| entry.timestamp).collect();
        assert_eq!(write_times.len(), 3, "chunks of 2, 2 and 1");
    }

    fn peer_holding_five_imported_nodes() -> (tempfile::TempDir, LocalSyncPeer, LayerId, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let user = elastane_core::TierName::new("user").unwrap();
        let layer = LayerId::new("shared").unwrap();
        {
            let hierarchy = elastane_core::TierHierarchy::new(vec![user.clone()]).unwrap();
            let mut manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
            manager
                .create_layer(&layer, "shared", &user, None, &std::collections::BTreeMap::new())
                .unwrap();
        }
        let mut peer = LocalSyncPeer::open(dir.path()).unwrap();
        peer.chunk_size = 2;
        let subgraphs: Vec<Subgraph> = (0..5)
            .map(|n| Subgraph {
                canonical_id: format!("n-{n}"),
                label: "Concept".into(),
                properties: HashMap::new(),
                edges: Vec::new(),
            })
            .collect();
        let imports: Vec<NodeImport<'_>> = subgraphs
            .iter()
            .map(|subgraph| NodeImport {
                subgraph,
                overwrite: false,
            })
            .collect();
        let mut metadata = sync_import_metadata("source", LayerId::new("alice").unwrap(), Some("rule".into()));
        metadata.sync.as_mut().unwrap().source_db_id = Some("source-db".into());

        peer.import_nodes(&layer, &imports, &metadata, "sync:rule").unwrap();

        let ids = subgraphs.iter().map(|subgraph| subgraph.canonical_id.clone()).collect();
        (dir, peer, layer, ids)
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
        let report = run_sync(&mut source, &mut target, &request, SyncRunOptions::default()).unwrap();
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
        run_sync(&mut source, &mut target, &request, SyncRunOptions::default()).unwrap();
        assert_eq!(source.entries.last().unwrap().id, 2);
        let cursor = target.cursor.unwrap();
        assert_eq!(cursor.last_entry_id, 1);
        assert_eq!(cursor.last_timestamp_ms, 100);
    }

    /// Serves `replies` to consecutive POSTs on a loopback port and returns its base URL. The server stands in for an
    /// external peer, whose reply shape is the contract under test.
    fn serve_replies(replies: Vec<&'static str>) -> String {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                let body_start = loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert!(read > 0, "the client closed before it finished its request headers");
                    received.extend_from_slice(&buffer[..read]);
                    if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&received[..body_start]).to_lowercase();
                let length: usize = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                while received.len() < body_start + length {
                    let read = stream.read(&mut buffer).unwrap();
                    assert!(read > 0, "the client closed before it finished its request body");
                    received.extend_from_slice(&buffer[..read]);
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        base
    }

    fn one_import(subgraph: &Subgraph) -> Vec<NodeImport<'_>> {
        vec![NodeImport {
            subgraph,
            overwrite: false,
        }]
    }

    /// Catches a remote target whose count is lost or invented. A reply with the count adds it up. A reply from a server
    /// that predates the count makes the total unknown, never zero.
    #[test]
    fn a_remote_target_reports_the_count_it_was_sent_and_none_when_the_server_predates_it() {
        let subgraph = Subgraph {
            canonical_id: "n-1".into(),
            label: "Concept".into(),
            properties: HashMap::new(),
            edges: Vec::new(),
        };
        let layer = LayerId::new("shared").unwrap();
        let metadata = sync_import_metadata("source", LayerId::new("alice").unwrap(), Some("rule".into()));

        let base = serve_replies(vec![r#"{"ok":true,"discarded_commit_sources":2}"#]);
        let mut peer = RemoteSyncPeer::new(&base, None).unwrap();
        let counted = peer
            .import_nodes(&layer, &one_import(&subgraph), &metadata, "sync:rule")
            .unwrap();
        assert_eq!(counted, Some(2));

        let base = serve_replies(vec![r#"{"ok":true}"#]);
        let mut peer = RemoteSyncPeer::new(&base, None).unwrap();
        let old = peer
            .import_nodes(&layer, &one_import(&subgraph), &metadata, "sync:rule")
            .unwrap();
        assert_eq!(old, None);
    }
}
