//! The source listing of an ingest run: the run-start request, the paged run-completion request, and the client side
//! that sends them.
//!
//! A run that lists its whole source tells the target layer what it saw. The run starts by stamping a pending-run
//! record, so the server's clock marks the start before the client walks its source. After the run's last batch, or
//! with no batch at all, it sends the listing in pages. The last page carries the completion marker, and the server
//! stamps the run then.
//!
//! The server and a local run both go through [`start`] and [`accept_page`], so neither disagrees about what a record
//! means. Authorizing the write to the layer is the caller's job, as for a tip or a skip entry.

use std::path::Path;

use elastane_core::{
    CompletionInputs, GitInputs, GitLineage, HistoryAnswer, HistoryQuery, LayerId, LayerRegistry, ListingEntryRow,
    ListingHead, is_full_commit_sha,
};
use elastane_engine::EnsuredLayer;
use elastane_protocol::{
    AdminFullScopeDto, AdminGcListingsDropResponse, AdminGcListingsListResponse, AdminListingDto, GitLineageDto,
    ListingCompleteRequest, ListingCompleteResponse, ListingCompletion, ListingEntry, ListingGitFacts,
    ListingHistoryDto, ListingHistoryQuery, ListingRunStartRequest, ListingRunStartResponse, ListingSourceKind,
    RenameCandidateDto, RetainedListingDto,
};

use crate::ingest_route::{RemoteRoute, RunKind};
use crate::memory_ingest::IngestError;
use crate::transport::{self, Transport, post_json};
use crate::{CliError, CliResult, ingest_docs};

/// Most entries one listing page may hold.
pub(crate) const MAX_PAGE_ENTRIES: usize = 2000;
/// Most bytes the entries of one listing page may take once serialized as JSON. A client splits by this as well as by
/// count, since a path may be 2048 bytes.
pub(crate) const MAX_PAGE_BYTES: usize = 512 * 1024;
/// Most pages one listing may have. The entry cap bounds what they hold: a page of the longest paths takes about 250
/// entries, so a full listing needs under 1000 pages. The registry refuses a page that would take a pending run past
/// the entry cap, so these two never allow more than one listing's worth.
pub(crate) const MAX_PAGES: u32 = 2000;
/// Longest entry path, in bytes. A doc ID caps the whole ID at 2048.
const MAX_PATH_BYTES: usize = 2048;
/// Longest source, scope, revision or base URL, in bytes.
const MAX_FIELD_BYTES: usize = 2048;
// Most entries one listing may hold, which the registry also enforces as the pages are stored.
pub(crate) use elastane_core::MAX_LISTING_ENTRIES;
/// Most retained revisions a git listing may report as ancestors.
const MAX_GIT_REVISIONS: usize = 1024;
/// Most scopes a git listing may close out.
const MAX_CLOSEOUTS: usize = 256;
// A page at both caps must fit the body limit, with room for the request's other fields.
const _: () = assert!(MAX_PAGE_BYTES + 256 * 1024 <= crate::ingest_state::JSON_BODY_LIMIT);

fn invalid(reason: impl Into<String>) -> IngestError {
    IngestError::Invalid(reason.into())
}

/// Refuses a run UUID that is not one.
pub(crate) fn check_run_uuid(run_uuid: &str) -> Result<(), IngestError> {
    uuid::Uuid::parse_str(run_uuid)
        .map(|_| ())
        .map_err(|e| invalid(format!("run_uuid is not a valid UUID: {e}")))
}

/// What a run-start answers: the time, and the history the run asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Started {
    pub started_at_ms: i64,
    pub history: Option<HistoryAnswer>,
}

/// Stamps the start of a run in a layer. The server's clock decides the time. A git run also asks for the history that
/// bears on its listing.
pub(crate) fn start(
    registry: &LayerRegistry,
    layer_id: &LayerId,
    run_uuid: &str,
    principal: &str,
    now_ms: i64,
    query: Option<&ListingHistoryQuery>,
) -> Result<Started, IngestError> {
    check_run_uuid(run_uuid)?;
    if let Some(query) = query {
        check_history_query(query)?;
    }
    let started = registry.start_pending_run(layer_id, run_uuid, principal, now_ms)?;
    let history = match query {
        Some(query) => Some(registry.listing_history(
            layer_id,
            &HistoryQuery {
                source: query.source.clone(),
                scope: query.scope.clone(),
                lineage: lineage_of(&query.lineage),
            },
        )?),
        None => None,
    };
    Ok(Started {
        started_at_ms: started.started_at_ms,
        history,
    })
}

/// The operator's view of one stored listing.
pub(crate) fn admin_listing_dto(head: &ListingHead) -> AdminListingDto {
    let state = head.state();
    AdminListingDto {
        run_uuid: head.run_uuid.clone(),
        source: head.source.clone(),
        scope: head.scope.clone(),
        revision: head.revision.clone(),
        base_url: head.base_url.clone(),
        lineage: state.lineage.as_ref().map(lineage_dto),
        protecting: state.protecting,
        pinned: state.protecting && state.is_default,
        entries: head.entries,
        completed_at_ms: head.completed_at_ms,
        judgment_skipped: state.judgment_skipped,
    }
}

/// Lists the listings of a layer and the scopes whose protecting set is full. The listing behind `db gc listings list`
/// and the admin endpoint.
pub(crate) fn admin_list(
    registry: &LayerRegistry,
    layer_id: &LayerId,
) -> Result<AdminGcListingsListResponse, IngestError> {
    let listings = registry
        .list_listing_heads(layer_id)?
        .iter()
        .map(admin_listing_dto)
        .collect();
    let full_scopes = registry
        .full_listing_scopes(layer_id)?
        .into_iter()
        .map(|full| AdminFullScopeDto {
            source: full.source,
            scope: full.scope,
        })
        .collect();
    Ok(AdminGcListingsListResponse {
        layer_id: layer_id.clone(),
        listings,
        full_scopes,
    })
}

/// Drops one listing of a layer. The listing behind `db gc listings drop` and the admin endpoint.
///
/// It is a bounded single-record write: one head and its pages. The listing's absence records stay, since they say
/// what an earlier run saw, and a protecting entry that lists a path still shields it.
pub(crate) fn admin_drop(
    registry: &LayerRegistry,
    layer_id: &LayerId,
    run_uuid: &str,
) -> Result<AdminGcListingsDropResponse, IngestError> {
    let dropped = registry.drop_listing(layer_id, run_uuid)?;
    Ok(AdminGcListingsDropResponse {
        layer_id: layer_id.clone(),
        dropped: dropped.as_ref().map(admin_listing_dto),
    })
}

fn lineage_of(dto: &GitLineageDto) -> GitLineage {
    GitLineage {
        remote: dto.remote.clone(),
        branch: dto.branch.clone(),
    }
}

fn lineage_dto(lineage: &GitLineage) -> GitLineageDto {
    GitLineageDto {
        remote: lineage.remote.clone(),
        branch: lineage.branch.clone(),
    }
}

/// The wire form of a history answer.
pub(crate) fn history_dto(answer: HistoryAnswer) -> ListingHistoryDto {
    ListingHistoryDto {
        retained: answer
            .retained
            .into_iter()
            .map(|listing| RetainedListingDto {
                scope: listing.scope,
                revision: listing.revision,
                lineage: listing.lineage.as_ref().map(lineage_dto),
            })
            .collect(),
        rename_candidates: answer
            .rename_candidates
            .into_iter()
            .map(|candidate| RenameCandidateDto {
                source: candidate.source,
                revision: candidate.revision,
            })
            .collect(),
    }
}

fn check_scope(scope: &str) -> Result<(), IngestError> {
    if scope.len() > MAX_FIELD_BYTES || scope.starts_with('/') || scope.ends_with('/') {
        return Err(invalid(format!(
            "listing scope `{scope}` must have no leading or trailing slash, and be under {MAX_FIELD_BYTES} bytes"
        )));
    }
    Ok(())
}

fn check_lineage(lineage: &GitLineageDto) -> Result<(), IngestError> {
    if lineage.branch.is_empty() || lineage.branch.len() > MAX_FIELD_BYTES || lineage.remote.len() > MAX_FIELD_BYTES {
        return Err(invalid(format!(
            "a lineage names a branch, and its branch and remote are under {MAX_FIELD_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Refuses a history query that names a source or a lineage that cannot be one.
fn check_history_query(query: &ListingHistoryQuery) -> Result<(), IngestError> {
    if !query.source.starts_with("@repo/") || query.source.contains(':') || query.source.len() > MAX_FIELD_BYTES {
        return Err(invalid(format!("`{}` is not a git source", query.source)));
    }
    check_scope(&query.scope)?;
    check_lineage(&query.lineage)
}

/// Refuses a completion that names a source in the legacy form, or one that is malformed.
///
/// A legacy doc source is a directory basename, which two unrelated directories can share. A listing of one could flag
/// another's pages, so no listing is recorded for it.
fn check_completion(completion: &ListingCompletion) -> Result<(), IngestError> {
    let too_long = [
        Some(completion.source.as_str()),
        Some(completion.scope.as_str()),
        completion.revision.as_deref(),
        completion.base_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|field| field.len() > MAX_FIELD_BYTES);
    if too_long {
        return Err(invalid(format!(
            "a listing's source, scope, revision or base URL is over {MAX_FIELD_BYTES} bytes"
        )));
    }
    if completion.total_pages == 0 || completion.total_pages > MAX_PAGES {
        return Err(invalid(format!(
            "a listing has 1 to {MAX_PAGES} pages, and this one names {}",
            completion.total_pages
        )));
    }
    match completion.kind {
        ListingSourceKind::Doc => {
            if !elastane_core::is_scoped_first_segment(&completion.source) || completion.source.contains(':') {
                return Err(invalid(format!(
                    "`{}` is a source in the legacy form, which records no listing. Name the repo with `--repo-name`, \
                     or the corpus in `.elastane.toml`",
                    completion.source
                )));
            }
            if completion.base_url.is_some() {
                return Err(invalid("a doc listing names no base URL"));
            }
        }
        ListingSourceKind::Connector => {
            let named = completion
                .source
                .split_once(':')
                .is_some_and(|(system, _)| !system.is_empty() && !system.starts_with('@'));
            if !named {
                return Err(invalid(format!(
                    "`{}` is not a connector source. Expected `{{source_system}}:{{source_collection}}`",
                    completion.source
                )));
            }
            if completion.revision.is_some() {
                return Err(invalid("a connector listing names no revision"));
            }
        }
    }
    if completion.scope.starts_with('/') || completion.scope.ends_with('/') {
        return Err(invalid(format!(
            "listing scope `{}` must have no leading or trailing slash",
            completion.scope
        )));
    }
    // A revision reaches a client's `git` argv as a retained revision of a later run, so it must be a commit SHA.
    if let Some(revision) = &completion.revision
        && !is_full_commit_sha(revision)
    {
        return Err(invalid(
            "a listing's revision must be a full commit SHA in lowercase hex",
        ));
    }
    if completion.total_entries > MAX_LISTING_ENTRIES {
        return Err(invalid(format!(
            "a listing has at most {MAX_LISTING_ENTRIES} entries, and this one names {}",
            completion.total_entries
        )));
    }
    if let Some(git) = &completion.git {
        if completion.kind != ListingSourceKind::Doc || !completion.source.starts_with("@repo/") {
            return Err(invalid("only a listing of a git repo carries git facts"));
        }
        if completion.revision.is_none() {
            return Err(invalid("a git listing names the revision it was taken at"));
        }
        check_lineage(&git.lineage)?;
        if git.ancestors.len() > MAX_GIT_REVISIONS || !git.ancestors.iter().all(|r| is_full_commit_sha(r)) {
            return Err(invalid(format!(
                "a git listing reports at most {MAX_GIT_REVISIONS} ancestors, each a full commit SHA"
            )));
        }
        if git.closeouts.len() > MAX_CLOSEOUTS {
            return Err(invalid(format!(
                "a git listing closes out at most {MAX_CLOSEOUTS} scopes"
            )));
        }
        for scope in &git.closeouts {
            check_scope(scope)?;
        }
    }
    Ok(())
}

/// Whether a completion is of a git repo, which the server can place only with the run's lineage.
fn is_repo_listing(completion: &ListingCompletion) -> bool {
    completion.kind == ListingSourceKind::Doc && completion.source.starts_with("@repo/")
}

fn completion_inputs(completion: &ListingCompletion, default_branch: Option<&str>) -> CompletionInputs {
    CompletionInputs {
        git: completion.git.as_ref().map(|git| GitInputs {
            lineage: lineage_of(&git.lineage),
            ancestors: git.ancestors.clone(),
            closeouts: git.closeouts.clone(),
        }),
        default_branch: default_branch.map(str::to_string),
    }
}

/// Refuses a listing page over the caps, before anything is stored.
pub(crate) fn check_page(entries: &[ListingEntry], completion: Option<&ListingCompletion>) -> Result<(), IngestError> {
    if entries.len() > MAX_PAGE_ENTRIES {
        return Err(invalid(format!(
            "{} entries exceed the limit of {MAX_PAGE_ENTRIES} per listing page",
            entries.len()
        )));
    }
    if entries
        .iter()
        .any(|entry| entry.path.is_empty() || entry.path.len() > MAX_PATH_BYTES)
    {
        return Err(invalid(format!(
            "a listing entry is empty or over {MAX_PATH_BYTES} bytes"
        )));
    }
    let bytes = crate::ingest_state::json_len(&entries);
    if bytes > MAX_PAGE_BYTES {
        return Err(invalid(format!(
            "a listing page takes {bytes} bytes, over the limit of {MAX_PAGE_BYTES}"
        )));
    }
    if let Some(completion) = completion {
        check_completion(completion)?;
    }
    Ok(())
}

/// Records one page of a run's listing. Returns whether the run is now stamped complete.
///
/// A page of a run that already completed changes nothing, so a client that lost the answer can send it again. The
/// page's principal must be the one that started the run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn accept_page(
    registry: &LayerRegistry,
    layer_id: &LayerId,
    principal: &str,
    run_uuid: &str,
    page: u32,
    entries: &[ListingEntry],
    completion: Option<&ListingCompletion>,
    default_branch: Option<&str>,
    now_ms: i64,
) -> Result<bool, IngestError> {
    check_run_uuid(run_uuid)?;
    check_page(entries, completion)?;
    if page >= MAX_PAGES {
        return Err(invalid(format!(
            "listing page {page} is over the limit of {MAX_PAGES} pages"
        )));
    }
    if let Some(completion) = completion
        && page + 1 != completion.total_pages
    {
        return Err(invalid(format!(
            "the page that completes a listing of {} pages must be page {}, and this is page {page}",
            completion.total_pages,
            completion.total_pages - 1
        )));
    }

    if let Some(existing) = registry.listing_head(layer_id, run_uuid)? {
        if existing.principal != principal {
            return Err(invalid(format!("run `{run_uuid}` was started by another principal")));
        }
        if let Some(completion) = completion
            && (existing.source != completion.source
                || existing.scope != completion.scope
                || existing.pages != completion.total_pages
                || existing.entries != completion.total_entries)
        {
            return Err(invalid(format!(
                "run `{run_uuid}` already completed a listing that differs from this one"
            )));
        }
        // A retry of a page or of the stamp. The listing is whole already.
        return Ok(true);
    }

    // A git listing with no lineage comes from a client that predates listing history. The server cannot place it in
    // the protecting set, and a listing held with no lineage would protect forever. It is dropped, and the run is
    // stamped complete so the client finishes. The cost is a missed deletion, never a retire.
    if let Some(completion) = completion
        && is_repo_listing(completion)
        && completion.git.is_none()
    {
        registry.discard_pending_listing(layer_id, run_uuid, principal)?;
        return Ok(true);
    }

    let rows: Vec<ListingEntryRow> = entries
        .iter()
        .map(|entry| ListingEntryRow {
            path: entry.path.clone(),
            tracked: entry.tracked,
        })
        .collect();
    registry.store_listing_page(layer_id, run_uuid, principal, page, &rows)?;

    let Some(completion) = completion else {
        return Ok(false);
    };
    let head = ListingHead {
        run_uuid: run_uuid.to_string(),
        principal: principal.to_string(),
        kind: match completion.kind {
            ListingSourceKind::Doc => "doc",
            ListingSourceKind::Connector => "connector",
        }
        .to_string(),
        source: completion.source.clone(),
        scope: completion.scope.clone(),
        revision: completion.revision.clone(),
        base_url: completion.base_url.clone(),
        pages: completion.total_pages,
        entries: completion.total_entries,
        started_at_ms: 0,
        completed_at_ms: 0,
        extra: serde_json::Map::new(),
    };
    registry.complete_listing_with(layer_id, head, now_ms, &completion_inputs(completion, default_branch))?;
    Ok(true)
}

/// What a run lists: its source, the directory it walked, and what it saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListingPayload {
    pub kind: ListingSourceKind,
    pub source: String,
    /// The source-relative directory the run walked, with `/` separators and no trailing slash. Empty for the source's
    /// root and for a connector.
    pub scope: String,
    pub revision: Option<String>,
    pub base_url: Option<String>,
    pub entries: Vec<ListingEntry>,
    /// What a git run reports with its listing: its lineage and the history it tested locally.
    pub git: Option<ListingGitFacts>,
    /// The run's default branch. A local run hands it to the registry. A remote run's server reads it from the routing
    /// input instead.
    pub default_branch: Option<String>,
}

/// One page of a payload, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PagePlan {
    pub page: u32,
    pub entries: Vec<ListingEntry>,
    pub completion: Option<ListingCompletion>,
}

impl ListingPayload {
    /// Splits the entries into pages within the per-page count and size, with the completion on the last.
    ///
    /// An empty listing is one empty page. Entries are sorted and deduplicated first, so a retry sends the same pages.
    pub(crate) fn pages(&self) -> Result<Vec<PagePlan>, IngestError> {
        let mut entries = self.entries.clone();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries.dedup_by(|later, earlier| {
            if later.path != earlier.path {
                return false;
            }
            // An entry listed twice is tracked if either says so.
            earlier.tracked = match (earlier.tracked, later.tracked) {
                (Some(a), Some(b)) => Some(a || b),
                (a, b) => a.or(b),
            };
            true
        });
        let total_entries = entries.len() as u64;

        let mut chunks: Vec<Vec<ListingEntry>> = Vec::new();
        let mut current: Vec<ListingEntry> = Vec::new();
        let mut bytes = 2usize;
        for entry in entries {
            let size = crate::ingest_state::json_len(&entry) + 1;
            if !current.is_empty() && (current.len() >= MAX_PAGE_ENTRIES || bytes + size > MAX_PAGE_BYTES) {
                chunks.push(std::mem::take(&mut current));
                bytes = 2;
            }
            bytes += size;
            current.push(entry);
        }
        chunks.push(current);
        let total_pages = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        if total_pages > MAX_PAGES {
            return Err(invalid(format!(
                "the listing takes {total_pages} pages, over the limit of {MAX_PAGES}"
            )));
        }
        let completion = ListingCompletion {
            kind: self.kind,
            source: self.source.clone(),
            scope: self.scope.clone(),
            total_pages,
            total_entries,
            revision: self.revision.clone(),
            base_url: self.base_url.clone(),
            git: self.git.clone(),
        };
        let last = chunks.len() - 1;
        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(index, entries)| PagePlan {
                page: index as u32,
                entries,
                completion: (index == last).then(|| completion.clone()),
            })
            .collect())
    }
}

// ---------------------------------------------------------------------------
// The client side
// ---------------------------------------------------------------------------

/// Stamps the start of a remote run. It runs after the pre-flight advertises support and before the run walks its
/// source. A git run names its listing in `history` and gets back the history that bears on it.
pub(crate) async fn start_remote(
    kind: RunKind,
    transport: &Transport,
    session_id: Option<&str>,
    route: &RemoteRoute,
    run_uuid: &str,
    history: Option<ListingHistoryQuery>,
) -> CliResult<Option<ListingHistoryDto>> {
    let routing = route
        .routing
        .clone()
        .ok_or_else(|| kind.error("a listing needs the run's routing input"))?;
    let request = ListingRunStartRequest {
        run_uuid: run_uuid.to_string(),
        routing,
        history,
    };
    let bytes = post_json(transport, "/ingest/run-start", &request, session_id)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: ListingRunStartResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
        reason: format!("failed to parse /ingest/run-start response: {e}"),
    })?;
    Ok(response.history)
}

/// Sends a remote run's listing page by page. The last page stamps the run complete.
pub(crate) async fn complete_remote(
    kind: RunKind,
    transport: &Transport,
    session_id: Option<&str>,
    route: &RemoteRoute,
    run_uuid: &str,
    payload: &ListingPayload,
) -> CliResult<()> {
    let routing = route
        .routing
        .clone()
        .ok_or_else(|| kind.error("a listing needs the run's routing input"))?;
    let plans = payload.pages().map_err(|e| kind.error(e.to_string()))?;
    let mut complete = false;
    for plan in plans {
        let request = ListingCompleteRequest {
            run_uuid: run_uuid.to_string(),
            routing: routing.clone(),
            page: plan.page,
            entries: plan.entries,
            completion: plan.completion,
        };
        let bytes = post_json(transport, "/ingest/run-complete", &request, session_id)
            .await
            .map_err(|reason| CliError::Server { reason })?;
        let response: ListingCompleteResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse /ingest/run-complete response: {e}"),
        })?;
        complete = response.complete;
    }
    if !complete {
        return Err(kind.error("the server did not stamp the run complete after the last listing page"));
    }
    Ok(())
}

/// The principal a local run acts as: the operating-system user, as a local run's provenance records.
fn local_principal() -> String {
    elastane_core::auth::resolve_operator_identity(None).identity
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

/// Stamps the start of a local run in the layer the run writes. The principal's own layer is created if it is missing,
/// as the run's first write would.
pub(crate) fn start_local(
    kind: RunKind,
    db_dir: &Path,
    routed_layer: Option<&LayerId>,
    run_uuid: &str,
    json: bool,
    history: Option<ListingHistoryQuery>,
) -> CliResult<Option<ListingHistoryDto>> {
    let mut manager = transport::open_existing(db_dir)?;
    let layer_id = match routed_layer {
        Some(layer_id) => layer_id.clone(),
        None => {
            let ensured = ingest_docs::ensure_target_layer(&mut manager, true)?;
            if let EnsuredLayer::Created { layer_id, tier, .. } = &ensured
                && !json
            {
                println!(
                    "Created writable layer `{}` in tier `{}`.",
                    layer_id.as_str(),
                    tier.as_str()
                );
            }
            ensured.layer_id().clone()
        }
    };
    let registry = manager
        .registry()
        .ok_or_else(|| kind.error("registry unavailable after opening database"))?;
    let started = start(
        registry,
        &layer_id,
        run_uuid,
        &local_principal(),
        now_ms(),
        history.as_ref(),
    )
    .map_err(|e| kind.error(e.to_string()))?;
    Ok(started.history.map(history_dto))
}

/// Records a local run's listing in a layer's registration, in the same pages a server would take.
pub(crate) fn complete_in_registry(
    kind: RunKind,
    registry: &LayerRegistry,
    layer_id: &LayerId,
    run_uuid: &str,
    payload: &ListingPayload,
) -> CliResult<()> {
    let principal = local_principal();
    let mut complete = false;
    for plan in payload.pages().map_err(|e| kind.error(e.to_string()))? {
        complete = accept_page(
            registry,
            layer_id,
            &principal,
            run_uuid,
            plan.page,
            &plan.entries,
            plan.completion.as_ref(),
            payload.default_branch.as_deref(),
            now_ms(),
        )
        .map_err(|e| kind.error(e.to_string()))?;
    }
    if !complete {
        return Err(kind.error("the listing was not stamped complete"));
    }
    Ok(())
}

/// Records the listing of a local run that opened no database of its own, such as one that wrote nothing.
pub(crate) fn complete_local(
    kind: RunKind,
    db_dir: &Path,
    routed_layer: Option<&LayerId>,
    run_uuid: &str,
    payload: &ListingPayload,
) -> CliResult<()> {
    let mut manager = transport::open_existing(db_dir)?;
    let layer_id = match routed_layer {
        Some(layer_id) => layer_id.clone(),
        None => match ingest_docs::ensure_target_layer(&mut manager, false)? {
            EnsuredLayer::WouldCreate { .. } => {
                return Err(kind.error("the run's layer is missing, so the listing has nowhere to go"));
            }
            ensured => ensured.layer_id().clone(),
        },
    };
    let registry = manager
        .registry()
        .ok_or_else(|| kind.error("registry unavailable after opening database"))?;
    complete_in_registry(kind, registry, &layer_id, run_uuid, payload)
}

/// What a run decided to do about its listing once it had walked its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlannedListing {
    /// Send this listing. The paths are the files the run could not read, which the listing counts as present.
    Send(Box<ListingPayload>, Vec<String>),
    /// Send none, for this reason.
    Skip(String),
}

/// Tells the user, once, that a server cannot record listings and so detects no deletion for this run.
pub(crate) fn warn_server_without_listings() {
    eprintln!(
        "warning: this server does not take source listings, so deletion detection is off for it. The run ingests as \
         before. Upgrade the server to detect deleted or moved pages"
    );
}

/// What a run says about its listing, for the run's report.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ListingReport {
    /// Set when the run already told the user why in text, so the report does not say it twice.
    #[serde(skip)]
    pub announced_elsewhere: bool,
    /// Whether the run sent a listing and the target stamped it.
    pub recorded: bool,
    /// The source the listing speaks for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// How many entries the listing held.
    pub entries: usize,
    /// Why no listing was recorded, when the run sent none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Files the run could not read. They are listed as present.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
}

impl ListingReport {
    /// A run that sent no listing, and why.
    pub(crate) fn skipped(reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    /// The same report, marked as already told to the user.
    pub(crate) fn announced(mut self) -> Self {
        self.announced_elsewhere = true;
        self
    }

    /// The report of a planned listing that was just sent, or of the reason none was.
    pub(crate) fn of(planned: &PlannedListing) -> Self {
        match planned {
            PlannedListing::Send(payload, unreadable) => Self::recorded(payload, unreadable.clone()),
            PlannedListing::Skip(reason) => Self::skipped(reason),
        }
    }

    /// A run whose listing the target stamped.
    pub(crate) fn recorded(payload: &ListingPayload, unreadable: Vec<String>) -> Self {
        Self {
            recorded: true,
            source: Some(payload.source.clone()),
            scope: Some(payload.scope.clone()),
            entries: payload.entries.len(),
            reason: None,
            unreadable,
            announced_elsewhere: false,
        }
    }

    /// Prints the report in text mode. A run that records a listing is quiet about it, and one that cannot says why.
    pub(crate) fn announce(&self) {
        if let Some(reason) = self.reason.as_ref().filter(|_| !self.announced_elsewhere) {
            println!("Deletion detection: no listing recorded, because {reason}.");
        }
        if !self.unreadable.is_empty() {
            println!(
                "{} file(s) could not be read. They are listed as present, and not ingested: {}",
                self.unreadable.len(),
                self.unreadable.join(", ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, tracked: Option<bool>) -> ListingEntry {
        ListingEntry {
            path: path.to_string(),
            tracked,
        }
    }

    fn payload(entries: Vec<ListingEntry>) -> ListingPayload {
        ListingPayload {
            kind: ListingSourceKind::Doc,
            source: "@repo/github.com/o/r".to_string(),
            scope: "docs".to_string(),
            revision: Some("a".repeat(40)),
            base_url: None,
            entries,
            git: None,
            default_branch: None,
        }
    }

    #[test]
    fn an_empty_listing_is_one_empty_page_that_completes() {
        let pages = payload(Vec::new()).pages().unwrap();
        assert_eq!(pages.len(), 1);
        let completion = pages[0].completion.as_ref().unwrap();
        assert_eq!((completion.total_pages, completion.total_entries), (1, 0));
    }

    #[test]
    fn a_long_listing_splits_by_count_and_only_the_last_page_completes() {
        let entries: Vec<ListingEntry> = (0..MAX_PAGE_ENTRIES * 2 + 5)
            .map(|n| entry(&format!("d/{n:06}.md"), Some(true)))
            .collect();
        let pages = payload(entries).pages().unwrap();
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].entries.len(), MAX_PAGE_ENTRIES);
        assert!(pages[..2].iter().all(|page| page.completion.is_none()));
        let completion = pages[2].completion.as_ref().unwrap();
        assert_eq!(completion.total_pages, 3);
        assert_eq!(completion.total_entries, (MAX_PAGE_ENTRIES * 2 + 5) as u64);
        for page in &pages {
            assert!(check_page(&page.entries, page.completion.as_ref()).is_ok());
        }
    }

    #[test]
    fn long_paths_split_a_page_by_size_before_count() {
        let entries: Vec<ListingEntry> = (0..400)
            .map(|n| entry(&format!("{n:04}{}", "x".repeat(2000)), None))
            .collect();
        let pages = payload(entries).pages().unwrap();
        assert!(pages.len() > 1, "800 KB of paths cannot ride one page");
        for page in &pages {
            assert!(crate::ingest_state::json_len(&page.entries) <= MAX_PAGE_BYTES);
        }
    }

    #[test]
    fn pages_are_the_same_on_a_retry_and_a_repeated_entry_is_one() {
        let entries = vec![
            entry("b.md", Some(false)),
            entry("a.md", Some(true)),
            entry("b.md", Some(true)),
        ];
        let first = payload(entries.clone()).pages().unwrap();
        let mut reversed = entries;
        reversed.reverse();
        assert_eq!(first, payload(reversed).pages().unwrap());
        assert_eq!(first[0].entries, [entry("a.md", Some(true)), entry("b.md", Some(true))]);
    }

    #[test]
    fn a_legacy_form_doc_source_and_a_malformed_connector_source_are_refused() {
        let doc = |source: &str| ListingCompletion {
            kind: ListingSourceKind::Doc,
            source: source.to_string(),
            scope: String::new(),
            total_pages: 1,
            total_entries: 0,
            revision: None,
            base_url: None,
            git: None,
        };
        assert!(check_completion(&doc("@repo/github.com/o/r")).is_ok());
        assert!(check_completion(&doc("@corpus/wiki")).is_ok());
        let err = check_completion(&doc("docs")).unwrap_err().to_string();
        assert!(err.contains("legacy form") && err.contains("--repo-name"), "{err}");
        assert!(check_completion(&doc("confluence:ENG")).is_err());

        let connector = |source: &str| ListingCompletion {
            kind: ListingSourceKind::Connector,
            source: source.to_string(),
            base_url: Some("https://wiki.test".to_string()),
            ..doc("")
        };
        assert!(check_completion(&connector("confluence:ENG")).is_ok());
        assert!(check_completion(&connector("mediawiki:")).is_ok());
        assert!(check_completion(&connector("@repo/x")).is_err());
        assert!(check_completion(&connector("docs")).is_err());
    }

    fn registry_with_layer() -> (LayerRegistry, LayerId) {
        use std::collections::BTreeMap;

        use elastane_core::{TierConfigMap, TierHierarchy, TierName};

        let registry = LayerRegistry::in_memory().unwrap();
        let tier = TierName::new("user").unwrap();
        registry
            .store_hierarchy(&TierHierarchy::new(vec![tier.clone()]).unwrap(), &TierConfigMap::new())
            .unwrap();
        let layer = LayerId::new("alice").unwrap();
        registry
            .register_layer(&layer, "alice", &tier, None, &BTreeMap::new())
            .unwrap();
        (registry, layer)
    }

    fn repo_completion(git: Option<ListingGitFacts>) -> ListingCompletion {
        ListingCompletion {
            kind: ListingSourceKind::Doc,
            source: "@repo/github.com/o/r".to_string(),
            scope: String::new(),
            total_pages: 1,
            total_entries: 1,
            revision: Some("a".repeat(40)),
            base_url: None,
            git,
        }
    }

    fn facts() -> ListingGitFacts {
        ListingGitFacts {
            lineage: GitLineageDto {
                remote: "github.com/o/r".to_string(),
                branch: "main".to_string(),
            },
            ancestors: Vec::new(),
            closeouts: Vec::new(),
        }
    }

    #[test]
    fn a_repo_listing_with_no_lineage_is_stamped_complete_and_recorded_nowhere() {
        let (registry, layer) = registry_with_layer();
        start(
            &registry,
            &layer,
            "11111111-1111-4111-8111-111111111111",
            "alice",
            5,
            None,
        )
        .unwrap();
        let entries = [entry("a.md", Some(true))];
        let complete = accept_page(
            &registry,
            &layer,
            "alice",
            "11111111-1111-4111-8111-111111111111",
            0,
            &entries,
            Some(&repo_completion(None)),
            None,
            9,
        )
        .unwrap();
        assert!(complete, "the client finishes");
        assert!(
            registry.list_listing_heads(&layer).unwrap().is_empty(),
            "nothing is recorded"
        );
        assert!(
            registry.list_pending_runs(&layer).unwrap().is_empty(),
            "the pending record goes"
        );
    }

    #[test]
    fn a_repo_listing_with_a_lineage_is_recorded_under_it_and_a_default_branch_pins_it() {
        let (registry, layer) = registry_with_layer();
        let run = "22222222-2222-4222-8222-222222222222";
        start(&registry, &layer, run, "alice", 5, None).unwrap();
        accept_page(
            &registry,
            &layer,
            "alice",
            run,
            0,
            &[entry("a.md", Some(true))],
            Some(&repo_completion(Some(facts()))),
            Some("main"),
            9,
        )
        .unwrap();
        let heads = registry.list_listing_heads(&layer).unwrap();
        let state = heads[0].state();
        assert_eq!(state.lineage.as_ref().map(|l| l.branch.as_str()), Some("main"));
        assert!(state.is_default && state.protecting);
        let listed = admin_list(&registry, &layer).unwrap();
        assert!(listed.listings[0].pinned);
        assert!(listed.full_scopes.is_empty());
    }

    #[test]
    fn git_facts_are_refused_on_a_corpus_a_listing_with_no_revision_and_an_unbounded_set() {
        let mut corpus = repo_completion(Some(facts()));
        corpus.source = "@corpus/wiki".to_string();
        assert!(check_completion(&corpus).is_err());

        let mut no_revision = repo_completion(Some(facts()));
        no_revision.revision = None;
        assert!(check_completion(&no_revision).is_err());

        let mut many = facts();
        many.ancestors = (0..=MAX_GIT_REVISIONS).map(|n| format!("{n:040}")).collect();
        assert!(check_completion(&repo_completion(Some(many))).is_err());

        let mut closing = facts();
        closing.closeouts = vec!["docs/".to_string()];
        assert!(check_completion(&repo_completion(Some(closing))).is_err());

        let mut huge = repo_completion(Some(facts()));
        huge.total_entries = MAX_LISTING_ENTRIES + 1;
        assert!(check_completion(&huge).is_err());

        // A revision is a commit SHA, since a later run puts it in a `git` argument list.
        let mut option = facts();
        option.ancestors = vec!["--upload-pack=x".to_string()];
        assert!(check_completion(&repo_completion(Some(option))).is_err());
        let mut odd_revision = repo_completion(Some(facts()));
        odd_revision.revision = Some("main".to_string());
        assert!(check_completion(&odd_revision).is_err());

        assert!(check_completion(&repo_completion(Some(facts()))).is_ok());
    }

    #[test]
    fn a_history_query_for_something_other_than_a_git_source_is_refused() {
        let query = |source: &str, scope: &str| ListingHistoryQuery {
            source: source.to_string(),
            scope: scope.to_string(),
            lineage: GitLineageDto {
                remote: String::new(),
                branch: "main".to_string(),
            },
        };
        assert!(check_history_query(&query("@repo/x", "docs")).is_ok());
        assert!(check_history_query(&query("@corpus/x", "")).is_err());
        assert!(check_history_query(&query("docs", "")).is_err());
        assert!(check_history_query(&query("@repo/x", "docs/")).is_err());
    }

    #[test]
    fn a_page_over_the_caps_is_refused() {
        let many: Vec<ListingEntry> = (0..=MAX_PAGE_ENTRIES)
            .map(|n| entry(&format!("{n}.md"), None))
            .collect();
        assert!(check_page(&many, None).is_err());
        assert!(check_page(&[entry("", None)], None).is_err());
        assert!(check_page(&[entry(&"x".repeat(MAX_PATH_BYTES + 1), None)], None).is_err());
    }
}
