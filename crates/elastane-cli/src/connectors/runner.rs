//! The connector runner: the bridge from a [`Connector`] to the in-process
//! ingestion service.
//!
//! A connector knows how to *fetch and normalize* pages; it deliberately knows
//! nothing about identity, secret scanning, or persistence. The runner closes
//! that gap: it walks a connector to collect normalized [`SourceDocument`]s, then
//! hands them to the same in-process add-batch service the Markdown path uses, so
//! canonical-ID construction, secret scanning, layer resolution, and persistence
//! are all inherited rather than re-implemented.
//!
//! The halves are kept separate on purpose. Listing, fetch planning, and fetching
//! are connector-generic (they drive the trait, not any one source);
//! [`ingest_documents`] is document-generic (it persists any normalized batch,
//! whether it came from a live connector or the `--from-json` escape hatch). The
//! mode-aware glue — bulk vs catch-up staleness ([`plan_fetches`]) and the dry-run
//! preview ([`report_dry_run`]) — composes those pieces.

use std::path::{Path, PathBuf};

use elastane_protocol::{IngestionRunMeta, ListingEntry, ListingSourceKind};

use super::state::ConnectorState;
use super::{Connector, Cursor, PageSummary};
use crate::ingest_docs::{self, LocalPersistResult, RemotePersistResult};
use crate::ingest_listing::{self, ListingPayload, ListingReport};
use crate::ingest_route::{self, RemoteRoute, RouteFlags, RunKind, TargetReport};
use crate::source_document::SourceDocument;
use crate::transport::{self, ResolvedInstance, Transport, destroy_session};
use crate::{CliError, CliResult};

/// Whether a connector run re-fetches every page or only those changed since the
/// last run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncMode {
    /// Fetch and re-ingest every listed page. Idempotent under deterministic IDs.
    Bulk,
    /// Fetch only pages that are new or whose revision marker changed.
    CatchUp,
}

/// Walk a connector's listing to exhaustion, returning every page summary in
/// listing order without fetching any body.
///
/// Listing from a `None` cursor until `next_cursor == None` is the cheap,
/// metadata-only half of a run: it carries enough per-page version information
/// (revision/updated markers) to decide which pages actually need their full body
/// re-fetched. Every run lists the whole source, so the listing is also what the
/// source holds: a connector whose end-of-list is ambiguous fails here instead of
/// returning a short list.
pub(crate) async fn list_all_summaries(connector: &dyn Connector) -> CliResult<Vec<PageSummary>> {
    let mut summaries: Vec<PageSummary> = Vec::new();
    let mut cursor: Option<Cursor> = None;
    loop {
        let mut listing = connector.list_pages(cursor).await?;
        summaries.append(&mut listing.pages);
        match listing.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(summaries)
}

/// The staleness marker for a page: its source `revision_id` when present, else
/// its `updated_at`. `None` means the source exposes neither, so the page can
/// never be proven fresh and is always (re)fetched.
fn staleness_marker(summary: &PageSummary) -> Option<&str> {
    summary.revision_id.as_deref().or(summary.updated_at.as_deref())
}

/// Decide which listed pages to fetch and compute the next sync state.
///
/// Pure and synchronous, so the policy is unit-testable without a live source.
/// Bulk fetches every page. Catch-up fetches a page when it is new or its marker
/// differs from the stored one, and always fetches a page whose source exposes no
/// marker. The next state is rebuilt from the listing alone, since every run lists
/// the whole source: a page absent from the listing is gone from the source and
/// drops out of the state.
///
/// A `prev` written under an older coordinate version, or none, makes catch-up fetch every listed page, so each is sent
/// again once and gains the current coordinates. The next state keeps `prev`'s version. The caller raises it after an
/// ingest that wrote coordinates, since only then does the state describe pages that carry them.
///
/// `target_records_coordinates` says the target will write the coordinates. A target that will not gains nothing from
/// a second fetch, so an older version is not a reason to fetch against it. Otherwise every run would fetch every page
/// and never raise the version.
pub(crate) fn plan_fetches(
    summaries: &[PageSummary],
    mode: SyncMode,
    prev: &ConnectorState,
    target_records_coordinates: bool,
) -> (Vec<PageSummary>, ConnectorState) {
    let mut to_fetch: Vec<PageSummary> = Vec::new();
    let mut next = ConnectorState {
        schema_version: prev.schema_version,
        ..ConnectorState::default()
    };
    let coordinates_current =
        !target_records_coordinates || prev.schema_version >= elastane_core::COORDINATE_SCHEMA_VERSION;
    for summary in summaries {
        let marker = staleness_marker(summary);
        let needs_fetch = match (mode, marker) {
            // Bulk re-fetches everything; a markerless page can never be skipped.
            (SyncMode::Bulk, _) | (SyncMode::CatchUp, None) => true,
            // Catch-up skips a page only when its marker matches the stored one and its chunks carry the current
            // coordinates.
            (SyncMode::CatchUp, Some(m)) => {
                !coordinates_current || prev.pages.get(&summary.source_page_id).map(String::as_str) != Some(m)
            }
        };
        if needs_fetch {
            to_fetch.push(summary.clone());
        }
        // Carry a baseline forward for every page the source can version; a
        // markerless page stays absent so it is re-fetched next run too.
        if let Some(m) = marker {
            next.pages.insert(summary.source_page_id.clone(), m.to_string());
        }
    }
    (to_fetch, next)
}

/// Fetch and normalize the full body of each planned page, in listing order.
pub(crate) async fn fetch_planned(
    connector: &dyn Connector,
    planned: &[PageSummary],
) -> CliResult<Vec<SourceDocument>> {
    let mut documents: Vec<SourceDocument> = Vec::with_capacity(planned.len());
    for summary in planned {
        documents.push(connector.fetch_page(&summary.source_page_id).await?);
    }
    Ok(documents)
}

/// The outcome of a resilient fetch pass: the documents that fetched, the page IDs
/// skipped because the connector could no longer read them, and how many fetched
/// documents carry a source access restriction.
#[derive(Debug)]
pub(crate) struct FetchReport {
    pub documents: Vec<SourceDocument>,
    pub skipped: Vec<String>,
    pub restricted_pages: usize,
}

/// Fetch each planned page, skipping (not aborting on) a page the connector can no
/// longer read.
///
/// A listing is visibility-filtered, so a page that 401/403/404s on its body is the
/// edge case — a mid-run restriction change or eventual consistency. Such a page is
/// surfaced as [`CliError::IngestWikiInaccessible`]; this pass warns, records its
/// ID, and continues, so one inaccessible page never aborts a whole-collection
/// sync. Every other error (a transient failure that outlived the connector's
/// retries, a malformed body) still propagates and aborts the run — and since sync
/// state is written only after a successful run, that abort never corrupts state.
pub(crate) async fn fetch_planned_resilient(
    connector: &dyn Connector,
    planned: &[PageSummary],
) -> CliResult<FetchReport> {
    let mut documents: Vec<SourceDocument> = Vec::with_capacity(planned.len());
    let mut skipped: Vec<String> = Vec::new();
    let mut restricted_pages = 0usize;
    for summary in planned {
        match connector.fetch_page(&summary.source_page_id).await {
            Ok(doc) => {
                if is_restricted(&doc) {
                    restricted_pages += 1;
                }
                documents.push(doc);
            }
            Err(CliError::IngestWikiInaccessible { page_id, reason }) => {
                eprintln!("warning: skipping inaccessible page {page_id}: {reason}");
                skipped.push(page_id);
            }
            Err(other) => return Err(other),
        }
    }
    Ok(FetchReport {
        documents,
        skipped,
        restricted_pages,
    })
}

/// Whether a normalized document carries a source access-restriction marker.
fn is_restricted(doc: &SourceDocument) -> bool {
    doc.frontmatter
        .get("frontmatter.restricted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// Reconcile the next sync state for pages skipped because they became unreadable.
///
/// [`plan_fetches`] already advanced each listed page's marker in `next`, including
/// the ones the fetch pass then skipped. For a skipped page, restore its prior
/// marker (so a marker mismatch re-fetches it once access returns) when one exists,
/// else drop the advanced marker entirely. Either way the page is never advanced as
/// if its new body had been ingested, and a known page stays recorded so a future
/// full-sweep deletion prune does not mistake lost read-access for deletion.
pub(crate) fn reconcile_skipped(prev: &ConnectorState, next: &mut ConnectorState, skipped: &[String]) {
    for id in skipped {
        match prev.pages.get(id) {
            Some(prior) => {
                next.pages.insert(id.clone(), prior.clone());
            }
            None => {
                next.pages.remove(id);
            }
        }
    }
}

/// Surface the restriction and skip outcomes of a run.
///
/// Restricted content is ingested but **not** re-restricted by source ACLs, so the
/// operator must choose the target tier deliberately; the count plus that notice
/// make the consequence explicit. Skipped pages are reported as recorded (not
/// pruned). Emits nothing when a run had neither, to stay quiet on the common path.
pub(crate) fn report_run_summary(report: &FetchReport, json: bool) -> CliResult<()> {
    if report.restricted_pages == 0 && report.skipped.is_empty() {
        return Ok(());
    }
    if json {
        let summary = serde_json::json!({
            "restricted_pages": report.restricted_pages,
            "skipped_pages": report.skipped,
            "restriction_enforcement": "none",
        });
        return print_json(&summary);
    }
    if report.restricted_pages > 0 {
        println!(
            "Ingested {} restricted page(s). Ingested restricted content is NOT re-restricted \
             by source ACLs — choose the target tier deliberately.",
            report.restricted_pages
        );
    }
    if !report.skipped.is_empty() {
        println!(
            "Skipped {} inaccessible page(s), recorded so they are not pruned as deletions: {}",
            report.skipped.len(),
            report.skipped.join(", ")
        );
    }
    Ok(())
}

/// Source pages present in the last recorded sync cursor but absent from a
/// fresh, complete listing — most often because they were deleted or moved at
/// the source since the last successful sync.
///
/// Pure and synchronous, mirroring [`plan_fetches`]. `fresh` must be a
/// *complete* listing ([`list_all_summaries`] walked to exhaustion), never a
/// windowed catch-up listing, or an absence here would conflate "outside the
/// window" with "gone from the source".
pub(crate) fn stale_pages(prev: &ConnectorState, fresh: &[PageSummary]) -> Vec<String> {
    let fresh_ids: std::collections::HashSet<&str> = fresh.iter().map(|s| s.source_page_id.as_str()).collect();
    prev.pages
        .keys()
        .filter(|id| !fresh_ids.contains(id.as_str()))
        .cloned()
        .collect()
}

/// Report the pages [`stale_pages`] found: present in the sync cursor, absent
/// from a fresh listing. Pure output — touches no filesystem or network state.
pub(crate) fn report_stale(stale: &[String], cached_pages: usize, json: bool) -> CliResult<()> {
    if json {
        let report = serde_json::json!({
            "stale_report": true,
            "cached_pages": cached_pages,
            "stale_pages": stale,
        });
        return print_json(&report);
    }
    if stale.is_empty() {
        println!("No stale pages: all {cached_pages} page(s) in the last sync cursor are still listed at the source.");
    } else {
        println!(
            "{} of {} page(s) in the last sync cursor are no longer listed at the source:",
            stale.len(),
            cached_pages
        );
        for id in stale {
            println!("  - {id}");
        }
    }
    Ok(())
}

/// Report what a run *would* ingest without fetching bodies, persisting, or
/// writing sync state.
pub(crate) fn report_dry_run(planned: &[PageSummary], total_listed: usize, json: bool) -> CliResult<()> {
    if json {
        let pages: Vec<serde_json::Value> = planned
            .iter()
            .map(|p| {
                serde_json::json!({
                    "source_page_id": p.source_page_id,
                    "title": p.title,
                    "revision_id": p.revision_id,
                })
            })
            .collect();
        let report = serde_json::json!({
            "dry_run": true,
            "listed": total_listed,
            "to_ingest": planned.len(),
            "pages": pages,
        });
        print_json(&report)
    } else {
        println!(
            "Dry run: {} of {} listed page(s) would be ingested.",
            planned.len(),
            total_listed
        );
        for p in planned {
            let title = p.title.as_deref().unwrap_or("(untitled)");
            println!("  - {title} [{}]", p.source_page_id);
        }
        Ok(())
    }
}

/// What a connector run holds open between its pre-flight and its end: the target, the minted run, and the decision
/// about the source listing.
///
/// A run opens it before it lists the source, so the pre-flight answer is known, the target's coordinate support decides
/// the fetch plan, and the pending-run record is stamped before the walk. It then persists whatever it fetched, and
/// finally sends the listing. A run that fetched nothing still sends the listing, and creates no run node.
pub(crate) struct ConnectorRun {
    ingestion_run: IngestionRunMeta,
    json: bool,
    target: RunTarget,
    listing: ListingState,
}

enum RunTarget {
    Local {
        db_dir: PathBuf,
        route: Option<ingest_route::LocalRoute>,
    },
    Remote {
        runtime: tokio::runtime::Runtime,
        transport: Transport,
        session_id: Option<String>,
        base_url: String,
        route: Box<RemoteRoute>,
    },
}

/// Whether a run sends a listing, and what it tells the user when it does not.
enum ListingState {
    /// The run stamped its start and will send a listing.
    On,
    /// The run sends none, and this is why. `None` for a dry run, which says nothing.
    Off(Option<ListingReport>),
}

/// What a run does with its target. A preview opens the target for its answers and stamps nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunPurpose {
    /// A write of a source it lists whole, so it stamps its start and sends a listing.
    Listed,
    /// A write that does not claim to list its source, such as `--from-json` without a complete listing.
    Unlisted,
    DryRun,
}

impl RunPurpose {
    fn writes(self) -> bool {
        self != Self::DryRun
    }

    fn lists(self) -> bool {
        self == Self::Listed
    }
}

impl ConnectorRun {
    /// Resolves the instance and the route, announces the target, and stamps the run's start.
    ///
    /// The target is resolved with the project's standard precedence (the `--instance` flag, then `ELASTANE_INSTANCE`,
    /// then project config, then `local://default`). A local target persists in-process and a remote target posts to
    /// `/memory/add-batch`. A connector has no git checkout, so it sends `not-a-git-source` unless it names
    /// `--target-tier`.
    ///
    /// A write against a target that takes listings stamps a pending-run record now, before the caller lists the source.
    /// A server that does not take them gets the ingest as before, and one warning that deletion detection is off. A dry
    /// run stamps nothing. A local dry run does not open the database at all.
    pub(crate) fn begin(
        instance_override: Option<&str>,
        config_path: &Path,
        route_flags: &RouteFlags,
        argv_subset: Vec<String>,
        json: bool,
        purpose: RunPurpose,
    ) -> CliResult<Self> {
        let instance_str = match instance_override {
            Some(inst) => inst.to_string(),
            None => transport::resolve_instance(Some(config_path))?,
        };
        let target = transport::resolve_instance_target(&instance_str)?;
        let setup = ingest_route::plan_connector_run(config_path, route_flags)?;

        // One run UUID per invocation; connectors have no source repository revision.
        let ingestion_run = IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: None,
            argv: audited_argv(argv_subset, route_flags),
        };

        match target {
            ResolvedInstance::Local { db_dir } => {
                // A preview of a local target needs no answer from the database. A local target writes coordinates.
                let route = if purpose.writes() {
                    ingest_route::resolve_local(RunKind::Wiki, &db_dir, &setup, None)?
                } else {
                    None
                };
                ingest_route::announce_target(route.as_ref().map(|route| &route.target), json);
                let listing = if purpose.lists() {
                    ingest_listing::start_local(
                        RunKind::Wiki,
                        &db_dir,
                        route.as_ref().and_then(|route| route.routed_layer.as_ref()),
                        &ingestion_run.run_uuid,
                        json,
                        None,
                    )?;
                    ListingState::On
                } else {
                    ListingState::Off(None)
                };
                Ok(Self {
                    ingestion_run,
                    json,
                    target: RunTarget::Local { db_dir, route },
                    listing,
                })
            }
            ResolvedInstance::Remote { base_url } => {
                let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestWiki {
                    reason: format!("failed to create tokio runtime: {e}"),
                })?;
                let (transport, session_id) = runtime.block_on(ingest_route::connect(&setup, &instance_str))?;
                Self::open_remote(
                    runtime,
                    transport,
                    session_id,
                    base_url,
                    &setup,
                    ingestion_run,
                    json,
                    purpose,
                )
            }
        }
    }

    /// Resolves the route over an open session and, for a write, stamps the run's start. The session is closed when the
    /// run is dropped, including when this fails.
    #[allow(clippy::too_many_arguments)]
    fn open_remote(
        runtime: tokio::runtime::Runtime,
        transport: Transport,
        session_id: Option<String>,
        base_url: String,
        setup: &ingest_route::RunSetup,
        ingestion_run: IngestionRunMeta,
        json: bool,
        purpose: RunPurpose,
    ) -> CliResult<Self> {
        let resolved = runtime.block_on(ingest_route::resolve_remote(
            RunKind::Wiki,
            &transport,
            session_id.as_deref(),
            setup,
            None,
        ));
        let route = match resolved {
            Ok(route) => route,
            Err(error) => {
                if let Some(sid) = session_id.as_deref() {
                    runtime.block_on(destroy_session(&transport, sid));
                }
                return Err(error);
            }
        };
        ingest_route::announce_target(route.target.as_ref(), json);
        let mut run = Self {
            ingestion_run,
            json,
            target: RunTarget::Remote {
                runtime,
                transport,
                session_id,
                base_url,
                route: Box::new(route),
            },
            listing: ListingState::Off(None),
        };
        if purpose.lists() {
            run.listing = run.stamp_remote_start()?;
        }
        Ok(run)
    }

    /// Stamps the start of a remote write, or warns that the server cannot take a listing.
    fn stamp_remote_start(&self) -> CliResult<ListingState> {
        let RunTarget::Remote {
            runtime,
            transport,
            session_id,
            route,
            ..
        } = &self.target
        else {
            return Ok(ListingState::Off(None));
        };
        if !route.takes_listings() {
            ingest_listing::warn_server_without_listings();
            return Ok(ListingState::Off(Some(
                ListingReport::skipped("the server does not take source listings").announced(),
            )));
        }
        runtime.block_on(ingest_listing::start_remote(
            RunKind::Wiki,
            transport,
            session_id.as_deref(),
            route,
            &self.ingestion_run.run_uuid,
            None,
        ))?;
        Ok(ListingState::On)
    }

    /// Whether the target will write the pages' source coordinates, known from the pre-flight before the run plans its
    /// fetches. A local database does. A server says so in its route answer, and one that predates routing does not.
    pub(crate) fn records_coordinates(&self) -> bool {
        match &self.target {
            RunTarget::Local { .. } => true,
            RunTarget::Remote { route, .. } => route.source_coordinates,
        }
    }

    /// Persists already-normalized documents to the target, reusing the shared persistence cores.
    ///
    /// The whole batch rides under the run minted at [`begin`](Self::begin). No sync state is written. A connector run is
    /// a full, idempotent re-list. Returns whether the target wrote the pages' source coordinates. The caller records
    /// the coordinate version in its sync state only then, so a server that cannot write them does not make the state
    /// claim pages that lack them.
    pub(crate) fn persist(&mut self, docs: &[SourceDocument]) -> CliResult<bool> {
        let json = self.json;
        match &self.target {
            RunTarget::Local { db_dir, route } => {
                // `persist_documents_local` spins up its own runtime for the async scan
                // step, so it is called from this synchronous context — never from
                // inside a `block_on`, which would panic on a nested runtime.
                let result = ingest_docs::persist_documents_local(
                    db_dir,
                    docs,
                    &self.ingestion_run,
                    route.as_ref().and_then(|route| route.routed_layer.as_ref()),
                    json,
                )?;
                report_local(&result, route.as_ref().map(|route| &route.target), json)?;
                // A local database writes the coordinates itself.
                Ok(true)
            }
            RunTarget::Remote {
                runtime,
                transport,
                session_id,
                base_url,
                route,
            } => persist_remote(
                runtime,
                transport,
                session_id.as_deref(),
                base_url,
                route,
                docs,
                &self.ingestion_run,
                json,
            ),
        }
    }

    /// Sends the run's listing and closes the run. The listing is every page the source held, whether the run fetched
    /// it or not. A run that is not recording a listing returns what it decided about it.
    pub(crate) fn finish(self, listing: &ListingPayload) -> CliResult<ListingReport> {
        match &self.listing {
            ListingState::Off(report) => Ok(report.clone().unwrap_or_default()),
            ListingState::On => {
                match &self.target {
                    RunTarget::Local { db_dir, route } => ingest_listing::complete_local(
                        RunKind::Wiki,
                        db_dir,
                        route.as_ref().and_then(|route| route.routed_layer.as_ref()),
                        &self.ingestion_run.run_uuid,
                        listing,
                    )?,
                    RunTarget::Remote {
                        runtime,
                        transport,
                        session_id,
                        route,
                        ..
                    } => runtime.block_on(ingest_listing::complete_remote(
                        RunKind::Wiki,
                        transport,
                        session_id.as_deref(),
                        route,
                        &self.ingestion_run.run_uuid,
                        listing,
                    ))?,
                }
                Ok(ListingReport::recorded(listing, Vec::new()))
            }
        }
    }

    /// Whether the run is recording a listing, so the caller knows to build one.
    pub(crate) fn records_listing(&self) -> bool {
        matches!(self.listing, ListingState::On)
    }
}

impl Drop for ConnectorRun {
    fn drop(&mut self) {
        if let RunTarget::Remote {
            runtime,
            transport,
            session_id: Some(sid),
            ..
        } = &self.target
        {
            runtime.block_on(destroy_session(transport, sid));
        }
    }
}

/// The listing of a connector run: every page ID the source listed, under the source's coordinates.
pub(crate) fn connector_listing(
    source_system: &str,
    source_collection: &str,
    base_url: &str,
    summaries: &[PageSummary],
) -> ListingPayload {
    listing_payload(
        source_system,
        source_collection,
        base_url,
        summaries.iter().map(|summary| summary.source_page_id.clone()),
    )
}

/// The listing a `--from-json` payload declares complete: the page IDs it carries, under the source it names.
pub(crate) fn declared_listing_payload(
    declared: &crate::wiki_ingest_json::DeclaredListing,
    page_ids: &[String],
) -> ListingPayload {
    listing_payload(
        &declared.source_system,
        &declared.source_collection,
        &declared.base_url,
        page_ids.iter().cloned(),
    )
}

/// A connector listing has no scope. Its source, `{system}:{collection}`, is already the unit a listing speaks for.
fn listing_payload(
    source_system: &str,
    source_collection: &str,
    base_url: &str,
    page_ids: impl Iterator<Item = String>,
) -> ListingPayload {
    let coordinates = crate::source_document::connector_coordinates(source_system, source_collection, "", base_url);
    ListingPayload {
        kind: ListingSourceKind::Connector,
        source: coordinates.source,
        scope: String::new(),
        revision: None,
        base_url: coordinates.base_url,
        entries: page_ids.map(|path| ListingEntry { path, tracked: None }).collect(),
        git: None,
        default_branch: None,
    }
}

/// Tells the user, in text mode, what a connector run did about its listing.
pub(crate) fn report_listing(report: &ListingReport, json: bool) -> CliResult<()> {
    if json {
        if report.recorded || report.reason.is_some() {
            return print_json(&serde_json::json!({ "listing": report }));
        }
        return Ok(());
    }
    report.announce();
    Ok(())
}

/// The run's audit argv: the caller's arguments, then the routing override the run named.
fn audited_argv(mut argv: Vec<String>, route_flags: &RouteFlags) -> Vec<String> {
    argv.extend(route_flags.argv());
    argv
}

/// Posts the documents with the routing input the pre-flight produced.
#[allow(clippy::too_many_arguments)]
fn persist_remote(
    runtime: &tokio::runtime::Runtime,
    transport: &Transport,
    session_id: Option<&str>,
    base_url: &str,
    route: &RemoteRoute,
    docs: &[SourceDocument],
    ingestion_run: &IngestionRunMeta,
    json: bool,
) -> CliResult<bool> {
    // A connector keeps its own sync state, so the server records no skip entries for its files.
    let result = runtime.block_on(ingest_docs::persist_documents_remote(
        transport,
        session_id,
        base_url,
        docs,
        ingestion_run,
        route,
        false,
        json,
    ))?;
    report_remote(&result, route.target.as_ref(), json)?;
    Ok(route.source_coordinates)
}

/// Report a completed local connector ingest.
fn report_local(result: &LocalPersistResult, target: Option<&TargetReport>, json: bool) -> CliResult<()> {
    if json {
        let mut report = serde_json::json!({
            "persisted": true,
            "documents": result.processed,
            "chunks": result.chunk_count,
            "already_ingested": result.already_ingested,
        });
        add_target(&mut report, target);
        print_json(&report)
    } else {
        println!(
            "\nDone: {} document(s), {} chunk(s) ingested, {} already ingested.",
            result.processed, result.chunk_count, result.already_ingested
        );
        Ok(())
    }
}

/// Names the resolved target in a JSON report. A run against a server that predates routing has none.
fn add_target(report: &mut serde_json::Value, target: Option<&TargetReport>) {
    if let (Some(target), Some(map)) = (target, report.as_object_mut())
        && let Ok(value) = serde_json::to_value(target)
    {
        map.insert("target".to_string(), value);
    }
}

/// Report a completed remote connector ingest.
fn report_remote(result: &RemotePersistResult, target: Option<&TargetReport>, json: bool) -> CliResult<()> {
    if json {
        let mut report = serde_json::json!({
            "persisted": true,
            "documents": result.processed,
            "chunks": result.chunk_count,
            "already_ingested": result.already_ingested,
            "sub_batches_sent": result.sub_batches,
        });
        add_target(&mut report, target);
        print_json(&report)
    } else {
        println!(
            "\nDone: {} document(s), {} chunk(s) ingested, {} already ingested ({} sub-batches).",
            result.processed, result.chunk_count, result.already_ingested, result.sub_batches
        );
        Ok(())
    }
}

fn print_json(report: &serde_json::Value) -> CliResult<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(report).map_err(|e| crate::CliError::IngestWiki {
            reason: format!("failed to serialize ingest report: {e}"),
        })?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use async_trait::async_trait;

    use super::*;
    use crate::connectors::{PageListing, PageSummary};
    use crate::source_document::{SourceChunk, SourceSection};

    /// [`super::plan_fetches`] against a target that writes coordinates, which is what most cases assume.
    fn plan_fetches(
        summaries: &[PageSummary],
        mode: SyncMode,
        prev: &ConnectorState,
    ) -> (Vec<PageSummary>, ConnectorState) {
        super::plan_fetches(summaries, mode, prev, true)
    }

    fn run_meta() -> IngestionRunMeta {
        IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: None,
            argv: vec!["ingest-wiki".to_string()],
        }
    }

    /// A connector that pages through a fixed set of pages, each an `(id,
    /// revision)` pair, and returns a one-section document per page. Page-keyed
    /// identity means a repeat run re-derives the same canonical IDs; the optional
    /// revision marker drives catch-up staleness.
    struct FakeConnector {
        page_size: usize,
        pages: Vec<(String, Option<String>)>,
        /// IDs whose body fetch returns `IngestWikiInaccessible` (skipped).
        inaccessible: Vec<String>,
        /// IDs whose fetched document carries a restriction marker.
        restricted: Vec<String>,
        /// IDs whose body fetch returns a non-permission error (aborts the run).
        hard_fail: Vec<String>,
    }

    impl FakeConnector {
        /// Build a connector whose pages carry no revision marker (always-fetch).
        fn unversioned(page_size: usize, ids: &[&str]) -> Self {
            Self {
                page_size,
                pages: ids.iter().map(|id| ((*id).to_string(), None)).collect(),
                inaccessible: Vec::new(),
                restricted: Vec::new(),
                hard_fail: Vec::new(),
            }
        }

        fn with_inaccessible(mut self, ids: &[&str]) -> Self {
            self.inaccessible = ids.iter().map(|id| (*id).to_string()).collect();
            self
        }

        fn with_restricted(mut self, ids: &[&str]) -> Self {
            self.restricted = ids.iter().map(|id| (*id).to_string()).collect();
            self
        }

        fn with_hard_fail(mut self, ids: &[&str]) -> Self {
            self.hard_fail = ids.iter().map(|id| (*id).to_string()).collect();
            self
        }
    }

    fn summary(id: &str, revision: Option<&str>) -> PageSummary {
        PageSummary {
            source_page_id: id.to_string(),
            title: Some(format!("Page {id}")),
            updated_at: None,
            revision_id: revision.map(str::to_string),
        }
    }

    #[async_trait]
    impl Connector for FakeConnector {
        fn source_system(&self) -> &str {
            "fake"
        }

        async fn list_pages(&self, cursor: Option<Cursor>) -> CliResult<PageListing> {
            let start: usize = match cursor {
                Some(Cursor(c)) => c.parse().expect("fake cursor is a numeric offset"),
                None => 0,
            };
            let end = (start + self.page_size).min(self.pages.len());
            let next_cursor = (end < self.pages.len()).then(|| Cursor(end.to_string()));
            let pages = self.pages[start..end]
                .iter()
                .map(|(id, rev)| summary(id, rev.as_deref()))
                .collect();
            Ok(PageListing { pages, next_cursor })
        }

        async fn fetch_page(&self, page_id: &str) -> CliResult<SourceDocument> {
            if self.inaccessible.iter().any(|id| id == page_id) {
                return Err(CliError::IngestWikiInaccessible {
                    page_id: page_id.to_string(),
                    reason: "test: access denied".to_string(),
                });
            }
            if self.hard_fail.iter().any(|id| id == page_id) {
                return Err(CliError::IngestWiki {
                    reason: format!("test: hard failure on {page_id}"),
                });
            }
            let body = format!("# Page {page_id}\n\nContent for page {page_id}.");
            let mut doc = SourceDocument {
                source_system: self.source_system().to_string(),
                source_collection: "wiki".to_string(),
                source_page_id: Some(page_id.to_string()),
                source_url: None,
                title: Some(format!("Page {page_id}")),
                source_dir: String::new(),
                relative_path: String::new(),
                updated_at: None,
                revision_id: None,
                content_hash: ingest_docs::hash_content(&body),
                frontmatter: BTreeMap::new(),
                coordinates: None,
                sections: vec![SourceSection {
                    heading_path: vec![format!("Page {page_id}")],
                    source_section_id: None,
                    ordinal: 0,
                    content: body.clone(),
                    chunks: vec![SourceChunk {
                        canonical_id: String::new(),
                        body,
                        token_estimate: 4,
                        content_hash: String::new(),
                        sub_chunk_total: 1,
                        sub_chunk_index: 0,
                        body_offset: 0,
                    }],
                }],
            };
            if self.restricted.iter().any(|id| id == page_id) {
                doc.frontmatter
                    .insert("frontmatter.restricted".to_string(), serde_json::Value::Bool(true));
            }
            crate::source_document::assign_canonical_ids(&mut doc).unwrap();
            Ok(doc)
        }
    }

    #[tokio::test]
    async fn fetched_chunks_carry_the_order_and_text_keys() {
        let connector = FakeConnector::unversioned(2, &["1"]);
        let doc = connector.fetch_page("1").await.unwrap();
        let section = &doc.sections[0];
        let meta = crate::source_document::chunk_metadata(&doc, section, &section.chunks[0]);
        assert_eq!(meta["sub_chunk_index"], serde_json::json!(0));
        assert_eq!(meta["body_offset"], serde_json::json!(0));
        assert_eq!(meta["heading_path_list"], serde_json::json!(["Page 1"]));
    }

    #[tokio::test]
    async fn list_then_fetch_walks_every_page() {
        let connector = FakeConnector::unversioned(2, &["1", "2", "3", "4", "5"]);
        let connector: Box<dyn Connector> = Box::new(connector);

        let summaries = list_all_summaries(connector.as_ref()).await.unwrap();
        let listed: Vec<&str> = summaries.iter().map(|s| s.source_page_id.as_str()).collect();
        assert_eq!(listed, ["1", "2", "3", "4", "5"]);

        let docs = fetch_planned(connector.as_ref(), &summaries).await.unwrap();
        let ids: Vec<&str> = docs.iter().map(|d| d.source_page_id.as_deref().unwrap()).collect();
        assert_eq!(ids, ["1", "2", "3", "4", "5"]);
        // Every page normalized to a document carrying page-ID-form chunk identity.
        for doc in &docs {
            let cid = &doc.sections[0].chunks[0].canonical_id;
            assert!(cid.starts_with("ingest:doc:fake:"), "unexpected id: {cid}");
        }
    }

    #[test]
    fn bulk_plan_fetches_every_page_regardless_of_state() {
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2".into());

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::Bulk, &prev);

        // Bulk ignores the stored markers and re-fetches both, but still records
        // the current markers as the next baseline.
        assert_eq!(fetched_ids(&to_fetch), ["1", "2"]);
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2"));
    }

    #[test]
    fn catch_up_skips_unchanged_and_fetches_new_and_changed() {
        // Page 1 unchanged, page 2 bumped, page 3 new.
        let summaries = vec![
            summary("1", Some("r1")),
            summary("2", Some("r2-new")),
            summary("3", Some("r3")),
        ];
        let mut prev = current_state();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2-old".into());

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev);

        assert_eq!(fetched_ids(&to_fetch), ["2", "3"]);
        // Next state reflects the current listing for every page, changed or not.
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2-new"));
        assert_eq!(next.pages.get("3").map(String::as_str), Some("r3"));
    }

    /// A state written under the current coordinate version, so its pages carry the current coordinates.
    fn current_state() -> ConnectorState {
        ConnectorState {
            schema_version: elastane_core::COORDINATE_SCHEMA_VERSION,
            ..ConnectorState::default()
        }
    }

    #[test]
    fn catch_up_fetches_every_page_once_when_the_state_lacks_the_current_coordinate_version() {
        // Both pages match their stored markers, but the state predates coordinates. Each is fetched and sent again.
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let mut older = ConnectorState::default();
        older.pages.insert("1".into(), "r1".into());
        older.pages.insert("2".into(), "r2".into());
        assert_eq!(older.schema_version, 0);

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &older);
        assert_eq!(fetched_ids(&to_fetch), ["1", "2"]);
        // Planning does not claim the current version. The caller raises it after an ingest that wrote coordinates.
        assert_eq!(next.schema_version, 0);

        // Once the state holds the current version, the same listing fetches nothing.
        let mut now_current = next;
        now_current.schema_version = elastane_core::COORDINATE_SCHEMA_VERSION;
        let (to_fetch, _) = plan_fetches(&summaries, SyncMode::CatchUp, &now_current);
        assert!(to_fetch.is_empty());
    }

    #[test]
    fn an_older_state_is_no_reason_to_fetch_against_a_target_that_writes_no_coordinates() {
        // An old server never writes coordinates, so the version is never raised there. Forcing a fetch would repeat
        // on every run and gain nothing.
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let mut older = ConnectorState::default();
        older.pages.insert("1".into(), "r1".into());
        older.pages.insert("2".into(), "r2-old".into());

        let (to_fetch, next) = super::plan_fetches(&summaries, SyncMode::CatchUp, &older, false);
        assert_eq!(fetched_ids(&to_fetch), ["2"], "only the page whose marker changed");
        assert_eq!(
            next.schema_version, 0,
            "the state stays old, so a later upgrade backfills"
        );

        // The same state against a target that writes them fetches every page.
        let (to_fetch, _) = super::plan_fetches(&summaries, SyncMode::CatchUp, &older, true);
        assert_eq!(fetched_ids(&to_fetch), ["1", "2"]);
    }

    #[test]
    fn catch_up_with_empty_state_fetches_all() {
        // The cache-wipe case: no prior state means every page reads as new.
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let (to_fetch, _next) = plan_fetches(&summaries, SyncMode::CatchUp, &ConnectorState::default());
        assert_eq!(fetched_ids(&to_fetch), ["1", "2"]);
    }

    #[test]
    fn catch_up_always_fetches_markerless_pages() {
        // A source that exposes no revision/updated marker can never be proven
        // fresh, so the page is fetched every run and never recorded in state.
        let summaries = vec![summary("1", None)];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "stale".into());

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev);
        assert_eq!(fetched_ids(&to_fetch), ["1"]);
        assert!(next.pages.is_empty(), "markerless page must not be recorded");
    }

    #[test]
    fn next_state_drops_pages_no_longer_listed() {
        // Page 2 disappeared at the source; it must fall out of the carried state.
        let summaries = vec![summary("1", Some("r1"))];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2".into());

        let (_to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev);
        assert_eq!(next.pages.keys().cloned().collect::<Vec<_>>(), ["1"]);
    }

    #[test]
    fn dry_run_report_writes_nothing() {
        // The dry-run report is pure output: it touches no filesystem state.
        let planned = vec![summary("1", Some("r1"))];
        report_dry_run(&planned, 3, true).unwrap();
        report_dry_run(&planned, 3, false).unwrap();
    }

    #[test]
    fn stale_pages_reports_cached_pages_missing_from_a_fresh_listing() {
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2".into());
        prev.pages.insert("3".into(), "r3".into());

        // Page 2 was deleted at the source; the fresh listing no longer carries it.
        let fresh = vec![summary("1", Some("r1")), summary("3", Some("r3-new"))];

        assert_eq!(stale_pages(&prev, &fresh), vec!["2".to_string()]);
    }

    #[test]
    fn stale_pages_is_empty_when_every_cached_page_still_listed() {
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2".into());

        let fresh = vec![summary("1", Some("r1-new")), summary("2", Some("r2"))];

        assert!(stale_pages(&prev, &fresh).is_empty());
    }

    #[test]
    fn stale_pages_is_empty_with_no_prior_state() {
        let fresh = vec![summary("1", Some("r1"))];
        assert!(stale_pages(&ConnectorState::default(), &fresh).is_empty());
    }

    #[test]
    fn stale_report_writes_nothing() {
        // The stale report is pure output: it touches no filesystem state.
        let stale = vec!["2".to_string()];
        report_stale(&stale, 3, true).unwrap();
        report_stale(&stale, 3, false).unwrap();
        report_stale(&[], 3, false).unwrap();
    }

    #[test]
    fn catch_up_across_runs_via_persisted_state() {
        use crate::connectors::state::{load_connector_state, save_connector_state};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-fake-main.json");

        // Run 1: empty state -> fetch all, then persist the refreshed baseline.
        let listing = vec![summary("1", Some("r1")), summary("2", Some("r1"))];
        let prev = load_connector_state(&path);
        let (planned, next) = plan_fetches(&listing, SyncMode::CatchUp, &prev);
        assert_eq!(fetched_ids(&planned), ["1", "2"]);
        // The ingest wrote coordinates, so the caller records the current version.
        let mut next = next;
        next.schema_version = elastane_core::COORDINATE_SCHEMA_VERSION;
        save_connector_state(&path, &next).unwrap();

        // Run 2: identical listing -> nothing changed, nothing to fetch.
        let prev = load_connector_state(&path);
        let (planned, _next) = plan_fetches(&listing, SyncMode::CatchUp, &prev);
        assert!(planned.is_empty(), "unchanged pages must not be re-fetched");

        // Run 3: page 2 bumped -> only page 2 re-fetched.
        let bumped = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let (planned, _next) = plan_fetches(&bumped, SyncMode::CatchUp, &prev);
        assert_eq!(fetched_ids(&planned), ["2"]);

        // A wiped cache falls back to fetching every page again, with no correctness loss.
        std::fs::remove_file(&path).unwrap();
        let prev = load_connector_state(&path);
        let (planned, _next) = plan_fetches(&bumped, SyncMode::CatchUp, &prev);
        assert_eq!(fetched_ids(&planned), ["1", "2"]);
    }

    fn fetched_ids(planned: &[PageSummary]) -> Vec<&str> {
        planned.iter().map(|s| s.source_page_id.as_str()).collect()
    }

    #[tokio::test]
    async fn resilient_fetch_skips_inaccessible_and_continues() {
        // Page 2 lost read access mid-run; the run fetches 1 and 3 and records 2.
        let connector = FakeConnector::unversioned(3, &["1", "2", "3"]).with_inaccessible(&["2"]);
        let planned = list_all_summaries(&connector).await.unwrap();

        let report = fetch_planned_resilient(&connector, &planned).await.unwrap();
        let ids: Vec<&str> = report
            .documents
            .iter()
            .map(|d| d.source_page_id.as_deref().unwrap())
            .collect();
        assert_eq!(ids, ["1", "3"]);
        assert_eq!(report.skipped, ["2"]);
    }

    #[tokio::test]
    async fn resilient_fetch_aborts_on_non_permission_error() {
        // A non-permission error is not a skip: it propagates and aborts the run.
        let connector = FakeConnector::unversioned(3, &["1", "2", "3"]).with_hard_fail(&["2"]);
        let planned = list_all_summaries(&connector).await.unwrap();

        let err = fetch_planned_resilient(&connector, &planned).await.unwrap_err();
        assert!(matches!(err, CliError::IngestWiki { .. }), "got: {err}");
    }

    #[tokio::test]
    async fn resilient_fetch_counts_restricted_pages() {
        let connector = FakeConnector::unversioned(3, &["1", "2", "3"]).with_restricted(&["1", "3"]);
        let planned = list_all_summaries(&connector).await.unwrap();

        let report = fetch_planned_resilient(&connector, &planned).await.unwrap();
        assert_eq!(report.documents.len(), 3);
        assert_eq!(report.restricted_pages, 2);
        assert!(report.skipped.is_empty());
    }

    #[test]
    fn reconcile_skipped_preserves_a_known_pages_prior_marker() {
        // plan_fetches already advanced page 2 to its new listing marker; a skip
        // must roll it back to the prior marker so the new body is never recorded
        // as ingested, and a mismatch re-fetches it when access returns.
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2-new"))];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2-old".into());

        let (_planned, mut next) = plan_fetches(&summaries, SyncMode::Bulk, &prev);
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2-new"));

        reconcile_skipped(&prev, &mut next, &["2".to_string()]);
        // Page 2 rolled back; page 1 untouched.
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2-old"));
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
    }

    #[test]
    fn reconcile_skipped_drops_a_never_seen_page() {
        // A page first seen this run that is immediately inaccessible has no prior
        // marker to keep, so its advanced marker is dropped (fetched again next run).
        let summaries = vec![summary("9", Some("r9"))];
        let (_planned, mut next) = plan_fetches(&summaries, SyncMode::Bulk, &ConnectorState::default());
        assert_eq!(next.pages.get("9").map(String::as_str), Some("r9"));

        reconcile_skipped(&ConnectorState::default(), &mut next, &["9".to_string()]);
        assert!(!next.pages.contains_key("9"));
    }

    #[test]
    fn run_summary_is_quiet_when_nothing_restricted_or_skipped() {
        let report = FetchReport {
            documents: vec![],
            skipped: vec![],
            restricted_pages: 0,
        };
        // Pure output: text and JSON both succeed without panicking.
        report_run_summary(&report, false).unwrap();
        report_run_summary(&report, true).unwrap();
    }

    #[test]
    fn run_summary_reports_restricted_and_skipped() {
        let report = FetchReport {
            documents: vec![],
            skipped: vec!["7".to_string()],
            restricted_pages: 2,
        };
        report_run_summary(&report, false).unwrap();
        report_run_summary(&report, true).unwrap();
    }

    type Recorded = std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>;

    /// A loopback server that records each POST's path and JSON body. It answers the resolve call with a shared layer
    /// and every other call with an empty batch result.
    fn recording_server(rt: &tokio::runtime::Runtime) -> (String, Recorded) {
        recording_server_answering(
            rt,
            r#"{"layer_id":"@shared/project/project=web","tier":"project","authorization":{"basis":"service-only"}}"#,
        )
    }

    /// [`recording_server`] with a chosen answer to the resolve call.
    fn recording_server_answering(rt: &tokio::runtime::Runtime, resolve_reply: &'static str) -> (String, Recorded) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let recorded: Recorded = Default::default();
        let sink = std::sync::Arc::clone(&recorded);
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let (head_len, body_len) = loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(str::to_owned))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length || n == 0 {
                            break (end + 4, length);
                        }
                    } else if n == 0 {
                        break (raw.len(), 0);
                    }
                };
                let head = String::from_utf8_lossy(&raw[..head_len]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let body = serde_json::from_slice(&raw[head_len..(head_len + body_len).min(raw.len())])
                    .unwrap_or(serde_json::Value::Null);
                sink.lock().unwrap().push((path.clone(), body));
                let reply = match path.as_str() {
                    "/route/resolve" => resolve_reply,
                    "/ingest/run-start" => r#"{"started_at_ms":1}"#,
                    "/ingest/run-complete" => r#"{"complete":true}"#,
                    _ => r#"{"results":[]}"#,
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (format!("http://{addr}"), recorded)
    }

    /// Resolves the route of a connector run against a recording server, as a run's pre-flight does.
    fn resolved(rt: &tokio::runtime::Runtime, transport: &Transport, setup: &ingest_route::RunSetup) -> RemoteRoute {
        rt.block_on(ingest_route::resolve_remote(
            RunKind::Wiki,
            transport,
            Some("s1"),
            setup,
            None,
        ))
        .unwrap()
    }

    fn fetched_docs(rt: &tokio::runtime::Runtime) -> Vec<SourceDocument> {
        let connector = FakeConnector::unversioned(2, &["1"]);
        rt.block_on(async {
            let summaries = list_all_summaries(&connector).await?;
            fetch_planned(&connector, &summaries).await
        })
        .unwrap()
    }

    #[test]
    fn a_connector_run_sends_the_routing_input_it_resolved() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server(&rt);
        let docs = fetched_docs(&rt);
        let transport = Transport::remote_static(base.clone(), None);
        let setup =
            ingest_route::plan_connector_run(Path::new("/nowhere/.elastane.toml"), &RouteFlags::default()).unwrap();

        let route = resolved(&rt, &transport, &setup);
        persist_remote(&rt, &transport, Some("s1"), &base, &route, &docs, &run_meta(), true).unwrap();

        let calls = recorded.lock().unwrap();
        let resolve = calls
            .iter()
            .find(|(path, _)| path == "/route/resolve")
            .expect("resolve call");
        assert_eq!(resolve.1["source"]["kind"], "not-a-git-source");
        let batch = calls
            .iter()
            .find(|(path, _)| path == "/memory/add-batch")
            .expect("batch call");
        assert_eq!(batch.1["routing"]["source"]["kind"], "not-a-git-source");
        assert_eq!(batch.1["routing"]["target_layer_id"], "@shared/project/project=web");
    }

    const LISTS: &str = r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"source_coordinates":true,"source_listings":true}"#;

    /// Opens a remote connector run over a recording server, as `begin` does after it connects.
    fn open_run(rt: tokio::runtime::Runtime, base: &str, purpose: RunPurpose) -> ConnectorRun {
        let transport = Transport::remote_static(base.to_string(), None);
        let setup =
            ingest_route::plan_connector_run(Path::new("/nowhere/.elastane.toml"), &RouteFlags::default()).unwrap();
        ConnectorRun::open_remote(
            rt,
            transport,
            Some("s1".to_string()),
            base.to_string(),
            &setup,
            run_meta(),
            true,
            purpose,
        )
        .unwrap()
    }

    fn paths(recorded: &Recorded) -> Vec<String> {
        recorded.lock().unwrap().iter().map(|(path, _)| path.clone()).collect()
    }

    fn list_of(ids: &[&str]) -> Vec<PageSummary> {
        ids.iter().map(|id| summary(id, Some("r1"))).collect()
    }

    #[test]
    fn a_run_stamps_its_start_before_the_walk_and_sends_its_listing_after_the_last_batch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server_answering(&rt, LISTS);
        let docs = fetched_docs(&rt);
        let mut run = open_run(rt, &base, RunPurpose::Listed);
        assert!(run.records_listing());
        assert!(run.records_coordinates());
        // The start is stamped at open, before the caller lists anything.
        assert_eq!(paths(&recorded), ["/route/resolve", "/ingest/run-start"]);

        run.persist(&docs).unwrap();
        let report = run
            .finish(&connector_listing(
                "fake",
                "wiki",
                "https://Wiki.Test:443/",
                &list_of(&["2", "1"]),
            ))
            .unwrap();
        assert!(report.recorded);
        assert_eq!(report.entries, 2);

        let calls = recorded.lock().unwrap();
        let order: Vec<&str> = calls.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(
            order,
            [
                "/route/resolve",
                "/ingest/run-start",
                "/memory/add-batch",
                "/ingest/run-complete",
                "/session/destroy"
            ]
        );
        let start = &calls[1].1;
        let complete = &calls[3].1;
        assert_eq!(start["run_uuid"], complete["run_uuid"]);
        assert_eq!(start["run_uuid"], calls[2].1["ingestion_run"]["run_uuid"]);
        assert_eq!(complete["routing"]["target_layer_id"], "alice");
        assert_eq!(complete["entries"], serde_json::json!([{"path": "1"}, {"path": "2"}]));
        let completion = &complete["completion"];
        assert_eq!(completion["kind"], "connector");
        assert_eq!(completion["source"], "fake:wiki");
        assert_eq!(completion["scope"], "");
        assert_eq!(completion["base_url"], "https://wiki.test");
        assert_eq!(
            (completion["total_pages"].as_u64(), completion["total_entries"].as_u64()),
            (Some(1), Some(2))
        );
    }

    #[test]
    fn a_run_that_fetched_nothing_still_sends_its_listing_and_writes_no_batch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server_answering(&rt, LISTS);
        let run = open_run(rt, &base, RunPurpose::Listed);
        run.finish(&connector_listing(
            "fake",
            "wiki",
            "https://wiki.test",
            &list_of(&["1"]),
        ))
        .unwrap();
        let order = paths(&recorded);
        assert!(order.contains(&"/ingest/run-complete".to_string()), "{order:?}");
        assert!(!order.contains(&"/memory/add-batch".to_string()), "{order:?}");
    }

    #[test]
    fn an_empty_valid_listing_is_one_empty_page_that_completes() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server_answering(&rt, LISTS);
        let run = open_run(rt, &base, RunPurpose::Listed);
        let report = run
            .finish(&connector_listing("fake", "wiki", "https://wiki.test", &[]))
            .unwrap();
        assert!(report.recorded);
        let calls = recorded.lock().unwrap();
        let complete = calls.iter().find(|(path, _)| path == "/ingest/run-complete").unwrap();
        assert_eq!(complete.1["entries"], serde_json::json!([]));
        assert_eq!(complete.1["completion"]["total_entries"], 0);
    }

    #[test]
    fn a_server_that_does_not_say_it_takes_listings_gets_the_ingest_and_no_listing() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        const SILENT: &str = r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"}}"#;
        let (base, recorded) = recording_server_answering(&rt, SILENT);
        let docs = fetched_docs(&rt);
        let mut run = open_run(rt, &base, RunPurpose::Listed);
        assert!(!run.records_listing());
        assert!(!run.records_coordinates());
        run.persist(&docs).unwrap();
        let report = run
            .finish(&connector_listing(
                "fake",
                "wiki",
                "https://wiki.test",
                &list_of(&["1"]),
            ))
            .unwrap();
        assert!(!report.recorded);
        assert_eq!(
            report.reason.as_deref(),
            Some("the server does not take source listings")
        );
        let order = paths(&recorded);
        assert!(order.contains(&"/memory/add-batch".to_string()), "{order:?}");
        assert!(!order.iter().any(|path| path.starts_with("/ingest/run-")), "{order:?}");
    }

    #[test]
    fn a_dry_run_makes_the_pre_flight_call_and_sends_no_start_and_no_listing() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server_answering(&rt, LISTS);
        let run = open_run(rt, &base, RunPurpose::DryRun);
        assert!(run.records_coordinates(), "the pre-flight still answers");
        assert!(!run.records_listing());
        drop(run);
        let order = paths(&recorded);
        assert_eq!(order, ["/route/resolve", "/session/destroy"]);
    }

    /// The `cites` of the one item a connector run posted, or `None` when the item carries no such key.
    fn posted_cites(rt: &tokio::runtime::Runtime, resolve_reply: &'static str) -> Option<serde_json::Value> {
        let (base, recorded) = recording_server_answering(rt, resolve_reply);
        let mut docs = fetched_docs(rt);
        let body = "See [[other page]] and [x](x.md).".to_string();
        docs[0].sections[0].content = body.clone();
        docs[0].sections[0].chunks[0].body = body;
        let transport = Transport::remote_static(base.clone(), None);
        let setup =
            ingest_route::plan_connector_run(Path::new("/nowhere/.elastane.toml"), &RouteFlags::default()).unwrap();

        let route = resolved(rt, &transport, &setup);
        persist_remote(rt, &transport, Some("s1"), &base, &route, &docs, &run_meta(), true).unwrap();

        let calls = recorded.lock().unwrap();
        let batch = calls
            .iter()
            .find(|(path, _)| path == "/memory/add-batch")
            .expect("batch call");
        batch.1["items"][0]["metadata"].get("cites").cloned()
    }

    #[test]
    fn connector_chunks_carry_cites_only_when_the_server_says_it_scans_them() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        const SCANS: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"scans_cites":true}"#;
        let cites = posted_cites(&rt, SCANS).expect("a scanning server gets cites");
        // A connector page has no path, so its `.md` link has no target. A wiki-link keeps its name.
        assert_eq!(cites[0]["target"], "other page");
        assert_eq!(cites[0]["syntax"], "wiki");
        assert_eq!(cites[1]["target"], serde_json::Value::Null);
        assert_eq!(cites[1]["raw"], "[x](x.md)");

        // An answer without the field gets none, as does one that says no.
        const SILENT: &str = r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"}}"#;
        assert_eq!(posted_cites(&rt, SILENT), None);
        const NO: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"scans_cites":false}"#;
        assert_eq!(posted_cites(&rt, NO), None);
    }

    #[test]
    fn a_connector_target_tier_reaches_the_resolve_call_and_every_batch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (base, recorded) = recording_server(&rt);
        let docs = fetched_docs(&rt);
        let transport = Transport::remote_static(base.clone(), None);
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join(".elastane.toml");
        std::fs::write(&config, "[project.selectors]\nproject = \"web\"\n").unwrap();
        let flags = RouteFlags {
            branch: None,
            target_tier: Some("project".to_string()),
        };
        let setup = ingest_route::plan_connector_run(&config, &flags).unwrap();

        let route = resolved(&rt, &transport, &setup);
        persist_remote(&rt, &transport, Some("s1"), &base, &route, &docs, &run_meta(), true).unwrap();

        let calls = recorded.lock().unwrap();
        let resolve = calls
            .iter()
            .find(|(path, _)| path == "/route/resolve")
            .expect("resolve call");
        assert_eq!(resolve.1["source"]["kind"], "target-tier");
        assert_eq!(resolve.1["source"]["tier"], "project");
        let batch = calls
            .iter()
            .find(|(path, _)| path == "/memory/add-batch")
            .expect("batch call");
        assert_eq!(batch.1["routing"]["source"]["tier"], "project");
    }

    #[test]
    fn a_connector_run_records_its_target_tier_in_the_audit_argv() {
        let flags = RouteFlags {
            branch: None,
            target_tier: Some("project".to_string()),
        };
        let argv = audited_argv(vec!["ingest-wiki".to_string(), "--bulk".to_string()], &flags);
        assert_eq!(argv, ["ingest-wiki", "--bulk", "--target-tier", "project"]);
        assert_eq!(
            audited_argv(vec!["ingest-wiki".to_string()], &RouteFlags::default()),
            ["ingest-wiki"]
        );
    }

    #[test]
    fn persisting_a_connector_run_is_idempotent() {
        // A plain (non-tokio) test: the persistence core spins up its own runtime
        // for the async scan step, so it must not run inside another runtime.
        let tmp = tempfile::tempdir().unwrap();
        // Initialize the database on disk (and release its lock) so the
        // persistence core can re-open it through `open_existing`.
        crate::transport::ensure_database_exists(tmp.path()).unwrap();

        let connector = FakeConnector::unversioned(2, &["1", "2", "3"]);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let docs = rt
            .block_on(async {
                let summaries = list_all_summaries(&connector).await?;
                fetch_planned(&connector, &summaries).await
            })
            .unwrap();
        drop(rt);
        assert_eq!(docs.len(), 3);

        let run = run_meta();

        // First run writes one Memory per page.
        let first = ingest_docs::persist_documents_local(tmp.path(), &docs, &run, None, true).unwrap();
        assert_eq!(first.processed, 3);
        assert_eq!(first.chunk_count, 3);
        let layer_id = first.layer_id.clone();
        // The result holds the open manager (and its lock); release it before the
        // second run so `open_existing` can re-acquire.
        drop(first);

        // A repeat run re-derives the same deterministic IDs, so the service
        // upserts each page in place rather than inserting a duplicate.
        let second = ingest_docs::persist_documents_local(tmp.path(), &docs, &run, None, true).unwrap();
        assert_eq!(second.processed, 3);
        drop(second);

        // Exactly one Memory node per page survives both runs — the deterministic
        // page-ID identity is what makes a repeated run idempotent.
        let manager = crate::transport::open_existing(tmp.path()).unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer(layer_id.as_str()).unwrap();
        let page_nodes = layer
            .list_canonical_ids()
            .unwrap()
            .into_iter()
            .filter(|c| c.starts_with("ingest:doc:fake:"))
            .count();
        assert_eq!(page_nodes, 3, "re-running must not duplicate page memories");
    }
}
