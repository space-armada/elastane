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

use std::path::Path;

use elastane_protocol::IngestionRunMeta;

use super::state::ConnectorState;
use super::{Connector, Cursor, PageSummary};
use crate::CliResult;
use crate::ingest_docs::{self, LocalPersistResult, RemotePersistResult};
use crate::source_document::SourceDocument;
use crate::transport::{self, ResolvedInstance};

/// Whether a connector run re-fetches every page or only those changed since the
/// last run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncMode {
    /// Fetch and re-ingest every listed page. Idempotent under deterministic IDs.
    Bulk,
    /// Fetch only pages that are new or whose revision marker changed.
    CatchUp,
}

/// How [`plan_fetches`] folds the current listing into the next sync state.
///
/// The distinction turns on whether the listing is *complete* — does it cover
/// every page that currently exists at the source?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatePolicy {
    /// Rebuild the next state from this listing alone. Correct only for a
    /// complete listing (a full re-list, or a source listed in its entirety
    /// every run): a page absent from the listing is a deletion and rightly
    /// drops out of state.
    Rebuild,
    /// Merge this listing onto the previous state, updating the pages it carries
    /// and preserving the rest. Correct for a *partial* listing — a windowed
    /// catch-up that only returns recently-changed pages — where an absent page
    /// means "outside the window", not "deleted". Retirement is handled solely
    /// by the full-sweep prune, never by a windowed catch-up.
    Merge,
}

/// Walk a connector's listing to exhaustion, returning every page summary in
/// listing order without fetching any body.
///
/// Listing from a `None` cursor until `next_cursor == None` is the cheap,
/// metadata-only half of a run: it carries enough per-page version information
/// (revision/updated markers) to decide which pages actually need their full body
/// re-fetched.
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
/// marker. [`StatePolicy`] decides how the next state is folded from this listing:
/// [`StatePolicy::Rebuild`] starts empty so a page absent from a complete listing
/// drops out (a deletion), while [`StatePolicy::Merge`] starts from `prev` so a
/// page absent from a *partial* (windowed) listing is preserved. `last_sync` is
/// owned by the caller, which stamps it after a successful run.
pub(crate) fn plan_fetches(
    summaries: &[PageSummary],
    mode: SyncMode,
    prev: &ConnectorState,
    policy: StatePolicy,
) -> (Vec<PageSummary>, ConnectorState) {
    let mut to_fetch: Vec<PageSummary> = Vec::new();
    let mut next = match policy {
        StatePolicy::Rebuild => ConnectorState::default(),
        StatePolicy::Merge => prev.clone(),
    };
    for summary in summaries {
        let marker = staleness_marker(summary);
        let needs_fetch = match (mode, marker) {
            // Bulk re-fetches everything; a markerless page can never be skipped.
            (SyncMode::Bulk, _) | (SyncMode::CatchUp, None) => true,
            // Catch-up skips a page only when its marker matches the stored one.
            (SyncMode::CatchUp, Some(m)) => prev.pages.get(&summary.source_page_id).map(String::as_str) != Some(m),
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

/// Persist already-normalized documents to the resolved target instance, reusing
/// the shared persistence cores.
///
/// The whole batch rides under one minted ingestion run. The target is resolved
/// with the project's standard precedence (the `--instance` flag, then
/// `ELASTANE_INSTANCE`, then project config, then `local://default`); a local
/// target persists in-process and a remote target posts to `/memory/add-batch`.
/// No sync state is written — a connector run is a full, idempotent re-list.
pub(crate) fn ingest_documents(
    docs: &[SourceDocument],
    instance_override: Option<&str>,
    config_path: &Path,
    argv_subset: Vec<String>,
    json: bool,
) -> CliResult<()> {
    let instance_str = match instance_override {
        Some(inst) => inst.to_string(),
        None => transport::resolve_instance(Some(config_path))?,
    };
    let target = transport::resolve_instance_target(&instance_str)?;

    // One run UUID per invocation; connectors have no source repository revision.
    let ingestion_run = IngestionRunMeta {
        run_uuid: uuid::Uuid::new_v4().to_string(),
        source_repo_revision: None,
        argv: argv_subset,
    };

    match target {
        ResolvedInstance::Local { db_dir } => {
            // `persist_documents_local` spins up its own runtime for the async scan
            // step, so it is called from this synchronous context — never from
            // inside a `block_on`, which would panic on a nested runtime.
            let result = ingest_docs::persist_documents_local(&db_dir, docs, &ingestion_run, json)?;
            report_local(&result, json)
        }
        ResolvedInstance::Remote { base_url } => {
            let runtime = tokio::runtime::Runtime::new().map_err(|e| crate::CliError::IngestWiki {
                reason: format!("failed to create tokio runtime: {e}"),
            })?;
            let result = runtime.block_on(ingest_docs::persist_documents_remote(
                &instance_str,
                &base_url,
                config_path,
                docs,
                &ingestion_run,
                json,
            ))?;
            report_remote(&result, json)
        }
    }
}

/// Report a completed local connector ingest.
fn report_local(result: &LocalPersistResult, json: bool) -> CliResult<()> {
    if json {
        let report = serde_json::json!({
            "persisted": true,
            "documents": result.processed,
            "chunks": result.chunk_count,
            "already_ingested": result.already_ingested,
        });
        print_json(&report)
    } else {
        println!(
            "\nDone: {} document(s), {} chunk(s) ingested, {} already ingested.",
            result.processed, result.chunk_count, result.already_ingested
        );
        Ok(())
    }
}

/// Report a completed remote connector ingest.
fn report_remote(result: &RemotePersistResult, json: bool) -> CliResult<()> {
    if json {
        let report = serde_json::json!({
            "persisted": true,
            "documents": result.processed,
            "chunks": result.chunk_count,
            "already_ingested": result.already_ingested,
            "sub_batches_sent": result.sub_batches,
        });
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
    }

    impl FakeConnector {
        /// Build a connector whose pages carry no revision marker (always-fetch).
        fn unversioned(page_size: usize, ids: &[&str]) -> Self {
            Self {
                page_size,
                pages: ids.iter().map(|id| ((*id).to_string(), None)).collect(),
            }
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
                    }],
                }],
            };
            crate::source_document::assign_canonical_ids(&mut doc).unwrap();
            Ok(doc)
        }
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

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::Bulk, &prev, StatePolicy::Rebuild);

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
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2-old".into());

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);

        assert_eq!(fetched_ids(&to_fetch), ["2", "3"]);
        // Next state reflects the current listing for every page, changed or not.
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2-new"));
        assert_eq!(next.pages.get("3").map(String::as_str), Some("r3"));
    }

    #[test]
    fn catch_up_with_empty_state_fetches_all() {
        // The cache-wipe case: no prior state means every page reads as new.
        let summaries = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let (to_fetch, _next) = plan_fetches(
            &summaries,
            SyncMode::CatchUp,
            &ConnectorState::default(),
            StatePolicy::Rebuild,
        );
        assert_eq!(fetched_ids(&to_fetch), ["1", "2"]);
    }

    #[test]
    fn catch_up_always_fetches_markerless_pages() {
        // A source that exposes no revision/updated marker can never be proven
        // fresh, so the page is fetched every run and never recorded in state.
        let summaries = vec![summary("1", None)];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "stale".into());

        let (to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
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

        let (_to_fetch, next) = plan_fetches(&summaries, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
        assert_eq!(next.pages.keys().cloned().collect::<Vec<_>>(), ["1"]);
    }

    #[test]
    fn merge_preserves_pages_outside_a_windowed_listing() {
        // A windowed catch-up lists only the recently-changed page 2; pages 1 and
        // 3 are unchanged and outside the window. Merge must keep their markers
        // rather than read their absence as a deletion.
        let windowed = vec![summary("2", Some("r2-new"))];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2-old".into());
        prev.pages.insert("3".into(), "r3".into());

        let (to_fetch, next) = plan_fetches(&windowed, SyncMode::CatchUp, &prev, StatePolicy::Merge);

        // Only the page in the window, whose marker changed, is fetched.
        assert_eq!(fetched_ids(&to_fetch), ["2"]);
        // The window page advances; the out-of-window pages are preserved.
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2-new"));
        assert_eq!(next.pages.get("3").map(String::as_str), Some("r3"));
    }

    #[test]
    fn merge_skips_an_unchanged_page_inside_the_window() {
        // A page can fall inside the lastmodified window yet be unchanged (date
        // granularity, overlap). Its matching marker means no re-fetch.
        let windowed = vec![summary("2", Some("r2"))];
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.pages.insert("2".into(), "r2".into());

        let (to_fetch, next) = plan_fetches(&windowed, SyncMode::CatchUp, &prev, StatePolicy::Merge);

        assert!(to_fetch.is_empty(), "unchanged in-window page must not be re-fetched");
        // State is unchanged: the window page kept its marker, page 1 preserved.
        assert_eq!(next.pages.get("1").map(String::as_str), Some("r1"));
        assert_eq!(next.pages.get("2").map(String::as_str), Some("r2"));
    }

    #[test]
    fn merge_carries_prior_last_sync_forward() {
        // Merge clones the prior state, so the caller's `last_sync` survives a run
        // that the caller has not yet restamped.
        let mut prev = ConnectorState::default();
        prev.pages.insert("1".into(), "r1".into());
        prev.last_sync = Some(1_700_000_000);

        let (_to_fetch, next) = plan_fetches(&[], SyncMode::CatchUp, &prev, StatePolicy::Merge);
        assert_eq!(next.last_sync, Some(1_700_000_000));
    }

    #[test]
    fn dry_run_report_writes_nothing() {
        // The dry-run report is pure output: it touches no filesystem state.
        let planned = vec![summary("1", Some("r1"))];
        report_dry_run(&planned, 3, true).unwrap();
        report_dry_run(&planned, 3, false).unwrap();
    }

    #[test]
    fn catch_up_across_runs_via_persisted_state() {
        use crate::connectors::state::{load_connector_state, save_connector_state};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-fake-main.json");

        // Run 1: empty state -> fetch all, then persist the refreshed baseline.
        let listing = vec![summary("1", Some("r1")), summary("2", Some("r1"))];
        let prev = load_connector_state(&path);
        let (planned, next) = plan_fetches(&listing, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
        assert_eq!(fetched_ids(&planned), ["1", "2"]);
        save_connector_state(&path, &next).unwrap();

        // Run 2: identical listing -> nothing changed, nothing to fetch.
        let prev = load_connector_state(&path);
        let (planned, _next) = plan_fetches(&listing, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
        assert!(planned.is_empty(), "unchanged pages must not be re-fetched");

        // Run 3: page 2 bumped -> only page 2 re-fetched.
        let bumped = vec![summary("1", Some("r1")), summary("2", Some("r2"))];
        let (planned, _next) = plan_fetches(&bumped, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
        assert_eq!(fetched_ids(&planned), ["2"]);

        // A wiped cache falls back to a full re-list with no correctness loss.
        std::fs::remove_file(&path).unwrap();
        let prev = load_connector_state(&path);
        let (planned, _next) = plan_fetches(&bumped, SyncMode::CatchUp, &prev, StatePolicy::Rebuild);
        assert_eq!(fetched_ids(&planned), ["1", "2"]);
    }

    fn fetched_ids(planned: &[PageSummary]) -> Vec<&str> {
        planned.iter().map(|s| s.source_page_id.as_str()).collect()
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
        let first = ingest_docs::persist_documents_local(tmp.path(), &docs, &run, true).unwrap();
        assert_eq!(first.processed, 3);
        assert_eq!(first.chunk_count, 3);
        let layer_id = first.layer_id.clone();
        // The result holds the open manager (and its lock); release it before the
        // second run so `open_existing` can re-acquire.
        drop(first);

        // A repeat run re-derives the same deterministic IDs, so the service
        // upserts each page in place rather than inserting a duplicate.
        let second = ingest_docs::persist_documents_local(tmp.path(), &docs, &run, true).unwrap();
        assert_eq!(second.processed, 3);
        drop(second);

        // Exactly one Memory node per page survives both runs — the deterministic
        // page-ID identity is what makes the re-list idempotent.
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
