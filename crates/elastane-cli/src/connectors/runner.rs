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
//! The two halves are kept separate on purpose. [`collect_documents`] is
//! connector-generic (it drives the trait, not any one source), and
//! [`ingest_documents`] is document-generic (it persists any normalized batch,
//! whether it came from a live connector or the `--from-json` escape hatch).
//! Catch-up/staleness and dry-run modes are layered on top of these in later
//! work; this module does the full bulk fetch-and-persist.

use std::path::Path;

use elastane_protocol::IngestionRunMeta;

use super::{Connector, Cursor};
use crate::CliResult;
use crate::ingest_docs::{self, LocalPersistResult, RemotePersistResult};
use crate::source_document::SourceDocument;
use crate::transport::{self, ResolvedInstance};

/// Walk a connector to completion, returning every page normalized into a
/// [`SourceDocument`] in listing order.
///
/// Listing pages from a `None` cursor to exhaustion (`next_cursor == None`) and
/// fetching each summary's full page is the bulk re-list every run performs:
/// it is idempotent under the deterministic page-ID identity, so a repeat run
/// re-derives the same canonical IDs and the ingestion service upserts them in
/// place. Skipping unchanged pages by revision marker is a later optimization,
/// not a correctness requirement.
pub(crate) async fn collect_documents(connector: &dyn Connector) -> CliResult<Vec<SourceDocument>> {
    let mut documents: Vec<SourceDocument> = Vec::new();
    let mut cursor: Option<Cursor> = None;
    loop {
        let listing = connector.list_pages(cursor).await?;
        for summary in &listing.pages {
            let doc = connector.fetch_page(&summary.source_page_id).await?;
            documents.push(doc);
        }
        match listing.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(documents)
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

    /// A connector that pages through a fixed set of page IDs and returns a
    /// one-section document per page. Page-keyed identity means a repeat run
    /// re-derives the same canonical IDs.
    struct FakeConnector {
        page_size: usize,
        page_ids: Vec<String>,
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
            let end = (start + self.page_size).min(self.page_ids.len());
            let next_cursor = (end < self.page_ids.len()).then(|| Cursor(end.to_string()));
            let pages = self.page_ids[start..end]
                .iter()
                .map(|id| PageSummary {
                    source_page_id: id.clone(),
                    title: None,
                    updated_at: None,
                    revision_id: None,
                })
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
    async fn collect_documents_walks_and_fetches_every_page() {
        let connector = FakeConnector {
            page_size: 2,
            page_ids: vec!["1".into(), "2".into(), "3".into(), "4".into(), "5".into()],
        };
        let connector: Box<dyn Connector> = Box::new(connector);

        let docs = collect_documents(connector.as_ref()).await.unwrap();

        let ids: Vec<&str> = docs.iter().map(|d| d.source_page_id.as_deref().unwrap()).collect();
        assert_eq!(ids, ["1", "2", "3", "4", "5"]);
        // Every page normalized to a document carrying page-ID-form chunk identity.
        for doc in &docs {
            let cid = &doc.sections[0].chunks[0].canonical_id;
            assert!(cid.starts_with("ingest:doc:fake:"), "unexpected id: {cid}");
        }
    }

    #[test]
    fn persisting_a_connector_run_is_idempotent() {
        // A plain (non-tokio) test: the persistence core spins up its own runtime
        // for the async scan step, so it must not run inside another runtime.
        let tmp = tempfile::tempdir().unwrap();
        // Initialize the database on disk (and release its lock) so the
        // persistence core can re-open it through `open_existing`.
        crate::transport::ensure_database_exists(tmp.path()).unwrap();

        let connector = FakeConnector {
            page_size: 2,
            page_ids: vec!["1".into(), "2".into(), "3".into()],
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let docs = rt.block_on(collect_documents(&connector)).unwrap();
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
