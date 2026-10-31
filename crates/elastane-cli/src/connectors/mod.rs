//! In-process connector interface for external wiki / knowledge-base systems.
//!
//! A connector fetches pages from a source API, normalizes each into the shared
//! [`SourceDocument`] shape, and hands it to the same in-process ingestion
//! service the Markdown path uses — no second binary, no loopback HTTP, one
//! credential path. This module defines the interface and its output types; each
//! concrete connector is a submodule behind its own Cargo feature, so a build
//! carries only the connectors it enables. The interface itself is always
//! compiled; it carries `#[allow(dead_code)]` until a connector or the
//! `--from-json` runner drives it — the same staged-scaffold pattern used
//! elsewhere in the crate.
#![allow(dead_code)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::CliResult;
use crate::source_document::SourceDocument;

/// The MediaWiki connector — the first concrete implementation, behind the
/// `connector-mediawiki` feature so it can be dropped from a build that does not
/// need it. The implementation lands in later work; the slot establishes the
/// per-connector feature-gating pattern.
#[cfg(feature = "connector-mediawiki")]
pub(crate) mod mediawiki;

/// The Confluence connector — the second concrete implementation, behind the
/// `connector-confluence` feature so it can be dropped from a build that does not
/// need it. The module currently carries its auth and REST client foundation;
/// listing, normalization, and the `Connector` trait impl land in later work.
#[cfg(feature = "connector-confluence")]
pub(crate) mod confluence;

/// The connector runner: drives any [`Connector`] to collect normalized documents
/// and persists them through the shared in-process ingestion service. Always
/// compiled — it is connector-agnostic.
pub(crate) mod runner;

/// Disposable per-connector sync state (cursor/revision cache) under the XDG
/// cache, the optimization that lets catch-up skip unchanged pages.
pub(crate) mod state;

/// Opaque, connector-defined pagination/sync token.
///
/// The driver treats it as a black box: it passes the value back into
/// [`Connector::list_pages`] to resume listing and serializes it as disposable
/// XDG sync state. Only the connector that minted it interprets its contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Cursor(pub(crate) String);

/// A lightweight listing entry: enough source-version metadata to decide whether
/// a page needs to be (re)fetched without pulling its full body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageSummary {
    /// Stable source page ID — the keying field [`Connector::fetch_page`] takes
    /// and the page-ID identity form embeds.
    pub source_page_id: String,
    /// Page title, when the listing exposes it. Metadata only.
    pub title: Option<String>,
    /// Source-reported last-modified marker, when available.
    pub updated_at: Option<String>,
    /// Source-reported revision/version marker, when available.
    pub revision_id: Option<String>,
}

/// One page of listing results plus the cursor to resume from.
///
/// `next_cursor` is `None` once listing is exhausted; this is the idiomatic form
/// of a `current_cursor()` accessor — the connector reports where it left off as
/// part of the result rather than via a separate stateful call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PageListing {
    pub pages: Vec<PageSummary>,
    pub next_cursor: Option<Cursor>,
}

/// A source system Elastane can ingest from.
///
/// Implementors fetch and normalize; the ingestion core owns canonical-ID
/// construction, chunking policy, staleness handling, secret scanning, and
/// persistence, so a connector never re-implements those.
#[async_trait]
pub(crate) trait Connector: Send + Sync {
    /// Stable origin tag for this source. It is a keying field of the page-ID
    /// identity form and the basis of per-connector sync-state filenames, so it
    /// must be stable across runs.
    fn source_system(&self) -> &str;

    /// List one page of pages, resuming from `cursor` when supplied (`None`
    /// starts from the beginning). The returned [`PageListing::next_cursor`]
    /// drives the next call.
    async fn list_pages(&self, cursor: Option<Cursor>) -> CliResult<PageListing>;

    /// Fetch one page by its stable source ID and normalize it into the shared
    /// [`SourceDocument`] shape (Markdown body rendered, sections populated via
    /// the shared chunker).
    async fn fetch_page(&self, page_id: &str) -> CliResult<SourceDocument>;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// An in-memory connector that pages through a fixed set of summaries and
    /// returns a minimal document per page. It exercises the trait contract:
    /// object-safe async dispatch, cursor-driven pagination, and `SourceDocument`
    /// output.
    struct FakeConnector {
        page_size: usize,
        summaries: Vec<PageSummary>,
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
            let end = (start + self.page_size).min(self.summaries.len());
            let next_cursor = (end < self.summaries.len()).then(|| Cursor(end.to_string()));
            Ok(PageListing {
                pages: self.summaries[start..end].to_vec(),
                next_cursor,
            })
        }

        async fn fetch_page(&self, page_id: &str) -> CliResult<SourceDocument> {
            Ok(SourceDocument {
                source_system: self.source_system().to_string(),
                source_collection: "wiki".to_string(),
                source_page_id: Some(page_id.to_string()),
                source_url: None,
                title: None,
                source_dir: String::new(),
                relative_path: String::new(),
                updated_at: None,
                revision_id: None,
                content_hash: "h".to_string(),
                frontmatter: BTreeMap::new(),
                sections: vec![],
                coordinates: None,
            })
        }
    }

    fn summary(id: &str) -> PageSummary {
        PageSummary {
            source_page_id: id.to_string(),
            title: None,
            updated_at: None,
            revision_id: None,
        }
    }

    #[tokio::test]
    async fn list_pages_walks_every_page_via_cursor() {
        let connector = FakeConnector {
            page_size: 2,
            summaries: vec![summary("a"), summary("b"), summary("c"), summary("d"), summary("e")],
        };

        // Drive the connector through dynamic dispatch to prove object safety.
        let connector: Box<dyn Connector> = Box::new(connector);

        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<Cursor> = None;
        loop {
            let listing = connector.list_pages(cursor).await.unwrap();
            seen.extend(listing.pages.into_iter().map(|p| p.source_page_id));
            match listing.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        assert_eq!(seen, ["a", "b", "c", "d", "e"]);
    }

    #[tokio::test]
    async fn fetch_page_returns_normalized_document() {
        let connector = FakeConnector {
            page_size: 1,
            summaries: vec![summary("p1")],
        };
        let doc = connector.fetch_page("p1").await.unwrap();
        assert_eq!(doc.source_system, "fake");
        assert_eq!(doc.source_page_id.as_deref(), Some("p1"));
    }
}
