//! MediaWiki connector.
//!
//! Compiled only when the `connector-mediawiki` feature is enabled. This is the
//! per-connector slot that proves the feature-gating pattern; the concrete
//! [`Connector`](super::Connector) implementation — page listing, revision
//! fetch, and wikitext/HTML → Markdown normalization — lands in later work.
#![allow(dead_code)]
