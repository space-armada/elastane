//! Layer implementations for the elastane layered knowledge system.
//!
//! This crate provides concrete [`Layer`](elastane_core::Layer) implementations
//! backed by [Grafeo](grafeo) databases.
//!
//! [`SeparateDbLayer`] is the sole implementation. Each layer owns a dedicated
//! database, giving natural isolation for search and index APIs.

mod error;
mod separate_db_layer;

pub use error::{Error, Result};
pub use separate_db_layer::{
    AGREEMENT_PROVENANCE_KEYS, ORIGIN_PROVENANCE_KEYS, PROVENANCE_PUBLISHED_AT, PROVENANCE_PUBLISHED_BY,
    PROVENANCE_PUBLISHED_FROM_LAYER, SeparateDbLayer,
};
