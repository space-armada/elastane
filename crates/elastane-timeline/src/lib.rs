//! Timeline and changelog infrastructure for the elastane layered knowledge system.
//!
//! This crate builds on Grafeo's CDC (Change Data Capture) to provide a
//! queryable audit trail of all mutations across layers.

mod epoch_map;
mod error;
mod timeline;
mod types;

pub use epoch_map::EpochTimestampMap;
pub use error::{Error, Result};
pub use timeline::{AUDIT_ONLY_LABEL, FED_LABEL, Timeline};
pub use types::{ChangeAction, ChangelogEntry, EntityKind, EntryOperator, OperatorSource, WriteProvenance};
