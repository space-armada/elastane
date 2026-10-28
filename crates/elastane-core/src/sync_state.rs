use serde::{Deserialize, Serialize};

use crate::LayerId;

/// Identity of one independently checkpointed sync stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncKey {
    pub source_db_id: String,
    pub source_layer: LayerId,
    pub target_db_id: String,
    pub target_layer: LayerId,
    /// None identifies the one-shot stream, including when a configured rule is named one-shot.
    pub rule_id: Option<String>,
}

/// The source event used to detect a timeline fork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncCheckpoint {
    pub entry_id: u64,
    pub timestamp_ms: i64,
    pub action: String,
    pub entity_id: String,
}

/// Database-ID keyed cursor, separate from legacy instance-keyed rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSyncCursor {
    pub key: SyncKey,
    pub checkpoint: Option<SyncCheckpoint>,
    pub updated_at_ms: i64,
}

/// Source identity for matching current and legacy imported copies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncProvenanceFilter {
    pub source_db_id: String,
    pub source_instance: String,
    pub source_layer: LayerId,
}
