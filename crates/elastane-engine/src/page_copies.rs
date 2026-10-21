//! Operator-facing report of page-owned IDs that consensus already materialized.
//!
//! Consensus once promoted document sections one at a time. Those copies sit in parent layers under page-owned IDs.
//! They go stale, because rematerialization is not wired, and a page view would show them as a page version. This
//! report finds them so an operator can remove them. It is read-only.
//!
//! Two signals find a copy. The import stamps `_provenance_materialization_type = "consensus"` on the node. A later
//! content change drops the provenance keys, so the report also reads the timeline for a materialize entry that
//! targeted the layer. A live page-owned node found by either signal is a copy.
//!
//! The timeline signal ignores a node whose `last_ingested_at` is later than the entry. An operator who removes a
//! copy and ingests the source into that layer gets a fresh node, and the old entry must not flag it.

use std::collections::HashMap;
use std::time::UNIX_EPOCH;

use elastane_core::{LayerId, is_page_owned_id};
use elastane_timeline::{ChangeAction, Timeline};
use grafeo::Value;
use serde::Serialize;

use crate::{Error, LayerStack, Result};

/// Signal: the node still carries consensus provenance.
pub const SIGNAL_PROVENANCE: &str = "provenance";

/// Signal: the timeline records a materialize into this layer for the ID.
pub const SIGNAL_TIMELINE: &str = "timeline";

const PROVENANCE_TYPE_KEY: &str = "_provenance_materialization_type";
const PROVENANCE_FROM_KEY: &str = "_provenance_materialized_from";
const CONSENSUS_TYPE: &str = "consensus";
const INGESTED_AT_KEY: &str = "last_ingested_at";

/// One live node under a page-owned ID that consensus materialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PageCopy {
    pub layer: String,
    pub canonical_id: String,
    /// Which signals found the copy: `provenance`, `timeline`, or both.
    pub signals: Vec<String>,
    /// The layers the copy was materialized from, comma-separated. Absent when neither signal records them.
    pub materialized_from: Option<String>,
}

/// Lists the materialized section copies in `layer_ids`, sorted by `(layer, canonical_id)`.
///
/// Without a timeline only the provenance signal runs. A direct-DB read, so it applies the `retired_at` filter itself.
pub fn list_page_copies(
    stack: &LayerStack,
    timeline: Option<&Timeline>,
    layer_ids: &[String],
) -> Result<Vec<PageCopy>> {
    let mut copies = Vec::new();

    for layer_id in layer_ids {
        let layer = stack.get_layer(layer_id).ok_or_else(|| Error::LayerNotFound {
            id: layer_id.to_owned(),
        })?;

        let result = layer.execute_query_with_params(
            &format!(
                "MATCH (n) WHERE n.canonical_id IS NOT NULL AND n.retired_at IS NULL \
                 RETURN n.canonical_id, n.{PROVENANCE_TYPE_KEY}, n.{PROVENANCE_FROM_KEY}, n.{INGESTED_AT_KEY}"
            ),
            HashMap::new(),
        )?;

        // The newest materialize entry per ID: its sources and its time in ms. Read once per layer.
        let mut timeline_entries: HashMap<String, (String, i64)> = HashMap::new();
        if let Some(timeline) = timeline {
            let lid = LayerId::new(layer_id)?;
            for entry in timeline.query_layer(&lid, UNIX_EPOCH).map_err(Error::Timeline)? {
                if let ChangeAction::Materialize { sources, target } = &entry.action
                    && target == &lid
                    && is_page_owned_id(&entry.entity_id)
                {
                    let joined = sources.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",");
                    let at_ms = entry
                        .timestamp
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    timeline_entries.insert(entry.entity_id.clone(), (joined, at_ms));
                }
            }
        }

        for row in result.rows() {
            let Some(Value::String(id)) = row.first() else {
                continue;
            };
            let id = id.to_string();
            if !is_page_owned_id(&id) {
                continue;
            }
            let by_provenance = matches!(
                row.get(1),
                Some(Value::String(t)) if t.as_str() == CONSENSUS_TYPE
            );
            // The entry only speaks for a node nobody has written since. A re-ingest stamps `last_ingested_at`, so a
            // stamp later than the entry means the node is a fresh write, not the copy. A node with no stamp stays
            // flagged, because nothing says it was rewritten.
            let ingested_at = match row.get(3) {
                Some(Value::Int64(ms)) => Some(*ms),
                _ => None,
            };
            let from_timeline = timeline_entries
                .get(&id)
                .filter(|(_, at_ms)| ingested_at.is_none_or(|ms| ms <= *at_ms))
                .map(|(sources, _)| sources);
            let mut signals = Vec::new();
            if by_provenance {
                signals.push(SIGNAL_PROVENANCE.to_owned());
            }
            if from_timeline.is_some() {
                signals.push(SIGNAL_TIMELINE.to_owned());
            }
            if signals.is_empty() {
                continue;
            }
            let from_node = match row.get(2) {
                Some(Value::String(s)) if !s.is_empty() => Some(s.to_string()),
                _ => None,
            };
            copies.push(PageCopy {
                layer: layer_id.clone(),
                canonical_id: id,
                signals,
                materialized_from: from_node.or_else(|| from_timeline.cloned()),
            });
        }
    }

    copies.sort_by(|a, b| a.layer.cmp(&b.layer).then_with(|| a.canonical_id.cmp(&b.canonical_id)));
    Ok(copies)
}
