//! Moves a layer's certification fingerprints to the current rule.
//!
//! A certification pins the content it reviewed with a fingerprint. The rule
//! behind that fingerprint changed once: it stopped counting the keys a write
//! recomputes. Fingerprints stored under the earlier rule are converted in
//! place. A certification that a re-ingest already made falsely stale is
//! recovered from its last certified snapshot on the timeline.
//!
//! Every step is idempotent, so a crash between the work and the marker only
//! costs a repeat. A layer whose sentinel marker records the current rule is
//! not rescanned. An earlier-rule fingerprint that reaches such a layer without
//! passing an import path stays unconverted. It reads stale, never false
//! current.
//!
//! Exempt writes: fingerprint conversion, fingerprint reversion and the rule
//! marker record no timeline entry. Each is a derived write that keeps a
//! current certification current, and each runs on the raw database handle
//! because the manager opens no stack before the layers reach the current rule.
//! Recovery changes what a reader sees, so it records through a stack.

use std::collections::HashMap;
use std::sync::Arc;

use elastane_core::Database as GrafeoDB;
use grafeo::Value;
use tracing::warn;

use elastane_core::{
    CERTIFICATION_FINGERPRINT, FINGERPRINT_RULE_MARKER, FINGERPRINT_RULE_VERSION, LayerId, content_fingerprint,
    converted_fingerprint, legacy_content_fingerprint, recovered_fingerprint, reverted_fingerprint,
};
use elastane_timeline::{ChangeAction, EntityKind, Timeline};

use crate::database_manager::SENTINEL_LABEL;
use crate::{LayerStack, Result};

/// A node that carries a certification fingerprint.
struct CertifiedNode {
    canonical_id: String,
    /// The database's own node ID. Unique, unlike `canonical_id`.
    node_id: Value,
    /// Whether the node is not retired.
    live: bool,
    label: String,
    properties: HashMap<String, Value>,
}

/// What one pass over a layer did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RuleReport {
    /// Fingerprints rewritten from the earlier rule to the current one.
    pub converted: u64,
    /// Falsely stale certifications re-stamped from their certified snapshot.
    pub recovered: u64,
    /// Certifications left stale because nothing proved their content unchanged.
    pub left_stale: u64,
    /// Whether recovery failed. The layer stays unmarked, so the next open retries.
    pub recovery_failed: bool,
    /// Whether the layer's marker now records the current rule.
    pub marked: bool,
}

/// Reads the rule the layer's marker records, or `None` when it has none.
pub fn read_rule_marker(db: &GrafeoDB) -> Result<Option<i64>> {
    read_sentinel_marker(db, FINGERPRINT_RULE_MARKER)
}

/// Reads the integer a sentinel property records, or `None` when the layer has none.
///
/// `marker` is spliced into the query, so it must be one of the marker constants.
pub(crate) fn read_sentinel_marker(db: &GrafeoDB, marker: &str) -> Result<Option<i64>> {
    let result = db
        .session()
        .execute(&format!("MATCH (n:{SENTINEL_LABEL}) RETURN n.{marker}"))
        .map_err(elastane_core::Error::from)?;
    Ok(result.rows().first().and_then(|row| match row.first() {
        Some(Value::Int64(n)) => Some(*n),
        _ => None,
    }))
}

/// Records `version` on the layer's sentinel, or clears the marker for `None`.
///
/// Returns `false` when the layer has no sentinel. A layer without one is never
/// marked, so each open scans it again. That costs time and nothing else.
///
/// This is an exempt derived write. A rule marker is internal state on the sentinel, and it records no timeline entry.
/// It runs on the raw database handle because the manager opens no stack until every layer is at the current rule.
pub fn write_rule_marker(db: &GrafeoDB, version: Option<i64>) -> Result<bool> {
    write_sentinel_marker(db, FINGERPRINT_RULE_MARKER, version)
}

/// Records `version` under the sentinel property `marker`, or clears it for `None`.
///
/// Returns `false` when the layer has no sentinel. `marker` is spliced into the query, so it must be one of the marker
/// constants.
pub(crate) fn write_sentinel_marker(db: &GrafeoDB, marker: &str, version: Option<i64>) -> Result<bool> {
    let session = db.session();
    let probe = session
        .execute(&format!("MATCH (n:{SENTINEL_LABEL}) RETURN n.layer_id"))
        .map_err(elastane_core::Error::from)?;
    if probe.rows().is_empty() {
        return Ok(false);
    }
    match version {
        Some(version) => {
            let mut params = HashMap::new();
            params.insert("v".to_owned(), Value::Int64(version));
            session
                .execute_with_params(&format!("MATCH (n:{SENTINEL_LABEL}) SET n.{marker} = $v"), params)
                .map_err(elastane_core::Error::from)?;
        }
        None => {
            session
                .execute(&format!("MATCH (n:{SENTINEL_LABEL}) REMOVE n.{marker}"))
                .map_err(elastane_core::Error::from)?;
        }
    }
    Ok(true)
}

/// Lists the nodes that carry a certification fingerprint, retired ones too.
///
/// A retired node is included because `gc revive` can bring it back in a layer
/// that is already marked current. Nothing else would convert it then.
fn certified_nodes(db: &GrafeoDB) -> Result<Vec<CertifiedNode>> {
    let result = db
        .session()
        .execute(&format!(
            "MATCH (n) WHERE n.{CERTIFICATION_FINGERPRINT} IS NOT NULL \
             RETURN n.canonical_id, labels(n), properties(n), id(n)"
        ))
        .map_err(elastane_core::Error::from)?;

    let mut nodes = Vec::new();
    for row in result.rows() {
        let (Some(Value::String(canonical_id)), Some(node_id)) = (row.first(), row.get(3)) else {
            continue;
        };
        let label = match row.get(1) {
            Some(Value::List(labels)) => match labels.first() {
                Some(Value::String(s)) => s.to_string(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let mut properties = HashMap::new();
        if let Some(Value::Map(map)) = row.get(2) {
            for (key, value) in map.as_ref() {
                let key = key.to_string();
                if key != "canonical_id" {
                    properties.insert(key, value.clone());
                }
            }
        }
        let live = matches!(properties.get("retired_at"), None | Some(Value::Null));
        nodes.push(CertifiedNode {
            canonical_id: canonical_id.to_string(),
            node_id: node_id.clone(),
            live,
            label,
            properties,
        });
    }
    Ok(nodes)
}

/// Rewrites one node's fingerprint in place.
///
/// Only that property changes. The body, the embedding and its config ID stay
/// as they are. The node is addressed by its internal ID, since a retired copy
/// can share its `canonical_id` with a live one.
///
/// This is an exempt derived write. A fingerprint rewrite keeps a current certification current, so it records no
/// timeline entry. It runs on the raw database handle because the manager opens no stack until every layer is at the
/// current rule. Recovery, which does change what a reader sees, goes through a stack instead.
fn set_fingerprint(db: &GrafeoDB, node: &CertifiedNode, fingerprint: &str) -> Result<()> {
    let mut params = HashMap::new();
    params.insert("id".to_owned(), node.node_id.clone());
    params.insert("fp".to_owned(), Value::String(fingerprint.into()));
    db.session()
        .execute_with_params(
            &format!("MATCH (n) WHERE id(n) = $id SET n.{CERTIFICATION_FINGERPRINT} = $fp"),
            params,
        )
        .map_err(elastane_core::Error::from)?;
    Ok(())
}

/// Converts every earlier-rule fingerprint in the layer to the current rule.
///
/// Returns how many it rewrote. It writes no timeline entry, since a current
/// certification stays current. Retired nodes convert too.
///
/// This is an exempt derived write. It runs on the raw database handle because the manager opens no stack until
/// every layer has been brought to the current rule.
pub fn convert_layer(db: &GrafeoDB) -> Result<u64> {
    let mut converted = 0;
    for node in certified_nodes(db)? {
        if let Some(fingerprint) = converted_fingerprint(&node.label, &node.properties) {
            set_fingerprint(db, &node, &fingerprint)?;
            converted += 1;
        }
    }
    Ok(converted)
}

/// Restores the earlier-rule fingerprint on every certification that is current
/// under the present rule.
///
/// Returns how many it rewrote. A certification that is stale stays stale. The
/// caller clears the marker.
///
/// This is an exempt derived write, for the reasons the module documentation gives.
pub fn revert_layer(db: &GrafeoDB) -> Result<u64> {
    let mut reverted = 0;
    for node in certified_nodes(db)? {
        if let Some(fingerprint) = reverted_fingerprint(&node.label, &node.properties) {
            set_fingerprint(db, &node, &fingerprint)?;
            reverted += 1;
        }
    }
    Ok(reverted)
}

/// Returns `true` when the stored fingerprint matches neither rule over the
/// node's current properties, so conversion cannot help.
fn is_stale_under_both(node: &CertifiedNode) -> bool {
    let Some(Value::String(stored)) = node.properties.get(CERTIFICATION_FINGERPRINT) else {
        return false;
    };
    stored.as_str() != content_fingerprint(&node.label, &node.properties)
        && stored.as_str() != legacy_content_fingerprint(&node.label, &node.properties)
}

/// Finds the snapshot of the node's last certification in this layer.
fn last_certified_snapshot(
    timeline: &Timeline,
    layer_id: &LayerId,
    canonical_id: &str,
) -> Result<Option<HashMap<String, Value>>> {
    let entries = timeline.query_entity(canonical_id)?;
    let snapshot = entries
        .into_iter()
        .rev()
        .find(|entry| {
            entry.entity_kind == EntityKind::Node
                && entry.action == ChangeAction::CertifyFact
                && &entry.layer == layer_id
        })
        .and_then(|entry| entry.after);
    // A snapshot that does not read back as properties proves nothing.
    Ok(snapshot.and_then(|after| serde_json::from_value(after).ok()))
}

/// Recovers certifications that a re-ingest made falsely stale.
///
/// A candidate is a certification whose stored fingerprint matches neither rule
/// over its current properties. Recovery reads the node's last `CertifyFact`
/// snapshot from the timeline. It re-stamps only when the snapshot proves the
/// content is unchanged, and records a `CertifyFact` entry under a system actor.
///
/// `open_timeline` runs only when a candidate exists. It returns `None` when no
/// timeline exists, which leaves every candidate stale. `open_stack` builds the
/// audited stack the recoveries are written through.
///
/// Each recovery commits its entry with the fingerprint, in chunks.
fn recover_layer(
    db: &GrafeoDB,
    layer_id: &LayerId,
    open_timeline: impl FnOnce() -> Result<Option<Arc<Timeline>>>,
    open_stack: impl FnOnce() -> Result<LayerStack>,
) -> Result<(u64, u64)> {
    // A retired node has no live history to prove anything with. It stays as is.
    let candidates: Vec<CertifiedNode> = certified_nodes(db)?
        .into_iter()
        .filter(|node| node.live && is_stale_under_both(node))
        .collect();
    if candidates.is_empty() {
        return Ok((0, 0));
    }
    let Some(timeline) = open_timeline()? else {
        return Ok((0, candidates.len() as u64));
    };

    let mut left_stale = 0;
    let mut recoveries = Vec::new();
    for node in candidates {
        let Some(snapshot) = last_certified_snapshot(&timeline, layer_id, &node.canonical_id)? else {
            left_stale += 1;
            continue;
        };
        let Some(fingerprint) = recovered_fingerprint(&node.label, &node.properties, &snapshot) else {
            left_stale += 1;
            continue;
        };
        recoveries.push((node, fingerprint));
    }
    if recoveries.is_empty() {
        return Ok((0, left_stale));
    }

    let mut stack = open_stack()?;
    stack.write_in_chunks(
        layer_id.as_str(),
        &recoveries,
        |write, _write_time, (node, fingerprint)| {
            let before = serde_json::to_value(&node.properties).ok();
            let mut after = node.properties.clone();
            after.insert(
                CERTIFICATION_FINGERPRINT.to_owned(),
                Value::String(fingerprint.clone().into()),
            );
            write.recover_certification(
                layer_id,
                &node.canonical_id,
                &node.node_id,
                fingerprint,
                before,
                serde_json::to_value(&after).ok(),
            )
        },
    )?;
    Ok((recoveries.len() as u64, left_stale))
}

/// Brings one layer to the current rule when its marker does not record it.
///
/// Converts, then recovers, then writes the marker. A recovery failure is
/// logged and leaves the marker unwritten, so the next open tries again. A
/// conversion failure is an error. The certification that failed to convert
/// reads stale, which is the safe direction.
pub(crate) fn bring_layer_current(
    db: &GrafeoDB,
    layer_id: &LayerId,
    open_timeline: impl FnOnce() -> Result<Option<Arc<Timeline>>>,
    open_stack: impl FnOnce() -> Result<LayerStack>,
) -> Result<RuleReport> {
    let mut report = RuleReport::default();
    if read_rule_marker(db)? == Some(FINGERPRINT_RULE_VERSION) {
        report.marked = true;
        return Ok(report);
    }

    report.converted = convert_layer(db)?;
    let recovery_ok = match recover_layer(db, layer_id, open_timeline, open_stack) {
        Ok((recovered, left_stale)) => {
            report.recovered = recovered;
            report.left_stale = left_stale;
            true
        }
        Err(error) => {
            warn!(layer = %layer_id, %error, "certification recovery failed, will retry on the next open");
            report.recovery_failed = true;
            false
        }
    };
    if recovery_ok {
        report.marked = write_rule_marker(db, Some(FINGERPRINT_RULE_VERSION))?;
    }
    Ok(report)
}
