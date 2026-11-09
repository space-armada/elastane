//! Gives stored commit nodes the `_coord_source` their own properties derive.
//!
//! A commit written before the layer stack stamped commits carries no source key. A commit stored by another build
//! can carry a key that no re-mint check ever saw. The backfill re-derives every live commit through
//! [`LayerStack::stamp_commit_source`]. That sets a missing key, corrects a wrong one and removes one the commit does
//! not derive. A node that already holds its derived value is left alone and records nothing.
//!
//! A stored key is never trusted, so the pass reads the commit's own `repository` and `commit_sha` and nothing else.
//! It parses no ID. Body, embedding and embedding config stay as they are, and so do catch-up tips, which live in the
//! registry. A synced copy is stamped like a native commit, and its entry is audit-only, since a fed write to it would
//! replace the origin's own commit over a two-way rule.
//!
//! Each stamp commits with its audit entry, in bounded chunks, before the layer's marker is written. A pass that stops
//! partway resumes on the next run, since a node that already holds its value changes nothing. The marker is written
//! last, and only when no node failed.
//!
//! A failed stamp never fences a layer. A missed stamp costs only coverage, which the source retire reports, so it is
//! no reason to take a layer out of service.
//!
//! When nothing needs a stamp, the pass opens no stack and creates no timeline. When something does, the stack records
//! its entries like any other audited write, and creates the timeline file on the first one.

use std::collections::HashMap;

use elastane_core::Database as GrafeoDB;
use elastane_core::{
    COMMIT_CANONICAL_ID_PREFIX, COMMIT_SOURCE_BACKFILL_ACTOR, COMMIT_SOURCE_BACKFILL_MARKER,
    COMMIT_SOURCE_BACKFILL_VERSION, COORDINATE_SOURCE_KEY, LayerId,
};
use grafeo::Value;
use tracing::warn;

use crate::certification_rule::{read_sentinel_marker, write_sentinel_marker};
use crate::layer_stack::{CommitSourceTarget, WRITE_CHUNK_SIZE, carries_sync_source, commit_source_target};
use crate::{Error, LayerStack, Result};

/// The label commit ingest gives its nodes.
const MEMORY_LABEL: &str = "Memory";

/// How many failed nodes stop a pass. A failure on this many nodes is systemic, such as an audit copy that keeps
/// failing, and one log line per remaining node would bury it.
pub const MAX_FAILED_STAMPS: usize = 50;

/// What a stamp does to a commit's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampKind {
    /// The commit had no key and gains the one it derives.
    Set,
    /// The commit held a key that differs from the one it derives.
    Corrected,
    /// The commit held a key and derives none.
    Removed,
}

/// Why a commit derives no source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnmatchedReason {
    /// No full SHA, no usable `repository`, or a `repository` that starts with a source marker.
    NotDerivable,
    /// A full SHA whose `repository` and `commit_sha` do not rebuild the ID.
    Mismatch,
}

impl UnmatchedReason {
    /// A short phrase for a report line.
    pub fn describe(self) -> &'static str {
        match self {
            Self::NotDerivable => "no full SHA or no usable repository",
            Self::Mismatch => "repository and commit SHA do not rebuild the ID",
        }
    }
}

/// A commit that derives no source, whatever the pass did to its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmatchedCommit {
    pub canonical_id: String,
    pub reason: UnmatchedReason,
}

/// A commit whose stamp failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedStamp {
    pub canonical_id: String,
    pub reason: String,
}

/// A stamp the scan found to be needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedStamp {
    pub canonical_id: String,
    pub kind: StampKind,
    /// The commit is a copy of another database's commit, so its entry is filed audit-only.
    pub synced: bool,
}

/// What a read-only pass over a layer found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LayerScan {
    /// Live commits read.
    pub scanned: u64,
    /// The stamps the commits need.
    pub planned: Vec<PlannedStamp>,
    /// Commits that already hold the key they derive, or hold none and derive none.
    pub unchanged: u64,
    /// Commits that derive no source.
    pub unmatched: Vec<UnmatchedCommit>,
}

/// What a pass did to a layer, or with a preview, what it would do.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackfillReport {
    pub scanned: u64,
    pub set: u64,
    pub corrected: u64,
    pub removed: u64,
    pub unchanged: u64,
    /// Synced copies among the commits changed. Each is filed audit-only, so the change feed never serves it.
    pub synced_audit_only: u64,
    pub unmatched: Vec<UnmatchedCommit>,
    /// Commits whose stamp failed. A preview has none.
    pub failed: Vec<FailedStamp>,
    /// Why the pass stopped before it reached every commit, when it did.
    pub stopped: Option<String>,
    /// Whether the layer's marker now records this build's version.
    pub marked: bool,
}

impl BackfillReport {
    /// Whether the pass reached every commit and none failed.
    pub fn is_clean(&self) -> bool {
        self.failed.is_empty() && self.stopped.is_none()
    }

    /// Commits whose key the pass changed, or would change.
    pub fn changed(&self) -> u64 {
        self.set + self.corrected + self.removed
    }

    /// The report with the scan's findings and no changes counted yet.
    fn from_scan(scan: &LayerScan) -> Self {
        Self {
            scanned: scan.scanned,
            unchanged: scan.unchanged,
            unmatched: scan.unmatched.clone(),
            ..Self::default()
        }
    }
}

/// The exclusive upper bound of the IDs that start with `prefix`: the prefix with its last character stepped up.
fn prefix_upper_bound(prefix: &str) -> String {
    let mut chars: Vec<char> = prefix.chars().collect();
    let last = chars.pop().expect("a prefix is not empty");
    chars.push(char::from_u32(last as u32 + 1).expect("the prefix ends in an ASCII character"));
    chars.into_iter().collect()
}

/// The marker the layer records, or `None` when it has none.
pub fn read_backfill_marker(db: &GrafeoDB) -> Result<Option<i64>> {
    read_sentinel_marker(db, COMMIT_SOURCE_BACKFILL_MARKER)
}

/// Records this build's backfill version on the layer's sentinel, or clears it for `None`. Returns `false` when the
/// layer has no sentinel.
///
/// This is an exempt derived write. The marker is internal state on the sentinel and records no timeline entry.
pub fn write_backfill_marker(db: &GrafeoDB, version: Option<i64>) -> Result<bool> {
    write_sentinel_marker(db, COMMIT_SOURCE_BACKFILL_MARKER, version)
}

/// Whether the layer's marker records this build's backfill version.
pub fn is_backfilled(db: &GrafeoDB) -> Result<bool> {
    Ok(read_backfill_marker(db)? == Some(COMMIT_SOURCE_BACKFILL_VERSION))
}

fn non_null(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !matches!(value, Value::Null))
}

/// Reads every live commit in the layer and decides what each needs. It writes nothing.
///
/// The query reads only the keys the rule looks at, so a layer of embedded commits does not load its vectors.
pub fn scan_layer(db: &GrafeoDB) -> Result<LayerScan> {
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(COMMIT_CANONICAL_ID_PREFIX.into()));
    params.insert(
        "hi".to_owned(),
        Value::String(prefix_upper_bound(COMMIT_CANONICAL_ID_PREFIX).into()),
    );
    let result = db
        .session()
        .execute_with_params(
            &format!(
                "MATCH (n:{MEMORY_LABEL}) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NULL \
                 RETURN n.canonical_id, n.repository, n.commit_sha, n.{COORDINATE_SOURCE_KEY}, \
                 n._provenance_sync_source_instance, n._provenance_sync_source_db_id, n._provenance_sync_source_layer"
            ),
            params,
        )
        .map_err(elastane_core::Error::from)?;

    let mut scan = LayerScan::default();
    for row in result.rows() {
        let Some(Value::String(canonical_id)) = row.first() else {
            continue;
        };
        let canonical_id = canonical_id.to_string();
        if !canonical_id.starts_with(COMMIT_CANONICAL_ID_PREFIX) {
            continue;
        }
        scan.scanned += 1;

        let mut properties = HashMap::new();
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.as_str().into()));
        for (key, index) in [
            ("repository", 1),
            ("commit_sha", 2),
            ("_provenance_sync_source_instance", 4),
            ("_provenance_sync_source_db_id", 5),
            ("_provenance_sync_source_layer", 6),
        ] {
            if let Some(value) = non_null(row.get(index)) {
                properties.insert(key.to_owned(), value.clone());
            }
        }
        let stored = non_null(row.get(3));

        let (derived, unmatched) = match commit_source_target(&properties)? {
            CommitSourceTarget::NotACommit => continue,
            CommitSourceTarget::Source(source) => (Some(source), None),
            CommitSourceTarget::NoSource => (None, Some(UnmatchedReason::NotDerivable)),
            CommitSourceTarget::Mismatch => (None, Some(UnmatchedReason::Mismatch)),
        };
        if let Some(reason) = unmatched {
            scan.unmatched.push(UnmatchedCommit {
                canonical_id: canonical_id.clone(),
                reason,
            });
        }

        let kind = match (&derived, stored) {
            (Some(source), Some(Value::String(held))) if held.as_str() == source => None,
            (Some(_), None) => Some(StampKind::Set),
            (Some(_), Some(_)) => Some(StampKind::Corrected),
            (None, Some(_)) => Some(StampKind::Removed),
            (None, None) => None,
        };
        match kind {
            Some(kind) => scan.planned.push(PlannedStamp {
                canonical_id,
                kind,
                synced: carries_sync_source(&properties),
            }),
            None => scan.unchanged += 1,
        }
    }
    Ok(scan)
}

/// Reports what the pass would do to the layer, and writes nothing.
pub fn preview_layer(db: &GrafeoDB) -> Result<BackfillReport> {
    let scan = scan_layer(db)?;
    let mut report = BackfillReport::from_scan(&scan);
    let mut tally = Tally::default();
    for stamp in &scan.planned {
        tally.add(stamp);
    }
    tally.merge_into(&mut report);
    Ok(report)
}

#[derive(Default)]
struct Tally {
    set: u64,
    corrected: u64,
    removed: u64,
    synced: u64,
}

impl Tally {
    fn add(&mut self, stamp: &PlannedStamp) {
        if stamp.synced {
            self.synced += 1;
        }
        match stamp.kind {
            StampKind::Set => self.set += 1,
            StampKind::Corrected => self.corrected += 1,
            StampKind::Removed => self.removed += 1,
        }
    }

    fn merge_into(self, report: &mut BackfillReport) {
        report.set += self.set;
        report.corrected += self.corrected;
        report.removed += self.removed;
        report.synced_audit_only += self.synced;
    }
}

/// Stamps `stamps` in one transaction and returns what it changed. A node that no longer needs its stamp counts for
/// nothing.
fn stamp_chunk(stack: &mut LayerStack, layer_id: &LayerId, stamps: &[PlannedStamp]) -> Result<Tally> {
    let mut tally = Tally::default();
    stack.write_in_chunks(layer_id.as_str(), stamps, |write, _write_time, stamp| {
        if write.stamp_commit_source(layer_id.as_str(), &stamp.canonical_id, COMMIT_SOURCE_BACKFILL_ACTOR)? {
            tally.add(stamp);
        }
        Ok(())
    })?;
    Ok(tally)
}

/// Whether the error says a chunk committed and a later step failed.
///
/// A single chunk that stops with a committed count has landed. Its data is durable and only the audit copy to the
/// timeline failed, which refuses the next write too.
fn chunk_landed(error: &Error) -> bool {
    matches!(error, Error::ChunkedWriteStopped { .. })
}

/// Writes the stamps in bounded transactions, and isolates a chunk that fails by retrying its nodes one at a time.
fn apply_stamps(stack: &mut LayerStack, layer_id: &LayerId, planned: &[PlannedStamp], report: &mut BackfillReport) {
    for chunk in planned.chunks(WRITE_CHUNK_SIZE) {
        match stamp_chunk(stack, layer_id, chunk) {
            Ok(tally) => {
                tally.merge_into(report);
                continue;
            }
            Err(error) if chunk_landed(&error) => {
                // The chunk is durable. Its counts are lost with the error, and the report says the pass stopped.
                warn!(layer = %layer_id, %error, "commit source stamps landed but their audit copy failed");
                report.stopped = Some(error.to_string());
                return;
            }
            Err(_) => {}
        }

        for stamp in chunk {
            match stamp_chunk(stack, layer_id, std::slice::from_ref(stamp)) {
                Ok(tally) => tally.merge_into(report),
                Err(error) if chunk_landed(&error) => {
                    warn!(layer = %layer_id, %error, "commit source stamp landed but its audit copy failed");
                    report.stopped = Some(error.to_string());
                    return;
                }
                Err(error) => {
                    warn!(
                        layer = %layer_id,
                        canonical_id = %stamp.canonical_id,
                        %error,
                        "commit source stamp failed, will retry on the next open",
                    );
                    report.failed.push(FailedStamp {
                        canonical_id: stamp.canonical_id.clone(),
                        reason: error.to_string(),
                    });
                    if report.failed.len() >= MAX_FAILED_STAMPS {
                        report.stopped = Some(format!("stopped after {MAX_FAILED_STAMPS} failed stamps"));
                        return;
                    }
                }
            }
        }
    }
}

/// Backfills one layer without looking at its marker, and records the marker when `mark` is set and the pass was
/// clean.
///
/// `open_stack` builds the audited stack the stamps go through. It runs only when a stamp is needed.
pub fn backfill_layer(
    db: &GrafeoDB,
    layer_id: &LayerId,
    mark: bool,
    open_stack: impl FnOnce() -> Result<LayerStack>,
) -> Result<BackfillReport> {
    let scan = scan_layer(db)?;
    let mut report = BackfillReport::from_scan(&scan);

    if !scan.planned.is_empty() {
        // Each stamp looks its node up several times by `canonical_id`. Without the index every lookup scans the
        // layer, which makes the pass quadratic. The index is stored with the layer, so it stays on a layer that
        // needed stamps. The engine keeps it current on later writes, and a build that never builds it reads the
        // layer the same way.
        db.create_property_index("canonical_id")
            .map_err(elastane_core::Error::from)?;
        let mut stack = open_stack()?;
        apply_stamps(&mut stack, layer_id, &scan.planned, &mut report);
    }
    if mark && report.is_clean() {
        report.marked = write_backfill_marker(db, Some(COMMIT_SOURCE_BACKFILL_VERSION))?;
    }
    Ok(report)
}

/// Brings one layer to this build's backfill when its marker does not record it.
///
/// A layer whose marker already records this build's version is not scanned. Returns `None` for it.
pub(crate) fn bring_layer_current(
    db: &GrafeoDB,
    layer_id: &LayerId,
    open_stack: impl FnOnce() -> Result<LayerStack>,
) -> Result<Option<BackfillReport>> {
    if is_backfilled(db)? {
        return Ok(None);
    }
    backfill_layer(db, layer_id, true, open_stack).map(Some)
}

/// How many failed IDs a summary names. The cold command names every one.
const NAMED_FAILURES: usize = 20;

/// The first failed IDs a summary names, in the order the pass met them.
fn named_failures(report: &BackfillReport) -> Vec<&str> {
    report
        .failed
        .iter()
        .take(NAMED_FAILURES)
        .map(|failed| failed.canonical_id.as_str())
        .collect()
}

/// Logs one summary line for a pass that left nodes unstamped, naming the count and the first IDs.
pub(crate) fn warn_when_incomplete(layer_id: &LayerId, report: &BackfillReport) {
    if report.is_clean() {
        return;
    }
    let named = named_failures(report);
    warn!(
        layer = %layer_id,
        failed = report.failed.len(),
        failed_ids = ?named,
        stopped = report.stopped.as_deref().unwrap_or(""),
        "commit source backfill left commits unstamped and the layer unmarked, so every open retries it. \
         Run `elastane db backfill-commit-sources` for the full list",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches a summary that names every failed node, or the wrong ones, so a layer that fails on thousands of nodes
    /// buries its own warning. The count stays whole on the report.
    #[test]
    fn the_summary_names_only_the_first_failed_ids_in_the_order_they_failed() {
        let report = BackfillReport {
            failed: (0..NAMED_FAILURES + 5)
                .map(|n| FailedStamp {
                    canonical_id: format!("ingest:commit:r:{n:040x}"),
                    reason: "boom".to_owned(),
                })
                .collect(),
            ..BackfillReport::default()
        };

        let named = named_failures(&report);

        assert_eq!(named.len(), NAMED_FAILURES);
        assert_eq!(named[0], format!("ingest:commit:r:{:040x}", 0));
        assert_eq!(
            named[NAMED_FAILURES - 1],
            format!("ingest:commit:r:{:040x}", NAMED_FAILURES - 1)
        );
        assert_eq!(report.failed.len(), NAMED_FAILURES + 5);
        assert!(!report.is_clean());
    }
}
