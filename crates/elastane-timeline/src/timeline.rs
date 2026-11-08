use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elastane_core::Database as GrafeoDB;
use grafeo::{Config, Value};

use elastane_core::LayerId;

use crate::epoch_map::EpochTimestampMap;
use crate::types::{ChangeAction, ChangelogEntry, EntityKind, WriteProvenance};
use crate::{Error, Result};

/// Manages the timeline of changelog entries.
///
/// Records application-level mutation events as nodes in a dedicated
/// [`GrafeoDB`] instance (the timeline database). Each entry receives a
/// monotonically increasing ID and a wall-clock timestamp.
///
/// The timeline database is separate from layer databases and stores entries
/// in its default graph — no named graphs are used.
pub struct Timeline {
    db: Arc<GrafeoDB>,
    next_id: AtomicU64,
    epoch_map: Mutex<EpochTimestampMap>,
    // Entry IDs must become visible in the order they are minted, because the feed reads `entry_id > after`. Minting and
    // inserting under one lock keeps a later ID from committing before an earlier one.
    write_lock: Mutex<()>,
}

/// The label of an entry the change feed serves.
pub const FED_LABEL: &str = "ChangelogEntry";

/// The label of an entry the change feed never serves.
pub const AUDIT_ONLY_LABEL: &str = "AuditOnlyChangelogEntry";

impl Timeline {
    /// Opens (or creates) a timeline database at the given path.
    ///
    /// The path should point to a dedicated timeline file (e.g.,
    /// `{base_dir}/_timeline.db`), separate from any layer database.
    pub fn open(db_path: &Path) -> Result<Self> {
        Self::from_db(Arc::new(elastane_core::open_database(db_path)?))
    }

    /// Creates a timeline backed by an in-memory database (for tests).
    ///
    /// The database is created with CDC enabled so that epoch tracking
    /// works correctly in test scenarios.
    pub fn in_memory() -> Result<Self> {
        Self::from_db(Arc::new(GrafeoDB::with_config(Config::in_memory().with_cdc())?))
    }

    /// Creates a new timeline backed by a dedicated database.
    ///
    /// The database should be a dedicated timeline instance (e.g., `_timeline.db`),
    /// not shared with any layer database.
    pub fn from_db(db: Arc<GrafeoDB>) -> Result<Self> {
        ensure_indexes(&db);
        Ok(Self {
            next_id: AtomicU64::new(next_entry_id(&db)?),
            db,
            epoch_map: Mutex::new(EpochTimestampMap::new()),
            write_lock: Mutex::new(()),
        })
    }

    /// Creates a new timeline backed by a dedicated database.
    ///
    /// The database should be a dedicated timeline instance (e.g., `_timeline.db`),
    /// not shared with any layer database.
    #[deprecated(note = "use Timeline::open() or Timeline::in_memory()")]
    pub fn new(db: Arc<GrafeoDB>) -> Result<Self> {
        Self::from_db(db)
    }

    /// Returns a reference to the timeline's database.
    pub fn db(&self) -> &GrafeoDB {
        &self.db
    }

    /// Returns the shared handle to the timeline's database.
    pub fn db_arc(&self) -> Arc<GrafeoDB> {
        Arc::clone(&self.db)
    }

    pub fn sync_log(&self) -> Result<()> {
        Ok(self.db.sync_log()?)
    }

    /// Whether an entry with this outbox key is in either label.
    pub fn contains_outbox_key(&self, key: &str) -> Result<bool> {
        for label in [FED_LABEL, AUDIT_ONLY_LABEL] {
            let rows = self.db.session().execute_with_params(
                &format!("MATCH (n:{label} {{outbox_key: $key}}) RETURN n.entry_id LIMIT 1"),
                HashMap::from([("key".into(), Value::String(key.into()))]),
            )?;
            if !rows.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns a reference to the epoch-to-timestamp map.
    pub fn epoch_map(&self) -> &Mutex<EpochTimestampMap> {
        &self.epoch_map
    }

    /// Records a changelog entry in the timeline database.
    ///
    /// Assigns a monotonic ID and the current wall-clock timestamp, writes the
    /// entry as a node, and updates the epoch-to-timestamp map.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        actor: &str,
        layer: &LayerId,
        action: ChangeAction,
        entity_kind: EntityKind,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
        provenance: Option<WriteProvenance>,
    ) -> Result<ChangelogEntry> {
        self.record_at(
            actor,
            layer,
            action,
            entity_kind,
            entity_id,
            before,
            after,
            provenance,
            SystemTime::now(),
            None,
        )
    }

    /// Copies a committed event without changing its timestamp or stable deduplication key.
    #[allow(clippy::too_many_arguments)]
    pub fn record_at(
        &self,
        actor: &str,
        layer: &LayerId,
        action: ChangeAction,
        entity_kind: EntityKind,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
        provenance: Option<WriteProvenance>,
        timestamp: SystemTime,
        outbox_key: Option<String>,
    ) -> Result<ChangelogEntry> {
        self.record_entry(&ChangelogEntry {
            outbox_key,
            id: 0,
            timestamp,
            actor: actor.to_string(),
            layer: layer.clone(),
            action,
            entity_kind,
            entity_id: entity_id.to_string(),
            before,
            after,
            provenance,
            operator: None,
            audit_only: false,
        })
    }

    /// Stores a complete entry under the label its `audit_only` flag names, and assigns it the next ID.
    ///
    /// The entry's own `id` is ignored. The mint and the insert run under one lock.
    pub fn record_entry(&self, entry: &ChangelogEntry) -> Result<ChangelogEntry> {
        let ChangelogEntry {
            outbox_key,
            timestamp,
            actor,
            layer,
            action,
            entity_kind,
            entity_id,
            before,
            after,
            provenance,
            operator,
            audit_only,
            ..
        } = entry.clone();
        let actor = actor.as_str();
        let entity_id = entity_id.as_str();
        let _serialized = self.write_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = timestamp
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_millis() as i64;

        // Build properties for the changelog node.
        let mut params = HashMap::new();
        let mut param_idx = 0usize;

        let add_param =
            |props: &mut Vec<String>, params: &mut HashMap<String, Value>, idx: &mut usize, key: &str, value: Value| {
                let param_name = format!("p{idx}");
                props.push(format!("{key}: ${param_name}"));
                params.insert(param_name, value);
                *idx += 1;
            };

        let mut prop_parts = Vec::new();

        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "canonical_id",
            Value::String(format!("changelog-{id}").into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "entry_id",
            Value::Int64(id as i64),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "timestamp_ms",
            Value::Int64(timestamp_ms),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "actor",
            Value::String(actor.into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "layer",
            Value::String(layer.as_str().into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "action",
            Value::String(action.to_string().into()),
        );

        // For Promote/Demote, store the source and target layer IDs.
        match &action {
            ChangeAction::Promote { from, to }
            | ChangeAction::Demote { from, to }
            | ChangeAction::ConsensusPromote { from, to }
            | ChangeAction::Internalize { from, to } => {
                add_param(
                    &mut prop_parts,
                    &mut params,
                    &mut param_idx,
                    "action_from_layer",
                    Value::String(from.as_str().into()),
                );
                add_param(
                    &mut prop_parts,
                    &mut params,
                    &mut param_idx,
                    "action_to_layer",
                    Value::String(to.as_str().into()),
                );
            }
            // The sources ride in the from-column as a JSON array of strings, because nothing stops a layer ID from
            // holding a comma. The target rides in the to-column.
            ChangeAction::Materialize { sources, target } => {
                let names: Vec<&str> = sources.iter().map(|s| s.as_str()).collect();
                let joined = serde_json::to_string(&names)?;
                add_param(
                    &mut prop_parts,
                    &mut params,
                    &mut param_idx,
                    "action_from_layer",
                    Value::String(joined.into()),
                );
                add_param(
                    &mut prop_parts,
                    &mut params,
                    &mut param_idx,
                    "action_to_layer",
                    Value::String(target.as_str().into()),
                );
            }
            _ => {}
        }

        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "entity_kind",
            Value::String(entity_kind.to_string().into()),
        );
        add_param(
            &mut prop_parts,
            &mut params,
            &mut param_idx,
            "entity_id",
            Value::String(entity_id.into()),
        );

        if let Some(ref b) = before {
            let json_str = serde_json::to_string(b)?;
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "before_json",
                Value::String(json_str.into()),
            );
        }

        if let Some(ref a) = after {
            let json_str = serde_json::to_string(a)?;
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "after_json",
                Value::String(json_str.into()),
            );
        }

        if let Some(ref p) = provenance {
            let json_str = serde_json::to_string(p)?;
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "provenance_json",
                Value::String(json_str.into()),
            );
        }

        if let Some(key) = &outbox_key {
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "outbox_key",
                Value::String(key.clone().into()),
            );
        }
        if let Some(ref o) = operator {
            let json_str = serde_json::to_string(o)?;
            add_param(
                &mut prop_parts,
                &mut params,
                &mut param_idx,
                "operator_json",
                Value::String(json_str.into()),
            );
        }
        let props_str = prop_parts.join(", ");
        let label = if audit_only { AUDIT_ONLY_LABEL } else { FED_LABEL };
        let query = format!("INSERT (:{label} {{{props_str}}})");

        let session = self.db.session();
        session.execute_with_params(&query, params)?;

        // Update the epoch-to-timestamp map.
        let epoch = self.db.current_epoch().0;
        if let Ok(mut map) = self.epoch_map.lock() {
            map.record(epoch, timestamp);
        }

        Ok(ChangelogEntry {
            outbox_key,
            id,
            timestamp,
            actor: actor.to_string(),
            layer: layer.clone(),
            action,
            entity_kind,
            entity_id: entity_id.to_string(),
            before,
            after,
            provenance,
            operator,
            audit_only,
        })
    }

    /// Returns all changelog entries within the given time window (inclusive).
    pub fn query_range(&self, from: SystemTime, to: SystemTime) -> Result<Vec<ChangelogEntry>> {
        let from_ms = timestamp_to_ms(from);
        let to_ms = timestamp_to_ms(to);

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::Int64(from_ms));
        params.insert("p1".to_owned(), Value::Int64(to_ms));

        self.execute_history(
            |label| {
                format!(
                    "MATCH (n:{label} WHERE n.timestamp_ms >= $p0 AND n.timestamp_ms <= $p1) \
                     RETURN {RETURN_COLUMNS} ORDER BY n.entry_id"
                )
            },
            params,
        )
    }

    /// Returns all changelog entries for the given layer since the given time.
    pub fn query_layer(&self, layer: &LayerId, since: SystemTime) -> Result<Vec<ChangelogEntry>> {
        let since_ms = timestamp_to_ms(since);

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer.as_str().into()));
        params.insert("p1".to_owned(), Value::Int64(since_ms));

        self.execute_history(
            |label| {
                format!(
                    "MATCH (n:{label} WHERE n.layer = $p0 AND n.timestamp_ms >= $p1) \
                     RETURN {RETURN_COLUMNS} ORDER BY n.entry_id"
                )
            },
            params,
        )
    }

    /// Returns all changelog entries by the given actor since the given time.
    pub fn query_actor(&self, actor: &str, since: SystemTime) -> Result<Vec<ChangelogEntry>> {
        let since_ms = timestamp_to_ms(since);

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(actor.into()));
        params.insert("p1".to_owned(), Value::Int64(since_ms));

        self.execute_history(
            |label| {
                format!(
                    "MATCH (n:{label} WHERE n.actor = $p0 AND n.timestamp_ms >= $p1) \
                     RETURN {RETURN_COLUMNS} ORDER BY n.entry_id"
                )
            },
            params,
        )
    }

    /// Returns all changelog entries for the given layer after the given entry ID.
    ///
    /// This is the change feed's range query. It matches fed entries only and never returns an audit-only one.
    pub fn query_layer_after_entry_id(&self, layer: &LayerId, after_id: u64) -> Result<Vec<ChangelogEntry>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer.as_str().into()));
        params.insert("p1".to_owned(), Value::Int64(after_id as i64));

        let query = format!(
            "MATCH (n:ChangelogEntry WHERE n.layer = $p0 AND n.entry_id > $p1) \
             RETURN {} ORDER BY n.entry_id",
            RETURN_COLUMNS,
        );

        self.execute_query(&query, params)
    }

    /// Looks up one layer event without reading the rest of its timeline.
    pub fn layer_entry(&self, layer: &LayerId, id: u64) -> Result<Option<ChangelogEntry>> {
        let params = HashMap::from([
            ("layer".into(), Value::String(layer.as_str().into())),
            ("id".into(), Value::Int64(id as i64)),
        ]);
        let query = format!(
            "MATCH (n:ChangelogEntry WHERE n.layer = $layer AND n.entry_id = $id) RETURN {}",
            RETURN_COLUMNS
        );
        Ok(self.execute_query(&query, params)?.into_iter().next())
    }

    /// Returns the latest changelog entry ID for the given layer, if any.
    pub fn latest_layer_entry_id(&self, layer: &LayerId) -> Result<Option<u64>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(layer.as_str().into()));
        let result = self.db.session().execute_with_params(
            "MATCH (n:ChangelogEntry WHERE n.layer = $p0) RETURN n.entry_id ORDER BY n.entry_id DESC LIMIT 1",
            params,
        )?;

        let Some(row) = result.rows().first() else {
            return Ok(None);
        };

        match &row[0] {
            Value::Int64(n) if *n >= 0 => Ok(Some(*n as u64)),
            _ => Ok(None),
        }
    }

    /// Returns the full mutation history for the given entity.
    pub fn query_entity(&self, entity_id: &str) -> Result<Vec<ChangelogEntry>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), Value::String(entity_id.into()));

        self.execute_history(
            |label| {
                format!(
                    "MATCH (n:{label} WHERE n.entity_id = $p0) \
                     RETURN {RETURN_COLUMNS} ORDER BY n.entry_id"
                )
            },
            params,
        )
    }

    /// Executes a feed query against the fed label alone and maps rows to entries.
    fn execute_query(&self, query: &str, params: HashMap<String, Value>) -> Result<Vec<ChangelogEntry>> {
        self.execute_labeled(query, params, false)
    }

    fn execute_labeled(
        &self,
        query: &str,
        params: HashMap<String, Value>,
        audit_only: bool,
    ) -> Result<Vec<ChangelogEntry>> {
        let session = self.db.session();
        let result = session.execute_with_params(query, params)?;

        result
            .rows()
            .iter()
            .map(|row| {
                entry_from_row(row).map(|mut entry| {
                    entry.audit_only = audit_only;
                    entry
                })
            })
            .collect()
    }

    /// Runs a history read against both labels and merges the rows in entry-ID order.
    ///
    /// The IDs of the two labels can collide only after a rollback to a build that mints from the fed label alone.
    /// Fed entries sort first on such a tie.
    fn execute_history(
        &self,
        query_for: impl Fn(&str) -> String,
        params: HashMap<String, Value>,
    ) -> Result<Vec<ChangelogEntry>> {
        let mut entries = self.execute_labeled(&query_for(FED_LABEL), params.clone(), false)?;
        entries.extend(self.execute_labeled(&query_for(AUDIT_ONLY_LABEL), params, true)?);
        entries.sort_by_key(|entry| (entry.id, entry.audit_only));
        Ok(entries)
    }
}

/// Columns returned by all query methods, in fixed order.
const RETURN_COLUMNS: &str = "n.entry_id, n.timestamp_ms, n.actor, n.layer, n.action, \
                              n.entity_kind, n.entity_id, n.before_json, n.after_json, \
                              n.action_from_layer, n.action_to_layer, n.provenance_json, n.outbox_key, \
                              n.operator_json";

/// Properties the drain looks entries up by. The index makes an exact-match lookup independent of timeline size.
const INDEXED_PROPERTIES: [&str; 2] = ["outbox_key", "entity_id"];

/// Creates the lookup indexes when the database is writable.
///
/// A read-only or fenced timeline answers the same queries without them, only slower, so it skips quietly. A failure
/// on a writable timeline is logged.
fn ensure_indexes(db: &GrafeoDB) {
    if db.ensure_writable().is_err() {
        return;
    }
    for property in INDEXED_PROPERTIES {
        if let Err(error) = db.create_property_index(property) {
            tracing::warn!(%error, property, "could not index the timeline; lookups scan the whole label");
        }
    }
}

/// Converts a `SystemTime` to milliseconds since the Unix epoch.
fn timestamp_to_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_millis() as i64
}

/// One past the highest entry ID in either label. Both labels draw from one counter.
fn next_entry_id(db: &GrafeoDB) -> Result<u64> {
    let mut next = 1;
    for label in [FED_LABEL, AUDIT_ONLY_LABEL] {
        let result = db.session().execute(&format!(
            "MATCH (n:{label}) RETURN n.entry_id ORDER BY n.entry_id DESC LIMIT 1"
        ))?;
        if let Some(row) = result.rows().first()
            && let Value::Int64(n) = &row[0]
            && *n >= 0
        {
            next = next.max((*n as u64).saturating_add(1));
        }
    }
    Ok(next)
}

/// Reconstructs a `ChangeAction` from stored string values.
///
/// `entry_layer` is the layer the entry was recorded in. A materialize entry is recorded in its target layer, so it
/// stands in for the target of an entry written before the target was stored.
fn parse_change_action(
    action: &str,
    from_layer: Option<&str>,
    to_layer: Option<&str>,
    entry_layer: &LayerId,
) -> Result<ChangeAction> {
    match action {
        "Materialize" => {
            let names: Vec<String> = match from_layer {
                Some(s) if !s.is_empty() => serde_json::from_str(s)?,
                _ => Vec::new(),
            };
            let sources = names
                .iter()
                .map(|s| LayerId::new(s.as_str()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let target = match to_layer {
                Some(t) if !t.is_empty() => LayerId::new(t)?,
                _ => entry_layer.clone(),
            };
            Ok(ChangeAction::Materialize { sources, target })
        }
        "Create" => Ok(ChangeAction::Create),
        "Update" => Ok(ChangeAction::Update),
        "Delete" => Ok(ChangeAction::Delete),
        "ClearDecree" => Ok(ChangeAction::ClearDecree),
        "CertifyFact" => Ok(ChangeAction::CertifyFact),
        "RevokeCertification" => Ok(ChangeAction::RevokeCertification),
        "Promote" => {
            let from = LayerId::new(from_layer.unwrap_or_default())?;
            let to = LayerId::new(to_layer.unwrap_or_default())?;
            Ok(ChangeAction::Promote { from, to })
        }
        "Demote" => {
            let from = LayerId::new(from_layer.unwrap_or_default())?;
            let to = LayerId::new(to_layer.unwrap_or_default())?;
            Ok(ChangeAction::Demote { from, to })
        }
        "ConsensusPromote" => {
            let from = LayerId::new(from_layer.unwrap_or_default())?;
            let to = LayerId::new(to_layer.unwrap_or_default())?;
            Ok(ChangeAction::ConsensusPromote { from, to })
        }
        "Internalize" => {
            let from = LayerId::new(from_layer.unwrap_or_default())?;
            let to = LayerId::new(to_layer.unwrap_or_default())?;
            Ok(ChangeAction::Internalize { from, to })
        }
        _ => Err(Error::InvalidAction(action.to_string())),
    }
}

/// Extracts a `&str` from a `Value::String`, returning `None` for `Value::Null`.
fn value_as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s.as_ref()),
        _ => None,
    }
}

/// Number of columns [`RETURN_COLUMNS`] projects. [`entry_from_row`] reads the
/// row by fixed position, so it verifies this width before indexing.
const EXPECTED_COLUMN_COUNT: usize = 14;

/// Reconstructs a `ChangelogEntry` from a query result row.
///
/// Expects columns in the order defined by [`RETURN_COLUMNS`].
fn entry_from_row(row: &[Value]) -> Result<ChangelogEntry> {
    if row.len() < EXPECTED_COLUMN_COUNT {
        return Err(Error::MalformedRow {
            expected: EXPECTED_COLUMN_COUNT,
            actual: row.len(),
        });
    }

    let id = match &row[0] {
        Value::Int64(n) => *n as u64,
        _ => 0,
    };

    let timestamp_ms = match &row[1] {
        Value::Int64(n) => *n,
        _ => 0,
    };
    let timestamp = UNIX_EPOCH + Duration::from_millis(timestamp_ms as u64);

    let actor = value_as_str(&row[2]).unwrap_or_default().to_string();
    let layer_str = value_as_str(&row[3]).unwrap_or_default();
    let layer = LayerId::new(layer_str)?;

    let action_str = value_as_str(&row[4]).unwrap_or_default();
    let entity_kind_str = value_as_str(&row[5]).unwrap_or_default();
    let entity_id = value_as_str(&row[6]).unwrap_or_default().to_string();

    let before = match value_as_str(&row[7]) {
        Some(s) => Some(serde_json::from_str(s)?),
        None => None,
    };
    let after = match value_as_str(&row[8]) {
        Some(s) => Some(serde_json::from_str(s)?),
        None => None,
    };

    let from_layer = value_as_str(&row[9]);
    let to_layer = value_as_str(&row[10]);

    // A row written before the provenance column existed reads as `None`.
    let provenance = match value_as_str(&row[11]) {
        Some(s) => Some(serde_json::from_str(s)?),
        None => None,
    };

    let operator = match value_as_str(&row[13]) {
        Some(s) => Some(serde_json::from_str(s)?),
        None => None,
    };

    let action = parse_change_action(action_str, from_layer, to_layer, &layer)?;
    let entity_kind: EntityKind = entity_kind_str.parse()?;

    Ok(ChangelogEntry {
        operator,
        audit_only: false,
        outbox_key: value_as_str(&row[12]).map(str::to_owned),
        id,
        timestamp,
        actor,
        layer,
        action,
        entity_kind,
        entity_id,
        before,
        after,
        provenance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_layer_id(name: &str) -> LayerId {
        LayerId::new(name).unwrap()
    }

    #[test]
    fn return_columns_width_matches_expected_count() {
        let actual = RETURN_COLUMNS.split(',').count();
        assert_eq!(
            actual, EXPECTED_COLUMN_COUNT,
            "RETURN_COLUMNS projects {actual} columns but entry_from_row reads {EXPECTED_COLUMN_COUNT}; keep them in sync"
        );
    }

    #[test]
    fn entry_from_row_rejects_short_row() {
        let row: Vec<Value> = vec![Value::Int64(1); EXPECTED_COLUMN_COUNT - 1];
        let err = entry_from_row(&row).unwrap_err();
        assert!(
            matches!(err, Error::MalformedRow { expected, actual }
                if expected == EXPECTED_COLUMN_COUNT && actual == EXPECTED_COLUMN_COUNT - 1),
            "expected MalformedRow, got {err:?}"
        );
    }

    #[test]
    fn record_assigns_monotonic_ids() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");

        let e1 = tl
            .record(
                "alice",
                &layer,
                ChangeAction::Create,
                EntityKind::Node,
                "node-1",
                None,
                None,
                None,
            )
            .unwrap();
        let e2 = tl
            .record(
                "alice",
                &layer,
                ChangeAction::Update,
                EntityKind::Node,
                "node-1",
                None,
                None,
                None,
            )
            .unwrap();

        assert_eq!(e1.id, 1);
        assert_eq!(e2.id, 2);
        assert!(e2.timestamp >= e1.timestamp);
    }

    #[test]
    fn record_stores_entry_in_database() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");

        tl.record(
            "bob",
            &layer,
            ChangeAction::Create,
            EntityKind::Node,
            "node-x",
            None,
            Some(serde_json::json!({"name": "Bob"})),
            None,
        )
        .unwrap();

        // Query the timeline database directly.
        let session = tl.db().session();

        let result = session
            .execute("MATCH (n:ChangelogEntry) RETURN n.canonical_id")
            .unwrap();

        assert!(!result.is_empty(), "expected at least one ChangelogEntry node");

        let ids: Vec<String> = result
            .rows()
            .iter()
            .filter_map(|row| match row.first() {
                Some(Value::String(s)) => Some(s.to_string()),
                _ => None,
            })
            .collect();
        assert!(ids.contains(&"changelog-1".to_string()));
    }

    #[test]
    fn record_preserves_all_fields() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("shared");

        let entry = tl
            .record(
                "carol",
                &layer,
                ChangeAction::Update,
                EntityKind::Edge,
                "edge-42",
                Some(serde_json::json!({"weight": 1})),
                Some(serde_json::json!({"weight": 2})),
                None,
            )
            .unwrap();

        // Verify the returned entry.
        assert_eq!(entry.actor, "carol");
        assert_eq!(entry.layer.as_str(), "shared");
        assert_eq!(entry.action, ChangeAction::Update);
        assert_eq!(entry.entity_kind, EntityKind::Edge);
        assert_eq!(entry.entity_id, "edge-42");
        assert_eq!(entry.before, Some(serde_json::json!({"weight": 1})));
        assert_eq!(entry.after, Some(serde_json::json!({"weight": 2})));

        // Verify persisted properties in the graph.
        let session = tl.db().session();

        let result = session
            .execute(
                "MATCH (n:ChangelogEntry {canonical_id: 'changelog-1'}) \
                 RETURN n.actor, n.layer, n.action, n.entity_kind, n.entity_id, \
                        n.before_json, n.after_json",
            )
            .unwrap();

        let row = result.rows().first().expect("should find the entry");
        assert_eq!(row[0], Value::String("carol".into()));
        assert_eq!(row[1], Value::String("shared".into()));
        assert_eq!(row[2], Value::String("Update".into()));
        assert_eq!(row[3], Value::String("Edge".into()));
        assert_eq!(row[4], Value::String("edge-42".into()));
        assert_eq!(row[5], Value::String("{\"weight\":1}".into()));
        assert_eq!(row[6], Value::String("{\"weight\":2}".into()));
    }

    #[test]
    fn record_persists_and_roundtrips_provenance() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("infra-policy");

        let provenance = WriteProvenance {
            principal_type: "interactive".to_string(),
            grant_id: "grant-123".to_string(),
            grantee_kind: "attribute".to_string(),
            grantee_key: "groups".to_string(),
            grantee_value: "infra".to_string(),
        };

        let entry = tl
            .record(
                "alice@corp.com",
                &layer,
                ChangeAction::Update,
                EntityKind::Node,
                "node-prov",
                None,
                None,
                Some(provenance.clone()),
            )
            .unwrap();
        assert_eq!(entry.provenance.as_ref(), Some(&provenance));

        // The provenance survives a read back through the query path.
        let entries = tl.query_entity("node-prov").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].provenance.as_ref(), Some(&provenance));
    }

    #[test]
    fn record_without_provenance_reads_back_none() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");

        tl.record(
            "bob",
            &layer,
            ChangeAction::Create,
            EntityKind::Node,
            "node-noprov",
            None,
            None,
            None,
        )
        .unwrap();

        let entries = tl.query_entity("node-noprov").unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].provenance.is_none());
    }

    #[test]
    fn record_promote_includes_layer_ids() {
        let tl = Timeline::in_memory().unwrap();

        let entry = tl
            .record(
                "dave",
                &test_layer_id("shared"),
                ChangeAction::Promote {
                    from: test_layer_id("draft"),
                    to: test_layer_id("shared"),
                },
                EntityKind::Node,
                "node-p",
                None,
                None,
                None,
            )
            .unwrap();

        assert!(matches!(
            entry.action,
            ChangeAction::Promote { ref from, ref to }
            if from.as_str() == "draft" && to.as_str() == "shared"
        ));

        // Verify stored properties.
        let session = tl.db().session();

        let result = session
            .execute(
                "MATCH (n:ChangelogEntry {canonical_id: 'changelog-1'}) \
                 RETURN n.action, n.action_from_layer, n.action_to_layer",
            )
            .unwrap();

        let row = result.rows().first().expect("should find the entry");
        assert_eq!(row[0], Value::String("Promote".into()));
        assert_eq!(row[1], Value::String("draft".into()));
        assert_eq!(row[2], Value::String("shared".into()));
    }

    #[test]
    fn record_demote_includes_layer_ids() {
        let tl = Timeline::in_memory().unwrap();

        let entry = tl
            .record(
                "eve",
                &test_layer_id("draft"),
                ChangeAction::Demote {
                    from: test_layer_id("shared"),
                    to: test_layer_id("draft"),
                },
                EntityKind::Node,
                "node-d",
                None,
                None,
                None,
            )
            .unwrap();

        assert!(matches!(
            entry.action,
            ChangeAction::Demote { ref from, ref to }
            if from.as_str() == "shared" && to.as_str() == "draft"
        ));

        let session = tl.db().session();

        let result = session
            .execute(
                "MATCH (n:ChangelogEntry {canonical_id: 'changelog-1'}) \
                 RETURN n.action, n.action_from_layer, n.action_to_layer",
            )
            .unwrap();

        let row = result.rows().first().expect("should find the entry");
        assert_eq!(row[0], Value::String("Demote".into()));
        assert_eq!(row[1], Value::String("shared".into()));
        assert_eq!(row[2], Value::String("draft".into()));
    }

    #[test]
    fn record_consensus_promote_includes_layer_ids() {
        let tl = Timeline::in_memory().unwrap();

        let entry = tl
            .record(
                "system",
                &test_layer_id("shared"),
                ChangeAction::ConsensusPromote {
                    from: test_layer_id("alice"),
                    to: test_layer_id("shared"),
                },
                EntityKind::Node,
                "node-cp",
                None,
                None,
                None,
            )
            .unwrap();

        assert!(matches!(
            entry.action,
            ChangeAction::ConsensusPromote { ref from, ref to }
            if from.as_str() == "alice" && to.as_str() == "shared"
        ));

        // Verify stored properties.
        let session = tl.db().session();

        let result = session
            .execute(
                "MATCH (n:ChangelogEntry {canonical_id: 'changelog-1'}) \
                 RETURN n.action, n.action_from_layer, n.action_to_layer",
            )
            .unwrap();

        let row = result.rows().first().expect("should find the entry");
        assert_eq!(row[0], Value::String("ConsensusPromote".into()));
        assert_eq!(row[1], Value::String("alice".into()));
        assert_eq!(row[2], Value::String("shared".into()));
    }

    #[test]
    fn record_consensus_promote_roundtrips_through_query() {
        let tl = Timeline::in_memory().unwrap();

        tl.record(
            "system",
            &test_layer_id("shared"),
            ChangeAction::ConsensusPromote {
                from: test_layer_id("team"),
                to: test_layer_id("shared"),
            },
            EntityKind::Node,
            "node-rt",
            None,
            None,
            None,
        )
        .unwrap();

        let entries = tl.query_entity("node-rt").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].action,
            ChangeAction::ConsensusPromote {
                from: test_layer_id("team"),
                to: test_layer_id("shared"),
            }
        );
    }

    #[test]
    fn record_materialize_roundtrips_through_query() {
        let tl = Timeline::in_memory().unwrap();
        let action = ChangeAction::Materialize {
            // A comma in a layer ID must not split into two sources.
            sources: vec![test_layer_id("alice"), test_layer_id("bob,x")],
            target: test_layer_id("shared"),
        };

        tl.record(
            "system",
            &test_layer_id("shared"),
            action.clone(),
            EntityKind::Node,
            "node-mat",
            None,
            None,
            None,
        )
        .unwrap();

        let entries = tl.query_entity("node-mat").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, action);
        // A layer query reads the entry too.
        let by_layer = tl.query_layer(&test_layer_id("shared"), UNIX_EPOCH).unwrap();
        assert_eq!(by_layer.len(), 1);
    }

    #[test]
    fn materialize_row_without_stored_layers_reads_back_with_the_entry_layer_as_target() {
        let layer = test_layer_id("shared");
        let action = parse_change_action("Materialize", None, None, &layer).unwrap();
        assert_eq!(
            action,
            ChangeAction::Materialize {
                sources: vec![],
                target: layer,
            }
        );
    }

    #[test]
    fn record_without_snapshots() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");

        let entry = tl
            .record(
                "frank",
                &layer,
                ChangeAction::Delete,
                EntityKind::Node,
                "node-del",
                None,
                None,
                None,
            )
            .unwrap();

        assert!(entry.before.is_none());
        assert!(entry.after.is_none());

        // Verify that before_json and after_json are not set in the graph.
        let session = tl.db().session();

        let result = session
            .execute(
                "MATCH (n:ChangelogEntry {canonical_id: 'changelog-1'}) \
                 RETURN n.before_json, n.after_json",
            )
            .unwrap();

        let row = result.rows().first().expect("should find the entry");
        // Properties not set should be null.
        assert!(
            matches!(row[0], Value::Null) || matches!(row[0], Value::String(ref s) if s.is_empty()),
            "before_json should be null or absent, got {:?}",
            row[0]
        );
    }

    #[test]
    fn record_updates_epoch_map() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");

        // Epoch map starts empty.
        assert!(tl.epoch_map().lock().unwrap().is_empty());

        tl.record(
            "grace",
            &layer,
            ChangeAction::Create,
            EntityKind::Node,
            "node-e",
            None,
            None,
            None,
        )
        .unwrap();

        // After recording, the epoch map should have at least one entry.
        assert!(!tl.epoch_map().lock().unwrap().is_empty());
    }

    fn audit_only_entry(actor: &str, entity: &str) -> ChangelogEntry {
        ChangelogEntry {
            operator: Some(crate::EntryOperator {
                identity: "ops@example.com".into(),
                source: crate::OperatorSource::Authenticated,
            }),
            audit_only: true,
            outbox_key: None,
            id: 0,
            timestamp: SystemTime::now(),
            actor: actor.into(),
            layer: test_layer_id("scratch"),
            action: ChangeAction::Delete,
            entity_kind: EntityKind::Node,
            entity_id: entity.into(),
            before: None,
            after: None,
            provenance: None,
        }
    }

    /// Catches an audit-only entry that the feed's reads serve, or that a history read misses. It cannot show how a
    /// build that predates the label reads the database.
    #[test]
    fn an_audit_only_entry_is_in_every_history_read_and_in_no_feed_read() {
        let tl = Timeline::in_memory().unwrap();
        let layer = test_layer_id("scratch");
        tl.record(
            "alice",
            &layer,
            ChangeAction::Create,
            EntityKind::Node,
            "n",
            None,
            None,
            None,
        )
        .unwrap();
        let stored = tl
            .record_entry(&audit_only_entry("system:gc:orphan-scan", "n"))
            .unwrap();
        assert_eq!(stored.id, 2, "both labels draw from one counter");

        let epoch = UNIX_EPOCH;
        let ids = |entries: Vec<ChangelogEntry>| entries.iter().map(|e| (e.id, e.audit_only)).collect::<Vec<_>>();
        assert_eq!(ids(tl.query_entity("n").unwrap()), vec![(1, false), (2, true)]);
        assert_eq!(ids(tl.query_layer(&layer, epoch).unwrap()), vec![(1, false), (2, true)]);
        assert_eq!(
            ids(tl.query_range(epoch, SystemTime::now()).unwrap()),
            vec![(1, false), (2, true)]
        );
        let by_actor = tl.query_actor("system:gc:orphan-scan", epoch).unwrap();
        assert_eq!(ids(by_actor.clone()), vec![(2, true)]);
        assert_eq!(by_actor[0].operator.as_ref().unwrap().identity, "ops@example.com");

        assert_eq!(ids(tl.query_layer_after_entry_id(&layer, 0).unwrap()), vec![(1, false)]);
        assert!(tl.layer_entry(&layer, 2).unwrap().is_none());
        assert_eq!(tl.latest_layer_entry_id(&layer).unwrap(), Some(1));
    }

    /// Catches a counter that seeds from one label, so a reopened timeline reuses an audit-only ID.
    #[test]
    fn a_timeline_opened_on_existing_data_continues_past_both_labels() {
        let first = Timeline::in_memory().unwrap();
        first
            .record_entry(&audit_only_entry("system:gc:orphan-scan", "n"))
            .unwrap();

        let reopened = Timeline::from_db(first.db_arc()).unwrap();
        let next = reopened
            .record(
                "alice",
                &test_layer_id("scratch"),
                ChangeAction::Create,
                EntityKind::Node,
                "m",
                None,
                None,
                None,
            )
            .unwrap();

        assert_eq!(next.id, 2);
    }

    /// Catches lookup indexes that exist only for the process that built them, so a reopened timeline would scan the
    /// whole label again. It cannot show the cost of rebuilding an index that is not persisted.
    #[test]
    fn the_lookup_indexes_survive_a_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("_timeline.grafeo");
        {
            let timeline = Timeline::open(&path).unwrap();
            timeline
                .record_entry(&audit_only_entry("system:gc:orphan-scan", "n"))
                .unwrap();
        }

        let raw = elastane_core::open_database(&path).unwrap();

        for property in ["outbox_key", "entity_id"] {
            assert!(raw.has_property_index(property), "{property} lost its index on reopen");
        }

        // A build that knows nothing of the indexes opens the file with the same engine and writes through them.
        raw.execute("INSERT (:ChangelogEntry {entry_id: 99, entity_id: 'older'})")
            .unwrap();
        let found = raw
            .execute("MATCH (n:ChangelogEntry {entity_id: 'older'}) RETURN n.entry_id")
            .unwrap();
        assert_eq!(found.rows().len(), 1);
    }

    /// Catches a mint that is separate from its insert, which lets a later ID become visible before an earlier one.
    #[test]
    fn entry_ids_become_visible_in_the_order_they_are_minted() {
        let tl = Arc::new(Timeline::in_memory().unwrap());
        let layer = test_layer_id("scratch");
        let writers: Vec<_> = (0..4)
            .map(|writer| {
                let tl = Arc::clone(&tl);
                let layer = layer.clone();
                std::thread::spawn(move || {
                    for n in 0..40 {
                        tl.record(
                            &format!("writer-{writer}"),
                            &layer,
                            ChangeAction::Create,
                            EntityKind::Node,
                            &format!("n-{writer}-{n}"),
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                    }
                })
            })
            .collect();

        let mut polls = 0;
        while !writers.iter().all(|writer| writer.is_finished()) {
            let ids: Vec<u64> = tl
                .query_layer_after_entry_id(&layer, 0)
                .unwrap()
                .iter()
                .map(|e| e.id)
                .collect();
            let expected: Vec<u64> = (1..=ids.len() as u64).collect();
            assert_eq!(ids, expected, "a visible ID has a gap below it after {polls} polls");
            polls += 1;
        }
        for writer in writers {
            writer.join().unwrap();
        }
        assert_eq!(tl.query_layer_after_entry_id(&layer, 0).unwrap().len(), 160);
    }
}
