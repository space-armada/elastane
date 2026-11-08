//! Writes and their audit events share one layer transaction.

use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elastane_core::{CERTIFICATION_FINGERPRINT, Layer, is_recomputed_key};
use elastane_timeline::{ChangeAction, ChangelogEntry, EntityKind, EntryOperator, Timeline, WriteProvenance};
use grafeo::Value;

use crate::database_manager::SENTINEL_LABEL;
use crate::{Error, LayerStack, Result};

/// The label of an outbox row that waits to become a fed timeline entry.
pub(crate) const OUTBOX_LABEL: &str = "_ElastaneOutbox";

/// The label of an outbox row that waits to become an audit-only timeline entry.
///
/// A build that predates audit-only entries matches `OUTBOX_LABEL` alone. So it never sees these rows, and it keeps
/// draining the layer's fed rows as usual.
pub(crate) const AUDIT_ONLY_OUTBOX_LABEL: &str = "_ElastaneAuditOnlyOutbox";

/// The actor on an entry that records a layer's current state when a pending entry no longer matches it.
const RECOVERY_ACTOR: &str = "outbox-recovery";

pub(crate) struct OutboxSink {
    pub layer_id: String,
    pub write_time: i64,
    audit_only: bool,
    operator: Option<EntryOperator>,
    ordinal: AtomicU64,
    error: Mutex<Option<Error>>,
    fed_entities: Mutex<HashSet<String>>,
}

impl OutboxSink {
    pub fn new(layer_id: &str, write_time: i64, audit_only: bool, operator: Option<EntryOperator>) -> Self {
        Self {
            layer_id: layer_id.into(),
            write_time,
            audit_only,
            operator,
            ordinal: AtomicU64::new(0),
            error: Mutex::new(None),
            fed_entities: Mutex::new(HashSet::new()),
        }
    }

    /// Whether this transaction has filed a fed entry for `entity_id`.
    ///
    /// A build that predates audit-only entries copies the fed label alone and judges an entity by its last fed entry.
    /// An audit-only entry filed after a fed one for the same entity would leave that entry out of date for it.
    pub fn has_fed_entry(&self, entity_id: &str) -> bool {
        self.fed_entities
            .lock()
            .expect("outbox fed set poisoned")
            .contains(entity_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        layer: &dyn Layer,
        actor: &str,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
        provenance: Option<WriteProvenance>,
    ) {
        self.record_as(
            self.audit_only,
            layer,
            actor,
            action,
            entity_id,
            before,
            after,
            provenance,
        );
    }

    /// As [`Self::record`], filing the entry under the audit-only label or the fed label as `audit_only` says.
    ///
    /// Both forms draw their ordinal from the one counter of the transaction, so their keys never collide.
    #[allow(clippy::too_many_arguments)]
    pub fn record_as(
        &self,
        audit_only: bool,
        layer: &dyn Layer,
        actor: &str,
        action: ChangeAction,
        entity_id: &str,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
        provenance: Option<WriteProvenance>,
    ) {
        if !matches!(action, ChangeAction::Delete) && after.is_none() {
            *self.error.lock().expect("outbox error poisoned") =
                Some(invalid_outbox("written state could not be read inside its transaction"));
            return;
        }
        let label = if audit_only {
            AUDIT_ONLY_OUTBOX_LABEL
        } else {
            OUTBOX_LABEL
        };
        if !audit_only {
            self.fed_entities
                .lock()
                .expect("outbox fed set poisoned")
                .insert(entity_id.to_owned());
        }
        let ordinal = self.ordinal.fetch_add(1, Ordering::Relaxed);
        let key =
            serde_json::to_string(&(self.layer_id.as_str(), self.write_time, ordinal)).expect("key serialization");
        let event = ChangelogEntry {
            operator: self.operator.clone(),
            audit_only,
            id: 0,
            outbox_key: Some(key.clone()),
            timestamp: UNIX_EPOCH + Duration::from_millis(self.write_time as u64),
            actor: actor.into(),
            layer: layer.id().clone(),
            action,
            entity_kind: EntityKind::Node,
            entity_id: entity_id.into(),
            before,
            after,
            provenance,
        };
        let payload = serde_json::to_string(&event).expect("event serialization");
        if let Err(error) = layer.execute_query_with_params(
            &format!(
                "INSERT (:{label} {{format_version: 1, write_time: $time, ordinal: $ordinal, outbox_key: $key, payload: $payload}})"
            ),
            HashMap::from([
                ("time".into(), Value::Int64(self.write_time)),
                ("ordinal".into(), Value::Int64(ordinal as i64)),
                ("key".into(), Value::String(key.into())),
                ("payload".into(), Value::String(payload.into())),
            ]),
        ) {
            *self.error.lock().expect("outbox error poisoned") = Some(error.into());
        }
    }

    fn check(&self) -> Result<()> {
        self.error
            .lock()
            .expect("outbox error poisoned")
            .take()
            .map_or(Ok(()), Err)
    }
}

/// Exclusive stack borrow prevents accidental use of the nontransactional primitives until commit or drop.
pub struct LayerStackWrite<'a> {
    pub(crate) stack: LayerStack,
    pub(crate) _owner: &'a mut LayerStack,
    pub(crate) layer_id: String,
    pub(crate) write_time: i64,
}

impl Deref for LayerStackWrite<'_> {
    type Target = LayerStack;
    fn deref(&self) -> &Self::Target {
        &self.stack
    }
}

impl LayerStackWrite<'_> {
    /// The write time the transaction minted. Every stamp and every audit key of the transaction uses it.
    pub fn write_time(&self) -> i64 {
        self.write_time
    }

    /// Commits exactly once. Drop rolls an unfinished transaction back through its layer session.
    pub fn commit(self) -> Result<()> {
        commit_transaction(&self.stack, &self.layer_id)
    }

    /// Commits, syncs the layer, and copies the transaction's audit entries to the timeline.
    ///
    /// A copy that fails after the commit is [`Error::AuditEntriesPending`]. The data is durable then, and the entries
    /// wait for the next copy.
    pub fn finish(self) -> Result<()> {
        self.finish_then(|| {})
    }

    /// As [`Self::finish`], running `after_commit` once the commit has landed.
    ///
    /// The data is committed whether or not the sync succeeds, so follow-on work runs before the sync error is
    /// reported. It does not run when the commit fails. The audit entries are copied only after a sync that succeeded,
    /// since a copy for data that may not be durable would record a write that can vanish.
    pub fn finish_then(self, after_commit: impl FnOnce()) -> Result<()> {
        let Self {
            stack,
            _owner: owner,
            layer_id,
            ..
        } = self;

        commit_transaction(&stack, &layer_id)?;
        drop(stack);

        let synced = owner.sync_layer(&layer_id);
        after_commit();
        synced?;
        owner.drain_after_write(&layer_id)?;
        Ok(())
    }
}

fn commit_transaction(stack: &LayerStack, layer_id: &str) -> Result<()> {
    if let Some(sink) = &stack.outbox {
        sink.check()?;
    }
    stack.get_layer(layer_id).expect("write layer exists").commit_write()?;
    Ok(())
}

/// What a layer's sentinel is created with when the mint finds the layer has none.
#[derive(Clone)]
pub(crate) struct SentinelSeed {
    pub name: String,
    pub created_at: i64,
}

/// Records the layer's write-time high-water mark on its sentinel, inside the transaction `layer` belongs to.
///
/// The mark is an `inserted_at` on the sentinel. A stamp scan over the layer sees it, so a revive that lowers the
/// newest retire time cannot let the next write reissue an outbox key. A layer with no sentinel gets one here, with
/// the identity that layer initialization writes and no fingerprint rule marker.
pub(crate) fn stamp_write_time(layer: &dyn Layer, seed: &SentinelSeed, write_time: i64) -> Result<()> {
    let existing = layer.execute_query(&format!("MATCH (m:{SENTINEL_LABEL}) RETURN count(m)"))?;
    let has_sentinel = matches!(
        existing.rows().first().and_then(|row| row.first()),
        Some(Value::Int64(n)) if *n > 0
    );
    if has_sentinel {
        layer.execute_query_with_params(
            &format!("MATCH (m:{SENTINEL_LABEL}) SET m.inserted_at = $time"),
            HashMap::from([("time".into(), Value::Int64(write_time))]),
        )?;
    } else {
        layer.execute_query_with_params(
            &format!(
                "INSERT (:{SENTINEL_LABEL} {{layer_id: $lid, layer_name: $lname, created_at: $cat, inserted_at: $time}})"
            ),
            HashMap::from([
                ("lid".into(), Value::String(layer.id().as_str().into())),
                ("lname".into(), Value::String(seed.name.clone().into())),
                ("cat".into(), Value::Int64(seed.created_at)),
                ("time".into(), Value::Int64(write_time)),
            ]),
        )?;
    }
    Ok(())
}

fn invalid_outbox(reason: impl Into<String>) -> Error {
    elastane_core::Error::InvalidCanonicalId(format!("invalid page outbox: {}", reason.into())).into()
}

/// One pending row, read from either outbox label.
struct Pending {
    key: String,
    write_time: i64,
    ordinal: i64,
    event: ChangelogEntry,
}

fn read_pending(layer: &dyn Layer) -> Result<Vec<Pending>> {
    let mut pending = Vec::new();
    for (label, audit_only) in [(OUTBOX_LABEL, false), (AUDIT_ONLY_OUTBOX_LABEL, true)] {
        let rows = layer.execute_query(&format!(
            "MATCH (n:{label}) RETURN n.format_version, n.outbox_key, n.payload, n.write_time, n.ordinal"
        ))?;
        for row in rows.rows() {
            if !matches!(row.first(), Some(Value::Int64(1))) {
                return Err(invalid_outbox("unsupported format version"));
            }
            let (Some(Value::String(key)), Some(Value::String(payload))) = (row.get(1), row.get(2)) else {
                return Err(invalid_outbox("missing key or payload"));
            };
            let (Some(Value::Int64(write_time)), Some(Value::Int64(ordinal))) = (row.get(3), row.get(4)) else {
                return Err(invalid_outbox("missing write time or ordinal"));
            };
            let mut event: ChangelogEntry =
                serde_json::from_str(payload).map_err(|error| invalid_outbox(error.to_string()))?;
            if event.outbox_key.as_deref() != Some(key.as_ref()) || event.layer != *layer.id() {
                return Err(invalid_outbox("payload does not match key or layer"));
            }
            event.audit_only = audit_only;
            pending.push(Pending {
                key: key.to_string(),
                write_time: *write_time,
                ordinal: *ordinal,
                event,
            });
        }
    }
    pending.sort_by_key(|item| (item.write_time, item.ordinal, item.event.audit_only));
    Ok(pending)
}

/// The live state of an entity in the layer, as an audit entry's after-image holds it.
///
/// It also returns the keys whose live value is a vector. A JSON after-image cannot tell a vector from a list of
/// floats, so the live node supplies the key set for both sides of a comparison.
fn live_state(layer: &dyn Layer, entity_id: &str) -> Result<(Option<serde_json::Value>, HashSet<String>)> {
    if layer.node_by_canonical_id(entity_id)?.is_none() {
        return Ok((None, HashSet::new()));
    }
    let properties = layer.export_subgraph(entity_id)?.properties;
    let vector_keys = properties
        .iter()
        .filter(|(_, value)| matches!(value, Value::Vector(_)))
        .map(|(key, _)| key.clone())
        .collect();
    let after = serde_json::to_value(properties).map_err(|error| invalid_outbox(error.to_string()))?;
    Ok((Some(after), vector_keys))
}

/// An after-image without the parts a write recomputes, so an exempt write draws no recovery entry.
///
/// Dropped are every recomputed key, the certification fingerprint, and the keys in `vector_keys`.
fn comparable(after: &Option<serde_json::Value>, vector_keys: &HashSet<String>) -> Option<serde_json::Value> {
    let Some(serde_json::Value::Object(properties)) = after else {
        return after.clone();
    };
    Some(serde_json::Value::Object(
        properties
            .iter()
            .filter(|(key, _)| {
                !is_recomputed_key(key) && key.as_str() != CERTIFICATION_FINGERPRINT && !vector_keys.contains(*key)
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    ))
}

/// Copies a layer's pending outbox rows to the timeline, then deletes them.
///
/// It reads both outbox labels in one pass, ordered by write time and ordinal across them. Lateness is judged by the
/// last pending entry of each entity only, so a merge's Update-then-Delete and a tier's retire-then-materialize draw no
/// recovery entry. A recovery entry takes the form of the entry it judged.
///
/// The copier runs under the same manager mutex as page writes and layer removal.
pub fn drain_outbox(layer: &dyn Layer, timeline: &Timeline) -> Result<u64> {
    if layer.has_write_transaction() {
        return Err(invalid_outbox("cannot copy while a write transaction is open"));
    }
    if let Some(cause) = layer.fence_cause() {
        return Err(invalid_outbox(format!("database is fenced: {cause}")));
    }
    timeline.db().ensure_writable().map_err(elastane_core::Error::from)?;
    let pending = read_pending(layer)?;

    let mut last_for_entity: HashMap<&str, usize> = HashMap::new();
    for (index, item) in pending.iter().enumerate() {
        last_for_entity.insert(item.event.entity_id.as_str(), index);
    }

    for (index, item) in pending.iter().enumerate() {
        let event = &item.event;
        let copied = timeline.contains_outbox_key(&item.key)?;
        if !copied {
            timeline.record_entry(event)?;
        }
        if last_for_entity.get(event.entity_id.as_str()) != Some(&index) {
            continue;
        }

        // Wall clocks do not order mutations: a later live state may have an equal or earlier timestamp. Compare the
        // replay's after-image with the authoritative graph, and also validate the existing history.
        let (after, vector_keys) = live_state(layer, &event.entity_id)?;
        let wanted = comparable(&after, &vector_keys);
        let history = timeline.query_entity(&event.entity_id)?;
        let mut late = comparable(&event.after, &vector_keys) != wanted;
        if !late && copied {
            late = history
                .iter()
                .rev()
                .find(|entry| entry.layer == event.layer)
                .is_some_and(|entry| comparable(&entry.after, &vector_keys) != wanted);
        }
        let current_key = format!("{}:current", item.key);
        if late && !timeline.contains_outbox_key(&current_key)? {
            let action = if after.is_some() {
                ChangeAction::Update
            } else {
                ChangeAction::Delete
            };
            timeline.record_entry(&ChangelogEntry {
                operator: event.operator.clone(),
                audit_only: event.audit_only,
                outbox_key: Some(current_key),
                id: 0,
                timestamp: SystemTime::now(),
                actor: RECOVERY_ACTOR.into(),
                layer: event.layer.clone(),
                action,
                entity_kind: EntityKind::Node,
                entity_id: event.entity_id.clone(),
                before: None,
                after,
                provenance: None,
            })?;
        }
    }

    if !pending.is_empty() {
        timeline.sync_log()?;
        for item in &pending {
            let label = if item.event.audit_only {
                AUDIT_ONLY_OUTBOX_LABEL
            } else {
                OUTBOX_LABEL
            };
            layer.execute_query_with_params(
                &format!("MATCH (n:{label} {{outbox_key: $key}}) DELETE n"),
                HashMap::from([("key".into(), Value::String(item.key.clone().into()))]),
            )?;
        }
    }
    Ok(pending.len() as u64)
}

/// Counts the rows waiting in both outbox labels.
pub fn pending_outbox_count(layer: &dyn Layer) -> Result<u64> {
    let mut total = 0;
    for label in [OUTBOX_LABEL, AUDIT_ONLY_OUTBOX_LABEL] {
        let result = layer.execute_query(&format!("MATCH (n:{label}) RETURN count(n)"))?;
        total += match result.rows().first().and_then(|row| row.first()) {
            Some(Value::Int64(n)) => *n as u64,
            _ => 0,
        };
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditMode;
    use elastane_core::{LayerId, Priority};
    use elastane_layer::SeparateDbLayer;
    use std::sync::Arc;

    fn fixture() -> (LayerStack, Arc<Timeline>) {
        let timeline = Arc::new(Timeline::in_memory().unwrap());
        let mut stack = LayerStack::new();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
            LayerId::new("pages").unwrap(),
            Priority::new(0),
        )));
        stack.set_timeline(Arc::clone(&timeline));
        (stack, timeline)
    }

    fn properties(body: &str) -> HashMap<String, Value> {
        HashMap::from([
            ("canonical_id".into(), Value::String("wiki:page:p:section".into())),
            ("body".into(), Value::String(body.into())),
        ])
    }

    #[test]
    fn a_rollback_removes_the_page_and_its_outbox_together() {
        let (mut stack, timeline) = fixture();
        {
            let write = stack.begin_write("pages").unwrap();
            let write_time = write.write_time();
            write
                .insert_node_at("pages", "Memory", properties("new"), "actor", Some(write_time))
                .unwrap();
            assert_eq!(pending_outbox_count(write.get_layer("pages").unwrap()).unwrap(), 1);
        }
        let layer = stack.get_layer("pages").unwrap();
        assert!(layer.node_by_canonical_id("wiki:page:p:section").unwrap().is_none());
        assert_eq!(pending_outbox_count(layer).unwrap(), 0);
        assert!(timeline.query_entity("wiki:page:p:section").unwrap().is_empty());
    }

    /// Catches a writer whose after-image read failed and whose entry would still commit. A non-delete entry with no
    /// after-image must fail the finish, and the data written beside it must roll back.
    #[test]
    fn a_non_delete_entry_with_no_after_image_fails_the_finish_and_commits_nothing() {
        for action in [ChangeAction::Create, ChangeAction::Update] {
            let (mut stack, timeline) = fixture();
            let write = stack.begin_write("pages").unwrap();
            let write_time = write.write_time();
            write
                .insert_node_at("pages", "Memory", properties("new"), "actor", Some(write_time))
                .unwrap();
            write.outbox.as_ref().unwrap().record(
                write.get_layer("pages").unwrap(),
                "actor",
                action,
                "wiki:page:p:other",
                None,
                None,
                None,
            );

            let error = write.finish().unwrap_err();

            assert!(error.to_string().contains("could not be read"), "{error}");
            let layer = stack.get_layer("pages").unwrap();
            assert!(layer.node_by_canonical_id("wiki:page:p:section").unwrap().is_none());
            assert_eq!(pending_outbox_count(layer).unwrap(), 0);
            assert!(timeline.query_entity("wiki:page:p:section").unwrap().is_empty());
        }
    }

    #[test]
    fn committed_outbox_entries_copy_once_with_the_original_actor_and_timestamp() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages").unwrap();
        let write_time = write.write_time();
        write
            .insert_node_at("pages", "Memory", properties("new"), "actor", Some(write_time))
            .unwrap();
        write.commit().unwrap();
        assert_eq!(stack.drain_page_outbox("pages").unwrap(), 1);
        assert_eq!(stack.drain_page_outbox("pages").unwrap(), 0);
        let events = timeline.query_entity("wiki:page:p:section").unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, "actor");
        assert_eq!(
            events[0].timestamp,
            UNIX_EPOCH + Duration::from_millis(write_time as u64)
        );
        assert!(events[0].outbox_key.is_some());
    }

    #[test]
    fn a_late_delete_is_followed_by_the_current_live_state_despite_clock_regression() {
        for timestamp in [50, 100] {
            let (mut stack, timeline) = fixture();
            let id = "wiki:page:p:section";
            let first = stack.begin_write("pages").unwrap();
            first
                .insert_node_at("pages", "Memory", properties("current"), "later", Some(50))
                .unwrap();
            first.finish().unwrap();
            timeline
                .db()
                .execute(&format!("MATCH (n:ChangelogEntry) SET n.timestamp_ms = {timestamp}"))
                .unwrap();
            let write = stack.begin_write("pages").unwrap();
            write.outbox.as_ref().unwrap().record(
                write.get_layer("pages").unwrap(),
                "old",
                ChangeAction::Delete,
                id,
                None,
                None,
                None,
            );
            write.commit().unwrap();
            stack.drain_page_outbox("pages").unwrap();
            let entries = timeline.query_entity(id).unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[1].action, ChangeAction::Delete);
            assert_eq!(entries[2].action, ChangeAction::Update);
            assert!(entries[2].after.as_ref().unwrap().to_string().contains("current"));
        }
    }

    const ID: &str = "wiki:page:p:section";

    fn export(stack: &LayerStack, id: &str) -> serde_json::Value {
        serde_json::to_value(
            stack
                .get_layer("pages")
                .unwrap()
                .export_subgraph(id)
                .unwrap()
                .properties,
        )
        .unwrap()
    }

    fn pages() -> LayerId {
        LayerId::new("pages").unwrap()
    }

    /// Catches a drain that leaves one label's rows behind, copies them out of order, or serves an audit-only entry to
    /// the feed. It cannot show how an older build's copier behaves.
    #[test]
    fn both_outbox_labels_drain_in_write_order_in_one_pass_and_only_the_fed_one_reaches_the_feed() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages").unwrap();
        let write_time = write.write_time();
        write
            .insert_node_at("pages", "Memory", properties("v1"), "fed-actor", Some(write_time))
            .unwrap();
        write.outbox.as_ref().unwrap().record_as(
            true,
            write.get_layer("pages").unwrap(),
            "audit-actor",
            ChangeAction::Update,
            ID,
            None,
            Some(export(&write, ID)),
            None,
        );
        write.commit().unwrap();

        let layer = stack.get_layer("pages").unwrap();
        assert_eq!(pending_outbox_count(layer).unwrap(), 2);
        let rows = |label: &str| {
            layer
                .execute_query(&format!("MATCH (n:{label}) RETURN n.format_version"))
                .unwrap()
                .rows()
                .to_vec()
        };
        assert_eq!(rows(OUTBOX_LABEL), vec![vec![Value::Int64(1)]]);
        assert_eq!(rows(AUDIT_ONLY_OUTBOX_LABEL), vec![vec![Value::Int64(1)]]);
        assert_eq!(layer.node_count().unwrap(), 1, "bookkeeping rows are not data");

        assert_eq!(stack.drain_page_outbox("pages").unwrap(), 2);
        assert_eq!(pending_outbox_count(stack.get_layer("pages").unwrap()).unwrap(), 0);
        let history = timeline.query_entity(ID).unwrap();
        let seen: Vec<_> = history.iter().map(|e| (e.id, e.actor.as_str(), e.audit_only)).collect();
        assert_eq!(seen, vec![(1, "fed-actor", false), (2, "audit-actor", true)]);

        let feed = timeline.query_layer_after_entry_id(&pages(), 0).unwrap();
        assert_eq!(feed.len(), 1);
        assert_eq!(feed[0].actor, "fed-actor");
        assert!(timeline.layer_entry(&pages(), 2).unwrap().is_none());
        assert_eq!(timeline.latest_layer_entry_id(&pages()).unwrap(), Some(1));
    }

    /// Catches a drain that judges every pending entry and so records a recovery entry for a merge's earlier Update.
    #[test]
    fn a_pending_fed_update_followed_by_an_audit_only_retirement_records_no_fed_delete() {
        let (mut stack, timeline) = fixture();
        stack
            .get_layer("pages")
            .unwrap()
            .insert_node("Memory", properties("live"))
            .unwrap();
        let write = stack.begin_write("pages").unwrap();
        let layer = write.get_layer("pages").unwrap();
        let sink = write.outbox.as_ref().unwrap();
        sink.record_as(
            false,
            layer,
            "editor",
            ChangeAction::Update,
            ID,
            None,
            Some(export(&write, ID)),
            None,
        );
        layer.remove_node_at(ID, Some(write.write_time())).unwrap();
        sink.record_as(
            true,
            layer,
            "system:gc:orphan-scan",
            ChangeAction::Delete,
            ID,
            None,
            None,
            None,
        );
        write.commit().unwrap();

        stack.drain_page_outbox("pages").unwrap();

        let history = timeline.query_entity(ID).unwrap();
        assert_eq!(history.len(), 2);
        assert!(history.iter().all(|e| e.actor != RECOVERY_ACTOR), "{history:?}");
        assert!(
            !history
                .iter()
                .any(|e| e.action == ChangeAction::Delete && !e.audit_only)
        );
    }

    /// Catches a recovery entry that leaks into the feed when the judged entry was audit-only.
    #[test]
    fn a_recovery_entry_takes_the_form_of_the_entry_it_judged() {
        let (mut stack, timeline) = fixture();
        stack
            .get_layer("pages")
            .unwrap()
            .insert_node("Memory", properties("live"))
            .unwrap();
        let write = stack.begin_write("pages").unwrap();
        write.outbox.as_ref().unwrap().record_as(
            true,
            write.get_layer("pages").unwrap(),
            "system:gc:orphan-scan",
            ChangeAction::Delete,
            ID,
            None,
            None,
            None,
        );
        write.commit().unwrap();

        stack.drain_page_outbox("pages").unwrap();

        let history = timeline.query_entity(ID).unwrap();
        assert_eq!(history.len(), 2, "{history:?}");
        assert_eq!(history[1].actor, RECOVERY_ACTOR);
        assert_eq!(history[1].action, ChangeAction::Update);
        assert!(history[1].audit_only);
        assert!(history[1].outbox_key.as_deref().unwrap().ends_with(":current"));
        assert!(timeline.query_layer_after_entry_id(&pages(), 0).unwrap().is_empty());
    }

    /// Catches a synced copy's coordinate write that files audit-only beside a fed entry for the same node in one
    /// transaction. An older build never sees the audit-only label, so it judges the fed entry alone. The fed
    /// after-image lacks the new coordinate, so the older copier would file a fed recovery entry for a synced copy.
    #[test]
    fn a_coordinate_write_after_a_fed_entry_of_the_same_node_leaves_nothing_for_an_older_copier_to_mistake() {
        const SYNCED: &str = "ingest:doc:docs:a.md:s";
        let synced = |body: &str| {
            let mut props = properties(body);
            props.insert("canonical_id".into(), Value::String(SYNCED.into()));
            props.insert(
                "_provenance_sync_source_instance".into(),
                Value::String("origin".into()),
            );
            props
        };

        let (mut stack, timeline) = fixture();
        stack
            .get_layer("pages")
            .unwrap()
            .insert_node("Memory", synced("v1"))
            .unwrap();
        let write = stack.begin_write("pages").unwrap();
        write
            .upsert_node("pages", "Memory", synced("v2"), &[], "ingest")
            .unwrap();
        assert!(
            write
                .set_server_keys(
                    "pages",
                    SYNCED,
                    &[("_coord_path", Value::String("moved.md".into()))],
                    &[],
                    "ingest",
                )
                .unwrap()
        );
        write.commit().unwrap();

        stack
            .get_layer("pages")
            .unwrap()
            .execute_query(&format!("MATCH (n:{AUDIT_ONLY_OUTBOX_LABEL}) DELETE n"))
            .unwrap();
        stack.drain_page_outbox("pages").unwrap();

        let history = timeline.query_entity(SYNCED).unwrap();
        assert!(history.iter().all(|e| e.actor != RECOVERY_ACTOR), "{history:?}");
        assert!(
            history
                .last()
                .unwrap()
                .after
                .as_ref()
                .unwrap()
                .to_string()
                .contains("moved.md"),
            "the last fed entry holds the coordinate: {history:?}"
        );
    }

    /// Records one pending Update whose after-image is the live node's with `change` applied, and drains it.
    ///
    /// The live node holds a recomputed key, an embedding vector and a list of floats. Returns the node's history.
    fn drain_an_update_that_changes(change: impl FnOnce(&mut serde_json::Value)) -> Vec<ChangelogEntry> {
        let (mut stack, timeline) = fixture();
        let mut live = properties("live");
        live.insert("last_ingested_at".into(), Value::Int64(5));
        live.insert("embedding".into(), Value::Vector(vec![0.5_f32, 0.25].into()));
        live.insert("weights".into(), Value::from(vec![0.5_f64, 0.25]));
        stack.get_layer("pages").unwrap().insert_node("Memory", live).unwrap();
        let write = stack.begin_write("pages").unwrap();
        let mut after = export(&write, ID);
        change(&mut after);
        write.outbox.as_ref().unwrap().record_as(
            false,
            write.get_layer("pages").unwrap(),
            "editor",
            ChangeAction::Update,
            ID,
            None,
            Some(after),
            None,
        );
        write.commit().unwrap();

        stack.drain_page_outbox("pages").unwrap();

        timeline.query_entity(ID).unwrap()
    }

    /// Catches a lateness comparison that counts a recomputed key, a certification fingerprint or a vector.
    #[test]
    fn recomputed_keys_fingerprints_and_vectors_draw_no_recovery_entry() {
        let history = drain_an_update_that_changes(|after| {
            after["last_ingested_at"] = serde_json::json!(1);
            after[CERTIFICATION_FINGERPRINT] = serde_json::json!("another");
            after["embedding"] = serde_json::json!([0.75, 0.125]);
        });

        assert_eq!(history.len(), 1, "{history:?}");
    }

    /// Catches a comparison that drops a list of floats as if it were a vector.
    #[test]
    fn a_changed_float_list_property_draws_a_recovery_entry() {
        let history = drain_an_update_that_changes(|after| {
            after["weights"] = serde_json::json!([0.75, 0.125]);
        });

        assert_eq!(history.len(), 2, "{history:?}");
        assert_eq!(history[1].actor, RECOVERY_ACTOR);
    }

    /// Catches a write that proceeds while an earlier write's entries cannot be copied.
    #[test]
    fn a_failed_drain_refuses_the_next_write_to_the_layer() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages").unwrap();
        let write_time = write.write_time();
        write
            .insert_node_at("pages", "Memory", properties("v1"), "actor", Some(write_time))
            .unwrap();
        write.commit().unwrap();
        timeline.db().fence("timeline unavailable");

        let error = match stack.begin_write("pages") {
            Err(error) => error,
            Ok(_) => panic!("the write must be refused"),
        };

        assert!(
            matches!(error, Error::AuditEntriesPending { before_write: true, .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains("nothing was written"), "{error}");
        assert_eq!(pending_outbox_count(stack.get_layer("pages").unwrap()).unwrap(), 1);
    }

    /// Catches a mint that reads only node stamps and so lets a write reuse an outbox key.
    #[test]
    fn the_mint_keeps_its_high_water_mark_on_a_sentinel_it_creates() {
        let (mut stack, _timeline) = fixture();
        let sentinel = |stack: &LayerStack| {
            stack
                .get_layer("pages")
                .unwrap()
                .execute_query(&format!(
                    "MATCH (m:{SENTINEL_LABEL}) RETURN m.layer_id, m.layer_name, m.created_at, m.inserted_at, m.fingerprint_rule"
                ))
                .unwrap()
                .rows()
                .to_vec()
        };

        let write = stack.begin_write("pages").unwrap();
        let first = write.write_time();
        write.commit().unwrap();
        assert_eq!(
            sentinel(&stack),
            vec![vec![
                Value::String("pages".into()),
                Value::String("pages".into()),
                Value::Int64(first),
                Value::Int64(first),
                Value::Null,
            ]],
            "a created sentinel carries the identity and no fingerprint rule marker"
        );

        let write = stack.begin_write("pages").unwrap();
        let second = write.write_time();
        write.commit().unwrap();
        assert!(second > first, "a write that stamps nothing still advances the mint");
        assert_eq!(sentinel(&stack)[0][3], Value::Int64(second));
    }

    /// Catches a mint that forgets a stamp once the newest node is gone, as a revive can leave it.
    #[test]
    fn removing_the_newest_stamped_node_cannot_let_the_next_write_reissue_a_time() {
        let (mut stack, _timeline) = fixture();
        let write = stack.begin_write("pages").unwrap();
        let first = write.write_time();
        write
            .insert_node_at("pages", "Memory", properties("v1"), "actor", Some(first))
            .unwrap();
        write.commit().unwrap();
        stack.drain_page_outbox("pages").unwrap();
        stack
            .get_layer("pages")
            .unwrap()
            .execute_query(&format!("MATCH (n {{canonical_id: '{ID}'}}) DELETE n"))
            .unwrap();

        let write = stack.begin_write("pages").unwrap();

        assert!(write.write_time() > first);
    }

    /// Catches two transactions that stamp nothing sharing an outbox key, so the second one's entry is dropped.
    #[test]
    fn two_transactions_that_stamp_nothing_keep_both_sets_of_entries() {
        let (mut stack, timeline) = fixture();
        for _ in 0..2 {
            let write = stack.begin_write("pages").unwrap();
            write.outbox.as_ref().unwrap().record(
                write.get_layer("pages").unwrap(),
                "actor",
                ChangeAction::Delete,
                "gone",
                None,
                None,
                None,
            );
            write.commit().unwrap();
        }
        stack.drain_page_outbox("pages").unwrap();

        let history = timeline.query_entity("gone").unwrap();
        assert_eq!(history.len(), 2);
        assert_ne!(history[0].outbox_key, history[1].outbox_key);
    }

    /// Catches a transaction that writes another layer, which would commit there on its own with its entry filed under
    /// the wrong layer.
    #[test]
    fn a_transaction_refuses_a_write_to_any_other_layer_and_names_both() {
        let (mut stack, _timeline) = fixture();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
            LayerId::new("other").unwrap(),
            Priority::new(1),
        )));
        let write = stack.begin_write("pages").unwrap();

        let error = write
            .insert_node_at("other", "Memory", properties("v1"), "actor", None)
            .unwrap_err();

        assert!(
            matches!(&error, Error::WrongTransactionLayer { transaction_layer, target_layer }
                if transaction_layer == "pages" && target_layer == "other"),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("`pages`") && error.to_string().contains("`other`"),
            "{error}"
        );
        assert!(
            write
                .get_layer("other")
                .unwrap()
                .node_by_canonical_id(ID)
                .unwrap()
                .is_none()
        );
    }

    /// Catches a rewrite that lands before the stack finds it cannot record, or finds the layer is not the
    /// transaction's.
    #[test]
    fn certify_clear_decree_and_revoke_are_refused_before_any_data_changes() {
        let fact = || HashMap::from([("canonical_id".into(), Value::String("fact:1".into()))]);
        let snapshot = |stack: &LayerStack, layer: &str| {
            stack
                .get_layer(layer)
                .unwrap()
                .export_subgraph("fact:1")
                .unwrap()
                .properties
        };

        let mut bare = LayerStack::with_audit_mode(AuditMode::Audited);
        bare.add_layer(Box::new(SeparateDbLayer::new_in_memory(pages(), Priority::new(0))));
        bare.get_layer("pages").unwrap().insert_node("Memory", fact()).unwrap();
        let before = snapshot(&bare, "pages");
        let refusals = [
            bare.certify("fact:1", "pages", "reviewer", None).map(|_| ()),
            bare.clear_decree("fact:1", "pages", "reviewer").map(|_| ()),
            bare.revoke_certification("fact:1", "pages", "reviewer"),
        ];
        for refusal in refusals {
            assert!(
                matches!(refusal, Err(Error::AuditOutsideTransaction { .. })),
                "{refusal:?}"
            );
        }
        assert_eq!(snapshot(&bare, "pages"), before);

        let write = bare.begin_write("pages").unwrap();
        let refusals = [
            write.certify("fact:1", "pages", "reviewer", None).map(|_| ()),
            write.clear_decree("fact:1", "pages", "reviewer").map(|_| ()),
            write.revoke_certification("fact:1", "pages", "reviewer"),
        ];
        for refusal in refusals {
            assert!(matches!(refusal, Err(Error::AuditUnavailable { .. })), "{refusal:?}");
        }
        assert_eq!(snapshot(&write, "pages"), before);
        drop(write);

        let (mut stack, _timeline) = fixture();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
            LayerId::new("other").unwrap(),
            Priority::new(1),
        )));
        stack.get_layer("other").unwrap().insert_node("Memory", fact()).unwrap();
        let before = snapshot(&stack, "other");
        let write = stack.begin_write("pages").unwrap();
        let refusal = write.certify("fact:1", "other", "reviewer", None).map(|_| ());
        assert!(
            matches!(refusal, Err(Error::WrongTransactionLayer { .. })),
            "{refusal:?}"
        );
        assert_eq!(snapshot(&write, "other"), before);
    }

    /// Catches a write that reaches the timeline outside a transaction. Its entry would not commit with its data, and a
    /// failed timeline write would only log. The stack holds a timeline here, so only the transaction check stops it.
    /// It cannot show that a path the suite never reaches is covered.
    #[test]
    fn an_audited_or_audit_only_stack_refuses_every_data_write_outside_a_transaction() {
        for mode in [AuditMode::Audited, AuditMode::AuditOnly] {
            let timeline = Arc::new(Timeline::in_memory().unwrap());
            let mut stack = LayerStack::with_timeline(mode, Arc::clone(&timeline));
            stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(pages(), Priority::new(0))));
            stack
                .get_layer("pages")
                .unwrap()
                .insert_node("Memory", properties("v1"))
                .unwrap();

            let refusals = [
                stack
                    .insert_node("pages", "Memory", HashMap::new(), "actor")
                    .map(|_| ()),
                stack.remove_node("pages", ID, "actor").map(|_| ()),
                stack.insert_edge("pages", ID, ID, "RELATES_TO", HashMap::new(), "actor"),
                stack.remove_edge("pages", ID, ID, "RELATES_TO", "actor").map(|_| ()),
                stack.unretire_node("pages", ID, "actor").map(|_| ()),
                stack.insert_produced_by_edge("pages", ID, "run", "PRODUCED_BY", "actor"),
                stack
                    .rewrite_retired_source_edge("pages", ID, "MENTIONS", crate::EdgeRewrite::Remove { to: "x" })
                    .map(|_| ()),
            ];
            for refusal in refusals {
                assert!(
                    matches!(refusal, Err(Error::AuditOutsideTransaction { .. })),
                    "{mode:?}: {refusal:?}"
                );
            }
            assert!(timeline.query_entity(ID).unwrap().is_empty(), "{mode:?}");
        }
    }

    /// Catches an audited stack with no timeline that writes anyway, and an unaudited stack that records.
    #[test]
    fn the_backstop_keys_on_the_audit_mode_and_not_on_the_timeline() {
        let layer = || Box::new(SeparateDbLayer::new_in_memory(pages(), Priority::new(0)));

        for mode in [AuditMode::Audited, AuditMode::AuditOnly] {
            let mut stack = LayerStack::with_audit_mode(mode);
            stack.add_layer(layer());
            let error = stack
                .insert_node("pages", "Memory", properties("v1"), "actor")
                .unwrap_err();
            assert!(matches!(error, Error::AuditOutsideTransaction { .. }), "{error:?}");

            let write = stack.begin_write("pages").unwrap();
            let error = write
                .insert_node("pages", "Memory", properties("v1"), "actor")
                .unwrap_err();
            assert!(matches!(error, Error::AuditUnavailable { .. }), "{error:?}");
            assert!(
                write
                    .get_layer("pages")
                    .unwrap()
                    .node_by_canonical_id(ID)
                    .unwrap()
                    .is_none()
            );
        }

        let mut stack = LayerStack::with_audit_mode(AuditMode::Unaudited);
        stack.add_layer(layer());
        stack.insert_node("pages", "Memory", properties("v1"), "actor").unwrap();
        assert!(
            stack
                .get_layer("pages")
                .unwrap()
                .node_by_canonical_id(ID)
                .unwrap()
                .is_some()
        );
        let write = stack.begin_write("pages").unwrap();
        assert!(write.outbox.is_none(), "an unaudited transaction files nothing");
    }

    /// Catches a chunked pass that commits nothing when a later chunk fails, or that keeps the failed chunk's items or
    /// entries. Chunk size 2 over five items fails on the third, so the first chunk commits and the second rolls back.
    #[test]
    fn a_failed_chunk_rolls_back_and_the_earlier_chunk_stays_committed_with_its_entries() {
        let (mut stack, timeline) = fixture();
        let ids: Vec<String> = (0..5).map(|n| format!("wiki:page:p:s{n}")).collect();

        let error = stack
            .write_in_chunks_of(2, "pages", &ids, |chunk, write_time, id| {
                if id.ends_with("s2") {
                    return Err(Error::Gc("injected".into()));
                }
                let mut props = properties("body");
                props.insert("canonical_id".into(), Value::String(id.as_str().into()));
                chunk.insert_node_at("pages", "Memory", props, "actor", Some(write_time))?;
                Ok(())
            })
            .unwrap_err();

        assert!(
            matches!(
                &error,
                Error::ChunkedWriteStopped { committed: 2, total: 5, source } if matches!(**source, Error::Gc(_))
            ),
            "{error:?}"
        );
        assert!(matches!(error.without_chunk_context(), Error::Gc(_)));
        let layer = stack.get_layer("pages").unwrap();
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(layer.node_by_canonical_id(id).unwrap().is_some(), n < 2, "{id}");
            assert_eq!(timeline.query_entity(id).unwrap().len(), usize::from(n < 2), "{id}");
        }
        assert_eq!(pending_outbox_count(layer).unwrap(), 0);
    }

    /// Catches a retire that stops partway and reports no count. The first chunk commits and its copy fails, so the
    /// retire stops there. The error names how many nodes stay retired and that they do.
    #[test]
    fn a_retire_that_stops_partway_says_how_many_nodes_stay_retired() {
        let (mut stack, timeline) = fixture();
        let ids: Vec<String> = (0..5).map(|n| format!("ingest:doc:p:s{n}")).collect();
        for id in &ids {
            let mut props = properties("body");
            props.insert("canonical_id".into(), Value::String(id.as_str().into()));
            stack.get_layer("pages").unwrap().insert_node("Memory", props).unwrap();
        }
        timeline.db().fence("timeline unavailable");

        let error = crate::gc::retire_nodes_in_chunks_of(2, &mut stack, &pages(), &ids, "retire:alice").unwrap_err();

        let message = error.to_string();
        assert!(message.contains("2 of 5 items committed"), "{message}");
        assert!(message.contains("stay committed"), "{message}");
        let layer = stack.get_layer("pages").unwrap();
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(layer.node_by_canonical_id(id).unwrap().is_some(), n >= 2, "{id}");
        }
    }

    #[test]
    fn a_copied_entry_left_in_the_outbox_is_deduplicated() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages").unwrap();
        let write_time = write.write_time();
        write
            .insert_node_at("pages", "Memory", properties("new"), "actor", Some(write_time))
            .unwrap();
        write.commit().unwrap();
        let row = stack
            .get_layer("pages")
            .unwrap()
            .execute_query("MATCH (n:_ElastaneOutbox) RETURN n.payload")
            .unwrap();
        let Value::String(payload) = &row.rows()[0][0] else {
            panic!("payload");
        };
        let event: ChangelogEntry = serde_json::from_str(payload).unwrap();
        timeline
            .record_at(
                &event.actor,
                &event.layer,
                event.action,
                event.entity_kind,
                &event.entity_id,
                event.before,
                event.after,
                event.provenance,
                event.timestamp,
                event.outbox_key,
            )
            .unwrap();
        stack.drain_page_outbox("pages").unwrap();
        assert_eq!(timeline.query_entity("wiki:page:p:section").unwrap().len(), 1);
    }
}
