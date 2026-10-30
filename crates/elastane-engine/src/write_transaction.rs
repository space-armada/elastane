//! Page mutations and their audit events share one layer transaction.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use elastane_core::Layer;
use elastane_timeline::{ChangeAction, ChangelogEntry, EntityKind, Timeline, WriteProvenance};
use grafeo::Value;

use crate::{Error, LayerStack, Result};

pub(crate) struct OutboxSink {
    pub layer_id: String,
    pub write_time: i64,
    ordinal: AtomicU64,
    error: Mutex<Option<Error>>,
}

impl OutboxSink {
    pub fn new(layer_id: &str, write_time: i64) -> Self {
        Self {
            layer_id: layer_id.into(),
            write_time,
            ordinal: AtomicU64::new(0),
            error: Mutex::new(None),
        }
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
        if !matches!(action, ChangeAction::Delete) && after.is_none() {
            *self.error.lock().expect("outbox error poisoned") =
                Some(invalid_outbox("written state could not be read inside its transaction"));
            return;
        }
        let ordinal = self.ordinal.fetch_add(1, Ordering::Relaxed);
        let key =
            serde_json::to_string(&(self.layer_id.as_str(), self.write_time, ordinal)).expect("key serialization");
        let event = ChangelogEntry {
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
            "INSERT (:_ElastaneOutbox {format_version: 1, write_time: $time, ordinal: $ordinal, outbox_key: $key, payload: $payload})",
            HashMap::from([("time".into(), Value::Int64(self.write_time)), ("ordinal".into(), Value::Int64(ordinal as i64)),
                ("key".into(), Value::String(key.into())), ("payload".into(), Value::String(payload.into()))]),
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
}

impl Deref for LayerStackWrite<'_> {
    type Target = LayerStack;
    fn deref(&self) -> &Self::Target {
        &self.stack
    }
}

impl LayerStackWrite<'_> {
    /// Commits exactly once. Drop rolls an unfinished transaction back through its layer session.
    pub fn commit(self) -> Result<()> {
        if let Some(sink) = &self.stack.outbox {
            sink.check()?;
        }
        self.stack
            .get_layer(&self.layer_id)
            .expect("write layer exists")
            .commit_write()?;
        Ok(())
    }
}

fn invalid_outbox(reason: impl Into<String>) -> Error {
    elastane_core::Error::InvalidCanonicalId(format!("invalid page outbox: {}", reason.into())).into()
}

/// The copier runs under the same manager mutex as page writes and layer removal.
pub fn drain_outbox(layer: &dyn Layer, timeline: &Timeline) -> Result<u64> {
    if layer.has_write_transaction() {
        return Err(invalid_outbox("cannot copy while a write transaction is open"));
    }
    if let Some(cause) = layer.fence_cause() {
        return Err(invalid_outbox(format!("database is fenced: {cause}")));
    }
    timeline.db().ensure_writable().map_err(elastane_core::Error::from)?;
    let pending = layer.execute_query(
        "MATCH (n:_ElastaneOutbox) RETURN n.format_version, n.outbox_key, n.payload ORDER BY n.write_time, n.ordinal",
    )?;
    let mut events = Vec::new();
    for row in pending.rows() {
        if !matches!(row.first(), Some(Value::Int64(1))) {
            return Err(invalid_outbox("unsupported format version"));
        }
        let (Some(Value::String(key)), Some(Value::String(payload))) = (row.get(1), row.get(2)) else {
            return Err(invalid_outbox("missing key or payload"));
        };
        let event: ChangelogEntry = serde_json::from_str(payload).map_err(|error| invalid_outbox(error.to_string()))?;
        if event.outbox_key.as_deref() != Some(key.as_ref()) || event.layer != *layer.id() {
            return Err(invalid_outbox("payload does not match key or layer"));
        }
        let copied = timeline.contains_outbox_key(key)?;
        events.push((key.to_string(), event, copied));
    }
    for (key, event, copied) in &events {
        // Wall clocks do not order mutations: a later live state may have an
        // equal or earlier timestamp. Compare the replay's after-image with
        // the authoritative graph, and also validate the existing history.
        let history = timeline.query_entity(&event.entity_id)?;
        let after = if layer.node_by_canonical_id(&event.entity_id)?.is_some() {
            Some(
                serde_json::to_value(layer.export_subgraph(&event.entity_id)?.properties)
                    .map_err(|error| invalid_outbox(error.to_string()))?,
            )
        } else {
            None
        };
        let late = event.after != after
            || (*copied
                && history
                    .iter()
                    .rev()
                    .find(|entry| entry.layer == event.layer)
                    .is_some_and(|entry| entry.after != after));
        if !copied {
            timeline.record_at(
                &event.actor,
                &event.layer,
                event.action.clone(),
                event.entity_kind,
                &event.entity_id,
                event.before.clone(),
                event.after.clone(),
                event.provenance.clone(),
                event.timestamp,
                Some(key.clone()),
            )?;
        }
        let current_key = format!("{key}:current");
        if late && !timeline.contains_outbox_key(&current_key)? {
            let action = if after.is_some() {
                ChangeAction::Update
            } else {
                ChangeAction::Delete
            };
            timeline.record_at(
                "outbox-recovery",
                &event.layer,
                action,
                EntityKind::Node,
                &event.entity_id,
                None,
                after,
                None,
                std::time::SystemTime::now(),
                Some(current_key),
            )?;
        }
    }
    if !events.is_empty() {
        timeline.sync_log()?;
        for (key, _, _) in &events {
            layer.execute_query_with_params(
                "MATCH (n:_ElastaneOutbox {outbox_key: $key}) DELETE n",
                HashMap::from([("key".into(), Value::String(key.clone().into()))]),
            )?;
        }
    }
    Ok(events.len() as u64)
}

pub fn pending_outbox_count(layer: &dyn Layer) -> Result<u64> {
    let result = layer.execute_query("MATCH (n:_ElastaneOutbox) RETURN count(n)")?;
    Ok(match result.rows().first().and_then(|row| row.first()) {
        Some(Value::Int64(n)) => *n as u64,
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
            let write = stack.begin_write("pages", 100).unwrap();
            write
                .insert_node_at("pages", "Memory", properties("new"), "actor", Some(100))
                .unwrap();
            assert_eq!(pending_outbox_count(write.get_layer("pages").unwrap()).unwrap(), 1);
        }
        let layer = stack.get_layer("pages").unwrap();
        assert!(layer.node_by_canonical_id("wiki:page:p:section").unwrap().is_none());
        assert_eq!(pending_outbox_count(layer).unwrap(), 0);
        assert!(timeline.query_entity("wiki:page:p:section").unwrap().is_empty());
    }

    #[test]
    fn committed_outbox_entries_copy_once_with_the_original_actor_and_timestamp() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages", 100).unwrap();
        write
            .insert_node_at("pages", "Memory", properties("new"), "actor", Some(100))
            .unwrap();
        write.commit().unwrap();
        assert_eq!(stack.drain_page_outbox("pages").unwrap(), 1);
        assert_eq!(stack.drain_page_outbox("pages").unwrap(), 0);
        let events = timeline.query_entity("wiki:page:p:section").unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, "actor");
        assert_eq!(events[0].timestamp, UNIX_EPOCH + Duration::from_millis(100));
        assert!(events[0].outbox_key.is_some());
    }

    #[test]
    fn a_late_delete_is_followed_by_the_current_live_state_despite_clock_regression() {
        for timestamp in [50, 100] {
            let (mut stack, timeline) = fixture();
            let id = "wiki:page:p:section";
            stack
                .insert_node_at("pages", "Memory", properties("current"), "later", Some(50))
                .unwrap();
            timeline
                .db()
                .execute(&format!("MATCH (n:ChangelogEntry) SET n.timestamp_ms = {timestamp}"))
                .unwrap();
            let write = stack.begin_write("pages", 100).unwrap();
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

    #[test]
    fn a_copied_entry_left_in_the_outbox_is_deduplicated() {
        let (mut stack, timeline) = fixture();
        let write = stack.begin_write("pages", 100).unwrap();
        write
            .insert_node_at("pages", "Memory", properties("new"), "actor", Some(100))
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
