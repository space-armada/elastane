//! Timing harness for the audit outbox drain against a timeline of growing size.
//!
//! It is ignored, so `make test` skips it. Run it with `make bench-outbox-drain`, which builds in release mode and
//! prints one table. The numbers belong to the machine that ran them.
//!
//! One chunk of pending rows is copied into a timeline that already holds `size` entries. The drain looks each row up
//! by its outbox key and reads the history of each entity. Both lookups are indexed, so the time of a chunk must not
//! grow with the timeline. The harness asserts that bound and prints the times.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use grafeo::Value;

use elastane_core::{LayerId, Priority};
use elastane_engine::{AuditMode, LayerStack, WRITE_CHUNK_SIZE, pending_outbox_count};
use elastane_layer::SeparateDbLayer;
use elastane_timeline::{ChangeAction, ChangelogEntry, EntityKind, Timeline};

const SIZES: [usize; 3] = [2_000, 10_000, 40_000];

/// The most the drain of one chunk may take, however large the timeline is.
const CHUNK_BOUND: Duration = Duration::from_secs(10);

/// How much slower the drain at the largest size may be than at the smallest. A whole-timeline scan per row would
/// multiply the time by the ratio of the sizes, which is twenty.
const GROWTH_BOUND: f64 = 4.0;

fn filler(i: usize) -> ChangelogEntry {
    ChangelogEntry {
        operator: None,
        audit_only: false,
        outbox_key: Some(format!("filler:{i}")),
        id: 0,
        timestamp: UNIX_EPOCH + Duration::from_millis(i as u64),
        actor: "filler".into(),
        layer: LayerId::new("elsewhere").unwrap(),
        action: ChangeAction::Create,
        entity_kind: EntityKind::Node,
        entity_id: format!("filler-entity:{i}"),
        before: None,
        after: Some(serde_json::json!({"body": "text"})),
        provenance: None,
    }
}

struct Run {
    fresh: Duration,
    retried: Duration,
}

fn run(size: usize) -> Run {
    let timeline = Arc::new(Timeline::in_memory().unwrap());
    for i in 0..size {
        timeline.record_entry(&filler(i)).unwrap();
    }

    let mut stack = LayerStack::with_audit_mode(AuditMode::Audited);
    stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
        LayerId::new("pages").unwrap(),
        Priority::new(0),
    )));
    stack.set_timeline(Arc::clone(&timeline));

    let write = stack.begin_write("pages").unwrap();
    let write_time = write.write_time();
    for n in 0..WRITE_CHUNK_SIZE {
        let properties = HashMap::from([
            ("canonical_id".to_owned(), Value::String(format!("bench:{n}").into())),
            ("body".to_owned(), Value::String("text".into())),
        ]);
        write
            .insert_node_at("pages", "Memory", properties, "bench", Some(write_time))
            .unwrap();
    }
    write.commit().unwrap();
    assert_eq!(
        pending_outbox_count(stack.get_layer("pages").unwrap()).unwrap(),
        WRITE_CHUNK_SIZE as u64
    );

    let started = Instant::now();
    assert_eq!(stack.drain_page_outbox("pages").unwrap(), WRITE_CHUNK_SIZE as u64);
    let fresh = started.elapsed();

    // A drain that was cut off after copying leaves rows behind. Its retry finds every row already copied and reads
    // each entity's history.
    let write = stack.begin_write("pages").unwrap();
    let write_time = write.write_time();
    for n in 0..WRITE_CHUNK_SIZE {
        let properties = HashMap::from([
            ("canonical_id".to_owned(), Value::String(format!("retry:{n}").into())),
            ("body".to_owned(), Value::String("text".into())),
        ]);
        write
            .insert_node_at("pages", "Memory", properties, "bench", Some(write_time))
            .unwrap();
    }
    write.commit().unwrap();
    let pending = stack.get_layer("pages").unwrap();
    let rows = pending
        .execute_query("MATCH (n:_ElastaneOutbox) RETURN n.payload, n.outbox_key")
        .unwrap();
    for row in rows.rows() {
        let (Value::String(payload), Value::String(key)) = (&row[0], &row[1]) else {
            panic!("outbox row");
        };
        let mut event: ChangelogEntry = serde_json::from_str(payload).unwrap();
        event.outbox_key = Some(key.to_string());
        timeline.record_entry(&event).unwrap();
    }
    let started = Instant::now();
    assert_eq!(stack.drain_page_outbox("pages").unwrap(), WRITE_CHUNK_SIZE as u64);
    let retried = started.elapsed();

    Run { fresh, retried }
}

#[test]
#[ignore = "timing harness; run with make bench-outbox-drain"]
fn the_drain_of_a_chunk_does_not_grow_with_the_timeline() {
    let runs: Vec<(usize, Run)> = SIZES.iter().map(|&size| (size, run(size))).collect();

    println!("\n{:>10} {:>14} {:>14}", "timeline", "drain", "retried drain");
    for (size, run) in &runs {
        println!("{size:>10} {:>12.1}ms {:>12.1}ms", ms(run.fresh), ms(run.retried));
    }
    println!("chunk of {WRITE_CHUNK_SIZE} rows\n");

    for (size, run) in &runs {
        assert!(run.fresh < CHUNK_BOUND, "drain at {size} took {:?}", run.fresh);
        assert!(
            run.retried < CHUNK_BOUND,
            "retried drain at {size} took {:?}",
            run.retried
        );
    }
    let (_, small) = &runs[0];
    let (_, large) = &runs[runs.len() - 1];
    for (name, small, large) in [
        ("drain", small.fresh, large.fresh),
        ("retried drain", small.retried, large.retried),
    ] {
        let ratio = ms(large) / ms(small).max(1.0);
        assert!(
            ratio < GROWTH_BOUND,
            "the {name} grew {ratio:.1}x for a {}x larger timeline",
            SIZES[SIZES.len() - 1] / SIZES[0]
        );
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
