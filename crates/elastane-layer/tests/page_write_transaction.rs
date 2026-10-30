//! What one Grafeo transaction does for a page-sized write.
//!
//! A page write reads the page, upserts sections, retires absent ones and writes lineage edges. The
//! layer primitives run each statement on a fresh session, so each is its own commit. These tests
//! run the same statements on one session inside `begin_transaction` and pin what the engine does:
//! what the transaction sees of its own writes, what a kill before the commit leaves, what a
//! rollback writes to the log, how a nested begin and a conflicting commit behave, and what the
//! in-memory indexes hold after a rollback.
//!
//! Every crash is a child process that calls `abort()`, so no drop runs. See `support` for the
//! statements and the child plumbing.

#![cfg(unix)]

mod support;

use std::collections::HashMap;
use std::sync::Arc;

use elastane_core::{Layer, LayerId, NodeInstance, Priority};
use elastane_layer::SeparateDbLayer;
use grafeo::{GrafeoDB, Value};
use grafeo_common::utils::error::{Error, TransactionError};
use support::*;

const SPEC: Spec = Spec::SMALL;

// ---------------------------------------------------------------------------------------------
// Visibility
// ---------------------------------------------------------------------------------------------

/// The same writes through the layer's own primitives. Each primitive is a commit.
fn write_through_the_layer(layer: &SeparateDbLayer, spec: &Spec) {
    let props = |id: &str, version: u8, seed: usize| -> HashMap<String, Value> {
        section_props(id, version, T2, spec.dims, seed)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect()
    };
    for i in 0..spec.unchanged {
        layer
            .execute_query_with_params(
                "MATCH (n {canonical_id: $cid}) WHERE n.retired_at IS NULL SET n.last_ingested_at = $now",
                HashMap::from([("cid".to_owned(), s(&old_id(i))), ("now".to_owned(), Value::Int64(NOW))]),
            )
            .unwrap();
    }
    for i in spec.unchanged..spec.unchanged + spec.changed {
        let id = old_id(i);
        layer.remove_node_at(&id, Some(T2)).unwrap();
        layer
            .insert_node_at("Memory", props(&id, 2, 1000 + i), Some(T2))
            .unwrap();
    }
    for j in 0..spec.created {
        layer
            .insert_node_at("Memory", props(&new_id(j), 2, 2000 + j), Some(T2))
            .unwrap();
    }
    let dropped = spec.unchanged + spec.changed..spec.first_version_len();
    for i in dropped.clone() {
        assert!(layer.remove_node_at(&old_id(i), Some(T2)).unwrap());
    }
    for (j, i) in (0..spec.created).zip(dropped) {
        let linked = layer
            .insert_edge_between_instances(
                &NodeInstance {
                    canonical_id: &new_id(j),
                    inserted_at: T2,
                },
                &NodeInstance {
                    canonical_id: &old_id(i),
                    inserted_at: T1,
                },
                "SUPERSEDES",
                HashMap::from([("method".to_owned(), s("heuristic"))]),
            )
            .unwrap();
        assert!(linked);
    }
}

fn layer_with_first_version(spec: &Spec) -> SeparateDbLayer {
    let layer = SeparateDbLayer::new_in_memory(LayerId::new("spike").unwrap(), Priority::new(0));
    for i in 0..spec.first_version_len() {
        let id = old_id(i);
        let props: HashMap<String, Value> = section_props(&id, 1, T1, spec.dims, i)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        layer.insert_node_at("Memory", props, Some(T1)).unwrap();
    }
    layer
}

/// One transaction can carry every read and write of the page write, the lineage edge's instance
/// count and the `last_ingested_at` update included. It builds the graph the layer's own
/// primitives build.
#[test]
fn one_transaction_carries_every_read_and_write_of_a_page_write() {
    let versions = Versions::of(&SPEC);

    let layer = layer_with_first_version(&SPEC);
    write_through_the_layer(&layer, &SPEC);
    let layer_digest = support::digest_with(|query| layer.db().execute(query).unwrap());

    let db = GrafeoDB::new_in_memory();
    Stmts::auto_commit(&db).seed(&SPEC).unwrap();
    let mut session = db.session();
    session.begin_transaction().unwrap();
    let observed = Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();

    assert_eq!(
        observed.own_inserts_seen, SPEC.created,
        "count_instances sees the insert"
    );
    assert_eq!(observed.linked, SPEC.created, "every lineage edge found both ends");
    assert_eq!(observed.edges_missed, 0);

    // The edges the transaction wrote are visible to it, and to nobody else yet.
    let own_edges = Stmts::shared(&db, &session)
        .run("MATCH ()-[r:SUPERSEDES]->() RETURN count(r)", vec![])
        .unwrap();
    assert_eq!(own_edges.rows()[0][0], Value::Int64(SPEC.created as i64));
    assert_eq!(count(&db, "MATCH ()-[r:SUPERSEDES]->() RETURN count(r)"), 0);
    assert_eq!(
        versions.classify(&db),
        Version::First,
        "another session sees the old version until the commit"
    );

    session.commit().unwrap();
    assert_eq!(versions.classify(&db), Version::Second);
    assert_eq!(
        digest(&db),
        layer_digest,
        "the transaction and the primitives build one graph"
    );
}

/// The layer primitives read on fresh sessions. A fresh session does not see an insert the
/// transaction has not committed, so the lineage edge's instance count misses it. This is why a
/// transaction must carry the reads too.
#[test]
fn a_fresh_session_misses_the_transactions_own_inserts() {
    let db = GrafeoDB::new_in_memory();
    Stmts::auto_commit(&db).seed(&SPEC).unwrap();
    let mut session = db.session();
    session.begin_transaction().unwrap();
    let observed = Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
    assert_eq!(
        observed.own_inserts_seen_by_others, 0,
        "a fresh session found the insert"
    );

    // The primitives' shape: each statement on a fresh session. The edge insert finds no pair.
    let outside = Stmts::auto_commit(&db);
    assert_eq!(outside.count_instances(&new_id(0), T2).unwrap(), 0);
    assert!(!outside.link((&new_id(0), T2), (&old_id(4), T1)).unwrap());
    session.rollback().unwrap();

    let many = GrafeoDB::new_in_memory();
    Stmts::auto_commit(&many).seed(&SPEC).unwrap();
    let observed = Stmts::auto_commit(&many).write_second_version(&SPEC).unwrap();
    assert_eq!(
        observed.own_inserts_seen_by_others, SPEC.created,
        "many commits see each other"
    );
}

// ---------------------------------------------------------------------------------------------
// Kill before the commit, rollback, and the log
// ---------------------------------------------------------------------------------------------

const THIS_FILE: &str = "page_write_transaction";

fn child_main(child: &Child) -> ! {
    let dir = child.dir.as_path();
    match child.role.as_str() {
        "write_uncommitted" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            std::process::abort();
        }
        "write_committed" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.commit().unwrap();
            std::process::abort();
        }
        "write_rolled_back_then_commit_other" => {
            let db = open(dir);
            let mut session = db.session();
            session.begin_transaction().unwrap();
            Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
            session.rollback().unwrap();
            // A later commit by anyone is the event that replayed a rolled-back write on the old log.
            db.session().execute("INSERT (:Kept {name: 'kept'})").unwrap();
            std::process::abort();
        }
        "commit_other" => {
            let db = open(dir);
            db.session().execute("INSERT (:Kept {name: 'kept'})").unwrap();
            std::process::abort();
        }
        other => panic!("unknown child role {other}"),
    }
}

fn run_as_child_if_asked() {
    if let Some(child) = child_role() {
        child_main(&child);
    }
}

/// A kill before the commit leaves the old version and nothing of the new one. The statements ran
/// on the shared session, so none of them was a commit of its own.
#[test]
fn a_kill_before_the_commit_leaves_the_old_version() {
    run_as_child_if_asked();
    let dir = scratch_dir(THIS_FILE, "kill_before_commit");
    seed_dir(&dir, &SPEC);
    crash(
        "a_kill_before_the_commit_leaves_the_old_version",
        "write_uncommitted",
        &dir,
        0,
    );

    let db = open(&dir);
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::First);
}

/// The same kill, then a later commit and a second kill. The first write stays gone.
#[test]
fn an_uncommitted_page_write_stays_gone_after_a_second_crash() {
    run_as_child_if_asked();
    let dir = scratch_dir(THIS_FILE, "two_crashes");
    let test = "an_uncommitted_page_write_stays_gone_after_a_second_crash";
    seed_dir(&dir, &SPEC);
    crash(test, "write_uncommitted", &dir, 0);
    crash(test, "commit_other", &dir, 0);

    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
    assert_eq!(
        Versions::of(&SPEC).classify(&db),
        Version::First,
        "the page is the old version"
    );
}

/// A commit that returned survives a kill. The batch durability mode does not fsync, but the bytes
/// are in the file, and only a kill of the process happens here.
#[test]
fn a_committed_page_write_survives_a_kill() {
    run_as_child_if_asked();
    let dir = scratch_dir(THIS_FILE, "committed");
    seed_dir(&dir, &SPEC);
    crash("a_committed_page_write_survives_a_kill", "write_committed", &dir, 0);

    let db = open(&dir);
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::Second);
}

/// A rollback writes nothing to the log. There is no abort marker to drop, so a later commit and a
/// kill cannot bring the rolled-back write back.
#[test]
fn a_rollback_writes_nothing_and_a_later_commit_cannot_resurrect_it() {
    run_as_child_if_asked();
    let dir = scratch_dir(THIS_FILE, "rollback_log");
    seed_dir(&dir, &SPEC);
    {
        let db = open(&dir);
        let wal = db.wal().expect("the database has a log");
        let (end, records) = (wal.end_lsn(), wal.records_written());
        let mut session = db.session();
        session.begin_transaction().unwrap();
        Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
        assert_eq!(wal.end_lsn(), end, "the transaction's statements write no log");
        session.rollback().unwrap();
        assert_eq!(
            (wal.end_lsn(), wal.records_written()),
            (end, records),
            "the rollback wrote log"
        );
        assert!(!session.in_transaction());
        assert_eq!(Versions::of(&SPEC).classify(&db), Version::First);
        db.close().unwrap();
    }
    crash(
        "a_rollback_writes_nothing_and_a_later_commit_cannot_resurrect_it",
        "write_rolled_back_then_commit_other",
        &dir,
        0,
    );
    let db = open(&dir);
    assert_eq!(count(&db, "MATCH (n:Kept) RETURN count(n)"), 1);
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::First);
}

/// A rollback needs no log, so a log that takes no writes cannot make it fail.
#[test]
fn a_rollback_succeeds_with_the_log_closed() {
    let dir = scratch_dir(THIS_FILE, "rollback_closed_log");
    seed_dir(&dir, &SPEC);
    let db = open(&dir);
    let mut session = db.session();
    session.begin_transaction().unwrap();
    Stmts::shared(&db, &session).write_second_version(&SPEC).unwrap();
    db.wal().unwrap().close();
    session.rollback().expect("a rollback writes no log");
    assert_eq!(Versions::of(&SPEC).classify(&db), Version::First);
}

// ---------------------------------------------------------------------------------------------
// Nested begin and conflicts
// ---------------------------------------------------------------------------------------------

/// A second begin on a session in a transaction is a savepoint. Its commit releases the savepoint
/// and does not commit the outer transaction.
#[test]
fn a_nested_begin_is_a_savepoint() {
    let dir = scratch_dir(THIS_FILE, "nested");
    let db = open(&dir);
    let mut session = db.session();
    session.begin_transaction().unwrap();
    session.execute("INSERT (:Outer {n: 1})").unwrap();

    session.begin_transaction().expect("a nested begin is accepted");
    assert!(session.in_transaction());
    session.execute("INSERT (:Inner {n: 1})").unwrap();
    session.rollback().unwrap();
    assert!(
        session.in_transaction(),
        "the nested rollback leaves the outer transaction open"
    );
    assert_eq!(count(&db, "MATCH (n:Inner) RETURN count(n)"), 0);

    session.begin_transaction().unwrap();
    session.execute("INSERT (:Inner {n: 2})").unwrap();
    session.commit().unwrap();
    assert!(
        session.in_transaction(),
        "the nested commit does not commit the outer transaction"
    );
    assert_eq!(
        count(&db, "MATCH (n:Outer) RETURN count(n)"),
        0,
        "nothing is committed yet"
    );

    session.rollback().unwrap();
    assert!(!session.in_transaction());
    assert_eq!(count(&db, "MATCH (n:Outer) RETURN count(n)"), 0);
    assert_eq!(
        count(&db, "MATCH (n:Inner) RETURN count(n)"),
        0,
        "the outer rollback undoes a released savepoint's writes"
    );
}

/// Two transactions write one node. The second commit fails. The conflict branch writes nothing to
/// the log, ends the transaction, and removes the rows the transaction created. A clean close and a
/// reopen keep them gone.
#[test]
fn a_conflicting_commit_fails_cleanly_and_leaves_nothing() {
    let dir = scratch_dir(THIS_FILE, "conflict");
    seed_dir(&dir, &SPEC);
    {
        let db = open(&dir);
        let wal = db.wal().unwrap();
        let (from, to) = (old_id(0), old_id(1));

        // The loser begins first, then the winner deletes a node and commits. The loser's snapshot
        // still shows the node, so its statement links to it. The claim is only checked against a
        // transaction that committed after the snapshot, so the commit is where it fails.
        let mut loser = db.session();
        loser.begin_transaction().unwrap();
        loser.execute("INSERT (:Created {name: 'created'})").unwrap();

        let mut winner = db.session();
        winner.begin_transaction().unwrap();
        winner
            .execute(&format!("MATCH (n {{canonical_id: '{to}'}}) DETACH DELETE n"))
            .unwrap();
        winner.commit().unwrap();

        loser
            .execute(&format!(
                "MATCH (a {{canonical_id: '{from}'}}), (b {{canonical_id: '{to}'}}) INSERT (a)-[:LINKS]->(b)"
            ))
            .unwrap();

        let (end, records) = (wal.end_lsn(), wal.records_written());
        let error = loser.commit().expect_err("the commit that would dangle an edge loses");
        assert!(
            matches!(
                &error,
                Error::Transaction(TransactionError::WriteConflict(_) | TransactionError::Conflict)
            ),
            "a conflict error, got {error:?}"
        );
        assert_eq!(
            (wal.end_lsn(), wal.records_written()),
            (end, records),
            "the conflict wrote log"
        );
        assert!(!loser.in_transaction(), "the failed commit ended the transaction");
        assert!(!wal.is_poisoned());
        assert_eq!(
            count(&db, "MATCH (n:Created) RETURN count(n)"),
            0,
            "the created row is gone"
        );
        assert_eq!(
            count(&db, "MATCH ()-[r:LINKS]->() RETURN count(r)"),
            0,
            "the edge is gone"
        );
        db.close().expect("a clean close after a failed commit");
    }
    let db = open(&dir);
    assert_eq!(
        count(&db, "MATCH (n:Created) RETURN count(n)"),
        0,
        "a clean close folded nothing in"
    );
    assert_eq!(count(&db, "MATCH ()-[r:LINKS]->() RETURN count(r)"), 0);
    assert_eq!(
        count(
            &db,
            &format!("MATCH (n {{canonical_id: '{}'}}) RETURN count(n)", old_id(1))
        ),
        0,
        "the winner's delete stands"
    );
}

/// Two transactions set one node. The second writer fails at its statement, not at its commit. The
/// failed statement leaves the transaction open, and a rollback clears it.
#[test]
fn a_write_write_conflict_fails_at_the_statement() {
    let dir = scratch_dir(THIS_FILE, "statement_conflict");
    seed_dir(&dir, &SPEC);
    let db = open(&dir);
    let wal = db.wal().unwrap();
    let set = |value: &str| format!("MATCH (n {{canonical_id: '{}'}}) SET n.mark = '{value}'", old_id(0));

    let mut loser = db.session();
    loser.begin_transaction().unwrap();
    loser.execute("INSERT (:Created {name: 'created'})").unwrap();
    let mut winner = db.session();
    winner.begin_transaction().unwrap();
    winner.execute(&set("winner")).unwrap();
    let (end, records) = (wal.end_lsn(), wal.records_written());
    let error = loser
        .execute(&set("loser"))
        .expect_err("the second writer of a node loses");
    assert!(
        matches!(&error, Error::Transaction(TransactionError::WriteConflict(_))),
        "a conflict error, got {error:?}"
    );
    assert_eq!((wal.end_lsn(), wal.records_written()), (end, records));
    let still_open = loser.in_transaction();
    loser.rollback().unwrap();
    winner.commit().unwrap();
    assert_eq!(count(&db, "MATCH (n:Created) RETURN count(n)"), 0);
    assert_eq!(
        count(&db, "MATCH (n) WHERE n.mark = 'winner' RETURN count(n)"),
        1,
        "still_open was {still_open}"
    );
}

// ---------------------------------------------------------------------------------------------
// Indexes
// ---------------------------------------------------------------------------------------------

const EMBEDDING_DIMS: usize = 3;

trait IndexedSession {
    fn indexed_execute(&self, gql: &str, params: HashMap<String, Value>);
}

impl IndexedSession for grafeo::Session {
    fn indexed_execute(&self, gql: &str, params: HashMap<String, Value>) {
        self.execute_with_params(gql, params).unwrap();
    }
}

impl IndexedSession for elastane_core::DatabaseSession {
    fn indexed_execute(&self, gql: &str, params: HashMap<String, Value>) {
        self.execute_with_params(gql, params).unwrap();
    }
}

fn insert_indexed(session: &impl IndexedSession, name: &str, body: &str, vector: [f32; EMBEDDING_DIMS]) {
    session.indexed_execute(
        "INSERT (:Memory {canonical_id: $cid, body: $body, embedding: $v})",
        HashMap::from([
            ("cid".to_owned(), s(name)),
            ("body".to_owned(), s(body)),
            ("v".to_owned(), Value::Vector(vector.to_vec().into())),
        ]),
    );
}

fn text_hits(db: &GrafeoDB, query: &str) -> usize {
    let store = db.store().unwrap();
    let index = store.get_text_index("Memory", "body").expect("the text index exists");
    index.read().search_with_threshold(query, f64::NEG_INFINITY).len()
}

fn vector_entries(db: &GrafeoDB) -> usize {
    let store = db.store().unwrap();
    store
        .get_vector_index("Memory", "embedding")
        .expect("the vector index exists")
        .len()
}

/// A rolled-back insert leaves no text index entry, and a reopen keeps the indexes in step with the
/// graph. Page sections are written through GQL, so the test writes the same way.
#[test]
fn a_rollback_leaves_the_text_index_in_step_with_the_graph() {
    let dir = scratch_dir(THIS_FILE, "text_index");
    {
        let db = open(&dir);
        db.create_text_index("Memory", "body").unwrap();
        insert_indexed(&db.session(), "kept", "alpha kept section", [1.0, 0.0, 0.0]);
        assert_eq!(text_hits(&db, "alpha"), 1);

        let mut session = db.session();
        session.begin_transaction().unwrap();
        insert_indexed(&session, "rolled", "alpha rolled section", [0.0, 1.0, 0.0]);
        assert_eq!(
            text_hits(&db, "rolled"),
            1,
            "the insert enters the index at once, so the rollback has an entry to remove"
        );
        session.rollback().unwrap();

        assert_eq!(text_hits(&db, "rolled"), 0, "the rollback removed the entry");
        assert_eq!(text_hits(&db, "alpha"), 1);
        db.close().unwrap();
    }
    let db = open(&dir);
    assert_eq!(text_hits(&db, "rolled"), 0);
    assert_eq!(
        text_hits(&db, "alpha"),
        1,
        "the text index is rebuilt from the stored data at open"
    );
}

/// A GQL insert and a rolled-back GQL insert against a vector index. The page write must not rely
/// on either index entry, and search re-checks each hit against the live graph.
#[test]
fn a_rollback_leaves_the_vector_index_in_step_with_the_graph() {
    let dir = scratch_dir(THIS_FILE, "vector_index");
    {
        let db = open(&dir);
        db.create_vector_index(
            "Memory",
            "embedding",
            Some(EMBEDDING_DIMS),
            Some("cosine"),
            None,
            None,
            None,
        )
        .unwrap();
        insert_indexed(&db.session(), "kept", "alpha kept section", [1.0, 0.0, 0.0]);
        let after_kept = vector_entries(&db);

        let mut session = db.session();
        session.begin_transaction().unwrap();
        insert_indexed(&session, "rolled", "alpha rolled section", [0.0, 1.0, 0.0]);
        assert_eq!(after_kept, 1, "a committed GQL insert enters the vector index");
        assert_eq!(
            vector_entries(&db),
            after_kept + 1,
            "a GQL insert in a transaction enters the vector index at once, so the rollback has an entry to remove"
        );
        session.rollback().unwrap();
        let after_rollback = vector_entries(&db);
        assert_eq!(
            after_rollback, after_kept,
            "a rolled-back GQL insert left a vector index entry ({after_kept} before, {after_rollback} after)"
        );

        let layer = SeparateDbLayer::from_db(Arc::new(db.into()), LayerId::new("spike").unwrap(), Priority::new(0));
        let hits = layer
            .vector_search("Memory", "embedding", &[0.0, 1.0, 0.0], 5, None, None)
            .unwrap();
        assert!(
            hits.iter().all(|hit| hit.canonical_id.as_deref() != Some("rolled")),
            "search returned the rolled-back node"
        );
        layer.db().close().unwrap();
    }
    let db = open(&dir);
    assert_eq!(
        vector_entries(&db),
        1,
        "the vector index is rebuilt from the stored data at open, with the committed node only"
    );
}

/// A retire leaves the index entries in place, and search skips the retired node. This is the
/// check a page write relies on, since it retires by `SET retired_at` and never deletes.
#[test]
fn search_skips_a_retired_node_whose_index_entries_remain() {
    let layer = SeparateDbLayer::new_in_memory(LayerId::new("spike").unwrap(), Priority::new(0));
    let db = layer.db();
    db.create_text_index("Memory", "body").unwrap();
    db.create_vector_index(
        "Memory",
        "embedding",
        Some(EMBEDDING_DIMS),
        Some("cosine"),
        None,
        None,
        None,
    )
    .unwrap();
    insert_indexed(&db.session(), "live", "alpha live section", [1.0, 0.0, 0.0]);
    insert_indexed(&db.session(), "old", "alpha old section", [0.9, 0.1, 0.0]);
    assert_eq!(layer.text_search("Memory", "body", "alpha", 5).unwrap().len(), 2);

    db.session()
        .execute("MATCH (n {canonical_id: 'old'}) SET n.retired_at = 5")
        .unwrap();
    assert_eq!(
        db.text_candidates("Memory", "body", "old").unwrap().unwrap().len(),
        1,
        "the retire does not touch the text index"
    );
    assert_eq!(
        db.vector_index("Memory", "embedding").unwrap().unwrap().len(),
        2,
        "the retire does not touch the vector index"
    );

    let text = layer.text_search("Memory", "body", "alpha", 5).unwrap();
    let vector = layer
        .vector_search("Memory", "embedding", &[1.0, 0.0, 0.0], 5, None, None)
        .unwrap();
    for hits in [text, vector] {
        let ids: Vec<_> = hits.iter().filter_map(|h| h.canonical_id.as_deref()).collect();
        assert_eq!(ids, ["live"], "search returned a retired node");
    }
}
