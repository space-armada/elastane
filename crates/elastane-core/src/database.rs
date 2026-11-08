//! Database sessions carry the write fence across every handle clone.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use grafeo::{Config, QueryResult, Value};
use grafeo_common::utils::error::ErrorCode;

/// Shared databases stop all writes in their manager when their log becomes uncertain.
#[derive(Default)]
pub struct FenceGroup(Mutex<Option<String>>);

#[derive(Default)]
struct DatabaseState {
    cause: Mutex<Option<String>>,
    group: Mutex<Option<(Arc<FenceGroup>, bool)>>,
    transaction: AtomicBool,
}

impl DatabaseState {
    fn cause(&self) -> Option<String> {
        self.cause.lock().expect("database fence poisoned").clone().or_else(|| {
            self.group
                .lock()
                .expect("database group poisoned")
                .as_ref()
                .and_then(|(g, _)| g.0.lock().expect("shared fence poisoned").clone())
        })
    }

    fn fence(&self, cause: String) {
        let mut own = self.cause.lock().expect("database fence poisoned");
        if own.is_none() {
            tracing::error!(cause = %cause, "database fenced; stop and start the server to resume writes");
            *own = Some(cause.clone());
        }
        if let Some((group, true)) = self.group.lock().expect("database group poisoned").as_ref() {
            *group.0.lock().expect("shared fence poisoned") = Some(cause);
        }
    }

    fn observe<T>(&self, result: grafeo::Result<T>) -> grafeo::Result<T> {
        if let Err(error) = &result
            && matches!(
                error.error_code(),
                ErrorCode::CommitOutcomeUnknown | ErrorCode::LogUnavailable
            )
        {
            self.fence(error.to_string());
        }
        result
    }
}

/// A Grafeo database whose sessions enforce the application write fence.
///
/// The engine's read-only role rejects mutations, including raw GQL, without interpreting query text here.
pub struct Database {
    inner: grafeo::GrafeoDB,
    state: Arc<DatabaseState>,
}

impl Database {
    pub fn new_in_memory() -> Self {
        Self::from(grafeo::GrafeoDB::new_in_memory())
    }

    pub fn with_config(config: Config) -> grafeo::Result<Self> {
        grafeo::GrafeoDB::with_config(config).map(Self::from)
    }

    pub fn open(path: impl AsRef<Path>) -> grafeo::Result<Self> {
        grafeo::GrafeoDB::open(path).map(Self::from)
    }

    pub fn open_read_only(path: impl AsRef<Path>) -> grafeo::Result<Self> {
        grafeo::GrafeoDB::open_read_only(path).map(Self::from)
    }

    pub fn to_memory(&self) -> grafeo::Result<Self> {
        self.ensure_writable()?;
        self.inner.to_memory().map(Self::from)
    }

    pub fn is_persistent(&self) -> bool {
        self.inner.is_persistent()
    }
    pub fn path(&self) -> Option<&Path> {
        self.inner.path()
    }
    pub fn current_epoch(&self) -> grafeo_common::types::EpochId {
        self.inner.current_epoch()
    }
    pub fn buffer_manager(&self) -> &Arc<grafeo_common::memory::buffer::BufferManager> {
        self.inner.buffer_manager()
    }

    /// Erases the store's mutation interface. Direct search reads need only GraphStore.
    pub fn store(&self) -> grafeo::Result<Arc<dyn grafeo_core::graph::GraphStore>> {
        Ok(self.inner.store()?)
    }

    pub fn vector_index(
        &self,
        label: &str,
        property: &str,
    ) -> grafeo::Result<Option<Arc<grafeo_core::index::vector::VectorIndexKind>>> {
        Ok(self.inner.store()?.get_vector_index(label, property))
    }

    pub fn text_candidates(
        &self,
        label: &str,
        property: &str,
        query: &str,
    ) -> grafeo::Result<Option<Vec<(grafeo::NodeId, f64)>>> {
        Ok(self
            .inner
            .store()?
            .get_text_index(label, property)
            .map(|index| index.read().search_with_threshold(query, f64::NEG_INFINITY)))
    }

    pub fn has_text_index(&self, label: &str, property: &str) -> grafeo::Result<bool> {
        Ok(self.inner.store()?.get_text_index(label, property).is_some())
    }

    pub fn changes_between(
        &self,
        start: grafeo_common::types::EpochId,
        end: grafeo_common::types::EpochId,
    ) -> grafeo::Result<Vec<grafeo::cdc::ChangeEvent>> {
        self.inner.changes_between(start, end)
    }

    pub fn node_count(&self) -> grafeo::Result<usize> {
        self.inner.node_count()
    }
    pub fn edge_count(&self) -> grafeo::Result<usize> {
        self.inner.edge_count()
    }
    pub fn get_node(&self, id: grafeo::NodeId) -> grafeo::Result<Option<grafeo_core::graph::lpg::Node>> {
        self.inner.get_node(id)
    }
    pub fn info(&self) -> grafeo::Result<grafeo::admin::DatabaseInfo> {
        self.inner.info()
    }

    pub fn close(&self) -> grafeo::Result<()> {
        self.state.observe(self.inner.close())
    }

    pub fn save(&self, path: impl AsRef<Path>) -> grafeo::Result<()> {
        self.ensure_writable()?;
        self.state.observe(self.inner.save(path))
    }

    pub fn backup_full(&self, path: &Path) -> grafeo::Result<grafeo::database::backup::BackupSegment> {
        self.ensure_writable()?;
        self.state.observe(self.inner.backup_full(path))
    }

    pub fn backup_incremental(&self, path: &Path) -> grafeo::Result<grafeo::database::backup::BackupSegment> {
        self.ensure_writable()?;
        self.state.observe(self.inner.backup_incremental(path))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_vector_index(
        &self,
        label: &str,
        property: &str,
        dimensions: Option<usize>,
        metric: Option<&str>,
        m: Option<usize>,
        ef_construction: Option<usize>,
        quantization: Option<&str>,
    ) -> grafeo::Result<()> {
        self.inner
            .create_vector_index(label, property, dimensions, metric, m, ef_construction, quantization)
    }
    pub fn drop_vector_index(&self, label: &str, property: &str) -> grafeo::Result<bool> {
        self.inner.drop_vector_index(label, property)
    }
    pub fn rebuild_vector_index(&self, label: &str, property: &str) -> grafeo::Result<()> {
        self.inner.rebuild_vector_index(label, property)
    }
    pub fn create_text_index(&self, label: &str, property: &str) -> grafeo::Result<()> {
        self.inner.create_text_index(label, property)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn vector_search(
        &self,
        label: &str,
        property: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
        filters: Option<&HashMap<String, Value>>,
    ) -> grafeo::Result<Vec<(grafeo::NodeId, f32)>> {
        self.inner.vector_search(label, property, query, k, ef, filters)
    }
    pub fn text_search(
        &self,
        label: &str,
        property: &str,
        query: &str,
        k: usize,
        filters: Option<&HashMap<String, Value>>,
    ) -> grafeo::Result<Vec<(grafeo::NodeId, f64)>> {
        self.inner.text_search(label, property, query, k, filters)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn hybrid_search(
        &self,
        label: &str,
        text_property: &str,
        vector_property: &str,
        query_text: &str,
        query_vector: Option<&[f32]>,
        k: usize,
        fusion: Option<grafeo_core::index::text::FusionMethod>,
        filters: Option<&HashMap<String, Value>>,
    ) -> grafeo::Result<Vec<(grafeo::NodeId, f64)>> {
        self.inner.hybrid_search(
            label,
            text_property,
            vector_property,
            query_text,
            query_vector,
            k,
            fusion,
            filters,
        )
    }

    pub fn attach_fence_group(&self, group: Arc<FenceGroup>, shared: bool) {
        *self.state.group.lock().expect("database group poisoned") = Some((group, shared));
        if let Some(cause) = self.fence_cause() {
            self.fence(cause);
        }
    }

    pub fn fence_cause(&self) -> Option<String> {
        self.state.cause()
    }

    pub fn fence(&self, cause: impl Into<String>) {
        self.state.fence(cause.into());
    }

    pub fn observe_error(&self, error: &grafeo::Error) {
        if matches!(
            error.error_code(),
            ErrorCode::CommitOutcomeUnknown | ErrorCode::LogUnavailable
        ) {
            self.fence(error.to_string());
        }
    }

    pub fn transaction_is_active(&self) -> bool {
        self.state.transaction.load(Ordering::Acquire)
    }

    pub fn ensure_writable(&self) -> grafeo::Result<()> {
        if self.transaction_is_active() {
            return Err(grafeo::Error::Internal(
                "a write transaction is open on this database".into(),
            ));
        }
        if let Some(cause) = self.fence_cause() {
            tracing::error!(cause = %cause, "refused write to fenced database");
            return Err(fenced_error(&cause));
        }
        Ok(())
    }

    /// Indexes a node property so an exact-match lookup does not scan every node.
    pub fn create_property_index(&self, property: &str) -> grafeo::Result<()> {
        self.ensure_writable()?;
        self.inner.create_property_index(property)
    }

    /// Whether a node property has an index.
    pub fn has_property_index(&self, property: &str) -> bool {
        self.inner.has_property_index(property)
    }

    pub fn session(&self) -> DatabaseSession {
        DatabaseSession {
            inner: self.inner.session(),
            read_only: self.inner.session_with_role(grafeo::Role::ReadOnly),
            state: Arc::clone(&self.state),
            transaction: false,
            #[cfg(feature = "testing-fault-injection")]
            path: self.inner.path().map(Path::to_path_buf),
        }
    }

    pub fn execute(&self, query: &str) -> grafeo::Result<QueryResult> {
        self.session().execute(query)
    }

    pub fn execute_with_params(&self, query: &str, params: HashMap<String, Value>) -> grafeo::Result<QueryResult> {
        self.session().execute_with_params(query, params)
    }

    /// Syncs only persistent logs. A persistent database without one cannot acknowledge a durable write.
    pub fn sync_log(&self) -> grafeo::Result<()> {
        self.ensure_writable()?;
        #[cfg(feature = "testing-fault-injection")]
        crate::testing::boundary(crate::testing::Boundary {
            point: "sync.before",
            statement: None,
            transaction: false,
            path: self.inner.path(),
        })?;
        if !self.inner.is_persistent() {
            return Ok(());
        }
        let result = self
            .inner
            .wal()
            .ok_or_else(|| grafeo::Error::Internal("persistent database has no log".into()))
            .and_then(|log| log.sync().map_err(|e| grafeo::Error::Internal(e.to_string())));
        if let Err(error) = &result {
            self.fence(error.to_string());
        }
        #[cfg(feature = "testing-fault-injection")]
        if result.is_ok() {
            crate::testing::boundary(crate::testing::Boundary {
                point: "sync.after",
                statement: None,
                transaction: false,
                path: self.inner.path(),
            })?;
        }
        result
    }
}

impl From<grafeo::GrafeoDB> for Database {
    fn from(inner: grafeo::GrafeoDB) -> Self {
        Self {
            inner,
            state: Arc::new(DatabaseState::default()),
        }
    }
}

/// A session checks the current fence before every statement, even if it predates the fault.
pub struct DatabaseSession {
    inner: grafeo::Session,
    read_only: grafeo::Session,
    state: Arc<DatabaseState>,
    transaction: bool,
    #[cfg(feature = "testing-fault-injection")]
    path: Option<std::path::PathBuf>,
}

impl DatabaseSession {
    pub fn execute(&self, query: &str) -> grafeo::Result<QueryResult> {
        self.execute_with_params(query, HashMap::new())
    }

    pub fn execute_with_params(&self, query: &str, params: HashMap<String, Value>) -> grafeo::Result<QueryResult> {
        #[cfg(feature = "testing-fault-injection")]
        crate::testing::boundary(crate::testing::Boundary {
            point: "statement.before",
            statement: Some(query),
            transaction: self.transaction,
            path: self.path.as_deref(),
        })?;
        let restricted =
            self.state.cause().is_some() || (!self.transaction && self.state.transaction.load(Ordering::Acquire));
        let result = if restricted {
            self.read_only.execute_with_params(query, params)
        } else {
            self.inner.execute_with_params(query, params)
        };
        if restricted
            && result.is_err()
            && let Some(cause) = self.state.cause()
        {
            tracing::error!(cause = %cause, "refused mutation on fenced database");
            return Err(fenced_error(&cause));
        }
        let result = self.state.observe(result);
        #[cfg(feature = "testing-fault-injection")]
        if result.is_ok() {
            crate::testing::boundary(crate::testing::Boundary {
                point: "statement.after",
                statement: Some(query),
                transaction: self.transaction,
                path: self.path.as_deref(),
            })?;
        }
        result
    }

    pub fn begin_transaction(&mut self) -> grafeo::Result<()> {
        if let Some(cause) = self.state.cause() {
            return Err(fenced_error(&cause));
        }
        if self.transaction
            || self
                .state
                .transaction
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(grafeo::Error::Internal(
                "a write transaction is already open on this database".into(),
            ));
        }
        match self.inner.begin_transaction() {
            Ok(()) => {
                self.transaction = true;
                Ok(())
            }
            Err(error) => {
                self.state.transaction.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    pub fn commit(&mut self) -> grafeo::Result<()> {
        #[cfg(feature = "testing-fault-injection")]
        crate::testing::boundary(crate::testing::Boundary {
            point: "commit.before",
            statement: None,
            transaction: self.transaction,
            path: self.path.as_deref(),
        })?;
        let result = if let Some(cause) = self.state.cause() {
            Err(fenced_error(&cause))
        } else {
            self.inner.commit()
        };
        let result = self.state.observe(result);
        if result.is_err() {
            let _ = self.inner.rollback();
        }
        if self.transaction {
            self.transaction = false;
            self.state.transaction.store(false, Ordering::Release);
        }
        #[cfg(feature = "testing-fault-injection")]
        if result.is_ok() {
            crate::testing::boundary(crate::testing::Boundary {
                point: "commit.after",
                statement: None,
                transaction: false,
                path: self.path.as_deref(),
            })?;
        }
        result
    }

    pub fn rollback(&mut self) -> grafeo::Result<()> {
        let result = self.inner.rollback();
        if self.transaction {
            self.transaction = false;
            self.state.transaction.store(false, Ordering::Release);
        }
        self.state.observe(result)
    }
}

impl Drop for DatabaseSession {
    fn drop(&mut self) {
        if self.transaction {
            let _ = self.inner.rollback();
            self.state.transaction.store(false, Ordering::Release);
        }
    }
}

fn fenced_error(cause: &str) -> grafeo::Error {
    grafeo::Error::Transaction(grafeo_common::utils::error::TransactionError::LogUnavailable(format!(
        "database is fenced: {cause}. Stop the server and start it again to resume writes"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fence_restricts_preexisting_sessions_and_keeps_reads() {
        let db = Database::new_in_memory();
        let session = db.session();
        session.execute("INSERT (:Memory {canonical_id: 'old'})").unwrap();
        db.fence("failed sync");
        assert!(
            session
                .execute("INSERT (:Memory {canonical_id: 'new'})")
                .unwrap_err()
                .to_string()
                .contains("Stop the server")
        );
        assert_eq!(session.execute("MATCH (n:Memory) RETURN n").unwrap().rows().len(), 1);
    }

    #[test]
    fn a_shared_fence_reaches_other_database_handles() {
        let group = Arc::new(FenceGroup::default());
        let layer = Database::new_in_memory();
        let timeline = Database::new_in_memory();
        layer.attach_fence_group(Arc::clone(&group), false);
        timeline.attach_fence_group(group, true);
        let session = layer.session();
        timeline.fence("timeline sync failed");
        assert!(layer.fence_cause().unwrap().contains("timeline"));
        assert!(session.execute("INSERT (:Memory {canonical_id: 'new'})").is_err());
    }

    #[test]
    fn a_nonowning_session_cannot_release_another_transactions_guard() {
        for commit in [false, true] {
            let db = Database::new_in_memory();
            let mut owner = db.session();
            owner.begin_transaction().unwrap();
            let mut other = db.session();
            assert!(if commit { other.commit() } else { other.rollback() }.is_err());
            assert!(db.transaction_is_active());
            assert!(other.execute("INSERT (:Memory {canonical_id: 'escaped'})").is_err());
            assert!(other.begin_transaction().is_err());
            owner.rollback().unwrap();
            assert!(!db.transaction_is_active());
        }
    }

    #[test]
    fn an_active_transaction_refuses_nested_begin_and_fresh_session_writes() {
        let db = Database::new_in_memory();
        let mut transaction = db.session();
        transaction.begin_transaction().unwrap();
        transaction.execute("INSERT (:Memory {canonical_id: 'new'})").unwrap();
        assert!(transaction.begin_transaction().is_err());
        let mut fresh = db.session();
        assert!(fresh.begin_transaction().is_err());
        assert!(fresh.execute("INSERT (:Memory {canonical_id: 'escaped'})").is_err());
        transaction.rollback().unwrap();
        assert!(db.execute("MATCH (n) RETURN n").unwrap().is_empty());
        fresh.execute("INSERT (:Memory {canonical_id: 'later'})").unwrap();
    }
}
