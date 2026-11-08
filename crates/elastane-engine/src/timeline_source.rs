//! The one timeline a database manager owns, opened on first use.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use elastane_core::FenceGroup;
use elastane_timeline::Timeline;

use crate::database_manager::{LEGACY_TIMELINE_FILENAME, TIMELINE_FILENAME, resolve_db_path};
use crate::error::{Error, Result};

/// Opens the timeline lazily and hands every caller the same instance.
///
/// One instance mints every entry ID, so two callers can never mint the same one. A stack carries this source, not
/// the timeline, because a stack is built from a shared reference and a read-only caller must not create the file.
pub struct TimelineSource {
    base_dir: PathBuf,
    fence_group: Arc<FenceGroup>,
    slot: Mutex<Option<Arc<Timeline>>>,
}

impl TimelineSource {
    pub(crate) fn new(base_dir: PathBuf, fence_group: Arc<FenceGroup>) -> Self {
        Self {
            base_dir,
            fence_group,
            slot: Mutex::new(None),
        }
    }

    /// Whether a timeline file or directory of either name is on disk.
    pub(crate) fn on_disk(&self) -> bool {
        self.base_dir.join(TIMELINE_FILENAME).exists() || self.base_dir.join(LEGACY_TIMELINE_FILENAME).exists()
    }

    /// The timeline when it is already open.
    pub fn opened(&self) -> Option<Arc<Timeline>> {
        self.slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The timeline when it is open or on disk. This never creates the file.
    pub fn existing(&self) -> Result<Option<Arc<Timeline>>> {
        let mut slot = self.slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(timeline) = slot.as_ref() {
            return Ok(Some(Arc::clone(timeline)));
        }
        if !self.on_disk() {
            return Ok(None);
        }
        let timeline = self.open()?;
        *slot = Some(Arc::clone(&timeline));
        Ok(Some(timeline))
    }

    /// The timeline, creating its file when the slug has none.
    pub fn create(&self) -> Result<Arc<Timeline>> {
        let mut slot = self.slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(timeline) = slot.as_ref() {
            return Ok(Arc::clone(timeline));
        }
        let timeline = self.open()?;
        *slot = Some(Arc::clone(&timeline));
        Ok(timeline)
    }

    fn open(&self) -> Result<Arc<Timeline>> {
        let path = resolve_db_path(&self.base_dir, TIMELINE_FILENAME, LEGACY_TIMELINE_FILENAME);
        let db = elastane_core::open_database(&path).map_err(|e| Error::DatabaseOpenFailed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        db.attach_fence_group(Arc::clone(&self.fence_group), true);
        Ok(Arc::new(Timeline::from_db(Arc::new(db))?))
    }

    /// Joins the open timeline to the manager's fence group. The group is shared, so repeating this is harmless.
    pub(crate) fn connect_fence(&self) {
        if let Some(timeline) = self.opened() {
            timeline.db().attach_fence_group(Arc::clone(&self.fence_group), true);
        }
    }
}
