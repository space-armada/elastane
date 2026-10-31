//! Connector sync state: the disposable cursor/revision cache that makes
//! incremental catch-up cheap.
//!
//! A connector run records, per source page, the revision marker it last
//! ingested. The next catch-up run re-lists pages (cheap — metadata only) and
//! re-fetches a page's full body only when it is new or its marker changed,
//! mirroring the doc-ingest skip-unchanged model. State lives under
//! `$XDG_CACHE_HOME/elastane/state/{instance-key}/wiki-{connector}-{collection}.json`,
//! reusing the remote-ingestion state location/helper, so it is re-derivable:
//! losing it falls back to a full re-list that is idempotent under the
//! deterministic page-ID identity — a cost trade against a rate-limited source
//! API, never a correctness one.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{CliError, CliResult};

/// Persisted per-connector/per-collection sync state.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConnectorState {
    /// `source_page_id` -> last-seen revision marker (the page's `revision_id`
    /// when the source reports one, else its `updated_at`).
    pub pages: BTreeMap<String, String>,
    /// Epoch seconds of the last successful sync, recorded by connectors that
    /// drive a time-windowed catch-up (Confluence's CQL `lastmodified` filter).
    /// The window start is derived from this with a fixed overlap, so it is only
    /// ever an optimization: losing it falls back to a full re-list. Connectors
    /// that list their whole source every run (MediaWiki) leave it `None`.
    /// `serde(default)` keeps state files written before this field loadable.
    #[serde(default)]
    pub last_sync: Option<u64>,
    /// The coordinate version every page in `pages` was last sent with. A state written before coordinates existed
    /// reads as `0`, and one written under an older format reads lower than the current version. Either way the next
    /// catch-up fetches every page once, so each gains the current coordinates.
    #[serde(default)]
    pub schema_version: u32,
}

/// Filename for a connector's sync state inside the per-instance cache directory.
///
/// Follows the `doc-`/`commit-` prefix convention with a `wiki-` prefix. The
/// connector tag and collection are sanitized so an empty or path-bearing
/// collection (e.g. a namespace label with a slash or spaces) still yields a
/// single well-formed basename beside its `instance.json` sidecar.
pub(crate) fn connector_state_filename(connector: &str, collection: &str) -> String {
    let connector = sanitize_component(connector, "connector");
    let collection = sanitize_component(collection, "default");
    format!("wiki-{connector}-{collection}.json")
}

/// Reduce a name to a filesystem-safe slug: keep alphanumerics, `.`, `_`, and
/// `-`; fold every other run of characters to a single `-`; trim leading and
/// trailing `-`. An empty result falls back to `fallback` so the basename is
/// never malformed.
fn sanitize_component(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Load connector state from disk, permissively: a missing or malformed file
/// yields the default (empty) state, so a cache wipe degrades to a full re-list
/// rather than an error.
pub(crate) fn load_connector_state(path: &Path) -> ConnectorState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default()
}

/// Atomically save connector state to disk (write a sibling `.tmp`, then rename),
/// so a crash mid-write never leaves a torn state file.
pub(crate) fn save_connector_state(path: &Path, state: &ConnectorState) -> CliResult<()> {
    let json = serde_json::to_string_pretty(state).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to serialize connector state: {e}"),
    })?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &json).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to write connector state: {e}"),
    })?;
    std::fs::rename(&tmp, path).map_err(|e| CliError::IngestWiki {
        reason: format!("failed to rename connector state: {e}"),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_uses_wiki_prefix() {
        assert_eq!(
            connector_state_filename("mediawiki", "main"),
            "wiki-mediawiki-main.json"
        );
    }

    #[test]
    fn filename_sanitizes_path_and_whitespace() {
        // Slashes, spaces, and other unsafe chars collapse to single dashes.
        assert_eq!(
            connector_state_filename("mediawiki", "Help / Talk pages"),
            "wiki-mediawiki-Help-Talk-pages.json"
        );
    }

    #[test]
    fn filename_falls_back_on_empty_collection() {
        assert_eq!(connector_state_filename("mediawiki", ""), "wiki-mediawiki-default.json");
        // A collection that is *all* unsafe chars also reduces to the fallback.
        assert_eq!(
            connector_state_filename("mediawiki", "///"),
            "wiki-mediawiki-default.json"
        );
    }

    #[test]
    fn load_missing_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-mediawiki-main.json");
        assert_eq!(load_connector_state(&path), ConnectorState::default());
    }

    #[test]
    fn load_malformed_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-mediawiki-main.json");
        std::fs::write(&path, "not json {{{").unwrap();
        assert_eq!(load_connector_state(&path), ConnectorState::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-mediawiki-main.json");

        let mut state = ConnectorState::default();
        state.pages.insert("1".to_string(), "rev-100".to_string());
        state.pages.insert("2".to_string(), "rev-200".to_string());
        state.last_sync = Some(1_700_000_000);

        save_connector_state(&path, &state).unwrap();
        assert_eq!(load_connector_state(&path), state);
    }

    #[test]
    fn load_state_without_last_sync_defaults_to_none() {
        // A state file written before `last_sync` existed must still load, with
        // the new field defaulting to `None` (a full re-list, no narrowing).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-confluence-eng.json");
        std::fs::write(&path, r#"{"pages":{"1":"rev-100"}}"#).unwrap();

        let state = load_connector_state(&path);
        assert_eq!(state.pages.get("1").map(String::as_str), Some("rev-100"));
        assert_eq!(state.last_sync, None);
    }

    #[test]
    fn load_state_without_a_schema_version_reads_as_version_zero() {
        // A state file written before coordinates existed has no version. It reads as older than any real one.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-confluence-eng.json");
        std::fs::write(&path, r#"{"pages":{"1":"rev-100"},"last_sync":5}"#).unwrap();

        let state = load_connector_state(&path);
        assert_eq!(state.schema_version, 0);
        assert!(state.schema_version < elastane_core::COORDINATE_SCHEMA_VERSION);
    }

    #[test]
    fn save_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wiki-mediawiki-main.json");
        save_connector_state(&path, &ConnectorState::default()).unwrap();

        let tmp = path.with_extension("tmp");
        assert!(!tmp.exists(), "atomic save must not leave a .tmp behind");
        assert!(path.exists());
    }
}
