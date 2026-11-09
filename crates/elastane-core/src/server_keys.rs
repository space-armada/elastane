//! Property keys the server writes, and how a write treats each one.
//!
//! A caller may set only caller keys. Every other key is written by the
//! server, and a write carries it forward by its class. The key gate and the
//! carry rule both read the constants here, so they cannot drift apart.

/// Keys whose value names the node.
pub const IDENTITY_KEYS: &[&str] = &["canonical_id"];

/// Keys derived from the body. They follow the body and are recomputed only
/// when it changes.
pub const BODY_DERIVED_KEYS: &[&str] = &["body", "embedding", "embedding_config_id"];

/// Keys stamped by ingestion. Only an upsert sets them. An update carries them.
pub const INGESTION_STAMP_KEYS: &[&str] = &["last_ingested_at"];

/// The marker that sync sets after completing one copy's outgoing edges.
pub const SYNC_EDGES_COMPLETE: &str = "_sync_edges_complete";

/// Keys no write carries. A retired node is gone, not edited.
///
/// `inserted_at` stamps when a copy was inserted. A rewrite inserts a new copy, which takes its own stamp. A copy's
/// live span runs from `inserted_at` to `retired_at`.
pub const NEVER_CARRIED_KEYS: &[&str] = &["retired_at", "inserted_at", SYNC_EDGES_COMPLETE];

/// The source identity a node belongs to. A doc chunk holds the first segment of its repo or corpus ID. A connector chunk
/// holds `{source_system}:{source_collection}`. A commit node holds `@repo/{repository}`, which the layer stack derives
/// from the commit's own properties and never takes from a caller.
pub const COORDINATE_SOURCE_KEY: &str = "_coord_source";

/// The chunk's path within its source. A doc chunk holds the source-relative path. A connector chunk holds the page ID.
pub const COORDINATE_PATH_KEY: &str = "_coord_path";

/// The normalized base URL of the connector that fetched the chunk. A doc chunk has none.
pub const COORDINATE_BASE_URL_KEY: &str = "_coord_base_url";

/// Keys that place a chunk in its source.
///
/// The client names the coordinates and the server writes them, so a caller cannot set them as metadata. They are left
/// out of the unchanged-content diff and refreshed in place on every send, as the ingestion stamp is. A write that
/// names none carries the stored values.
///
/// A commit node carries only the source key. The client names none for it. The stack derives it, so a commit has no
/// path or base URL in a source.
pub const COORDINATE_KEYS: &[&str] = &[COORDINATE_SOURCE_KEY, COORDINATE_PATH_KEY, COORDINATE_BASE_URL_KEY];

/// The version of the coordinate format. A skip record or a connector state written under an older version is read as
/// changed, so the pages it covers are sent again once and gain the coordinates.
pub const COORDINATE_SCHEMA_VERSION: u32 = 1;

/// Other server-written keys. A write carries them unless the request names a
/// value.
pub const OTHER_SERVER_KEYS: &[&str] = &[
    "memory_type",
    "created_at",
    "updated_at",
    "extraction_group",
    "summarized",
];

/// Prefix of the scanner's keys. The scanner recomputes them on every write.
pub const SECRET_SCAN_KEY_PREFIX: &str = "secret_scan_";

/// Prefix of reserved system keys such as `_decree_*`, `_provenance_*` and
/// `_certification_*`. A key with this prefix is never a caller key.
pub const RESERVED_KEY_PREFIX: &str = "_";

/// Keys the server recomputes on a write.
///
/// A change to one of these never changes what a fact says. Consensus and the
/// agreement keys ignore them. Matching `secret_scan_*` keys are in
/// [`RECOMPUTED_KEY_PREFIXES`]. Vectors are excluded by value, not by name.
pub const RECOMPUTED_KEYS: &[&str] = &["last_ingested_at", "embedding_config_id"];

/// Key prefixes the server recomputes on a write.
pub const RECOMPUTED_KEY_PREFIXES: &[&str] = &[SECRET_SCAN_KEY_PREFIX];

/// How a write treats a server-written key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyClass {
    /// The node's own ID.
    Identity,
    /// Derived from the body.
    BodyDerived,
    /// Stamped by ingestion.
    IngestionStamp,
    /// Written by the secret scanner.
    SecretScan,
    /// Places a chunk in its source. Carried unless the request names a value.
    Coordinates,
    /// Dropped by every write.
    NeverCarried,
    /// Carried forward unless the request names a value.
    Other,
}

/// Classifies a key, or returns `None` for a caller key.
pub fn server_key_class(key: &str) -> Option<ServerKeyClass> {
    if IDENTITY_KEYS.contains(&key) {
        Some(ServerKeyClass::Identity)
    } else if BODY_DERIVED_KEYS.contains(&key) {
        Some(ServerKeyClass::BodyDerived)
    } else if INGESTION_STAMP_KEYS.contains(&key) {
        Some(ServerKeyClass::IngestionStamp)
    } else if COORDINATE_KEYS.contains(&key) {
        Some(ServerKeyClass::Coordinates)
    } else if NEVER_CARRIED_KEYS.contains(&key) {
        Some(ServerKeyClass::NeverCarried)
    } else if key.starts_with(SECRET_SCAN_KEY_PREFIX) {
        Some(ServerKeyClass::SecretScan)
    } else if OTHER_SERVER_KEYS.contains(&key) || key.starts_with(RESERVED_KEY_PREFIX) {
        Some(ServerKeyClass::Other)
    } else {
        None
    }
}

/// Returns `true` when the server writes `key`, so a caller may not set it.
pub fn is_server_written_key(key: &str) -> bool {
    server_key_class(key).is_some()
}

/// Returns `true` when a write recomputes `key` rather than carrying it.
pub fn is_recomputed_key(key: &str) -> bool {
    RECOMPUTED_KEYS.contains(&key) || RECOMPUTED_KEY_PREFIXES.iter().any(|p| key.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_key_has_its_class() {
        for key in IDENTITY_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::Identity));
        }
        for key in BODY_DERIVED_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::BodyDerived));
        }
        for key in INGESTION_STAMP_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::IngestionStamp));
        }
        for key in NEVER_CARRIED_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::NeverCarried));
        }
        for key in COORDINATE_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::Coordinates));
        }
        for key in OTHER_SERVER_KEYS {
            assert_eq!(server_key_class(key), Some(ServerKeyClass::Other));
        }
    }

    #[test]
    fn inserted_at_is_a_server_written_key_no_write_carries() {
        assert_eq!(server_key_class("inserted_at"), Some(ServerKeyClass::NeverCarried));
        assert!(is_server_written_key("inserted_at"));
        assert!(!is_recomputed_key("inserted_at"));
    }

    #[test]
    fn coordinates_are_reserved_keys_the_ingestion_stamp_does_not_cover() {
        for key in COORDINATE_KEYS {
            assert!(is_server_written_key(key), "{key}");
            assert!(!INGESTION_STAMP_KEYS.contains(key), "{key}");
            assert!(key.starts_with(RESERVED_KEY_PREFIX), "{key}");
            assert!(!is_recomputed_key(key), "{key}");
        }
    }

    #[test]
    fn prefixes_classify_future_keys() {
        assert_eq!(server_key_class("_decree_strength"), Some(ServerKeyClass::Other));
        assert_eq!(server_key_class("_future_system_key"), Some(ServerKeyClass::Other));
        assert_eq!(server_key_class("secret_scan_action"), Some(ServerKeyClass::SecretScan));
        assert_eq!(
            server_key_class("secret_scan_anything"),
            Some(ServerKeyClass::SecretScan)
        );
    }

    #[test]
    fn caller_keys_are_not_server_written() {
        for key in [
            "source_file",
            "title",
            "ordinal",
            "heading_path",
            "heading_path_list",
            "sub_chunk_index",
            "body_offset",
            "frontmatter.author",
            "meta.priority",
            "commit_sha",
        ] {
            assert!(!is_server_written_key(key), "{key}");
        }
    }

    #[test]
    fn recomputed_keys_are_server_written() {
        for key in RECOMPUTED_KEYS {
            assert!(is_recomputed_key(key));
            assert!(is_server_written_key(key));
        }
        assert!(is_recomputed_key("secret_scan_hits_json"));
        assert!(!is_recomputed_key("body"));
        assert!(!is_recomputed_key("created_at"));
    }
}
