//! Canonical-ID prefix sets: the reserved list and the page-owned set.
//!
//! Both sets sit here so every crate asks the same question. The two sets are different on purpose. The reserved list
//! decides which prefixes a caller may not choose. The page-owned set decides which IDs consensus never promotes.

use crate::page_key::{DOC_CANONICAL_ID_PREFIX, WIKI_PAGE_ID_PREFIX};

/// Static prefix of page-unit IDs.
pub const PAGE_ID_PREFIX: &str = "page:";

/// The ID prefixes a caller may not choose through the `canonical_id` field.
///
/// Each prefix belongs to a pipeline that writes those nodes itself. This list is the one place
/// that decides which prefixes are reserved.
pub const RESERVED_CANONICAL_ID_PREFIXES: &[&str] = &[
    "ingest:",
    "fact:",
    "entity:",
    "ref:",
    WIKI_PAGE_ID_PREFIX,
    PAGE_ID_PREFIX,
];

/// The prefixes of IDs that belong to a page.
///
/// A page moves between layers as a unit, so its sections are never promoted one at a time. This set is narrower than
/// the reserved list: `ingest:commit:` IDs are reserved but are not page-owned.
pub const PAGE_OWNED_ID_PREFIXES: &[&str] = &[DOC_CANONICAL_ID_PREFIX, WIKI_PAGE_ID_PREFIX, PAGE_ID_PREFIX];

/// Whether `id` starts with a reserved prefix.
pub fn has_reserved_id_prefix(id: &str) -> bool {
    RESERVED_CANONICAL_ID_PREFIXES.iter().any(|p| id.starts_with(p))
}

/// Whether `id` belongs to a page, so consensus must leave it alone.
///
/// This is the one predicate behind every consensus entry point. It checks the prefix only. An `ingest:doc:` ID that
/// forms no page key is still page-owned.
pub fn is_page_owned_id(id: &str) -> bool {
    PAGE_OWNED_ID_PREFIXES.iter().any(|p| id.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_owned_matches_the_three_page_prefixes() {
        for id in [
            "ingest:doc:docs:g.md:intro",
            "wiki:page:slug:a",
            "page:x",
            "ingest:doc:",
        ] {
            assert!(is_page_owned_id(id), "{id}");
        }
    }

    #[test]
    fn page_owned_leaves_other_ids_alone() {
        for id in [
            "ingest:commit:repo:abc",
            "fact:abc",
            "entity:abc",
            "ref:abc",
            "5f0e0f6c-0000-0000-0000-000000000000",
            "wiki:other",
            "pages:x",
            "",
        ] {
            assert!(!is_page_owned_id(id), "{id}");
        }
    }

    #[test]
    fn every_page_owned_prefix_is_reserved() {
        for prefix in PAGE_OWNED_ID_PREFIXES {
            assert!(has_reserved_id_prefix(prefix), "{prefix}");
        }
        assert!(has_reserved_id_prefix("ingest:commit:x"));
        assert!(!is_page_owned_id("ingest:commit:x"));
    }
}
