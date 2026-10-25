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

/// What to do instead of writing one page-owned section into a layer on its own.
///
/// Returns `None` for an ID that is not page-owned. Each prefix has a different path, because each kind of page is
/// written by a different pipeline.
pub fn page_owned_remedy(id: &str) -> Option<&'static str> {
    if id.starts_with(DOC_CANONICAL_ID_PREFIX) {
        Some("ingest the source into the target layer directly")
    } else if id.starts_with(WIKI_PAGE_ID_PREFIX) {
        Some("publish the whole page with `page_publish`")
    } else if id.starts_with(PAGE_ID_PREFIX) {
        Some("use the page path, which moves a page as a unit")
    } else {
        None
    }
}

/// The namespace labels that [`id_namespace`] returns, besides [`OTHER_ID_NAMESPACE`].
///
/// Longer prefixes come before the shorter prefixes they extend, so the first match is the most specific one.
pub const COUNTED_ID_NAMESPACES: &[&str] = &[
    DOC_CANONICAL_ID_PREFIX,
    "ingest:commit:",
    "ingest:",
    WIKI_PAGE_ID_PREFIX,
    PAGE_ID_PREFIX,
    "fact:",
    "entity:",
    "ref:",
];

/// The label of every ID that starts with none of [`COUNTED_ID_NAMESPACES`]: random IDs and caller-chosen names.
pub const OTHER_ID_NAMESPACE: &str = "other";

/// The namespace bucket of a canonical ID, for node counts.
///
/// The bucket is the longest prefix in [`COUNTED_ID_NAMESPACES`] that `id` starts with. `ingest:` catches the ingest
/// IDs that are neither documents nor commits.
pub fn id_namespace(id: &str) -> &'static str {
    COUNTED_ID_NAMESPACES
        .iter()
        .find(|p| id.starts_with(*p))
        .copied()
        .unwrap_or(OTHER_ID_NAMESPACE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remedy_is_named_per_page_owned_prefix() {
        assert!(
            page_owned_remedy("ingest:doc:docs:g.md:intro")
                .unwrap()
                .contains("ingest")
        );
        assert!(page_owned_remedy("wiki:page:slug:a").unwrap().contains("page_publish"));
        assert!(page_owned_remedy("page:x").unwrap().contains("page path"));
        assert_eq!(page_owned_remedy("ingest:commit:x"), None);
        assert_eq!(page_owned_remedy("fact:x"), None);
        for prefix in PAGE_OWNED_ID_PREFIXES {
            assert!(page_owned_remedy(&format!("{prefix}x")).is_some(), "{prefix}");
        }
    }

    #[test]
    fn an_id_falls_in_the_longest_matching_namespace() {
        for (id, bucket) in [
            ("ingest:doc:docs:g.md:intro", "ingest:doc:"),
            ("ingest:commit:repo:abc", "ingest:commit:"),
            ("ingest:run:x", "ingest:"),
            ("wiki:page:slug:a", "wiki:page:"),
            ("page:x", "page:"),
            ("fact:layer:abc", "fact:"),
            ("entity:abc", "entity:"),
            ("ref:abc", "ref:"),
            ("5f0e0f6c-0000-0000-0000-000000000000", "other"),
            ("notes:project:one", "other"),
            ("wiki:other", "other"),
        ] {
            assert_eq!(id_namespace(id), bucket, "{id}");
        }
    }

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
