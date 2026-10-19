//! The filter and paging rules for `memory list`, free of any transport.
//!
//! The HTTP handler gathers the memories of the visible layers and hands them here. The filter
//! applies before the page is cut, so the cursor and the counts see only the memories that match.

use std::collections::HashSet;

use elastane_core::{Layer, MetadataFilter};
use elastane_protocol::{MemoryListItem, MemoryListRequest};

/// The largest page a request may ask for.
pub(crate) const HARD_MAX: usize = 1000;

/// One page of a listing.
pub(crate) struct ListPage {
    pub(crate) memories: Vec<MemoryListItem>,
    pub(crate) total_count: usize,
    pub(crate) has_more: bool,
}

/// Parses the request's filter, refusing one that cannot be applied as written.
pub(crate) fn parse_filter(request: &MemoryListRequest) -> elastane_core::Result<Option<MetadataFilter>> {
    match request.filter.clone() {
        Some(map) => MetadataFilter::from_json(map),
        None => Ok(None),
    }
}

/// Keeps only the IDs of live `Memory` nodes in `layer` that match `filter`.
///
/// With no filter the IDs pass through unchanged.
pub(crate) fn retain_matching(
    layer: &dyn Layer,
    filter: Option<&MetadataFilter>,
    canonical_ids: &mut Vec<String>,
) -> elastane_core::Result<()> {
    let Some(filter) = filter else {
        return Ok(());
    };
    let matching: HashSet<String> = layer
        .matching_nodes("Memory", filter)?
        .into_iter()
        .filter_map(|m| m.canonical_id)
        .collect();
    canonical_ids.retain(|cid| matching.contains(cid));
    Ok(())
}

/// Orders `memories` and cuts the page the request asks for.
///
/// The error is a message for a 400.
pub(crate) fn page(mut memories: Vec<MemoryListItem>, request: &MemoryListRequest) -> Result<ListPage, String> {
    // Order by (canonical_id, layer). A client-chosen ID can repeat across
    // layers, so the ID alone is not a position.
    memories.sort_by(|a, b| {
        a.canonical_id
            .cmp(&b.canonical_id)
            .then_with(|| a.source_layer.as_str().cmp(b.source_layer.as_str()))
    });

    if request.after_layer.is_some() && request.after.is_none() {
        return Err("after_layer requires after".to_owned());
    }

    // Apply the cursor by comparison, not by position. A cursor whose item has
    // since been retired or moved still resumes in the right place instead of
    // restarting from the top.
    //
    // An `after` with no `after_layer`, as an older client sends, resumes before
    // every copy of that ID, so items repeat rather than vanish.
    let mut copies_to_pass = 0;
    if let Some(ref after) = request.after {
        match request.after_layer {
            Some(ref after_layer) => memories.retain(|m| {
                (m.canonical_id.as_str(), m.source_layer.as_str()) > (after.as_str(), after_layer.as_str())
            }),
            None => {
                memories.retain(|m| m.canonical_id.as_str() >= after.as_str());
                copies_to_pass = memories.iter().take_while(|m| m.canonical_id == *after).count();
            }
        }
    }

    let total_count = memories.len();

    // Reject explicit requests above the hard max.
    if let Some(limit) = request.limit {
        if limit > HARD_MAX {
            return Err(format!("limit must not exceed {HARD_MAX}"));
        }
    }

    // The page for an old-form cursor runs past `limit` until it has passed
    // every copy of the cursor ID and holds one item after them. Otherwise that
    // client would send the same ID again and never advance.
    let has_more = match request.limit {
        Some(limit) => {
            let page_len = limit.max(if copies_to_pass > 0 { copies_to_pass + 1 } else { 0 });
            if total_count > page_len {
                memories.truncate(page_len);
                true
            } else {
                false
            }
        }
        None => false,
    };

    Ok(ListPage {
        memories,
        total_count,
        has_more,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use elastane_core::{LayerId, Priority};
    use elastane_layer::SeparateDbLayer;
    use grafeo::Value;

    use super::*;

    fn item(cid: &str, layer: &str) -> MemoryListItem {
        MemoryListItem {
            canonical_id: cid.to_owned(),
            content: String::new(),
            memory_type: None,
            source_layer: LayerId::new(layer).unwrap(),
            properties: HashMap::new(),
        }
    }

    fn request(limit: Option<usize>, after: Option<&str>, after_layer: Option<&str>) -> MemoryListRequest {
        MemoryListRequest {
            layer_id: None,
            limit,
            after: after.map(str::to_owned),
            after_layer: after_layer.map(|l| LayerId::new(l).unwrap()),
            filter: None,
        }
    }

    fn ids(page: &ListPage) -> Vec<String> {
        page.memories
            .iter()
            .map(|m| format!("{}@{}", m.canonical_id, m.source_layer.as_str()))
            .collect()
    }

    fn items() -> Vec<MemoryListItem> {
        vec![item("b", "x"), item("a", "y"), item("a", "x"), item("c", "x")]
    }

    #[test]
    fn pages_order_by_id_then_layer_and_report_more() {
        let p = page(items(), &request(Some(2), None, None)).unwrap();
        assert_eq!(ids(&p), vec!["a@x", "a@y"]);
        assert_eq!(p.total_count, 4);
        assert!(p.has_more);
    }

    #[test]
    fn the_cursor_resumes_after_the_id_and_layer_pair() {
        let p = page(items(), &request(Some(2), Some("a"), Some("x"))).unwrap();
        assert_eq!(ids(&p), vec!["a@y", "b@x"]);
        assert_eq!(p.total_count, 3);
        assert!(p.has_more);
        let p = page(items(), &request(Some(5), Some("b"), Some("x"))).unwrap();
        assert_eq!(ids(&p), vec!["c@x"]);
        assert!(!p.has_more);
    }

    #[test]
    fn an_old_form_cursor_runs_past_the_limit_to_pass_every_copy() {
        let p = page(items(), &request(Some(1), Some("a"), None)).unwrap();
        // Both copies of `a` come back, plus one item after them.
        assert_eq!(ids(&p), vec!["a@x", "a@y", "b@x"]);
        assert!(p.has_more);
    }

    #[test]
    fn bad_requests_are_refused_with_a_message() {
        assert_eq!(
            page(items(), &request(None, None, Some("x"))).err().unwrap(),
            "after_layer requires after"
        );
        assert!(
            page(items(), &request(Some(HARD_MAX + 1), None, None))
                .err()
                .unwrap()
                .contains("must not exceed")
        );
    }

    #[test]
    fn an_unusable_filter_is_refused_by_key() {
        let mut r = request(None, None, None);
        r.filter = Some(HashMap::from([(
            "meta.k".to_owned(),
            serde_json::json!({ "$in": [1] }),
        )]));
        let err = parse_filter(&r).unwrap_err().to_string();
        assert!(err.contains("meta.k"), "{err}");
        r.filter = Some(HashMap::new());
        assert!(parse_filter(&r).unwrap().is_none());
    }

    #[test]
    fn retain_matching_keeps_only_matching_live_memories() {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new("x").unwrap(), Priority::new(0));
        for (cid, tag) in [("a", "red"), ("b", "blue"), ("c", "red")] {
            let mut props = HashMap::new();
            props.insert("canonical_id".to_owned(), Value::String(cid.into()));
            props.insert("meta.tag".to_owned(), Value::String(tag.into()));
            layer.insert_node("Memory", props).unwrap();
        }
        layer.remove_node("c").unwrap();
        let filter = MetadataFilter::equals("meta.tag", Value::String("red".into()));

        let mut all: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        retain_matching(&layer, None, &mut all).unwrap();
        assert_eq!(all.len(), 3);

        retain_matching(&layer, Some(&filter), &mut all).unwrap();
        assert_eq!(all, vec!["a".to_owned()]);
    }
}
