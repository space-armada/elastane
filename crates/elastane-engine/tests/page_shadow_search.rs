//! Verifies the page filter inside each layer's search fetch: shadowed hits drop before the cut, the fetch refills to
//! `k` within a bound, and a page's decree is weighed once, by the filter's choice, not again per ID.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use grafeo::Value;

use elastane_core::{LayerId, MetadataFilter, Priority, RankedHit, RankingPolicy, SearchRequest, TextQuery};
use elastane_engine::{LayerStack, PAGE_FILTER_MAX_REFETCHES, PageShadowFilter, Result};

const SHARED: &str = "shared";
const TEAM: &str = "team";
const PAGE: &str = "ingest:doc:docs:guide.md";

fn stack() -> LayerStack {
    let mut stack = LayerStack::new();
    stack.add_layer(Box::new(layer(SHARED, 0)));
    stack.add_layer(Box::new(layer(TEAM, 5)));
    stack
}

fn layer(name: &str, priority: i32) -> elastane_layer::SeparateDbLayer {
    elastane_layer::SeparateDbLayer::new_in_memory(LayerId::new(name).unwrap(), Priority::new(priority))
}

fn put(stack: &LayerStack, layer: &str, cid: &str, body: &str, extra: &[(&str, &str)]) {
    let mut props = HashMap::new();
    props.insert("canonical_id".to_owned(), Value::String(cid.into()));
    props.insert("body".to_owned(), Value::String(body.into()));
    for (key, value) in extra {
        props.insert((*key).to_owned(), Value::String((*value).into()));
    }
    stack.get_layer(layer).unwrap().insert_node("Memory", props).unwrap();
}

fn index(stack: &LayerStack) {
    for name in [SHARED, TEAM] {
        stack
            .get_layer(name)
            .unwrap()
            .create_text_index("Memory", "body")
            .unwrap();
    }
}

fn request(k: usize) -> SearchRequest {
    SearchRequest {
        label: "Memory".to_owned(),
        vector: None,
        text: Some(TextQuery {
            property: "body".to_owned(),
            query_text: "alpha".to_owned(),
        }),
        k,
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    }
}

/// A short body outranks a long one for the same query term, so shadowed hits can be made to lead.
const SHORT: &str = "alpha";
const LONG: &str = "alpha filler filler filler filler filler filler filler filler filler filler filler";

/// Pins a page to one layer. A page with no pin is kept everywhere. Counts the calls it gets.
struct Pinned {
    chosen: HashMap<&'static str, &'static str>,
    calls: AtomicUsize,
}

impl Pinned {
    fn new(page: &'static str, layer: &'static str) -> Self {
        Self {
            chosen: HashMap::from([(page, layer)]),
            calls: AtomicUsize::new(0),
        }
    }
}

impl PageShadowFilter for Pinned {
    fn keeps(&self, layer_id: &str, page_key: &str) -> Result<bool> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.chosen.get(page_key).is_none_or(|chosen| *chosen == layer_id))
    }
}

fn cids(hits: &[RankedHit]) -> Vec<String> {
    let mut ids: Vec<String> = hits.iter().filter_map(|h| h.canonical_id.clone()).collect();
    ids.sort();
    ids
}

fn section(n: usize) -> String {
    format!("{PAGE}:s{n}")
}

#[test]
fn a_shadowed_page_version_drops_before_fusion() {
    let stack = stack();
    // Shared holds one section of the page. Team holds a different version, with two.
    put(&stack, SHARED, &section(1), SHORT, &[]);
    put(&stack, TEAM, &section(1), LONG, &[]);
    put(&stack, TEAM, &section(2), LONG, &[]);
    index(&stack);

    let filter = Pinned::new(PAGE, TEAM);
    let (hits, shadowed) = stack
        .search_with_expansion_page_filtered(&request(10), None, Some(&filter))
        .unwrap();

    assert_eq!(cids(&hits), vec![section(1), section(2)]);
    for hit in &hits {
        assert_eq!(
            hit.source_layer.as_str(),
            TEAM,
            "no hit comes from the shadowed version"
        );
    }
    assert_eq!(shadowed, 1);
}

#[test]
fn the_explained_path_filters_the_same_way() {
    let stack = stack();
    put(&stack, SHARED, &section(1), SHORT, &[]);
    put(&stack, TEAM, &section(1), LONG, &[]);
    index(&stack);

    let filter = Pinned::new(PAGE, TEAM);
    let (hits, shadowed) = stack
        .search_with_expansion_explained_page_filtered(&request(10), None, Some(&filter))
        .unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0.source_layer.as_str(), TEAM);
    assert_eq!(shadowed, 1);
}

#[test]
fn no_filter_leaves_search_as_it_was() {
    let stack = stack();
    put(&stack, SHARED, &section(1), SHORT, &[]);
    put(&stack, TEAM, &section(2), LONG, &[]);
    index(&stack);

    let plain = stack.search(&request(10)).unwrap();
    assert_eq!(cids(&plain), vec![section(1), section(2)]);
}

#[test]
fn the_fetch_refills_to_k_after_dropping_shadowed_hits() {
    let stack = stack();
    // Five shadowed hits lead the shared layer. Three others follow. With k = 2, the first fetch holds only shadowed
    // hits.
    for n in 1..=5 {
        put(&stack, SHARED, &section(n), SHORT, &[]);
    }
    for n in 1..=3 {
        put(&stack, SHARED, &format!("fact:keep{n}"), LONG, &[]);
    }
    put(&stack, TEAM, &section(9), LONG, &[]);
    index(&stack);

    let filter = Pinned::new(PAGE, TEAM);
    let (hits, shadowed) = stack
        .search_with_expansion_page_filtered(&request(2), None, Some(&filter))
        .unwrap();

    assert_eq!(hits.len(), 2, "the refetch fills the layer's cut to k");
    assert!(hits.iter().all(|h| {
        h.canonical_id
            .as_deref()
            .is_some_and(|c| c.starts_with("fact:keep") || c == section(9))
    }));
    assert_eq!(shadowed, 5, "each dropped hit counts once, not once per refetch");
}

#[test]
fn the_refetch_bound_returns_short() {
    let stack = stack();
    // Twenty shadowed hits lead. The refetches ask for 2, 4, 8 and 16, so the one survivor is out of reach.
    for n in 1..=20 {
        put(&stack, SHARED, &section(n), SHORT, &[]);
    }
    put(&stack, SHARED, "fact:far", LONG, &[]);
    put(&stack, TEAM, &section(99), LONG, &[]);
    index(&stack);

    assert_eq!(PAGE_FILTER_MAX_REFETCHES, 3);
    let filter = Pinned::new(PAGE, TEAM);
    let (hits, shadowed) = stack
        .search_with_expansion_page_filtered(&request(2), None, Some(&filter))
        .unwrap();

    assert_eq!(
        cids(&hits),
        vec![section(99)],
        "shared returns nothing, team returns its hit"
    );
    assert_eq!(shadowed, 16, "the final fetch asked for 16 and all were shadowed");
}

#[test]
fn a_hit_that_forms_no_page_never_reaches_the_filter() {
    let stack = stack();
    put(&stack, SHARED, "fact:one", SHORT, &[]);
    put(&stack, SHARED, "5f0e0f6c-0000-0000-0000-000000000000", SHORT, &[]);
    put(&stack, SHARED, "ingest:commit:repo:abc123", SHORT, &[]);
    // A page-owned ID that does not parse forms no page either.
    put(&stack, SHARED, "ingest:doc:only-one-segment", SHORT, &[]);
    index(&stack);

    let filter = Pinned::new(PAGE, TEAM);
    let (hits, shadowed) = stack
        .search_with_expansion_page_filtered(&request(10), None, Some(&filter))
        .unwrap();

    assert_eq!(hits.len(), 4);
    assert_eq!(shadowed, 0);
    assert_eq!(filter.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_page_decree_does_not_run_the_per_id_pre_pass() {
    let stack = stack();
    // The reader sees shared's version. Team holds a decree on the same section ID.
    put(&stack, SHARED, &section(1), SHORT, &[]);
    put(&stack, TEAM, &section(1), LONG, &[("_decree_strength", "binding")]);
    // A plain ID with the same shape keeps today's rule: the decree copy wins.
    put(&stack, SHARED, "fact:plain", SHORT, &[]);
    put(&stack, TEAM, "fact:plain", LONG, &[("_decree_strength", "binding")]);
    index(&stack);

    let filter = Pinned::new(PAGE, SHARED);
    let (hits, _) = stack
        .search_with_expansion_page_filtered(&request(10), None, Some(&filter))
        .unwrap();

    let layer_of = |cid: &str| {
        hits.iter()
            .find(|h| h.canonical_id.as_deref() == Some(cid))
            .map(|h| h.source_layer.as_str().to_owned())
    };
    assert_eq!(
        layer_of(&section(1)).as_deref(),
        Some(SHARED),
        "the page's choice stands, so the section does not vanish"
    );
    assert_eq!(
        layer_of("fact:plain").as_deref(),
        Some(TEAM),
        "a plain ID still follows its decree"
    );
}

#[test]
fn a_metadata_filter_does_not_reinject_a_page_decree() {
    let stack = stack();
    // The decree copy fails the metadata filter, so the lookup for hidden decrees would find it.
    put(&stack, SHARED, &section(1), SHORT, &[("meta.tag", "wanted")]);
    put(
        &stack,
        TEAM,
        &section(1),
        LONG,
        &[("_decree_strength", "binding"), ("meta.tag", "other")],
    );
    put(&stack, SHARED, "fact:plain", SHORT, &[("meta.tag", "wanted")]);
    put(
        &stack,
        TEAM,
        "fact:plain",
        LONG,
        &[("_decree_strength", "binding"), ("meta.tag", "other")],
    );
    index(&stack);

    let mut req = request(10);
    req.filter = Some(MetadataFilter::equals("meta.tag", Value::String("wanted".into())));

    let filter = Pinned::new(PAGE, SHARED);
    let (hits, _) = stack
        .search_with_expansion_page_filtered(&req, None, Some(&filter))
        .unwrap();

    assert_eq!(
        cids(&hits),
        vec![section(1)],
        "the page section stays; the plain ID loses to its hidden decree"
    );

    // Without the page filter, the section loses to the hidden decree like any other ID.
    let (unfiltered, _) = stack.search_with_expansion_page_filtered(&req, None, None).unwrap();
    assert!(cids(&unfiltered).is_empty());
}
