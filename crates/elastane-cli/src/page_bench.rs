//! Timing harness for the page listing and the version token.
//!
//! It answers one question: how much of a `page_list` call is spent computing version tokens. The `page_list` code and
//! `layer_page_token` are crate-private, so the harness lives inside the binary crate as ignored tests. `make test`
//! skips it. Run it with `make bench-pages`, which builds in release mode and prints one table.
//!
//! The fixture is built from the same primitives the page tests use: `Memory` nodes in in-memory layers, with
//! the keys a page write stores. Each page is held by every layer, so each page costs one token per layer.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use elastane_core::{Layer, LayerId, Priority};
use elastane_engine::LayerStack;
use elastane_layer::SeparateDbLayer;
use grafeo::Value;
use sha2::{Digest, Sha256};

use crate::page_service::{PAGE_LIST_MAX_LIMIT, PageContext, page_list};
use crate::page_write_service::layer_page_token;

/// The configured embedding width.
const DIMENSIONS: usize = 1536;

/// Timed runs per measurement. The report takes the median.
const RUNS: usize = 5;

/// Pages in each layer. The listing limit is the most it allows.
const PAGES: usize = PAGE_LIST_MAX_LIMIT;

fn s(text: &str) -> Value {
    Value::String(text.into())
}

/// A deterministic unit-ish vector. The values are noise, which is all the token path can see.
fn embedding(seed: u64) -> Value {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let vector: Vec<f32> = (0..DIMENSIONS)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ((state % 20_000) as f32 / 10_000.0 - 1.0) / (DIMENSIONS as f32).sqrt()
        })
        .collect();
    Value::Vector(vector.into())
}

fn page_key(page: usize) -> String {
    format!("wiki:page:bench-page-{page:04}")
}

/// A section body of about 600 bytes.
fn body(page: usize, section: usize) -> String {
    let sentence = format!("Section {section} of page {page} explains one part of the design and why it was chosen. ");
    sentence.repeat(7)
}

/// Builds a stack of `layers` layers that each hold `PAGES` pages of `sections` live sections.
fn build_stack(layers: usize, sections: usize) -> (LayerStack, Vec<String>) {
    let mut stack = LayerStack::in_memory_audited();
    let mut ids = Vec::new();
    for l in 0..layers {
        let name = format!("layer{l}");
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(
            LayerId::new(&name).unwrap(),
            Priority::new(l as i32 * 5),
        )));
        ids.push(name);
    }
    for (l, id) in ids.iter().enumerate() {
        let layer = stack.get_layer(id).unwrap();
        for page in 0..PAGES {
            for section in 0..sections {
                let mut props: HashMap<String, Value> = HashMap::new();
                props.insert("canonical_id".into(), s(&format!("{}:sec{section:03}", page_key(page))));
                props.insert("body".into(), s(&body(page, section)));
                props.insert("title".into(), s(&format!("Bench page {page}")));
                props.insert(
                    "tags".into(),
                    Value::List(vec![s("design"), s("bench"), s("notes")].into()),
                );
                props.insert("cites".into(), Value::List(Vec::new().into()));
                props.insert("ordinal".into(), s(&section.to_string()));
                props.insert("sub_chunk_index".into(), s("0"));
                props.insert("inserted_at".into(), Value::Int64(1_000));
                props.insert("last_ingested_at".into(), Value::Int64(1_000));
                props.insert("created_at".into(), Value::Int64(1_000));
                props.insert("embedding_config_id".into(), Value::Int64(7));
                props.insert(
                    "embedding".into(),
                    embedding((l * 1_000_000 + page * 1_000 + section) as u64),
                );
                layer.insert_node("Memory", props).unwrap();
            }
        }
    }
    (stack, ids)
}

/// The token over a projection that leaves out the embedding. It sizes the gain only. The product cannot use it,
/// since the token hashes an open set of caller keys.
///
/// It hashes a debug rendering of the three fixture keys, so its hashing cost is close to the real one and not equal.
fn projected_token(layer: &dyn Layer, page_key: &str) -> String {
    let mut params = HashMap::new();
    params.insert("lo".to_owned(), Value::String(format!("{page_key}:").into()));
    params.insert("hi".to_owned(), Value::String(format!("{page_key};").into()));
    let result = layer
        .execute_query_with_params(
            "MATCH (n:Memory) WHERE n.canonical_id >= $lo AND n.canonical_id < $hi AND n.retired_at IS NULL \
             RETURN n.canonical_id, n.body, n.title, n.tags, n.cites",
            params,
        )
        .unwrap();
    let mut entries: Vec<(String, String, String)> = result
        .rows()
        .iter()
        .filter_map(|row| {
            let (Some(Value::String(id)), Some(Value::String(text))) = (row.first(), row.get(1)) else {
                return None;
            };
            let keys = format!("{:?}{:?}{:?}", row.get(2), row.get(3), row.get(4));
            Some((id.to_string(), text.to_string(), keys))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (id, text, keys) in &entries {
        for field in [id.as_bytes(), text.as_bytes(), keys.as_bytes()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
    }
    format!("v1:{:x}", hasher.finalize())
}

/// One warm-up run, then the median of `RUNS` timed runs.
fn median(mut run: impl FnMut()) -> Duration {
    run();
    let mut times: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .collect();
    times.sort();
    times[RUNS / 2]
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

#[test]
#[ignore = "timing harness: run with `make bench-pages`"]
fn page_list_and_token_timing() {
    println!();
    println!("| layers | sections | page_list ms | token ms | token share | projection ms | projection delta |");
    println!("|---|---|---|---|---|---|---|");
    for layers in [1, 2, 4] {
        for sections in [5, 50] {
            let (stack, ids) = build_stack(layers, sections);
            let visible = ids.clone();
            let ctx = PageContext {
                actor: "bench",
                stack: &stack,
                visible: &visible,
                writable_layer: None,
            };
            let listing = page_list(&ctx, None, None, None, Some(PAGES)).unwrap();
            assert_eq!(listing.pages.len(), PAGES);
            assert!(listing.pages.iter().all(|p| p.holders.len() == layers));
            assert!(listing.pages.iter().all(|p| p.version.is_some()));

            let list = median(|| {
                let listing = page_list(&ctx, None, None, None, Some(PAGES)).unwrap();
                assert_eq!(listing.pages.len(), PAGES);
            });
            let token = median(|| {
                for page in 0..PAGES {
                    for id in &ids {
                        let token = layer_page_token(stack.get_layer(id).unwrap(), &page_key(page)).unwrap();
                        assert!(token.starts_with("v1:"));
                    }
                }
            });
            let projected = median(|| {
                for page in 0..PAGES {
                    for id in &ids {
                        let token = projected_token(stack.get_layer(id).unwrap(), &page_key(page));
                        assert!(token.starts_with("v1:"));
                    }
                }
            });
            println!(
                "| {layers} | {sections} | {:.1} | {:.1} | {:.0}% | {:.1} | {:.1} ms ({:.0}%) |",
                ms(list),
                ms(token),
                100.0 * ms(token) / ms(list),
                ms(projected),
                ms(token) - ms(projected),
                100.0 * (ms(token) - ms(projected)) / ms(token),
            );
        }
    }
}
