//! Wiki retrieval evaluation runner — the developer/operator report.
//!
//! This is the dev-facing half of the wiki retrieval harness (the gated CI
//! invariants live in the e2e suite). It ingests the hand-authored corpus at
//! `fixtures/wiki/corpus`, runs configured search variants against the graded
//! query/relevance fixtures at `fixtures/wiki/queries.toml`, and emits a
//! machine-readable JSON report (stdout) plus a human-readable table (stderr).
//!
//! It mirrors `crates/elastane-engine/benches/expansion_validation.rs`: a
//! non-gated, one-shot measured report run via `cargo bench`. The headline
//! number is section-level graded recall@k; precision travels with it as a
//! guardrail, expansion's contribution is reported as a diagnostic, and latency
//! is informational.
//!
//! Two reasons drive the hybrid CLI-ingest / in-process-search shape:
//!
//! - The markdown chunking and section-anchor derivation that produce the
//!   labelled `ingest:doc:{source_dir}:{relative_path}:{section_anchor}` IDs live
//!   in the binary-only `elastane-cli` crate, so the corpus is ingested by
//!   driving the real `elastane` binary. Reimplementing chunking would be
//!   circular — chunking quality is one of the things this harness measures.
//! - Local-mode ingestion writes no embeddings and `memory search` cannot toggle
//!   graph expansion, so the vector path is populated in-process via
//!   `reembed_layer` and search runs through `LayerStack::search_with_expansion`,
//!   giving full control over the expansion-off-vs-on diagnostic.
//!
//! Embedding mode is selected by environment:
//!
//! - default / `ELASTANE_WIKI_EVAL_MODE=fake` — `FakeEmbeddingProvider`,
//!   deterministic, no credentials. Its vector-relevance numbers are reported
//!   but are plumbing-only, not a quality signal.
//! - `ELASTANE_WIKI_EVAL_MODE=live` — a real provider, configured via
//!   `ELASTANE_WIKI_EVAL_{PROVIDER,MODEL,DIMENSIONS,API_KEY_ENV}`. Opt-in only;
//!   never run in CI.
//!
//! Run with: `cargo bench -p elastane-e2e --bench wiki_eval`.

use std::collections::HashSet;
use std::time::Instant;

use elastane_core::{ExpansionPolicy, GraphExpansionConfig, RankingPolicy, SearchRequest, TextQuery, VectorQuery};
use elastane_engine::reembed::{ReembedConfig, reembed_layer};
use elastane_engine::{AggregateDirection, DatabaseManager, LayerStack};
use elastane_inference::{EmbedKind, EmbeddingProvider, FakeEmbeddingProvider};

use elastane_e2e::wiki_eval::{
    GraphQueryCase, Label, QueryCase, Relevance, Section, copy_wiki_corpus, load_wiki_query_set, reference_node_slug,
    resolve_section,
};
use elastane_e2e::{Project, tempdir};

/// Recall/precision cutoffs reported. The search fetches `MAX_K` once per
/// (query, variant); each cutoff is a prefix of that ranked list.
const KS: &[usize] = &[5, 10];
const MAX_K: usize = 10;

/// Node label the corpus ingests into and the property carrying its prose.
const NODE_LABEL: &str = "Memory";
const TEXT_PROPERTY: &str = "body";
const VECTOR_PROPERTY: &str = "embedding";

/// Resolved embedding configuration for a run.
struct EvalConfig {
    /// `"fake"` or `"live"` — recorded in the report header.
    mode: &'static str,
    /// Provider backend name passed to `db embedding` and used to build the
    /// in-process provider (`fake`, `openai`, `openrouter`, `mistral`, `voyage`,
    /// `bedrock`, `ollama`).
    provider: String,
    model: String,
    dimensions: usize,
    api_key_env: String,
}

impl EvalConfig {
    /// Reads the run configuration from the environment, defaulting to fake mode.
    fn from_env() -> Self {
        let live = std::env::var("ELASTANE_WIKI_EVAL_MODE")
            .map(|m| m.eq_ignore_ascii_case("live"))
            .unwrap_or(false);
        if live {
            let dimensions = env_or("ELASTANE_WIKI_EVAL_DIMENSIONS", "1536")
                .parse()
                .expect("ELASTANE_WIKI_EVAL_DIMENSIONS must be a positive integer");
            EvalConfig {
                mode: "live",
                provider: env_or("ELASTANE_WIKI_EVAL_PROVIDER", "openai"),
                model: env_or("ELASTANE_WIKI_EVAL_MODEL", "text-embedding-3-small"),
                dimensions,
                api_key_env: env_or("ELASTANE_WIKI_EVAL_API_KEY_ENV", "OPENAI_API_KEY"),
            }
        } else {
            // Small deterministic vectors; the fake provider is SHA-256-derived
            // so dimension only affects cost, not (meaningless) relevance.
            EvalConfig {
                mode: "fake",
                provider: "fake".to_owned(),
                model: "fake-embedding".to_owned(),
                dimensions: 16,
                api_key_env: "UNUSED_FOR_FAKE".to_owned(),
            }
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// One configured search variant.
struct Variant {
    name: &'static str,
    use_vector: bool,
    expansion: Option<ExpansionPolicy>,
}

/// The three reported variants: BM25-only (the deterministic signal), hybrid
/// direct, and hybrid with graph expansion (the contribution diagnostic).
fn variants() -> Vec<Variant> {
    let policy = GraphExpansionConfig::default().to_policy().unwrap_or(ExpansionPolicy {
        decay: 0.3,
        max_per_anchor: 3,
    });
    vec![
        Variant {
            name: "text_only",
            use_vector: false,
            expansion: None,
        },
        Variant {
            name: "hybrid",
            use_vector: true,
            expansion: None,
        },
        Variant {
            name: "hybrid_expansion",
            use_vector: true,
            expansion: Some(policy),
        },
    ]
}

/// One query's outcome under one variant: the ranked top-`MAX_K` hits resolved
/// to sections (`None` for any hit that is not an ingested doc chunk) and the
/// search latency.
struct VariantOutcome {
    ranked: Vec<Option<Section>>,
    latency_us: f64,
}

/// Graded relevance label sets derived from one query's fixtures.
struct Labels {
    primary: HashSet<Section>,
    relevant: HashSet<Section>, // primary ∪ acceptable
    primary_pages: HashSet<String>,
}

impl Labels {
    fn from_case(case: &QueryCase) -> Self {
        let mut primary = HashSet::new();
        let mut relevant = HashSet::new();
        let mut primary_pages = HashSet::new();
        for Label {
            page,
            section,
            relevance,
        } in &case.labels
        {
            let loc = (page.clone(), section.clone());
            match relevance {
                Relevance::Primary => {
                    primary.insert(loc.clone());
                    relevant.insert(loc);
                    primary_pages.insert(page.clone());
                }
                Relevance::Acceptable => {
                    relevant.insert(loc);
                }
                Relevance::Irrelevant => {}
            }
        }
        Labels {
            primary,
            relevant,
            primary_pages,
        }
    }
}

fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

/// Fraction of `wanted` whose sections appear in the top-`k` ranked hits.
fn section_recall(ranked: &[Option<Section>], k: usize, wanted: &HashSet<Section>) -> f64 {
    if wanted.is_empty() {
        return 1.0;
    }
    let retrieved: HashSet<&Section> = ranked.iter().take(k).flatten().collect();
    let hit = wanted.iter().filter(|s| retrieved.contains(s)).count();
    hit as f64 / wanted.len() as f64
}

/// Fraction of `wanted` pages reached by the top-`k` ranked hits (coarse rollup).
fn page_recall(ranked: &[Option<Section>], k: usize, wanted: &HashSet<String>) -> f64 {
    if wanted.is_empty() {
        return 1.0;
    }
    let retrieved: HashSet<&String> = ranked.iter().take(k).flatten().map(|(p, _)| p).collect();
    let hit = wanted.iter().filter(|p| retrieved.contains(p)).count();
    hit as f64 / wanted.len() as f64
}

/// Fraction of the top-`k` returned hits that are relevant (`primary ∪
/// acceptable`). Unlabelled and `irrelevant` hits, and non-doc hits, count
/// against precision.
fn precision_at_k(ranked: &[Option<Section>], k: usize, relevant: &HashSet<Section>) -> f64 {
    let topk = &ranked[..ranked.len().min(k)];
    if topk.is_empty() {
        return 0.0;
    }
    let good = topk
        .iter()
        .filter(|s| s.as_ref().is_some_and(|loc| relevant.contains(loc)))
        .count();
    good as f64 / topk.len() as f64
}

fn main() {
    let cfg = EvalConfig::from_env();

    // ── Ingest the corpus through the real CLI ───────────────────
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    run_cli(
        &project,
        &[
            "db",
            "embedding",
            project.slug(),
            "--provider",
            &cfg.provider,
            "--model",
            &cfg.model,
            "--dimensions",
            &cfg.dimensions.to_string(),
            "--api-key-env",
            &cfg.api_key_env,
            "--json",
        ],
    );

    let corpus = copy_wiki_corpus(tmp.path());
    let instance = format!("local://{}", project.slug());
    let ingest_out = run_cli(
        &project,
        &[
            "ingest-docs",
            "--bulk",
            "--directory",
            corpus.to_str().expect("utf8 corpus path"),
            "--instance",
            &instance,
            "--json",
        ],
    );
    let ingest_json: serde_json::Value =
        serde_json::from_slice(&ingest_out).expect("ingest-docs --json output is valid JSON");
    let processed = ingest_json["processed"].as_u64().unwrap_or(0);
    let chunks = ingest_json["chunks"].as_u64().unwrap_or(0);

    // ── Seed the deterministic cross-reference graph ─────────────
    // `db crossref` mints `REFERENCES` edges from each chunk citing a stable
    // token to a `ref:` placeholder. Local-only and lock-taking, so it runs as a
    // subprocess before the in-process database open below acquires the lock.
    run_cli(&project, &["db", "crossref", project.slug(), "--all-layers"]);

    // ── Open in-process and populate the vector path ─────────────
    // The local ingest subprocess has exited, releasing its advisory lock.
    let manager = DatabaseManager::open_existing(project.db_dir()).expect("open ingested database");
    let registry = manager.registry().expect("database has a registry");
    let target_config_id = registry
        .current_embedding_config_id()
        .expect("read current embedding config id")
        .expect("embedding config registered");
    let layer_ids: Vec<String> = registry
        .list_layers()
        .expect("list layers")
        .into_iter()
        .map(|reg| reg.layer_id.as_str().to_owned())
        .collect();

    let stack = manager.build_layer_stack().expect("build layer stack");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let provider = runtime.block_on(build_provider(&cfg));
    let dimensions = provider.dimensions();

    for id in &layer_ids {
        let layer = stack.get_layer(id).expect("layer present in stack");
        if layer.list_canonical_ids().expect("list canonical ids").is_empty() {
            continue; // tier layers carry no ingested chunks
        }
        layer
            .create_text_index(NODE_LABEL, TEXT_PROPERTY)
            .expect("ensure text index");
        layer
            .create_vector_index(NODE_LABEL, VECTOR_PROPERTY, Some(dimensions), Some("cosine"))
            .expect("ensure vector index");
        runtime
            .block_on(reembed_layer(
                layer,
                provider.as_ref(),
                &ReembedConfig {
                    target_config_id,
                    rebuild_index: true,
                    dry_run: false,
                },
                None,
            ))
            .expect("populate embeddings");
    }

    // ── Run the variant grid ─────────────────────────────────────
    let query_set = load_wiki_query_set();
    let query_texts: Vec<&str> = query_set.queries.iter().map(|q| q.text.as_str()).collect();
    let query_vectors = runtime.block_on(async {
        provider
            .embed(&query_texts, EmbedKind::Query, None)
            .await
            .expect("embed query texts")
    });

    let variants = variants();
    // outcomes[variant_index][query_index]
    let mut outcomes: Vec<Vec<VariantOutcome>> = Vec::with_capacity(variants.len());
    for variant in &variants {
        let mut per_query = Vec::with_capacity(query_set.queries.len());
        for qi in 0..query_set.queries.len() {
            let vector = variant.use_vector.then(|| VectorQuery {
                property: VECTOR_PROPERTY.to_owned(),
                query_vector: query_vectors[qi].clone(),
                ef: None,
            });
            let request = SearchRequest {
                label: NODE_LABEL.to_owned(),
                vector,
                text: Some(TextQuery {
                    property: TEXT_PROPERTY.to_owned(),
                    query_text: query_texts[qi].to_owned(),
                }),
                k: MAX_K,
                ranking: RankingPolicy::Rrf { k: 60 },
                per_layer_fusion: None,
                include_derivations: false,
                diversity: None,
                expansion: None,
                filter: None,
            };
            let start = Instant::now();
            let hits = stack
                .search_with_expansion(&request, variant.expansion.as_ref())
                .expect("search");
            let latency_us = start.elapsed().as_secs_f64() * 1e6;
            let ranked = hits
                .iter()
                .map(|h| h.canonical_id.as_deref().and_then(resolve_section))
                .collect();
            per_query.push(VariantOutcome { ranked, latency_us });
        }
        outcomes.push(per_query);
    }

    let labels: Vec<Labels> = query_set.queries.iter().map(Labels::from_case).collect();

    // ── Graph-shaped citation contrast ───────────────────────────
    // For each `[[graph_query]]`, compare the REFERENCES-edge answer ("which
    // documents cite this artifact?") against direct text search of the same
    // question. The graph answer is complete and counted; direct search returns a
    // similarity-ranked mix — the gap this section exists to show.
    let graph_citations: Vec<GraphCitation> = query_set
        .graph_queries
        .iter()
        .map(|case| graph_citation(&stack, case))
        .collect();

    report(
        &cfg,
        &query_set.queries,
        processed,
        chunks,
        &variants,
        &outcomes,
        &labels,
        &graph_citations,
    );
}

/// One graph-shaped citation case scored two ways: by graph traversal of the
/// `REFERENCES` edges, and by direct text search of the same question.
struct GraphCitation {
    id: String,
    token: String,
    /// Expected citing pages from the fixture (the cross-page citers we assert on).
    expected: Vec<String>,
    /// Inbound `REFERENCES` count on the token's `ref:` node — the citation
    /// tally direct search has no analog for. `None` if the token seeded no node.
    citation_count: Option<u64>,
    /// Distinct citing pages the graph enumerates (the complete citer set; may
    /// include the artifact's own self-citing page).
    graph_citers: Vec<String>,
    /// Pages direct search returns in its top-`MAX_K` for the question text.
    direct_pages: Vec<String>,
    /// Fraction of `expected` recalled by the graph traversal (1.0 by design).
    graph_recall: f64,
    /// Fraction of `expected` recalled by direct search within top-`MAX_K`.
    direct_recall: f64,
    /// Fraction of `direct_pages` that are actually citers (present in
    /// `graph_citers`) — direct search's precision *as a citation answer*.
    direct_citer_precision: f64,
}

/// Scores one citation case against the seeded `REFERENCES` graph and direct
/// search over `stack`.
fn graph_citation(stack: &LayerStack, case: &GraphQueryCase) -> GraphCitation {
    // Locate the token's reference node and its inbound citation count.
    let prefix = format!("ref:{}:", reference_node_slug(&case.token));
    let aggregate = stack
        .graph_aggregate(Some("REFERENCES"), AggregateDirection::In, None, 50)
        .expect("graph aggregate REFERENCES in");
    let node = aggregate
        .iter()
        .find(|entry| entry.node.canonical_id.starts_with(&prefix));
    let citation_count = node.map(|entry| entry.count);

    // Enumerate the citing pages by walking the reference node's neighbors.
    let graph_citers: Vec<String> = match node {
        Some(entry) => {
            let neighbors = stack
                .graph_neighbors(&entry.node.canonical_id, 1, None, None, 50)
                .expect("graph neighbors of reference node");
            dedup_pages(neighbors.iter().filter_map(|n| resolve_section(&n.node.canonical_id)))
        }
        None => Vec::new(),
    };

    // Direct text search of the natural-language question.
    let request = SearchRequest {
        label: NODE_LABEL.to_owned(),
        vector: None,
        text: Some(TextQuery {
            property: TEXT_PROPERTY.to_owned(),
            query_text: case.text.clone(),
        }),
        k: MAX_K,
        ranking: RankingPolicy::Rrf { k: 60 },
        per_layer_fusion: None,
        include_derivations: false,
        diversity: None,
        expansion: None,
        filter: None,
    };
    let hits = stack.search_with_expansion(&request, None).expect("direct search");
    let direct_pages = dedup_pages(
        hits.iter()
            .filter_map(|h| h.canonical_id.as_deref().and_then(resolve_section)),
    );

    let expected: Vec<String> = case.expect_citers.clone();
    let graph_set: HashSet<&String> = graph_citers.iter().collect();
    let direct_set: HashSet<&String> = direct_pages.iter().collect();

    let graph_recall = recall(&expected, &graph_set);
    let direct_recall = recall(&expected, &direct_set);
    let direct_citer_precision = if direct_pages.is_empty() {
        0.0
    } else {
        direct_pages.iter().filter(|p| graph_set.contains(*p)).count() as f64 / direct_pages.len() as f64
    };

    GraphCitation {
        id: case.id.clone(),
        token: case.token.clone(),
        expected,
        citation_count,
        graph_citers,
        direct_pages,
        graph_recall,
        direct_recall,
        direct_citer_precision,
    }
}

/// Collapses `(page, section)` pairs to the distinct page set, order-preserving.
fn dedup_pages(sections: impl Iterator<Item = Section>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (page, _section) in sections {
        if seen.insert(page.clone()) {
            out.push(page);
        }
    }
    out
}

/// Fraction of `wanted` pages present in `retrieved`. Empty `wanted` is 1.0.
fn recall(wanted: &[String], retrieved: &HashSet<&String>) -> f64 {
    if wanted.is_empty() {
        return 1.0;
    }
    wanted.iter().filter(|p| retrieved.contains(*p)).count() as f64 / wanted.len() as f64
}

/// Emits the graph-citation contrast table (stderr) and returns its JSON form.
fn report_graph_citations(cases: &[GraphCitation]) -> serde_json::Value {
    eprintln!("\n=== Graph-shaped citation contrast ===");
    eprintln!("\"which documents cite this artifact?\" — REFERENCES graph vs direct search");
    eprintln!(
        "{:>16} {:>8} {:>7} {:>12} {:>13} {:>16}",
        "case", "token", "n_cites", "graph_recall", "direct_recall", "direct_citer_prec"
    );

    let mut json = Vec::with_capacity(cases.len());
    for c in cases {
        let count = c
            .citation_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        eprintln!(
            "{:>16} {:>8} {:>7} {:>12.3} {:>13.3} {:>16.3}",
            c.id, c.token, count, c.graph_recall, c.direct_recall, c.direct_citer_precision,
        );
        json.push(serde_json::json!({
            "id": c.id,
            "token": c.token,
            "expected_citers": c.expected,
            "citation_count": c.citation_count,
            "graph_citers": c.graph_citers,
            "direct_pages": c.direct_pages,
            "graph_recall": c.graph_recall,
            "direct_recall": c.direct_recall,
            "direct_citer_precision": c.direct_citer_precision,
        }));
    }
    eprintln!(
        "graph recalls the full citer set and reports a count; direct search recalls only part \
         and returns mostly non-citers."
    );
    serde_json::Value::Array(json)
}

/// Runs the elastane CLI for `args`, asserting success and returning stdout.
fn run_cli(project: &Project, args: &[&str]) -> Vec<u8> {
    let output = project.cmd().args(args).output().expect("spawn elastane CLI");
    assert!(
        output.status.success(),
        "elastane {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

/// Builds the embedding provider for the run. Fake by default; live providers
/// are opt-in and read their API key from the configured env var. The keyless
/// `bedrock` and `ollama` arms never read it.
async fn build_provider(cfg: &EvalConfig) -> Box<dyn EmbeddingProvider> {
    let api_key = || {
        std::env::var(&cfg.api_key_env)
            .unwrap_or_else(|_| panic!("env var {} (API key) is not set for live mode", cfg.api_key_env))
    };
    match cfg.provider.as_str() {
        "fake" => Box::new(FakeEmbeddingProvider::new(cfg.dimensions)),
        "openai" => Box::new(
            elastane_inference::openai::OpenAiEmbeddingProvider::new(api_key(), cfg.model.clone(), cfg.dimensions)
                .expect("build openai provider"),
        ),
        "openrouter" => Box::new(
            elastane_inference::openai::OpenAiEmbeddingProvider::builder(api_key(), cfg.model.clone(), cfg.dimensions)
                .with_base_url("https://openrouter.ai/api/v1")
                .build()
                .expect("build openrouter provider"),
        ),
        "mistral" => Box::new(
            elastane_inference::mistral::MistralEmbeddingProvider::new(api_key(), cfg.model.clone(), cfg.dimensions)
                .expect("build mistral provider"),
        ),
        "voyage" => Box::new(
            elastane_inference::voyage::VoyageEmbeddingProvider::new(api_key(), cfg.model.clone(), cfg.dimensions)
                .expect("build voyage provider"),
        ),
        "bedrock" => Box::new(
            elastane_inference::bedrock::BedrockEmbeddingProvider::from_default_chain(
                cfg.model.clone(),
                cfg.dimensions,
            )
            .await
            .expect("build bedrock provider"),
        ),
        "ollama" => Box::new(
            elastane_inference::ollama::OllamaEmbeddingProvider::new(cfg.model.clone(), cfg.dimensions)
                .expect("build ollama provider"),
        ),
        other => panic!("unknown embedding provider: {other}"),
    }
}

/// Emits the JSON report (stdout) and the human-readable table (stderr).
#[allow(clippy::too_many_arguments)]
fn report(
    cfg: &EvalConfig,
    queries: &[QueryCase],
    processed: u64,
    chunks: u64,
    variants: &[Variant],
    outcomes: &[Vec<VariantOutcome>],
    labels: &[Labels],
    graph_citations: &[GraphCitation],
) {
    let mut variants_json = Vec::new();
    eprintln!("\n=== Wiki retrieval evaluation report ===");
    eprintln!(
        "mode: {}  provider: {}  model: {}  dims: {}",
        cfg.mode, cfg.provider, cfg.model, cfg.dimensions
    );
    eprintln!("corpus: {processed} pages, {chunks} chunks, {} queries", queries.len());
    if cfg.mode == "fake" {
        eprintln!("note: fake-mode vector relevance is plumbing-only, not a quality signal");
    }
    eprintln!();
    eprintln!(
        "{:>18} {:>3} {:>11} {:>12} {:>11} {:>10} {:>11}",
        "variant", "k", "recall_prim", "recall_acc", "page_recall", "precision", "latency_us"
    );

    for (vi, variant) in variants.iter().enumerate() {
        let per_query = &outcomes[vi];
        let latency = mean(&per_query.iter().map(|o| o.latency_us).collect::<Vec<_>>());

        let mut by_k = serde_json::Map::new();
        for &k in KS {
            let recall_primary = mean(
                &per_query
                    .iter()
                    .zip(labels)
                    .map(|(o, l)| section_recall(&o.ranked, k, &l.primary))
                    .collect::<Vec<_>>(),
            );
            let recall_relevant = mean(
                &per_query
                    .iter()
                    .zip(labels)
                    .map(|(o, l)| section_recall(&o.ranked, k, &l.relevant))
                    .collect::<Vec<_>>(),
            );
            let page = mean(
                &per_query
                    .iter()
                    .zip(labels)
                    .map(|(o, l)| page_recall(&o.ranked, k, &l.primary_pages))
                    .collect::<Vec<_>>(),
            );
            let precision = mean(
                &per_query
                    .iter()
                    .zip(labels)
                    .map(|(o, l)| precision_at_k(&o.ranked, k, &l.relevant))
                    .collect::<Vec<_>>(),
            );

            eprintln!(
                "{:>18} {:>3} {:>11.3} {:>12.3} {:>11.3} {:>10.3} {:>11.1}",
                variant.name, k, recall_primary, recall_relevant, page, precision, latency
            );

            by_k.insert(
                k.to_string(),
                serde_json::json!({
                    "recall_primary": recall_primary,
                    "recall_relevant": recall_relevant,
                    "page_recall_primary": page,
                    "precision": precision,
                }),
            );
        }

        variants_json.push(serde_json::json!({
            "name": variant.name,
            "uses_vector": variant.use_vector,
            "expansion": variant.expansion.as_ref().map(|p| serde_json::json!({
                "decay": p.decay,
                "max_per_anchor": p.max_per_anchor,
            })),
            "mean_latency_us": latency,
            "metrics_by_k": by_k,
        }));
    }

    // ── Direct-vs-expansion contribution diagnostic ──────────────
    let direct = variants.iter().position(|v| v.name == "hybrid");
    let expanded = variants.iter().position(|v| v.name == "hybrid_expansion");
    let mut contribution = serde_json::Map::new();
    if let (Some(d), Some(e)) = (direct, expanded) {
        for &k in KS {
            let delta_recall = mean(
                &labels
                    .iter()
                    .enumerate()
                    .map(|(qi, l)| {
                        section_recall(&outcomes[e][qi].ranked, k, &l.primary)
                            - section_recall(&outcomes[d][qi].ranked, k, &l.primary)
                    })
                    .collect::<Vec<_>>(),
            );
            let added_relevant = mean(
                &labels
                    .iter()
                    .enumerate()
                    .map(|(qi, l)| {
                        let direct_set: HashSet<&Section> = outcomes[d][qi].ranked.iter().take(k).flatten().collect();
                        outcomes[e][qi]
                            .ranked
                            .iter()
                            .take(k)
                            .flatten()
                            .filter(|s| l.relevant.contains(*s) && !direct_set.contains(*s))
                            .collect::<HashSet<_>>()
                            .len() as f64
                    })
                    .collect::<Vec<_>>(),
            );
            contribution.insert(
                k.to_string(),
                serde_json::json!({
                    "delta_recall_primary": delta_recall,
                    "added_relevant_sections": added_relevant,
                }),
            );
        }
    }

    // ── Graph-shaped citation contrast ───────────────────────────
    // "Which documents cite this artifact?" — graph traversal of the REFERENCES
    // edges versus direct text search of the same question. Graph returns a
    // complete, counted citer set; direct search returns a similarity-ranked mix.
    let graph_citation_json = report_graph_citations(graph_citations);

    let report = serde_json::json!({
        "mode": cfg.mode,
        "embedding": {
            "provider": cfg.provider,
            "model": cfg.model,
            "dimensions": cfg.dimensions,
        },
        "corpus": {
            "pages_processed": processed,
            "chunks": chunks,
            "queries": queries.len(),
            "graph_queries": graph_citations.len(),
        },
        "k_values": KS,
        "primary_metric": "recall_primary",
        "variants": variants_json,
        "expansion_contribution_by_k": contribution,
        "graph_citation": graph_citation_json,
        "deferred": ["nDCG", "MAP"],
    });

    eprintln!("\n(JSON report on stdout)");
    eprintln!("========================================\n");
    println!("{}", serde_json::to_string_pretty(&report).expect("serialize report"));
}
