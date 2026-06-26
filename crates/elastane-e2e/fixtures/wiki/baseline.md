# Wiki Retrieval Baseline (fake embeddings)

A recorded snapshot of current wiki-retrieval behavior over this corpus and the
graded queries in `queries.toml`. It is the reference point for before/after
comparison: re-run the report after a change and compare the metric columns
below.

Reproduce with:

```
make wiki-eval
```

The runner emits this JSON report to stdout and a human table to stderr. It runs
in fake-embedding mode by default — deterministic, no credentials. Fake-mode
vector relevance is plumbing-only (SHA-256-derived vectors carry no semantic
structure), so it is **not** a quality signal; the deterministic content here is
the BM25 text ranking, dedup/fusion plumbing, and graph-expansion structure.

## Run context

- Mode: `fake` — provider `fake`, model `fake-embedding`, 16 dimensions.
- Corpus: 11 pages, 47 chunks, 16 text queries, 4 graph-citation queries.
- Cutoffs: k = 5 and k = 10. Ranking: RRF (k=60).
- Primary metric: section-level `recall_primary` (graded `primary` labels).
  `recall_relevant` covers `primary ∪ acceptable`; `page_recall_primary` is the
  coarse page-level rollup; `precision` is the relevance guardrail.

## Section-level metrics by variant

| variant            | k  | recall_primary | recall_relevant | page_recall_primary | precision |
|--------------------|----|----------------|-----------------|---------------------|-----------|
| text_only          | 5  | 0.812          | 0.807           | 0.938               | 0.462     |
| text_only          | 10 | 1.000          | 0.937           | 1.000               | 0.310     |
| hybrid             | 5  | 0.812          | 0.807           | 0.938               | 0.462     |
| hybrid             | 10 | 1.000          | 0.937           | 1.000               | 0.310     |
| hybrid_expansion   | 5  | 0.812          | 0.807           | 0.938               | 0.462     |
| hybrid_expansion   | 10 | 1.000          | 0.937           | 1.000               | 0.310     |

The three variants score identically in fake mode, which is expected, not a bug:
`hybrid` adds the structureless fake vector to `text_only`, so it cannot change
the text ranking; and graph expansion adds no new relevant sections here (see
below). The variant spread becomes meaningful only under live embeddings
(`ELASTANE_WIKI_EVAL_MODE=live`, opt-in, never in CI).

## Direct-vs-expansion contribution

| k  | delta_recall_primary | added_relevant_sections |
|----|----------------------|-------------------------|
| 5  | 0.000                | 0.000                   |
| 10 | 0.000                | 0.000                   |

Graph expansion contributes nothing on this corpus at these cutoffs: the
sections labelled relevant are already retrieved directly within the top-k, so
there is nothing left for expansion to pull in. This is the diagnostic that
later work watches — a positive `added_relevant_sections` means expansion is
finding relevant sections direct search missed; a precision drop without recall
gain means it is adding noise.

## Graph-shaped citation contrast

"Which documents cite this artifact?" — the `REFERENCES` edges `db crossref`
seeds, traversed with the `graph` commands, versus direct text search of the same
question. `n_cites` is the inbound `REFERENCES` count on the token's `ref:` node
(a tally direct search has no analog for); `graph_recall` / `direct_recall` are
recall of the fixture's expected citers; `direct_citer_prec` is the fraction of
direct search's top-10 pages that are actually citers.

| case            | token    | n_cites | graph_recall | direct_recall | direct_citer_prec |
|-----------------|----------|---------|--------------|---------------|-------------------|
| cites-dr-005    | DR-005   | 11      | 1.000        | 1.000         | 1.000             |
| cites-dr-001    | DR-001   | 9       | 1.000        | 1.000         | 1.000             |
| cites-ops-1421  | OPS-1421 | 2       | 1.000        | 1.000         | 0.250             |
| cites-ops-1588  | OPS-1588 | 2       | 1.000        | 1.000         | 0.250             |

The graph query returns the complete citing set and an exact count for every
artifact. Direct search recalls the labelled citers on this small corpus (the
tokens are literal text BM25 finds), but it cannot count citations and cannot
tell citers from lexically-similar non-citers: for the incident tokens its top-10
is 75% non-citers (`direct_citer_prec = 0.25`), where the graph returns only the
citing document. That is the class — reverse-citation enumeration with counts —
that direct search cannot answer reliably. (These numbers are deterministic:
crossref token recognition and graph traversal do not depend on embeddings or
ranking tuning. The complete-citer-set property is also enforced as a gated
invariant in `tests/wiki_eval_graph.rs`.)

## On latency and determinism

The runner also reports a per-variant `mean_latency_us`. It is wall-clock and
varies run to run, so it is **informational only and excluded from this
baseline** — every metric column above is reproduced exactly across runs, while
latency is not. Treat latency as an absolute-ceiling sanity check, not a
comparison target.
