# Federated search

`memory_search` (and the `elastane memory search` CLI) runs a two-stage
federated search across the active layer set. Stage one fuses text and
vector hits *within* each layer; stage two fuses the per-layer results
*across* layers into a single ranked list. An optional MMR diversity
rerank runs after stage two.

This document describes the algorithm and its tunables. The CLI flags and
MCP parameters that drive it are documented in
[the CLI reference](../reference.md) and
[the MCP tools catalog](mcp-tools.md) respectively.

## Inputs and outputs

A search request carries:

- A query (text and/or vector — vector is automatic when an embedding
  provider is configured).
- A `k` requesting the desired number of final results.
- Optional `tier_names` to restrict the active layer set.
- Optional `min_score` to drop low-confidence results before MMR.
- Optional `per_layer_fusion`, `ranking`, `diversity` configuration
  (defaults below).

The response is a ranked list of memories, each carrying its layer-of-origin
provenance so the caller can tell where a hit came from.

## Stage 1: per-layer fusion

Each layer in the active set runs both a text query (BM25) and a vector
query (HNSW kNN), producing two ranked lists per layer. Stage one merges
those two lists into one per-layer hit list using a configurable
**`PerLayerFusionDto`**:

| Method | Behavior |
|--------|----------|
| `Rrf { k }` | Reciprocal-rank fusion. Ranks each list, scores each hit by `1 / (k + rank)`, and sums across lists. Robust to score-scale differences between BM25 and cosine similarity. |
| `Weighted { text_weight, vector_weight }` | Linear combination of normalized scores. Useful when one signal is known to be more reliable for a corpus. |

When the request omits `per_layer_fusion`, the engine picks based on the
layer's configuration. Layers without an embedding provider fall back to
text-only and skip fusion entirely.

## Stage 2: cross-layer fusion

Stage two takes the per-layer hit lists and fuses them into a single
ranked list using a **`RankingPolicyDto`**:

| Method | Behavior |
|--------|----------|
| `Rrf { k }` (default, `k=60`) | Treats each layer's list as a source. Ranks within each list, scores by `1 / (k + rank)`, sums across layers. |
| `PriorityWeighted { base_weight }` | Same RRF formula, but each source's contribution is multiplied by a weight derived from its layer's priority. Higher-authority layers contribute more to the final score. |
| `RelevanceOnly` | Equal weight per layer. Ignores tier authority — the highest-scoring hit wins regardless of where it came from. |

### How dedup interacts with fusion

A memory that exists in multiple layers (e.g., a fact that was
materialized from a contributor's layer up to a shared ancestor) appears
in more than one per-layer hit list. Cross-layer fusion uses the memory's
`canonical_id` as a join key so the multiple appearances merge into one
synthetic node, with their scores summed (RRF) or weighted-summed
(priority-weighted). This produces an RRF-style "boost when found in
multiple sources" effect for memories that have spread across the
hierarchy.

### `include_derivations`

When materialization produces a derived copy of a memory in a different
layer, the derived copy carries provenance edges back to the source. By
default, search collapses these provenance chains: derived copies and
their sources merge into a single result, and the most-authoritative
version wins.

`include_derivations: true` disables that collapse — every layer's copy
gets a unique synthetic ID and shows up as a distinct result. Useful for
inspection and debugging the materialization pipeline; rarely the right
choice for end-user search.

## Decrees win resolution

When several layers hold the same `canonical_id`, a **conflict policy** picks
the winner. The default, `HigherPriorityWins`, keeps the copy from the
most-authoritative layer; alternates like `MostRecentWins` or a `Custom` policy
pick differently.

A **decree** — an authority-layer fact marked with a `_decree_strength` property
(see [access control](access-control.md#decrees)) — short-circuits that choice. A
**decree pre-pass runs before the conflict policy**: for each `canonical_id`
among the in-scope layers, if any copy carries `_decree_strength`, the
highest-authority decree copy is the resolved winner and the conflict policy is
not consulted for that id. This hardens `HigherPriorityWins` and overrides
`MostRecentWins` / `Custom`, so a decree wins "by fiat" regardless of how the
instance is configured.

- **Where it applies.** The default relevance-ranked search path (RRF,
  priority-weighted, and relevance-only ranking) and the raw federated query
  path both run the pre-pass, so a decree wins live retrieval.
- **What is exempt.** `ReturnAll` and derivation listings (`include_derivations`)
  are deliberate no-dedup diagnostics, so they still surface every copy; the
  decree remains identifiable by its `_decree_strength`. Graph traversal is out of
  scope for the pre-pass, though a decree still surfaces there when it is the
  highest-authority copy.
- **Scoped to visible layers.** The pre-pass only compares copies the session can
  see, so a decree's power is co-extensive with its reach. A session that does not
  activate the decree's host layer never has it in scope.

Semantic (different-`canonical_id`) contradiction detection is out of scope. A
contradicting assertion authored under a *different* id is not a `canonical_id`
collision, so dedup never compares the two. Retrieval surfaces it alongside the
decree; nothing shadows it.

## Pages read from one layer

Ingested documents are split into section chunks. The chunks of one document form a **page**, and its key is the
section's `canonical_id` without its anchor. When two layers hold different versions of one page, a search must not
mix them. Per-`canonical_id` dedup would keep a section from one layer and another from the other.

Search reads a page from one layer, the same layer a page read uses:

1. The layer whose version holds a decree wins. If several do, the most-authoritative one wins. Strength does not rank
   versions.
2. Otherwise the most-authoritative layer holding a live section of the page wins. Ties break by layer ID.

A hit from any other layer's version of the page is dropped. The conflict policy is not consulted.

- **Where the filter runs.** Inside each layer's fetch, after the layer's hits are sorted and before they are cut to
  the request's `k`. Dropping hits after fusion would return fewer than `k` hits with no sign why.
- **Refetch.** When the filter drops hits, the layer fetches again with twice as many, until `k` hits survive or the
  layer has no more. The refetch runs at most three times. At that bound the layer returns the hits it has, so latency
  never grows with the size of the corpus. A layer's result can come back short on a page-heavy corpus.
- **Decrees.** For the sections of a page, the page-level choice replaces the per-ID decree pre-pass above. Running both
  would keep a lower layer's decree copy, which the filter then drops, and the section would vanish from results. A
  metadata filter does not bring the pre-pass back for these sections.
- **What is untouched.** Hits whose ID forms no page, such as facts, commits and notes with generated IDs, keep the
  behavior described above. So does `ReturnAll`, except that the page filter still applies.
- **Count.** `/search` sets the response header `x-elastane-shadowed-hits` to the number of hits dropped this way. It
  is set on every response, `0` included, so a client can tell "none dropped" from a server that predates the header.
  The body does not change. Clients that cannot see headers, such as the MCP tools, do not get the count.
- **Narrowed searches.** A search limited to some tiers still chooses each page's version among every layer the
  reader can see. If the winning version sits in a tier the search leaves out, the hits of the page from the searched
  tiers are dropped and counted. Search and a page read never pick different versions.
- **Cost.** The choice comes from one scan of every live memory in the visible layers. The scan reads only each ID and
  its decree. It runs once per search, on the first hit that forms a page. A search whose hits form no page does not
  scan.
- **Bad decree.** A memory of a page with a malformed decree strength fails the search only when a hit of that page
  comes up.

The key comes from the ID alone. A note cannot join a page by setting source properties, and an ingested ID that does
not parse forms no page.

## Diversity reranking (MMR)

The optional **`DiversityPolicyDto`** runs after stage two:

```
diversity = { lambda: 0.7, fetch_k: 30 }
```

- `lambda` interpolates between maximum diversity (`0.0`) and maximum
  relevance (`1.0`). At `1.0`, MMR is a no-op and the stage-two ordering
  is preserved.
- `fetch_k` is the candidate pool size. The engine fetches `fetch_k` hits
  from stage two, then reranks them down to the requested `k` using
  Maximal Marginal Relevance against the query embedding. A reasonable
  default is `fetch_k = 3 * k`.

MMR requires a vector representation of the query, so it only runs when an
embedding provider is configured. Text-only searches silently skip MMR
even when `diversity` is provided.

## `min_score`

A floor on the final post-fusion score. Hits below the threshold are
dropped before MMR runs. Useful when the caller has calibrated what
"relevant enough" looks like for a corpus and wants to avoid low-confidence
filler.

## Graph expansion

After cross-layer fusion produces the ranked survivors, search walks the
resolved entity graph one hop to pull in *connected* facts the text/vector
pass missed — the GraphRAG pattern: facts for recall, graph edges to reach
neighbors. This runs **after stage-2 fusion but before MMR**, so it sees a
real fused score to discount and diversity reranks the union.

For each surviving hit (the anchor), the engine walks that hit's layer-local
`MENTIONS`/relation edges to its neighbor facts and injects them as
**discounted candidates**:

- **Decayed score.** A neighbor enters at `decay × the anchor's fused score`,
  so it always ranks below the hit that pulled it in. A neighbor reachable
  from several anchors takes the highest decayed score.
- **Per-anchor cap.** At most `max_per_anchor` neighbors are injected per
  anchor, so expansion never drowns direct relevance.
- **`canonical_id` dedup.** A neighbor already present as a direct hit (or as
  another anchor's neighbor) is dropped, not double-counted — the direct hit
  already represents it at full, non-decayed score.
- **MMR interaction.** When `diversity` is active, MMR reranks the union of
  direct hits and injected neighbors on the decayed relevance score, naturally
  suppressing near-duplicate neighbors. When MMR is inactive (no vector query),
  the cap and the discount are the only bounds.

Expansion is **within-layer by construction** — edges live inside a single
layer's database and cannot point across layers — while cross-layer breadth
still comes from the federated fan-out plus shared-`canonical_id` fusion above.

### Configuration

Expansion is **on by default**, with `decay = 0.3` and `max_per_anchor = 3`.
Those values, and the decision to default it on, were chosen from a measured
recall/precision/latency harness rather than hand-picked — expansion was
net-positive on recall (and precision) within the latency bound before the
gate was flipped on.

The gate is a per-instance policy persisted in the registry; operators can
change it (or its decay/cap) via the admin API and CLI, and the change
hot-reloads without a restart. A search request may also carry a per-request
`expansion` override. Precedence is: **per-request override > instance config
> the on-by-default convention**. A request can force expansion off (or on
with its own decay/cap) regardless of the instance setting.

## When to override the defaults

The defaults (`Rrf { k: 60 }` for both stages, no diversity, no
`min_score`) are tuned to be sensible for typical agent queries. Override
when:

- Stage-2 RRF over-rewards hits that appear in many layers and you'd
  rather see the most-authoritative version once.  Switch to
  `PriorityWeighted` or `RelevanceOnly`.
- Vector search is dominating but you want BM25 keyword matching to take
  precedence (e.g. queries with explicit identifiers like file paths or
  function names). Switch stage-1 to `Weighted` with a higher
  `text_weight`.
- Results are too clustered around one document or one chunk. Add
  `diversity` with `lambda` somewhere around `0.5–0.7`.
- Searches return mostly noise. Set `min_score` to clip the long tail.
