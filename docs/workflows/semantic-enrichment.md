# Semantic Enrichment

Ingestion turns documents into searchable chunks. Enrichment turns those chunks
into a **graph**: facts, entities, and the relations between them, each fact
traceable back to the chunk it was extracted from. It is what makes the
structural questions in [Graph Queries](graph-queries.md) — ownership,
supersession, dependencies, cross-references — answerable.

Enrichment is **opt-in and separate from ingestion**. Chunk ingestion
(`ingest-docs`) works fully without it; a corpus you never enrich is still
searchable. Extraction is an LLM pass, so it costs tokens and time, and you run
it deliberately rather than on every ingest.

## Running enrichment

`elastane db enrich-docs` is a local-only maintenance pass — the sibling of
`db crossref` and `db fact-dedup`. It scans the `ingest:doc:` chunks already in
a layer, runs extraction over each chunk's text, and writes the result as
sibling nodes alongside the source chunk:

```
elastane db enrich-docs <db> --layer LAYER         # one layer
elastane db enrich-docs <db> --all-layers          # every layer in sequence
elastane db enrich-docs <db> --all-layers --dry-run
```

It requires an extraction provider to be configured (see
[llm-providers.md](../llm-providers.md)). Full flags are in the
[CLI reference](../reference.md#elastane-db-enrich-docs).

**Preview before you run.** `--dry-run` counts the eligible chunks and pages and
projects the token cost — and makes no provider call at all, so you can scope a
run without even having the API key in your environment. The projection is
tokens and pages only; there is no dollar figure (price your tokens from the
usage telemetry the providers emit).

**Bound the run.** `--max-pages` and `--max-tokens` are guards against a runaway
extraction. A run that would exceed a cap **stops loudly before any extraction**
— it never silently enriches a truncated subset. Narrow the scope or raise the
cap and re-run.

**Pace the provider.** `--requests-per-minute` and `--tokens-per-minute` throttle
the extraction calls; without them the pass runs unthrottled.

**Index the facts afterward.** Extracted facts are minted *without* embeddings,
so they do not yet show up in vector search. Run `db reembed` after enrichment
to embed them; this keeps enrichment decoupled from the embedding provider.

A small corpus can skip the separate pass: `ingest-docs --infer` runs extraction
inline over just the chunks it writes. The batch command remains the only path
that can re-enrich an already-ingested corpus or re-extract after an
extraction-provider change.

## Provenance: where a fact came from

An extracted fact is a **content-keyed** sibling `Memory` node, and it carries a
`DERIVED_FROM` edge to the source chunk it was extracted from:

```
(fact Memory) -[MENTIONS]->     (Entity)
(Entity)      -[RELATES_TO]->   (Entity)
(fact Memory) -[DERIVED_FROM]-> (source chunk Memory)
```

Because facts are keyed by *content*, the same claim asserted on two pages
collapses to one fact node with two `DERIVED_FROM` anchors — the convergence
signal you want, not two near-duplicate nodes. The source chunk stays the audit
anchor; the fact is derived data that can always be removed or regenerated from
its source.

`elastane graph provenance fact|entity|relation` walks these anchors for you,
resolving a fact, entity, or relation to its source chunk's page and section
coordinates. See
[Operator inspection](operator-inspection.md#tracing-a-fact-entity-or-relation-to-its-source).

The pass is **idempotent**. Re-running over an unchanged chunk re-extracts the
same content-keyed facts, hits the existence check, and writes nothing new. When
a chunk's text *changes*, re-enrichment diffs the anchors at the edge level:

- a claim the new text still asserts → no-op (the fact and anchor already exist);
- a claim only the new text asserts → mint the fact, add the anchor;
- a claim the old text asserted but the new text no longer does → drop that
  `DERIVED_FROM` edge (the fact **node** is left untouched).

Dropping a stale anchor is a non-destructive correctness update: a fact still
anchored to another live chunk keeps its provenance and is unaffected. A fact
left with **no** live anchor becomes an orphan-prune candidate — and is retired
only through the gated orphan prune below. Enrichment never retires a fact node
on its own.

## Graph vocabulary

Two kinds of edges live in the graph, and the distinction matters when you query
or review.

**Structural edges have fixed labels and are minted only by deterministic code,
never by the LLM:**

| Label | Meaning |
|-------|---------|
| `MENTIONS` | a fact references an entity |
| `RELATES_TO` | the carrier for every semantic relation (see below) |
| `DERIVED_FROM` | a fact points to its source chunk |
| `PRODUCED_BY` | a node points to the ingestion run that wrote it |
| `REFERENCES` | a deterministic cross-reference from `db crossref` |

The retirement-lineage family (supersession-lineage, merged-from,
possible-/not-duplicate) is also fixed-label and code-minted.

**Semantic relations do not get their own labels.** Every relation the extractor
produces — `owns`, `depends_on`, a semantic "supersedes", or anything
corpus-specific — is stored as a single `RELATES_TO` edge with the raw type in a
`relation_type` property. The traversal engine is type-agnostic: you focus a
query with `--relation-type owns`, not with a dedicated edge label. This is a
safety property — relation labels are interpolated into queries, so an
LLM-supplied label would be an injection risk; the type is data, not a label.

A **standard vocabulary** is therefore a recommended set of `relation_type`
*values*, not new labels. Converging on a small set across a corpus makes
querying predictable:

| `relation_type` | Use |
|-----------------|-----|
| `owns` | a team or person owns a service or artifact |
| `depends_on` | one component depends on another |
| `supersedes` | one live document/decision replaces another |

Corpus-specific types (`runs_on`, `escalates_to`, …) coexist as other
`relation_type` values with no schema change. The set is guidance for extraction
prompts and examples — nothing enforces it.

**One collision to avoid.** Structural supersession-lineage (a live node pointing
at a *retired* one, which filtered reads rely on staying inert) is **not** the
same thing as a live document semantically superseding another live document.
The semantic relationship is `RELATES_TO` with `relation_type = supersedes`;
it must never reuse the structural lineage label, or the two get conflated and
the inertness guarantee breaks.

## Review workflow expectations

Extracted relations are **derived, machine-proposed data — review them, do not
treat them as ground truth.** The graph is built to support that:

- **Trace any fact to its source.** Every fact is anchored to the chunk it came
  from via `DERIVED_FROM`, so a surprising relation can be checked against the
  text that produced it rather than taken on faith. `graph provenance` walks that
  anchor; see [Operator inspection](operator-inspection.md).
- **Accept or reject a questionable relation.** `graph relations list` surfaces
  the live `RELATES_TO` edges the extractor minted; `reject` hard-deletes one and
  records a suppression marker so re-extraction does not resurface it. See
  [Operator inspection](operator-inspection.md#reviewing-questionable-relations).
- **Preview before committing cost or edits.** `--dry-run` shows scope and token
  projection before a real run; the run-bound caps stop loudly rather than
  enrich a partial corpus that reads as complete.
- **Review near-duplicate facts.** The duplicate-review band surfaces fact pairs
  that are probably-but-not-certainly the same claim; an operator accepts or
  rejects each. See `graph duplicates` and `db fact-dedup` in the
  [CLI reference](../reference.md#elastane-graph).
- **Keep provenance truthful across edits.** Re-running enrichment after source
  text changes drops the anchors a chunk no longer supports, so the graph never
  claims a fact came from text that no longer says it.
- **Retire facts deliberately, never silently.** A fact that loses all its source
  anchors is an orphan-prune candidate, retired only through the gated, capped
  orphan prune (`db gc … scan`) — the same loud, operator-controlled step that
  handles deleted source pages, described in
  [architecture/ingestion.md](../architecture/ingestion.md#stale-and-deleted-source-pages).

## See also

- [Graph Queries](graph-queries.md) — query the edges enrichment produces.
- [CLI reference](../reference.md#elastane-db-enrich-docs) — full flags for
  `db enrich-docs` and `db crossref`.
- [architecture/ingestion.md](../architecture/ingestion.md) — chunk identity,
  frontmatter, and the orphan prune.
