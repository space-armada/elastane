# Operator Inspection and Troubleshooting

Once Elastane indexes a real knowledge base, the operator's questions are about
**trust**: what was indexed, why a result ranked where it did, where an extracted
fact came from, and whether two records are the same thing. This guide collects
the inspection surfaces that answer those questions without hand-writing database
queries or reading log archaeology.

## Two transport classes

The surfaces here split into two groups, and the split determines which flags a
command takes:

- **Data-plane reads** — ingestion-run reports and search `--explain`. These run
  server-side through the same filtered read path as `memory search`, so the
  `read_scope` pre-filter and the `retired_at` filter apply at every hop. They
  work against both `local://` and `http(s)://` instances and take `--instance` /
  `--project` for instance resolution.
- **Local-only direct-DB maintenance** — graph provenance, relation review, and
  duplicate review. These open the database directly under the advisory lock and
  can read retired or merged nodes the data plane deliberately hides, so they are
  **not reachable remotely**. They take a database **slug** (positional, default
  `default`) plus `--layer`, not `--instance`.

Every surface takes `--output`/`-o` (`table`/`tree` by default, plus `json`; the
run reports also offer `jsonl`) so it can be scripted.

## In a browser

The same read surfaces render as cross-linked web pages when `elastane serve` is
built with the `ui` Cargo feature. The browser authenticates with a session cookie
rather than a bearer header. An operator signs in at `/ui/login` — by pasting a
token or, for OIDC deployments, through the identity provider — and the pages then
inherit the same `read_scope` and `retired_at` filtering as the CLI reads above.
The browser surface is read-only; review still happens through the CLI. See
[Browser sessions](../architecture/access-control.md#browser-sessions-operator-ui).

## Diagnosing an ingestion run

After a bulk or catch-up run, `ingest-runs` answers "what did that run actually
do, and did anything fail?"

```
elastane ingest-runs list                     # recent runs, newest first
elastane ingest-runs list --layer LAYER --limit 20
elastane ingest-runs show RUN_UUID            # one run, with its exceptions
```

`list` is paginated (`--limit`, `--after CURSOR`) and each row carries the run's
outcome report; `show` prints a single run in full including its exception list.
The report records the outcomes the shared add-batch service authoritatively
observes:

- **Aggregate counts** — `created` / `updated` / `unchanged` upsert tallies.
- **A bounded exception list** — the pages the secret scanner rejected, each with
  the `rule_id` that fired, the offending `source` identifier (source page id,
  path, or `item[N]`), the byte `offset`, and an **elided** `context` window with
  the matched span replaced by `[...]`. The matched bytes never appear in the
  report. When more exceptions were observed than the cap retains,
  `exceptions_truncated` is set and `total_exceptions` still reflects the full
  count.

Two things are deliberately **not** in the report:

- **Which specific chunks were created or updated.** Those stay enumerable through
  the `PRODUCED_BY` edges the run wrote — the report keeps the node compact instead
  of duplicating them.
- **Skipped, failed-to-fetch, and retired outcomes.** These are produced outside
  the add-batch service (connector fetch passes and the orphan-GC retirement
  pass), so recording them here would be a client-asserted guess. Use the
  stale-source report below for pages the source dropped, and the trace stream
  (joined to the run by `run_uuid`) for step-level fetch detail.

## Explaining why a result ranked where it did

When a result appears higher or lower than expected, `--explain` on
`memory search` decomposes the score into the pipeline stages that produced it:

```
elastane memory search "your query" --explain
elastane memory search "your query" --explain --output json
```

The breakdown is **opt-in** — normal search keeps its lean hot path — and is
**captured during the actual scoring pass, not recomputed afterward**, so it
provably matches the ranking that was returned. For each hit it exposes:

- **`text_score` / `vector_score`** — the raw per-layer text and vector scores.
- **Per-layer fusion** — how those two were fused inside a layer, carrying the
  method and its parameters actually in force: `Rrf { k }` or
  `Weighted { text_weight, vector_weight }`, each with the text and vector
  contributions. (Under RRF a contribution is a function of rank, not of the raw
  score, so it is meaningless without `k` — which is why the method travels with
  it.)
- **Cross-layer fusion** — how the per-layer results were combined across layers:
  `Rrf { k }`, `PriorityWeighted { base_weight }`, or `RelevanceOnly`, each with
  the per-layer contributions.
- **Graph expansion** — for a hit reached by expansion, the anchor `canonical_id`
  it expanded from, the per-hop `decay`, and the resulting `discount`.
- **Classification** — `Direct`, `Derived`, or `Expanded`.

In table mode the breakdown prints to stderr under each hit; with `--output json`
it is threaded into the response DTO as an `explain` object per hit.

This is an operator debugging surface on the CLI. The agent-facing `memory_search`
MCP tool is unchanged.

## Finding stale source pages

A page deleted or unpublished at the source leaves its already-ingested chunks
behind. `--stale-report` finds those pages by diffing the connector's persisted
sync cursor against a fresh listing of the source:

```
elastane ingest-wiki mediawiki --stale-report
elastane ingest-wiki confluence --stale-report --json
```

It is a **report-only** mode, mutually exclusive with `--bulk` and `--catch-up`:
it fetches no page bodies, ingests nothing, and writes no sync state. It loads the
cursor unconditionally, lists the source fresh, and reports the pages the cursor
remembers that the fresh listing no longer does.

The report lists **source page IDs, not titles** — the cursor only tracks
`source_page_id -> revision marker`, and re-fetching a vanished page to name it
would defeat the point. Text output names the count and the IDs; `--json` emits
`{ "stale_report": true, "cached_pages": N, "stale_pages": [...] }`.

A stale report only *identifies* dropped pages; it never retires anything, and
it reads the client's cache, not the server. The authoritative path is the
source listing that every connector run records in the target layer. A later
`db gc … scan` flags the pages that listing lost, behind a dry run and a
per-source cap (see
[architecture/ingestion.md](../architecture/ingestion.md#using-deletion-detection)).
A Confluence page that the token can no longer see counts as lost.

## Reviewing possible duplicates

The entity-resolution sweep flags pairs that are probably-but-not-certainly the
same record into a review band. `graph duplicates` lists and resolves them:

```
elastane graph duplicates list <db> --layer LAYER                 # entity pairs
elastane graph duplicates list <db> --layer LAYER --kind memory   # fact pairs
elastane graph duplicates accept <db> --layer LAYER CID_A CID_B [--survivor CID]
elastane graph duplicates reject <db> --layer LAYER CID_A CID_B
```

`--kind` selects which node kind's candidate pairs to list: `entity` (the default)
renders each pair by entity name; `memory` renders the fact-flavored read by body
preview. Both kinds are read-only listings.

`accept` confirms the pair is one record and merges it now via the same
`MERGED_FROM` mechanics as the resolution sweep — `--survivor CID` forces one of
the pair to survive, overriding the deterministic (most-referenced) selection.
`reject` confirms the pair is distinct: it replaces the review-band edge with a
`NOT_DUPLICATE` marker so later sweeps skip the pair. `accept` and `reject` are
**entity-only** — fact-level duplicate mutation is out of scope; for facts, use
the listing to inform the enrichment/dedup passes.

## Tracing a fact, entity, or relation to its source

Extracted graph knowledge is derived data. `graph provenance` traces it back to
the source chunk it came from, so a surprising fact can be checked against the
text that produced it:

```
elastane graph provenance fact     <db> --layer LAYER CID
elastane graph provenance entity   <db> --layer LAYER CID
elastane graph provenance relation <db> --layer LAYER SRC --relation-type owns TGT
```

There is **no separate page or section node** in the data model: a chunk's own
properties already carry its full page/section coordinates. So "chunk → section →
page" is a single `DERIVED_FROM` hop plus reading the target chunk's properties —
the trace renders each chunk's `page` (from `title` / `source_file`, with
`source_url` / `source_page_id` as the reference) and `section` (from
`heading_path` / `section_anchor`).

- **`fact CID`** traces a fact to the source chunk(s) it was derived from. Because
  facts are content-keyed, the same claim asserted on two pages shows two
  `DERIVED_FROM` anchors on one fact node.
- **`entity CID`** traces an entity to the fact(s) that mention it, and each
  fact's own source chunks.
- **`relation SRC --relation-type T TGT`** reports whether the `RELATES_TO` edge
  currently exists (`edge found: yes/no`) and the facts that mention **both**
  endpoints as **candidates**. `RELATES_TO` carries no back-reference to the fact
  that asserted it, so this is a candidate set — the best available signal — not a
  single authoritative source.

Provenance deliberately **skips the `retired_at IS NULL` filter** other traversals
apply, so a fact, entity, or chunk that has since been soft-retired is still
traceable rather than silently hidden. Retired nodes render with a
`[retired at <ms>]` suffix.

## Reviewing questionable relations

Extracted relations are machine-proposed — review them rather than trust them.
`graph relations` lists the live `RELATES_TO` edges enrichment minted and lets an
operator confirm or suppress each:

```
elastane graph relations list   <db> --layer LAYER [--relation-type owns] [--limit N]
elastane graph relations accept <db> --layer LAYER SRC --relation-type owns TGT
elastane graph relations reject <db> --layer LAYER SRC --relation-type owns TGT
```

Unlike duplicate review, `RELATES_TO` has no separate candidate tier — a relation
is minted live during extraction — so review reads and reverts that same live
edge:

- **`accept`** confirms the relation is correct. There is nothing to merge or
  promote, so it only validates the named edge exists (`confirmed SRC -[T]-> TGT`).
- **`reject`** confirms the relation is wrong. It hard-deletes the specific
  `(source, relation_type, target)` edge — property-scoped, because the same
  entity pair can carry several `RELATES_TO` edges with distinct types — and
  records a directional, typed `NOT_RELATES_TO` suppression marker. The extraction
  write path checks that marker before minting a `RELATES_TO` edge, so a rejected
  relation **does not resurface on the next run**. `reject` is idempotent and can
  be used pre-emptively to suppress a relation before it is ever extracted.

## See also

- [Semantic Enrichment](semantic-enrichment.md) — where the facts, entities, and
  relations these surfaces inspect come from, and the graph vocabulary.
- [Graph Queries](graph-queries.md) — querying the edges (reachability, paths,
  absence, ranking) once they are trusted.
- [CLI reference](../reference.md#elastane-ingest-runs) — full flags for
  `ingest-runs`, `memory search`, `graph provenance`, and `graph relations`.
- [Secret scanning](../operations/secret-scanning.md) — triaging the secret
  rejections that appear in an ingestion run's exception list.
