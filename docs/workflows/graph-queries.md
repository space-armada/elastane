# Graph Queries

Elastane's `graph` subcommands answer the questions search cannot: reachability
("what connects to X?"), shortest path ("how is A related to B?"), absence
("which services have no owner?"), and ranking ("what is depended on most?").
Top-K similarity can only approximate these; a graph walk returns exact,
exhaustive answers.

These are a **human and CI operator** surface, not agent tools. For *code*
structure an agent already has better tools (grep, LSP, the import graph). The
graph's real edge is **non-code knowledge that is not recoverable from source** —
ownership, supersedes/superseded-by, and cross-references between documents and
the proposals or decision records they cite. This guide collects the high-value
queries there.

Every query runs server-side through the same filtered read path as
`memory search`, so retired and hidden nodes never leak through a traversal. The
engine is type-agnostic — it does not know which relations are "non-code"; you
focus it with `--entity-type` and `--relation-type`. Full flags are in the
[CLI reference](../reference.md#elastane-graph).

## Where the edges come from

- **LLM-extracted relations** (`RELATES_TO` edges carrying a relation type like
  `owns` or `supersedes`) come from fact extraction — `memory add --infer` and
  document/commit ingestion. Their quality tracks the extractor. For how a wiki
  corpus is enriched into these edges, the standard relation-type vocabulary, and
  what review they expect, see
  [Semantic Enrichment](semantic-enrichment.md). To trace an extracted relation
  back to its source or reject a wrong one, see
  [Operator inspection](operator-inspection.md).
- **Deterministic cross-references** (`REFERENCES` edges) come from the seeding
  pass `elastane db crossref`. It scans ingested doc nodes for stable-reference
  tokens by shape — an uppercase key, a hyphen, a number
  (`RFC-2119`, JIRA `FOO-123`, a decision-record key like `DEC-014`) — and links each citing
  doc to a placeholder referent node. No LLM resolution is involved, so these
  edges are reliable on day one. Run it after ingesting docs:

  ```
  elastane db crossref --all-layers          # or --layer ID
  elastane db crossref --all-layers --dry-run # preview without writing
  ```

  Crossref no longer links a document to the pages it links. Ingest records
  those links on each section instead. The graph tools do not show them. To see
  which pages link to a page, run `elastane page backlinks TARGET`, or call the
  `page_backlinks` tool. `--no-links` is accepted and ignored.

## Ownership

Who owns what, and what has no owner. Assuming an `owns` relation from a team or
person to a service:

```
# Services with no owner — an absence/audit query.
elastane graph orphans --missing owns --entity-type service

# Owners ranked by how many things they own.
elastane graph aggregate owns --direction in

# Everything a given team owns.
elastane graph neighbors platform-team --relation-type owns --by-name
```

`orphans --missing owns` is the governance question a person or pipeline asks
before a launch review; `aggregate owns` surfaces over-loaded owners.

## Supersedes and superseded-by

How a decision was replaced, and what replaced it. Assuming a `supersedes`
relation between decision records:

```
# How an old decision was superseded — the chain from old to new.
elastane graph path DEC-003 DEC-021

# What a record directly supersedes.
elastane graph neighbors DEC-021 --relation-type supersedes
```

`path` walks transitively, so it finds a multi-step supersession chain even when
no single edge connects the two endpoints directly.

## Cross-references

Where a stable artifact is cited, and which documents cite nothing. These ride
the `REFERENCES` edges from `elastane db crossref`:

```
# Everywhere a reference is touched — every doc citing this artifact.
elastane graph neighbors DEC-021

# Docs that cite no stable reference at all.
elastane graph orphans --missing REFERENCES

# The most-cited artifacts across the corpus.
elastane graph aggregate REFERENCES --direction in
```

`neighbors DEC-021` answers "what else discusses this decision?" — a join no
keyword search reconstructs reliably, because the placeholder referent unifies
every doc that mentions the token.

These queries follow stable tokens only. A link from one page to another is not
a `REFERENCES` edge. Use `elastane page backlinks TARGET` to ask what links to a
page.

## JSON for CI

Every subcommand takes `--output json` for scripting, mirroring the
`memory list --output json` convention the operational runbooks rely on:

```
# Fail a CI check if any service is unowned.
elastane graph orphans --missing owns --entity-type service --output json \
  | jq -e '.orphans | length == 0'
```
