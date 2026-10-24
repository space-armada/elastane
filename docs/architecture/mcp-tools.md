# MCP Tools

When a coding agent connects through `elastane connect`, the bridge exposes a
fixed set of MCP tools. The list is bound at compile time — it doesn't depend
on database contents or session state — but tool *behavior* depends on the
session: writes target the writable layer resolved during session creation,
and reads filter against the active layer set.

This catalog covers what each tool does, its parameters, and where it sits in
the access-control model. The exhaustive request/response schemas live in the
binary's `tools/list` response; this document is a higher-level reference.

## Access-control categories

The seventeen tools fall into four categories that map onto the operation
classes in [access-control.md](access-control.md):

| Category | Behavior | Tools |
|----------|----------|-------|
| **Read** | Returns memories or metadata. Filtered by `read_scope`; no write check. | `memory_search`, `memory_related`, `memory_extract`, `memory_list`, `page_list`, `page_get`, `memory_history`, `memory_stats`, `elastane_list_tiers`, `elastane_list_layers` |
| **Write to own layer** | Writes to the session's writable layer. Subject to `check_write_authorization` and the tier's `write_scope`. | `memory_add`, `memory_add_batch`, `memory_update`, `memory_delete`, `memory_delete_all`, `memory_summarize` |
| **Cross-layer copy** | Reads from one layer, writes a derived copy to the writable layer. The write half goes through the same authorization as a `memory_add`. | `elastane_internalize` |
| **Engine-driven cascade** | Issued by the user as a write, but may trigger system-autonomous follow-on writes (consensus materialization). The user-visible write is checked normally; the engine-actor follow-ons are exempt. | `memory_add`, `memory_update`, `memory_delete` (when consensus crosses a threshold) |

## Tool reference

### Read tools

#### `memory_search`

Federated text + vector search across the active layer set. Returns ranked
results with provenance.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `query` | yes | Search query text |
| `k` | no | Maximum number of results (default 10) |
| `tier_names` | no | Restrict to specific tier names. Discover via `elastane_list_tiers`. |
| `diversity` | no | MMR options: `{ "lambda": 0.5, "fetch_k": 20 }`. Requires hybrid search (an embedding provider must be configured). |
| `per_layer_fusion` | no | Stage-1 fusion override: `{ "type": "Rrf", "k": 60 }` or `{ "type": "Weighted", "text_weight": 0.5, "vector_weight": 0.5 }` |
| `min_score` | no | Drop results below this score |
| `expansion` | no | Per-request override of the instance graph-expansion gate: `{ "enabled": true }` (optionally with `decay` / `max_per_anchor`) or `{ "enabled": false }` |
| `filter` | no | Property filter, for example `{ "meta.priority": 5, "meta.tag": ["a", "b"] }`. See [Metadata filters](#metadata-filters) |

A hit whose ID forms a page also shows the page key, the section anchor and the
title. The key and anchor come from the ID alone. Read the page with
[`page_get`](#page_get).

The federated search algorithm is described in [search.md](search.md).
Search-time **graph expansion** runs server-side as part of this tool: after
fusion, connected facts reached one hop across the resolved entity graph are
blended into the result at a discounted score. It is on by default and tuned
by an operator-controlled per-instance policy; the `expansion` parameter
overrides that policy for a single request. See
[graph expansion](search.md#graph-expansion).

#### `memory_related`

Pivot from an anchor across the resolved entity graph and return facts
connected to that anchor's entities — the explicit counterpart to the
automatic expansion folded into `memory_search`. One hop; output is the same
ranked-hit shape as `memory_search`, so each result carries its own
`canonical_id` and pivots can be chained.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `anchor` | yes | The pivot: a fact's `canonical_id` (the value on a returned hit) or an entity name, per `anchor_kind` |
| `anchor_kind` | no | How to interpret `anchor`: `canonical_id` (default) or `entity_name` |
| `entity_type` | no | Disambiguates an `entity_name` anchor and narrows the bridge entities walked through |
| `relation_type` | no | Filters the one relation hop to edges of this relation type |
| `k` | no | Maximum number of results (default 10) |

An `entity_name` anchor resolves through the exact-match tier only; a name
that matches nothing, or matches more than one entity, returns a loud error
listing the candidates rather than silently guessing or unioning their
neighborhoods.

#### `memory_extract`

Retrieve a single memory by canonical ID. Returns the full content, the layer it
was read from, and the memory's `meta.*` keys with plain JSON values. An ID can
live in several layers. The tool reads the most authoritative copy, ties broken
by layer ID. It lists the layers that hold the ID, and names your writable layer
when that layer holds a different copy.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID |

#### `memory_list`

List memories across the active layer set.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer` | no | Restrict to a single layer ID |
| `filter` | no | Property filter, in the grammar `memory_search` uses. See [Metadata filters](#metadata-filters) |

#### `page_list`

List the pages built from ingested documents. A page has no node of its own.
Its sections are the ingested chunks that share a page key, which is the
section ID without its anchor. Search hits from a page show the page key, the
section anchor and the title, so an agent can go from a hit to its page.

Rows are sorted by page key in UTF-8 byte order. Each row shows the page key,
the title and source URL, the layer the page is read from, its live section
count, the probably-stale count, every layer that holds it with that layer's
section count, and the number of decree sections the chosen version hides. The
reply ends with a cursor or the end of the list, and the count of ingested IDs
that form no page.

A page whose version cannot be decided, because a section has a malformed decree
strength, is not listed. The reply names it with the reason, and it does not
count against the limit. `page_get` fails for that page.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer` | no | Restrict to the pages this layer holds, each read from it. An unknown or invisible layer is refused by name |
| `after` | no | The cursor from the previous page |
| `limit` | no | Rows per page. Default 50, at most 200 |

Every call scans the live memories of every visible layer, whatever the cursor.

Over HTTP this is `POST /page/list`, with `layer_id` in place of `layer`. The
response carries `next_after`, `unparseable_ids` and `undecidable`.

#### `page_get`

Read a whole page in section order, or one section of it.

A page is read from one layer. Without `layer`, a layer whose version holds a
decree wins, and the most authoritative of those if there are several.
Otherwise the most authoritative layer with a live section wins, with ties
broken by layer ID. The reply names that layer and how it was chosen, every
layer that holds the page, and each decree section the chosen version hides,
with its layer and strength. A page never mixes sections from two layers.

Each section shows its anchor, heading path and text. The text is the raw
section text, without the enrichment prefixes that ingest adds for embedding.
It also shows the chunk IDs, and flags that say how far to trust it:

- **order unknown:** the section has several chunks and some do not store their
  position. They are in a best-guess order.
- **probably stale:** a chunk is older than the newest of the page. An edit
  leaves old chunks live until garbage collection prunes them, so a page can
  read old and new text side by side.
- **unstripped:** a chunk came back with its enrichment prefix, because its
  stored cut point did not fit.
- **non-contiguous:** the chunk positions skip a number.
- **heading path ambiguous:** a title may hold ` > `, so the path may be split
  wrongly.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `target` | yes | A page key, or the ID of one of its sections. A section ID reads that section |
| `anchor` | no | Read only the section with this anchor |
| `layer` | no | Read this layer's version. An unknown or invisible layer is refused by name |

A whole-page reply over 1 MiB is refused, and the error lists the section
anchors. Read such a page with `anchor`. A read by anchor or by section ID is
never refused for size.

Over HTTP this is `POST /page/get`, with `layer_id` in place of `layer`. A bad
target is a 400, a missing page, section or layer is a 404, and an oversized
page is a 413.

#### Metadata filters

`memory_search` and `memory_list` take a `filter` object. Each entry names a
stored property. A memory must match every entry.

- A value is a string, a number or a boolean, which tests equality. A list of
  those matches any of its values.
- Keys are fully qualified, as a read returns them. The `metadata` you pass to a
  write tool uses bare keys and is stored as `meta.<key>`. A filter names the
  stored key: write `{ "meta.priority": 5 }`, not `{ "priority": 5 }`. A filter
  on `priority` matches nothing. Document frontmatter is `frontmatter.<key>`.
- Types compare exactly. `5` matches a stored 5, and not 5.0 or `"5"`.
- A map, null or an empty list is refused, and the error names the key.
- Retired memories never match.

The CLI differs in one way. Its `--metadata` keys stay bare, and so do its
`--filter` keys. See [`memory search`](../reference.md#memory-search) and
[Metadata filters](../reference.md#metadata-filters) in the CLI reference.

A filter selects before it ranks. A search with a filter returns the best
matches among the memories that pass, even when none would reach the unfiltered
top results. The vector side scores a small set of matches exactly. For a large
set it walks the vector index and, if the walk comes back short, scores the whole
set exactly. Graph expansion respects the filter: a neighbour it adds must match
too.

#### `memory_history`

Timeline entries (creates, updates, deletes) for a single memory.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID |

#### `memory_stats`

Total count plus per-layer breakdown.

No parameters.

#### `elastane_list_tiers`

The database's tier hierarchy ordered by authority (highest first), with
layer counts and consensus thresholds per tier.

No parameters.

#### `elastane_list_layers`

Active layers for the current session, with tier, priority, and read/write
status.

No parameters.

### Write-to-own-layer tools

#### `memory_add`

Store a new memory in the writable layer. Add is a strict insert. A
`canonical_id` that is already taken is refused, and the error names the tools
that change it: `memory_update` to change that memory, `memory_add_batch` to
replace it.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `content` | yes | Text content |
| `canonical_id` | no | A stable name for the memory, at most 256 bytes, with no leading or trailing whitespace and no control characters. The server mints a UUID without it. Not combinable with `infer` |
| `memory_type` | no | `semantic`, `procedural`, or `episodic` |
| `metadata` | no | An object of typed metadata. Not combinable with `infer`, even when empty |
| `infer` | no | When `true`, runs LLM extraction on `content` and stores each derived fact as a separate memory |

Prefer namespaced IDs such as `notes:project-x:decision-1`. IDs that start with
`ingest:`, `fact:`, `entity:`, `ref:`, `wiki:page:` or `page:` are reserved and
refused. A client-chosen ID can match the same ID in another layer. Then
consensus can fire across layers, for tiers that opt in to automatic
materialization.

**Metadata keys.** A key matches `[a-z0-9][a-z0-9_-]*`, with no dots, and is at
most 128 bytes. The server stores it as `meta.<key>`. Any other key is refused,
not rewritten. A key that already starts with `meta.` is refused with a message
to drop the prefix. Values keep their JSON types: strings, numbers, booleans,
lists and objects. The CLI's `--metadata` keys stay bare, so a note written from
the CLI and one written over MCP keep their keys in different namespaces.
Metadata values are scanned for secrets under the same policy as the content.

#### `memory_add_batch`

Store multiple memories in one call. Each item lands in the writable layer.

Batch replaces. An item whose `canonical_id` already exists overwrites that
memory and drops every metadata key the item does not restate. To change only
some keys, use `memory_update`. An item with no `canonical_id` gets a generated
ID. One bad item refuses the whole batch and writes nothing.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `items` | yes | Array of `{ content, canonical_id?, memory_type?, metadata? }` objects. `content` is required on every item. `canonical_id` and `metadata` follow the rules under `memory_add` |

#### `memory_update`

Update an existing memory. Update merges: it changes only what the request
names. A request that changes nothing is refused.

The update goes to your writable layer's copy when that layer holds the ID, else
to the only visible holder. If several other layers hold it, the update is
refused and names them, and `layer` picks one. The response lists every visible
holder and names any copy that a read prefers over the one written.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID |
| `content` | no | New text content. Without it, the stored content and its embedding stay as they are, and nothing is re-embedded |
| `memory_type` | no | `semantic`, `procedural`, or `episodic` |
| `metadata` | no | Keys to set or overwrite, with the key rules under `memory_add`. Other stored keys are kept. A map value is replaced whole |
| `remove_metadata` | no | Keys to remove, written as in `metadata` (without the `meta.` prefix). A key may not also appear in `metadata` |
| `layer` | no | The layer whose copy to update |

Metadata cannot be changed on an ID that starts with `ingest:`, `fact:`,
`entity:`, `ref:`, `wiki:page:` or `page:`.

#### `memory_delete`

Delete a single memory. Same write-authorization rules as `memory_update`.

Delete targets your writable layer's copy. If that layer does not hold the ID,
the delete is refused and names the layers that do. It never falls back to
another holder, so a retry after your own copy is gone cannot retire a shared
copy. Pass `layer` to delete a copy elsewhere.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID |
| `layer` | no | The layer whose copy to delete |

#### `memory_delete_all`

Delete every memory in scope. Defaults to the user's writable layer; an
explicit `layer` override is checked the same way as a single delete.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer` | no | Override the target layer |

#### `memory_summarize`

LLM-driven compaction of a single layer. Reads every memory in the target
layer, extracts key facts, and replaces the originals with summarized
versions.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer_id` | no | Target layer (defaults to writable layer) |

### Cross-layer copy

#### `elastane_internalize`

Create a personal derived copy of a shared memory in the writable layer. The
source memory is unchanged; the copy carries provenance linking it back. Use
this when an agent wants to override a shared fact in its personal scope
without breaking the shared version.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID of the source memory |
| `source_layer_id` | yes | Layer ID owning the source |
| `text_override` | no | Replacement text for the copy |

## Why this set

The split between `memory_*` (data-plane operations on memories) and
`elastane_*` (system operations specific to elastane's layered model) is
deliberate. Tools prefixed `memory_` operate on individual memories and are
the kind a generic memory-aware agent would expect; tools prefixed
`elastane_` expose the tier/layer hierarchy that other memory systems don't
have, so they're separated to make their elastane-specific semantics
obvious.

The catalog deliberately omits tools for operations that should not be
agent-driven: token management, identity mapping, and policy editing live
behind the [admin API](admin-api.md) for human operators only.
