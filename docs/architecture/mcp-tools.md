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

The twenty-three tools fall into four categories that map onto the operation
classes in [access-control.md](access-control.md):

| Category | Behavior | Tools |
|----------|----------|-------|
| **Read** | Returns memories or metadata. Filtered by `read_scope`; no write check. | `memory_search`, `memory_related`, `memory_extract`, `memory_list`, `page_list`, `page_get`, `page_backlinks`, `memory_history`, `memory_stats`, `elastane_list_tiers`, `elastane_list_layers` |
| **Write to own layer** | Writes to the session's writable layer. Subject to `check_write_authorization` and the tier's `write_scope`. | `memory_add`, `memory_add_batch`, `memory_update`, `memory_delete`, `memory_delete_all`, `memory_summarize`, `page_put`, `page_delete`, `page_rename`, `page_restore` |
| **Write to another layer** | A page tool that names a layer other than the writable one. Passes the target layer's write-scope check, or needs a `page_publish` grant on it. | `page_publish`, and `page_delete`, `page_rename`, `page_restore` with `layer` |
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

List pages. A page has no node of its own. Its sections are the chunks that
share a page key, which is the section ID without its anchor. Pages come from
ingested documents and from agents that wrote them with [`page_put`](#page_put).
Search hits from a page show the page key, the section anchor and the title, so
an agent can go from a hit to its page.

Rows are sorted by page key in UTF-8 byte order. This is the catalog of the
corpus. The MCP tool prints one line for each page, with the page key, the title
and a one-line summary. Over HTTP each row also shows the source URL, the layer
the page is read from, its live section count, the probably-stale count, every
layer that holds it with that layer's section count, and the number of decree
sections the chosen version hides. A page that an agent wrote also shows each
holder's version token. The holder that is your own writable layer is marked.
The reply ends with a cursor or the end of the list, and the count of ingested
IDs that form no page.

The summary is the page's frontmatter `summary`, else its frontmatter
`description`, else its first prose paragraph. The reply names which one it used,
as `frontmatter.summary`, `frontmatter.description`, `first_paragraph` or `none`.
A page whose text cannot be read has no summary and the source `unreadable`, and
the listing still succeeds.
A frontmatter value that is not a string counts as absent. The paragraph is the
first blank-line-delimited block that is not a list, fence, indented code, table,
HTML block, heading, image or badge line, link definition or thematic break. The search reads at most 8 sections, and skips a
section whose text came back unstripped. A line is cut to 200 characters, at the
last word boundary. Nothing is stored. Each call reads the summary again from the
chosen version, and a page set from frontmatter has no paragraph read.

The title, the source URL and the frontmatter line come from the first section of
the chosen version that is not flagged probably stale. When every section is
flagged, the first section supplies them. A stale chunk at an old position
cannot win the title.

A page whose version cannot be decided, because a section has a malformed decree
strength, is not listed. The reply names it with the reason, and it does not
count against the limit. `page_get` fails for that page.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer` | no | Restrict to the pages this layer holds, each read from it. An unknown or invisible layer is refused by name |
| `namespace` | no | Restrict to the pages whose key starts with this prefix. It must end in `:` or `/`, so it matches whole segments |
| `after` | no | The cursor from the previous page |
| `limit` | no | Rows per page. Default 50, at most 200 |

A `namespace` such as `wiki:page:` lists the agent-written pages. One such as
`ingest:doc:@repo/github.com/org/web:` lists one repo, and does not match
`.../org/webapp:` or `.../org/web2:`. A value that does not end in `:` or `/` is
refused, and the error names the rule. The prefix is one key range, so it works
with `after` and the sort order. Under the older ID form, a basename namespace
such as `ingest:doc:docs:` spans every repo that has a `docs` directory.

Every call scans the live memories of every visible layer, whatever the cursor
or the namespace.

Each row also counts the sections of the chosen version that carry no `cites`
list. A page ingested before links were extracted has none, and so does a page
that an older client re-ingested. A full re-ingest adds it. The MCP tool prints
the total after the lines.

Over HTTP this is `POST /page/list`, with `layer_id` in place of `layer`. The
response carries `next_after`, `unparseable_ids` and `undecidable`. Each row
carries `version`, `summary`, `summary_source` and `sections_without_cites`, and
each holder carries `version` and `writable`.

Your own layer is the least authoritative one, so once a more authoritative layer
holds the same page, a listing without `layer` shows that layer's copy. List your
draft with `layer` set to your writable layer. The `memory://config` resource
prints it on its `Writable layer:` line.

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

A section that cites other sections with `elastane:` links shows one
`Citation` line for each. A section that links to other pages with `.md` links
or `[[wiki-links]]` shows one `Link` line for each. This holds for a whole page
and for a read by `anchor`, which is the only way to read the links of a page
that is too large to read whole. The read resolves each entry through the same
page rule, so the layer that answers can be a different one from the layer the
citing page was read from. An entry has one of these statuses:

- **resolved:** the chosen copy of the cited page holds the section. For a link,
  exactly one live page answers. The line names that layer, and says if the
  section is probably stale.
- **ambiguous:** more than one page answers a link, for example when a file has
  both a path-form page and a page-ID page, or when two files share a name. The
  line names each page with the layers that hold it. Nothing is picked.
- **retired:** the chosen copy no longer holds the section, and a retired copy
  does. The line names the live node that superseded it, when the lineage walk
  finds one. The walk follows at most 8 links, and it reads the retired copies
  of each step. When one step finds several live successors, the line names the
  smallest ID and its note says how many were found. A source that was ingested
  has a successor only after `gc lineage` has run, so "no live successor found"
  is common.
- **missing:** no visible layer holds the section, live or retired. A copy of
  the page in a less authoritative layer does not count, since that copy is
  hidden as a unit. A link that names no page the citing file can reach, such
  as a `.md` link from an agent-written page, is missing too, and says so.
- **unchecked:** the read did not resolve the entry. Either the cited page
  holds a malformed decree and has no decided version, the server redacted the
  entry for a secret so its target is not stored, or the page holds more than
  100 distinct entries. Read the section alone with `anchor` to resolve the rest.

A link says how its target was found:

- **exact:** the page key the entry names, or a key built from its text. A `.md`
  link names a page key. It also reaches a page-ID page whose path alias is
  that key. A `[[name]]` link from a page-ID page tries the page-ID key in the
  citing page's source system. It then tries the paths `name` and `name.md` in
  the citing file's namespace. A file that has no page ID has no source system. In
  a wiki page it tries `wiki:page:name` when `name` is already a page slug.
- **filename:** a `[[name]]` link from an ingested page. A page in the same
  namespace matches when its path ends in `/name` or `/name.md`, or when its
  file stem is `name`. The comparison ignores case.
- **slug:** a `[[Name]]` link from a wiki page, with the name normalized to a
  page slug. `[[Foo Bar]]` and `[[foo-bar]]` both reach `wiki:page:foo-bar`, and
  this match kind tells them apart.
- **alias:** a page in the same namespace declares the name in its frontmatter
  `aliases`. A single string counts as one name. The comparison ignores case.

The first step with any live page decides. Titles are never matched, since an
ingested page has a title only when its frontmatter sets one. A `.md` link
tries only its exact step. A link with a `#fragment` is matched to a section by
the last heading in the fragment. The fragment is slugged the way the page's
namespace slugs headings, and percent escapes are decoded. A unique match
names the section. No match, or several, leaves the link on the page, and the
note says which.

A link whose page has no live section but has retired ones is `retired`, with
the live successor when the lineage walk finds one. The walk starts from at most
8 sections of the page. Only the pages that a link's own text names are looked
for among the retired, so a retired page is not found by file name or alias.

The page also reports how many of the returned sections carry no `cites` list.
Their links are unknown. A page ingested before links were extracted has none,
and so does a page that an older client re-ingested. A full re-ingest adds it.

A whole-page reply over 1 MiB, or over 1000 chunks, is refused, and the error
lists the section anchors. The chunk bound applies to every page, whoever wrote
it. Read such a page with `anchor`. A read by anchor or by section ID is never
refused for size.

A page that an agent wrote also shows its version token, as `Version`, and each
holder's token in the holder list. Pass the token of the copy you act on as
`expected_version` to `page_put`, `page_delete`, `page_rename` or
`page_restore`. `page_publish` takes the token of the copy it writes as
`expected_version`, and the token of the copy it reads from as
`expected_source_version`. The reply also shows the
page's frontmatter block as stored, without the `---` fences. Put it back at the
top of the markdown, between fences, to keep it. The holder that is your own
writable layer is marked. That copy can be a draft that a more authoritative
layer's copy hides from a read without `layer`. Read it with `layer` set to the
`Writable layer:` line of the `memory://config` resource.

Over HTTP this is `POST /page/get`, with `layer_id` in place of `layer`. A bad
target is a 400, a missing page, section or layer is a 404, and an oversized
page is a 413. The response carries `version` and `page_frontmatter`, and each
holder carries `version` and `writable`. The response also carries
`sections_without_cites`. Each section carries `citations`, a list of `{kind,
syntax, target, fragment, raw, redacted, status, match, page, section,
candidates, layer, probably_stale, successor, note}`. `kind` is `cite` or
`link`. `probably_stale` flags the target section. The flag of the citing
section is on the section. `candidates` lists the pages of an `ambiguous` entry.
The list is absent when the section holds no entries.

The server records how long each `page_get` call takes in the page service, as
the `elastane_page_get_duration_seconds` histogram with an `outcome` label of
`ok` or `error`. It is exported on the `--metrics-bind` listener. Every call
scans the visible layers and builds its name index from that scan. A p95 above two
seconds is the signal to store a link index.

#### `page_backlinks`

List the pages that link to a page or to one of its sections. Use it to see
what depends on a page before you change, rename or delete it.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `target` | yes | A page key, or the ID of one of its sections. A section ID keeps only the links that resolve to that section |
| `layer` | no | Read the citing pages from this layer only. An unknown or invisible layer is refused by name |
| `after` | no | The `next_after` cursor from the previous page |
| `limit` | no | Citing pages per call. Defaults to 50. At most 200 |

The links live on the citing sections, as their `cites` entries, so the call
reads them from every visible layer and resolves each one that could name the
target. It uses the same page rule and the same resolution as `page_get`. An
entry counts when it resolves to the target page, when it is `ambiguous` among
pages that include the target, or when it is `retired` and names a page or
section that the target replaced.

A citing page is read from the version that `page_get` would read. A draft that
a more authoritative layer's copy hides counts only when you pass `layer`. A
page never counts as linking to itself.

The reply has one row for each citing page, sorted by page key. A row lists the
entries of its sections that name the target. Each entry gives the citing
section, the kind of link, how the target was found (`exact`, `filename`,
`slug` or `alias`), the fragment, the status, and whether the citing section is
probably stale. The status is one of `resolved`, `ambiguous`, `retired` or
`missing`. A `retired` entry names the live successor when the lineage walk
finds one.

The target page's own history is walked as well. A link to the old key of a
renamed page is returned as `retired`, with the successor. The walk follows at
most 8 steps and 64 nodes from the target's sections, reads the retired copies
of each step, and the reply lists the pages it found as `predecessors`. When
the walk stops at a bound with more to follow, `predecessors_truncated` is set
and a link to an older name may be missing.

Each row and the reply name the layers that hold the citing page and the
target, with their live section counts, so a reader can see the copies that the
chosen version hides.

A link that could name the target but could not be resolved is not listed. The
reply counts these as `entries_withheld`, for example when a page it would
resolve to has a malformed decree. A link that the server redacted for a secret
holds no target, so it cannot be told apart and is not counted.

A server that predates this tool answers 404 with no message. The CLI and the
MCP bridge report that the server must be upgraded.

A target that no visible layer holds live still answers. The rows are the
entries that name its key, as `retired` when its sections are retired and
`missing` when it never existed. A deleted page then shows who still links to
it. `target_live` is false in that reply.

A section ID returns the entries whose fragment or `elastane:` address resolves
to that section. A page key returns both kinds.

The reply counts the live sections that carry no `cites` list. It counts the
version that a read of each page picks, or that `layer` names, for every page the
scan holds. That includes the target's own page, pages that link to nothing, and
pages before the cursor, so the count is the same on every cursor page. A page
whose version cannot be decided is left out. Their links are unknown, so they
cannot be returned. A full re-ingest adds the list.

Pass `next_after` back as `after` for the next page. The scan covers every
layer on every call, and the cursor and limit bound only the resolving. A call
costs more than `page_list`.

Over HTTP this is `POST /page/backlinks`, with `layer_id` in place of `layer`. A
bad target is a 400, and an unknown or invisible layer is a 404. The request
rejects unknown fields. The response carries `rows`, each with `page_key`,
`title`, `layer`, `holders` and `entries`, and `target_live`, `target_layer`,
`target_holders`, `predecessors`, `predecessors_truncated`, `entries_withheld`,
`next_after`, `sections_without_cites` and `undecidable`. An
entry carries `{section, kind, syntax, match, fragment, raw, status, page,
target_section, successor, note, probably_stale}`. The CLI form is
`elastane page backlinks TARGET`, with `--layer`, `--after` and `--limit`.

The server records how long each call takes in the page service, as the
`elastane_page_backlinks_duration_seconds` histogram with an `outcome` label of
`ok` or `error`. It is exported on the `--metrics-bind` listener beside the
`page_get` histogram. A p95 above two seconds is the signal to store a link
index.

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

Timeline entries (creates, updates, deletes) for a single memory. Fed and
audit-only entries both appear. See [Audit](audit.md).

| Parameter | Required | Description |
|-----------|----------|-------------|
| `memory_id` | yes | Canonical ID |

#### `memory_stats`

Total count plus per-layer breakdown. Each layer shows its live and retired node
counts, split by ID namespace, and the reply ends with the size of the timeline
database.

A rewrite of a node retires its earlier copy, and nothing purges retired
copies. A layer that agents rewrite pages in grows by a retired copy of every
section they change. The retired counts and the timeline size are the figures to
watch.

The namespace of a node is the longest of these prefixes that its canonical ID
starts with: `ingest:doc:`, `ingest:commit:`, `ingest:` (other ingest IDs),
`wiki:page:`, `page:`, `fact:`, `entity:` and `ref:`. Any other ID is counted as
`other`, which covers random IDs and the names callers choose. A namespace with
no node in the layer is left out. The counts cover nodes that have a canonical
ID. Over HTTP this is `POST /memory/stats`. Each layer carries `count` (live),
`retired` and `namespaces`, and the response carries `timeline_bytes`.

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

Metadata cannot be changed on an ID that starts with `fact:`, `entity:` or
`ref:`. Their content and decree can change.

An update of an ID that starts with `ingest:`, `wiki:page:` or `page:` is refused
outright, whatever it changes. A pipeline owns those nodes: ingestion writes
`ingest:` nodes, the page tools write `wiki:page:` nodes, and nothing writes
`page:` nodes. A change made here would be undone by the next run. A page is
also a set of sections that change together, so one section changed alone leaves
a page that no write produced. The error names the path that owns the change.
Rewrite a wiki page with [`page_put`](#page_put). An operator retires ingested
content with `elastane retire`. `memory_clear_decree` is not an MCP tool, but
`elastane memory clear-decree` still works on such an ID.

#### `memory_delete`

Delete a single memory. Same write-authorization rules as `memory_update`. An ID
that starts with `ingest:`, `wiki:page:` or `page:` is refused, for the same
reason. Remove a wiki page with [`page_delete`](#page_delete). An operator retires
ingested content with `elastane retire`.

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

Nodes under `ingest:`, `wiki:page:` and `page:` are left alone, since a pipeline
owns them. The reply counts them per namespace (`ingest:doc:`, `ingest:commit:`,
`wiki:page:`, `page:`), so a caller sees what stayed, and names the path that
removes each kind: `page_delete` for a wiki page, and an operator's
`elastane retire` for ingested content. The CLI previews the call with a
server-side dry run, which the MCP tool does not expose.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer` | no | Override the target layer |

#### `memory_summarize`

LLM-driven compaction of a single layer. Reads every memory in the target
layer, extracts key facts, and replaces the originals with summarized
versions. Nodes under `ingest:`, `wiki:page:` and `page:` are neither read nor
replaced, and the reply counts them per namespace.

A memory that carries a decree, or a decree strength the server cannot read, is
left live and counted in the reply. The text names `elastane memory
clear-decree` as the way to make it summarizable. The extraction runs without
the write lock. When a memory it read changed or was retired meanwhile, the
call returns a 409 Conflict and changes nothing, so the caller retries. A
memory added meanwhile stays live. An extraction that returns no facts is
refused and changes nothing. A fenced layer is refused with a 503 before the
extraction runs, unless fewer than two memories are summarizable, since that
call writes nothing. The retirements and the summary commit in one layer
transaction. The timeline actor is derived from your credentials, and
a write authorized by a grant carries the grant.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `layer_id` | no | Target layer (defaults to writable layer) |

#### `page_put`

Write a whole markdown page into your own writable layer. The layer is created
on your first write. The tool takes no target layer, so a page reaches another
layer only by an operation made for that. The actor of the timeline entries is
derived from your credentials.

The five page tools (`page_put`, `page_delete`, `page_rename`, `page_restore`
and `page_publish`) are crash-atomic. Every call leaves one whole old or new version after a
process crash. An acknowledged write has synced its log and survives power
loss, subject to the filesystem and storage honouring sync. Audit events
commit with the page and are copied durably to the timeline. A crash during
copying leaves pending events for server startup to replay without duplicating
them.

The write mutex provides isolation; the transaction provides crash atomicity.
Multi-request document ingestion, batch memory writes and sync are still not
crash-atomic as a whole. An older build that predates the transaction writes
each page in several commits.

A storage failure reports what happened and how to retry:

- **Nothing written (500).** Retry with the same `expected_version`. A failure
  while syncing a new layer's registration says no page was written and asks
  you to wait until writes resume.
- **Written, not confirmed durable (500).** The message includes the new
  version token. If the sync after commit failed, the new version is live now
  but may not survive power loss. If the commit's own sync failed, the version
  is not visible yet; restart recovers it unless power loss dropped it. Retry
  with the original `expected_version` once writes resume. The already-applied
  rule recognizes a landed write.
- **Written with audit pending (500).** The page is durable, but timeline
  copying failed. The message says the write landed. Its entries stay pending
  and are copied again at server start. When the failure did not fence a
  database, a later write to that layer copies them first. A failed timeline
  sync does fence, and then nothing copies until the server restarts. A retry
  with the same `expected_version` is reported as already applied. Every other
  writer answers a failed copy the same way.
- **Refused while earlier entries are pending (500).** A write to a layer first
  copies the layer's pending entries. When that copy fails, the write is
  refused and nothing is written. The message says earlier entries are pending
  and when they are copied. See [Audit](audit.md#failed-copies-and-pending-entries).
- **Database fenced (503).** Writes, backup and audit copying are refused
  until restart; reads continue. Fix the storage fault, stop the server, and
  start it again. A rolling restart can stall on the database lock. A failed
  timeline or registry sync fences every layer, since those databases are
  shared. A layer whose recovery cannot write may start fenced and read-only.

Grafeo 0.6.0 upgraded the database format. Rolling back past that upgrade
requires restoring the `.pre-0.6` copies and loses writes made since the
upgrade; an older 0.5.x binary cannot open the new files.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `slug` | yes | The page's name. It must already be normalized: lowercase letters and digits of any script, joined by `-`. A slug that differs from its own normalization is refused, so `C++` is refused and not folded into `c`. At most 256 bytes. The page key is `wiki:page:` and the slug |
| `markdown` | yes | The whole page: optional frontmatter between `---` fences, then headings and text |
| `expected_version` | yes | The version token of your own layer's copy, as `page_get` returned it. `absent` for a page your layer does not hold yet |

Each section is stored under the ID `wiki:page:{slug}:{anchor}`, where the anchor
is the heading path. The sections go through the same chunking, secret scan and
embedding as an ingested document. Sections are replaced by heading: a heading
the new text drops is retired in the same call, not erased, and a section whose
text did not change is left as it is. A put that changes nothing leaves the
version alone.

The frontmatter block is stored as written, and `page_get` returns it. Every
key also becomes a `frontmatter.<key>` property that filters can use. A
`_decree_` key is refused, since no page tool sets a decree. The title is the
frontmatter `title`, else the first level-1 heading, else the slug.

**Versions.** A version token is `v1:` and a hash of the page's live sections.
`expected_version` is required, and the first write of a page passes `absent`.
The token is compared under the write lock. A stale token is refused with a 409
that names the current version, and the agent reads the page again. A retry
whose first attempt landed is told apart from a conflict: when the layer holds
exactly the text sent and the version before it was the version named, the call
succeeds with status `already_applied` and writes nothing.

**Where the page is read from.** Your layer is the least authoritative one. When
a more authoritative layer holds the same page, a read without `layer` returns
that layer's copy, and your draft is read by naming your layer. The reply says so:
it gives the layer written, the layer a read chooses now, and every visible
holder with its live section count and version. The holder that is your writable
layer is marked.

**Refusals.** A page is refused, before anything is written, when:

- the slug is missing, over length or not normalized;
- the text is empty, whitespace only, or only frontmatter. To empty a page, use
  `page_delete`;
- the frontmatter is not valid YAML, repeats a key that differs only in case, or
  has a `_decree_` key;
- two sibling headings make one anchor, and the error names each;
- the page has more than 1000 chunks or more than 1 MiB of stored text, and the
  error names the bound and the measured value;
- the secret scan policy rejects the text;
- a link of the form `elastane:...` is malformed;
- a binding decree in another layer blocks a section. No page tool creates a
  decree, so this does not happen in a database that only the page tools write
  pages into.

A refusal leaves no partial page.

**During an upgrade.** A server replica from before the page tools takes writes
to `wiki:page:` IDs that the page tools were meant to own: `memory_update`,
`memory_delete`, `memory_delete_all`, sync and `gc revive`. A section that such a
replica saved has no `inserted_at` stamp. A put that would retire it, or a
rename that would move it, is refused with a 409 that names the section. Finish
the upgrade so that no older replica takes writes. Then change that section's
text and put the page, which rewrites the section with a stamp, and repeat the
call.

Over HTTP this is `POST /page/put` with `slug`, `markdown` and
`expected_version`. The request takes no other field. A bad request is a 400, an
oversized page is a 413, and a stale version or a blocking decree is a 409. The
reply carries `page_key`, `title`, `layer`, `version`, `status` (`written`,
`unchanged` or `already_applied`), the section counts, `chosen_layer`,
`chosen_by` and `holders`.

#### `page_delete`

Remove a page from your own writable layer, or from the layer named in `layer`.
Every live section is retired, not erased. Without `layer` the tool acts on your
own layer and never falls back to another layer's copy. To remove a shared copy,
name its layer. Another layer needs the same authorization as
[`page_publish`](#page_publish): a pass of its write-scope check, or a
`page_publish` grant on it.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `slug` | yes | The page's name |
| `expected_version` | yes | The version token of the copy in the layer you act on, as `page_get` returned it |
| `layer` | no | The layer to remove the page from. Omit it for your own writable layer |

A delete of a page the layer does not hold is refused with a 404 that names the
visible layers that do. A stale token is refused with a 409 that names the
current version. A repeat of a delete that already landed reports status
`already_applied`, but only when no other visible layer holds a live copy of the
page. A token does not depend on the layer, and a published copy carries its
source's token. Without that check, a delete aimed at an empty own layer with a
token read from a shared copy would report success while the shared page stays
live.

The reply gives the layer a read of the page chooses now, if any, and every layer
that still holds it. This holds for `page_put` too. If the write landed and the
layers that hold the page could not be read afterwards, the reply is still a
success with the new version. It carries `holders_error` (a warning line over
MCP) in place of the holder fields, and the server logs a warning. Read the page
with `page_get` to see the holders.

Over HTTP this is `POST /page/delete` with `slug`, `expected_version` and an
optional `layer_id`. Unlike `POST /page/put`, it needs a credential even when the
server runs with `--insecure`, as `POST /memory/delete` does. A caller without
authorization on the named layer gets a 403.

#### `page_rename`

Move a page to a new slug in your own writable layer, or in the layer named in
`layer`. Without `layer` the tool never renames another layer's copy: a shared
layer that holds the old slug keeps it. To rename a shared copy, name its layer.
Another layer needs the same authorization as [`page_publish`](#page_publish).

| Parameter | Required | Description |
|-----------|----------|-------------|
| `old_slug` | yes | The page's current name |
| `new_slug` | yes | The page's new name, normalized as for `page_put` |
| `expected_version` | yes | The version token of the **old** slug's copy in the layer you act on, as `page_get` returned it |
| `layer` | no | The layer to rename the page in. Omit it for your own writable layer |

Every live section moves to the same anchor under the new slug. The new copies
carry the old text, keys and vectors unchanged, so nothing is embedded again.
Only the `source_page_id` key follows the slug, and so does the `title` key when
it came from the slug: it equals the old slug and the page has no frontmatter
`title`. The old sections are retired, not erased. A `SUPERSEDES` edge runs from
each new section to the exact node it retired. One write time stamps every insert,
retire and edge of the call. The new copies keep the creation time and the origin
provenance of the old ones. To change the text as well, rename first and then
`page_put` the new slug with the version the rename returned.

The text is scanned for secrets again under the policy in force now. A page
stored under a more permissive policy is refused when it holds a secret the
policy rejects, and also when it holds one the policy would redact, because a
rename writes the stored text unchanged. The error says to write the text again
with `page_put`. The same holds for `page_restore`.

A rename is refused, and nothing is written, when:

- the layer holds no live section of the old slug. The 404 names the visible
  layers that hold it;
- the layer already holds a live section of the new slug (a 409);
- either slug is missing, over length or not normalized;
- the token is stale. The 409 names the current version;
- a binding decree in another layer blocks a new section.

A repeat of a rename that already landed reports status `already_applied` and
writes nothing. That holds only when the old slug's sections are retired with
edges to the new slug, the new slug holds what the request would have produced,
the old slug's previous version had the version named, and no other visible layer
holds a live version of the old slug. A token does not depend on the layer, so
the last check keeps a rename from reporting success while a shared copy of the
old slug stays live.

The reply describes the new slug: `page_key`, `old_page_key`, `title`, `layer`,
`version`, `status` (`renamed` or `already_applied`), `sections_moved`,
`chosen_layer`, `chosen_by` and `holders`, with `holders_error` as for
`page_put`. Over HTTP this is `POST /page/rename` with `old_slug`, `new_slug`,
`expected_version` and an optional `layer_id`. It is on the opt-out list beside
`POST /page/put`.

#### `page_restore`

Write a past version of a page again in your own writable layer, or in the layer
named in `layer`. Use it to undo a bad edit or a delete. Another layer needs the
same authorization as [`page_publish`](#page_publish).

| Parameter | Required | Description |
|-----------|----------|-------------|
| `slug` | yes | The page's name |
| `to_version` | yes | The version token of the version to bring back. Take it from a `page_get` or an earlier write reply for the copy in the layer you act on |
| `expected_version` | yes | The version token of the copy in the layer you act on now, or `absent` after a `page_delete` |
| `layer` | no | The layer to restore the page in. Omit it for your own writable layer |

The server rebuilds the versions of the page in your layer from the
`inserted_at` and `retired_at` spans of its copies, and picks the latest one
whose token is `to_version`. It writes that version as one new write, as a
`page_put` of that text would: new copies, one write time, sections it lacks
retired, and lineage written in the same call. No retired node is revived, so the
history stays. The restored sections keep the stored text, keys and vectors of
that version, so a body stays byte for byte what it was and nothing is embedded
again.

A `to_version` that the layer never held is refused with a 400 that lists the
latest versions it did hold. `absent` is not a version to restore: use
`page_delete`. A stale `expected_version` is a 409 that names the current
version. A repeat of a restore that already landed reports status
`already_applied` and writes nothing. A restore to the version the layer already
holds reports `unchanged`. An operator cannot revive a single section of a page
with `gc revive`, which refuses `wiki:page:` IDs and names this tool.

The reply has the shape of a `page_put` reply. Over HTTP this is
`POST /page/restore` with `slug`, `to_version`, `expected_version` and an optional
`layer_id`. It is on the opt-out list beside `POST /page/put`.

#### `page_publish`

Copy the live version of a page from one layer into another, as a unit. By
default the source is your own writable layer, so an agent shares a reviewed draft
with it. The source is not changed.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `slug` | yes | The page's name |
| `to_layer` | yes | The layer to publish into. It must exist, unless it is your own writable layer |
| `expected_version` | yes | The version token of the `to_layer` copy, as `page_get` returned it with `layer` set to `to_layer`. `absent` for a first publish |
| `expected_source_version` | yes | The version token of the source layer's copy, as `page_get` returned it |
| `from_layer` | no | The layer to copy from. Omit it for your own writable layer. You must be able to see it |

Every section is upserted into the target as a `page_put` of the same text would
write it: new copies, one write time, the target sections the source lacks
retired and not erased, and lineage written in the same call. The sections keep
the stored text, keys and vectors of the source, so nothing is embedded again. The
text is scanned under the policy in force now, as for a rename. Each copy records
who published it, from which layer and when, in origin provenance keys that later
writes keep.

Both tokens are compared under the write lock. A stale `expected_source_version`
is a 409 naming the source's current version, so only the text you reviewed ships.
A stale `expected_version` is a 409 naming the target's current version, so a
stale draft cannot overwrite a newer one. A copy has its source's token, since a
token covers the text and the caller keys. A repeat of a publish that already
landed reports status `already_applied` and writes nothing, when the target holds
exactly what the publish writes, its previous version had the version named, and
the source still has `expected_source_version`.

A publish never creates a layer. A `to_layer` that does not exist is a 404, and a
shared layer is created by an operator first. Your own writable layer is created
on your first write. Publishing from a shared layer into your own layer is
allowed: it is how you start editing from the latest shared version.

**Authorization.** The caller passes the target layer's ordinary write-scope
check, or holds a `page_publish` grant on it. An operator gives the grant with
`elastane policy grant <layer> --capability page_publish --identity <identity>`.
The grant also authorizes `page_rename`, `page_delete` and `page_restore` with a
named `layer`, not only publishing. It confers no `memory_add`, `memory_update`
or other write, and no principal type holds it implicitly. A service principal
uses the write-scope path, and an administrator needs a grant like anyone else.
See [access-control.md](access-control.md#page-publishing).

The reply has the shape of a `page_put` reply, and describes the target layer.
Over HTTP this is `POST /page/publish` with `slug`, `to_layer`,
`expected_version`, `expected_source_version` and an optional `from_layer`. Unlike
`POST /page/put`, it needs a credential even when the server runs with
`--insecure`.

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

A section of a page is refused: an ID that starts with `ingest:doc:`,
`wiki:page:` or `page:`. One copied section would make a version of its page that
wins page resolution over the full page in the target layer. The error names what
to do instead, which for a `wiki:page:` ID is `page_publish`, and for an ingested
page is to ingest the source into the target layer.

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
