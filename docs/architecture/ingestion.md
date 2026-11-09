# Ingestion

Ingestion is the path that turns external source material — markdown
documents, git history, and external wiki pages — into Memory nodes in a
layer. The CLI commands that drive it are `elastane ingest-docs` for markdown,
`elastane ingest-commits` for git, and `elastane ingest-wiki` for external
wiki connectors. They share the same underlying machinery: deterministic
canonical IDs, upsert semantics, per-instance catch-up state, and (in remote
mode) invocation provenance via `IngestionRun` nodes.

The operations runbooks
[remote-ingestion-setup.md](../operations/remote-ingestion-setup.md),
[wiki-connector-setup.md](../operations/wiki-connector-setup.md), and
[migrate-to-deterministic-ids.md](../operations/migrate-to-deterministic-ids.md)
cover the operator-facing how-tos. This document is the explanation of how
the pieces fit together.

Ingestion stops at searchable chunks. Turning those chunks into a graph of
facts, entities, and relations is an opt-in next step — see
[workflows/semantic-enrichment.md](../workflows/semantic-enrichment.md).

Secret scanning runs as part of both ingest paths before the pre-embed
batch call. See [secret-scanning.md](secret-scanning.md) for placement,
policy modes, and the on-hit contract;
[operations/secret-scanning.md](../operations/secret-scanning.md) for
triage and allowlist management.

## Local mode vs remote mode

Both commands resolve an instance URI before doing anything else. The two
modes differ in where ingestion happens and whether vectors are produced.

| Mode | When | Behavior |
|------|------|----------|
| **Local** | Resolved instance is `local://...` | Opens the database directory directly; writes nodes; **does not** generate embeddings. Fast, but the resulting memories aren't searchable by vector similarity until something else (e.g. a remote run, or `db reembed`) populates them. |
| **Remote** | Resolved instance is `http(s)://...` | POSTs items to the server's `memory/add-batch` endpoint. The server runs the embedding pipeline as part of the upsert, so ingested memories are immediately searchable. Authentication uses the resolved credential (env var or keychain). |

The mode is determined per-invocation, not per-database. The same database
can be ingested into directly (local mode) and through a server fronting it
(remote mode); the deterministic IDs ensure the two paths converge on the
same canonical entity.

## Deterministic canonical IDs

Every ingested Memory node carries a deterministic `canonical_id` derived
from its source location, not a UUID. This is what makes ingestion
idempotent: a second run against unchanged source produces the same IDs and
upserts onto the existing nodes.

### Documents

Document identity is **layered**: a stable external page ID is used when the
source provides one, and the file's location is the fallback when it does not.

```
page_id present -> ingest:doc:{source_system}:{source_page_id}:{section_anchor}
page_id absent  -> ingest:doc:{source_dir}:{relative_path}:{section_anchor}
```

The branch keys only on the explicit presence of a page ID, never on
inference. Both forms route through one assemble-and-validate choke point, so
the byte cap and segment checks below apply to either.

- `source_system` — origin system, e.g. a connector name. Plain Markdown has
  no page ID, so it always uses the path form.
- `source_page_id` — the source's own stable identifier for the page.
- `source_dir` — the first segment of the path form. It names the source of
  the file. See [Path-form first segments](#path-form-first-segments).
- `relative_path` — path of the markdown file.
- `section_anchor` — see [Sections](#sections) below.

#### Path-form first segments

A path-form ID takes one of three first segments. The first two start with a
marker that contains `/`, which no directory basename can. A first segment of
one kind therefore never equals one of another.

| Source | First segment | `relative_path` is measured from |
|--------|---------------|----------------------------------|
| A file in a git checkout | `@repo/{repo_identity}` | the git toplevel |
| A directory outside git, with a corpus name | `@corpus/{corpus}` | `--directory` |
| Neither | the basename of `--directory` | `--directory` |

Examples:

```
ingest:doc:@repo/github.com/org/web:docs/guide.md:setup/configure-db
ingest:doc:@corpus/wiki:guide.md:setup/configure-db
ingest:doc:docs:guide.md:setup/configure-db
```

- `repo_identity` is the one commit IDs use: the normalized `origin` URL, or
  `--repo-name`. Two repos that hold the same path therefore never share an
  ID, and two `docs` directories in one monorepo never collide. The ID does
  not depend on `--directory`.
- `corpus` is the `source_system` from `--source-system` or from `[ingest]` in
  `.elastane.toml`. Set it in the file. A directory that sometimes runs with
  the flag and sometimes without alternates between the corpus form and the
  basename form.
- A `--repo-name` or `source_system` value that starts with `@repo/` or
  `@corpus/` is refused. A value such as `@acme/web` is allowed.
- The new forms apply in every tier, so the identity-layer copy and the
  shared-layer copy of a doc share one ID.
- The basename form is kept in two cases. One is a git checkout with no
  `origin` remote and no `--repo-name`, when the run writes the principal's
  own layer. The other is a server that predates the new forms.
- A run that writes a shared tier needs a repo identity (git) or a corpus
  name (no git). Without one it fails before writing, and the error names
  `--repo-name` or `source_system`.

A file with a page ID keeps the ID form in every case.

#### Moving between forms

A file moves between forms when the run's path form changes, and when the file
gains, loses or changes a frontmatter page ID. Each run retires the other live
pages in the layer that name each file. The retire runs for every file of the
run, including files whose content is unchanged. It runs after the run's
content has landed, and only when the file's own page is live in that layer.

The other pages of a file are:

- Its basename-form page, whenever the run mints a repo or corpus form. It is
  found from this run's `--directory`.
- Its path-form page under the key this run mints, when the file now has a page
  ID.
- Every page-ID page whose `path_alias` equals the path-form key this run
  mints. A page-ID chunk carries the path-form key of its file as that alias.

The file's own page is never retired, and neither is a page ID that another
file in the run claims. An alias matches only the key this run mints. A
basename-form key is not unique across sources, so it matches only page-ID pages
in the run's `source_system`. A repo or corpus key matches page-ID pages in any
source system.

A copy written from a different `--directory` is not found, and stays until a
garbage-collection scan or manual cleanup retires it. So does a page-ID page
written before the alias existed. A copy in another layer stays too.

Each new section is linked to the retired section with a `SUPERSEDES` edge.
An exact anchor match wins. Otherwise the anchors match without their
`#hash` suffix, and only when one section of each form shares them. A retired
section with no match gets no edge. The retire stamps only the live copy.
Both the retire and the edges are recorded under the actor
`system:ingest:form-migration`. They are fed entries. Each edge is an update to
its source section. The step commits in chunks of 500, so a failure partway
leaves the earlier chunks committed.

A retire also clears the retired page's catch-up entry, so a file that returns
to its earlier form is written again and not skipped. The catch-up entry of a
page-ID file records the form of its alias. A run whose path form differs, for
example after a new `--repo-name`, writes the file again to carry the new alias.
A catch-up run also reads a file as changed when its own page has no live
section in the layer.

With `--dry-run`, the run reports the pages it would retire and changes
nothing. A server that predates this step gets only the basename-form request
and records no alias form.

The layered form exists because wiki pages move and get renamed. An external
page ID (Confluence, Notion, MediaWiki) survives a move; a URL or a file path
does not, so keying on the path alone would orphan-and-recreate a page every
time an editor reorganizes the corpus. Markdown keeps the path form because it
has no page ID to offer; when a connector later supplies a page ID, the chunk
shifts from the path form to the ID form exactly once, and that one-time drift
is bridged by lineage edges (see [Stale and deleted source
pages](#stale-and-deleted-source-pages)).

#### Keying fields must be colon-free

`:` is the canonical-ID segment separator, and the orphan-GC namespace parse
recovers the two keying fields positionally by splitting on it. ID
construction therefore rejects a colon in either keying field
(`source_system`/`source_page_id` for the ID form,
`source_dir`/`relative_path` for the path form): a colon there would mis-split
that parse and collapse distinct namespaces. A repo identity or corpus name
that holds a colon fails a doc run for the same reason. A commit run accepts
such a `--repo-name`, since commit IDs are never parsed. The trailing `section_anchor`
segment may contain colons — it is parsed as the remainder and does not affect
grouping.

### Sections

The `section_anchor` component layers the same way as document identity, one
level down: a source-provided section ID wins, and a derived heading anchor is
the fallback.

```
section_id present -> {source_section_id}
section_id absent  -> heading-slug anchor, or _root before the first heading
```

- A connector that exposes stable per-section IDs (e.g. Notion block IDs) uses
  them, so a heading rename does not churn the anchor.
- Otherwise the anchor is a GitHub-style slug of the heading hierarchy that
  contains the chunk (each heading produces one chunk), or `_root` for content
  above the first heading.

A section that is too large is split into ordered sub-chunks; when a section
splits into two or more, each sub-chunk's canonical ID gets a `#{hash}`
disambiguator (the first 8 hex characters of the body's SHA-256) so every
sub-chunk is independently addressable.

Editing a section's prose must not change its identity, so a content hash is
deliberately *not* the identity basis. In the heading-slug fallback case a
heading rename still shifts the anchor; that drift is bridged by `SUPERSEDES`
lineage edges, not by changing what identity is derived from.

### Source metadata on chunks

Every ingested Memory chunk carries the source coordinates a search result
needs to identify its originating page and section. These are reserved
metadata fields; first-class `Page`/`Section` graph nodes are not created
here, but the coordinates that would materialize them are already present.

Always written:

- `canonical_id` — the chunk's deterministic ID.
- `source_system`, `source_collection` — origin system and logical grouping.
- `source_directory`, `source_file` — the path-form keying fields.
  `source_directory` holds the ID's whole first segment, marker included,
  such as `@repo/github.com/org/web`. A page-ID file carries it too.
  `source_collection` stays the basename of `--directory`.
- `section_anchor` — the resolved anchor (source section ID or heading slug).
- `ordinal` — the section's position within the document.
- `sub_chunk_index` — the chunk's 0-based position within its section. It is
  `0` for a section that did not split. Sub-chunks of one section share an
  `ordinal` and an anchor, so this key is what orders them.
- `body_offset` — the UTF-8 byte offset in the stored body where the raw
  section text starts. Everything before it is a prefix that ingestion added:
  the `[Document:]`/`[Status:]`/`[Section:]` lines on Markdown chunks, and the
  repeated heading lines on every sub-chunk after the first. A secret scan that
  redacts the body moves the offset by the spans before it. A redaction that
  overlaps the offset itself writes `-1`, and a reader then returns the body
  whole.

Written only when present (omitted, never blank, when absent):

- `source_page_id` — the external page ID, when the source has one.
- `source_url`, `title` — the most volatile coordinates a wiki exposes. They
  travel as **metadata only** and are never part of identity.
- `heading_path` — the heading hierarchy, joined with ` > ` for display.
- `heading_path_list` — the same hierarchy as a list of strings. It is the one
  chunk key stored as a list. A heading title can contain ` > `, so the joined
  form cannot always be split back.

- `path_alias` — on a chunk of a page-ID file that has a path, the page key of
  its own file, `ingest:doc:{source_directory}:{source_file}`. Links to the
  file name it by path, while the chunk's ID names it by page ID. The alias
  maps one to the other when a link is read. It plays no part in which sections
  form a page. A connector chunk has no path and carries none.
- `cites` — the links in the chunk's raw section text, as a list of maps. It is
  the second chunk key stored as a list, and it is on every document chunk,
  empty when the chunk has no links. A commit chunk has none.

All the other keys above are stored as strings, `sub_chunk_index` and
`body_offset` included.

A `cites` entry has five keys, with `null` for an absent one:

- `kind` — `cite` for an `elastane:{page_key}:{section_anchor}` link, and `link`
  for a relative `.md` link or a `[[wiki-link]]`.
- `syntax` — `md` or `wiki`.
- `target` — for a `.md` link, the page key of the file it names, computed from
  the citing file's own path and the repo or corpus form the run mints. The
  query string is stripped, and `%XX` escapes are decoded. For a `cite`, the
  page key of the address. For a wiki-link, the name as written. It is `null`
  when the link names no page the citing file can reach: a path above the
  directory root, a citing file with no path such as a connector page, or a
  malformed `elastane:` address. Ingestion never refuses a link.
- `raw` — the link as written.
- `fragment` — the heading fragment of a link, or the section anchor of a
  `cite`.

Links are read from the raw section text, not the stored body. A link in a code
fence or an inline code span is not a link, and neither is an image, an external
URL, a link to the same page or a link to a file that does not end in `.md`. A
reference-style link takes its definition from anywhere in the document. A
section is read whole, and a link belongs to the sub-chunk it starts in, so a
code fence cut across sub-chunks is still code. A link in a heading is not
recorded. A page-ID file whose path cannot be a page key, such as one with a
`:` in it, has no `path_alias`, and the run warns.

The secret scanner covers each entry's `raw`, `target` and `fragment` under the
instance's policy. Under `redact`, an entry with a hit is stored as
`{kind, syntax, redacted: true}`. Under `reject`, the chunk is rejected. A client
writes `cites` only when the server's route resolution says it scans them, so an
older server never stores link text its body policy would have redacted.
`path_alias` is always written.

Chunks ingested before these keys existed do not have `sub_chunk_index`,
`body_offset`, `heading_path_list`, `cites` or `path_alias`. Run a full re-ingest
(`--bulk`) once to add them. Catch-up mode and connector runs skip sources that
have not changed, so they never rewrite those chunks. Each chunk is rewritten
once, because the new keys count as a change to the stored metadata. The
rewrite keeps the stored embedding when the body is unchanged and the embedding
config is the active one, so it costs no embedding call.

### Commits

```
ingest:commit:{repo_identity}:{commit_sha}
```

- `repo_identity` — derived from the repo's `origin` remote URL (`host/path`
  with the protocol stripped), or the value of `--repo-name` when an
  override is supplied. Capped at 256 bytes.
- `commit_sha` — the commit's full SHA.

Example: `ingest:commit:github.com/foo/bar:abc123…`.

A commit node also stores `repository` and `commit_sha`, and carries its source in
`_coord_source`. See [Source coordinates](#source-coordinates). The stack writes
that key from `repository`. It never reads it back out of the ID.

### Why determinism matters

Two consequences fall out of using deterministic IDs:

1. **Re-ingestion is a no-op.** Running `--bulk` twice doesn't duplicate
   content. The upsert path's read-compare step short-circuits when content
   hasn't changed and updates only the changed fields when it has. An unchanged
   item records no entry for its content. See [Audit](audit.md) for the two
   writes it still records.
2. **Cross-machine convergence.** A CI runner that ingests a repo and a
   developer who ingests the same repo from their machine produce the same
   canonical IDs, so the second run dedupes against the first instead of
   double-counting.

The catch is that any input that contributes to an ID must be stable across
runs. For the document path form the load-bearing inputs are the repo's
`origin` remote (or `--repo-name`) and the file's path from the git toplevel,
or the corpus name and the path from `--directory` outside git. In the
basename form they are the basename of `--directory` and the file's relative
path. For the document ID form they are the external `source_system` and
`source_page_id`. For commits it is the repo's `origin` remote (or
`--repo-name`). If a load-bearing input drifts, dedup breaks silently. Two
drifts are expected. A Markdown file that later gains a page ID shifts from
the path form to the ID form. A file that moves from the basename form to a
repo or corpus form shifts once, as described under
[Moving from the basename form](#moving-from-the-basename-form). Both are
bridged by `SUPERSEDES` lineage edges so the old and new nodes stay linked.

## Markdown frontmatter

`ingest-docs` reads an optional YAML frontmatter block at the very top of a
Markdown file, fenced by `---` lines:

```markdown
---
id: 81234
url: https://wiki.example.com/pages/81234
title: Deploying the gateway
team: platform
tags: [runbook, gateway]
---

# Deploying the gateway
...
```

A file with no leading `---` fence, or an unterminated one, simply carries no
frontmatter and ingests exactly as before. A present-but-malformed block is a
loud error — invalid YAML, a non-mapping top level, or a non-scalar key all fail
the run rather than ingesting partial metadata. Frontmatter feeds three things:
document identity (the `source_page_id` keying field), reserved metadata
(`source_url`, `title`), and arbitrary queryable node properties.

### Identity and metadata fields

A fixed, case-insensitive set of frontmatter keys maps to the identity and
metadata fields described under [Source metadata on chunks](#source-metadata-on-chunks):

| Field | Accepted frontmatter keys | Role |
|-------|---------------------------|------|
| `source_page_id` | `page_id`, `page-id`, `id` | Identity — selects the ID-form canonical ID |
| `source_url` | `url`, `source_url` | Metadata only |
| `title` | `title` | Metadata only |

Key matching is case-insensitive, so `ID`, `Id`, and `id` are the same key. When
two aliases for the same field are both present with *different* non-empty values
(e.g. `page_id: 7` and `id: 9`), ingestion fails loudly and names both keys
rather than silently choosing one; aliases that agree collapse to one value. Only
`source_page_id` participates in identity — `source_url` and `title` always travel
as metadata and never key the canonical ID.

The alias set is fixed in code; there is no per-corpus override table yet.

### Avoiding move churn

A page that has no frontmatter page ID is keyed by its path. Moving or renaming
the file mints a new ID, so the old page stays live until
[deletion detection](#deletion-detection) flags it. A moved page also loses its
link to the old page unless a lineage pass finds it.

A frontmatter page ID avoids this. The ID form keys on the page ID and not on
the path, so a moved file keeps its identity, and its chunks update in place.
Add a stable `id` to pages that you expect to move or rename.

### Resolving `source_system`

The ID form's canonical ID is `ingest:doc:{source_system}:{source_page_id}:...`,
so a frontmatter page ID also needs a `source_system`. That value is resolved
**per run, not per file**:

1. the `--source-system` flag, if given, wins;
2. otherwise `[ingest].source_system` in the project's `.elastane.toml`.

`source_system` is never read from frontmatter. It is a keying field, and keying
fields must be uniform across a corpus and stable across runs — the same property
that makes deterministic dedup work. Letting it vary file-to-file would fork the
canonical-ID namespace, so it is drawn from run-level configuration the operator
keeps stable, like the repo identity or corpus name that keys the path form.

A document that supplies a frontmatter page ID but resolves *no* `source_system`
fails loudly rather than minting a half-namespaced ID. A document with no page ID
ignores `source_system` entirely: it falls back to the path form under the
built-in `markdown` system, exactly as before.

### Validating the keying fields

Both keying fields the ID form consumes — `source_page_id` from frontmatter and
the resolved `source_system` — are validated at ID construction. A field is
rejected when it:

- is empty or whitespace-only after trimming;
- contains a `:` (the canonical-ID segment separator — see [Keying fields must be
  colon-free](#keying-fields-must-be-colon-free));
- contains a `#` (the reserved sub-chunk separator suffix);
- contains any ASCII control character (newline, tab, CR included);
- exceeds its byte cap — 256 bytes for `source_system`, 1024 bytes for
  `source_page_id`.

Rejection is loud and at ingest time. The page ID is never normalized or escaped,
so the stored canonical ID stays byte-identical to the source page ID. Interior
spaces are allowed; they do not break the positional namespace parse.

### Arbitrary frontmatter as queryable properties

Every frontmatter key that is *not* consumed as identity/metadata (the aliases
above) or for existing behavior (`created`/`date` for sort order, `status`) is
persisted on the Memory node as a queryable property under a flat, lowercased
`frontmatter.` prefix:

```text
team: platform        -> frontmatter.team   = "platform"
tags: [runbook, api]  -> frontmatter.tags   = ["runbook", "api"]
author: { name: Jo }  -> frontmatter.author = { name: "Jo" }
```

So a corpus's `author`, `team`, and `tags` become filterable in search like any
other node property. The mapped identity/metadata fields keep their dedicated
homes and are not duplicated under the prefix.

The prefix is load-bearing, not cosmetic. Ingestion writes reserved properties
(`canonical_id`, `body`, `memory_type`, `source_file`, …), and a raw passthrough
of a frontmatter key named, say, `canonical_id` would overwrite the computed
identity. Namespacing every author-supplied key under `frontmatter.` closes that
hole structurally instead of relying on a blocklist that future reserved keys
would defeat.

### Frontmatter value types

Values keep their natural YAML type end-to-end, so numeric and date fields compare
relationally instead of lexicographically:

| YAML | Stored property type |
|------|----------------------|
| string | `String` |
| integer | `Int64` |
| float | `Float64` |
| boolean | `Bool` |
| null | `Null` |
| sequence | `List` (elements typed recursively) |
| mapping | `Map` (values typed recursively, keys coerced to strings) |

YAML's implicit typing has well-known footguns: `NO` and `off` become booleans,
`01234` loses its leading zero, and `1.10` becomes `1.1`. Quote the value to force
a string (`version: "1.10"`). A non-finite float (`Infinity`, `NaN`) degrades to
its source string rather than failing. A property whose type differs between
documents (a scalar in one file, a list in another) is stored with heterogeneous
types across nodes, so type-assuming filters should account for that.

Local and remote ingest persist identical types: the remote `memory/add-batch`
path performs the full type conversion, not just the string case, so a document
ingested either way lands the same typed properties.

## Upsert semantics

Both ingestion paths use upsert rather than insert, and — critically — both
modes run the *same* upsert. Local ingest and the `memory/add-batch` HTTP
handler call one shared in-process service, so secret scanning, the
read-compare-update step, and `IngestionRun` provenance are byte-for-byte the
same code regardless of mode; the HTTP handler is a thin adapter over that
service. The only mode-dependent step is embedding generation,
which still requires an available provider (local mode often has none). This
is why a local run after a remote run — or vice versa — converges on the same
nodes instead of diverging.

The shared service reads each item's existing node (by canonical ID),
compares against the incoming content, and:

- Skips the content write when content is byte-identical. No content entry is
  recorded, and the embedding is not regenerated. The item still gets its
  `last_ingested_at` touch, which is not recorded, and an audit-only
  `PRODUCED_BY` link to the run node. A changed source coordinate records an
  update. See [Audit](audit.md).
- Updates content + metadata + embedding in a single atomic step when
  content has changed.
- Creates a new node when no existing node matches the canonical ID.

A `dry_run` flag on the batch request runs the read-compare step and
returns the predicted outcome (`Created`, `Updated`, `NoOp`) without
writing.

## Invocation provenance: `IngestionRun`

Remote-mode ingestion attaches an `IngestionRun` node to each batch that
captures the invocation. Every Memory node ingested by that run gets a
`PRODUCED_BY` edge to the run node.

The run metadata that travels on the batch request:

- `run_uuid` — UUID minted once by the CLI per invocation.
- `source_repo_revision` — for `ingest-commits`, the source repo's HEAD SHA
  resolved via `git rev-parse HEAD` before the run starts. (`ingest-commits`
  aborts if HEAD doesn't resolve; `ingest-docs` treats the field as
  best-effort.)
- `argv` — whitelisted flags from the invocation. `ingest-commits` records
  `--catch-up`, `--instance`, `--branch`, and `--target-tier`. `ingest-docs`
  records `--directory`, `--catch-up`, `--instance`, `--source-system`,
  `--repo-name`, `--branch`, `--target-tier`, and `--infer`. Other flags are
  excluded by design so credentials and ad-hoc paths don't leak into
  provenance.

Operator identity is not in this struct: the server reads it from
`AuthenticatedUser` (remote mode) or from the local OS user/hostname (local
mode), so the client cannot misattribute a run.

The point of the provenance link is operational: when something goes wrong
(a bad ingestion run pollutes the layer), the run node names every Memory
that the run touched, so the standard memory tooling can locate and revert
just those nodes.

## Source coordinates

A chunk's ID does not always say where its page came from. A page-ID chunk's ID
names its source system and its page ID, and neither names the repo. So every
chunk of a named source also carries its coordinates, as three server-written
keys:

- `_coord_source` is the source. For a doc chunk it is the first segment of the
  repo or corpus ID, such as `@repo/github.com/org/web` or `@corpus/wiki`. For a
  connector chunk it is `{source_system}:{source_collection}`.
- `_coord_path` is the chunk's path within the source. For a doc chunk it is
  relative to the git toplevel (repo) or the corpus root. For a connector chunk
  it is the page ID.
- `_coord_base_url` is a connector's base URL, with the scheme and host in
  lowercase and no trailing slash. A doc chunk has none.

A commit node carries `_coord_source` only. It holds `@repo/{repository}`, the
same value the doc chunks of that repo hold, so one key names a repo's docs and
its commits. A commit has no path in a source and no base URL, so it carries
neither of the other two keys. Presence and deletion detection stay with doc
chunks. They group chunks by page key, and a commit ID forms no page, so a commit
never enters that scan.

The client names the coordinates of a doc chunk. Nobody names a commit's. The
layer stack derives it on every write that creates or replaces a commit node. It
needs a full SHA in `commit_sha`, which holds no `:`. It then rebuilds the ID from
the node's own `repository` and `commit_sha` with the one commit-ID mint. The
write is refused unless the result equals the node's ID, and the refusal names
both values. Otherwise a caller could label one repo's commit as another's. The
check ties the key to the ID without parsing it. A commit with no full SHA, no
`repository`, an unusable `repository`, or one that starts with `@repo/` or
`@corpus/` is stored without the key, and the write succeeds.

A copy of a commit never carries the key unchecked. Sync, `memory import`,
promote and the other cross-layer copies derive the key again from the copy's own
properties. They drop a carried value that does not derive, and the copy report
counts each key it dropped or replaced. A copy of a stamped origin therefore gets
the value its origin holds, and a copy of an unstamped origin gets one on arrival.

Commits stored before the key existed gain it from a backfill. It runs once per
layer when a database opens, before the server binds any listener, gated by a
marker on the layer. `elastane db backfill-commit-sources` runs it on demand. It
sets a missing key, corrects a wrong one, and removes a key that the commit does
not derive. A synced copy gets the same key as a native commit. Its timeline
entry is audit-only, so the change feed never serves it and a two-way sync does
not echo the stamp back. See
[`db backfill-commit-sources`](../reference.md#elastane-db-backfill-commit-sources).

The CLI sends the coordinates on each batch item, outside `metadata`. The server
checks them against the item's ID and writes them. A caller cannot set them as
metadata, and a single `memory add` refuses them.

The coordinates stay out of the unchanged-content diff. A chunk whose content is
the same keeps its node, and the send refreshes its coordinates in place as it
refreshes `last_ingested_at`. A re-send therefore never re-embeds. A moved
page-ID file keeps its ID and takes its new path.

A corpus has a fixed root only when the ingested directory's own
`.elastane.toml` sets `source_system`, and no `.elastane.toml` above it sets one
too. The lookup above reads only `source_system`, and it never chooses the
instance or the selectors. A corpus named only with `--source-system`, named by
two files, or with an unreadable file above it carries no coordinates, and the
run says so. A legacy-form source (a repo with no
identity and no `--repo-name`, or a directory with no corpus name) carries none
either.

The coordinate format has a version. A skip entry and a connector's sync state
record the version they were written under. One written before coordinates
existed, or under an older version, counts as changed. The next run sends those
pages once, so they gain the coordinates. A server that does not write
coordinates says so in its route answer, and the CLI then sends none and reads
no missing version as a change.

## Catch-up state

`--catch-up` mode remembers what the target layer already holds. The records
belong to the layer's registration, in the database's registry:

- `ingest-commits` records the commit tips it has ingested for each repo.
  A walk covers `HEAD` minus every recorded tip the clone has. A commit that
  a secret scan rejected stays on its tip's known-missing list and is sent
  again on every later run.
- `ingest-docs` records the content hash of each file whose chunks all
  landed, so the next catch-up walk skips unchanged files. It also records the
  coordinate version the file's chunks were sent with (see
  [Source coordinates](#source-coordinates)). A file with no version, or an
  older one, counts as changed and is sent again once.

Local runs read and write the local registry. Remote runs ask the server,
which writes the records after the batch lands. Deleting the layer deletes
its records. A feature-branch run and a default-branch run target different
layers, so neither moves the other's state.

A server that predates routing holds no such records. Against one, the CLI
keeps per-source cursor files under:

```
$XDG_CACHE_HOME/elastane/state/{instance-key}/...
```

`{instance-key}` is a stable hash of the canonical instance URL, so two
instances keep separate cursors. In every mode the server's deterministic-ID
upsert dedup stays the correctness guarantee. The records only avoid
re-sending, and re-embedding, unchanged items on every run.

## Source listings

A run that lists its whole source records what it saw. The listing is the one
signal that tells a deleted page from an unchanged one, since a catch-up run
sends only what changed.

Three kinds of run record one: `ingest-docs` over a repo or a corpus with a
fixed root, and `ingest-wiki` for MediaWiki and Confluence (every run of
either, in both modes), and `ingest-wiki --from-json` when the payload declares
`listing_complete`. Each follows the same steps:

1. The pre-flight answer says whether the target takes listings. A run against
   a server that does not ingests as before, records no listing, and warns once
   that deletion detection is off for that server.
2. Before the run walks its source, it stamps a pending-run record keyed by
   its run UUID. The target uses its own clock and records the principal. A
   dry run stamps nothing. A pending record that is still there after seven
   days is dropped, so a run that died part-way leaves nothing.
3. After its last batch, or with no batch at all, the run sends the listing in
   pages. Entries have set semantics, so a page sent again replaces itself. The
   last page carries the completion marker, and the target stamps the run
   complete then. Another principal's pages are refused, and so is a source in
   the legacy form.

A run that changed nothing still sends its listing, since a deletion usually
changes nothing the run would write. It writes no item, so it creates no run
node.

What a listing holds:

- **The source.** `@repo/{identity}` or `@corpus/{name}` for documents, and
  `{source_system}:{source_collection}` for a connector. A source in the legacy
  form (a directory basename) names no source, so it records no listing. The
  run's summary says to pass `--repo-name` or to name the corpus in
  `.elastane.toml`.
- **The scope.** The source-relative directory the run walked, such as `docs`,
  with no trailing slash. It is empty for the source's root, and for a
  connector.
- **The entries.** The source-relative path of each file, or the page ID of each
  connector page. A file that was listed but not written still counts as
  present: a secret-rejected file, a file the run could not read, and a
  connector page whose body could no longer be fetched. A run reports the files
  it could not read.
- **For git, the commit and the tracked flag.** The listing records the commit
  `HEAD` named, and each entry records whether git tracked the file at that
  commit. A file that git does not track is listed as present.

A walk that hit an error records no listing, since it may have missed files. A
walk that finds no markdown files records none either: an empty or missing
directory is more often a wrong path than a deletion. A connector listing whose
end is ambiguous fails the run. MediaWiki ends a listing only when the response
has no `continue` and does have `batchcomplete`. Confluence ends one only when
the response has no `_links.next`, and a `next` link without a cursor is an error.

The listing belongs to the layer's registration, with the catch-up state. It is
never a graph node, sync never copies it, and deleting the layer deletes it.

### Listing history

A source keeps several listings, not the latest one alone. A listing either
*protects* the pages it lists, or is kept only as *history*. A page that any
protecting listing covering its path lists as present is never a candidate for
deletion detection.

For a git repo, a listing belongs to a **lineage**: the normalized URL of the
remote that `HEAD`'s branch tracks (`origin` when it tracks none), and the
branch. The branch comes from `HEAD` or from `--branch`.

- A shallow clone records no listing, and nor does a detached `HEAD` without
  `--branch`. The run warns and names `git fetch --unshallow` or `--branch`. So
  does a checkout with no commit.
- A new listing releases an entry of its own lineage only when its commit
  descends from that entry's commit. A listing that does not descend becomes a
  second entry. Run order never decides. A run at the entry's own commit takes
  over only when it lists every file the entry listed. A second checkout of one
  commit with a file deleted and not committed is not a successor, so the clean
  checkout's entry keeps protecting the page.
- A listing on the default branch (`[ingest].default_branch` in
  `.elastane.toml`) also releases an entry of another branch of the same remote
  that it descends from. That is a merge. A branch-off never releases the
  default branch's entry, and nothing but a descendant of that lineage releases
  it.
- A newer listing overrides an older entry under its own scope. A `docs` listing
  that descends from a toplevel entry overrides it under `docs` only. A toplevel
  listing that descends from a `docs` entry releases it.
- A scope keeps at most 16 protecting entries. A listing past that is still
  recorded, and deletion detection flags nothing in the scope until
  `db gc listings drop` removes one. Nothing evicts a protecting entry.
- A released listing stays as history, up to eight per scope for git, so later
  runs can see which files an earlier commit tracked.

At run start the target returns the retained listings that bear on the run. The
client tests each one with `git merge-base --is-ancestor` and sends the ones that
are equal to or ancestors of `HEAD`. A commit the checkout lacks counts as not an
ancestor.

A listing judges a path **absent** only when the path is missing from the
listing, and an ancestor listing recorded it as tracked by git. So the path
existed in the run's own history and is gone. A file that only another branch
has was never in an ancestor, so it is never judged. That covers diverged
worktrees on one database, unpushed commits on an old base, and a rerun of an old
commit. An untracked file is never judged either. A file that git tracks but a
sparse checkout (or a skip-worktree bit) keeps out of the working tree is listed
as present. A checkout with an empty index, as after `git clone --no-checkout`,
records no listing.

Judgments are kept per scope and path, apart from the listings, with the start
time of the run that made them. A later listing that lists the path clears the
record.

When a scope's directory leaves `HEAD`'s tree, as when `docs` is renamed to
`documentation`, the run closes it out. A scope that has an entry for the
lineage, whose entry is an ancestor, gets an empty listing at `HEAD`, and the
same rule judges its paths.

A corpus or a connector source has one timeline per scope. The latest listing is
the protecting entry, and it judges the paths the listing before it had and it
lacks. A newer nested scope overrides an older entry under its scope.

On the first run of a git source in a layer, the run checks whether its history
was ingested before under another source. When `HEAD` descends from the last
listed commit of another source, the run prints a note. The note says nothing
was retired, that source's pages stay live, and that if it was renamed they
can be retired with `elastane retire source`. A fork prints the same note,
since it shares its upstream's history. The run retires nothing.

An operator removes ingested content with `elastane retire`. The memory tools
refuse every `ingest:` ID, so `memory delete` no longer does it. `retire page`
removes every live section of one page. `retire ids` removes single nodes, such
as an `ingest:commit:` node. `retire source` removes every chunk and every commit
of one source in a layer, found by the `_coord_source` each carries. See
[`retire`](../reference.md#elastane-retire) for the caps and the undo.

## Stale and deleted source pages

A wiki sync must cope with pages that are edited, moved, and deleted. Edits and
moves are handled by identity and upsert above. Deletion is deliberately *not*
handled automatically during ingestion — it is an operator-controlled prune.

Catch-up ingestion never auto-retires a node. In catch-up mode only changed
files are re-sent, so a page that is simply absent from a run is
indistinguishable from one that is unchanged and therefore not re-sent. Acting
on that absence would silently retire live pages, so catch-up has no
"this page was deleted" signal at all. A [source listing](#source-listings)
records what a complete run saw. Recording one retires nothing. A page that
left its source is flagged by the [presence check](#deletion-detection) of
`db gc scan`.

A section dropped from a page that is still there surfaces through a
**full-sweep orphan scan**, which is sound
precisely because a full sweep touches every live page in one run. The scan
groups nodes by their canonical-ID namespace (the two keying fields) and
applies a per-namespace high-water mark on `last_ingested_at`: a node is an
orphan candidate when its `last_ingested_at` falls below the namespace maximum
beyond a tolerance (zero by default). A page that survived the latest full
sweep clusters at the top of its namespace; one that was deleted from source
is left behind and falls below the mark.

Pruning the candidates is a loud, gated, destructive step:

- It is capped at a fraction of the layer's live nodes (10% by default);
  exceeding the cap requires `--force`.
- Each retirement is recorded on the timeline with the reserved actor
  `system:gc:orphan-scan` and emits a `SUPERSEDES` lineage edge. The entry is
  audit-only, so the sync feed never serves it, and it carries an `operator`
  field naming whoever ran the pass. A scan commits in chunks of 500. See
  [Audit](audit.md#audit-only-writers).
- Until pruned, an orphaned node remains live and searchable; its staleness is
  observable through its metadata rather than by disappearing.

Operators drive this with `elastane db gc <name> scan` (scoped with `--layer`
or `--all-layers`, previewed with `--dry-run`, forced past the cap with
`--force`); `elastane db gc <name> revive` clears an orphan soft-mark.

Two further passes link a retired page to its replacement with a `SUPERSEDES`
edge. `db gc lineage` matches within a namespace. `db gc lineage-embedding`
matches across namespaces by embedding similarity, which covers a moved file.
Both open the database directly. The embedding pass needs the database's
embedding config, and the admin endpoint for it writes its edges under the
server's database lock.

### Deletion detection

The high-water mark cannot see a whole page that left its source, because the
page is alone in its namespace. The same scan therefore runs a **presence
check** over the [source listings](#source-listings) the layer holds. A page is
flagged only when all of these hold:

- A listing judged its path absent and left an absence record.
- No protecting listing that covers its path lists it. Presence on any lineage
  or nested scope wins, and at least one protecting listing must cover the path.
- Every live chunk of the page was inserted before the start of the run that
  made the latest absence record. A page written while that listing was being
  taken is spared.
- No full protecting set covers its path.

The check works on whole pages. It groups chunks by page key, and a page whose
chunks disagree about their source, or that has a chunk with no source
coordinates, is left alone. It skips chunks that sync copied in, and reads no
listing state but its own layer's.

The check has its own cap, per source and counted in pages: the larger of 3 and
10% of the source's live pages. The layer cap above gates only the high-water
mark. A source past its cap is refused, and `--force-source` names it. A
refusal never stops the run: the scan goes on to the next source and layer, and
a real run exits non-zero at the end. A dry run prints the refusals it would
make and exits zero. Every limit and every ambiguity ends in a page left live,
and none in a live page flagged.

Absence records stay when GC marks a page. A revived page is flagged again by
the next scan until a listing lists it again.

The scan reads `ingest:doc:` nodes only. A page that an agent wrote
(`wiki:page:`) is never an orphan, because the page tools retire what a new
version drops in the same call. Enrichment skips those sections as well, so no
fact is extracted from an agent-written page. `revive` refuses a `wiki:page:` ID:
reviving one section builds a version of the page that never existed, so a page
is restored as a whole with the `page_restore` tool.

#### Using deletion detection

- **Name the source.** Detection needs a named source. For a git checkout that
  is the `origin` remote or `--repo-name`. For a directory outside git it is a
  corpus name, set as `source_system` in the directory's own `.elastane.toml`.
  A corpus named only by `--source-system`, or by two `.elastane.toml` files,
  has no fixed root and records no listing. A source in the legacy form (the
  directory basename) records no listing, and its run summary says so.
- **Keep the checkout deep.** A shallow clone records no listing. `git fetch
  --unshallow` fixes that, or a full-depth CI checkout (`fetch-depth: 0`). A
  detached `HEAD` records none without `--branch`. A checkout with no commit,
  or with an empty index as after `git clone --no-checkout`, records none.
  A sparse checkout is fine: the files git tracks but the checkout leaves out
  count as present.
- **Release old branches.** A listing from another branch keeps protecting
  the pages it lists. Set `default_branch` in `.elastane.toml` so that a
  default-branch run releases the branches it merged. A run reads only the one
  `.elastane.toml` nearest the ingested directory, so a nested file must repeat
  it. For an abandoned or force-pushed branch, run `db gc listings list` to
  find the listing's run ID, then `db gc listings drop` with it. A full
  protecting set stops all flagging in its scope until one is dropped.
- **Dry run first.** `db gc scan --dry-run` lists the pages a real run would
  flag and the sources it would refuse. It exits zero even when it would
  refuse. A source whose flagged pages exceed its cap is refused as a whole.
  After reading the dry run, `--force-source` lifts the refusal for that
  source. Bare `--force` does not.
- **Undo with revive.** `db gc revive` clears a flag. The next scan flags the
  page again while the source's listings still omit it.
- **Connector sources.** A Confluence page that the token can no longer see is
  absent from the listing, and so it is flagged. The connector cannot tell lost
  access from a deletion, and a restricted page that stayed searchable would
  leak. When access returns, the next run lists the page again and fetches it
  back. A page that is listed but cannot be fetched still counts as present.
- **Remote operators.** `POST /admin/gc/scan` runs the check only when the
  request sets `presence: true`. A client that does not set it flags the
  high-water candidates only. `force_sources` without `presence: true` returns
  400. See [`db gc scan`](../reference.md#elastane-db-gc-scan) for the request
  and response fields.

A renamed source is not retired. If a repo gets a new `origin` or `--repo-name`,
or a corpus gets a new name, the first run under the new name keys every page
afresh. The old source's pages stay live until the operator retires them. A git
run prints a note when its history was ingested before under another identity.
A fork prints it too. A renamed corpus prints nothing. Retire the old source
with `elastane retire source --layer ID SOURCE`, on the database's host. It
previews first, and `db gc revive` undoes it. A chunk written before source
coordinates existed carries none, so a source retire skips it and reports the
count.

A source retire also retires the repo's commit nodes (`ingest:commit:`). It
applies the derivation rule to each commit again, so a commit matches only when
its stored key equals the source its own `repository` and `commit_sha` derive. A
forged or stale key never matches. The report counts commits whose key disagrees
and commits that have no key yet, and names `elastane db backfill-commit-sources`
for both. It counts commits that derive no source apart from chunks with no
coordinates, and names `retire ids` for them. A commit ingested under an older
repo-identity normalization retires under its old source, since its ID and
`repository` came from that identity. The same holds for a renamed origin: the
old source's commits retire with the old source's pages. A synced commit copy
follows the same rule as a native commit.

## Hooks and cron

`elastane install-hook` writes two git hooks into the target repo's git
directory: `post-commit` and `post-merge`. Each invokes
`elastane ingest-commits --catch-up` in the background. `git merge` runs
`post-merge` and not `post-commit`, so both are needed. `git pull --rebase`
runs neither. The hooks do not run `ingest-docs`. `elastane install-cron`
schedules a periodic catch-up run via the user's crontab.

Each hook run resolves its target layer from the checked-out branch, like any
other run. See [workflows/branches-and-worktrees.md](../workflows/branches-and-worktrees.md#hooks).

Both wrappers respect the same instance resolution rules as a manual run,
so a project's `.elastane.toml` `[defaults] instance` is honored
automatically. For server deployments, set `ELASTANE_API_KEY` (or use
`elastane credential store`) before installing the hook so the unattended
run can authenticate.
