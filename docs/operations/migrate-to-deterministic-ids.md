# Migrating to deterministic ingest IDs

This runbook walks an operator through removing legacy UUID-v4 ingest nodes
from a database after upgrading to a build that emits deterministic canonical
IDs (`ingest:doc:…` and `ingest:commit:…`). Run it once per affected
database; nothing here is automatic.

## When to use this runbook

Use it when **all** of the following apply:

- The deployment ran `elastane ingest-docs` or `elastane ingest-commits` with
  a build that minted UUID-v4 canonical IDs.
- The deployment has now been upgraded to a build that emits deterministic
  IDs.
- The database still contains the legacy UUID-v4 nodes. Re-ingestion against
  the new build will not collide with them, so duplicates accumulate
  forever until they are removed.

If the deployment never ran the legacy build, there is nothing to migrate —
the new ingest commands work as-is.

## Prerequisites

- A recent backup of the database directory (`~/.local/share/elastane/dbs/<slug>/`).
  Drop-and-re-ingest is destructive; rollback means restoring this backup.
- The new build of the `elastane` binary on the same machine that holds the
  database (the affected commands use the direct-DB access pattern; remote
  invocation does not help here).
- `jq` available on `PATH` for the JSON pipelines below.
- For commit ingestion, and for document ingestion in a git checkout, the
  `origin` remote on each affected repository must resolve to a stable
  namespace (or operators must be ready to pass `--repo-name`); otherwise
  re-ingested commit and document IDs will not match across machines and
  dedup will not hold.

## Step 1 — Identify the affected layer

A database with no routing rules sends both ingest paths to the principal's
own layer in the **least-authoritative** tier, the identity tier. This
runbook assumes no rules. If the database has rules, run `elastane route list`
and repeat the steps for each tier a rule targets. Print the hierarchy and
locate the identity tier:

```sh
elastane db info <slug>
```

The rightmost tier in the printed hierarchy (e.g., `user` in
`shared > language > project > user`) is the ingest target. List the layers
in that tier:

```sh
elastane db layers <slug> --tier <least-authoritative-tier> --json
```

Capture the `layer_id` value of each layer that holds ingest content. If
the deployment ingests into more than one database (e.g., distinct slugs
for distinct repos), repeat this runbook end-to-end for each.

For the rest of the runbook, `LAYER` refers to one such layer ID.

## Step 2 — Capture the baseline

Snapshot per-layer counts before any deletion. This is the metric the
final verification compares against.

```sh
elastane memory stats --output json > /tmp/elastane-stats-before.json
```

The relevant field is `per_layer[].count` for `LAYER`. Note the value.

## Step 3 — Pre-flight inventory

Page through every node in `LAYER` and partition `canonical_id` values into
two buckets: legacy (bare UUID v4) and new-format (prefixed with
`ingest:doc:` or `ingest:commit:`).

```sh
: > /tmp/legacy-ids.txt
: > /tmp/new-ids.txt
cursor=
cursor_layer=
while :; do
  if [ -n "$cursor" ]; then
    page=$(elastane memory list --layer "$LAYER" --limit 1000 \
      --after "$cursor" --after-layer "$cursor_layer" --output json)
  else
    page=$(elastane memory list --layer "$LAYER" --limit 1000 --output json)
  fi
  echo "$page" | jq -r '.memories[].canonical_id' \
    | awk '/^ingest:(doc|commit):/ { print > "/tmp/new-ids.txt"; next }
                                    { print > "/tmp/legacy-ids.txt" }'
  has_more=$(echo "$page" | jq -r '.has_more')
  [ "$has_more" = "true" ] || break
  cursor=$(echo "$page" | jq -r '.memories[-1].canonical_id')
  cursor_layer=$(echo "$page" | jq -r '.memories[-1].source_layer')
done

wc -l /tmp/legacy-ids.txt /tmp/new-ids.txt
```

The cursor is the pair `(canonical_id, layer)`. A client-chosen ID can repeat
across layers, so the ID alone does not mark a position. Passing `--after`
without `--after-layer` restarts at the first copy of that ID, so the page can
repeat items. That page also runs past `--limit` until it has passed every copy
of the ID, so paging still advances.

Expected:

- `/tmp/legacy-ids.txt` contains the IDs that need to be deleted in step 5.
- `/tmp/new-ids.txt` is empty on a deployment that has not yet run the new
  build against this layer. A non-empty new-ID file means a partial
  migration is already in flight — investigate before continuing, since
  the count comparison in step 7 needs a known starting point.

## Step 4 — Verify authoritative-ingestion contract

Ingestion owns its nodes: external
processes (extraction, annotation, derivation) must attach their data to
**linked** nodes, not directly to ingested ones. Drop-and-re-ingest is
safe only if that contract has been respected. Two complementary checks:

### Code/process audit

Inventory every system that writes to this database (extraction
pipelines, annotation jobs, ad-hoc scripts). For each, confirm it does
**not** write properties or edges to nodes whose `canonical_id` is one of
the IDs in `/tmp/legacy-ids.txt`. If any does, those properties will be
lost when the legacy nodes are deleted.

The remediation is to migrate that data to the linked-node pattern (a
new node referencing the ingested node, carrying the off-contract
properties) **before** continuing this runbook. That migration is
deployment-specific and out of scope here.

### Runtime audit

For each legacy ID, check the timeline for actors other than
`ingest-docs` / `ingest-commits`:

```sh
shuf -n 25 /tmp/legacy-ids.txt | while read id; do
  actors=$(elastane memory history "$id" --output json \
    | jq -r '.entries[].actor' | sort -u | paste -sd, -)
  echo "$id  actors=[$actors]"
done | tee /tmp/actor-audit.txt
```

Inspect `/tmp/actor-audit.txt`. The expected set is
`actors=[ingest-commits]` or `actors=[ingest-docs]`. Any other actor on
any sampled node is evidence that the contract has been violated for at
least one node; either expand the sample, or treat the audit as failed
and address the contract violation before continuing.

The sample size (25) is a starting point; scale it up if the database
holds many distinct upstream pipelines, or run the loop over the full
`/tmp/legacy-ids.txt` for thorough coverage.

## Step 5 — Delete the legacy nodes

Choose one of two strategies depending on whether `LAYER` holds anything
besides ingest content.

### Selective (default)

Use this when the layer also contains memories from `/memory/add`,
internalization, or any other non-ingest source. The deletion is scoped
to exactly the IDs collected in step 3.

Dry-run (counts only):

```sh
wc -l /tmp/legacy-ids.txt
```

Apply:

```sh
xargs -n1 -a /tmp/legacy-ids.txt elastane memory delete --layer "$LAYER"
```

`elastane memory delete` takes the canonical ID as a positional
argument; `xargs -n1` invokes it once per line. Pass `--layer`. Without it,
delete targets your own writable layer and refuses when that layer does not hold
the ID.

The legacy IDs are bare UUIDs, which `memory delete` accepts. It refuses an ID
that starts with `ingest:`, because ingestion owns those nodes. If a line in the
file starts with `ingest:`, it belongs in `/tmp/new-ids.txt`. Retire such a node
with `elastane retire ids --layer "$LAYER" --confirm ID...` instead.

### Wholesale

Use this only when `LAYER` is dedicated to ingest content (the new-ID
file from step 3 plus the legacy file together account for every memory
in the layer). It is faster but destroys every other memory in the layer,
including notes from `/memory/add`. Nodes that a pipeline owns are the
exception: IDs that start with `ingest:`, `wiki:page:` or `page:`. The call
leaves them alone and counts them in its reply. It deletes the legacy nodes and
no new-format node.

Dry-run:

```sh
elastane memory delete-all --layer "$LAYER"
```

(without `--confirm`, the server lists what would be deleted from that layer,
and counts what it would leave alone)

Apply:

```sh
elastane memory delete-all --layer "$LAYER" --confirm
```

## Step 6 — Re-ingest

Run the new binary against the same source(s) that produced the legacy
nodes. For documents:

```sh
elastane ingest-docs --bulk --directory <same-path-as-legacy-run>
```

For commits:

```sh
elastane ingest-commits --bulk --repo <same-repo-as-legacy-run>
```

The first segment of a document canonical ID depends on the source. For
a file in a git checkout it is `@repo/` plus the repo identity, which is
the `origin` remote or `--repo-name`. For a directory outside git that
has a corpus name (`source_system`) it is `@corpus/` plus that name.
Otherwise it is the basename of `--directory`. See
[architecture/ingestion.md](../architecture/ingestion.md#path-form-first-segments).
The `origin` remote of `--repo` (or `--repo-name`) is the namespace
segment of every commit canonical ID. Holding these inputs stable
across the legacy and new-build runs is what allows future re-ingestion
on a different machine to dedup correctly.

## Step 7 — Verify

Capture a fresh per-layer count:

```sh
elastane memory stats --output json > /tmp/elastane-stats-after.json
```

Expected: `per_layer[].count` for `LAYER` equals the line count of
`/tmp/new-ids.txt` from step 3 (zero, on a clean migration) plus the
number of new-format nodes the new ingest run produced. The legacy bucket
is gone; the new bucket holds the full re-ingested set.

Spot-check a single node from `/tmp/legacy-ids.txt` is no longer
present, and that the corresponding new-format ID exists:

```sh
elastane memory get <a-legacy-uuid> --output json   # should fail / not-found
elastane memory get 'ingest:doc:<first-segment>:<path>:<anchor>' --output json
```

Idempotency check (the canonical proof that dedup is working):

```sh
elastane ingest-docs --bulk --directory <same-path>
elastane ingest-commits --bulk --repo <same-repo>
```

The second pass should report every chunk and commit as already
ingested. If it creates new nodes, an input to the IDs is not stable
across the two runs. For a git checkout that is the `origin` remote or
`--repo-name`. For a directory outside git it is the corpus name or the
`--directory` basename. Investigate before declaring the migration
complete.

## Recovery and interrupted runs

- **Step 5 partial completion.** `/tmp/legacy-ids.txt` is the
  authoritative work list. `elastane memory delete --layer "$LAYER"` on a
  missing ID reports "not found" and exits non-zero, which `xargs`
  surfaces; resuming is safe — re-run the same `xargs` invocation, or
  remove already-deleted IDs from the file first.
- **Step 6 partial completion.** Re-running `--bulk` is safe by
  construction: the deterministic ID + collision check makes already-
  ingested chunks no-ops.
- **Total rollback.** Restore the database directory from the backup
  taken in the prerequisites. Drop-and-re-ingest has no in-place
  rollback path beyond that.
