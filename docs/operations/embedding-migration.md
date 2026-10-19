# Migrating to a new embedding model

This runbook walks an operator through switching the embedding model on a
database that already holds vectors. Switching models without re-embedding
silently corrupts similarity search — vectors from different models live in
different spaces and don't compare meaningfully — so the database enforces an
embedding-model lock that this runbook walks past intentionally.

The supported sequence, in the steps below, is:

1. Capture the baseline.
2. `db embedding --force` — replace the configuration entry under the lock.
3. `db reembed` — rewrite stored vectors under the new model.
4. Start the server.
5. Verify.

`db reembed` is resumable: each node update is atomic, and re-running the
command picks up only the nodes that haven't been migrated yet. It also picks
up nodes that carry no `embedding_config_id` stamp. No backfill step is needed.

**Do not run `db migrate-metadata` after a configuration change.** It stamps
every unstamped node with the current configuration id. It does not check which
model produced the stored vector. Old-model vectors would be labeled current,
and `db reembed` would skip them for good. See
[One-time upgrade backfill](#one-time-upgrade-backfill) for its only use.

## When to use this runbook

Use it when **all** of the following apply:

- The database has at least one Memory node.
- You want to change the embedding `provider`, `model`, or `dimensions` (any
  of the three triggers the lock).
- You want to keep existing memories. Nodes written through `memory add` have
  no source to re-ingest from, so deleting the database loses them.

## Prerequisites

- A recent backup of the database directory
  (`~/.local/share/elastane/dbs/<slug>/`). The migration is in-place; the
  backup is your only rollback.
- The new build of the `elastane` binary on the same machine that holds the
  database. The `db embedding` and `db reembed` commands are both
  local-only — see [the CLI reference](../reference.md) for the full
  access-pattern table.
- Provider credentials for the new model. Without working credentials,
  `db reembed` will fail mid-run. The key providers (`openai`, `openrouter`,
  `mistral`, `voyage`) read the key from the environment under the variable
  name you'll pass as `--api-key-env`. For the `bedrock` provider, make AWS
  credentials available through the default credential chain. That means the
  environment, a profile, or an instance role. Bedrock ignores
  `--api-key-env`. For the `ollama` provider, run the local Ollama server with
  the model pulled instead.
- No server running on the database. Stop it before step 2.

## Step 1 — Capture the baseline

Before changing anything, record the current configuration and per-layer
counts so the verification step has something to compare against.

```sh
elastane memory config --output json > /tmp/elastane-config-before.json
elastane memory stats  --output json > /tmp/elastane-stats-before.json
```

The fields that matter are the embedding `provider` / `model` / `dimensions`
on the config side, and the `per_layer[].count` totals on the stats side.

## Step 2 — Replace the embedding configuration

`db embedding` rejects a provider, model, or dimensions change once the
database holds vectors. Pass `--force` to override the lock; the binary
records the new configuration but does **not** rewrite any existing vectors.

```sh
elastane db embedding <slug> \
    --provider <new-provider> \
    --model <new-model> \
    --dimensions <new-dimensions> \
    --api-key-env <ENV_VAR_NAME> \
    --force
```

After this command, the database is in a transient inconsistent state:
existing nodes still hold vectors from the old model, but new writes will
embed under the new one. Continue immediately to step 3.

The command prints a migration notice on stderr. It prints one when nodes are
pending re-embedding. It also prints one when the local model digest changed,
including a first recorded digest. A backlog from an earlier change prints too.
That notice says the nodes are still pending.

The notice names the stale server cache. That cache is the embedding provider
and configuration id. A server builds them once, when it starts. The notice
lists how many nodes have no stamp. It lists how many carry a different stamp.
It then prints follow-up steps, which map to runbook Steps 3 and 4:

- `elastane db reembed --all-layers --dry-run <slug>` previews the migration.
  This is the dry-run in Step 3.
- `elastane db reembed --all-layers <slug>` migrates the nodes. This is Step 3.
  Export the provider credentials under the configured `--api-key-env` first.
  For Bedrock, make AWS credentials available through the default credential
  chain first. For Ollama, run the local server with the model first.
- Start the server after reembed completes. This is Step 4.

When the slug starts with `-`, the notice puts `--` before it. With `--json`,
the output carries a `migration_notice` object. It also carries
`previous_config` when the configuration changed.

### Ollama digest changes

For the `ollama` provider, the model artifact digest is part of the
configuration identity. A changed digest mints a new configuration id. A
re-pulled model changes it. So does the first digest recorded over a
configuration that had none. Re-run `db embedding` to record the new digest.
Then run `db reembed` to migrate the affected nodes.

`db reembed` verifies the artifact digest against the Ollama server before it
embeds anything. It does this on `--dry-run` too. It fails on a mismatch.

## Step 3 — Reembed

Reembed every layer in sequence. Preview first:

```sh
elastane db reembed <slug> --all-layers --dry-run
```

Then apply:

```sh
elastane db reembed <slug> --all-layers
```

Or one layer at a time (useful when layers are large or when you want to
verify between batches):

```sh
elastane db reembed <slug> --layer <layer-id>
```

Useful flags:

- `--dry-run` reports `nodes_pending`, `nodes_skipped` and `retired_cleared`
  per layer without writing.
- `--rebuild-index` forces one more rebuild of the HNSW index after the
  migration. Indexes are not stored on disk. Every `serve` start builds its
  own. So this flag only affects the reembed process itself.
- `--force` overrides sync-source ordering warnings on layers populated by
  the sync pipeline.

Retired nodes are not reembedded. A retired node that still holds a vector
from the old configuration has that vector and its stamp removed. The report
counts these as `retired_cleared`. If the node is later un-retired, it counts
as pending and the next reembed embeds it.

This matters on a dimension change. The vector index spans every Memory node,
retired ones included. One old-width vector stops the index from building.
After a real run, reembed builds each layer's index at the new width. It
fails with an error naming the layer when a stored vector has another width.
For example, a layer left out of a `--layer` run keeps its old vectors.

If the run fails partway through (e.g. provider rate limit, network blip),
re-run the same command. Atomic per-node updates mean already-migrated nodes
are skipped on the second pass.

## Step 4 — Start the server

Start the server only after reembed completes. A server builds its embedding
provider and configuration id once, when it starts. Starting it earlier
loads a configuration that does not match the stored vectors.

After a dimension change, the server refuses to start while any layer's
stored vectors have mixed widths. The error names the layer. Run
`db reembed --all-layers` and start the server again.

## Step 5 — Verify

Capture a fresh configuration and counts:

```sh
elastane memory config --output json > /tmp/elastane-config-after.json
elastane memory stats  --output json > /tmp/elastane-stats-after.json
```

Expected:

- The config reports the new provider/model/dimensions.
- Per-layer counts match the baseline. Reembedding doesn't add or remove
  Memory nodes — only their vectors and `embedding_config_id` change.
- A targeted search returns results. The cheapest end-to-end check is to
  search for content you know exists:

  ```sh
  elastane memory search "<a phrase from a known memory>" --k 5
  ```

  If the search returns zero results or wildly off-topic ones, the new
  vectors don't match the configured model. Re-run step 3 to rule out
  unmigrated nodes.

## Recovery

- **Interrupted step 3.** Re-run the same command. It is resumable by
  design.
- **`db embedding --force` applied but reembed not yet run.** Newly
  ingested memories are embedded under the new model; old memories are
  not. Searches that hit a layer holding both will return inconsistent
  scores. Run step 3 to recover.
- **Total rollback.** Restore the database directory from the backup taken
  in the prerequisites. There is no in-place rollback for a partially-
  reembedded database.

## No downgrade path

The registry entry change has no downgrade path. A digest makes two
configuration entries share one provider, model, and dimensions tuple. An
older elastane build resolves an arbitrary one of those entries. It then
stamps and reembeds against the wrong configuration id.

Once a database has recorded digest-variant entries, do not open it with an
older build. Restoring a newer backup into an older build has the same effect.
The registry has no schema version marker, so the older build gives no
warning.

## One-time upgrade backfill

`db migrate-metadata` is not part of a model switch. It exists for one case.
A database from before per-node provenance stamps existed holds nodes with
no `embedding_config_id`. Run it once after upgrading such a database, while
the stored vectors still match the configured model. Dry-run first:

```sh
elastane db migrate-metadata <slug> --dry-run
```

Then apply:

```sh
elastane db migrate-metadata <slug>
```

It stamps unstamped nodes with the current configuration id. It does not check
provenance. After a configuration change, the stored vectors no longer match
that id. Stamping them would label old-model vectors as current, and
`db reembed` would skip them for good. Use `db reembed` instead. It already
selects unstamped nodes.
