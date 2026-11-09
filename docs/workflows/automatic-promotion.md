# Automatic Promotion

This guide explains automatic consensus materialization — how the engine can
promote an agreed-upon fact into a shared layer without human action. It shows how
to see whether it is on, how to turn it on or off per tier, and how manual
promotion relates.

Read this if several people write into their own layers and you want their
independent agreement to surface as shared knowledge — or if you want to make sure
that never happens automatically.

## The shape

- **Automatic promotion is consensus materialization.** When K layers
  independently assert the same fact, the engine can materialize it into the
  nearest shared ancestor layer. K is the tier's `consensus_threshold`.
- **It is per-tier and off by default.** Nothing is promoted automatically until
  an operator turns it on for a tier. A fresh database promotes nothing on its
  own. Databases created before this control existed also read as off.
- **It is a distinct kind of trust signal.** Consensus discovers emergent
  agreement. A [decree](../architecture/access-control.md#decrees) asserts
  authority directly and wins the moment it is seeded. A
  [certification](reviewed-knowledge.md) marks a fact as reviewed and correct.
  Agreement is not review — K layers can agree on something wrong. See
  [Relation to consensus](../architecture/access-control.md#relation-to-consensus).

## 1. Inspect the current setting

`elastane db info` shows each tier's threshold and whether automatic promotion is
on:

```bash
elastane db info
```

Each tier line reports `consensus_threshold` and `auto_materialize`. For the
control on its own, use the config command. It works against a local database or a
running server:

```bash
elastane db materialize config get
elastane db materialize config get --format json
```

Every tier reads `off` until you change it.

## 2. Turn automatic promotion on or off

Set the control one tier at a time. State the intent explicitly with `--auto on`
or `--auto off`:

```bash
# Let independent agreement promote into the shared tier.
elastane db materialize config set --tier shared --auto on

# Turn it back off.
elastane db materialize config set --tier shared --auto off
```

A few things to know:

- **The setting gates the write's destination tier.** A write into a child layer
  checks that tier's control before the engine looks for consensus.
- **It covers every write path.** Direct writes, ingestion, and sync import all
  honor the same setting. A re-entrancy guard stops a promotion from cascading
  back into itself.
- **It applies immediately.** A running `elastane serve` picks up the change with
  no restart.
- **It is forward-looking.** Flipping the control changes only what future writes
  do. Facts already materialized stay put, with their provenance intact. Turning
  the control off does not un-promote anything.

## 3. Promote a specific fact by hand

Manual materialization stays available regardless of the automatic setting.
Disabling automatic promotion turns off only the on-write behavior. An operator
can still promote one fact deliberately:

```bash
# See whether a fact would reach consensus, and promote it if so.
elastane db materialize status  fact-abc123 --trigger-layer user:alice
elastane db materialize dry-run fact-abc123 --trigger-layer user:alice
elastane db materialize trigger fact-abc123 --trigger-layer user:alice
```

`status` and `dry-run` inspect without writing. `trigger` performs the promotion.
All three work whether or not automatic promotion is on.

When an automatic promotion discards a carried commit source key, the server logs
a warning that names the target layer and the count.

## Document sections are never promoted

Consensus compares one node at a time. A document is a set of sections, so
promoting one section would write a partial page into the parent layer. Consensus
therefore skips every page-owned ID: those starting with `ingest:doc:`,
`wiki:page:` or `page:`. This holds for automatic promotion, sync import and
manual `trigger` alike.

- **Automatic promotion skips them quietly.** The write that fired the trigger
  succeeds. The server logs the skip.
- **Manual commands refuse them.** `status`, `dry-run` and `trigger` return an
  error instead of reporting that quorum was not met. For an `ingest:doc:` ID,
  ingest the source into the target layer directly.
- **Two setups change behavior.** A tier with `consensus_threshold = 1` no longer
  promotes document sections. One batch that writes the same section ID into
  several sibling layers no longer promotes it either.

Sections that an older release already promoted stay in the parent layer. They
do not refresh when their source changes. List them, then remove them by other
means:

```bash
elastane db materialize page-copies --all-layers
elastane db materialize page-copies --layer shared --json
```

The report is read-only and local-only. Re-ingest the source into the target layer
to replace a removed copy. The report does not flag the re-ingested node, because
its `last_ingested_at` is later than the old materialize entry.

## Choosing automatic or manual

- Leave automatic promotion **off** when promotion should be a deliberate act, or
  while you are still tuning thresholds and watching behavior.
- Turn it **on** for a tier when independent agreement across users is a signal
  you trust to surface shared knowledge on its own.
- To mark specific shared facts as independently reviewed — a stronger claim than
  mere agreement — use [certification](reviewed-knowledge.md).
