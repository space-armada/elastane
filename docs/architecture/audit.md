# Audit: what the timeline records

Every write to a layer's data reaches the timeline. A few writes are exempt, and the exemptions are named. This page
says what is recorded, what is not, and why.

The timeline is one database per Elastane database directory, stored as `_timeline.grafeo`. A database that predates
the single-file format keeps its `_timeline.db` directory. The file is created by the first write that needs it. Backup,
startup recovery, startup certification and the read handlers open it only when it exists. They never create it.

## One timeline per database

The database manager owns one timeline instance. Every layer stack it builds shares that instance, so one counter
mints every entry ID. IDs become visible in the order they are minted.

A failed log sync on the timeline fences it. A fenced timeline stops writes to every layer, since all layers share it.
See [storage faults and restart](../reference.md#elastane-serve).

## Fed and audit-only entries

An entry is either fed or audit-only.

A fed entry is part of the change feed. Incremental sync reads the feed through `/sync/timeline-after` and applies
each fed entry to its target. Most entries are fed.

An audit-only entry is history that sync never serves. It is stored under its own label, beside the fed label, with
the same fields. The feed's range query, the fork check and the full-sync head match the fed label only. An
audit-only entry therefore cannot echo back over a two-way sync rule.

Every history read covers both kinds. `memory history`, the per-entity query and the per-actor query return fed and
audit-only entries together. In JSON output an audit-only entry carries `"audit_only": true`.

The two kinds also have separate labels in a layer's pending outbox, described under
[Failed copies](#failed-copies-and-pending-entries).

## How an entry is written

A writer opens one write transaction on a layer. Its entries are staged in that layer's outbox inside the same
transaction. The data and its entries commit together or roll back together. After the commit, the writer copies the
staged entries to the timeline and removes them from the outbox.

A transaction covers one layer. A writer whose items name several layers groups them by layer and commits each
layer's group in turn. Writes across layers are not atomic as a whole.

A stack that records entries refuses a data write made outside a transaction. The error names the transaction and the
unaudited constructor. A write to a layer other than the transaction's layer is refused too.

Each transaction takes one write time. Entries in a transaction carry it as their timestamp.

## Bulk passes

A bulk pass commits in chunks of 500 items, one transaction per layer per chunk. Each chunk takes its own write time.
A chunk that fails rolls back. Earlier chunks stay committed. When any did, the error says how many items they
covered, and that the items stay committed. This holds for every bulk writer, since one loop runs them all.

A server request that stopped this way answers 500, whatever the cause's own status would be, because some items
landed. A cause that is an unavailable log answers 503, so a client still retries after the restart that clears it.
A bulk failure with nothing committed answers with the cause's own status.

These passes are chunked:

- garbage collection: scan, revive, both lineage passes and lineage revert
- operator retire and `memory delete-all`
- form migration, commit ingest and add-batch
- crossref, `db enrich-docs`, `db dedup` and `db fact-dedup`
- a sync run to a local target, imports and removal pass alike

Enrich-docs commits one transaction per document chunk instead, after that chunk's extraction call returns. No call to
the extraction provider runs inside a transaction.

A sync run to a remote target sends one node per request. Each request is one transaction.

## Failed copies and pending entries

A copy can fail after the data has committed. The reply then says the write is durable and its audit entries remain
pending. The status is 500. The entries wait in the layer's outbox. They are copied at the next server start or the
next write to that layer. A failed timeline sync fences the database, and then only a restart copies them.

Before a write begins, it copies its layer's pending entries first. When that copy fails, the write is refused, nothing
is written, and the message says earlier entries are pending. So no two transactions leave pending fed and audit-only
entries together.

One transaction can hold both kinds. An ingest batch files an audit-only `PRODUCED_BY` link beside a fed entry for the
same item. The link's node properties equal the fed entry's. A copier that reads the fed label alone then finds
nothing late.

A source coordinate on a copy that carries sync source stamps is audit-only too. When the transaction has already
filed a fed entry for that copy, the coordinate write is fed as well. Otherwise the fed entry would be out of date for
that copier.

Audit-only entries wait under their own outbox label, so an older build's copier never sees them.

The server's stats reply reports each layer's pending count as `pending_page_audit`. Pending outbox rows, the layer's
sentinel node and the write-time high-water mark are not memory nodes. Node counts and the caps built on them leave
them out.

## Audit-only writers

These writers record audit-only entries.

Garbage collection records under fixed actors: `system:gc:orphan-scan`, `system:gc:revive`, `system:gc:lineage`,
`system:gc:lineage-embedding` and `system:gc:lineage-revert`. Each entry also carries an `operator` field with the
identity of whoever ran the pass and how it was established. The source is `authenticated` for a verified token
identity, or `local_os` for the OS user that `$ELASTANE_USER` or `$USER` names. A server that runs without tokens, such
as the one a `local://` instance starts, records `local_os` and verifies nothing. Wherever this page says "the caller",
it means this identity. The actor stays fixed so a join on the
actor matches exactly. A forced scan commits in chunks. GC entries are audit-only because an incremental sync would
otherwise apply each soft-mark as an uncapped removal on every target. Targets learn of a GC retirement through full
sync's capped removal pass.

Operator retire is not GC. It records fed entries under `retire:` and the caller's identity. See
[`elastane retire`](../reference.md#elastane-retire).

Sync writes on a target record under `sync:` and the rule name. A request that names no rule records under `sync:` and
the caller's identity. This covers node imports, insert-edge, edge completion, source stamps and the removal of a
copy that an overwrite replaces. The server also fills the `operator` field with the caller, since the rule
name comes from the client's request. The removal pass of a full sync is the exception. It records fed deletes under
`sync:` and the caller's identity, so a chain of databases passes the deletes on.

Ingest records a `PRODUCED_BY` link from every item to its `IngestionRun` node, and it is audit-only. A re-ingest of
unchanged items adds one such entry per item and feeds nothing.

A source coordinate written on a copy that carries sync source stamps is audit-only too. The same write on a native
node is fed. So is the write on a synced copy when the transaction has already filed a fed entry for that node.

## Fed writers

Every other audited write is fed. That includes memory add, update, delete and import, page writes, document and commit
ingest, operator retire, decree create, revise and clear, certify and revoke, promote and demote, consensus promote,
internalize, materialize and rematerialize, crossref, enrich-docs, the duplicate and relation review commands, and both
dedups. `memory import` records one entry for the root node. It is a create, or an update when the layer already holds
a live copy.

The commit source backfill records under the fixed actor `backfill:commit-source`. Each source key it sets, corrects or
removes on a native commit is a fed update. On a synced copy it is an audit-only update, which the change feed never
serves. It records nothing for a commit that already holds the key it derives. The marker that records a finished pass
is a sentinel write on the layer, and it is exempt like the fingerprint rule marker. See [`db
backfill-commit-sources`](../reference.md#elastane-db-backfill-commit-sources).

An edge write is recorded as an update to its source node. The entry holds the node's properties, not the edge. Sync
then exports the node with its current outgoing edges. This covers `MENTIONS`, `RELATES_TO`, provenance links,
crossref references and the re-anchoring of edges in a merge. A write that changes no edge records nothing.

An unchanged upsert records no content entry. It still files the audit-only `PRODUCED_BY` link described above. When a
source coordinate changes, it also records an update.

## Imported content stays in history

Content that was stored without a secret scan keeps its snapshot in the timeline. `/memory/import` runs no scan, and a
sync import scans only when its flag is set, which defaults to off. A later retire or redaction of the node does not
remove the snapshot from the timeline's history. Fed entries are readable over the change feed by any valid token.

## Exemptions

These writes are not recorded.

- The keys the server recomputes: `last_ingested_at`, `embedding_config_id` and the `secret_scan_*` keys. The ingest
  touch of `last_ingested_at` goes through a method that refuses any other key.
- Vector values. `db reembed`, resolution embeddings and the embedding config stamp write on an unaudited stack.
- Certification fingerprint rewrites and rule markers, and the commit source backfill's marker. Fingerprint conversion
  runs on the raw database handle when a database opens.
- An edge rewrite whose source has no live copy. A merge re-anchors the edges of facts that an operator has already
  retired, and nothing a reader or a sync target sees changes. A reader that bypasses the retired filter, such as a
  provenance trace, sees the rewrite and finds no entry for it.
- Internal state: the registry, source listings, skip records, pending-run records, the outbox, sentinels and indexes.

The registry is not audited. See [what the registry records](access-control.md#audit).

## How an exemption is named

Each unaudited writer builds its stack through a separate named constructor. Review and grep find every such call. A
stack that records entries refuses a write it cannot record, so a forgotten timeline fails loudly.

A write inside an audited transaction that must stay unaudited, or audit-only, goes through a named method that serves
one write kind and refuses others.

## Rollback

An older build never matches the audit-only labels. After a rollback it neither serves nor copies audit-only entries.
They wait for the next upgrade. Its entry-ID counter ignores them, so it can mint an ID that an audit-only entry already
holds. The duplicate shows only in a merged history read.
