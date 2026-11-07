# Re-ingesting after the section cut change

Ingested Markdown sections now end at the start of the next heading's line. Older builds ended a section at the last
`#` before the next heading's text. That left stray marks on the section before a heading:

- the extra `#` marks of a `##` or deeper heading;
- the front of a title that holds a `#`, such as `C#`;
- the `>` or `-` marker of a heading inside a block quote or list item.

Stored bodies from older builds carry those marks. This note says what a re-ingest does with them. Nothing here is
automatic.

## Who is affected

A section is affected when the next heading is deeper than level 1, its title holds a `#`, or it sits in a block quote or
list item. A section followed by a level-1 heading, or by the end of the file, is not affected.

## What a re-ingest does

Ingest only upserts. It never retires a node or records a lineage edge on its own.

- **A section that does not split.** Its ID does not change, because the ID comes from the heading path. The body
  changes, so the node is updated in place and re-embedded. The ingest report counts it as updated.
- **A section that splits into sub-chunks.** Each sub-chunk ID ends in a `#` plus a hash of the sub-chunk body. The
  sub-chunk that held the stray marks gets a new body, so it gets a new ID. The ingest creates the new node and embeds
  it. The old node is not touched. It stays live and searchable until you retire it. Sub-chunks with unchanged text keep
  their IDs and are not re-embedded.
- **An unchanged section.** Nothing is written and nothing is embedded.

A re-ingest therefore re-embeds the affected sections. The cost is one embedding call per affected section or
sub-chunk.

## Which run picks it up

A catch-up run skips a file whose content hash matches the last run. The file is affected by this change but its
content is not, so a catch-up run leaves its old bodies in place until the file is edited.

Run a bulk pass to rewrite every file now:

```sh
elastane ingest-docs --bulk --directory <same-path-as-before>
```

A bulk run skips nothing. Use the same `--directory`, `--repo-name` and corpus name as the earlier runs. Otherwise the
IDs do not match.

## Retire the old sub-chunk nodes

The old sub-chunk nodes are orphans. A bulk pass touches every live node of the namespace, so the orphan scan sees them
as left behind.

1. Preview the scan: `elastane db gc <name> scan --dry-run`.
2. Run it: `elastane db gc <name> scan`. Use `--layer` or `--all-layers` to scope it. The scan is capped at a fraction
   of the layer. Pass `--force` when the old sub-chunk nodes exceed the cap.
3. Link each retired node to its successor: `elastane db gc <name> lineage`. The link matches the section anchor without
   its `#hash` suffix, so a split section links to its new sub-chunk.

See [architecture/ingestion.md](../architecture/ingestion.md#stale-and-deleted-source-pages) for how the scan picks its
candidates. The same scan also flags whole pages whose files left the source. A dry run lists both kinds. See
[deletion detection](../architecture/ingestion.md#using-deletion-detection).

No migration tool is needed. The ingest path leaves no node that the scan cannot find, and lineage can link them.

To retire one stray sub-chunk without a scan, use `elastane retire ids --layer ID --confirm ID`. `memory delete` refuses
`ingest:` IDs. A retire is undone with `db gc revive`, as a scan's flag is.

## Pages written by an agent

Pages that an agent wrote already used this cut. They are not affected.
