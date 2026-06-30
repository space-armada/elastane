# Ingesting an external wiki

This runbook walks an operator through ingesting pages from an external
wiki into an Elastane instance with `elastane ingest-wiki`. Two in-tree
connectors are available — `mediawiki` for a MediaWiki instance and
`confluence` for a Confluence Cloud space — and the same command also exposes a
`--from-json` escape hatch for out-of-tree or other-language connectors.

Both connectors share the same bulk / catch-up / dry-run flow (Steps 3–6); they
differ only in how they are configured and authenticated (Steps 1–2) and, for
Confluence, in how source access restrictions are captured (see
[Confluence restrictions and limitations](#confluence-restrictions-and-limitations)).

A connector only *fetches and normalizes* pages. Identity, chunking, secret
scanning, and persistence are inherited from the same ingestion service the
markdown path uses, so everything you know about `ingest-docs` — deterministic
canonical IDs, upsert dedup, local-vs-remote behavior — applies here too. See
[architecture/ingestion.md](../architecture/ingestion.md) for how those pieces
fit together.

## When to use this runbook

Use it when the source material lives in a MediaWiki instance, a Confluence
Cloud space (or any system that can emit the normalized ingest contract) rather
than as markdown files in a local directory. If your content is already markdown
on disk, use `ingest-docs` and
[remote-ingestion-setup.md](remote-ingestion-setup.md) instead.

## Prerequisites

### Common

- An Elastane instance — a `local://` database or an `http(s)://` server. As
  with `ingest-docs`, a `local://` target writes nodes directly without
  embeddings; an `http(s)://` target generates embeddings server-side so
  results are immediately searchable.

### MediaWiki

- A reachable MediaWiki `api.php` endpoint (e.g.
  `https://wiki.example.com/w/api.php`). The connector uses the stable Action
  API, so any modern MediaWiki works, self-hosted or not.
- An `elastane` binary built with the `connector-mediawiki` feature. It is on
  by default; a build that disabled default features needs
  `--features connector-mediawiki` to expose the `mediawiki` subcommand.

### Confluence

- A Confluence Cloud site and the **space key** to ingest (e.g. `ENG`, or
  `~user` for a personal space).
- An Atlassian **API token** (the auth secret) and the **account email** that
  owns it (non-secret identity). Both are required — Confluence always
  authenticates. See [Step 2](#step-2--provide-credentials-private-wikis-only)
  for generating the token and the classic-vs-scoped choice.
- An `elastane` binary built with the `connector-confluence` feature. It is on
  by default; a build that disabled default features needs
  `--features connector-confluence` to expose the `confluence` subcommand.

## Step 1 — Configure the connector

Connector run settings live in a `[connector]` section of `.elastane.toml`.
This is run configuration — where the source is and which instance receives the
result — not secrets:

```toml
[connector]
source_base_url = "https://wiki.example.com/w/api.php"
source_collection = "engineering"
instance = "https://elastane.corp.example.com"
credential_env = "WIKI_TOKEN"
```

| Field | Purpose |
|-------|---------|
| `source_base_url` | MediaWiki `api.php` endpoint to fetch from. |
| `source_collection` | Logical grouping label recorded on every ingested page (namespace, space, or corpus name). |
| `instance` | Target Elastane instance URI. Falls back to the standard instance resolution when omitted. |
| `credential_env` | Name of the environment variable holding the source token. Defaults to `ELASTANE_CONNECTOR_TOKEN`. |

Every field has a matching flag that overrides the config value for a single
run: `--source-base-url`, `--source-collection`, `--instance`,
`--credential-env`. Precedence is **flag > config > default**.

### Confluence

Confluence shares the same `[connector]` section and adds one field — `email`,
the Atlassian account that owns the API token. The `source_base_url` takes one
of two forms depending on the token type:

```toml
[connector]
# Classic token — the site base URL directly (no cloudId lookup):
source_base_url = "https://your-site.atlassian.net/wiki"
source_collection = "ENG"          # the space key
email = "ingest-bot@example.com"   # Atlassian account email (non-secret)
instance = "https://elastane.corp.example.com"
credential_env = "CONFLUENCE_TOKEN"
```

For a **scoped** token, point `source_base_url` at the cloudId-addressed host
instead:

```toml
source_base_url = "https://api.atlassian.com/ex/confluence/{cloudId}/wiki"
```

| Field | Purpose |
|-------|---------|
| `source_base_url` | The wiki base. Classic: `https://your-site.atlassian.net/wiki`. Scoped: `https://api.atlassian.com/ex/confluence/{cloudId}/wiki`. |
| `source_collection` | The space key (e.g. `ENG`); recorded on every ingested page and used for the CQL listing query. |
| `email` | The Atlassian account email paired with the API token for basic auth. Non-secret identity, not the token. |
| `instance` | Target Elastane instance URI, as above. |
| `credential_env` | Name of the environment variable holding the API token. Defaults to `ELASTANE_CONNECTOR_TOKEN`. |

The matching override flag for the email is `--email`; the rest are the same as
above. All three of `source_base_url`, `email`, and the resolved token are
**required** — a Confluence run with any of them missing fails loudly before it
fetches anything.

## Step 2 — Provide credentials (private wikis only)

An open wiki needs no credentials — skip to Step 3.

For a wiki that requires authentication, the connector reads a bearer token
from the environment variable named by `credential_env` (default
`ELASTANE_CONNECTOR_TOKEN`). The variable *name* is configuration; the token
itself must never be written to `.elastane.toml` or any file on disk. Provide
it through the environment:

```sh
export WIKI_TOKEN="$(secrets-manager read wiki-readonly-token)"
```

The token is sent as an `Authorization: Bearer` header to the MediaWiki API
only. Separately, if the **target** is a remote Elastane server, that
connection authenticates with `ELASTANE_API_KEY` or the OS keychain exactly as
in [remote-ingestion-setup.md](remote-ingestion-setup.md) — the two
credentials are independent.

### Confluence: API token + email

Confluence always authenticates. It uses basic auth built from two parts: the
non-secret account **email** (Step 1 config) and an Atlassian **API token** (the
secret).

**Generate the token.** In the Atlassian account that will run ingestion, open
Account settings → Security → API tokens
(`https://id.atlassian.com/manage-profile/security/api-tokens`) and choose
**Create API token**. Copy the value once — Atlassian shows it a single time. Use
a dedicated, read-only service account where possible; the connector only reads.

**Classic vs. scoped tokens.** Atlassian offers two token types, and the base URL
must match the one you create:

- A **classic** token carries the full access of the account that created it and
  addresses the site directly: `source_base_url = "https://your-site.atlassian.net/wiki"`.
  This is the simplest first setup — no cloudId lookup.
- A **scoped** token is least-privilege (grant only the Confluence read scopes
  when creating it) and is addressed through Atlassian's gateway:
  `source_base_url = "https://api.atlassian.com/ex/confluence/{cloudId}/wiki"`,
  which requires your site's cloudId.

The two base-URL forms are not interchangeable — pick the one that matches your
token type.

**How it is sent.** The connector composes
`Authorization: Basic base64(email:token)` for each request. The token is the
secret: it is read from the environment variable named by `credential_env`
(default `ELASTANE_CONNECTOR_TOKEN`) or the OS keychain by URL, and must never be
written to `.elastane.toml` or any file on disk. Provide it through the
environment:

```sh
export CONFLUENCE_TOKEN="$(secrets-manager read confluence-readonly-token)"
```

As with MediaWiki, a remote Elastane **target** authenticates separately with
`ELASTANE_API_KEY` — the source token and the target key are independent.

## Step 3 — Preview with a dry run

Steps 3–6 are identical for both connectors — swap `mediawiki` for `confluence`
in any command below and everything else is the same.

`--dry-run` lists what a run would ingest without fetching page bodies or
writing anything. It works with either mode and is the safe first command:

```sh
elastane ingest-wiki mediawiki --bulk --dry-run
# or:
elastane ingest-wiki confluence --bulk --dry-run
```

```
Dry run: 3 of 42 listed page(s) would be ingested.
  - Deployment Runbook [128]
  - On-Call Rotation [203]
  - Service Catalog [91]
```

Bulk dry-run reports every listed page; catch-up dry-run reports only the
pages that changed since the last run (see Step 6).

## Step 4 — Bulk ingest

`--bulk` fetches and ingests every listed page. It is the initial-load command
and is safe to re-run: deterministic page-ID identities mean a repeat run
upserts onto the existing nodes instead of duplicating them.

```sh
elastane ingest-wiki mediawiki --bulk
```

```
Done: 42 document(s), 137 chunk(s) ingested, 0 already ingested.
```

Run it a second time against an unchanged wiki and the report shows the work
collapsing to no-ops:

```
Done: 42 document(s), 137 chunk(s) ingested, 42 already ingested.
```

## Step 5 — Search and confirm the source link

Once ingested (into a remote instance, or a local one followed by `db reembed`),
the pages are searchable. Every ingested chunk carries the source coordinates as
metadata, including a `source_url` that links back to the originating page. The
table view shows id, score, layer, and content; use `--output json` to see the
full hit, including `source_url`:

```sh
elastane memory search 'deployment rollback steps' --output json
```

```json
{
  "canonical_id": "ingest:doc:mediawiki:128:deployment/rollback",
  "score": 0.8123,
  "properties": {
    "title": "Deployment Runbook",
    "source_url": "https://wiki.example.com/w/index.php?curid=128",
    "body": "..."
  }
}
```

The `source_url` is a stable permalink keyed on the page id, so it survives a
title rename at the source. A Confluence hit looks the same, keyed on the
Confluence content ID — `ingest:doc:confluence:{contentId}:{anchor}` — which is
stable across page moves and renames, so a moved page upserts in place rather
than orphaning and re-creating.

## Step 6 — Incremental catch-up

After the initial bulk load, use `--catch-up` for routine syncs. It fetches only
pages that are new or whose revision marker changed since the last run. The
MediaWiki connector lists all pages (a cheap metadata-only call) and compares
markers; the Confluence connector narrows the listing with a CQL `lastmodified`
window derived from the prior sync time, so a large slow-moving space touches
only recently-changed pages. Both fall back to a full re-list when the cache is
wiped (see [Catch-up state](#catch-up-state)).

```sh
elastane ingest-wiki mediawiki --catch-up
```

```
Done: 2 document(s), 5 chunk(s) ingested, 0 already ingested.
```

When nothing changed, the run is a quick no-op:

```
No changed pages to ingest (42 listed).
```

### Catch-up state

Catch-up keeps a per-connector, per-collection cursor in the XDG cache,
alongside the remote-ingestion state:

```
$XDG_CACHE_HOME/elastane/state/{instance-key}/wiki-{connector}-{collection}.json
```

The file maps each source page id to its last-seen revision marker. It is
written only after a successful ingest, so a failed run never corrupts it.

The state is a **disposable optimization**, not a source of truth. If it is
deleted or the cache is swept, the next run falls back to a full re-list and
re-fetch. That is correct — deterministic IDs make the re-sync idempotent — but
it is not free against a rate-limited wiki API, so a cache wipe trades API
traffic, not correctness.

## Out-of-tree connectors: `--from-json`

To ingest from a source Elastane has no in-tree connector for, emit the
normalized ingest contract yourself and pipe it in. This is the documented path
for other-language or out-of-tree connectors:

```sh
my-connector --export | elastane ingest-wiki --from-json -
```

`--from-json` accepts a file path or `-` for stdin. The payload is validated
against a published, versioned JSON Schema before any item is processed:

- The schema lives at
  `crates/elastane-cli/schemas/wiki-ingest.v1.schema.json`.
- Each payload carries a `schema_version` field (currently `1`).
- An unknown or unsupported version, or a payload that fails schema
  validation, is rejected loudly before anything is ingested.

A minimal payload:

```json
{
  "schema_version": 1,
  "documents": [
    {
      "source_system": "notion",
      "source_collection": "handbook",
      "source_page_id": "abc-123",
      "source_url": "https://notion.so/abc-123",
      "title": "Onboarding",
      "body": "# Onboarding\n\nWelcome..."
    }
  ]
}
```

The documents flow through the same ingestion service as the in-tree
connector, so identity, secret scanning, and upsert dedup behave identically.

## Confluence restrictions and limitations

Confluence pages and spaces can carry access restrictions. The connector
**captures** restriction signals as metadata and surfaces them loudly, but does
**not enforce** them — see the non-enforcement note below. A few specifics and
known gaps:

**Per-page direct restrictions are captured as metadata.** When a page has a
direct view/edit restriction, its ingested nodes carry:

- `frontmatter.restricted = true`
- `frontmatter.restriction_operations` — the restricted operations (`view`,
  `edit`)
- `frontmatter.restriction_groups` — the restricted-to group names

Only **group names** are stored. Individual user identities are deliberately
never captured, so no per-user PII enters Elastane. Unrestricted pages carry
none of these keys.

**Restrictions are recorded, not enforced.** Ingesting a restricted page does
**not** re-apply its source ACL inside Elastane — once ingested into a tier, the
content is readable by anyone who can read that tier. Each run that ingests
restricted pages prints a reminder:

```
Ingested 3 restricted page(s). Ingested restricted content is NOT re-restricted by source ACLs — choose the target tier deliberately.
```

Choose the run's target tier/layer deliberately when ingesting a private space —
do not ingest restricted content into an openly-readable tier.

**Inherited restrictions are not detected.** The captured flag reflects *direct*
restrictions only. A page that is restricted solely through an ancestor (with no
restriction of its own) reads as unrestricted. Detecting inheritance is out of
scope; treat the captured flag as a lower bound on what is restricted at the
source.

**Space-level restrictions are best-effort.** Reading whether a space itself is
restricted requires a space-admin token. A routine ingestion token cannot read
it, and the run reports that rather than failing:

```
Space-level restrictions: not available (reading them requires space-admin).
```

With a space-admin token the run instead reports `Space-level restrictions are
in force on this space.` or `Space-level restrictions: none.`

**A listed-but-unreadable page is skipped and recorded, not pruned.** If a page
appears in a listing but its body cannot be read — a permission error from a
mid-run restriction change or eventual consistency — the run skips it with a
warning and records its id so a later orphan scan does not mistake the lost read
access for a deletion:

```
Skipped 1 inaccessible page(s), recorded so they are not pruned as deletions: 103
```

Transient failures (5xx, network) are retried instead of skipped, and one
inaccessible page never aborts a whole-space sync.

## Gotchas

- **Local target, no embeddings.** A `local://` instance writes nodes directly
  and skips the embedding pipeline; the pages aren't vector-searchable until a
  remote run or `db reembed` populates vectors. Point `--instance` at an
  `http(s)://` server for immediately-searchable results.
- **Secret scanning rejects per item.** The scanner runs before the pre-embed
  batch call. Under the default `reject` policy a hit fails that item and the
  rest of the batch proceeds; triage with
  [secret-scanning.md](secret-scanning.md).
- **Cache wipe is a full re-list.** Losing the catch-up state forces a full
  re-fetch against the source API — correct but slower, and it counts against
  rate limits.
- **Source restrictions are recorded, not enforced.** The connector captures
  source access metadata but does not mirror per-page ACLs into Elastane.
  Choose the run's target tier/layer deliberately when ingesting restricted
  content — ingesting a private space into a non-restricted tier makes it
  readable to anyone who can read that tier. For the Confluence specifics —
  which fields are captured, the inherited-restriction gap, and best-effort
  space reads — see
  [Confluence restrictions and limitations](#confluence-restrictions-and-limitations).

## Rollback

Each invocation mints one `IngestionRun` (remote mode), and every Memory the
run touched is linked to it by a `PRODUCED_BY` edge, so a run's footprint is
recoverable through the standard memory tooling. Deletion of stale or unwanted
pages is an operator-controlled prune via the full-sweep orphan scan
(`elastane db gc <name> scan`), never an automatic side effect of a catch-up
run — see [architecture/ingestion.md](../architecture/ingestion.md#stale-and-deleted-source-pages).
