# Getting Started

This guide walks you through setting up Elastane for a project from scratch.

## Prerequisites

- **Rust 1.98.1** (for building from source) or a prebuilt `elastane` binary
- **An OpenAI API key** — see [Step 2](#step-2-configure-your-api-key)
- **A coding agent** that supports MCP: Claude Code or Cursor

Throughout this guide, *agent* means your MCP-compatible coding editor —
Claude Code or Cursor today. Other MCP-capable editors (e.g. OpenAI Codex)
can be configured manually with the same JSON snippet, but auto-detection
is unavailable.

If you'd rather connect to an existing shared elastane server instead of
running locally, see [getting-started-remote.md](getting-started-remote.md).
The rest of this guide covers the local-first path.

## Step 1: Install

Build and install from source:

```sh
cargo install --locked --path crates/elastane-cli
```

Verify the installation:

```sh
elastane --help
```

## Step 2: Configure your API key

Elastane uses environment variables for provider credentials. For the default
OpenAI provider:

```sh
export OPENAI_API_KEY="sk-..."
```

API keys come from [platform.openai.com/api/keys](https://platform.openai.com/api/keys).
This is **separate** from a ChatGPT Plus subscription — Plus does not grant
API access, and API access does not require Plus. You'll need a paid API
account with billing configured.

If you'd prefer not to use OpenAI, see
[docs/llm-providers.md](llm-providers.md) for the supported alternatives
(Voyage AI, Mistral, AWS Bedrock, OpenRouter, and Ollama — the last runs
open-weight models locally with no API key). Fact extraction defaults to
OpenAI, so even with a non-OpenAI embedding provider you still need
`OPENAI_API_KEY` set — unless you also point extraction at AWS Bedrock, which
authenticates through the AWS credential chain rather than an API key.

The simplest setup is to add the export to your shell profile (`~/.zshrc`,
`~/.bashrc`, etc.). The server launched by `elastane connect` inherits its
environment from the calling shell, so the key must be available whenever
your coding agent (Claude Code or Cursor) starts elastane.

### Avoiding plaintext secrets in your shell profile

If you'd rather not put the key in `~/.zshrc` or `~/.bashrc` in plaintext,
store it in the OS keychain. Elastane keys the entry by the provider env-var
name:

```sh
elastane credential store --env-var OPENAI_API_KEY
```

The command prompts for the key and writes it to the OS-native keychain
(Keychain on macOS, Secret Service on Linux). When `OPENAI_API_KEY` is unset,
the server launched by `elastane connect` falls back to this keychain entry.
Use the same form for the other API-key providers — `--env-var VOYAGE_API_KEY`
or `--env-var MISTRAL_API_KEY`.

The environment variable always wins. If `OPENAI_API_KEY` is exported, its
value is used and the keychain is ignored. Inspect or remove a stored entry
with:

```sh
elastane credential show --env-var OPENAI_API_KEY
elastane credential delete --env-var OPENAI_API_KEY
```

AWS Bedrock is unaffected. It authenticates through the AWS default credential
chain rather than an API key, so there's no keychain entry to store.

Two shell-level patterns also work if you prefer them:

- **direnv** — drop a `.envrc` in your project directory that exports
  `OPENAI_API_KEY`, then `direnv allow`. The variable is exported only
  while you're inside the project.
- **1Password CLI** (or similar password-manager CLIs) — wrap your shell
  with `op run -- elastane …` or use `op read` in a small wrapper script
  that exports the key just-in-time before launching the agent.

## Step 3: Initialize in your project

From your project root:

```sh
elastane init
```

The wizard prompts for:

1. **Project slug** — defaults to the current directory name. Used as the
   database identifier (the directory under
   `~/.local/share/elastane/dbs/<slug>/`). See
   [Choosing a slug](#choosing-a-slug) below.
2. **Instance** — defaults to `local://<slug>`. Use this default for
   single-machine setups. For shared team servers, provide an
   `https://host:port` URL instead (and see
   [getting-started-remote.md](getting-started-remote.md)).
3. **Starter template** — shown only for a `local://` instance. Lists
   `personal` (the default), `organizational`, and `simple` with a one-line
   description of each, and chooses the [tier topology](#a-few-terms-used-throughout-this-guide)
   for the new database. Press Enter to accept `personal`.

After prompts, the wizard:

1. Writes `.elastane.toml` in the project directory (safe to commit — contains
   no secrets)
2. Initializes the database with the starter template you selected (default
   `personal`, which sets up the tier hierarchy
   `shared > language > project > user`)
3. Detects your coding agent and offers to write the MCP config to its
   project-local file (see [Step 4](#step-4-add-mcp-config-to-your-agent)),
   always printing the JSON fragment to stdout as a fallback

### A few terms used throughout this guide

The full vocabulary lives in [spec/glossary.md](../spec/glossary.md), but
three terms come up often:

- **Layer** — an isolated storage unit (its own database file). The primary
  unit of data isolation, ownership, and access control.
- **Tier** — a position in the database's configured hierarchy of layers
  (e.g. `shared > language > project > user`). Earlier tiers are more
  authoritative.
- **Template** — a starter tier configuration. `personal`,
  `organizational`, and `simple` are the three available starters.

### Choosing a slug

The default — directory name — is right for most people, but a couple of
cases benefit from a deliberate choice:

- **Default:** one slug per logical product. Two repos that hold knowledge
  about the same product can share a slug; unrelated projects should not.
- **Monorepo with multiple services:** one slug for the whole repo.
- **Sibling repos (frontend + backend) for the same product:** share a
  slug if knowledge crosses repos; otherwise keep them separate.
- **Multiple git worktrees of the same repo:** sharing one slug is the
  default and usually right; use distinct slugs only when you want clean
  per-worktree isolation. See
  [workflows/branches-and-worktrees.md](workflows/branches-and-worktrees.md).
- **Forks:** share the upstream slug by default. Use a distinct slug only
  for long-lived/diverged forks (downstream variants, vendor branches, or
  internal customizations whose commit histories no longer reconcile).

Sharing a slug means two `.elastane.toml` files point at the same database
on disk — including its full memory contents.

### Agent auto-detection

The wizard detects your coding agent automatically:

- **Claude Code**: looks for `~/.claude.json` or `~/.claude/mcp.json`
- **Cursor**: looks for `.cursor/mcp.json` in the project directory

If neither is found, it defaults to Claude Code. Override with `--agent cursor`
or `--agent claude-code`. Only those two values are accepted today; other
MCP-capable editors (e.g. OpenAI Codex) work but must be wired up by hand
using the same JSON shown in [Step 4](#step-4-add-mcp-config-to-your-agent).

## Step 4: Add MCP config to your agent

After detecting your agent, the wizard offers to write the MCP config for you:

```
Write MCP config to .mcp.json? [Y/n]:
```

Press Enter (the default is yes) and it merges an `elastane` entry into the
agent's project-local config — `.mcp.json` for Claude Code, `.cursor/mcp.json`
for Cursor. The merge is surgical:

- Other `mcpServers` entries are left untouched.
- If an identical `elastane` entry already exists, it's skipped with a message.
- If a **different** `elastane` entry exists, the wizard shows both the existing
  and the new value and asks `Overwrite? [y/N]` (default no). Decline to keep
  what's there.
- If the target file contains malformed JSON, the wizard refuses to touch it
  (it won't attempt a repair), prints the fragment, and exits non-zero so you
  can fix the file by hand.

**Opting out:** answer `n` at the `Write MCP config to …? [Y/n]` prompt. The
wizard then prints the JSON fragment to stdout for you to paste in manually.
The fragment is **always** printed regardless of the write outcome, so the
manual path is available even if the write was skipped, declined, or failed.

If no agent was detected, the write is skipped entirely and only the fragment
is printed.

The entry the wizard writes (and the fragment it prints) looks like this.

**Claude Code** — written to the project-local `.mcp.json` (the home-level
`~/.claude/mcp.json` works too for a manual setup):

```json
{
  "mcpServers": {
    "elastane": {
      "command": "elastane",
      "args": ["connect", "--project", "/path/to/your-project/.elastane.toml"]
    }
  }
}
```

**Cursor** (`.cursor/mcp.json` in the project directory):

```json
{
  "mcpServers": {
    "elastane": {
      "command": "elastane",
      "args": ["connect", "--project", "/path/to/your-project/.elastane.toml"]
    }
  }
}
```

## Step 5: Verify

Once configured, start your coding agent. The first time `elastane connect`
runs for a project:

1. It creates the database directory at `~/.local/share/elastane/dbs/<slug>/`
2. It initializes the tier hierarchy using the "personal" template
   (`shared > language > project > user`)
3. It launches a background server process (Unix socket)
4. It bridges MCP stdio to the server

You should see `elastane: created database at ...` and
`elastane: launched server for ...` in the agent's stderr output on the first
connection.

Your agent now has the following MCP tools available:

- `memory_search` — federated search across active layers
- `memory_add` — store a new memory in the writable layer
- `memory_add_batch` — bulk add multiple memories in one call
- `memory_extract` — retrieve a single memory by ID
- `memory_update` — change the content, metadata keys or type of an existing memory. It refuses ingested and page IDs (`ingest:`, `wiki:page:`, `page:`)
- `memory_delete` — delete a single memory by ID. It refuses the same IDs. An operator retires ingested content with `elastane retire`
- `memory_delete_all` — delete all memories in scope, except the ingested and page nodes it counts and leaves alone
- `memory_list` — paginated list of memories
- `page_list` — list pages, from ingested documents and from agents
- `page_get` — read a whole page, or one section, from a single layer
- `page_backlinks` — list the pages that link to a page or a section
- `page_put` — write a whole markdown page into the writable layer
- `page_delete` — remove a page from the writable layer, or from a layer you name
- `page_rename` — move a page to a new slug in the writable layer, or in a layer you name
- `page_restore` — write a past version of a page again in the writable layer, or in a layer you name
- `page_publish` — copy a page from one layer into another. A layer other than
  your own needs a write grant or a `page_publish` grant, which an operator gives
  with `elastane policy grant LAYER --capability page_publish --identity ID`.
  That grant also lets the grantee rename, delete and restore pages in the layer
- `memory_history` — timeline entries for a memory
- `memory_stats` — per-layer live and retired counts, by ID namespace
- `memory_summarize` — LLM-driven memory compaction
- `elastane_internalize` — copy a memory across layers
- `elastane_list_tiers` — show the database's tier hierarchy
- `elastane_list_layers` — list registered layers

Each of the five page write tools commits one whole page version. A process
crash leaves the old or new version, and an acknowledged page write survives
power loss when storage honours sync. Multi-request ingestion and sync remain
separate writes. If a page tool reports “written, not confirmed durable”, keep
the original `expected_version` and retry it after writes resume. The reply
states whether the new version is visible now or will be recovered at restart.
See [page write durability and recovery](architecture/mcp-tools.md#page_put)
for the failure outcomes and rollback limits.

You can also confirm the database from the shell directly. `elastane` ships a
`memory` CLI that talks to the local DB without going through an agent —
useful for verification, scripting, and one-off queries:

```sh
elastane memory stats
```

On a fresh DB this prints zero counts per layer. Once you ingest content in
Step 6 the counts will grow.

## Step 6: Ingest existing knowledge

Optionally, seed the knowledge base with your project's existing documentation
and history.

### Your first write creates the writable layer

A freshly `init`-ed database has the tier hierarchy but no layer to write into
yet. The **first write** — the first ingest below, or your agent's first
`memory_add` — creates your writable layer automatically; there's no separate
"create layer" step. You'll see a one-line notice:

```
Created writable layer `<id>` in tier `<tier>`.
```

The layer is keyed on your OS user (`ELASTANE_USER` if set, otherwise `$USER`,
falling back to `local`), so re-running ingestion resolves the same layer
instead of creating a second one. Pass `--dry-run` to preview the target layer
without creating anything.

### What gets ingested?

`ingest-docs` and `ingest-commits` are **separate corpora** with no overlap:

- `ingest-docs` walks markdown files (`*.md`) anywhere under the given
  directory and chunks each by heading boundary.
- `ingest-commits` walks git history and stores one entry per meaningful
  commit.

For a typical git repo with markdown docs, run **both** — they cover
different source material and are searchable independently. `ingest-docs`
is not "only for non-git repos."

### Ingest markdown documents

```sh
elastane ingest-docs --bulk --directory .
```

This recursively finds markdown files, chunks them by heading boundaries, and
stores each chunk as a memory entry. Renamed-without-edited files are
deduplicated by content hash, so a `git mv` between runs won't double-count.

### Ingest git history

```sh
elastane ingest-commits --bulk --repo .
```

This walks the full commit history, filters trivial commits (merge commits,
version bumps), and stores each meaningful commit as a memory entry.

Ingestion follows the **currently-checked-out HEAD** in reverse chronological
order. To import only `main`'s history, run `git checkout main` before
invoking. The checked-out branch also decides which layer the run writes. A
database with no routing rules sends every run to your own layer. An operator
can add rules that send a branch to a shared tier. `--branch NAME` declares
the branch for a checkout that is detached, and `--target-tier TIER` skips the
rules. For workflow recommendations on which branches to ingest from in
single-user, team, and worktree setups, see
[workflows/branches-and-worktrees.md](workflows/branches-and-worktrees.md).

### Catch-up mode

After the initial bulk ingestion, use `--catch-up` for incremental updates:

```sh
elastane ingest-docs --catch-up --directory .
elastane ingest-commits --catch-up --repo .
```

#### What `--catch-up` tracks, and when it falls back to bulk

For commits, `--catch-up` persists the **last successfully ingested commit
SHA** and processes only `<sha>..HEAD` on the next run. If that SHA can't
be found in the repo, `ingest-commits` prints:

```
warning: stored SHA <abbrev> not found (rebase?); falling back to bulk
```

…and re-ingests everything. Deterministic canonical IDs make the re-ingest
safe (existing entries are upserted, not duplicated), but it is slower.
Common triggers for the bulk fallback:

- **Force-push or rebase** that drops the last-ingested commit.
- **Repo replaced in place** (e.g. a fresh clone over the same path).
- **Repo moves on disk** to a path catch-up state hasn't seen before — the
  state file is keyed per repo path, so the new location starts fresh.

For docs, catch-up tracks per-file content hashes; renames and unchanged
files are skipped on subsequent runs.

### Verify ingestion

Confirm content landed:

```sh
elastane memory stats
elastane memory list --limit 5
```

`stats` shows per-layer counts — the writable layer's count should have
grown. `list` prints the most recent entries, handy to spot-check that
commit messages or document chunks look right. Both commands accept
`-o json` for machine-readable output.

### Remote ingestion

For projects that target a shared server, pass `--instance https://...` (or
set `ELASTANE_INSTANCE`) to route ingestion through the server's embedding
pipeline so ingested content is fully searchable. See
[operations/remote-ingestion-setup.md](operations/remote-ingestion-setup.md)
for credential setup, the service-token requirement, and CI integration.

## Step 7: Query your knowledge

Now that the DB has content, you can query it two ways.

### Via your coding agent

Open a chat with your agent and ask something like:

> Search my elastane memories for notes about how we handle database
> migrations. Return the top 5 results.

The agent will call the `memory_search` MCP tool, which accepts a `query`
string, an optional `k` (default 10), and optional `tier_names` to scope the
search to specific layers (`["user", "project"]`, etc.). The agent decides
when and how to invoke this tool based on your prompts; you don't need to
call it explicitly.

### Directly via the CLI

The same federated search is available from the shell:

```sh
elastane memory search "database migrations" --k 5
```

Useful flags:

- `--k N` — number of results (default 10)
- `--tier user,project` — restrict to specific tiers
- `--min-score 0.3` — drop low-relevance hits
- `-o json` — JSON output for piping into `jq`

Querying directly is a fast way to sanity-check what your agent will see,
debug retrieval quality, or wire elastane into shell pipelines.

## Step 8: Automate ongoing ingestion

### Git hook

Install `post-commit` and `post-merge` hooks that automatically ingest new
commits:

```sh
elastane install-hook --repo .
```

Remove it later with:

```sh
elastane uninstall-hook --repo .
```

### Cron job

Schedule periodic catch-up ingestion (default: every 15 minutes):

```sh
elastane install-cron --repo .
```

Customize the interval:

```sh
elastane install-cron --repo . --interval 30
```

Remove it with:

```sh
elastane uninstall-cron --repo .
```

## Potential footguns

### Embedding model lock

Once a database contains vectors produced by a specific embedding model, the
model is locked: changing it without re-embedding stored vectors silently
corrupts similarity search (vectors from different models are incompatible).
The supported migration path is `db embedding --force` to update the
configuration, then `db reembed` to rewrite existing vectors. Start the server
after reembed completes. `db embedding` prints these steps as a notice on
stderr. Do not run `db migrate-metadata` after a change. It would label
old-model vectors as current.

Do not delete the database directory to get around the lock. That loses nodes
written through `memory add`, which cannot be re-ingested. See
[Migrating to a new embedding model](operations/embedding-migration.md).

### Instance URI is baked into .elastane.toml

If you typo the instance URI during init, you'll need to manually edit
`.elastane.toml` to fix it. There's currently no `elastane config` command to
update individual settings after initialization.

### Server process lifetime

The background server launched by `elastane connect` lives as long as there's
a client using the socket. If the server dies unexpectedly, the next
`elastane connect` will relaunch it automatically. Stale socket files are
cleaned up on startup.

### Local-only by default

The default `local://` instance stores everything on your machine. This means:
- Knowledge doesn't sync across machines automatically
- The database lives at `~/.local/share/elastane/dbs/<slug>/`
- You're responsible for backups

Use `elastane backup` and `elastane restore` to produce and consume a
verified `.tar.zst` archive with per-member SHA-256 integrity checks at
both ends.

Backup is cold-only: it acquires the database's advisory lock and refuses
to run while a server holds it. Stop any running coding agents (Claude
Code, Cursor) with an active `elastane connect` first — the background
server shuts down once the last MCP client disconnects. To back up and
later restore a slug:

```sh
# Back up the `default` slug to an archive.
elastane backup create default ./elastane-default.tar.zst

# Restore it in place (refuses a non-empty target without --force).
elastane restore ./elastane-default.tar.zst --force

# Or restore under a different slug name.
elastane restore ./elastane-default.tar.zst --target-slug default-copy
```

Restore verifies every member's checksum before writing anything, so a
corrupt or truncated archive never produces a partial restore.

To examine an archive without restoring it, use `elastane backup inspect
<archive>` to print the manifest, or `--verify` to recompute every
member's SHA-256 against the manifest. `elastane backup diff <a> <b>`
reports manifest-level differences between two archives, or between an
archive and a live slug.

#### Hot backups against a running server

A long-lived shared instance can be backed up without stopping it. The
server snapshots every database into a backup *chain* while briefly holding
its write lock, so reads and writes pause only for the duration of the
snapshot:

```sh
# Take a full snapshot round (server keeps serving).
elastane backup full --instance https://memory.example.com

# Later, capture only what changed since the last round.
elastane backup incremental --instance https://memory.example.com

# List the rounds available to restore from.
elastane backup chain --instance https://memory.example.com
```

The server writes the chain to the directory given by `elastane serve
--backup-dir`, defaulting to a `backups/<slug>` directory beside the
database directory. Each round records the point every database reached, so
a restore reconstructs a slug that is consistent across all of them.

Restoring from a chain is cold — stop the server first — and rebuilds the
slug at a chosen round (the latest by default):

```sh
# Restore the latest round in the chain into the `default` slug.
elastane restore --chain ~/.local/share/elastane/backups/default --force

# Or restore an earlier round under a different slug name.
elastane restore --chain ~/.local/share/elastane/backups/default \
  --round 3 --target-slug default-snapshot
```

`backup full` and `backup incremental` also run against a local slug with
`--db-dir` (or a `local://` instance), acquiring the advisory lock like the
cold path. Because a true incremental needs the database to stay open, a
local incremental falls back to a full snapshot for each database.

Cross-machine sync is available via `elastane sync` and remote instances, but
requires additional configuration (see [reference.md](reference.md)).
