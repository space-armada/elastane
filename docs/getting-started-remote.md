# Getting Started: Connecting to a Remote Instance

This guide is for users connecting an existing project to an existing
remote elastane server — typically a shared team or org instance that
someone else operates. If you're running everything on your own machine,
follow [getting-started.md](getting-started.md) instead. If you're the
operator standing up a new server, see
[operations/server-setup.md](operations/server-setup.md).

## Prerequisites

- The remote instance URL (e.g., `https://elastane.corp.example.com`).
- A token issued by the server's operator. Tokens are scoped to a
  principal type — for an interactive workflow you want
  `--principal-type interactive`, the default
  ([architecture/admin-api.md](architecture/admin-api.md) covers the
  principal-type model).
- The `elastane` binary installed locally (see
  [getting-started.md Step 1](getting-started.md#step-1-install)).
- A coding agent that supports MCP: Claude Code or Cursor.

## Step 1: Store the token

Two acceptable storage paths, neither involves writing the token to a
shell profile in plaintext:

### OS keychain (recommended on developer machines)

```sh
elastane credential store --server https://elastane.corp.example.com
```

The command prompts for the token and stores it in the OS-native keychain
(macOS Keychain, Linux secret-service, Windows Credential Manager), keyed
by the server URL.

### Environment variable (CI runners, container environments)

Set `ELASTANE_API_KEY` before running any command that targets the remote
instance. The CLI reads `ELASTANE_API_KEY` first, before checking the
keychain.

```sh
export ELASTANE_API_KEY="<token>"
```

## Step 2: Initialize against the remote

From your project root:

```sh
elastane init
```

When the wizard prompts for **Instance**, enter the remote URL instead of
the `local://<slug>` default:

```
Instance [local://<slug>]: https://elastane.corp.example.com
```

Everything else (slug, agent detection, MCP JSON output) behaves the same
as the local-first guide.

The resulting `.elastane.toml` will contain the remote URL under
`[defaults]`:

```toml
[defaults]
instance = "https://elastane.corp.example.com"

[project]

[project.selectors]
project = "your-project"
```

This file is safe to commit to your repo — it contains no secrets.

## Step 3: Add MCP config to your agent

Identical to the local-first guide. Copy the JSON fragment printed by
`elastane init` into your agent's MCP configuration file. See
[getting-started.md Step 4](getting-started.md#step-4-add-mcp-config-to-your-agent).

The MCP server invocation reads `.elastane.toml` and resolves the
`https://...` instance automatically; you do not need to embed the URL in
the MCP config.

## Step 4: Verify connectivity

```sh
elastane memory stats --instance https://elastane.corp.example.com
```

A clean response with per-layer counts confirms the credential resolved
correctly. Authentication failures surface as `401` errors with a hint
about which credential source was tried.

## Ingestion against the remote instance

The remote instance is the only path that runs the embedding pipeline —
local-mode ingestion writes nodes directly and skips embeddings, so any
content ingested locally is **not** searchable on the remote.

Your first write against a fresh remote database — the first ingest or your
agent's first `memory_add` — provisions your own writable layer on the server
automatically, keyed to your authenticated identity (the same selector
convention the server uses for every layer). There's no separate provisioning
step, and the server logs the creation once at info level. See
[architecture/access-control.md](architecture/access-control.md#first-write-layer-provisioning).

For ingestion specifics — including the `service`-typed token requirement
and CI integration — see
[operations/remote-ingestion-setup.md](operations/remote-ingestion-setup.md).

## Migrating an existing local project to remote

There is no first-class `elastane migrate` command yet. The pragmatic
migration path:

1. Edit `.elastane.toml` and change `instance` from `local://<slug>` to
   the `https://...` URL.
2. Store a token (Step 1 above) for the new server.
3. Re-ingest your sources against the remote so the server-side embedding
   pipeline produces searchable content:

   ```sh
   elastane ingest-docs --bulk --directory . \
       --instance https://elastane.corp.example.com
   elastane ingest-commits --bulk --repo . \
       --instance https://elastane.corp.example.com
   ```

The local database at `~/.local/share/elastane/dbs/<slug>/` remains on
disk; remove it manually if you no longer want it.

## Precedence rules

When the CLI needs to resolve which instance to talk to and which
credential to use:

- **Instance:** `--instance` flag → `ELASTANE_INSTANCE` env var →
  `.elastane.toml` `[defaults] instance` → `local://default`.
- **Credential** (only consulted when the resolved instance is
  `http(s)://...`): `ELASTANE_API_KEY` env var → OS keychain entry
  matching the server URL.

Setting more than one source is fine; the higher-precedence value wins.
