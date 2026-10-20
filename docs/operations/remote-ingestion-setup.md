# Setting up remote ingestion

This runbook walks an operator through pointing `elastane ingest-docs` and
`elastane ingest-commits` at a remote server instead of a local database.
Remote ingestion is the path that produces fully searchable content (the
server runs the embedding pipeline); local-mode ingestion writes nodes
directly and skips embeddings.

## When to use this runbook

Use it when **any** of these apply:

- The database lives on a server and the source material (markdown, git
  history) lives on a CI runner or a developer machine.
- You want ingested content to be searchable without a separate embedding
  pass.
- You want to consolidate ingestion under one server-side authentication
  and authorization model.

If both the database and the source material live on the same machine and
embeddings are not required, local-mode ingestion (no `--instance`) is
still the simplest path.

## Prerequisites

- A reachable elastane server (`https://...` or `http://...`).
- Admin access to that server's database directory, so you can mint a
  token.
- The new `elastane` binary on the machine that will run the ingest
  commands.
- `git` available on `PATH` for `ingest-commits` (the source-repo HEAD is
  required and is read via `git rev-parse HEAD`).

## Step 1 — Mint a service-type token

The ingest commands run unattended (CI, hooks), so the token must be
scoped as a service principal. Service tokens are accepted by the
ancestor-tier `write_scope` policy that interactive tokens are not.

On the host that owns the database:

```sh
elastane token create \
    --db-dir /path/to/db \
    --label "ci-ingestion" \
    --identity "github-actions" \
    --principal-type service
```

The command prints the token once. Copy it now — there is no way to
retrieve it later.

`--principal-type` accepts `interactive` (default), `service`, or
`admin`. For ingestion use `service`. `admin` is reserved for token
lifecycle commands and is not appropriate for CI workloads.

## Step 2 — Confirm the target tier

Both ingest commands write to the **least-authoritative** layer in the
database's tier hierarchy. Check that the tier the token is scoped to
matches that layer:

```sh
elastane db info <slug>
elastane db layers <slug> --tier <least-authoritative-tier>
```

The rightmost tier in the printed hierarchy (e.g., `user` in
`shared > language > project > user`) is the ingest target. If the
server enforces ancestor-tier `write_scope`, the token's principal type
must be `service` (or `engine_autonomous`) for that target to accept
writes.

## Step 3 — Store the credential

Plaintext credential files are explicitly prohibited on disk.
The two acceptable storage paths are:

### CI runners — environment variable

Set `ELASTANE_API_KEY` in the CI job's secret store (GitHub Actions
secrets, GitLab masked variables, etc.) and export it for the ingest
step. The CLI reads `ELASTANE_API_KEY` first, before any other source.

```yaml
# Example (GitHub Actions)
- name: Ingest commits
  env:
    ELASTANE_API_KEY: ${{ secrets.ELASTANE_INGEST_TOKEN }}
  run: elastane ingest-commits --catch-up --instance https://elastane.corp.example.com
```

### Developer machines — OS keychain

Store the token in the OS-native keychain, keyed by the server URL:

```sh
elastane credential store --server https://elastane.corp.example.com
```

The command prompts for the token (or reads it from `ELASTANE_API_KEY`
when set). The CLI resolves credentials by checking
`ELASTANE_API_KEY` first and the keychain second; both lookups happen
automatically when `--instance` resolves to an `http(s)://` URL.

## Step 4 — Run the ingest command

With the credential in place, point either ingest command at the remote
instance via `--instance`:

```sh
elastane ingest-docs --catch-up --directory ./docs \
    --instance https://elastane.corp.example.com

elastane ingest-commits --catch-up --repo . \
    --instance https://elastane.corp.example.com
```

Each invocation mints a single run UUID and rides it on every batch the
run produces. The server creates one `IngestionRun` node per
`(run UUID, target layer)` and links every ingested Memory to it via a
`PRODUCED_BY` edge. You can confirm this in the server logs or by
querying for run nodes after a run completes.

The wire payload's `argv` field contains only whitelisted flags
(`--directory`, `--catch-up`, `--since`, `--instance`); other flags
(including any that could carry a credential) are excluded by design.

## Gotchas

- **`local://` instance with `ingest-commits`.** Remote ingestion
  requires `--instance http(s)://...` (or an equivalent
  `ELASTANE_INSTANCE` env var or `.elastane.toml` `[defaults] instance`
  entry). When the resolved instance is `local://`, the command runs
  the legacy direct-DB path, which does not generate embeddings. The
  CLI prints an informational note in that case.
- **Source-repo HEAD is required for commits.** `ingest-commits` reads
  `git rev-parse HEAD` on the source repo and aborts if it cannot be
  resolved. Document ingestion treats the same field as best-effort.
- **`--instance` precedence.** `--instance` flag > `ELASTANE_INSTANCE`
  env var > `.elastane.toml` `[defaults] instance` > `local://default`.
  Setting two of these is fine; the higher-precedence value wins.
- **Remote-mode catch-up state.** The server holds it, per target layer:
  the commit tips ingested for each repo and the hash of each doc file
  that landed. A run needs no cache file, so a fresh CI runner catches up
  from where the layer stopped. A CI checkout must be deep enough to
  contain the layer's last tip. A shallow clone that cannot fails with
  `fetch-depth: 0` and `git fetch --unshallow` as the fix. Only a server
  that predates routing leaves state in the client's cache file.
- **`secret detected: …` errors.** The server runs the secret scanner
  before the pre-embed batch call; under the default `reject` policy,
  hits fail per-item and the rest of the batch proceeds. Triage the hit
  using [secret-scanning.md](secret-scanning.md) — rotate a real
  credential, or allowlist a confirmed false positive.

## Rollback

If a run goes wrong, the server-side `IngestionRun` node and its
`PRODUCED_BY` edges name every Memory that run touched. You can locate
and revert those nodes through the standard memory tooling. Token
revocation uses `elastane token revoke <hash-prefix>`.
