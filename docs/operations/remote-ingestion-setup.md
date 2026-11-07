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
ancestor-tier `write_scope` policy that interactive tokens are not. A
token that writes a shared tier needs this. A token that only writes its
own identity layer does not.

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

## Step 2 — Decide where runs write

Every run resolves its target layer before it reads or writes anything.
The run summary names the layer and its tier.

**With no routing rules**, a run writes the principal's own layer in the
identity tier, which is the rightmost tier in the hierarchy (e.g., `user`
in `shared > language > project > user`). For a CI token, that layer is
named after the token's identity. Nobody else reads it. This is the
default for a new database.

To confirm the hierarchy and the layers:

```sh
elastane db info <slug>
elastane db layers <slug> --tier <identity-tier>
```

**To populate a shared tier**, such as a `project` tier that every
contributor reads, the operator sets up routing first. A service token is
not useful for this until the layer and the rule exist.

1. Create the layer. Its selectors say which repos it serves. The first
   layer in a database locks the tier hierarchy, so the command asks for
   `--confirm` then.

   ```sh
   elastane shared-layer create --db-dir /path/to/db project \
       --selector project=web --confirm
   ```

2. Add the rule. This one sends each repo's default branch to the
   `project` tier:

   ```sh
   elastane route add --db-dir /path/to/db project --default-branch
   ```

   The command warns about each effect before you rely on it. A rule that
   targets a non-identity tier makes older CLIs and connectors refuse to
   ingest, and refuses detached runs.

3. Map the CI identity to the selector the layer needs. The token has no
   mapping by default, so its session rejects the repo's requested
   selectors. A mapping is safer than turning `activate_scope` to `all` on
   the tier. See
   [access-control.md](../architecture/access-control.md#deployment-model-for-shared-tier-ingestion).

   ```sh
   elastane identity map --db-dir /path/to/db github-actions project=web
   ```

4. Commit `default_branch` to each repo's `.elastane.toml`, next to the
   selectors the layer matches:

   ```toml
   [project.selectors]
   project = "web"

   [ingest]
   default_branch = "main"
   ```

The token's principal type must be `service` for the shared tier to accept
the write, because ancestor tiers default to `service-only`. An interactive
token is refused, and the error lists the remedies.

Run the CI job on protected branches only. The checkout chooses
`default_branch`, the selectors, and the write target, so a job that
ingests every pushed branch lets a branch author steer the write.

If a run is refused, the error names the branch, the matching rule, the
tier, and the fix. It prints the `--target-tier` invocation that writes the
principal's own layer instead.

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

Two flags matter for CI:

- **`--branch NAME`** for a detached checkout. GitLab and Jenkins check out
  a detached commit. Once any rule targets a shared tier, a detached run
  fails before it writes. Pass the short branch name the job runs for, not
  `origin/main`:

  ```sh
  elastane ingest-commits --catch-up --repo . --branch "$CI_COMMIT_BRANCH" \
      --instance https://elastane.corp.example.com
  ```

  GitLab leaves `CI_COMMIT_BRANCH` unset in merge-request and tag
  pipelines. Restrict the job to branch pipelines.
- **`--repo-name NAME`** for a clone with no `origin` remote. The repo
  identity comes from `origin`. Without one, `ingest-commits` fails and a
  shared-tier `ingest-docs` run fails. Pass the same value to both commands
  and on every machine, so IDs match. Deletion detection needs the same
  name: a run with no repo identity or corpus name records no listing.

Each invocation mints a single run UUID and rides it on every batch the
run produces. The server creates one `IngestionRun` node per
`(run UUID, target layer)` and links every ingested Memory to it via a
`PRODUCED_BY` edge. You can confirm this in the server logs or by
querying for run nodes after a run completes.

The wire payload's `argv` field contains only whitelisted flags. Other
flags (including any that could carry a credential) are excluded by
design.

| Command | Flags recorded |
|---------|----------------|
| `ingest-commits` | `--catch-up`, `--instance`, `--branch`, `--target-tier` |
| `ingest-docs` | `--directory`, `--catch-up`, `--instance`, `--source-system`, `--repo-name`, `--branch`, `--target-tier`, `--infer` |

`--repo` and `--repo-name` are not recorded for `ingest-commits`. A run that
used `--branch` or `--target-tier` shows it in `elastane ingest-runs`.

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
- **One `.elastane.toml` per run.** For a git checkout, both ingest
  commands use the nearest `.elastane.toml` at or above the ingested
  directory, stopping at the git toplevel. That one file supplies the
  selectors, the instance, `source_system`, `default_branch`, and
  `[ingest.target]`. A nested file does not inherit from the root file. A
  directory with no file of its own inherits the nearest ancestor's file
  inside the repo, instance included.
- **Name the corpus in the file, not per run.** Set `source_system` under
  `[ingest]` in `.elastane.toml`. A directory outside git that sometimes
  runs with `--source-system` and sometimes without changes its doc ID
  form each time, and the run without it leaves the other's docs behind.
- **A detached run needs `--branch`.** See Step 4.
- **Remote-mode catch-up state.** The server holds it, per target layer:
  the commit tips ingested for each repo and the hash of each doc file
  that landed. A run needs no cache file, so a fresh CI runner catches up
  from where the layer stopped. A CI checkout must be deep enough to
  contain the layer's last tip. A shallow clone that cannot fails with
  `fetch-depth: 0` and `git fetch --unshallow` as the fix. Only a server
  that predates routing leaves state in the client's cache file.
- **Deletion detection in CI.** A complete `ingest-docs` run sends a
  listing of the files it saw, and a later `db gc scan` flags the pages whose
  files left the repo's history. The listing needs a named source, so set
  `--repo-name` where there is no `origin`, or name the corpus in
  `.elastane.toml`. A shallow clone records no listing, and the run warns.
  Fix it with `fetch-depth: 0` or `git fetch --unshallow`. A detached run
  also records none without `--branch`. A runner that cannot see the
  database runs the scan through `POST /admin/gc/scan` with the admin token,
  and the request must set `presence: true`. `force_sources` without it
  returns 400. The fields are in
  [reference.md](../reference.md#elastane-db-gc-scan). A renamed repo or corpus keeps
  its old pages live until the operator retires them with
  `elastane retire source --layer ID SOURCE` on the database's host. A remote
  operator retires a page at a time with `elastane retire page`, which calls
  `POST /admin/retire` with the admin token. See
  [architecture/ingestion.md](../architecture/ingestion.md#using-deletion-detection).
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
