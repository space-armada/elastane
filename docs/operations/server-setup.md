# Server Setup

This runbook is for operators standing up a new shared elastane server.
For users who want to *connect* to an existing server, see
[getting-started-remote.md](../getting-started-remote.md). For ingestion
configuration after the server is live, see
[remote-ingestion-setup.md](remote-ingestion-setup.md). For
platform-specific deployment patterns (systemd, Docker, Kubernetes,
launchd) with credential-injection examples, see
[server-deployment.md](server-deployment.md).

## What `elastane serve` does

`elastane serve` runs a plain-HTTP listener (TCP or Unix socket) that
exposes both the data plane (`/memory/*`, `/admin/*` and the rest) and the
admin plane. The server has no built-in TLS — production deployments
terminate TLS at a reverse proxy (nginx, Caddy, Traefik) or load balancer
in front of `elastane serve`.

## Prerequisites

- A host with the `elastane` binary installed.
- A directory for the database (e.g., `/var/lib/elastane/db`).
- For TLS: a reverse proxy with a certificate for the server's hostname.
- An empty database is fine — `elastane serve` will create what it needs
  on first start. Migrating an existing local database to a new server
  host is out of scope here; pre-existing local DBs can be copied in
  while the server is stopped (see
  [getting-started.md "Local-only by default"](../getting-started.md#local-only-by-default)
  for the cold-copy procedure).

## Step 1: Choose the auth posture

`elastane serve` supports two postures:

- **Authenticated (default).** No `--insecure` flag. The data plane
  refuses unauthenticated requests with `401` once the first token
  exists, and is locked to `401` even before that until the bootstrap
  token mints the first admin token (see Step 3). Recommended for any
  shared deployment.
- **Insecure.** `--insecure` allows unauthenticated data-plane requests.
  Intended only for single-user-tool scenarios. **Never use this on a
  shared server**; the admin plane is unaffected (always requires a
  token), but the data plane will accept anonymous reads and writes.

For everything below, assume the default authenticated posture.

## Step 2: Launch the server

```sh
elastane serve \
    --db-dir /var/lib/elastane/db \
    --bind 0.0.0.0:9090
```

Useful flags:

- `--db-dir <path>` — required; where layer databases and the registry
  live.
- `--bind <addr:port>` — defaults to `127.0.0.1:9090`. Bind to `0.0.0.0`
  (or a specific interface) only behind a TLS-terminating proxy.
- `--socket` — listen on `<db_dir>/.elastane.sock` (Unix domain socket)
  instead of TCP. Useful for sidecar deployments where the proxy is
  on the same host.

For long-lived deployments use a process supervisor (systemd, runit,
container init). The binary expects to inherit any provider credentials
from its environment — set `OPENAI_API_KEY` (and
`VOYAGE_API_KEY`/`MISTRAL_API_KEY`/AWS credentials as applicable) in the
service unit, not in a shell profile, so the server keeps its credentials
across restarts independently of any operator's interactive shell.

## Step 3: Mint the first admin token (bootstrap flow)

A fresh database has zero tokens, which makes `/admin/*` unreachable. The
bootstrap escape hatch lets you mint exactly one admin token without one
already in hand, and closes itself afterwards. See
[architecture/admin-api.md](../architecture/admin-api.md#the-bootstrap-escape-hatch)
for the full state machine; the operator-facing summary is:

1. Set `ELASTANE_BOOTSTRAP_TOKEN` in the server's environment to a
   high-entropy value:

   ```sh
   export ELASTANE_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
   ```

2. Start the server (Step 2).
3. From an operator machine, mint the first admin token by passing the
   bootstrap value as the bearer credential:

   ```sh
   ELASTANE_API_KEY="$ELASTANE_BOOTSTRAP_TOKEN" \
   elastane token create \
       --instance https://elastane.corp.example.com \
       --label "operator-bootstrap" \
       --identity "ops@corp.example.com" \
       --principal-type admin
   ```

4. Capture the printed token — there is no way to retrieve it later.
5. Stop the server, unset `ELASTANE_BOOTSTRAP_TOKEN`, and restart. The
   bootstrap path is now closed (it requires zero active tokens, and one
   exists).

From this point on, all token, identity, and policy operations use the
admin token via `ELASTANE_API_KEY` (or the OS keychain via
`elastane credential store`). The bootstrap value is not stored in the
registry; rotating it requires restarting the server with a different
value.

## Step 4: Set up TLS termination

`elastane serve` listens on plain HTTP. Place a reverse proxy in front of
it for TLS, request limits, and access logging. A minimal Caddy config:

```caddy
elastane.corp.example.com {
    reverse_proxy 127.0.0.1:9090
}
```

A minimal nginx server block:

```nginx
server {
    listen 443 ssl;
    server_name elastane.corp.example.com;

    ssl_certificate     /etc/letsencrypt/live/elastane.corp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/elastane.corp.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:9090;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

If your proxy strips the `Authorization` header by default, ensure it
forwards it — the elastane data plane and admin plane both expect bearer
tokens.

## Step 5: Issue tokens to users and CI

Subsequent tokens are minted with the admin token. The relevant principal
types ([architecture/admin-api.md](../architecture/admin-api.md#authentication-and-the-principal-type-model)):

- `interactive` (default) — for human users connecting via a coding
  agent. Subject to `write_scope=own`.
- `service` — for CI runners, hooks, cron jobs that perform ingestion.
  Required for ancestor-tier `write_scope` policies.
- `admin` — only for operators managing tokens, identities, and
  policies.

Example:

```sh
elastane token create \
    --instance https://elastane.corp.example.com \
    --label "ci-ingestion" \
    --identity "github-actions" \
    --principal-type service
```

Pass the printed token to the user or CI environment — see
[getting-started-remote.md](../getting-started-remote.md) and
[remote-ingestion-setup.md](remote-ingestion-setup.md) for how
consumers store and use it.

## Operational notes

- **Server credentials.** The server inherits embedding-provider
  credentials (`OPENAI_API_KEY`, etc.) from its environment at startup.
  Inject them via the service manager (systemd `EnvironmentFile=` or
  `LoadCredential=`, container secret mounts, Kubernetes `Secret`
  references) rather than in plaintext shell profiles. Because the binary
  reads keys from environment variables only, file-delivered secrets need a
  one-line file→env bridge in the entrypoint — see
  [server-deployment.md](server-deployment.md) for per-platform examples. A
  first-class server-side keychain integration is not yet implemented.
- **Restarting the server.** No special drain step is needed — clients
  reconnect on next request. Ingestion runs that were mid-flight will
  resume from `--catch-up` state on the next invocation.
- **Stale Unix sockets.** If `--socket` is used and the server crashed,
  the next `elastane serve` cleans up the stale socket file on startup.
- **Deployment topology.** Platform-specific patterns (systemd unit,
  Docker container/Compose stack, Kubernetes Deployment, launchd) with
  credential-injection examples, bootstrap-token lifecycle, rotation, and
  readiness probes live in
  [server-deployment.md](server-deployment.md). The principles above apply
  uniformly across all of them: env-var inheritance, plain-HTTP behind a
  TLS proxy, and the bootstrap flow runs once.
