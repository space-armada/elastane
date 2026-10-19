# Admin API

The admin API is the surface for managing tokens, identity mappings, and tier
authorization policies on a running elastane server. It lives under `/admin/*`
and is gated by a separate middleware from the data-plane API. The CLI's
`token`, `identity`, and `policy` subcommands route through this API when the
resolved instance is `http(s)://...`.

## Surface

The admin router registers these endpoints:

| Method | Path | CLI command |
|--------|------|-------------|
| `POST` | `/admin/token/create` | `elastane token create` |
| `POST` | `/admin/token/list` | `elastane token list` |
| `POST` | `/admin/token/revoke` | `elastane token revoke` |
| `POST` | `/admin/identity/map` | `elastane identity map` |
| `POST` | `/admin/identity/map-attribute` | `elastane identity map-attribute` |
| `POST` | `/admin/identity/list` | `elastane identity list` |
| `POST` | `/admin/identity/delete-map` | `elastane identity delete-map` |
| `POST` | `/admin/identity/delete-attribute` | `elastane identity delete-attribute` |
| `POST` | `/admin/policy/set` | `elastane policy set` |
| `POST` | `/admin/policy/get` | `elastane policy get` |
| `POST` | `/admin/policy/list` | `elastane policy list` |
| `POST` | `/admin/policy/delete` | `elastane policy delete` |
| `POST` | `/admin/route/add` | `elastane route add` |
| `POST` | `/admin/route/list` | `elastane route list` |
| `POST` | `/admin/route/delete` | `elastane route delete` |
| `POST` | `/admin/shared-layer/create` | `elastane shared-layer create` |
| `POST` | `/admin/shared-layer/list` | `elastane shared-layer list` |
| `POST` | `/admin/shared-layer/delete` | `elastane shared-layer delete` |
| `POST` | `/admin/grant/add` | `elastane policy grant` |
| `POST` | `/admin/grant/list` | `elastane policy grants` |
| `POST` | `/admin/grant/revoke` | `elastane policy revoke` |
| `POST` | `/admin/materialize-config/get` | `elastane db materialize config get` |
| `POST` | `/admin/materialize-config/set` | `elastane db materialize config set` |

All admin endpoints accept and return JSON. Request and response shapes are
defined in the protocol crate.

## Authentication and the principal-type model

Tokens carry a `PrincipalType` that determines which scopes they satisfy:

| Principal type | Created via | Purpose |
|----------------|-------------|---------|
| `interactive` | `token create --principal-type interactive` (default) | Human users. Subject to `write_scope=own`; rejected by `service-only` write scopes. |
| `service` | `token create --principal-type service` | Unattended workloads (CI runners, cron, hooks). Accepted by `service-only` write scopes; otherwise behaves like an interactive token. |
| `engine-autonomous` | (not creatable via API) | Synthetic principal used internally for engine-initiated writes (consensus materialization, re-embedding). The API rejects attempts to create one. |
| `admin` | `token create --principal-type admin` | Operates `/admin/*`. The data-plane middleware accepts admin tokens like any other token, but only admin tokens pass the admin middleware. |

The admin middleware is independent of the data-plane posture. It always
requires a bearer token, regardless of whether the data plane is locked to 401
(the default with no tokens), live (post first-token creation), or running with
`--insecure` (operator opt-out for the `auth_with_insecure_opt_out` set on the
data plane only). The single exception is the bootstrap escape hatch below.
Admin endpoints simply do not exist in unauthenticated form, and `--insecure`
does not affect them.

## The bootstrap escape hatch

A fresh database has no admin tokens, which makes the admin API
unreachable. The bootstrap flow exists to mint the very first admin token
without one already in hand.

The escape hatch activates only when **all** three conditions hold:

1. The request path is exactly `/admin/token/create`.
2. The server's environment has `ELASTANE_BOOTSTRAP_TOKEN` set, and the
   bearer token in the request matches it byte-for-byte.
3. The registry holds zero active (non-revoked) tokens.

When all three match, the request runs under a synthetic admin identity
named `_bootstrap` (chosen so audit log entries make the source obvious)
and creates the first real admin token. From the second token onwards, the
escape hatch is closed: condition 3 will no longer hold.

If condition 2 fails the request gets `401`, and if condition 3 fails (any
active token exists, even a non-admin one) the request also falls through
to normal token-hash lookup. The bootstrap value is not stored in the
registry — rotating it requires restarting the server with a different
`ELASTANE_BOOTSTRAP_TOKEN` value.

## Recommended deployment flow

```sh
# On the server host, before launching the server:
export ELASTANE_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"

# Launch the server.
elastane serve --db-dir /path/to/db --bind 0.0.0.0:9090 &

# From an operator machine, mint the first admin token via the bootstrap
# path. Pass the bootstrap value as the bearer credential.
ELASTANE_API_KEY="$ELASTANE_BOOTSTRAP_TOKEN" \
elastane token create \
    --instance https://elastane.corp.example.com \
    --label "operator-bootstrap" \
    --identity "ops@corp.example.com" \
    --principal-type admin

# Stop the server. Unset the bootstrap token. Restart.
unset ELASTANE_BOOTSTRAP_TOKEN
elastane serve --db-dir /path/to/db --bind 0.0.0.0:9090 &
```

After the bootstrap admin token is in hand, every other token, identity
mapping, and policy is managed via the same CLI commands with the admin
token in `ELASTANE_API_KEY` (or stored in the OS keychain via
`elastane credential store`).

## Relationship to the data-plane API

The admin API and the data-plane API run on the same listener but use
disjoint middleware. A token can be valid on the data plane (memory reads
and writes) but rejected by the admin middleware if its principal type is
not `admin`. This means a single deployment can host:

- Service tokens that ingest commits but cannot manage policy.
- Interactive tokens that read and write memories but cannot rotate
  themselves.
- Admin tokens that manage users but never appear in normal request flows.

The access-control architecture document covers how these principal types
interact with `write_scope` enforcement and selector activation; see
[access-control.md](access-control.md).
