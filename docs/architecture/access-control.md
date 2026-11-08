# Access Control Model

This document describes how Elastane's access control works in authenticated
deployments and how operations are classified for AC purposes.

## Overview

Elastane's access control model is per-tier, not per-identity:

- **Authentication is required by default.**
  `elastane serve` requires a valid `Authorization: Bearer <token>` header
  unless the operator passes `--insecure` at startup. Two bearer-token
  mechanisms are accepted side by side: static API keys and OIDC-issued JWTs
  (or opaque tokens validated by introspection). Both produce the same
  `AuthenticatedUser`, so a deployment can run either alone or both at once —
  see [OIDC / JWT authentication path](#oidc--jwt-authentication-path). In the
  no-tokens window without `--insecure`, every data-plane request returns 401;
  the admin plane remains reachable so the `ELASTANE_BOOTSTRAP_TOKEN` →
  `/admin/token/create` chain still bootstraps the first token. Under
  `--insecure`, the data plane allows unauthenticated requests for the
  `auth_with_insecure_opt_out` set only — the `always_auth` set (destroy-class
  and cross-tenant data-plane endpoints, plus all admin endpoints) still
  requires a token. The full partition is recorded in
  [`spec/research/remote-operations-audit-findings.md`](../../spec/research/remote-operations-audit-findings.md).
- **Reads** are filtered by each tier's `read_scope`. The default is
  `ancestors` (only the activation chain) when auth is required, and `all`
  when it is not. Auth is required on the default (no `--insecure`) path.
- **Writes** are gated by each tier's `write_scope`. The default is `own` for
  the identity tier (writer must own the target layer), and `service-only` for
  ancestor tiers (only `service` or `engine-autonomous` principals may write). A
  tier may instead be set `explicit`, which gates each layer in it behind a
  per-layer grant list. This is how an authority/policy layer names designated
  editors — see [Explicit and group-scoped editors](#explicit-and-group-scoped-editors).
- **Session creation** validates requested selectors against each tier's
  `activate_scope`. The default `mapped` rejects any selector value not
  derivable from the authenticated identity.

Per-tier policies are stored in `_registry.db` and managed via
`elastane policy {set,get,list,delete}`. The `Tier-Level AC` section below
covers the scope dimensions and enforcement points in detail.

Not all operations are user-initiated writes to a layer. Operations are
classified into categories that determine how access control applies.

## `AuthenticatedUser` Flow

The `AuthenticatedUser` type is the stable contract between authentication and
all downstream logic. Handlers never know how the user was authenticated.

An incoming HTTP request passes through three stages:

1. **`auth_middleware`** extracts the `Authorization: Bearer <token>` header,
   computes the SHA-256 hash of the raw token, and looks up the hash in the
   registry's `_TokenEntry` nodes (filtering out revoked entries). On a match,
   it constructs an `AuthenticatedUser` from the `TokenRecord`'s identity field
   and inserts it into the request's axum extensions. Requests without a valid
   token receive 401.

2. **`session_create`** (optional) resolves the authenticated identity into
   layer selectors using `resolve_identity_selectors()`, merges those selectors
   into the activation context, resolves active layers, and picks the
   least-authoritative layer as the session's `writable_layer_id`. The result
   is stored in a `SessionState` keyed by session ID.

3. **`check_write_authorization`** runs on every mutation. When auth is not
   required (operator passed `--insecure` and the endpoint is in the
   `auth_with_insecure_opt_out` set) and no authenticated user is present, the
   write is allowed. With a session, the target layer is compared against the
   session's pre-computed `writable_layer_id`. Without a session, the writable
   layer is resolved from the identity on the fly. A mismatch returns 403. When
   the resolved own-tier layer does not exist yet, the write creates it rather
   than failing — see [First-write layer provisioning](#first-write-layer-provisioning).

### OIDC / JWT authentication path

Stage 1 above (`auth_middleware`) accepts either a static API key or an
OIDC-issued token, and both paths end at the same `AuthenticatedUser`. The
difference is how the token is verified before that struct is built.

- **Token-shape selection.** `auth_middleware` (sharing
  `validate_bearer_and_attach` in `elastane-cli`'s `serve.rs`) inspects the
  bearer token. `looks_like_jwt` returns true for a three-segment string whose
  JWT header decodes; when any OIDC issuer is configured, such a token is
  validated as a JWT. Otherwise the token is hashed and looked up as a static
  API key. If the static lookup fails and an introspection-mode issuer is
  configured, the token is tried via introspection. Static keys carry no dots,
  so they never collide with the JWT path — the two mechanisms coexist without
  ambiguity.

- **Local JWT validation.** `OidcValidator::validate` (in `elastane-cli`'s
  `oidc/validate.rs`) matches the token's `iss` to a configured issuer and
  rejects untrusted issuers. It enforces an asymmetric-only algorithm
  allow-list — `alg: none` and HMAC are rejected, closing the
  algorithm-confusion attack where an attacker HMAC-signs a token using the
  issuer's public key as the shared secret. The signing key is resolved from
  the JWKS cache (`JwksCache`): keys are fetched via OIDC discovery, matched by
  `kid`, cached with background refresh, and re-fetched once on an unknown
  `kid` to absorb key rotation. The JWKS HTTP client disables redirect
  following as SSRF hardening. The validator then verifies the signature and
  the `iss` / `aud` / `exp` / `nbf` claims, checks `iat` against the allowed
  clock skew, enforces the per-issuer maximum-lifetime cap, and checks the
  `jti` denylist.

- **Opaque-token introspection.** For issuers configured in introspection
  mode, `OidcValidator::introspect` validates the token by calling the
  configured RFC 7662 endpoint instead of verifying a signature locally.
  Positive responses are cached with a TTL bounded by the token's `exp` and a
  configured maximum, so the IdP round trip is not paid on every request.
  Revocation is delegated to the IdP, which reports current token state on each
  call. The introspection client credentials are resolved from an environment
  variable or the system keychain and are never stored as plaintext on disk.

- **Same contract.** Both JWT paths derive the identity, `principal_type`, and
  `attributes` through the per-issuer claim-mapping rules (`extract_identity`,
  `derive_principal_type`, `extract_attributes` in `elastane-cli`'s
  `oidc/claims.rs`) and return the same `AuthenticatedUser` a static key
  produces. Session creation, scope resolution, and write authorization are
  unchanged. The one observable difference: JWT claims populate `attributes`
  (e.g. `groups`), which activates the attribute→selector resolution described
  under [Identity selector resolution](#identity-selector-resolution) — the
  pipeline static API keys leave inert because they populate only `identity`.

- **Claim-mapping defaults.** The identity claim defaults to `email` and
  requires `email_verified = true`; `sub` and `preferred_username` are
  selectable alternatives and are stored issuer-qualified (`{iss}#{value}`)
  because they are unique only within their issuer. `principal_type` defaults
  to `Interactive`; `Admin` elevation is opt-in per issuer, so an OIDC token
  can never reach the `/admin/*` plane unless an admin claim rule is explicitly
  configured. Only allow-listed claims populate `attributes`, which keeps an
  unanticipated claim from silently activating layers.

#### Trust configuration

Per-issuer trust config — allowed issuers, expected audience, JWKS/discovery
URL, the audience-required toggle, identity-claim choice, attribute allow-list,
principal-type rules, validation mode, and maximum accepted lifetime — lives in
`_registry.db` and is managed through the admin plane and the
`elastane idp {set,get,list,delete}` commands. This mirrors how token, identity,
and tier-policy state are stored: it travels with database backups and needs no
separate config file. The config is read at startup and held read-only for the
server's lifetime, so a restart picks up changes.

An issuer may also carry browser-login (OAuth Authorization Code) client config
for the operator UI: `elastane idp set <issuer> --discovery-url ... --client-id
<id> [--client-secret-env <ENV>] [--redirect-url <url>] [--scope openid ...]`.
Browser login requires a discovery key source so the authorize and token
endpoints can be resolved. `--client-secret-env` names the environment variable
holding the client secret; the secret itself is never stored on disk. Omit it for
a public (PKCE-only) client. See [Browser sessions](#browser-sessions-operator-ui).

For an operator setup walkthrough — configuring an IdP, the provider-specific
values for Google, Okta, and Auth0, and the matching `elastane idp` commands —
see [operations/oidc-setup.md](../operations/oidc-setup.md).

### Revocation and token lifetime

Self-contained JWTs cannot be revoked by a registry lookup the way static keys
can, so the committed posture is **short-lived tokens**: for locally-verified
JWTs, revocation latency equals the token lifetime, and deployments configure
their IdP to issue minutes-scale access tokens. Three mechanisms harden this:

- **Maximum accepted lifetime.** Each issuer may set a hard-max bound; the
  validator rejects any token whose `exp - iat` exceeds it, capping the exposure
  window even when an IdP mints long-lived tokens. The check requires the `iat`
  claim.

- **`jti` denylist.** An admin can revoke a specific still-valid token by its
  `jti`. The validator checks a denylist in `_registry.db` (the
  `_OidcJtiDenylistEntry` nodes) — the same per-request registry lookup static
  keys already use. The denylist is bounded to revoked-but-not-yet-expired
  entries, garbage-collected once past `exp`, and requires the `jti` claim to be
  present. It is managed via the admin endpoint `/admin/idp/revoke` (listed by
  `/admin/idp/revocations`) and the `elastane idp revoke <issuer> <jti>` /
  `elastane idp revocations` CLI.

- **Introspection delegates revocation.** Introspection-mode issuers report
  current token state on every call (within the cache TTL), so they need no
  denylist; revocation is the IdP's responsibility.

### Client credential resolution (`elastane connect`)

The static `ELASTANE_API_KEY` / keychain chain (`resolve_credential`) remains
the zero-config default and is the path service and CI principals use. To
interoperate with the short-lived-token posture, `elastane connect` also
supports a configured **credential command** — set via the
`ELASTANE_CREDENTIAL_COMMAND` environment variable or
`[defaults] credential_command` in `.elastane.toml`. When set, `connect` runs
the command to fetch a token and re-resolves it on token expiry or an HTTP 401,
retrying the request once with the freshly minted token (`CredentialRefresher`
in `elastane-cli`'s `credential.rs`, wired into the remote transport's
401-retry path). This keeps interactive sessions alive across short token
lifetimes without embedding an OAuth client in `connect`.

### Browser sessions (operator UI)

The operator UI is an off-by-default build: it compiles into `elastane serve`
only under the `ui` Cargo feature. When built, the server renders inspection pages
same-origin. A browser does not attach an `Authorization` header to a page
navigation, so those pages authenticate with a cookie instead of a bearer header.

The cookie is a credential *carrier*, not a second authorization surface. Its value
is an opaque, server-side session id — never the credential. On each request the
UI middleware resolves the cookie to the same `AuthenticatedUser` the bearer path
produces, then runs the ordinary read path. No `read_scope` or retired-filtering
logic is re-derived for the UI, so a rendered read shows exactly what an equivalent
`memory_search` in the same session would. The cookie is set `HttpOnly` (off page
JavaScript), `SameSite=Lax`, and `Secure` when the request arrives over HTTPS
(detected via `X-Forwarded-Proto: https`, so a local HTTP dev instance still
works).

Two login shapes end at the same identity:

- **Token exchange.** `POST /ui/login` takes a bearer credential the operator pastes
  — a static key, a JWT, or an opaque token. It is validated by the same path the
  data plane uses, and on success the server sets the session cookie. This covers
  every deployment.
- **OIDC Authorization Code.** `GET /ui/login/oidc?issuer=<iss>` redirects to the
  IdP with PKCE, a CSRF `state`, and a nonce. The IdP redirects back to
  `GET /ui/callback`, which exchanges the code for tokens, validates the ID token
  (audience = the client id, plus the nonce), and sets the session cookie. This
  reuses the same claim-mapping and JWKS validation the bearer JWT path uses.

Under `--insecure` the UI inherits the data plane's unauthenticated posture rather
than defining a bypass of its own. v1 is read-only, so browser requests are GETs and
the CSRF surface is minimal; the only state-changing form is logout.

The session tracks the underlying identity's revocation rather than floating free.
A token-exchange session re-resolves its stored bearer credential every request, so
a revoked static key or expired JWT ends it. An OIDC session lives until the ID
token's `exp` and is dropped early if the ID token's `jti` is revoked.

### Key types

| Type | Crate | File | Purpose |
|------|-------|------|---------|
| `AuthenticatedUser` | elastane-core | `src/auth.rs`  | Identity + attributes from auth middleware |
| `PrincipalType`     | elastane-core | `src/auth.rs`  | `Interactive`, `Service`, `EngineAutonomous`, `Admin`. Determines which scopes a token satisfies. |
| `Credential`        | elastane-core | `src/auth.rs`  | Client-side credential (bearer token) |
| `TokenRecord`       | elastane-core | `src/auth.rs`  | Stored token metadata (never raw material) |
| `SessionState`      | elastane-cli  | `src/serve.rs` | Pre-computed writable layer and activation |
| `TierPolicy`        | elastane-core | `src/policy.rs` | Per-tier `activate_scope` / `read_scope` / `write_scope` |
| `_TierPolicyEntry`  | elastane-core | registry | Persisted policy node in `_registry.db` |
| `LayerGrant`        | elastane-core | `src/registry.rs` | An explicit grant on one layer (grant ID + capability + match tuple + audit fields) |
| `GrantCapability`   | elastane-core | `src/registry.rs` | What a grant authorizes: `Write`, `Certify`, or `PagePublish` |
| `GranteeKind`       | elastane-core | `src/registry.rs` | `Identity` or `Attribute` — how a grant names its grantee |
| `_LayerGrantEntry`  | elastane-core | registry | Persisted write-grant node in `_registry.db` |
| `WriteProvenance`   | elastane-timeline | `src/types.rs` | Matched-grant provenance snapshotted on a changelog entry for an explicit-grant write |
| `OidcValidator`     | elastane-cli  | `src/oidc/validate.rs` | Validates OIDC tokens (local JWT or introspection) into `AuthenticatedUser` |
| `OidcConfig` / `IssuerConfig` | elastane-cli | `src/oidc/config.rs` | In-memory per-issuer trust config (keyed by issuer) |
| `JwksCache`         | elastane-cli  | `src/oidc/jwks.rs` | Cached, kid-matched JWKS with rotation refresh |
| `_OidcIssuerEntry`  | elastane-core | registry | Persisted per-issuer trust config in `_registry.db` |
| `_OidcJtiDenylistEntry` | elastane-core | registry | Revoked-but-not-yet-expired `jti` entries in `_registry.db` |

### Key functions

| Function | Crate | File | Purpose |
|----------|-------|------|---------|
| `auth_middleware` | elastane-cli | `src/serve.rs` | Validates bearer tokens, inserts `AuthenticatedUser` |
| `admin_auth_middleware` | elastane-cli | `src/serve.rs` | Gates `/admin/*`. Bootstrap path is `/admin/token/create`, accessible without auth only when the registry holds zero active admin tokens; otherwise requires a token whose principal type is `Admin`. |
| `resolve_identity_selectors` | elastane-core | `src/auth.rs` | Maps identity to layer selectors (3-level resolution) |
| `resolve_identity_writable_layer` | elastane-cli | `src/serve.rs` | Picks the writable layer from resolved selectors |
| `check_write_authorization` | elastane-cli | `src/serve.rs` | Enforces write authorization on every mutation; returns the matched grant's provenance for the `explicit` path |
| `check_write_scope_policy` | elastane-cli | `src/serve.rs` | Enforces the target tier's `write_scope` (own / service-only / explicit-grant match) |
| `check_page_write_authorization` | elastane-cli | `src/serve.rs` | Authorizes a page tool that writes a layer: the layer's write-scope check, or a `page_publish` grant on it |
| `grant_matches` | elastane-cli | `src/serve.rs` | Tests whether an authenticated user matches a layer write grant (identity or attribute) |
| `evaluate_activation_selectors` | elastane-core | `src/policy.rs` | Enforces `activate_scope` during session creation |
| `filter_layers_by_read_scope` | elastane-core | `src/policy.rs` | Filters the active layer set by each tier's `read_scope` |
| `resolve_effective_policy` | elastane-core | `src/policy.rs` | Returns explicit policy if set, else computes defaults from tier position + auth state |
| `hash_token` | elastane-core | `src/auth.rs` | SHA-256 hex digest for token storage/lookup |
| `resolve_credential` | elastane-core | `src/auth.rs` | Client-side credential resolution (env var + keychain) |
| `looks_like_jwt` | elastane-cli | `src/serve.rs` | Token-shape test selecting the JWT vs static-key path |
| `OidcValidator::validate` | elastane-cli | `src/oidc/validate.rs` | Local JWT signature + claim verification |
| `OidcValidator::introspect` | elastane-cli | `src/oidc/validate.rs` | RFC 7662 introspection for opaque tokens (cached) |
| `extract_identity` / `derive_principal_type` / `extract_attributes` | elastane-cli | `src/oidc/claims.rs` | Map verified claims into `AuthenticatedUser` |
| `resolve_credential_command` / `CredentialRefresher::fetch` | elastane-cli | `src/credential.rs` | Resolve and run the `connect` credential command on expiry/401 |

### Identity selector resolution

Resolution follows three levels in priority order:

1. **Convention-based default.** The identity tier, which is least-authoritative
   tier in the hierarchy, gets the user's identity string as its selector value.
   For example, if the identity tier is `contributor` and the identity is
   `alice@corp.com`, the selector is `contributor = "alice@corp.com"`.

2. **Override mappings.** Explicit identity-to-selector entries in the registry's
   `_IdentityMapEntry` nodes. If an override key matches the identity tier name,
   it replaces the convention entry; otherwise it adds a new selector. Mappings
   are managed using `elastane identity map` command.

3. **Attribute mappings.** Rules mapping auth attributes to selector keys through
   `_AttributeMapEntry` nodes. For each rule, values from `user.attributes[attribute_name]`
   extend the selector set. Only relevant when the auth protocol provides attributes.
   API keys currently populate only `identity`. Mappings are managed using the
  `elastane identity map-attribute` command.

## First-Write Layer Provisioning

A database created by `elastane init` or `elastane db create` has a tier
hierarchy but no layer instances. Rather than requiring a separate provisioning
step, the **first write lazily provisions the principal's own writable layer**.
When a write resolves its writable layer and that layer does not exist yet, the
write creates it instead of erroring.

- **Convention-derived identity, never a user-chosen name.** The created layer is
  the identity-tier (least-authoritative) layer, keyed by the same selector
  convention as every other layer: `<identity_tier> = "<identity>"`, honoring
  override and attribute mappings (see [Identity selector
  resolution](#identity-selector-resolution)). For authenticated and session writes
  the identity is the authenticated user. For local and no-session writes it is
  the actor Elastane already resolves for provenance — `ELASTANE_USER` →
  `$USER`, with a fixed `"local"` fallback when no OS user resolves. Because the
  selectors follow the convention, a later write resolves the same layer; the
  create happens once and is idempotent.

- **Authorization-gated to the principal's own layer.** Creation runs inside
  `check_write_authorization` and is limited to the layer the principal's
  `write_scope = own` already authorizes. A write targeting an
  ancestor tier whose layer is absent stays a loud error and is **never**
  auto-created — ancestor tiers remain `service-only`. Provisioning of
  consensus-materialization target layers in shared ancestor tiers is a separate
  system-autonomous path and is out of scope here.

- **Announced, not silent.** Creating the first layer also locks the tier
  hierarchy (see the `Tier lock` row under Infrastructure operations below), so
  it is surfaced: an info-level server log line, and a one-line CLI notice
  (`Created writable layer <id> in tier <tier>.`). It is expected behavior, so
  it is info-level, not a warning.

- **Dry-run creates nothing.** `ingest-docs --dry-run` and the server's `dry_run`
  batch path resolve and report the layer that *would* be created without
  creating it, so a preview never predicts a spurious "no writable layer"
  failure.

All four write paths (local ingest, no-session server, session, and MCP) share a
single get-or-create seam, so this behavior cannot drift apart between them.

## Operation Classes

### 1. System-autonomous operations

Operations triggered by a user write but executed by the engine, writing to
layers the triggering user does not own.

These are exempt from user access control, since the engine is the actor. They
write to shared ancestor layers as a consequence of consensus detection; the
user did not explicitly choose to write there. Requiring the triggering user to
have write access to the target layer would prevent consensus from working.

Consensus materialization runs automatically only when the write's destination
tier has `auto_materialize` on. This control is off by default, so no write
triggers automatic promotion until an operator turns it on. Manual materialization
is unaffected. See
[workflows/automatic-promotion.md](../workflows/automatic-promotion.md).

| Operation | Description | Actor | Source |
|-----------|-------------|-------|--------|
| Consensus materialization | User writes to own layer; engine detects consensus and materializes to the nearest shared ancestor | Caller-provided actor string | `layer_stack.rs`: `materialize_by_consensus()` |
| Cascading materialization | A materialization write triggers consensus detection at the next tier, potentially materializing to a higher ancestor | Same actor as the triggering materialization | `layer_stack.rs`: `materialize_by_consensus()` cascade loop |
| Re-materialization | User updates own layer; engine updates the materialized entity in the shared ancestor if consensus still holds | Caller-provided actor string | `layer_stack.rs`: `rematerialize_on_update()` |
| Retirement on consensus break | User updates own layer; engine sets `retired_at` on the materialized entity in the shared ancestor if consensus no longer holds | Caller-provided actor string | `layer_stack.rs`: `rematerialize_on_update()` |

### 2. Infrastructure operations

Operations that write to system databases or registry state, not to user-owned
layers.

These are outside the layer access control model. Layer AC governs who can write
to which layer, but these operations write to `_registry.db` or the timeline
(`_timeline.grafeo`), which are not layers and have no per-user ownership concept.

| Operation | Description | Source |
|-----------|-------------|--------|
| Timeline changelog writes | Every audited data write stages a `ChangelogEntry` with actor, layer, action, and before/after snapshots in its layer's outbox. The entry commits with the data, and a copier then writes it to `_timeline.grafeo`. Some writes are audit-only or exempt. See [Audit](audit.md) | `layer_stack.rs`: `record_timeline_entry()`, `write_transaction.rs` |
| Legacy tier auto-assignment | On startup, unclassified layers are assigned to the `legacy` tier in `_registry.db` | `database_manager.rs` |
| Tier lock | On first data write, the tier hierarchy is locked in `_registry.db` to prevent structural changes | `database_manager.rs`: `create_layer()` |
| Database auto-creation | On first layer access, the layer database directory and `_registry.db` are created | `database_manager.rs`: `open_with_registry()` |

### 3. Config-driven automation

Automated operations that authenticate as a configured identity and follow the
same access control rules as interactive users.

These are subject to normal user access control. A scheduled sync or commit
ingestion writes to a specific layer under a specific identity; the same rules
apply as if a human made the request.

| Operation | Description | Actor | Source |
|-----------|-------------|-------|--------|
| Commit ingestion via hook/cron | Writes the layer that the routing rules pick for the checked-out branch. With no rules, or no matching rule, it writes the principal's own identity layer. A shared-tier target also passes the tier's `write_scope` | The run's authenticated identity (remote) or the local OS user (local) | `ingest_commits.rs`, `ingest_route.rs`, `routing.rs`, `hooks.rs` |
| Scheduled sync | Writes to the target layer using the connection's authenticated identity | Connection's authenticated identity | `sync.rs` |

### 4. Implicit consequences

Side effects of an already-authorized write that occur on the same layer the
user already has access to.

No separate access control check is needed. These are engine-owned
transformations of data the user already wrote, targeting the same layer the
original write was authorized for.

| Operation | Description | Source |
|-----------|-------------|--------|
| Re-embedding on `memory_update` | Engine re-generates the embedding vector when the update supplies new content (or a rescan redacts the stored body), writing to the same layer. An update without content keeps the vector | `serve.rs`: `memory_update` handler |
| Provenance metadata | `_provenance_*` properties written by the engine as part of materialization, sync, or internalization | `layer_stack.rs`: `do_materialize()`, `promote_by_consensus()` |

## Deployment Model for Shared-Tier Ingestion

Ingestion routing lets a run write a shared tier. See
[workflows/branches-and-worktrees.md](../workflows/branches-and-worktrees.md)
for the rules and flags. This section states what authorizes such a run, and
where the trust boundary sits.

**Routing chooses a target. Write authorization decides whether the write
is allowed.** A routed run resolves its target before it writes anything. A
target outside the identity tier always passes the tier's `write_scope`
check. The check runs for dry runs too. A refused run writes nothing and
moves no catch-up state. The error names the remedies: a service token, a
grant from `elastane policy grant`, or `--target-tier` with the principal's
own tier. Source: `crates/elastane-cli/src/routing.rs`.

- **Service tokens write shared tiers.** Ancestor tiers default to
  `service-only`. CI and other unattended jobs run under a token created
  with `--principal-type service`. An interactive token is refused. A tier
  set to `explicit` admits only a principal with a matching write grant on
  the layer. No principal type bypasses it.
- **Run shared-tier ingestion on protected branches only.** The checkout
  chooses three inputs to routing: `default_branch`, the selectors, and
  `[ingest.target]`. They all come from the repo's `.elastane.toml`. A branch
  author controls that file on their own branch. A CI job that ingests every
  pushed branch under a service token therefore lets a branch author steer
  which layer in the tier it writes. Restrict the job to protected
  branches. Have the job pass `--branch` itself, so the branch name comes
  from the job's config and not from the checkout.
- **Map the CI identity with `identity map`.** A CI token has no identity
  mapping by default. Its session then rejects the repo's requested
  selectors, because the default `activate_scope` is `mapped`. Run
  `elastane identity map IDENTITY KEY=VALUE` to give the token the one
  selector it needs. The alternative is to set `activate_scope` to `all` on
  the tier named after the selector key. That lets the checkout request any
  value for the key, and so pick any layer in that tier. Prefer the mapping.
- **Write authorization is the trust boundary, not routing.** A principal who
  may write a layer can already write it directly with `memory add`. Routing
  adds no new write path. It only lets the checkout steer among the layers
  the principal may already write.
- **Auth-off and local mode are one trust domain.** `write_scope` is not
  checked when auth is off. That covers local mode, which opens the database
  directly, and a server run with `--insecure` on the data plane. Every
  developer's run on the default branch then writes the shared tier, and
  the interactive-versus-service split above does not hold. Use auth-off
  only where everyone who can reach the database may write every layer.

A stale binary does not honor routing. In local mode, a hook pinned to an
older `elastane` writes the identity layer. Against a server, once a rule
targets a non-identity tier, the server refuses an ingesting client that
sends no routing input.

## Adding a New Operation

When adding an operation that writes data, classify it by asking these
questions in order:

1. **Does it write to a layer the requesting user owns?** Normal user
   operation. `check_write_authorization()` applies automatically.

2. **Does it write to a system database (`_registry.db`, `_timeline.grafeo`)
   rather than a layer?** Infrastructure operation. No layer AC applies.
   Add it to the infrastructure inventory above.

3. **Is it triggered by a user write but writes to a different layer
   (e.g., a shared ancestor)?** System-autonomous operation. The engine is the
   actor — pass an appropriate actor string, not the triggering user's identity,
   to the mutation function. Add it to the system-autonomous inventory above.

4. **Is it a side effect that writes to the same layer the user's write was
   authorized for?** Implicit consequence. No separate AC check is needed.
   Add it to the implicit consequences inventory above.

5. **Is it a page tool that writes a layer other than the caller's own?**
   (`page_publish`, or `page_rename`, `page_delete` and `page_restore` with a
   named `layer`.) It passes `check_page_write_authorization()`: the caller
   passes the target layer's ordinary write-scope check, or holds a
   `page_publish` grant on it. That grant authorizes all four page tools on the
   layer, not only publishing, and no other write.

If an operation does not fit any of these categories, it likely requires a new
AC mechanism and should be discussed in a proposal before implementing.

## Tier-Level AC

The minimal write-to-own-layer model is the default for the identity tier; for
ancestor tiers and other policy decisions, each tier carries an explicit
`TierPolicy` with three scope dimensions. Policies are stored in
`_registry.db` and managed via `elastane policy {set,get,list,delete}`.

### Scope dimensions

- **`activate_scope`** — which selector values a session may request.
  - `mapped` (default): requested selectors must be a subset of the identity-
    derived selectors. Any other value rejects the session at
    `evaluate_activation_selectors()`.
  - `all`: any selector value is accepted. Used for tiers that intentionally
    let users opt into ancestor scopes.
  - `explicit`: not yet implemented (see below).

- **`read_scope`** — which layers are visible during reads.
  - `ancestors` (default when auth is required): only layers in the
    activation chain are visible. `filter_layers_by_read_scope()` drops the
    rest before the search executes.
  - `all` (default when auth is not required): no read filtering.
  - `explicit`: not yet implemented.

- **`write_scope`** — who may write to a layer in this tier.
  - `own` (default for the identity tier): the writer's identity-derived
    writable layer must match the target layer.
  - `service-only` (default for ancestor tiers): only tokens whose
    `principal_type` is `Service` or `EngineAutonomous` may write here. This
    is what allows hooks and CI to ingest into project/team/shared layers
    while still blocking interactive users from writing past their own layer.
  - `explicit`: writes to a layer in this tier are allowed only for a principal
    that matches a per-layer write grant. Grants name an identity or an
    attribute value (a group). No principal type bypasses a grant. This is the
    scope authority/policy layers use to name their editors — see [Explicit and
    group-scoped editors](#explicit-and-group-scoped-editors).

### Default resolution

`resolve_effective_policy()` returns the explicit policy if one is stored,
and otherwise computes defaults from the tier's position in the hierarchy and
whether auth is required. The default-deployment value is `auth_required = true`;
the `auth_required = false` branch only fires under `--insecure` for endpoints
in the `auth_with_insecure_opt_out` set.

- `activate_scope`: always `mapped`.
- `read_scope`: `ancestors` when auth is required, `all` when not.
- `write_scope`: `own` for the identity tier, `service-only` for every other
  tier.

### Enforcement points

| Stage | What runs |
|-------|-----------|
| Session creation | `evaluate_activation_selectors()` checks `activate_scope` against the requested selector set; `filter_layers_by_read_scope()` reduces the activation set before it's stored on `SessionState`. |
| Reads | The session's pre-filtered layer set is what queries see; no per-request check is needed. |
| Writes | `check_write_authorization()` resolves the writable layer; `check_write_scope_policy()` then checks the target tier's `write_scope` against the principal type. |

### System-autonomous and infrastructure operations

Tier-level AC applies only to user-initiated writes. The four operation
classes from above retain their exemptions:

- **System-autonomous operations** are engine-actor writes, exempt from layer
  AC entirely.
- **Infrastructure operations** target system databases, not layers, and have
  no tier.
- **Config-driven automation** authenticates as a configured identity and is
  subject to the same policy lookup as a human request — typically with a
  service-type token that satisfies `service-only` write scopes on ancestor
  tiers.
- **Implicit consequences** ride on an already-authorized write and do not
  re-check.

### Not yet implemented

`write_scope = explicit` is implemented (see [Explicit and group-scoped
editors](#explicit-and-group-scoped-editors)). The `explicit` variant of
`activate_scope` and `read_scope` is still parsed but rejected at runtime.
General per-identity write/read overrides that don't fit the tier or the
per-layer grant model are out of scope; the policy unit is a tier, and grants
are reserved for a small set of authority layers rather than a per-user ACL.

## Explicit and Group-Scoped Editors

Most tiers are all-or-nothing per identity: you write your own layer (`own`) or
you must be a service principal (`service-only`). Some knowledge, though, is
authored directly and may be edited only by specific people. "Terraform is the
IaC tool" should be revisable only by the infrastructure team. `write_scope =
explicit` supplies this: a named set of identities, or an attribute-matched
group, may edit a specific layer while everyone else is refused.

### Authority layers, not knowledge layers

Explicit grants target **authority/policy layers** — directly-authored layers
that host [decrees](#decrees). They are never applied to consensus-participating
source layers. This boundary is deliberate. Consensus counts independent
attestations across distinct owned source layers; letting a group co-write a
shared *knowledge* layer would collapse N attestations into one mutable store and
destroy the signal consensus measures. A granted layer is authored directly and
is not a consensus target, so the consensus invariant stays intact.

Because authority layers are few — a handful of policy tiers — per-layer grants
stay well clear of the per-user, per-layer ACL blow-up that the tier model exists
to avoid. Grants are for a small set of authority layers, not a general ACL
system.

### Grant storage

A grant is a node stored in `_registry.db`, alongside tokens, identity mappings,
and tier policies. It is runtime-queryable and editable without a restart. Each
grant carries:

- `grant_id` — a stable UUID that survives revocation, so historical audit
  records stay intelligible after the grant is gone.
- `layer_id` — the single authority layer the grant authorizes.
- `grantee_kind` — `identity` or `attribute`.
- `grantee_key` / `grantee_value` — the match tuple (see below).
- `created_at` / `created_by` — the server-derived administrator who created it.

The uniqueness tuple is `(capability, layer_id, grantee_kind, grantee_key,
grantee_value)`, so creating the same grant twice is idempotent and returns the
existing `grant_id`. Each grant carries a `capability` that names what it
authorizes:

- `write` — ordinary writes to the layer: decree create, revise, and clear. This
  is the default when a request omits the capability.
- `certify` — certification and revocation on the layer, and nothing else. See
  [Certification](#certification).
- `page_publish` — the page tools on the layer, and nothing else. It lets the
  grantee publish a page into the layer (`page_publish`), and also rename,
  delete and restore pages in it (`page_rename`, `page_delete`, `page_restore`
  with a named `layer`). It confers no `memory_add`, `memory_update` or other
  write, and it needs no `write=explicit` tier policy. See [Page
  publishing](#page-publishing).

The three are independent. A `write` grant confers no certification power, a
`certifier` grant confers no write power, and a `page_publish` grant confers
neither. No principal type holds any of them implicitly.

### Identity and attribute grants

- An **identity grant** matches the authenticated identity directly. Its
  `grantee_key` is the reserved literal `identity` and its `grantee_value` is the
  identity string (for example `alice@corp.com`).
- An **attribute grant** matches a value under a named attribute key. Its
  `grantee_key` is the attribute key (for example `groups`) and its
  `grantee_value` is the value to match (for example `infra`). "Group grant" is
  the common description, but storage and matching use the general attribute form
  rather than a hard-coded `groups` claim.

Matching (`grant_matches`) checks the identity string for identity grants and the
`AuthenticatedUser.attributes` map for attribute grants. Only attribute-providing
protocols populate `attributes` — see the [OIDC / JWT authentication
path](#oidc--jwt-authentication-path). A static API key carries no attributes, so
it can satisfy identity grants only; attribute grants become live under OIDC.

### Enforcement and composition

`check_write_scope_policy` resolves the target layer's tier policy and, for an
`explicit` scope, admits only a principal that matches a grant on that layer. The
three write scopes remain mutually exclusive:

- `own` authorizes only the principal's personal writable layer.
- `service-only` authorizes `Service` and `EngineAutonomous` principals.
- `explicit` authorizes only a matching identity or attribute grant.

No principal type implicitly bypasses `explicit`. An administrator may *manage*
grants but may *edit* an explicitly protected layer only when separately granted.
A service identity likewise needs its own grant. This keeps a marked-`explicit`
layer meaningful: there is no hidden universal-writer path. (System-autonomous
engine writes — consensus materialization and the like — remain exempt from user
write-scope enforcement as always; that exemption does not turn an ordinary
decree edit into a system-autonomous operation.)

### An additional target, not a new default

A grant adds an explicitly-named write target. It does not change the principal's
default `writable_layer_id` or session activation. `check_write_authorization`
routes an `explicit` (or `service-only`) target straight through on a matching
grant, without the personal writable-layer comparison that `own` still requires.
A write that omits a target continues to select the personal writable layer, so
an authority-layer edit cannot happen by accident — the request must name the
layer. `memory update`, `clear-decree`, and similar operations pick their target
copy by one rule: a given `layer` wins, else your writable layer's copy, else, for
update only, the only visible holder. They then apply the same grant check. Delete
and clear-decree never fall back to another holder.

A grant does not reach ingested content. `memory update` and `memory delete`
refuse every ID that starts with `ingest:`, `wiki:page:` or `page:`, whatever the
caller's grants. An operator removes ingested content with `elastane retire`. Its
remote form is `POST /admin/retire`, behind `admin_auth_middleware`, so it needs
an admin token and no layer grant. That endpoint is a destructive write on the
token's surface. Two bounds keep it acceptable: one call acts on one page or on a
list of IDs and marks at most 1000 nodes, and it only soft-marks, so
`db gc revive` on the database's host undoes it. It has no source target, since
a whole source is bulk work that runs on the database's host. Its audit actor is
`retire:` followed by the verified token identity.

### Audit

Every authority-layer edit is recorded in the timeline, with the exceptions
listed in [Audit](audit.md). The actor is always
derived server-side from the verified `AuthenticatedUser.identity`; a
caller-supplied `actor` is never trusted for attribution. A write authorized by
a grant additionally snapshots a `WriteProvenance` on the changelog entry: the
acting `principal_type`, the stable `grant_id`, and the match tuple
(`grantee_kind` / `grantee_key` / `grantee_value`). Snapshotting the tuple keeps
a historical entry intelligible even after the grant is revoked.

The registry records less than the timeline. Grant creation and revocation are
not timeline entries. A grant row keeps `created_by` and `created_at`, the
server-derived administrator and the time. A revoke deletes the row, so a
revoked grant leaves no record of its own. Its `grant_id` and match tuple
survive only in the `WriteProvenance` of entries that the grant authorized.
Token and policy changes record nothing.

### Management

Grants extend the `elastane policy` surface and its admin API. `write=explicit`
is a tier policy, so it is set on the authority *tier*; grants are then attached
to individual authority *layers* in that tier:

```bash
# Set the scope on the authority tier (here `shared`).
elastane policy set    shared write=explicit
# Attach editors to a specific layer in it (here `infra-policy`).
elastane policy grant  infra-policy --attribute groups=infra
elastane policy grant  infra-policy --identity alice@corp.com
elastane policy grants infra-policy
elastane policy revoke infra-policy --attribute groups=infra
```

`--capability` selects what the grant authorizes. It defaults to `write`; pass
`--capability certify` to grant certification instead. A `certify` grant needs no
`write=explicit` tier policy and may target any layer holding facts, including a
shared consensus layer:

```bash
# Let the infra group certify facts in the shared `team:infra` layer.
elastane policy grant  team:infra --capability certify --attribute groups=infra
elastane policy revoke team:infra --capability certify --attribute groups=infra
```

`--capability page_publish` lets an agent publish wiki pages into a layer. The
grant also authorizes renaming, deleting and restoring pages in that layer, not
only publishing, so grant it to a principal you trust with the whole page set of
the layer:

```bash
# Let the curators publish, rename, delete and restore pages in the `wiki` layer.
elastane policy grant  wiki --capability page_publish --attribute groups=curators
elastane policy revoke wiki --capability page_publish --attribute groups=curators
```

`--identity` and `--attribute key=value` are mutually exclusive; exactly one is
required. Remote grant management requires an authenticated `Admin` principal,
matching the rest of the policy surface, and responses include the stable
`grant_id` and full match tuple. See [Admin API](admin-api.md).

Revoke every `page_publish` grant before rolling the server back to a release that
predates the capability. An older server reads every grant row of a layer when it
checks a write or a certification, and it fails on a capability it does not know.
A release that skips an unknown capability with a warning, and never treats it as
authority, loads such a row without harm.

### Page publishing

A page tool that writes a layer other than the caller's own writable layer is
authorized by one check, `check_page_write_authorization`. The caller passes when
either holds:

- It passes the target layer's ordinary write-scope check: `own` for its personal
  layer, `service-only` for a `Service` principal, or a matching `write` grant
  under `explicit`.
- It holds a `page_publish` grant on the layer. The grant is checked apart from
  `write_scope`, as a `certify` grant is, so it works on a `service-only` or
  `explicit` tier alike.

An administrator gets nothing implicitly, and a service principal keeps the
write-scope path. A write that a grant authorized records the grant's
`WriteProvenance` on the timeline, as any grant-authorized write does.

`page_publish` copies the live version of a page from one layer into another as a
unit. It never creates a layer: the target must exist, except that a caller's own
writable layer is created on its first write. A destructive page tool aimed at
another layer names that layer, and never falls back to another holder.

### Layer deletion

Deleting a layer removes its attached grants as an explicit part of the
operation, so no authorization record orphans behind a layer that no longer
exists. A grant cannot be attached to a nonexistent layer in the first place —
grant creation rejects an unknown layer.

## Decrees

A **decree** is a fact that is true by fiat in a context. It wins resolution the
moment it is seeded, and — at binding strength — cannot be contradicted by a
lower-authority write or internalization. Decrees are how an organization seeds
policy and best practice: a company name, "S3 buckets must not be public,"
"Terraform is the infrastructure-management tool."

### What a decree is

A decree is an ordinary fact node in an authority layer carrying a reserved
`_decree_strength` property. Its presence marks the node a decree; its value
grades it:

- `advisory` — wins resolution, but a user may keep a contradicting copy.
- `binding` — wins resolution, and a contradicting copy is refused.

This mirrors the `_provenance_*` convention: a reserved, flat, scalar property on
a normal fact node, read through presence-check accessors. No distinct node kind
is introduced, so retrieval, ranking, dedup, and internalization are unchanged
for non-decree nodes. An unknown `_decree_strength` value is a loud error at the
read boundary.

### Reach is tier placement

A decree's reach is exactly the set of sessions that activate its host layer —
the same context-path activation model that governs reads (see
[Identity selector resolution](#identity-selector-resolution)). Generic policy
lives in the top (`global`) tier and is active in every session. A contextual
decision lives in the relevant mid tier and is active only for sessions whose
context path includes it. There is no separate scope attribute: reach equals
visibility.

### Relation to consensus

A decree is the deliberate opposite of consensus materialization. Consensus (see
[System-autonomous operations](#1-system-autonomous-operations)) *discovers*
emergent agreement — when K layers independently assert the same fact, the engine
materializes it to a shared ancestor. A decree *asserts* knowledge directly and
holds from the moment it is seeded, without waiting for a quorum. The two never
interact: a decree is authored straight into an authority layer and never flows
through materialization, and a decree layer is not a consensus target.

### Enforcement: binding vs advisory

Both strengths win resolution (see the decree pre-pass in
[federated search](search.md#decrees-win-resolution)). Strength governs only
whether a user may create a contradicting copy at all:

- **Binding** — a contradicting lower-layer write *and* a contradicting
  internalization for the same `canonical_id` are refused at operation time with
  a loud error. No contradicting copy is ever created. The write-path check looks
  for a binding decree in a strictly higher-authority in-scope layer, right after
  the target-layer collision check.
- **Advisory** — both are allowed. The written or derived copy stays shadowed
  wherever the decree is in scope, and surfaces only where the decree is out of
  scope. On internalization, the copy has its `_decree_*` properties stripped and
  gains a provenance mark recording that it was derived from a decree — decree
  status never leaks into a personal (`own`-writable) layer.

Enforcement is scoped to the writer's visible layers, consistent with reach: a
binding decree blocks only sessions that have it in scope.

Semantic (different-`canonical_id`) contradiction detection is out of scope. A
contradicting assertion authored under a *different* id is not a collision, so
nothing shadows it; it coexists with the decree.

### Lifecycle

Decrees are created, revised, and cleared through timeline-recorded
operations, each a fed entry in the authority layer's transaction:

- **Create** — `memory add --decree advisory|binding` writes the fact into the
  authority layer and stamps `_decree_strength`.
- **Revise** — `memory update --decree advisory|binding` changes the value, text,
  or strength (including advisory↔binding). A plain update with no `--decree` flag
  preserves an existing decree, so a revise never silently demotes one.
- **Clear (un-decree)** — `memory clear-decree` removes `_decree_*` and demotes
  the node to an ordinary authority-layer fact. The knowledge survives — it still
  wins under `HigherPriorityWins`, but no longer wins the pre-pass or blocks
  contradictions. This is distinct from deleting the fact, and emits a dedicated
  `ClearDecree` timeline action so the audit shows an explicit un-decree rather
  than a silent property edit.

*Who* may create, revise, or clear a decree is governed by the host layer's
`write_scope`. A `service-only` authority tier lets a `service` or
`engine-autonomous` principal seed decrees. An `explicit` tier restricts editing
to the layer's named identities or groups — see [Explicit and group-scoped
editors](#explicit-and-group-scoped-editors). Either way, the create, revise, and
clear operations are audited in the timeline with the server-derived actor.

## Certification

A **certification** marks that a fact was independently reviewed and validated. It
records that a person or an external process looked at the fact and confirmed it
is correct. Certification is an attestation *about* a fact. It is orthogonal to
authority: it does not change who wins a conflict, and it attaches to a fact in
any layer.

### What a certification is

A certification is a set of reserved `_certification_*` properties on an ordinary
fact node, read through an `is_certified()` accessor. Its presence marks the node
as certified. This mirrors the `_decree_*` and `_provenance_*` conventions: flat
scalar properties on a normal fact node, no distinct node kind. The metadata
records the certifier identity and the certified-at time. It carries an optional
external review reference — a ticket ID or URL. The reference is plain, non-secret
text. Certification never stores credential or PII material.

A certification attaches to any fact in any layer. Unlike a decree, which lives
only in an authority layer, a certification can mark an ordinary fact in a user
layer or a consensus-materialized fact in a shared layer. Certifying an emergent
shared fact is the primary use case.

### Attestation, not authority

A certified fact wins nothing it would not already win. Certification does not run
in the decree pre-pass. It does not change the conflict policy. It does not block
any write. Retrieval, ranking, dedup, consensus, and decree behavior are unchanged
whether or not a fact is certified. Certification is strictly additive: a badge
that resolution ignores.

It fills a gap the two existing trust signals leave open:

- **Consensus is not review.** Consensus materialization discovers emergent
  agreement — when K layers independently assert a fact, the engine materializes
  it. Independent agreement is a signal, but it is not a human confirming
  correctness. K agents can agree on something wrong.
- **A decree is authority, not attestation.** A [decree](#decrees) wins resolution
  by fiat and can block lower-layer writes. Rewriting an emergent fact as a decree
  to mark it "reviewed" overloads the decree channel and changes conflict
  resolution. Certifying leaves the fact exactly where it is, with the same
  resolution behavior, and adds a reviewed-and-validated badge.

### Staleness

A certification stores a fingerprint of the reviewed content. The fingerprint
covers the fact's label and its semantic properties. It excludes engine metadata,
embeddings, and the reserved `_`-prefixed properties — including the
`_certification_*` properties themselves. Stamping or revoking a certification
therefore never changes the fingerprint.

A certification is **current** while the stored content still matches the
fingerprint. It is **stale** when the content has changed. Editing a certified
fact's content retains the marker but flips it stale, so the review history
survives while the badge stops vouching for unreviewed content. Only an explicit
revoke removes the marker.

Consensus re-materialization follows the same rule. A materialized fact carries
only its own certification, never one copied from a source. When an update reaches
a tier and consensus still holds, the rebuild preserves that tier's certification:
current if the content is unchanged, stale if it changed. When consensus breaks
and the materialized fact is retired, its certification is retired with it.

### Who may certify

Certification uses a dedicated layer-scoped `certifier` grant, separate from
ordinary write. It reuses the same [grant storage and
matching](#explicit-and-group-scoped-editors) as write grants, but authorizes only
certification and revocation — not content create, update, or delete. Ordinary
writers, administrators, and services receive no implicit bypass. Only a matching
`certifier` grant admits the caller.

A write grant targets an authority layer. A `certifier` grant is not so
restricted: because a certification can mark any fact, a `certifier` grant can
attach to any layer holding facts, including a shared consensus layer. The
capability is selected with `--capability certify` on `elastane policy grant` (see
[Management](#management)).

A certification is stored as node properties, so it travels with the fact across
cross-database sync. The fingerprint is recomputed on read wherever the fact
lands. After a sync conflict resolves, a certification whose reviewed content
changed shows stale, exactly as a local edit would make it stale.

### Lifecycle

Certification is created and removed through timeline-recorded operations,
each a fed entry in the layer's transaction. A rewrite of a certification
fingerprint on upgrade is not recorded. See [Audit](audit.md#exemptions).

- **Certify** — `memory certify ID --layer L` stamps or replaces the current
  certification. The server derives the certifier from the authenticated identity
  rather than trusting a caller-supplied reviewer. An optional `--ref` records a
  non-secret external review reference. This emits a `CertifyFact` timeline action.
- **Revoke** — `memory revoke-certification ID --layer L` removes the marker. The
  fact survives; only the review badge is removed. This emits a distinct
  `RevokeCertification` timeline action. Revoking an uncertified fact is a loud
  error.

Both actions are attributed to the server-derived identity, and each records the
matched `certifier` grant as provenance on the timeline entry.
