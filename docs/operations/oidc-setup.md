# Setting Up OIDC / JWT Authentication

This guide connects an elastane server to an external identity provider (IdP) so
that users and services authenticate with IdP-issued tokens instead of static
API keys. The steps are written to be provider-agnostic. Provider-specific values
live in a [table](#provider-specifics) near the end; the flow around them is the
same for Google, Okta, Auth0, and others.

If you only need machine tokens for CI or a handful of users, static API keys are
simpler — see [getting-started-remote.md](../getting-started-remote.md). Reach for
OIDC when you want your IdP to be the source of identity, group membership, and
revocation.

## The one fact that shapes everything

**elastane never mints or signs tokens.** It is a resource server. Your IdP signs
tokens; elastane only verifies them. So "set up JWT signing" is not an elastane
task — it is built into every OIDC provider. Your job is to make the IdP issue a
token elastane will accept, then tell elastane which issuer to trust.

elastane consumes IdP tokens two ways:

- **Bearer token** — a client (the CLI, an agent, a sync job) sends
  `Authorization: Bearer <token>` on every request. elastane verifies the token's
  signature locally against the issuer's published keys. This needs a **JWT
  access token whose audience is the value you configure in elastane**. An
  interactive CLI user obtains and refreshes that token with
  [`elastane login`](#client-login-elastane-login); services bring a static key
  or an environment token.
- **Browser login** — the operator UI runs the OAuth Authorization Code flow and
  elastane validates the returned ID token. This is the path Google fits best.

An alternative to local signature checks is **introspection** (RFC 7662): elastane
calls the IdP's introspection endpoint to validate an opaque token. Use it only if
your IdP issues opaque tokens and exposes a standard introspection endpoint.

## What the IdP must provide

For the bearer path, the IdP needs to issue tokens that carry:

- `iss` — the issuer string you will trust.
- `aud` — matching the audience you configure in elastane. This is the check that
  stops a token minted for a *different* service from working here. It is required
  by default.
- `exp` and `iat` — expiry and issued-at. Prefer short lifetimes.
- an **identity claim** — `email` with `email_verified: true` by default. `sub` or
  `preferred_username` are alternatives (stored issuer-qualified).
- optional `groups` / `roles` claims — for elevating principal type or mapping to
  layer selectors.
- optional `jti` — so a specific still-valid token can be revoked.

The IdP must also expose a discovery document
(`.../.well-known/openid-configuration`) or a JWKS URL so elastane can fetch the
signing keys, and it must sign with an asymmetric algorithm (RS256 by default).
Symmetric (HMAC) and `none` are always rejected.

## Generic setup steps

### 1. Choose an audience string

Pick a stable identifier for this elastane deployment, e.g. `elastane` or
`https://elastane.corp`. Every token intended for elastane must carry this value
in `aud`. Use the same string in the IdP and in `elastane idp set --audience`.

### 2. Register elastane as an API / resource in the IdP

Create the object your provider uses to represent a protected API, and set its
audience/identifier to the value from step 1. The exact name differs per provider
(see the [table](#provider-specifics)). This is what makes the IdP willing to mint
JWT access tokens scoped to elastane.

### 3. Decide who can obtain a token — this is your membership gate

elastane admits **any** valid token from a trusted issuer that carries the right
audience. It does not filter by email domain or by an allow-list of users. So
restrict *who can get an elastane-audience token* at the IdP: assign the
application to specific users or groups, or restrict it to your tenant/workspace.
That IdP-side assignment is your real "who is allowed" boundary.

### 4. Add the identity and group claims

Ensure the token carries your identity claim. For the `email` default, the IdP
must include both `email` and `email_verified`. If you want group-based behavior,
add a `groups` (or `roles`) claim. Some providers include these only after
explicit configuration or a custom claim rule (see the table).

### 5. Trust the issuer in elastane (server-side)

This step configures the **server**, not a client. `elastane idp set` writes the
issuer trust into the server's `_registry.db`, which `elastane serve` reads at
startup. It is an operator/admin action, run once per issuer. The clients that
present tokens — coding agents, `elastane sync`, developers — never run it.

Run it either on the server host against the local database (`--db-dir PATH` or a
`local://` instance), or remotely against the running server with
`--instance https://elastane.corp`, which goes through the `/admin/idp/*` API and
requires an `admin`-principal token (or the bootstrap token during first setup).

Register the issuer with `elastane idp set`. The minimal bearer-path form:

```bash
elastane idp set https://idp.example.com \
    --instance https://elastane.corp \
    --discovery-url https://idp.example.com/.well-known/openid-configuration \
    --audience elastane
```

Common additions:

```bash
# Map a group claim into an attribute (then use `identity map-attribute` to route
# it to a layer selector), and elevate admins by a role claim.
elastane idp set https://idp.example.com \
    --instance https://elastane.corp \
    --discovery-url https://idp.example.com/.well-known/openid-configuration \
    --audience elastane \
    --identity-claim email \
    --attribute-claim groups \
    --principal-type-rule 'roles=elastane-admin:admin' \
    --max-token-lifetime-secs 3600
```

`elastane idp set` replaces an issuer's whole config rather than patching it, so
pass the complete set of flags each time. The server reads issuer trust only at
startup, so **restart `elastane serve` after changing it**.

### 6. (Optional) Enable browser login for the operator UI

If you run the UI (the `ui` build feature), add an OAuth client so operators can
sign in through the IdP. Browser login validates the ID token, whose audience is
the client id, so `--client-id` is what pins it:

```bash
elastane idp set https://idp.example.com \
    --instance https://elastane.corp \
    --discovery-url https://idp.example.com/.well-known/openid-configuration \
    --audience elastane \
    --client-id <oauth-client-id> \
    --client-secret-env ELASTANE_OIDC_CLIENT_SECRET \
    --redirect-url https://elastane.corp/ui/callback
```

Register `https://elastane.corp/ui/callback` as an allowed redirect URI in the
IdP. Omit `--client-secret-env` for a public (PKCE-only) client.

### 7. (Optional) Advertise login hints for zero-config `elastane login`

The server exposes an unauthenticated `GET /login/hints` endpoint. It advertises
the login-capable issuers you trust so `elastane login --instance <url>` runs
with no local flags. It carries only public OAuth metadata — issuer, client id,
scopes, recommended bearer type, and audience — and never a client secret.

An issuer is advertised once it has a `--client-id`. Set the recommended bearer
type so the CLI picks the right token without the user knowing the provider:

```bash
elastane idp set https://idp.example.com \
    --instance https://elastane.corp \
    --discovery-url https://idp.example.com/.well-known/openid-configuration \
    --audience elastane \
    --client-id <oauth-client-id> \
    --login-bearer access
```

Use `--login-bearer id` for an IdP whose access tokens are opaque (e.g. Google),
so `elastane login` presents the ID token by default. The endpoint reads live
from the registry, so a `--login-bearer` change takes effect without restarting
`elastane serve`. Clients running against a server without this endpoint fall
back to local `elastane login` flags (see [Client login](#client-login-elastane-login)).

### 8. Verify

Obtain a token from the IdP and make an authenticated request:

```bash
export ELASTANE_API_KEY="<jwt-from-idp>"
elastane memory stats --instance https://elastane.corp
```

A clean response confirms the token validated. A `401` means it did not — see
[Troubleshooting](#troubleshooting).

## Provider specifics

The generic steps stay the same; only these values change.

| | Google | Okta | Auth0 |
|---|--------|------|-------|
| **Issuer (`iss`)** | `https://accounts.google.com` | `https://<org>.okta.com/oauth2/<serverId>` | `https://<tenant>.auth0.com/` |
| **Discovery URL** | `https://accounts.google.com/.well-known/openid-configuration` | `https://<org>.okta.com/oauth2/<serverId>/.well-known/openid-configuration` | `https://<tenant>.auth0.com/.well-known/openid-configuration` |
| **JWT access tokens with custom `aud`?** | No — access tokens are opaque | Yes — via a Custom Authorization Server | Yes — via an API audience |
| **Where you set the audience** | n/a (use browser login) | Authorization Server → Audience | API → Identifier |
| **`email` / `email_verified`** | In the ID token | Add to access-token claims | ID token only; add to access token via an Action, or identify by `sub` |
| **Groups / roles** | Not in the token by default | Add a Groups claim (with a filter) | Add a namespaced custom claim via an Action |
| **Best-fit elastane path** | OAuth-client ID token for human CLI, service-account ID token for CI, browser login for the UI ([see below](#google-specifics-which-token-the-client-presents)) | Bearer JWT and browser login | Bearer JWT and browser login |
| **`elastane login`** | `--bearer id` (access tokens are opaque) | `--bearer access` (default) | `--bearer access` (default) |

Advertise the right default per issuer with `elastane idp set --login-bearer`
([step 7](#7-optional-advertise-login-hints-for-zero-config-elastane-login)) so
users need no `--bearer` flag.

### Google specifics: which token the client presents

Google's **access tokens are opaque**, not JWTs, and its `tokeninfo` endpoint is
not RFC 7662, so neither the local-JWT bearer path nor introspection accepts a
Google access token. Google's **ID tokens** are JWTs, though, and those are what
elastane validates. How a client obtains one differs by caller:

- **Operator UI (browser):** use browser login. elastane validates the ID token
  Google returns from the Authorization Code flow, whose audience is your OAuth
  client id, so configure `--client-id` per step 6.
- **CI / service on the CLI or in sync:** a GCP **service account** can mint a
  Google-signed ID token with a **custom audience** via `generateIdToken` (or the
  metadata server on GCE/Cloud Run). Point elastane's credential command at it so
  the token is fetched and refreshed automatically:

  ```toml
  # .elastane.toml
  [defaults]
  instance = "https://elastane.corp"
  credential_command = "gcloud auth print-identity-token --audiences=elastane --include-email --impersonate-service-account=elastane-ci@my-proj.iam.gserviceaccount.com"
  ```

  `--include-email` is required — without it the token omits `email`, which the
  default identity claim needs. On GCE/Cloud Run, curl the metadata server with
  `audience=elastane&format=full` instead. A service-account ID token carries no
  role claim, so elevate it to a service principal by keying the rule on its
  email: `--principal-type-rule 'email=elastane-ci@my-proj.iam.gserviceaccount.com:service'`.

- **Interactive humans on the CLI:** register **one** OAuth client for elastane (a
  Desktop/installed-app client) and set the project's OAuth consent screen to
  **Internal**, so only your Workspace users can complete the flow. Set
  `--audience <your-oauth-client-id>`, `--identity-claim email`, and
  `--login-bearer id`. Each user then runs `elastane login`, which signs in once
  through the browser and presents Google's **ID token** (whose `aud` is your
  client id) on the bearer path, refreshing it automatically from the cached
  refresh token. No per-user service account and no static key — each user
  authenticates as their own Google email. Do **not** use
  `gcloud auth print-identity-token` for users: for user credentials its audience
  is gcloud's own globally-shared client, which you would then have to trust.

**Caveat — audience strength depends on the path.** `https://accounts.google.com`
is a global issuer shared by every Google account, so what keeps outsiders out
depends on how narrow the audience is and how issuance is scoped.

- **User ID tokens (client-id audience):** an **Internal** OAuth client issues
  tokens only to your Workspace, and the audience is your client id. Issuance is
  scoped to your org, so an outside Google user cannot obtain an accepted token.
  This is the strong option for human access.
- **Service-account ID tokens (custom audience):** the audience is an arbitrary
  string any Google service account can request, so trusting it admits any Google
  SA as an `Interactive` user (confined to its own layer). Bound the blast radius
  with a `--principal-type-rule` keyed on your SA's exact email, and treat it as
  an internal-network option.

elastane has no per-identity allow-list, and it does not filter on Google's `hd`
(hosted-domain) claim, so any restriction beyond the Internal-app scope has to
happen at Google. For a hard per-tenant boundary, a dedicated IdP (Okta, Auth0,
Entra) whose issuer is your own org expresses "only my users" more directly than
the shared Google issuer.

### Okta and Auth0 for headless clients

Both can mint a JWT access token through the client-credentials grant, which suits
CI, sync jobs, and service principals. Give that client a `service`-marking claim
and map it with `--principal-type-rule` so it satisfies `service-only` write scope
on shared tiers:

```bash
elastane idp set https://<org>.okta.com/oauth2/<serverId> \
    --instance https://elastane.corp \
    --discovery-url https://<org>.okta.com/oauth2/<serverId>/.well-known/openid-configuration \
    --audience elastane \
    --principal-type-rule 'scope=elastane.service:service' \
    --attribute-claim groups
```

## Client login (`elastane login`)

`elastane login` runs a standard OAuth flow against whatever IdP the server
trusts, caches a refresh token in the OS keychain, and keeps the CLI and
`elastane sync` authenticated without a user-supplied helper. It stays
provider-agnostic — the flow comes from the issuer's OIDC discovery document, and
provider differences are optional flags. Services still use static keys or an
environment token; `login` is the interactive-human path.

Against a server that advertises login hints ([step 7](#7-optional-advertise-login-hints-for-zero-config-elastane-login)),
`login` needs no other flags:

```bash
# Loopback browser flow (Authorization Code + PKCE).
elastane login --instance https://elastane.corp

# Headless / SSH: device-code flow prints a URL and a short user code.
elastane login --instance https://elastane.corp --device

# Thereafter the CLI and sync stay authenticated; tokens refresh silently.
elastane memory search "deploy runbook" --instance https://elastane.corp

# End the session (and revoke the refresh token if the IdP supports it).
elastane logout --instance https://elastane.corp
```

Flags override the advertised hints and are the fallback against an older server
without the endpoint:

| Flag | Meaning |
|------|---------|
| `--instance` | The elastane server to authenticate against (required). |
| `--issuer` | OIDC issuer URL; its discovery document resolves the endpoints. Defaults from the advertised hints. |
| `--client-id` | Public, PKCE-only native-app client id. Defaults from the advertised hints. |
| `--bearer access\|id` | Which token to present. Default `access`; use `id` for IdPs whose access tokens are opaque (Google). Defaults from the advertised hints. |
| `--scope` | Scope to request (repeatable). Defaults to the advertised scopes, then `openid email profile offline_access`. |
| `--auth-param key=value` | Extra authorize-request parameter (repeatable), e.g. `hd`, `prompt`, or an explicit `resource`/`audience`. |
| `--device` | Use the Device Authorization Grant instead of the loopback browser flow — for SSH, containers, and headless hosts. |
| `--redirect-port` | Bind the loopback redirect to a fixed port instead of an ephemeral one, when the issuer requires an exact registered redirect URI. |

An IdP whose usable JWT is the ID token, or that needs an extra authorize
parameter, is handled with the generic flags — no provider branch:

```bash
elastane login --instance https://elastane.corp \
    --bearer id --auth-param hd=corp.example.com
```

`elastane logout --instance <url>` clears the cached session. When the IdP
advertises an RFC 7009 revocation endpoint, it also revokes the refresh token so
a leaked cache cannot be replayed; clearing the local session always happens even
if revocation fails.

`elastane credential show --server <url>` reports a login session — its issuer,
identity, bearer type, and expiry — alongside any static key for that server.

The credential order is `ELASTANE_API_KEY` → login session → stored static key →
credential command. `ELASTANE_API_KEY` keeps its top-override role; a login
session is the primary interactive credential and wins over a configured
credential command (with a warning that the command is shadowed). The session —
refresh token, current bearer, and non-secret metadata — lives in one OS-keychain
entry per instance, never plaintext on disk. Where no keychain is
available, `login` fails with a pointer to `ELASTANE_API_KEY` or a credential
command rather than falling back to plaintext.

## Behind an identity-aware proxy (Pomerium, oauth2-proxy)

An identity-aware proxy (IAP) sits in front of elastane. It authenticates the
client itself. Then it forwards the request to elastane with a signed JWT it
minted. In this topology the **proxy is the IdP** as far as elastane is
concerned. elastane trusts the proxy's issuer and verifies the proxy-signed JWT
like any other. `elastane login` and the browser flows are not used; the client
authenticates to the proxy, not to elastane (see [below](#client-side-behind-a-proxy)).

Two things must line up: how elastane reads the token, and how it verifies it.

**Reading the token.** A proxy injects its assertion in its own header, not
`Authorization`. Pomerium's default is `X-Pomerium-Jwt-Assertion`. Start the
server with `--bearer-header` to read a **bare** JWT (no `Bearer ` prefix) from
that header:

```bash
elastane serve --db-dir /var/lib/elastane \
    --bearer-header X-Pomerium-Jwt-Assertion
```

`Authorization: Bearer` still works as a fallback, so a bootstrap token or a
proxy that rewrites into `Authorization` is unaffected. The alternative is to
keep the default and configure the proxy to emit the assertion as
`Authorization: Bearer` instead — in Pomerium, `set_request_headers` with the
`${pomerium.jwt}` substitution variable, or by chaining the assertion header. The
`--bearer-header` path avoids depending on that proxy feature and on the
`Authorization` slot.

**Verifying the token.** The proxy signs with its own key and exposes a JWKS
endpoint (no OIDC discovery document). Trust it with `--jwks-url` and match the
proxy's `iss`, `aud`, and signing algorithm. Pomerium signs with `ES256`; its
`iss` and `aud` are the route's external hostname:

```bash
elastane idp set elastane.corp \
    --instance https://elastane.corp \
    --jwks-url https://authenticate.corp/.well-known/pomerium/jwks.json \
    --audience elastane.corp \
    --algorithm ES256 --algorithm RS256 \
    --identity-claim email \
    --attribute-claim groups
```

The proxy's assertion carries `email`, `sub`, and `groups`, so the identity and
attribute mapping work unchanged. Elevate a service or admin with a
`--principal-type-rule` keyed on a claim the proxy forwards.

**Security.** elastane still verifies the JWT signature, so a forged header fails
unless the attacker can mint a proxy-signed token. Two boundaries still matter.
Restrict the network so **only the proxy can reach elastane** — otherwise a client
bypasses the IAP entirely. And ensure the **proxy strips the assertion header
from inbound client requests** so a client cannot present its own.

### Client-side behind a proxy

The client authenticates to the **proxy**, not to elastane. elastane never sees
the client's proxy credential; it sees only the assertion the proxy injects. So
`elastane login`, static keys, and credential commands are bypassed for getting
past the IAP. Use the proxy's own client access instead:

- **Local auth proxy** — `pomerium-cli` does the browser login and forwards
  requests with the right header. Point elastane's `--instance` at the local
  proxy it exposes.
- **mTLS** — issue client certificates the proxy authenticates. This suits CI and
  services, since it needs no interactive login.

Pomerium's programmatic token is opaque and user-delegated (an initial browser
sign-in), and it is presented to the proxy as `Authorization: Pomerium <token>`,
not `Bearer`. Pure machine-to-machine via client-credentials is a Pomerium
limitation; mTLS is the usual answer there.

## After authentication: what a valid token can do

Validating a token only establishes identity. What the holder may do is governed
per tier (see [access-control.md](../architecture/access-control.md)):

- Principal type is `Interactive` unless a `--principal-type-rule` elevates it.
  `admin` is opt-in, so an OIDC token cannot reach `/admin/*` unless you configure
  an admin rule.
- Writes default to the holder's own identity layer. Shared/ancestor tiers are
  `service-only`, so seeding shared knowledge needs a service-typed token.
- Group claims allow-listed with `--attribute-claim` become attributes, which you
  map to layer selectors with `elastane identity map-attribute` to scope which
  layers a session activates.

## Revocation and token lifetime

Self-contained JWTs cannot be revoked by a lookup the way static keys can, so keep
lifetimes short and cap them with `--max-token-lifetime-secs`. To revoke a
specific still-valid token, add its `jti` to the denylist:

```bash
elastane idp revoke https://idp.example.com <jti> \
    --instance https://elastane.corp --expires-at <token-exp-epoch>
elastane idp revocations --instance https://elastane.corp
```

Introspection-mode issuers delegate revocation to the IdP and need no denylist.

## Troubleshooting

A `401` on a bearer request comes from token validation. Common causes:

- **Untrusted issuer** — the token's `iss` does not match a configured issuer.
  Check `elastane idp list` and that `iss` is exact (Auth0 includes a trailing
  slash).
- **Audience mismatch** — the token's `aud` is not one of the configured
  `--audience` values. This is the most common cause with a freshly-set-up IdP.
- **Unverified email** — the identity claim is `email` but the token lacks
  `email_verified: true`. Add the claim or switch `--identity-claim`.
- **Disallowed algorithm** — the token is HMAC- or `none`-signed, or its `alg` is
  not in the issuer's allow-list. elastane accepts asymmetric algorithms only.
- **Expired / not yet valid / too long-lived** — check `exp`/`nbf`, clock skew
  (`--leeway-secs`, default 60), and any `--max-token-lifetime-secs` cap.
- **Opaque token on the JWT path** — a non-JWT token (e.g. a Google access token)
  cannot be verified locally. Use browser login or static keys instead.

Config changes to issuer trust are read at startup, so restart `elastane serve`
after any `elastane idp set`.
