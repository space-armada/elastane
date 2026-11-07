# Central Knowledge Base

This guide shows how to run a shared, central knowledge base: one elastane
server that many people connect to, holding knowledge the whole team or
organization trusts. It ties together three capabilities that are documented
separately elsewhere — a central server, authoritative decree facts, and
cross-database sync — into one workflow.

Read this if you want a team-wide source of reviewed, authoritative knowledge,
with a path for personal knowledge to flow up into it and shared knowledge to
flow back down to individual machines.

To mark specific shared facts as independently reviewed — distinct from authoring
them as decrees — see [Reviewed Knowledge](reviewed-knowledge.md).

## The shape

- A **central server** runs `elastane serve` and holds the shared layers.
  Everyone's coding agent connects to it. Higher-authority layers (for example
  `shared`, `org`, or `team:*`) hold knowledge that applies across many users.
- **Decrees** are facts authored directly into a high-authority layer that are
  true by fiat. They are how you seed authoritative, reviewed knowledge — a
  company name, a security policy, a chosen tool. A decree wins resolution the
  moment it is seeded, without waiting for consensus.
- **Sync** moves layer data between separate databases. It lets a developer push
  their local knowledge up into the central database, and pull shared knowledge
  down for offline or low-latency use.

## 1. Stand up the central server

Follow [operations/server-setup.md](../operations/server-setup.md) to run
`elastane serve` and issue tokens. Developers point their projects at it as
described in
[getting-started-remote.md](../getting-started-remote.md).

Seeding shared knowledge requires a `service`-typed token, because writing into
high-authority layers is restricted to service principals by default. See
[architecture/access-control.md](../architecture/access-control.md) for the
write-scope model and
[operations/remote-ingestion-setup.md](../operations/remote-ingestion-setup.md)
for issuing a service token.

## 2. Seed authoritative knowledge as decrees

A decree is the mechanism for "this is reviewed and correct, and it holds." Write
it into a high-authority layer with a service token. Its reach is set by which
tier it lives in: a decree in the top tier is active in every session, and a
decree in a mid tier is active only for sessions whose context includes that
layer.

```bash
# A deployment-wide security policy, active in every session.
elastane memory add --instance https://elastane.corp --layer shared \
    --decree binding "S3 buckets must not be public"

# A contextual decision, active only for the infra team's sessions.
elastane memory add --instance https://elastane.corp --layer team:infra \
    --decree binding "Terraform is the infrastructure-management tool"
```

- `binding` wins resolution and refuses a contradicting write with a loud error.
- `advisory` wins resolution but lets a user keep a contradicting personal copy.

Revise a decree with `elastane memory update --decree ...` and retire the
authority (while keeping the knowledge) with `elastane memory clear-decree`. The
full decree lifecycle, resolution behavior, and audit trail are in
[architecture/access-control.md](../architecture/access-control.md).

Decrees belong on memories you write, not on ingested documents or pages. `memory
update` refuses an ingested or page ID, so a decree cannot be added to one now. A
decree that an ingested section already carries stays, and `elastane memory
clear-decree` removes it. `elastane db page-decrees` lists them.

Ingested content leaves the central database through `elastane retire`, not
through `memory delete`, which refuses `ingest:` IDs. A page whose source file
was deleted is flagged by `elastane db gc scan`. A page ingested by mistake is
retired with `elastane retire page`, and a whole source with `elastane retire
source`. The first runs against a remote instance with an admin token. The
second runs on the database's host.

## 3. Push local knowledge up (local → central)

A developer's local user layer accumulates project knowledge over time. Sync
pushes it into the central database so the team can benefit from it. Sync is
always explicit — it runs only when you invoke it or configure a schedule, never
as a side effect of ordinary reads and writes.

Define recurring rules in `~/.config/elastane/sync.toml` and reference databases
by instance URI:

```toml
[[sync]]
from = { instance = "local://work-project", layer = "user:ripta" }
to   = { instance = "https://elastane.corp", layer = "user:ripta" }
conflict = "source-wins"
schedule = "daily"
```

Run due rules with:

```bash
elastane sync --run-config --once
```

## 4. Pull shared knowledge down (central → local)

Developers who want the shared layers available offline, or with lower latency,
pull them down into a local database. This is the same mechanism in the other
direction:

```toml
[[sync]]
from = { instance = "https://elastane.corp", layer = "shared" }
to   = { instance = "local://work-project", layer = "shared" }
conflict = "source-wins"
schedule = "hourly"
```

Sync transfers the whole source layer, incrementally after the first run, and
preserves each fact's origin and derivation history. The full command surface,
one-shot form, and conflict strategies are in
[reference.md](../reference.md#elastane-sync).

## Choosing between decrees and sync

- Use a **decree** when knowledge is authoritative and you want it to hold and
  win over personal copies — policies, conventions, decisions.
- Use **sync** to move accumulated knowledge between databases — pushing personal
  knowledge up for the team, or pulling shared knowledge down for local use.

The two compose: seed authoritative decrees centrally, and let sync distribute
the broader body of shared knowledge to and from individual machines.
