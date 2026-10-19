# Reviewed Knowledge

This guide shows how to mark facts as reviewed and validated, and how to restrict
retrieval to that reviewed subset. It uses **certification** — a marker that
records a person or an external process confirmed a fact is correct.

Read this if you have knowledge that accumulates from ingestion, agents, and
consensus, and you want people and agents to distinguish "reviewed and correct"
from "merely present."

## The shape

- A **certification** is an attestation about a fact. It says the fact was
  reviewed and validated. It is orthogonal to authority: it changes nothing about
  resolution, ranking, or conflict. It is a badge that resolution ignores.
- Certification is different from the two existing trust signals. Consensus
  discovers emergent agreement, but agreement is not review — K layers can agree
  on something wrong. A decree asserts authority by fiat and changes conflict
  resolution. Certifying leaves the fact exactly where it is and only adds the
  badge.
- Certification attaches to any fact in any layer. The primary use is certifying
  an emergent, consensus-materialized fact in a shared layer.

The full model — the reserved property, the fingerprint staleness rule, and the
`certifier` grant — is in
[architecture/access-control.md](../architecture/access-control.md#certification).

## 1. Grant the certifier capability

Certification requires a dedicated `certifier` grant on the layer holding the
fact. It is separate from ordinary write. Ordinary writers, administrators, and
services get no implicit bypass. Grant it to your reviewers:

```bash
# Let the infra group certify facts in the shared `team:infra` layer.
elastane policy grant team:infra --capability certify --attribute groups=infra

# Or grant a single reviewer directly.
elastane policy grant team:infra --capability certify --identity alice@corp.com
```

A `certifier` grant needs no `write=explicit` tier policy. It can target any layer
holding facts, including a shared consensus layer. See
[architecture/access-control.md](../architecture/access-control.md#who-may-certify).

## 2. Certify a reviewed fact

After a reviewer confirms a fact is correct, certify it. The memory ID is
positional and the layer is required. Record the external review reference with
`--ref`:

```bash
elastane memory certify fact-abc123 --layer team:infra \
    --ref https://tracker.corp/REVIEW-123
```

The server derives the certifier from the authenticated identity. It does not
trust a caller-supplied reviewer. Certifying again replaces the current
certification. The action is recorded in the timeline.

## 3. Retrieve only reviewed knowledge

Certification shows on search hits. The `CERT` column reports `current`, `stale`,
or `-`. Agents and people can restrict retrieval to reviewed knowledge with
`--certified-only`, which drops stale and uncertified hits:

```bash
elastane memory search "database failover procedure" --certified-only
```

Certification never boosts rank. The filter selects; it does not reorder.

## 4. Staleness and revocation

A certification stores a fingerprint of the reviewed content. Editing the fact's
content makes the certification **stale**. The marker is retained so the review
history survives, but the badge stops vouching for the changed content, and
`--certified-only` no longer returns it. Re-certify after a fresh review to make
it current again.

Writes that change no content keep a certification current. The fingerprint does
not count the keys the server recomputes: `last_ingested_at`,
`embedding_config_id` and the `secret_scan_*` keys. So an identical re-ingest, a
reembed, or a scan-policy change leaves the badge alone.

The first time a database opens after an upgrade from an older release, each
layer's existing fingerprints are converted to this rule. Imports, sync and
`memory import` convert the subgraphs they receive. A certification that an
earlier re-ingest had already made falsely stale is recovered when the timeline
proves its content did not change. Each recovery is recorded as a certify entry
under the actor `system:certification:recover`. A certification with no such
proof stays stale. Re-certify it after a fresh review.

To go back to an older release, run `elastane db revert-fingerprints` first. See
the [command reference](../reference.md#elastane-db-revert-fingerprints).

When a fact no longer holds, revoke the certification. The fact survives; only the
badge is removed:

```bash
elastane memory revoke-certification fact-abc123 --layer team:infra
```

Revoking an uncertified fact is a loud error. Both certify and revoke are audited
in the timeline with the server-derived actor.
