---
Created: 2025-03-04
Status: superseded
---

# DR-001 Split the Monolith Into Services

This decision record is superseded by DR-005 for everything concerning the
ledger. It is kept for historical context only; do not treat the ledger
guidance below as current.

## Context

In early 2025 all billing, ledger, and notification logic lived in a single
application sharing one database. Teams could not deploy independently, and a
schema migration for one feature routinely blocked unrelated work. We decided to
split the monolith into separate services with clear ownership.

## Decision

We extracted three services — the billing worker, the ledger, and the
notification gateway — but, as a first step, left them sharing the original
database with separate schemas. Each service owned its schema; cross-service
reads went through the database. This was explicitly a transitional design,
chosen to ship the split quickly rather than to be the end state.

## Consequences

The shared database remained a coupling point: a long migration on the ledger
schema could still stall billing. That coupling is exactly the problem DR-005
later resolved by moving the ledger to an append-only event store with its own
storage. Refer to DR-005 for the current ledger architecture; this record's
ledger guidance is no longer in effect.
