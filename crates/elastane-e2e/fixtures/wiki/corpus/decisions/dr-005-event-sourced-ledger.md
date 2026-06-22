---
Created: 2025-09-22
Status: accepted
---

# DR-005 Event-Sourced Ledger

This decision record is the current, accepted architecture for the ledger. It
supersedes the ledger portion of DR-001.

## Context

Under DR-001 the ledger shared a database with billing, so a ledger schema
migration could block billing deployments, and balances were mutable rows that
were hard to audit. Finance needed a tamper-evident history of every charge and
refund, which mutable rows could not provide.

## Decision

The ledger API (ATLAS) became event-sourced. Charges, refunds, and adjustments
are recorded as immutable events in an append-only log held in storage the
ledger owns exclusively. Balances are derived by folding the event log rather
than stored as mutable rows. Writes are idempotent on a client-supplied key, so
a retried charge is recorded once.

## Consequences

Billing and the ledger no longer share a database, so their deploys are
independent — the coupling DR-001 left behind is gone. The append-only log gives
finance a complete audit trail, and idempotent writes let the billing worker
retry safely after a crash. The cost is that any consumer needing a balance must
read the derived view rather than a single row; this is acceptable because the
derivation is cheap and cached.
