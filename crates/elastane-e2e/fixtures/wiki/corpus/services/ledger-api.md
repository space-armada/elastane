---
Created: 2026-01-15
Status: active
---

# Ledger API

The ledger API, codename ATLAS, is the system of record for money movement. It
records charges, refunds, and adjustments as an append-only event log and
derives account balances from that log. Every other service that touches money —
most notably the billing worker — writes through ATLAS rather than mutating
balances directly. The event-sourced design was adopted in decision record
DR-005.

## Ownership

The ledger API is owned by the Payments Platform team, the same team that owns
the billing worker. The primary maintainer for ATLAS is Marcus Lindqvist.
Because the ledger is the system of record, schema changes to its event types
require sign-off from both the Payments Platform team lead and the finance data
steward.

## Endpoints

ATLAS exposes a narrow API. Clients post a charge, post a refund, or read a
derived balance; there is no endpoint that overwrites a balance directly,
because balances are computed from the event log. Posting the same charge twice
with the same idempotency key is a no-op, which is what lets the billing worker
retry safely after a crash. See DR-005 for why the write path is append-only and
DR-001 for the original, now-superseded shared-database design it replaced.
