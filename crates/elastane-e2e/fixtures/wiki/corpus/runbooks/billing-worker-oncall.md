---
Created: 2026-02-03
Status: active
---

# Billing Worker On-Call Runbook

This runbook covers the billing worker (PEGASUS) for the Payments Platform
on-call engineer. Use it when invoices stop being produced or the
`orders.finalized` queue starts backing up. The canonical incident that shaped
this runbook is OPS-1421, the February queue stall.

## Symptoms

The clearest symptom is a growing `orders.finalized` queue depth with no
corresponding rise in posted charges. Customers report that an order was placed
but no invoice arrived. Dashboards show PEGASUS consumer lag climbing while CPU
stays low, which usually means the worker is blocked waiting on a downstream
call rather than overloaded.

## Diagnosis

First check whether the Ledger API (ATLAS) is healthy: a stalled worker is most
often a stalled ledger write. If ATLAS is returning errors, the billing
incident is really a ledger incident — follow the ledger runbook instead. If
ATLAS is healthy, check the retry budget; a misconfigured budget can make the
worker give up and re-queue the same order in a tight loop. Confirm the queue
connection string points at the production cluster and not a drained replica.

## Recovery

If the cause is a transient ATLAS outage, no action is needed once ATLAS
recovers; PEGASUS drains the backlog on its own because charges are idempotent.
If the cause is a bad retry budget, raise the budget and restart the worker
fleet one instance at a time. Do not purge the queue: every message there is an
order that has not yet been billed, and purging it loses revenue.

## Escalation

If the backlog is still growing after ATLAS is confirmed healthy and the retry
budget is correct, escalate to Dana Okafor, the primary maintainer, and open a
sibling ticket linked to OPS-1421. Do not page the Messaging team for missing
invoice emails during a billing stall; the emails are downstream of the charge
and will be sent once billing recovers.
