---
Created: 2026-01-12
Status: active
---

# Billing Worker

The billing worker, codename PEGASUS, is the background service that turns
finalized orders into invoices and posts the resulting charges to the Ledger
API. It consumes the `orders.finalized` queue, applies the active pricing plan,
and emits one invoice per order. PEGASUS is a stateless worker; all durable
state lives in the ledger, so it can be scaled horizontally and restarted
without data loss.

## Ownership

The billing worker is owned by the Payments Platform team. The primary
maintainer and current on-call escalation point for PEGASUS is Dana Okafor.
Routine changes are reviewed by the Payments Platform team; production incidents
page the Payments Platform on-call rotation first, then escalate to the team
lead. For ledger questions that surface through billing, loop in the Ledger API
owners, who are also on the Payments Platform team.

## Dependencies

PEGASUS depends on three things. It reads orders from the `orders.finalized`
queue, it writes charges through the Ledger API (codename ATLAS), and it asks
the Notification Gateway (codename HERMES) to send the invoice email once a
charge is posted. If ATLAS is unavailable the worker retries with backoff and
leaves the order on the queue; if HERMES is unavailable the invoice is still
recorded and the email is retried separately.

## Configuration

PEGASUS is configured entirely through environment variables. The most
important ones are the queue connection string, the Ledger API base URL, and
the maximum retry budget per order. See the on-call runbook for the values used
in production and for how to safely change the retry budget during an incident.
