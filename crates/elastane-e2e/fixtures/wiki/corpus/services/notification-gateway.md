---
Created: 2026-01-20
Status: active
---

# Notification Gateway

The notification gateway, codename HERMES, is the shared service that delivers
transactional messages — email, SMS, and push — on behalf of every other
service. It exposes a single send endpoint, applies per-tenant rate limits, and
records a delivery receipt for each message. Billing invoice emails, password
resets, and shipping updates all flow through HERMES.

## Ownership

The notification gateway is owned by the Messaging team, not the Payments
Platform team. The primary maintainer for HERMES is Priya Raman, and the
Messaging on-call rotation handles delivery incidents. A common mistake during
billing incidents is to page the Messaging team for a missing invoice email when
the real fault is upstream in the billing worker; check whether the invoice was
recorded before escalating to HERMES.

## Dependencies

HERMES depends on third-party email and SMS providers and on a small template
store. It does not depend on the Ledger API or the billing worker; those
services call into HERMES, never the other way around. Because delivery is
best-effort and retried, a slow provider degrades latency but does not lose
messages.
