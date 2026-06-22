---
Created: 2026-04-02
Status: active
---

# Platform FAQ

Short answers to common questions about the payments platform. Each answer
points at the authoritative page rather than repeating it, so the detailed
runbooks and service pages stay the single source of truth.

## Who owns the billing worker?

The Payments Platform team owns the billing worker (PEGASUS); the primary
maintainer is Dana Okafor. See the billing worker service page for the full
ownership and escalation details.

## What is the difference between PEGASUS, ATLAS, and HERMES?

PEGASUS is the billing worker, ATLAS is the ledger API, and HERMES is the
notification gateway. PEGASUS reads orders, writes charges through ATLAS, and
asks HERMES to send the invoice email. The glossary defines each codename.

## Why are charges idempotent?

Idempotent charges let the billing worker retry safely after a crash without
double-billing a customer. This is a consequence of the event-sourced ledger
adopted in DR-005; the ledger records a charge once per idempotency key.

## A customer did not get an invoice email — who do I page?

Check whether the charge was recorded first. If there is a charge but no email,
it is a notification gateway delivery issue for the Messaging team. If there is
no charge at all, it is a billing worker problem for the Payments Platform team,
and you should follow the billing worker on-call runbook.
