---
Created: 2026-03-11
Status: active
---

# Troubleshooting Payment Failures

Use this page when a customer reports that a payment was declined or that an
order could not be charged. It covers the path from the billing worker through
the ledger API and points to the right runbook once the cause is known.

## Symptoms

A payment failure shows up as an order that finalizes but never produces a
posted charge, often with a customer-facing decline message. Distinguish this
from a missing invoice email: a declined payment has no charge in the ledger,
whereas a missing email has a recorded charge but no delivery receipt from the
notification gateway.

## Causes

The common causes are an expired or invalid payment method, a downstream
processor outage, and a stalled billing worker that never reached the ledger.
An expired method is a per-customer failure and affects only that order. A
processor outage affects many orders at once and shows up as a spike in
declines across tenants. A stalled worker, by contrast, produces no decline at
all — the order simply sits on the queue — and is diagnosed through the billing
worker on-call runbook, not here.

## Fixes

For an expired method, prompt the customer to update their payment details and
re-finalize the order. For a processor outage, there is no per-order fix; wait
for the processor to recover and let the billing worker drain the backlog, since
charges are idempotent. For a stalled worker, follow the billing worker on-call
runbook and check the ledger API health first.
