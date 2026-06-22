---
Created: 2026-03-18
Status: active
---

# Troubleshooting Duplicate Invoices

Use this page when a customer receives two invoices for one order, or when
finance reports a duplicated charge. The canonical incident for this class of
problem is OPS-1588, where a worker restart re-emitted invoices for a batch of
orders.

## Symptoms

Two invoice emails for the same order, or two charge events in the ledger with
different idempotency keys for one order. If the two ledger events share the
same idempotency key, there is no real duplicate — the ledger recorded the
charge once and the second write was a no-op; the customer may simply have
received two copies of the email from the notification gateway.

## Causes

True duplicates come from the billing worker generating a fresh idempotency key
on a retry instead of reusing the original. This happened in OPS-1588 when a
crash lost the in-flight key before the charge was acknowledged. Apparent
duplicates — two emails, one charge — come from the notification gateway
retrying delivery and are not a billing fault.

## Fixes

For a true duplicate charge, issue a refund through the ledger API for the extra
charge; never delete a ledger event, because the log is append-only. Then
confirm the billing worker is deriving its idempotency key from the order
identity so a retry reuses it. For duplicate emails with a single charge, no
financial action is needed; the charge is correct.
