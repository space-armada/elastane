---
Created: 2026-02-10
Status: active
---

# Database Failover Runbook

This runbook describes how to fail the primary transactional database over to
its standby replica. It applies to the shared Postgres cluster that backs the
ledger event store and several smaller services. It is a generic
infrastructure procedure and is not specific to any one application team.

## Trigger

Begin a failover when the primary database is unreachable or its replication lag
to the standby has reached zero because the primary has stopped accepting
writes. Do not fail over for a brief latency spike; transient slowness usually
resolves faster than a failover completes. Confirm with the infrastructure
on-call before proceeding.

## Procedure

Promote the standby replica to primary, update the connection routing so that
clients resolve the new primary, and then restart the dependent worker fleets so
they pick up fresh connections. The ledger API tolerates this because its writes
are idempotent, so any in-flight charge that was retried during the cutover is
deduplicated on replay.

## Verification

After promotion, confirm that write traffic is succeeding against the new
primary and that derived balances in the ledger continue to advance. Watch for
duplicate-key warnings, which are expected briefly during reconnection and
should subside within a few minutes. If they persist, escalate to the
infrastructure team lead.
