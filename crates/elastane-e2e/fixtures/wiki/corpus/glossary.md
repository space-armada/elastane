---
Created: 2026-04-09
Status: active
---

# Glossary

Stable definitions for the codenames, teams, and decision records used across
this wiki. Other pages reference these tokens rather than redefining them, so a
search for a codename should land here for the definition and on the service
page for the detail.

## PEGASUS

PEGASUS is the codename for the billing worker, the service that turns finalized
orders into invoices and posts charges through the ledger. Owned by the Payments
Platform team.

## ATLAS

ATLAS is the codename for the ledger API, the event-sourced system of record for
money movement. Owned by the Payments Platform team. Its current architecture is
defined in DR-005.

## HERMES

HERMES is the codename for the notification gateway, the shared service that
delivers email, SMS, and push messages for every team. Owned by the Messaging
team.

## Payments Platform Team

The Payments Platform team owns the billing worker (PEGASUS) and the ledger API
(ATLAS). It runs a shared on-call rotation for both services.

## Messaging Team

The Messaging team owns the notification gateway (HERMES) and runs its own
delivery on-call rotation, separate from the Payments Platform rotation.

## DR-001 and DR-005

DR-001 is the original, now-superseded decision to split the monolith into
services sharing one database. DR-005 supersedes the ledger portion of DR-001
and defines the current event-sourced ledger. When the two disagree about the
ledger, DR-005 is authoritative.
