# Wiki Evaluation Fixture Corpus

A small, hand-authored Markdown corpus used to evaluate wiki-style retrieval. It
is the shared input for the wiki retrieval evaluation harness: the same on-disk
fixtures back both the gated end-to-end invariants and the developer-facing
quality report.

This README documents the **corpus** — its shape, archetypes, and the
conventions the content follows. The query/relevance fixtures live in
`queries.toml` alongside this file (see below). The recorded reference numbers
for current retrieval behavior live in `baseline.md` (regenerate with
`make wiki-eval`). A guide on how to add cases and interpret results lands once
the eval runner exists.

## Query/relevance fixtures (`queries.toml`)

`queries.toml` holds the labeled ground truth the harness scores against. Each
`[[query]]` has a stable `id`, the natural-language `text`, an optional
`must_hit` flag, and one or more graded `[[query.labels]]`. A label names a
`page` (path relative to `corpus/`), a `section` (the heading-path slug — the
H1 title is the root component and `##` sections nest under it, e.g.
`# Billing Worker` / `## Ownership` -> `billing-worker/ownership`; `_root` for
pre-heading content), and a `relevance` of `primary`, `acceptable`, or
`irrelevant`. Every query carries at least one `primary` label, and `must_hit`
marks the unambiguous queries eligible for the binary CI gate. The
`wiki_eval_fixtures` test fails if any label names a page or section the corpus
does not contain, keeping the labels co-versioned with the content.

## Layout

```
corpus/
  services/        service pages (overview + ownership)
    billing-worker.md
    notification-gateway.md
    ledger-api.md
  runbooks/        operational runbooks
    billing-worker-oncall.md
    database-failover.md
  decisions/       decision records, including a supersession chain
    dr-001-monolith-split.md      (Status: superseded)
    dr-005-event-sourced-ledger.md (Status: accepted, supersedes DR-001)
  troubleshooting/ symptom/cause/fix pages
    payment-failures.md
    duplicate-invoices.md
  faq.md           question-as-heading FAQ
  glossary.md      stable codename/team/decision definitions
```

## The fictional knowledge base

The corpus describes a small payments platform with three services and two
owning teams. The content is invented but internally consistent so that natural
questions have a clear best answer and plausible distractors.

- **Services and codenames:** billing worker = `PEGASUS`, ledger API = `ATLAS`,
  notification gateway = `HERMES`.
- **Teams:** the Payments Platform team owns `PEGASUS` and `ATLAS`; the Messaging
  team owns `HERMES`.
- **Cross-reference tokens (stable across pages):** the codenames above, decision
  records `DR-001` / `DR-005`, and incident tickets `OPS-1421`
  (billing queue stall) and `OPS-1588` (duplicate invoices). These tokens are
  defined once (mostly in `glossary.md`) and reused, giving stable terms for
  must-hit text queries and for later graph-expansion links.

## Why it is shaped this way

The corpus is built to exercise the failure modes wiki retrieval can have, so
the harness can detect regressions in each:

- **Graded relevance.** For "who owns the billing worker," the `Ownership`
  section of `services/billing-worker.md` is the primary answer, while the page
  overview and the FAQ entry are merely acceptable. Sections are named so these
  distinctions land on stable, heading-derived anchors.
- **Distractors.** Multiple pages mention shared terms — "billing", "invoice",
  "owner", "charge" — without being the right answer (for example the
  notification gateway page discusses billing invoice emails but does not own
  billing), giving the precision guardrail something to catch.
- **Supersession / staleness.** `dr-001-monolith-split.md` is `superseded` and
  points at `dr-005-event-sourced-ledger.md`, which is `accepted`. This gives the
  stale-flagging and "current outranks superseded" checks real content.
- **Archetype coverage.** Service/ownership pages, runbooks, decision records,
  troubleshooting pages, an FAQ, and a glossary are all represented.

## Authoring conventions

Follow these when extending the corpus so canonical IDs and labels stay stable
and ingestion stays deterministic:

- **One `#` H1 title per page, then `##` sections** with stable, meaningful
  names. Section anchors are derived from the heading path
  (`# Setup` / `## Configure DB` -> `setup/configure-db`), and content before the
  first heading lands on the `_root` anchor. Renaming a heading changes its
  anchor and any label keyed to it.
- **ASCII-only headings and prose.** A heading must contain ASCII alphanumerics;
  one that slugs to empty is rejected at ingest.
- **No colons in file names, directory names, or the corpus directory's
  basename.** The colon is the canonical-ID segment separator and is rejected in
  those positions (section anchors themselves may contain colons, but avoid them
  for clarity).
- **Fenced code blocks** around any code or example so `#` lines inside are not
  read as headings.
- **Frontmatter** uses only the keys honored today: `Created: YYYY-MM-DD`
  (fixed dates control ingest sort order deterministically) and, where relevant,
  `Status:` (baked into each chunk's metadata, used for the supersession chain).
- **Keep it deterministic:** fixed dates, no wall-clock timestamps, no external
  references, so before/after comparisons stay hermetic.
