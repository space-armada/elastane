# Wiki Evaluation Fixture Corpus

A small, hand-authored Markdown corpus used to evaluate wiki-style retrieval. It
is the shared input for the wiki retrieval evaluation harness: the same on-disk
fixtures back both the gated end-to-end invariants and the developer-facing
quality report.

This README documents the **corpus** — its shape, archetypes, and the
conventions the content follows. The query/relevance fixtures live in
`queries.toml` alongside this file (see below). The recorded reference numbers
for current retrieval behavior live in `baseline.md` (regenerate with
`make wiki-eval`). The closing sections walk through how to add evaluation
cases, how to read the report, and which properties are gated in CI.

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

`queries.toml` also holds `[[graph_query]]` tables — graph-shaped *citation*
questions ("which documents cite this artifact?") scored against the graph, not
text retrieval. See "Adding a graph-citation case" below.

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

## Adding a query case

Add a `[[query]]` table to `queries.toml`:

```toml
[[query]]
id = "owns-billing-worker"        # stable, unique; names the case in reports and assertions
text = "who owns the billing worker"
must_hit = true                   # optional; see the gate below
[[query.labels]]
page = "services/billing-worker.md"   # path relative to corpus/
section = "billing-worker/ownership"  # heading-path slug, or _root
relevance = "primary"                 # primary | acceptable | irrelevant
```

Rules the validators enforce:

- **At least one `primary` label per query.** `primary` is the authoritative best
  answer; `acceptable` is a correct-but-secondary source (an overview, FAQ rollup,
  or glossary entry); `irrelevant` is a plausible distractor that must not be
  treated as an answer.
- **`must_hit` only on unambiguous queries.** It feeds the binary CI gate (see
  "Gated CI invariants"), which requires the query to recall its `primary`
  section(s) within the top-k on the deterministic text path — so reserve it for
  queries with one obviously-right section, like a glossary definition for a
  codename.

To find a section's anchor, slug the heading path: lowercase, collapse each run of
non-`[a-z0-9]` characters to a single `-`, and trim leading/trailing `-`. The H1
title is the root component and `##` headings nest under it, so `# Billing Worker`
/ `## Ownership` -> `billing-worker/ownership`; content before the first heading is
`_root`. (This mirrors `slug_heading` in `tests/wiki_eval_fixtures.rs`, which
reproduces the production rule.)

Validate the fixtures with `make test-e2e`: the `query_fixtures_resolve_against_corpus`
test fails if any label names a page or section the corpus does not contain, keeping
the labels co-versioned with the content.

## Adding a graph-citation case

`[[graph_query]]` cases ask a structural question text search answers only by
coincidence: "which documents cite this artifact?" They are answered by the
`REFERENCES` edges `db crossref` seeds from stable reference tokens, traversed
with the `graph` commands — not by lexical ranking.

```toml
[[graph_query]]
id = "cites-dr-005"                  # stable, unique; names the case in reports
text = "which documents reference DR-005"   # the question, run through direct search for contrast
token = "DR-005"                     # the cited artifact's stable token
expect_citers = [                    # other pages whose chunks cite the token
  "decisions/dr-001-monolith-split.md",
  "glossary.md",
]
```

Rules the validators (`graph_query_fixtures_resolve_against_corpus`) enforce:

- **`token` must be a stable reference token** of shape `KEY-123` (the crossref
  regex `\b[A-Z][A-Z0-9]*-\d+\b`). A bare codename like `PEGASUS` has no
  hyphen-digit and would seed no `REFERENCES` edge, so it is rejected.
- **Each `expect_citers` page must exist and literally contain the token**, so
  the citation edge the assertion relies on actually exists after crossref. The
  cited artifact's own page may additionally self-cite; assertions check that
  each expected citer is recalled, not exact set equality.

What this demonstrates: graph traversal returns the complete, deduplicated citer
set plus an exact citation count, where direct search returns a similarity-ranked,
count-less mix of the artifact's own page and lexical distractors. The
complete-citer-set property is a gated invariant
(`tests/wiki_eval_graph.rs`); the graph-vs-direct numbers are in the dev report
and `baseline.md`.

## Adding or changing a corpus page

Follow the **Authoring conventions** above for the content rules. Two couplings are
worth calling out when editing:

- **Headings are load-bearing.** A section anchor is derived from its heading path,
  so renaming a heading changes the anchor and breaks any label keyed to it. The
  fixtures test catches this; fix the affected labels in the same change.
- **Shape contracts the CI invariants rely on.** Every page keeps at least one `##`
  section (the stale-flagging invariant removes the last one to simulate a deletion),
  and re-ingesting unchanged content must produce no duplicate nodes.

After any corpus or query change, re-record the reference numbers with `make
wiki-eval` and commit the updated `baseline.md` alongside the fixture change.

## Running and interpreting the report

Run the developer report with one command:

```sh
make wiki-eval
```

It ingests the corpus through the real `elastane` binary, runs the search variants,
and emits a machine-readable JSON report on stdout plus a human-readable table on
stderr. It runs in fake-embedding mode by default — deterministic, no credentials.

Each variant is reported at `k = 5` and `k = 10` with these metrics:

- **`recall_primary`** — the headline number: section-level recall over the
  `primary` labels. "Can the right section be found in the top-k?"
- **`recall_relevant`** — recall over `primary ∪ acceptable`.
- **`page_recall_primary`** — a coarse page-level rollup of `recall_primary`; a
  right-page/wrong-section hit counts here but not in `recall_primary`.
- **`precision`** — the guardrail paired with recall: the fraction of the top-k
  that is relevant. Unlabeled, `irrelevant`, and non-doc hits all count against it,
  so a recall gain that collapses precision is not progress.
- **`mean_latency_us`** — informational only. It is wall-clock and varies run to
  run, so it is excluded from the baseline; treat it as an absolute-ceiling sanity
  check, not a comparison target.

Three variants run: `text_only` (BM25 only — the deterministic signal), `hybrid`
(adds the vector path), and `hybrid_expansion` (hybrid plus graph expansion). Fusion
is RRF (k=60). In fake mode all three score identically, and that is expected, not a
bug: the SHA-256-derived fake vectors carry no semantic structure, so they cannot
move the text ranking, and graph expansion pulls in no new relevant sections on this
corpus. The variant spread becomes meaningful only under live embeddings.

`graph_citation` is the contrast for the `[[graph_query]]` cases: per case it
reports the inbound `REFERENCES` count (`citation_count`), the citer set the
graph enumerates (`graph_citers`), the pages direct search returned
(`direct_pages`), and recall of the expected citers each way. `direct_citer_prec`
is the fraction of direct search's top-k that are actual citers — low values mean
direct search returns mostly non-citers for a citation question, which the graph
query does not. The runner also runs `db crossref` before measuring so the
`REFERENCES` edges exist.

`expansion_contribution_by_k` is the diagnostic for graph expansion:
`delta_recall_primary` is how much `recall_primary` moved from `hybrid` to
`hybrid_expansion`, and `added_relevant_sections` is how many relevant sections
expansion surfaced that direct search missed. A positive `added_relevant_sections`
means expansion is finding sections direct search missed; a precision drop without a
recall gain means expansion is adding noise.

To compare before and after a change, run the report, diff the metric columns
against `baseline.md`, and regenerate the baseline only for intended behavior
changes.

### Live mode (opt-in, never in CI)

Set `ELASTANE_WIKI_EVAL_MODE=live` to measure real ranking quality against a
provider. The provider is configured by environment variables (defaults in
parentheses):

| Variable | Purpose | Default |
|----------|---------|---------|
| `ELASTANE_WIKI_EVAL_PROVIDER` | backend (`openai`, `openrouter`, `mistral`, `voyage`, `bedrock`) | `openai` |
| `ELASTANE_WIKI_EVAL_MODEL` | embedding model | `text-embedding-3-small` |
| `ELASTANE_WIKI_EVAL_DIMENSIONS` | embedding dimensions | `1536` |
| `ELASTANE_WIKI_EVAL_API_KEY_ENV` | name of the env var holding the API key | `OPENAI_API_KEY` |

Live mode needs credentials and cost and is non-deterministic, so it is a
developer/operator command only — it never runs in CI.

## Gated CI invariants

A small set of deterministic, tuning-invariant properties runs on every PR inside
the e2e suite (`tests/wiki_eval_invariants.rs`), separate from the dev report:

- **No duplicates on unchanged re-ingest** — re-ingesting the identical corpus
  creates no second node and search returns each `canonical_id` at most once.
- **Stale/deleted flagging** — removing a section from a still-present page leaves
  its node behind the file's high-water mark, so garbage-collection flags it as an
  orphan candidate.
- **Binary must-hit recall** — every `must_hit` query recalls its `primary`
  section within the top-k on the text-only path.
- **Graph citation completeness** (`tests/wiki_eval_graph.rs`) — after
  `db crossref`, every `[[graph_query]]` recalls its complete expected citer set
  through the `REFERENCES` graph, with a citation count covering it.

These are pass/fail correctness properties that ordinary ranking and chunking
tuning must never break; the tuning-sensitive recall/precision grid stays in the
human-read dev report and is not gated.
