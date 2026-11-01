# Working with Branches and Worktrees

Elastane's ingestion reads the **currently-checked-out HEAD** of your
working tree. It also detects the branch you are on. A database can hold
routing rules that send a branch to a shared tier. A database with no
rules sends every run to your own identity layer.

This doc explains how a run picks its target, what each kind of run reads,
and which setups work for a single user, several worktrees, and a team.

## How a run picks its target

Both `ingest-commits` and `ingest-docs` resolve a target layer before they
read or write anything. The run summary prints it:

```
Target: layer `@shared/project/project=web` in tier `project` (rule 1: the default branch)
```

The target comes from three inputs.

- **The branch.** The CLI runs `git symbolic-ref -q HEAD`. A named branch
  is matched against the rules. A detached HEAD has no branch. A directory
  outside git has no branch either.
- **The rules.** An operator manages them with `elastane route add`,
  `route list`, and `route delete`. A rule maps one literal branch name,
  the repo's default branch, or every named branch to a tier. The first
  match wins. See [`elastane route add`](../reference.md#elastane-route-add).
- **The layer in that tier.** A shared tier can hold several layers. The
  repo's `.elastane.toml` selectors pick the one whose selectors they
  satisfy. An operator creates these layers with `elastane shared-layer
  create`. See [`elastane shared-layer create`](../reference.md#elastane-shared-layer-create).

With no rules, or when no rule matches, the run writes the principal's own
layer in the identity tier. A new database has no rules.

Routing only chooses the target. Write authorization still decides whether
the principal may write it. A shared tier defaults to `service-only`, so an
interactive token is refused there. See
[access-control.md](../architecture/access-control.md#deployment-model-for-shared-tier-ingestion).

### The default branch

A rule written with `route add TIER --default-branch` matches the branch
that the repo names in its own `.elastane.toml`:

```toml
[ingest]
default_branch = "main"
```

There is no fallback to `main` or `master`. A run that reaches such a rule
in a repo with no `default_branch` fails and names the field.

When the upstream default branch is renamed, update `default_branch` in the
same change. The old value stops matching. A default-branch run then
matches no rule and writes your own identity layer. It reports no error.
Check the `Target:` line after a rename. A rule that names the old branch
literally needs the same fix. Use `route list` and `route delete` to find
and replace it.

### Overriding the route

- `--branch NAME` routes as if the checkout were on `NAME`. Use it where
  CI checks out a detached commit. Pass the short name. `origin/main`,
  `HEAD`, and `refs/...` are refused.
- `--target-tier TIER` skips the rules and writes the layer in `TIER`. Name
  your own tier to write your own layer. The two flags conflict.

Both flags are recorded in the run's `argv`, so an overridden run is
visible in `elastane ingest-runs`.

### Detached HEAD

A detached run has no branch to match. Its behavior depends on the rules.

- If no rule targets a non-identity tier, the run writes your own layer.
- If any rule targets a non-identity tier, the run fails before it writes.
  The error names `--branch` and `--target-tier`.

A failed run moves no catch-up state. The next run on a named branch
catches up on everything the failed run would have sent.

### Runs outside git

A directory outside any git work tree has no branch. `ingest-docs` on such
a directory, and the connectors, write your own layer unless you pass
`--target-tier`. A catch-all rule never matches them.

## What ingestion actually sees

- `ingest-commits` walks the history of the repo at the path you pass.
  Whatever is checked out wins.
- `ingest-docs` reads markdown files. Which tree it reads depends on the
  target.
  - A run that writes your own identity layer reads the files on disk.
    Untracked changes, branch-only docs, and edits you have not committed
    are all visible.
  - A run in a git checkout that writes any other tier reads the committed
    tree at HEAD. It resolves HEAD to one commit at the start and reads
    every file from that commit. The summary prints `Reading the committed
    tree at <sha>`. This holds whether a rule or `--target-tier` chose the
    tier.
  - A directory outside git always reads the files on disk.

The committed-tree read keeps uncommitted edits out of a layer that
everyone reads. It lists the markdown files under the directory that it
skipped, with the reason. `--json` carries the same list as
`uncommitted_not_ingested`. A file that is gitignored but on disk is not
ingested by such a run. Symlinks and submodules are skipped. A checkout
with no commits yet fails and says so.

### Catch-up state

Catch-up state belongs to the target layer, not to the checkout. The
layer's registration holds the commit tips it has ingested for each repo
and the content hash of each doc file it holds. See
[architecture/ingestion.md "Catch-up state"](../architecture/ingestion.md#catch-up-state).

- A feature-branch run and a default-branch run write different layers.
  Neither moves the other's state.
- `--catch-up` walks `HEAD` minus every recorded tip the clone has. A tip
  the clone lacks is ignored, so the walk only grows.
- A rule added after months of identity-tier ingestion catches up on its
  first run. The new target has no tips, so that run walks the full
  history.
- A shallow clone whose walk reaches the shallow boundary fails. Use a
  full-depth checkout (`fetch-depth: 0`) or `git fetch --unshallow`. A
  `--bulk` or `--catch-up` doc run on a shallow clone also records no
  source listing, so it detects no deleted pages. A detached `HEAD` without
  `--branch` records none either.

### Deleted pages across branches and worktrees

Doc runs also record which files they saw, and `db gc scan` flags the pages
whose files were deleted. See
[architecture/ingestion.md](../architecture/ingestion.md#using-deletion-detection).
Branches and worktrees that share a database affect it in two ways.

- A page that any checkout still lists is protected. Deleting a file in one
  worktree does not retire the page while another worktree or branch still
  lists it.
- A checkout judges only files that were in its own history. Diverged
  worktrees never judge each other's files, so a file that exists only on the
  other side is left alone.

A merged branch keeps protecting its pages until a default-branch run releases
it. Set `default_branch` in `.elastane.toml` for that. A run reads only the one
file nearest the ingested directory, so a nested file must repeat it. For an
abandoned branch, run `elastane db gc <name> listings list` to find the
listing's run ID, then `listings drop` with it.

## Hooks

`elastane install-hook` installs two git hooks. `post-commit` runs after a
commit. `post-merge` runs after `git merge`, including a fast-forward.
Each runs `ingest-commits --catch-up` in the background with its output
discarded. `uninstall-hook` removes both. Re-running `install-hook` adds
whichever hook is missing.

`git pull --rebase` and `pull.rebase = true` run neither hook. After such a
pull, the new commits reach the target at your next commit, your next
merge, or the next cron run. `install-cron` covers that gap.

The hooks run `ingest-commits` only. Run `ingest-docs` from CI or by hand.

A hook ingests the checkout it was installed from. It passes that path as
`--repo`. A commit in a linked worktree fires the hook in the shared git
directory, which ingests the main checkout's HEAD and branch, not the
worktree's.

`install-hook` writes into the git directory of the path you give it. For a
linked worktree, that is the worktree's private git directory, which git
does not read for hooks. Install the hooks from the main checkout. The
command also ignores `core.hooksPath`.

### Hooks on the default branch

Under the default policy, a shared tier is `service-only`. Consider an
interactive developer whose database has a `main` rule that targets a
shared tier. Their hook on `main` is refused before it writes, on every
commit and every merge. The hook's output is discarded, so nothing
visible happens. No commit is lost, and no state moves. The next
authorized run catches up.

Feature-branch hooks are unaffected. They match no rule and write the
developer's own layer.

To avoid the noise, pick one:

- Run shared-tier ingestion only from CI under a service token, and skip
  `install-hook` on developer machines.
- Give the developer an explicit write grant on the shared layer with
  `elastane policy grant`.

### Hooks while HEAD is detached

A hook that fires while HEAD is detached, such as during a stopped rebase,
is refused when any rule targets a non-identity tier. The run fails
before it writes and moves no state. With no such rule, the run writes
your own layer.

## Copies in two layers

A commit or doc ingested from a feature branch lands in your identity
layer. After the merge, a default-branch run writes it to the shared
layer. Both copies keep one canonical ID.

Search keeps the most authoritative copy per canonical ID. The shared copy
shadows your identity copy. The identity copy shows only when a search
asks for all copies or for derivations.

This shadowing has a visible effect on docs. A feature-branch edit of
`docs/guide.md` sits in your identity layer. Your default search shows
`main`'s shared copy of that file instead. The edit is still there. A
search that returns all copies shows both. Commits from squashed or
rebased branches stay under their old SHAs. They are not merged with the
rewritten commits.

A fork clone has a different repo identity from the upstream repo, so its
doc IDs differ. The fork's identity copy of a doc then shows beside
upstream's shared copy instead of behind it. Pass the same `--repo-name`
to both repos to align them.

## Recommended workflows

### Single user, single repo

The default. One slug, one database, no rules. Every run writes your own
identity layer, so there is nothing to protect.

- **Hooks are fine on any branch.** `install-hook` keeps your corpus
  current after commits and merges.
- **Use the user-tier layer for WIP.** To capture an in-flight idea, reach
  for `memory_add` (via your coding agent). Notes added that way land in
  your own layer.

### Multiple worktrees of the same repo

Worktrees that share a `.elastane.toml` share a database. That is almost
always what you want. One corpus across worktrees keeps search results
consistent regardless of which worktree the agent runs in.

For a manual or CI run, each worktree is detected on its own. A worktree
on a feature branch writes your identity layer. A worktree on `main`
follows the rules. Catch-up state is per target layer, so worktrees do not
disturb each other. A hook is the exception: it always ingests the checkout
it was installed from. See [Hooks](#hooks).

Two cases where you might prefer **distinct slugs per worktree**:

- You're using worktrees as long-lived environments (e.g., a `main`
  worktree for stable work, an `experiments/` worktree for spikes you don't
  want bleeding into the main corpus).
- You're deliberately exploring two divergent histories and don't want
  cross-contamination.

To use distinct slugs, give each worktree its own `.elastane.toml` with
a different `[project.selectors] project = "..."` value, or run
`elastane init` separately in each worktree and accept different slugs.

### Team or org setup

When multiple people share a database (typically a remote instance), the
operator sets up routing once. The remote setup runbook has the full
sequence: [remote-ingestion-setup.md](../operations/remote-ingestion-setup.md).

1. Create the shared layer with `elastane shared-layer create`.
2. Add a rule with `elastane route add TIER --default-branch`.
3. Commit `default_branch` to each repo's `.elastane.toml`.
4. Run CI under a service token, on protected branches only.

Then:

- **CI ingests the default branch.** It writes the shared tier. Developers
  need no hooks for this.
- **Run shared-tier ingestion on protected branches only.** The checkout
  chooses the branch, the selectors, and the write target. A branch author
  controls their own `.elastane.toml`. A CI job that ingests every pushed
  branch under a service token lets any branch author steer where it
  writes.
- **Lean on the user tier for personal notes.** Each contributor's private
  knowledge belongs in their identity layer, which is per-identity.
- **Feature-branch hooks are safe.** They match no default-branch rule, so
  they write the developer's own layer. They do not touch the shared tier.
  See [Hooks on the default branch](#hooks-on-the-default-branch) for the
  default-branch noise.

In a CI job, the checkout is often detached. Pass `--branch` with the
branch the job runs for:

```sh
elastane ingest-commits --catch-up --branch main --instance https://elastane.corp.example.com
```

Without it, a detached run fails once a rule targets a shared tier.

## Things to avoid

- **Don't ingest a branch you'll rebase and expect no duplicates.**
  Rebasing gives each commit a new SHA. The next catch-up ingests the
  rewritten commits as new entries beside the old ones. The walk skips
  every recorded tip the clone still has. It covers the full history only
  when the clone has none of them, such as after `git gc` prunes the old
  tips. Deterministic IDs keep a re-run from doubling up unchanged
  commits. The old entries stay.
- **Don't share a slug between unrelated forks.** Forks that have
  diverged enough that their commit histories no longer reconcile
  should not share a database. See
  [getting-started.md "Choosing a slug"](../getting-started.md#choosing-a-slug)
  for the fork-vs-share rule of thumb.
- **Don't point a default-branch rule at repos with no `default_branch`.**
  The run fails on every branch that reaches the rule. Commit the field to
  each repo first.
- **Don't expect feature-branch knowledge to be searchable later.**
  If you ingest a feature-branch commit and then drop the branch, the
  commit may still exist in your identity layer (depending on cleanup). The
  upstream commit it eventually corresponds to (after squash or rebase
  to `main`) will be a different SHA and ingest as a separate entry.

## When in doubt

- Working alone: one slug per logical product, no rules, hooks on.
- On a team: one slug per logical product on a shared remote. An operator
  creates the shared layer and the default-branch rule. CI ingests the
  default branch under a service token. Contributors lean on their identity
  layer.
- Use distinct slugs only when you actively want isolated corpora:
  long-lived divergent worktrees, sandbox experiments, downstream forks.
