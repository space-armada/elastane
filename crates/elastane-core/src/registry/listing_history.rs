//! Listing history: which finished listings protect pages, and which paths a new listing judges absent.
//!
//! A source keeps, per layer registration, a set of finished listings. Some of them protect the pages they list: a
//! page that any protecting listing covering its path lists as present is never flagged. The others are kept only as
//! history, since a later listing needs an ancestor's record of which paths git tracked.
//!
//! The rules are pure functions over the stored heads ([`plan`], [`absent_paths`]). The registry methods read the
//! heads, call them, and write the result.
//!
//! - A git listing belongs to a lineage, a remote and a branch. It releases an entry of its own lineage only when its
//!   revision descends from the entry's revision. A default-branch listing also releases an entry of another branch of
//!   the same remote that it descends from, which is a merge. The default branch's own entry is released only by a
//!   descendant of its lineage.
//! - A listing whose scope lies under an older entry's scope overrides that entry under its own scope. An entry
//!   overridden for every path it covers is released.
//! - A corpus or connector source has one timeline per scope. Every older entry counts as an ancestor, so recency
//!   stands where descent does for git.
//! - A listing judges a path absent when it is missing from the listing, an ancestor listing recorded it, and, for git,
//!   that ancestor recorded it as tracked. Judgments are kept apart from listings, per scope and path.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use grafeo::Value;
use serde::{Deserialize, Serialize};

use super::listing::{ListingEntryRow, ListingHead};
use super::{LayerRegistry, value_as_str};
use crate::{LayerId, Result};

/// Most protecting entries one scope keeps before GC refuses to flag in it. A new entry past this is still recorded.
pub const MAX_PROTECTING_PER_SCOPE: usize = 16;

/// Most released git listings one scope keeps as history for later judgments.
pub const MAX_HISTORY_GIT: usize = 8;

/// Most released listings one corpus or connector scope keeps. Only the one before it can judge a path.
pub const MAX_HISTORY_LINEAR: usize = 1;

/// Most scopes one entry records as overridden. Past it the override is not recorded, so the entry keeps protecting.
const MAX_OVERRIDDEN_SCOPES: usize = 64;

/// Most entries of older listings one completion reads to judge paths. A completion whose comparison is larger judges
/// nothing and says so on the head. The new listing's own entries are capped separately, at the completion check.
pub const MAX_COMPARE_ROWS: u64 = 400_000;

/// Most absence records one source holds. A judgment past it is not recorded, and the head says so.
pub const MAX_ABSENCE_RECORDS_PER_SOURCE: usize = 100_000;

/// Most retained listings a run-start answer reports.
const MAX_REPORTED_LISTINGS: usize = 512;

/// Most other sources a run-start answer reports for the rename notice.
const MAX_RENAME_CANDIDATES: usize = 64;

/// Most absence records one page holds.
const ABSENCE_PAGE_RECORDS: usize = 2000;

/// The label of the pages that hold absence records.
pub(super) const ABSENCE_LABEL: &str = "_AbsencePage";

/// The remote and branch of a git listing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GitLineage {
    /// The normalized URL of the remote. Empty for a checkout with no remote.
    pub remote: String,
    pub branch: String,
}

/// What the stored head of a listing says about its place in the protecting set. It lives in the head's `extra` map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryState {
    /// The lineage of a git listing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<GitLineage>,
    /// Whether the listing was taken on the default branch. Such an entry is released only by a descendant of its own
    /// lineage, and no retention evicts it.
    #[serde(default)]
    pub is_default: bool,
    /// Whether the listing protects the pages it lists.
    #[serde(default = "yes")]
    pub protecting: bool,
    /// Scopes under which a newer listing overrode this entry. It protects no path under them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overridden_under: Vec<String>,
    /// Why the listing's completion judged fewer paths than the rules name, when a budget cut it short. The listing
    /// still protects what it lists. The cost is a missed deletion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgment_skipped: Option<String>,
}

fn yes() -> bool {
    true
}

impl Default for EntryState {
    fn default() -> Self {
        Self {
            lineage: None,
            is_default: false,
            protecting: true,
            overridden_under: Vec::new(),
            judgment_skipped: None,
        }
    }
}

const STATE_KEY: &str = "state";

impl ListingHead {
    /// The head's place in the protecting set. A head written with no state protects.
    pub fn state(&self) -> EntryState {
        self.extra
            .get(STATE_KEY)
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default()
    }

    fn set_state(&mut self, state: &EntryState) {
        self.extra.insert(
            STATE_KEY.to_string(),
            serde_json::to_value(state).expect("entry state serializes"),
        );
    }

    /// Whether this is a git listing: it belongs to a lineage.
    pub fn is_git(&self) -> bool {
        self.state().lineage.is_some()
    }
}

/// Whether a listing of scope `outer` speaks for everything under scope `inner`. The root scope, the empty string,
/// speaks for all.
pub fn scope_covers(outer: &str, inner: &str) -> bool {
    outer.is_empty() || inner == outer || inner.strip_prefix(outer).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` lies under `scope`.
pub fn path_under(scope: &str, path: &str) -> bool {
    scope.is_empty() || path.strip_prefix(scope).is_some_and(|rest| rest.starts_with('/'))
}

/// A stored listing, as far as the rules look at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Existing {
    pub run_uuid: String,
    pub scope: String,
    pub revision: Option<String>,
    /// The server time the listing's run started. A corpus or connector listing is older than another when its run
    /// started first, whatever order the two completed in.
    pub started_at_ms: i64,
    pub state: EntryState,
}

impl Existing {
    fn of(head: &ListingHead) -> Self {
        Self {
            run_uuid: head.run_uuid.clone(),
            scope: head.scope.clone(),
            revision: head.revision.clone(),
            started_at_ms: head.started_at_ms,
            state: head.state(),
        }
    }
}

/// What a git listing knows about itself.
#[derive(Debug, Clone)]
pub struct GitNew<'a> {
    pub lineage: &'a GitLineage,
    pub is_default: bool,
    /// The commit the listing was taken at.
    pub revision: &'a str,
    /// The revisions of the retained listings the client found equal to or ancestors of this listing's revision.
    pub ancestors: &'a BTreeSet<String>,
}

/// What a new listing does to the stored ones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Listings whose records the new listing judges against: ancestors whose scope overlaps the new one.
    pub judge_against: Vec<String>,
    /// Protecting entries the new listing releases.
    pub release: Vec<String>,
    /// Protecting entries the new listing overrides under its scope, which stay protecting elsewhere.
    pub override_under: Vec<String>,
    /// The entries among `release` and `override_under` taken at the new listing's own commit. A commit lists the
    /// same tracked files on every machine, but a working tree can lack some of them. Such an entry is released or
    /// overridden only when the new listing lists everything the entry listed under the new scope ([`covers_all`]).
    pub same_revision: Vec<String>,
}

/// Whether a listing of `new_scope` that lists `present` lists every path an entry of `rows` lists under that scope.
///
/// A run at an entry's own commit with a file missing from its working tree is not a successor of the entry. It must
/// not take away the protection of a path that the entry's checkout still has.
pub fn covers_all(new_scope: &str, present: &BTreeSet<&str>, rows: &[ListingEntryRow]) -> bool {
    rows.iter()
        .filter(|row| path_under(new_scope, &row.path))
        .all(|row| present.contains(row.path.as_str()))
}

/// Decides what a listing of `new_scope` does to the stored listings of its source.
///
/// `git` is `None` for a corpus or connector source, where an older listing is one whose run started before this
/// one's, and a lineage is moot. `existing` holds only listings of the same source (and, for a connector, the same
/// base URL). `started_at_ms` is the server time the new listing's run started.
pub fn plan(existing: &[Existing], new_scope: &str, git: Option<&GitNew<'_>>, started_at_ms: i64) -> Plan {
    let mut plan = Plan::default();
    for entry in existing {
        let descends = match git {
            None => entry.started_at_ms < started_at_ms,
            Some(git) => entry
                .revision
                .as_deref()
                .is_some_and(|revision| git.ancestors.contains(revision)),
        };
        if !descends {
            continue;
        }
        let new_over_entry = scope_covers(new_scope, &entry.scope);
        let entry_over_new = scope_covers(&entry.scope, new_scope);
        if !new_over_entry && !entry_over_new {
            continue;
        }
        plan.judge_against.push(entry.run_uuid.clone());
        if !entry.state.protecting {
            continue;
        }
        let same_line = match git {
            None => true,
            Some(git) => entry.state.lineage.as_ref().is_some_and(|line| {
                line.remote == git.lineage.remote && (line.branch == git.lineage.branch || git.is_default)
            }),
        };
        if !same_line {
            continue;
        }
        let same_revision = git.is_some_and(|git| entry.revision.as_deref() == Some(git.revision));
        if new_over_entry {
            plan.release.push(entry.run_uuid.clone());
        } else if !entry.state.overridden_under.iter().any(|o| scope_covers(o, new_scope)) {
            plan.override_under.push(entry.run_uuid.clone());
        } else {
            continue;
        }
        if same_revision {
            plan.same_revision.push(entry.run_uuid.clone());
        }
    }
    plan
}

/// The paths a listing judges absent.
///
/// A path is absent when it is under `new_scope`, missing from `present`, and recorded by an older listing that covers
/// it. For git the older listing must have recorded it as tracked. For other sources an entry with no tracked flag
/// counts.
pub fn absent_paths(
    new_scope: &str,
    present: &BTreeSet<&str>,
    older: &[(&str, &[ListingEntryRow])],
    git: bool,
) -> BTreeSet<String> {
    let mut absent = BTreeSet::new();
    for (older_scope, rows) in older {
        for row in *rows {
            let eligible = if git {
                row.tracked == Some(true)
            } else {
                row.tracked != Some(false)
            };
            if eligible
                && path_under(new_scope, &row.path)
                && path_under(older_scope, &row.path)
                && !present.contains(row.path.as_str())
            {
                absent.insert(row.path.clone());
            }
        }
    }
    absent
}

/// A path a listing judged absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbsenceRecord {
    /// The scope of the judging listing.
    pub scope: String,
    pub path: String,
    /// The server time the judging run started. A page written after it is newer than the judgment.
    pub started_at_ms: i64,
    /// The base URL of a connector source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

/// The inputs of a git listing's completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitInputs {
    pub lineage: GitLineage,
    pub ancestors: Vec<String>,
    pub closeouts: Vec<String>,
}

/// What a completion carries beyond the head.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompletionInputs {
    /// Set for a git listing. Without it the listing follows the one-timeline rule.
    pub git: Option<GitInputs>,
    /// The default branch of the run's routing input.
    pub default_branch: Option<String>,
}

/// The listings the client needs to test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryQuery {
    pub source: String,
    pub scope: String,
    pub lineage: GitLineage,
}

/// A retained listing, as far as a client tests its ancestry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedListing {
    pub scope: String,
    pub revision: String,
    pub lineage: Option<GitLineage>,
}

/// The last listed revision of another git source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameCandidate {
    pub source: String,
    pub revision: String,
}

/// The history that bears on a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryAnswer {
    pub retained: Vec<RetainedListing>,
    pub rename_candidates: Vec<RenameCandidate>,
}

/// A scope whose protecting set is over its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullScope {
    pub source: String,
    pub scope: String,
}

/// The work one completion may do before it stops judging. The constants are the real limits. A test passes smaller ones.
#[derive(Debug, Clone, Copy)]
pub(super) struct Budgets {
    pub(super) compare_rows: u64,
    pub(super) absence_records: usize,
}

fn string_param(value: &str) -> Value {
    Value::String(value.into())
}

fn int_param(value: i64) -> Value {
    Value::Int64(value)
}

impl LayerRegistry {
    /// Stamps a pending run complete and applies the listing history rules.
    ///
    /// The listing becomes a protecting entry. It releases or overrides the entries the rules name, judges the paths
    /// the rules name as absent, and clears the absence records of the paths it lists. Released listings stay as
    /// history, up to a limit. The caller has already authorized the write.
    ///
    /// The work is proportional to the sizes of the new listing and of the retained listings it compares against, which
    /// the per-scope history limits and the per-listing entry cap bound.
    pub fn complete_listing_with(
        &self,
        layer_id: &LayerId,
        head: ListingHead,
        now_ms: i64,
        inputs: &CompletionInputs,
    ) -> Result<ListingHead> {
        let budgets = Budgets {
            compare_rows: MAX_COMPARE_ROWS,
            absence_records: MAX_ABSENCE_RECORDS_PER_SOURCE,
        };
        self.complete_listing_budgeted(layer_id, head, now_ms, inputs, budgets)
    }

    pub(super) fn complete_listing_budgeted(
        &self,
        layer_id: &LayerId,
        mut head: ListingHead,
        now_ms: i64,
        inputs: &CompletionInputs,
        budgets: Budgets,
    ) -> Result<ListingHead> {
        self.require_registered(layer_id)?;
        if let Some(finished) = self.finished_listing_for_retry(layer_id, &head)? {
            return Ok(finished);
        }
        self.check_pending_for_completion(layer_id, &mut head, now_ms)?;

        let others: Vec<ListingHead> = self
            .list_listing_heads_for_source(layer_id, &head.source)?
            .into_iter()
            .filter(|other| {
                other.kind == head.kind && other.base_url == head.base_url && other.run_uuid != head.run_uuid
            })
            .collect();
        let existing: Vec<Existing> = others.iter().map(Existing::of).collect();

        let ancestors: BTreeSet<String> = match &inputs.git {
            Some(git) => git
                .ancestors
                .iter()
                .cloned()
                .chain(head.revision.iter().cloned())
                .collect(),
            None => BTreeSet::new(),
        };
        let is_default = inputs
            .git
            .as_ref()
            .is_some_and(|git| inputs.default_branch.as_deref() == Some(git.lineage.branch.as_str()));
        let git_new = inputs.git.as_ref().map(|git| GitNew {
            lineage: &git.lineage,
            is_default,
            revision: head.revision.as_deref().unwrap_or_default(),
            ancestors: &ancestors,
        });
        // A close-out scope that overlaps the listing's own is judged by the listing itself. A client leaves it out,
        // and the server does not take its word, since a close-out judges every tracked path under its scope absent.
        let closeouts: Vec<String> = inputs
            .git
            .as_ref()
            .map(|git| {
                git.closeouts
                    .iter()
                    .filter(|scope| !scope_covers(&head.scope, scope) && !scope_covers(scope, &head.scope))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let mut main_plan = plan(&existing, &head.scope, git_new.as_ref(), head.started_at_ms);
        let mut close_plans: Vec<(String, Plan)> = closeouts
            .iter()
            .map(|scope| {
                (
                    scope.clone(),
                    plan(&existing, scope, git_new.as_ref(), head.started_at_ms),
                )
            })
            .collect();

        // What the listing judges absent. Each older listing is read once, unless the comparison is over budget. The
        // budget counts the entries the heads name, so the check reads nothing.
        let new_entries = self.read_listing_pages(layer_id, &head.run_uuid)?;
        let present: BTreeSet<&str> = new_entries.iter().map(|row| row.path.as_str()).collect();
        let needed: BTreeSet<String> = main_plan
            .judge_against
            .iter()
            .chain(close_plans.iter().flat_map(|(_, plan)| plan.judge_against.iter()))
            .cloned()
            .collect();
        let compare_rows: u64 = others
            .iter()
            .filter(|other| needed.contains(&other.run_uuid))
            .map(|other| other.entries)
            .sum();
        let mut skipped: Vec<String> = Vec::new();
        let over_budget = compare_rows > budgets.compare_rows;
        if over_budget {
            skipped.push(format!(
                "the listings it compares against hold {compare_rows} entries, over the budget of {}",
                budgets.compare_rows
            ));
        }
        let mut cache: HashMap<String, Vec<ListingEntryRow>> = HashMap::new();
        if !over_budget {
            for run in &needed {
                cache.insert(run.clone(), self.load_listing_entries(layer_id, run)?);
            }
        }
        // An entry at the listing's own commit stops protecting only when the listing lists all it listed. With no rows
        // to compare, it keeps protecting.
        keep_uncovered_same_revision_entries(&mut main_plan, &head.scope, &present, &cache);
        let nothing: BTreeSet<&str> = BTreeSet::new();
        for (scope, close_plan) in &mut close_plans {
            keep_uncovered_same_revision_entries(close_plan, scope, &nothing, &cache);
        }
        let git = inputs.git.is_some();
        let mut judged: Vec<AbsenceRecord> = Vec::new();
        let judgments = std::iter::once((head.scope.as_str(), &main_plan, &present))
            .chain(close_plans.iter().map(|(scope, plan)| (scope.as_str(), plan, &nothing)));
        for (scope, plan, present) in judgments {
            let older: Vec<(&str, &[ListingEntryRow])> = plan
                .judge_against
                .iter()
                .filter_map(|run| {
                    let entry = existing.iter().find(|e| &e.run_uuid == run)?;
                    Some((entry.scope.as_str(), cache.get(run)?.as_slice()))
                })
                .collect();
            judged.extend(
                absent_paths(scope, present, &older, git)
                    .into_iter()
                    .map(|path| AbsenceRecord {
                        scope: scope.to_string(),
                        path,
                        started_at_ms: head.started_at_ms,
                        base_url: head.base_url.clone(),
                    }),
            );
        }

        // Judgments first, so a failure after them leaves a listing that is still to be stamped. The records alone
        // flag nothing while the entries they judge against still protect.
        let present_owned: BTreeSet<String> = present.iter().map(|path| (*path).to_string()).collect();
        let dropped = self.update_absence(layer_id, &head, &present_owned, judged, budgets.absence_records)?;
        if dropped > 0 {
            skipped.push(format!(
                "{dropped} judgment(s) were not recorded, since the source holds {} absence records",
                budgets.absence_records
            ));
        }

        let state = EntryState {
            lineage: inputs.git.as_ref().map(|git| git.lineage.clone()),
            is_default,
            protecting: true,
            overridden_under: Vec::new(),
            judgment_skipped: (!skipped.is_empty()).then(|| skipped.join("; ")),
        };
        head.set_state(&state);
        self.insert_listing_head(layer_id, &head)?;

        // The new head exists before any older entry stops protecting, so a failure in between loses no protection.
        let mut released: BTreeSet<String> = main_plan.release.iter().cloned().collect();
        let mut overrides: Vec<(String, String)> = main_plan
            .override_under
            .iter()
            .map(|run| (run.clone(), head.scope.clone()))
            .collect();
        for (scope, close_plan) in &close_plans {
            released.extend(close_plan.release.iter().cloned());
            overrides.extend(close_plan.override_under.iter().map(|run| (run.clone(), scope.clone())));
        }
        let mut after: Vec<ListingHead> = others;
        for other in &mut after {
            let mut state = other.state();
            let mut changed = false;
            if released.contains(&other.run_uuid) {
                state.protecting = false;
                changed = true;
            } else {
                for (run, scope) in &overrides {
                    if run == &other.run_uuid {
                        changed |= add_override(&mut state, scope);
                    }
                }
            }
            if changed {
                other.set_state(&state);
                self.set_listing_extra(layer_id, &other.run_uuid, &other.extra)?;
            }
        }

        let mut all = after;
        all.push(head.clone());
        self.prune_history(layer_id, &all, if git { MAX_HISTORY_GIT } else { MAX_HISTORY_LINEAR })?;
        self.delete_pending_run(layer_id, &head.run_uuid)?;
        Ok(head)
    }

    /// Reads the heads of a layer's listings of one source, oldest first.
    pub fn list_listing_heads_for_source(&self, layer_id: &LayerId, source: &str) -> Result<Vec<ListingHead>> {
        Ok(self
            .list_listing_heads(layer_id)?
            .into_iter()
            .filter(|head| head.source == source)
            .collect())
    }

    /// Keeps the released listings of each scope down to `keep` of the newest, and deletes the rest. Protecting entries
    /// are never deleted here.
    fn prune_history(&self, layer_id: &LayerId, heads: &[ListingHead], keep: usize) -> Result<()> {
        let mut by_scope: BTreeMap<&str, Vec<&ListingHead>> = BTreeMap::new();
        for head in heads.iter().filter(|head| !head.state().protecting) {
            by_scope.entry(head.scope.as_str()).or_default().push(head);
        }
        for released in by_scope.values_mut() {
            released.sort_by(|a, b| {
                b.completed_at_ms
                    .cmp(&a.completed_at_ms)
                    .then_with(|| b.run_uuid.cmp(&a.run_uuid))
            });
            for old in released.iter().skip(keep) {
                self.delete_listing(layer_id, &old.run_uuid)?;
            }
        }
        Ok(())
    }

    /// Drops one listing and its pages, which releases the protection it gave. Returns the head it dropped, or `None`
    /// when the layer holds no such listing. The caller has already authorized the write.
    pub fn drop_listing(&self, layer_id: &LayerId, run_uuid: &str) -> Result<Option<ListingHead>> {
        self.require_registered(layer_id)?;
        let Some(head) = self.listing_head(layer_id, run_uuid)? else {
            return Ok(None);
        };
        self.delete_listing(layer_id, run_uuid)?;
        Ok(Some(head))
    }

    /// The scopes whose protecting set is over [`MAX_PROTECTING_PER_SCOPE`]. GC flags no path in such a scope until an
    /// entry is dropped.
    pub fn full_listing_scopes(&self, layer_id: &LayerId) -> Result<Vec<FullScope>> {
        let mut counts: BTreeMap<(String, String, Option<String>), usize> = BTreeMap::new();
        for head in self.list_listing_heads(layer_id)? {
            if head.state().protecting {
                *counts
                    .entry((head.source.clone(), head.scope.clone(), head.base_url.clone()))
                    .or_default() += 1;
            }
        }
        Ok(counts
            .into_iter()
            .filter(|(_, count)| *count > MAX_PROTECTING_PER_SCOPE)
            .map(|((source, scope, _), _)| FullScope { source, scope })
            .collect())
    }

    /// The history that bears on a git run: the retained listings it must test for ancestry, and, on the first run of
    /// its source in the layer, the last listed revision of every other git source.
    pub fn listing_history(&self, layer_id: &LayerId, query: &HistoryQuery) -> Result<HistoryAnswer> {
        let heads = self.list_listing_heads(layer_id)?;
        let own: Vec<&ListingHead> = heads.iter().filter(|head| head.source == query.source).collect();
        let mut retained: Vec<(i64, RetainedListing)> = own
            .iter()
            .filter_map(|head| {
                let revision = head.revision.clone()?;
                let state = head.state();
                let overlaps = scope_covers(&query.scope, &head.scope) || scope_covers(&head.scope, &query.scope);
                (overlaps || state.lineage.as_ref() == Some(&query.lineage)).then(|| {
                    (
                        head.completed_at_ms,
                        RetainedListing {
                            scope: head.scope.clone(),
                            revision,
                            lineage: state.lineage,
                        },
                    )
                })
            })
            .collect();
        retained.sort_by_key(|(completed, _)| std::cmp::Reverse(*completed));
        retained.truncate(MAX_REPORTED_LISTINGS);

        let mut rename_candidates = Vec::new();
        if own.is_empty() {
            let mut latest: BTreeMap<&str, (i64, &str)> = BTreeMap::new();
            for head in heads
                .iter()
                .filter(|head| head.source.starts_with("@repo/") && head.source != query.source)
            {
                let Some(revision) = head.revision.as_deref() else {
                    continue;
                };
                let slot = latest.entry(head.source.as_str()).or_insert((i64::MIN, revision));
                if head.completed_at_ms >= slot.0 {
                    *slot = (head.completed_at_ms, revision);
                }
            }
            // The most recently listed sources come first, so the cut drops the stalest.
            let mut ordered: Vec<(&str, (i64, &str))> = latest.into_iter().collect();
            ordered.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
            rename_candidates = ordered
                .into_iter()
                .take(MAX_RENAME_CANDIDATES)
                .map(|(source, (_, revision))| RenameCandidate {
                    source: source.to_string(),
                    revision: revision.to_string(),
                })
                .collect();
        }
        Ok(HistoryAnswer {
            retained: retained.into_iter().map(|(_, listing)| listing).collect(),
            rename_candidates,
        })
    }

    /// Reads the absence records of one source, in no promised order. A path may have a record under more than one
    /// scope. A reader that needs one takes the latest start.
    pub fn absence_records(&self, layer_id: &LayerId, source: &str) -> Result<Vec<AbsenceRecord>> {
        Ok(self
            .load_absence_pages(layer_id, source)?
            .into_iter()
            .flat_map(|(_, records)| records)
            .collect())
    }

    fn load_absence_pages(&self, layer_id: &LayerId, source: &str) -> Result<Vec<(i64, Vec<AbsenceRecord>)>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(source));
        let result = self.db.session().execute_with_params(
            &format!(
                "MATCH (n:{ABSENCE_LABEL} WHERE n.layer_id = $p0 AND n.source = $p1) RETURN n.page, n.records_json"
            ),
            params,
        )?;
        let mut pages = Vec::new();
        for row in result.rows() {
            let page = match &row[0] {
                Value::Int64(n) => *n,
                _ => 0,
            };
            let text = value_as_str(&row[1]).unwrap_or("[]");
            let records: Vec<AbsenceRecord> =
                serde_json::from_str(text).map_err(|e| crate::Error::InvalidIngestState {
                    reason: format!("stored absence records are corrupt: {e}"),
                })?;
            pages.push((page, records));
        }
        pages.sort_by_key(|(page, _)| *page);
        Ok(pages)
    }

    /// Clears the records of the paths a listing lists, adds the paths it judged absent, and writes the source's records
    /// back when they changed. A later judgment of a path replaces the earlier start.
    fn update_absence(
        &self,
        layer_id: &LayerId,
        head: &ListingHead,
        present: &BTreeSet<String>,
        judged: Vec<AbsenceRecord>,
        max_records: usize,
    ) -> Result<usize> {
        let before = self.absence_records(layer_id, &head.source)?;
        let mut keyed: BTreeMap<(Option<String>, String, String), i64> = before
            .iter()
            .map(|r| ((r.base_url.clone(), r.scope.clone(), r.path.clone()), r.started_at_ms))
            .collect();
        let original = keyed.clone();
        keyed.retain(|(base_url, _, path), _| {
            !(base_url == &head.base_url && path_under(&head.scope, path) && present.contains(path))
        });
        let mut dropped = 0usize;
        let mut newly_judged: BTreeSet<String> = BTreeSet::new();
        let mut rejudged: BTreeSet<String> = BTreeSet::new();
        for record in judged {
            let key = (record.base_url, record.scope, record.path);
            // A source holds a bounded number of records. A judgment past the bound is dropped, which misses a
            // deletion and never flags a page.
            if !keyed.contains_key(&key) && keyed.len() >= max_records {
                dropped += 1;
                continue;
            }
            let path = key.2.clone();
            let slot = keyed.entry(key.clone()).or_insert(record.started_at_ms);
            *slot = (*slot).max(record.started_at_ms);
            match original.get(&key) {
                None => {
                    newly_judged.insert(path);
                }
                Some(start) if start != &*slot => {
                    rejudged.insert(path);
                }
                Some(_) => {}
            }
        }
        // A judged file that comes back byte-identical through a run that records no listing cannot clear its record,
        // and a catch-up that still holds its skip entry would not even send it. Dropping the entry makes the next
        // run send the file again, which refreshes `last_ingested_at`, and that is what the write fence reads. A
        // connector keeps its state on the client, which rebuilds it from every listing. A new record drops every entry
        // that could stand for the file. A record judged again drops only the source's own entries, those under its
        // key and those of a page-ID file whose recorded form names it. The file may have been restored and sent
        // since the first judgment, through a run that recorded no listing, and so earned its entries again. An
        // unrelated source's entry at the same path stays.
        if head.base_url.is_none() {
            self.delete_doc_skips_at_paths(layer_id, &head.source, &newly_judged, true)?;
            self.delete_doc_skips_at_paths(layer_id, &head.source, &rejudged, false)?;
        }
        if keyed == original {
            return Ok(dropped);
        }
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(&head.source));
        self.db.session().execute_with_params(
            &format!("MATCH (n:{ABSENCE_LABEL} WHERE n.layer_id = $p0 AND n.source = $p1) DELETE n"),
            params,
        )?;
        let records: Vec<AbsenceRecord> = keyed
            .into_iter()
            .map(|((base_url, scope, path), started_at_ms)| AbsenceRecord {
                scope,
                path,
                started_at_ms,
                base_url,
            })
            .collect();
        for (page, chunk) in records.chunks(ABSENCE_PAGE_RECORDS).enumerate() {
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), string_param(layer_id.as_str()));
            params.insert("p1".to_owned(), string_param(&head.source));
            params.insert("p2".to_owned(), int_param(page as i64));
            params.insert(
                "p3".to_owned(),
                string_param(&serde_json::to_string(chunk).expect("absence records serialize")),
            );
            self.db.session().execute_with_params(
                &format!("INSERT (:{ABSENCE_LABEL} {{layer_id: $p0, source: $p1, page: $p2, records_json: $p3}})"),
                params,
            )?;
        }
        Ok(dropped)
    }
}

/// Takes out of a plan the entries at the listing's own commit that the listing does not fully cover, so they keep
/// protecting. An entry whose rows were not read counts as not covered.
fn keep_uncovered_same_revision_entries(
    plan: &mut Plan,
    scope: &str,
    present: &BTreeSet<&str>,
    rows: &HashMap<String, Vec<ListingEntryRow>>,
) {
    let uncovered: Vec<String> = plan
        .same_revision
        .iter()
        .filter(|run| rows.get(*run).is_none_or(|rows| !covers_all(scope, present, rows)))
        .cloned()
        .collect();
    plan.release.retain(|run| !uncovered.contains(run));
    plan.override_under.retain(|run| !uncovered.contains(run));
}

/// Records that a newer listing of `scope` overrode the entry. Returns whether the state changed.
///
/// The set stays minimal: a scope under one already recorded adds nothing, and a recorded scope under the new one goes.
/// Past the limit the override is not recorded, so the entry keeps protecting the paths. That fails toward a missed
/// deletion.
fn add_override(state: &mut EntryState, scope: &str) -> bool {
    if state.overridden_under.iter().any(|o| scope_covers(o, scope)) {
        return false;
    }
    state.overridden_under.retain(|o| !scope_covers(scope, o));
    if state.overridden_under.len() >= MAX_OVERRIDDEN_SCOPES {
        return false;
    }
    state.overridden_under.push(scope.to_string());
    true
}

/// Whether an entry protects `path`: it is protecting, covers the path, and was not overridden under it.
pub fn protects(head: &ListingHead, path: &str) -> bool {
    let state = head.state();
    state.protecting && path_under(&head.scope, path) && !state.overridden_under.iter().any(|o| path_under(o, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lineage(remote: &str, branch: &str) -> GitLineage {
        GitLineage {
            remote: remote.to_string(),
            branch: branch.to_string(),
        }
    }

    fn entry(run: &str, scope: &str, revision: &str, line: Option<GitLineage>, is_default: bool) -> Existing {
        Existing {
            run_uuid: run.to_string(),
            scope: scope.to_string(),
            revision: Some(revision.to_string()),
            started_at_ms: 10,
            state: EntryState {
                lineage: line,
                is_default,
                ..EntryState::default()
            },
        }
    }

    fn ancestors(revisions: &[&str]) -> BTreeSet<String> {
        revisions.iter().map(|r| (*r).to_string()).collect()
    }

    fn git_plan(existing: &[Existing], scope: &str, line: &GitLineage, is_default: bool, known: &[&str]) -> Plan {
        git_plan_at(existing, scope, line, is_default, known, "new")
    }

    fn git_plan_at(
        existing: &[Existing],
        scope: &str,
        line: &GitLineage,
        is_default: bool,
        known: &[&str],
        revision: &str,
    ) -> Plan {
        let set = ancestors(known);
        plan(
            existing,
            scope,
            Some(&GitNew {
                lineage: line,
                is_default,
                revision,
                ancestors: &set,
            }),
            100,
        )
    }

    #[test]
    fn an_entry_at_the_listings_own_commit_is_released_only_when_the_listing_covers_all_it_listed() {
        let main = lineage("r", "main");
        let existing = [entry("clean", "", "c1", Some(main.clone()), false)];
        let p = git_plan_at(&existing, "", &main, false, &["c1"], "c1");
        assert_eq!(p.release, ["clean"]);
        assert_eq!(
            p.same_revision,
            ["clean"],
            "the registry checks coverage before it releases"
        );
        // A strict descendant needs no such check.
        let later = git_plan_at(&existing, "", &main, false, &["c1"], "c2");
        assert_eq!(later.release, ["clean"]);
        assert!(later.same_revision.is_empty());

        let rows = [row("a.md", Some(true)), row("p.md", Some(true))];
        let with_p: BTreeSet<&str> = ["a.md", "p.md", "extra.md"].into_iter().collect();
        let without_p: BTreeSet<&str> = ["a.md"].into_iter().collect();
        assert!(covers_all("", &with_p, &rows), "a superset takes over");
        assert!(!covers_all("", &without_p, &rows), "a checkout missing p.md does not");
        // Only the paths under the new scope count.
        let outside = [row("src/x.md", Some(true))];
        assert!(covers_all("docs", &without_p, &outside));
    }

    #[test]
    fn an_uncovered_entry_at_the_same_commit_keeps_protecting() {
        let mut plan_value = Plan {
            release: vec!["clean".into(), "later".into()],
            override_under: vec!["wide".into()],
            same_revision: vec!["clean".into(), "wide".into()],
            ..Plan::default()
        };
        let rows: HashMap<String, Vec<ListingEntryRow>> = [
            ("clean".to_string(), vec![row("docs/q.md", Some(true))]),
            ("wide".to_string(), vec![row("docs/p.md", Some(true))]),
        ]
        .into_iter()
        .collect();
        let present: BTreeSet<&str> = BTreeSet::new();
        keep_uncovered_same_revision_entries(&mut plan_value, "docs", &present, &rows);
        assert_eq!(
            plan_value.release,
            ["later"],
            "only a strict descendant's release stands"
        );
        assert!(plan_value.override_under.is_empty());
        // Rows that were not read count as not covered.
        let mut unread = Plan {
            release: vec!["x".into()],
            same_revision: vec!["x".into()],
            ..Plan::default()
        };
        keep_uncovered_same_revision_entries(&mut unread, "", &present, &HashMap::new());
        assert!(unread.release.is_empty());
    }

    #[test]
    fn a_corpus_run_that_started_earlier_does_not_release_a_listing_that_started_later() {
        let mut newer = entry("newer", "", "x", None, false);
        newer.started_at_ms = 500;
        let older = entry("older", "", "x", None, false);
        // The run that started at 100 completes last. It is not the newer listing's successor.
        let p = plan(&[newer.clone(), older.clone()], "", None, 100);
        assert_eq!(p.release, ["older"]);
        assert_eq!(
            p.judge_against,
            ["older"],
            "the later-started listing's paths are not judged"
        );
        // Equal start times cannot say which is newer, so neither releases the other.
        let tie = plan(&[newer], "", None, 500);
        assert_eq!(tie, Plan::default());
    }

    #[test]
    fn scope_and_path_matching_respects_segments() {
        assert!(scope_covers("", "docs"));
        assert!(scope_covers("docs", "docs"));
        assert!(scope_covers("docs", "docs/api"));
        assert!(!scope_covers("docs", "documentation"));
        assert!(!scope_covers("docs/api", "docs"));
        assert!(path_under("", "a.md"));
        assert!(path_under("docs", "docs/a.md"));
        assert!(!path_under("docs", "docs.md"));
        assert!(!path_under("docs", "docsx/a.md"));
    }

    #[test]
    fn a_listing_supersedes_its_own_lineage_only_by_descent() {
        let main = lineage("r", "main");
        let existing = [entry("old", "", "c1", Some(main.clone()), false)];
        let descends = git_plan(&existing, "", &main, false, &["c1"]);
        assert_eq!(descends.release, ["old"]);
        // A listing that does not descend becomes a second entry.
        let diverged = git_plan(&existing, "", &main, false, &[]);
        assert!(diverged.release.is_empty());
        assert!(diverged.judge_against.is_empty(), "a divergent entry judges nothing");
    }

    #[test]
    fn another_branch_is_never_released_by_a_branch_that_descends_from_it() {
        let existing = [entry("main", "", "c1", Some(lineage("r", "main")), true)];
        // A branch-off never releases the default entry.
        let off = git_plan(&existing, "", &lineage("r", "feature"), false, &["c1"]);
        assert!(off.release.is_empty());
        assert_eq!(off.judge_against, ["main"], "it is still an ancestor for judging");
    }

    #[test]
    fn a_default_branch_listing_releases_a_merged_branch_of_the_same_remote() {
        let existing = [
            entry("feature", "", "c2", Some(lineage("r", "feature")), false),
            entry("other", "", "c3", Some(lineage("r", "other")), false),
            entry("fork", "", "c2", Some(lineage("fork", "feature")), false),
        ];
        let merged = git_plan(&existing, "", &lineage("r", "main"), true, &["c2"]);
        assert_eq!(merged.release, ["feature"]);
        // A branch the default listing does not descend from stays, and so does another remote's.
        let not_merged = git_plan(&existing, "", &lineage("r", "main"), true, &["c3"]);
        assert_eq!(not_merged.release, ["other"]);
    }

    #[test]
    fn the_default_entry_is_released_only_by_a_descendant_of_its_own_lineage() {
        let existing = [entry("main", "", "c1", Some(lineage("r", "main")), true)];
        assert_eq!(
            git_plan(&existing, "", &lineage("r", "main"), true, &["c1"]).release,
            ["main"]
        );
        assert!(
            git_plan(&existing, "", &lineage("r", "main"), true, &[])
                .release
                .is_empty()
        );
        // A fork's main is another remote's lineage.
        assert!(
            git_plan(&existing, "", &lineage("fork", "main"), true, &["c1"])
                .release
                .is_empty()
        );
    }

    #[test]
    fn a_toplevel_listing_releases_a_nested_entry_and_a_nested_listing_overrides_a_broader_one_under_its_scope() {
        let main = lineage("r", "main");
        let existing = [
            entry("docs", "docs", "c1", Some(main.clone()), false),
            entry("top", "", "c1", Some(main.clone()), false),
        ];
        let top = git_plan(&existing, "", &main, false, &["c1"]);
        assert_eq!(top.release, ["docs", "top"]);

        let nested = git_plan(&existing, "docs", &main, false, &["c1"]);
        assert_eq!(nested.release, ["docs"]);
        assert_eq!(
            nested.override_under,
            ["top"],
            "the toplevel entry keeps everything else"
        );
    }

    #[test]
    fn a_default_listing_overrides_a_merged_branchs_nested_entry() {
        let existing = [entry("docs", "docs", "c2", Some(lineage("r", "feature")), false)];
        let top = git_plan(&existing, "", &lineage("r", "main"), true, &["c2"]);
        assert_eq!(top.release, ["docs"]);
        let broader = [entry("top", "", "c2", Some(lineage("r", "feature")), false)];
        let nested = git_plan(&broader, "docs", &lineage("r", "main"), true, &["c2"]);
        assert_eq!(nested.override_under, ["top"]);
    }

    #[test]
    fn disjoint_scopes_do_not_touch_each_other() {
        let main = lineage("r", "main");
        let existing = [entry("docs", "docs", "c1", Some(main.clone()), false)];
        let other = git_plan(&existing, "src", &main, false, &["c1"]);
        assert_eq!(other, Plan::default());
    }

    #[test]
    fn an_override_already_covered_is_not_recorded_twice() {
        let main = lineage("r", "main");
        let mut e = entry("top", "", "c1", Some(main.clone()), false);
        e.state.overridden_under = vec!["docs".to_string()];
        let again = git_plan(&[e], "docs/api", &main, false, &["c1"]);
        assert!(again.override_under.is_empty());

        let mut state = EntryState {
            overridden_under: vec!["docs/api".to_string(), "src".to_string()],
            ..EntryState::default()
        };
        assert!(add_override(&mut state, "docs"));
        assert_eq!(
            state.overridden_under,
            ["src", "docs"],
            "the narrower scope is absorbed"
        );
    }

    #[test]
    fn an_entry_that_is_full_of_overrides_keeps_protecting() {
        let mut state = EntryState::default();
        for n in 0..MAX_OVERRIDDEN_SCOPES {
            assert!(add_override(&mut state, &format!("s{n}")));
        }
        assert!(
            !add_override(&mut state, "one-more"),
            "the limit is reached, so nothing is recorded"
        );
        assert_eq!(state.overridden_under.len(), MAX_OVERRIDDEN_SCOPES);
    }

    #[test]
    fn a_corpus_listing_treats_every_older_entry_as_an_ancestor_by_recency() {
        let existing = [
            entry("sub", "wiki/sub", "x", None, false),
            entry("whole", "", "x", None, false),
        ];
        // A newer toplevel listing releases both.
        let top = plan(&existing, "", None, 100);
        assert_eq!(top.release, ["sub", "whole"]);
        // A newer nested listing releases the same scope and overrides the broader one under its own.
        let nested = plan(&existing, "wiki/sub", None, 100);
        assert_eq!(nested.release, ["sub"]);
        assert_eq!(nested.override_under, ["whole"]);
    }

    #[test]
    fn a_released_entry_is_still_an_ancestor_for_judging_but_is_not_released_twice() {
        let main = lineage("r", "main");
        let mut released = entry("old", "", "c1", Some(main.clone()), false);
        released.state.protecting = false;
        let p = git_plan(&[released], "", &main, false, &["c1"]);
        assert_eq!(p.judge_against, ["old"]);
        assert!(p.release.is_empty());
    }

    fn row(path: &str, tracked: Option<bool>) -> ListingEntryRow {
        ListingEntryRow {
            path: path.to_string(),
            tracked,
        }
    }

    #[test]
    fn a_git_listing_judges_only_tracked_paths_that_an_ancestor_recorded() {
        let ancestor = [
            row("a.md", Some(true)),
            row("b.md", Some(true)),
            row("note.md", Some(false)),
        ];
        let present: BTreeSet<&str> = ["a.md"].into_iter().collect();
        let absent = absent_paths("", &present, &[("", &ancestor)], true);
        assert_eq!(
            absent.into_iter().collect::<Vec<_>>(),
            ["b.md"],
            "untracked is never judged"
        );
    }

    #[test]
    fn a_listing_judges_only_under_its_scope_and_the_ancestors() {
        let ancestor = [row("docs/a.md", Some(true)), row("src/b.md", Some(true))];
        let present: BTreeSet<&str> = BTreeSet::new();
        let docs = absent_paths("docs", &present, &[("", &ancestor)], true);
        assert_eq!(docs.into_iter().collect::<Vec<_>>(), ["docs/a.md"]);
        let narrow = absent_paths("", &present, &[("src", &ancestor)], true);
        assert_eq!(narrow.into_iter().collect::<Vec<_>>(), ["src/b.md"]);
    }

    #[test]
    fn a_closed_out_scope_judges_every_tracked_path_under_it() {
        let ancestor = [row("docs/a.md", Some(true)), row("docs/b.md", Some(false))];
        let absent = absent_paths("docs", &BTreeSet::new(), &[("docs", &ancestor)], true);
        assert_eq!(absent.into_iter().collect::<Vec<_>>(), ["docs/a.md"]);
    }

    #[test]
    fn a_corpus_listing_judges_every_path_an_earlier_listing_had() {
        let earlier = [row("a", None), row("b", None)];
        let present: BTreeSet<&str> = ["a"].into_iter().collect();
        let absent = absent_paths("", &present, &[("", &earlier)], false);
        assert_eq!(absent.into_iter().collect::<Vec<_>>(), ["b"]);
    }

    #[test]
    fn a_head_with_no_state_protects_and_an_override_stops_protection_under_its_scope() {
        let mut head = ListingHead {
            run_uuid: "r".to_string(),
            principal: "p".to_string(),
            kind: "doc".to_string(),
            source: "@repo/x".to_string(),
            scope: String::new(),
            revision: None,
            base_url: None,
            pages: 1,
            entries: 0,
            started_at_ms: 0,
            completed_at_ms: 0,
            extra: serde_json::Map::new(),
        };
        assert!(protects(&head, "docs/a.md"));
        head.set_state(&EntryState {
            overridden_under: vec!["docs".to_string()],
            ..EntryState::default()
        });
        assert!(!protects(&head, "docs/a.md"));
        assert!(protects(&head, "src/a.md"));
        head.set_state(&EntryState {
            protecting: false,
            ..EntryState::default()
        });
        assert!(!protects(&head, "src/a.md"));
    }
}
