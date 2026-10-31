//! Source listings: what a complete run saw of its source, held per layer registration.
//!
//! A run that lists its whole source sends the listing in pages after it has walked the source. Three kinds of record
//! hold it, all keyed by the layer registration and none of them graph nodes in a layer, so sync never copies them
//! and deleting the registration deletes them:
//!
//! - `_PendingRun`: a run that has started and not yet finished. It carries the server time of the start and the
//!   principal that started it. A run that dies part-way leaves it, and it is dropped after [`PENDING_RUN_TTL_MS`].
//! - `_ListingPage`: one page of entries, keyed by run and page number. A page is written once, so no write grows with
//!   the listing.
//! - `_Listing`: the head of a finished listing, keyed by run. It names the source, the scope and the number of pages.
//!   It is written when the last page arrives, and the pages it names are the ones already stored under the run.
//!
//! A new listing replaces the earlier one of the same source and scope. The head also carries the revision and a
//! free-form `extra` map, so a later reader of lineage can add fields without a new label.

use std::collections::HashMap;

use grafeo::Value;
use serde::{Deserialize, Serialize};

use super::{LayerRegistry, value_as_str};
use crate::{Error, LayerId, Result};

/// How long a pending run is kept, in milliseconds. A run that has not finished by then is taken to have died.
pub const PENDING_RUN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Most pending runs one layer keeps. A start past it drops the oldest, which is the likeliest to be dead. The cap
/// bounds what the list in a start request reads, and so how long a start holds the manager lock.
pub(super) const MAX_PENDING_RUNS: usize = 256;

/// Most expired pending runs one start drops. A layer with more waits for its next starts, so no start does unbounded
/// work under the manager lock.
const MAX_SWEEP_PER_START: usize = 64;

/// The labels of the records in this module, so deleting a registration can clear them all.
pub(super) const LISTING_LABELS: [&str; 3] = ["_PendingRun", "_ListingPage", "_Listing"];

/// A run that has started and not finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRun {
    pub run_uuid: String,
    /// The principal that started the run. Only this principal may finish it.
    pub principal: String,
    /// The server time of the start, in milliseconds since the Unix epoch.
    pub started_at_ms: i64,
}

/// One source page or file a listing holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingEntryRow {
    pub path: String,
    /// Whether git tracked the file at the listing's revision. `None` for a source that is not git.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracked: Option<bool>,
}

/// The head of a finished listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingHead {
    pub run_uuid: String,
    pub principal: String,
    /// `doc` or `connector`.
    pub kind: String,
    pub source: String,
    /// The source-relative directory the run walked. Empty for the source's root and for a connector.
    pub scope: String,
    /// The commit a git listing was taken at.
    pub revision: Option<String>,
    /// The normalized base URL a connector listing speaks for.
    pub base_url: Option<String>,
    pub pages: u32,
    pub entries: u64,
    /// The server time the run started, in milliseconds since the Unix epoch.
    pub started_at_ms: i64,
    /// The server time the run was stamped complete.
    pub completed_at_ms: i64,
    /// Fields a later reader adds, as a JSON object. Empty for now.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl ListingHead {
    /// Whether `other` speaks for the same source, scope and base URL, so one replaces the other.
    fn same_subject(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.source == other.source
            && self.scope == other.scope
            && self.base_url == other.base_url
    }
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidIngestState { reason: reason.into() }
}

/// Checks that stored pages are exactly pages `0..pages` and hold `entries` entries in all.
fn check_whole(run_uuid: &str, pages: u32, entries: u64, counts: &[(u32, u64)]) -> Result<()> {
    let mut numbers: Vec<u32> = counts.iter().map(|(page, _)| *page).collect();
    numbers.sort_unstable();
    if numbers != (0..pages).collect::<Vec<u32>>() {
        return Err(invalid(format!(
            "run `{run_uuid}` names {pages} listing pages, and the pages stored are {numbers:?}. The listing is not whole"
        )));
    }
    let stored: u64 = counts.iter().map(|(_, count)| *count).sum();
    if stored != entries {
        return Err(invalid(format!(
            "run `{run_uuid}` names {entries} listing entries, and the pages hold {stored}. The listing is not whole"
        )));
    }
    Ok(())
}

fn string_param(value: &str) -> Value {
    Value::String(value.into())
}

fn int_param(value: i64) -> Value {
    Value::Int64(value)
}

fn optional_str(value: &Value) -> Option<String> {
    value_as_str(value).map(str::to_string)
}

fn int_of(value: &Value) -> i64 {
    match value {
        Value::Int64(n) => *n,
        _ => 0,
    }
}

impl LayerRegistry {
    /// Records the start of a run in a layer, and drops that layer's pending runs older than [`PENDING_RUN_TTL_MS`].
    ///
    /// The start is idempotent for the principal that made it: a second call keeps the first start time. Another
    /// principal naming the same run is refused. The layer must be registered. The caller has already authorized the
    /// write.
    pub fn start_pending_run(
        &self,
        layer_id: &LayerId,
        run_uuid: &str,
        principal: &str,
        now_ms: i64,
    ) -> Result<PendingRun> {
        if run_uuid.is_empty() || principal.is_empty() {
            return Err(invalid("a pending run needs a run UUID and a principal"));
        }
        self.require_registered(layer_id)?;
        // A run that already has a finished listing is not started again. A late duplicate answers with the run's own
        // start and records nothing, since a pending record for a finished run is never cleared.
        if let Some(head) = self.listing_head(layer_id, run_uuid)? {
            if head.principal != principal {
                return Err(invalid(format!("run `{run_uuid}` was started by another principal")));
            }
            return Ok(PendingRun {
                run_uuid: run_uuid.to_string(),
                principal: principal.to_string(),
                started_at_ms: head.started_at_ms,
            });
        }
        let mut pending = self.list_pending_runs(layer_id)?;
        if let Some(existing) = pending.iter().find(|run| run.run_uuid == run_uuid) {
            if existing.principal != principal {
                return Err(invalid(format!("run `{run_uuid}` was started by another principal")));
            }
            return Ok(existing.clone());
        }
        self.drop_expired_pending_runs(layer_id, now_ms, &mut pending)?;
        // Past the cap the oldest make room, so the layer never holds more than the cap after this start.
        while pending.len() >= MAX_PENDING_RUNS {
            let oldest = pending.remove(0);
            if self.listing_head(layer_id, &oldest.run_uuid)?.is_none() {
                self.delete_listing_pages(layer_id, &oldest.run_uuid)?;
            }
            self.delete_pending_run(layer_id, &oldest.run_uuid)?;
        }
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        params.insert("p2".to_owned(), string_param(principal));
        params.insert("p3".to_owned(), int_param(now_ms));
        self.db.session().execute_with_params(
            "INSERT (:_PendingRun {layer_id: $p0, run_uuid: $p1, principal: $p2, started_ms: $p3})",
            params,
        )?;
        Ok(PendingRun {
            run_uuid: run_uuid.to_string(),
            principal: principal.to_string(),
            started_at_ms: now_ms,
        })
    }

    /// Reads one pending run of a layer.
    pub fn pending_run(&self, layer_id: &LayerId, run_uuid: &str) -> Result<Option<PendingRun>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_PendingRun WHERE n.layer_id = $p0 AND n.run_uuid = $p1) RETURN n.principal, n.started_ms",
            params,
        )?;
        Ok(result.rows().first().map(|row| PendingRun {
            run_uuid: run_uuid.to_string(),
            principal: optional_str(&row[0]).unwrap_or_default(),
            started_at_ms: int_of(&row[1]),
        }))
    }

    /// Lists the pending runs of a layer, oldest first.
    pub fn list_pending_runs(&self, layer_id: &LayerId) -> Result<Vec<PendingRun>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_PendingRun WHERE n.layer_id = $p0) \
             RETURN n.run_uuid, n.principal, n.started_ms ORDER BY n.started_ms",
            params,
        )?;
        Ok(result
            .rows()
            .iter()
            .map(|row| PendingRun {
                run_uuid: optional_str(&row[0]).unwrap_or_default(),
                principal: optional_str(&row[1]).unwrap_or_default(),
                started_at_ms: int_of(&row[2]),
            })
            .collect())
    }

    /// Deletes up to [`MAX_SWEEP_PER_START`] of the layer's pending runs that started more than [`PENDING_RUN_TTL_MS`]
    /// before `now_ms`, oldest first, with the pages they stored, and takes them out of `pending`. The rest wait for a
    /// later start.
    ///
    /// A run that has a finished listing keeps its pages, since they are the listing's. Only its stale pending record
    /// goes.
    fn drop_expired_pending_runs(&self, layer_id: &LayerId, now_ms: i64, pending: &mut Vec<PendingRun>) -> Result<()> {
        let cutoff = now_ms.saturating_sub(PENDING_RUN_TTL_MS);
        let expired: Vec<String> = pending
            .iter()
            .filter(|run| run.started_at_ms < cutoff)
            .take(MAX_SWEEP_PER_START)
            .map(|run| run.run_uuid.clone())
            .collect();
        if expired.is_empty() {
            return Ok(());
        }
        let finished: std::collections::HashSet<String> = self
            .list_listing_heads(layer_id)?
            .into_iter()
            .map(|head| head.run_uuid)
            .collect();
        for run_uuid in &expired {
            if !finished.contains(run_uuid) {
                self.delete_listing_pages(layer_id, run_uuid)?;
            }
            self.delete_pending_run(layer_id, run_uuid)?;
        }
        pending.retain(|run| !expired.contains(&run.run_uuid));
        Ok(())
    }

    fn delete_pending_run(&self, layer_id: &LayerId, run_uuid: &str) -> Result<()> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        self.db.session().execute_with_params(
            "MATCH (n:_PendingRun WHERE n.layer_id = $p0 AND n.run_uuid = $p1) DELETE n",
            params,
        )?;
        Ok(())
    }

    fn delete_listing_pages(&self, layer_id: &LayerId, run_uuid: &str) -> Result<()> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        self.db.session().execute_with_params(
            "MATCH (n:_ListingPage WHERE n.layer_id = $p0 AND n.run_uuid = $p1) DELETE n",
            params,
        )?;
        Ok(())
    }

    /// Stores one page of a pending run's listing. A page sent again replaces itself, and the write touches that page
    /// alone.
    ///
    /// The run must be pending under `principal`. The caller has already authorized the write.
    pub fn store_listing_page(
        &self,
        layer_id: &LayerId,
        run_uuid: &str,
        principal: &str,
        page: u32,
        entries: &[ListingEntryRow],
    ) -> Result<()> {
        let pending = self
            .pending_run(layer_id, run_uuid)?
            .ok_or_else(|| invalid(format!("run `{run_uuid}` is not pending. Start the run first")))?;
        if pending.principal != principal {
            return Err(invalid(format!("run `{run_uuid}` was started by another principal")));
        }
        let entries_json = serde_json::to_string(entries).expect("listing entries serialize");
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        params.insert("p2".to_owned(), int_param(i64::from(page)));
        let session = self.db.session();
        session.execute_with_params(
            "MATCH (n:_ListingPage WHERE n.layer_id = $p0 AND n.run_uuid = $p1 AND n.page = $p2) DELETE n",
            params.clone(),
        )?;
        params.insert("p3".to_owned(), int_param(entries.len() as i64));
        params.insert("p4".to_owned(), string_param(&entries_json));
        session.execute_with_params(
            "INSERT (:_ListingPage {layer_id: $p0, run_uuid: $p1, page: $p2, entry_count: $p3, entries_json: $p4})",
            params,
        )?;
        Ok(())
    }

    /// Reads the head of a finished listing by its run.
    pub fn listing_head(&self, layer_id: &LayerId, run_uuid: &str) -> Result<Option<ListingHead>> {
        Ok(self
            .list_listing_heads(layer_id)?
            .into_iter()
            .find(|head| head.run_uuid == run_uuid))
    }

    /// Lists the finished listings of a layer, oldest first.
    pub fn list_listing_heads(&self, layer_id: &LayerId) -> Result<Vec<ListingHead>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_Listing WHERE n.layer_id = $p0) \
             RETURN n.run_uuid, n.principal, n.kind, n.source, n.scope, n.revision, n.base_url, n.pages, n.entries, \
             n.started_ms, n.completed_ms, n.extra_json ORDER BY n.completed_ms",
            params,
        )?;
        result
            .rows()
            .iter()
            .map(|row| {
                let extra = match optional_str(&row[11]) {
                    Some(text) => serde_json::from_str(&text)
                        .map_err(|e| invalid(format!("stored listing has corrupt extra fields: {e}")))?,
                    None => serde_json::Map::new(),
                };
                Ok(ListingHead {
                    run_uuid: optional_str(&row[0]).unwrap_or_default(),
                    principal: optional_str(&row[1]).unwrap_or_default(),
                    kind: optional_str(&row[2]).unwrap_or_default(),
                    source: optional_str(&row[3]).unwrap_or_default(),
                    scope: optional_str(&row[4]).unwrap_or_default(),
                    revision: optional_str(&row[5]),
                    base_url: optional_str(&row[6]),
                    pages: u32::try_from(int_of(&row[7])).unwrap_or(0),
                    entries: u64::try_from(int_of(&row[8])).unwrap_or(0),
                    started_at_ms: int_of(&row[9]),
                    completed_at_ms: int_of(&row[10]),
                    extra,
                })
            })
            .collect()
    }

    /// Reads every entry of a finished listing, in page order.
    ///
    /// A run with no finished listing reads as no entries. A finished listing must be whole: its stored pages are exactly
    /// the pages its head names, and they hold the entries it names. A listing that is not reads as an error, since a
    /// short list would read as a source that lost files.
    pub fn load_listing_entries(&self, layer_id: &LayerId, run_uuid: &str) -> Result<Vec<ListingEntryRow>> {
        let Some(head) = self.listing_head(layer_id, run_uuid)? else {
            return Ok(Vec::new());
        };
        let counts = self.load_page_counts(layer_id, run_uuid)?;
        check_whole(&head.run_uuid, head.pages, head.entries, &counts)?;
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_ListingPage WHERE n.layer_id = $p0 AND n.run_uuid = $p1) RETURN n.page, n.entries_json",
            params,
        )?;
        let mut pages: Vec<(i64, String)> = result
            .rows()
            .iter()
            .map(|row| (int_of(&row[0]), optional_str(&row[1]).unwrap_or_default()))
            .collect();
        pages.sort_by_key(|(page, _)| *page);
        let mut entries = Vec::new();
        for (_, json) in pages {
            let mut page: Vec<ListingEntryRow> =
                serde_json::from_str(&json).map_err(|e| invalid(format!("stored listing page is corrupt: {e}")))?;
            entries.append(&mut page);
        }
        Ok(entries)
    }

    /// The stored pages of a run as `(page, entry count)`. It leaves the entries unread, so a check that only counts
    /// does not move a whole listing through the manager lock.
    fn load_page_counts(&self, layer_id: &LayerId, run_uuid: &str) -> Result<Vec<(u32, u64)>> {
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        let result = self.db.session().execute_with_params(
            "MATCH (n:_ListingPage WHERE n.layer_id = $p0 AND n.run_uuid = $p1) RETURN n.page, n.entry_count",
            params,
        )?;
        Ok(result
            .rows()
            .iter()
            .map(|row| {
                (
                    u32::try_from(int_of(&row[0])).unwrap_or(u32::MAX),
                    u64::try_from(int_of(&row[1])).unwrap_or(0),
                )
            })
            .collect())
    }

    /// Stamps a pending run complete: writes the head of its listing, turns the pending record into it, and replaces
    /// the earlier listing of the same source and scope.
    ///
    /// The stored pages must be exactly pages `0..head.pages` and hold `head.entries` entries. The call fills in the
    /// run's principal and start from the pending record, and the completion time from `now_ms`. A run that already
    /// has a head under the same principal is complete, and the call changes nothing but a pending record left behind.
    /// The caller has already authorized the write.
    pub fn complete_listing(&self, layer_id: &LayerId, mut head: ListingHead, now_ms: i64) -> Result<ListingHead> {
        self.require_registered(layer_id)?;
        if let Some(existing) = self.listing_head(layer_id, &head.run_uuid)? {
            if existing.principal != head.principal {
                return Err(invalid(format!(
                    "run `{}` was started by another principal",
                    head.run_uuid
                )));
            }
            self.delete_pending_run(layer_id, &head.run_uuid)?;
            return Ok(existing);
        }
        let pending = self
            .pending_run(layer_id, &head.run_uuid)?
            .ok_or_else(|| invalid(format!("run `{}` is not pending. Start the run first", head.run_uuid)))?;
        if pending.principal != head.principal {
            return Err(invalid(format!(
                "run `{}` was started by another principal",
                head.run_uuid
            )));
        }
        let counts = self.load_page_counts(layer_id, &head.run_uuid)?;
        check_whole(&head.run_uuid, head.pages, head.entries, &counts)?;
        head.started_at_ms = pending.started_at_ms;
        head.completed_at_ms = now_ms;

        let earlier: Vec<ListingHead> = self
            .list_listing_heads(layer_id)?
            .into_iter()
            .filter(|other| head.same_subject(other))
            .collect();

        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(&head.run_uuid));
        params.insert("p2".to_owned(), string_param(&head.principal));
        params.insert("p3".to_owned(), string_param(&head.kind));
        params.insert("p4".to_owned(), string_param(&head.source));
        params.insert("p5".to_owned(), string_param(&head.scope));
        params.insert("p6".to_owned(), int_param(i64::from(head.pages)));
        params.insert("p7".to_owned(), int_param(head.entries as i64));
        params.insert("p8".to_owned(), int_param(head.started_at_ms));
        params.insert("p9".to_owned(), int_param(head.completed_at_ms));
        let extra_json = serde_json::to_string(&head.extra).expect("a JSON object serializes");
        params.insert("p10".to_owned(), string_param(&extra_json));
        // A missing revision or base URL is a missing property, so a row stays the shape it always had.
        let mut insert = "INSERT (:_Listing {layer_id: $p0, run_uuid: $p1, principal: $p2, kind: $p3, source: $p4, \
                          scope: $p5, pages: $p6, entries: $p7, started_ms: $p8, completed_ms: $p9, extra_json: $p10"
            .to_owned();
        if let Some(revision) = &head.revision {
            params.insert("p11".to_owned(), string_param(revision));
            insert.push_str(", revision: $p11");
        }
        if let Some(base_url) = &head.base_url {
            params.insert("p12".to_owned(), string_param(base_url));
            insert.push_str(", base_url: $p12");
        }
        insert.push_str("})");
        self.db.session().execute_with_params(&insert, params)?;

        // The new head is written before anything goes, so a failure in between loses no listing.
        for other in &earlier {
            self.delete_listing(layer_id, &other.run_uuid)?;
        }
        self.delete_pending_run(layer_id, &head.run_uuid)?;
        Ok(head)
    }

    /// Deletes a finished listing and its pages.
    fn delete_listing(&self, layer_id: &LayerId, run_uuid: &str) -> Result<()> {
        self.delete_listing_pages(layer_id, run_uuid)?;
        let mut params = HashMap::new();
        params.insert("p0".to_owned(), string_param(layer_id.as_str()));
        params.insert("p1".to_owned(), string_param(run_uuid));
        self.db.session().execute_with_params(
            "MATCH (n:_Listing WHERE n.layer_id = $p0 AND n.run_uuid = $p1) DELETE n",
            params,
        )?;
        Ok(())
    }

    /// Whether a layer holds any listing record: a pending run, a stored page or a finished head.
    pub fn holds_listing_state(&self, layer_id: &LayerId) -> Result<bool> {
        let session = self.db.session();
        for label in LISTING_LABELS {
            let mut params = HashMap::new();
            params.insert("p0".to_owned(), string_param(layer_id.as_str()));
            let result = session.execute_with_params(
                &format!("MATCH (n:{label} WHERE n.layer_id = $p0) RETURN n.layer_id"),
                params,
            )?;
            if !result.rows().is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
