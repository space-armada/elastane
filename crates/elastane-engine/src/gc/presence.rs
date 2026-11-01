//! The presence check: pages that their source's listings judged absent.
//!
//! A run with a complete listing of its source records, per layer registration, which paths it saw. A later listing
//! that no longer lists a path its history had tracked leaves an absence record for it. This module turns those
//! records into GC candidates. It never reads synced copies, and it reads listing state of its own layer only.
//!
//! A page is a candidate only when all of these hold:
//!
//! - It has an absence record for its source and path.
//! - At least one protecting listing of its source covers its path, and none of the covering ones lists it.
//! - Every live chunk of the page was inserted, and last written, before the start of the run that made the latest
//!   absence record.
//! - No full protecting set covers its path.
//!
//! Every check that cannot be answered fails toward a missed deletion. A page whose chunks disagree about their
//! source, a listing whose rows cannot be read, and a page that no protecting listing covers all leave the page live.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use grafeo::Value;

use elastane_core::{
    AbsenceRecord, FullScope, Layer, LayerId, LayerRegistry, ListingHead, page_key_of, path_under, protects,
};

use crate::Result;

/// A source with this many live pages or fewer has a cap of [`PRESENCE_CAP_FLOOR`] pages.
pub const PRESENCE_CAP_FLOOR: u64 = 3;

/// The cap is one page in this many of the source's live pages, rounded up, and never below the floor.
const PRESENCE_CAP_DIVISOR: u64 = 10;

/// The pages one source may have flagged in one scan before the scan refuses that source.
pub fn presence_cap(live_pages: u64) -> u64 {
    live_pages.div_ceil(PRESENCE_CAP_DIVISOR).max(PRESENCE_CAP_FLOOR)
}

/// The most listing entries one load reads, across every protecting listing of the layer's sources with absence
/// records. A listing is capped at 200000 entries, so this holds a few full ones. A source past it is refused.
pub const PRESENCE_LOAD_ROW_BUDGET: u64 = 1_000_000;

/// What the presence check reads from the layer registration, loaded once per scan by the caller.
///
/// The engine holds no registry of its own. A caller with one calls [`PresenceInputs::load`]. An empty value turns
/// the check off.
#[derive(Debug, Clone, Default)]
pub struct PresenceInputs {
    /// Every finished listing of the layer.
    heads: Vec<ListingHead>,
    /// The absence records of each source that has any.
    absences: BTreeMap<String, Vec<AbsenceRecord>>,
    /// Sources whose absence records could not be read, with the reason.
    absence_errors: BTreeMap<String, String>,
    /// The scopes whose protecting set is over its limit.
    full_scopes: Vec<FullScope>,
    /// The paths each protecting listing of a source with absence records lists, by run. An error says why the rows
    /// could not be read.
    entries: HashMap<String, std::result::Result<HashSet<String>, String>>,
    /// Sources whose refusal the operator overrode.
    force_sources: BTreeSet<String>,
}

impl PresenceInputs {
    /// Reads the listing state of `layer_id`. `force_sources` names the sources whose per-source cap is overridden, by
    /// their printed form.
    pub fn load(registry: &LayerRegistry, layer_id: &LayerId, force_sources: &[String]) -> Result<Self> {
        let heads = registry.list_listing_heads(layer_id)?;
        let full_scopes = registry.full_listing_scopes(layer_id)?;
        let sources: BTreeSet<&str> = heads.iter().map(|head| head.source.as_str()).collect();
        let mut absences = BTreeMap::new();
        let mut absence_errors = BTreeMap::new();
        for source in sources {
            match registry.absence_records(layer_id, source) {
                Ok(records) if records.is_empty() => {}
                Ok(records) => {
                    absences.insert(source.to_string(), records);
                }
                Err(e) => {
                    absence_errors.insert(source.to_string(), e.to_string());
                }
            }
        }
        // The load reads rows under the manager lock, so it has a budget. A head past it is not read, and its source
        // is refused as unreadable, which leaves the source's pages live.
        let mut budget = PRESENCE_LOAD_ROW_BUDGET;
        let mut entries = HashMap::new();
        for head in heads
            .iter()
            .filter(|head| head.state().protecting && absences.contains_key(&head.source))
        {
            if head.entries > budget {
                entries.insert(
                    head.run_uuid.clone(),
                    Err(format!(
                        "its listings hold more entries than the {PRESENCE_LOAD_ROW_BUDGET} one scan reads. \
                         Release listings that are no longer needed with `db gc listings drop`"
                    )),
                );
                continue;
            }
            budget -= head.entries;
            let paths = registry
                .load_listing_entries(layer_id, &head.run_uuid)
                .map(|rows| rows.into_iter().map(|row| row.path).collect::<HashSet<String>>())
                .map_err(|e| e.to_string());
            entries.insert(head.run_uuid.clone(), paths);
        }
        Ok(Self {
            heads,
            absences,
            absence_errors,
            full_scopes,
            entries,
            force_sources: force_sources.iter().cloned().collect(),
        })
    }

    /// Whether the check has anything to look at.
    fn is_empty(&self) -> bool {
        self.absences.is_empty() && self.absence_errors.is_empty()
    }
}

/// One chunk of a page that the presence check flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceCandidate {
    pub canonical_id: String,
    pub page_key: String,
    /// The source's printed form, which `--force-source` takes.
    pub source: String,
    /// The page's path within its source.
    pub path: String,
    /// The start of the run that made the latest absence record.
    pub judged_run_started_at_ms: i64,
}

/// Why the check withheld pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceRefusalReason {
    /// More pages than the source's cap.
    OverCap,
    /// The protecting set of a scope the pages lie under is over its limit.
    FullSet { scopes: Vec<String> },
    /// Listing state of the source could not be read.
    Unreadable { reason: String },
}

/// Pages of one source that the check found but did not flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceRefusal {
    /// The source's printed form, which `--force-source` takes.
    pub source: String,
    pub reason: PresenceRefusalReason,
    /// The source-relative paths of the withheld pages.
    pub paths: Vec<String>,
    pub live_pages: u64,
    pub cap: u64,
}

impl PresenceRefusal {
    /// A short machine name for the reason.
    pub fn kind(&self) -> &'static str {
        match self.reason {
            PresenceRefusalReason::OverCap => "over_cap",
            PresenceRefusalReason::FullSet { .. } => "full_set",
            PresenceRefusalReason::Unreadable { .. } => "unreadable",
        }
    }

    /// Whether `--force-source` can override this refusal.
    pub fn forceable(&self) -> bool {
        matches!(self.reason, PresenceRefusalReason::OverCap)
    }

    /// The refusal as one operator-facing sentence.
    pub fn message(&self, layer_id: &str) -> String {
        match &self.reason {
            PresenceRefusalReason::OverCap => format!(
                "source `{}` in layer `{layer_id}` has {} deleted page(s) of {} live (cap = {}); pass --force-source '{}' to override",
                self.source,
                self.paths.len(),
                self.live_pages,
                self.cap,
                self.source,
            ),
            PresenceRefusalReason::FullSet { scopes } => format!(
                "source `{}` in layer `{layer_id}` holds more protecting listings than the limit under scope(s) {}, so {} page(s) were not flagged; release one with `db gc listings drop --layer {layer_id} <run>`",
                self.source,
                scopes.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", "),
                self.paths.len(),
            ),
            PresenceRefusalReason::Unreadable { reason } => format!(
                "the listing state of source `{}` in layer `{layer_id}` could not be read, so no page of it was flagged: {reason}",
                self.source,
            ),
        }
    }
}

/// What the presence check found.
#[derive(Debug, Clone, Default)]
pub struct PresenceOutcome {
    pub candidates: Vec<PresenceCandidate>,
    /// Distinct pages in `candidates`.
    pub page_count: u64,
    pub refusals: Vec<PresenceRefusal>,
}

/// One live chunk, as the check reads it.
struct Row {
    canonical_id: String,
    inserted_at: Option<i64>,
    /// The last time an ingest wrote this chunk, which an unchanged re-send also moves.
    last_ingested_at: Option<i64>,
    source: Option<String>,
    path: Option<String>,
    base_url: Option<String>,
}

/// Reads every live chunk that carries no sync provenance. A synced copy belongs to the sync source's layer, and
/// removing it is not this check's job.
fn read_rows(layer: &dyn Layer) -> Result<Vec<Row>> {
    let result = layer.execute_query(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL AND n._provenance_sync_source_instance IS NULL \
         RETURN n.canonical_id, n.inserted_at, n._coord_source, n._coord_path, n._coord_base_url, \
                n.last_ingested_at",
    )?;
    let text = |value: Option<&Value>| match value {
        Some(Value::String(s)) => Some(s.to_string()),
        _ => None,
    };
    let mut rows = Vec::new();
    for row in result.rows() {
        let Some(canonical_id) = text(row.first()) else {
            continue;
        };
        rows.push(Row {
            canonical_id,
            inserted_at: match row.get(1) {
                Some(Value::Int64(n)) => Some(*n),
                _ => None,
            },
            source: text(row.get(2)),
            path: text(row.get(3)),
            base_url: text(row.get(4)),
            last_ingested_at: match row.get(5) {
                Some(Value::Int64(n)) => Some(*n),
                _ => None,
            },
        });
    }
    Ok(rows)
}

/// A page whose chunks all name one source and path.
struct Page<'a> {
    page_key: &'a str,
    chunks: Vec<&'a Row>,
}

/// The coordinates all of a page's chunks share, or `None` when any chunk lacks them or two chunks differ.
fn shared_coordinates<'a>(chunks: &[&'a Row]) -> Option<(&'a str, &'a str, Option<&'a str>)> {
    let first = chunks.first()?;
    let source = first.source.as_deref()?;
    let path = first.path.as_deref()?;
    let base_url = first.base_url.as_deref();
    chunks
        .iter()
        .all(|c| {
            c.source.as_deref() == Some(source) && c.path.as_deref() == Some(path) && c.base_url.as_deref() == base_url
        })
        .then_some((source, path, base_url))
}

/// Runs the presence check over `layer`.
pub fn presence_check(layer: &dyn Layer, inputs: &PresenceInputs) -> Result<PresenceOutcome> {
    if inputs.is_empty() {
        return Ok(PresenceOutcome::default());
    }
    let rows = read_rows(layer)?;

    // Group chunks into pages by page key, so no page is ever split into unrelated chunks.
    let mut by_page: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in &rows {
        if let Some(key) = page_key_of(&row.canonical_id) {
            by_page.entry(key).or_default().push(row);
        }
    }
    let pages: Vec<Page<'_>> = by_page
        .into_iter()
        .map(|(page_key, chunks)| Page { page_key, chunks })
        .collect();

    // A source's live pages are the denominator of its cap. A page whose chunks disagree is left out, which lowers
    // the cap and so errs toward refusing.
    let mut live_pages: HashMap<&str, u64> = HashMap::new();
    for page in &pages {
        if let Some((source, _, _)) = shared_coordinates(&page.chunks) {
            *live_pages.entry(source).or_default() += 1;
        }
    }

    // The latest start of an absence record, per source, base URL and path.
    let mut judged: HashMap<&str, HashMap<(Option<&str>, &str), i64>> = HashMap::new();
    for (source, records) in &inputs.absences {
        let slot = judged.entry(source.as_str()).or_default();
        for record in records {
            let start = slot
                .entry((record.base_url.as_deref(), record.path.as_str()))
                .or_insert(record.started_at_ms);
            *start = (*start).max(record.started_at_ms);
        }
    }

    // A source whose listing state cannot be read is refused once, as a whole. Which of its pages the missing state
    // would have protected is unknown, so none is flagged.
    let mut unreadable: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (source, reason) in &inputs.absence_errors {
        unreadable.entry(source.as_str()).or_default().insert(reason.clone());
    }
    for head in inputs.heads.iter().filter(|h| h.state().protecting) {
        if !inputs.absences.contains_key(&head.source) {
            continue;
        }
        match inputs.entries.get(&head.run_uuid) {
            Some(Ok(_)) => {}
            Some(Err(reason)) => {
                unreadable
                    .entry(head.source.as_str())
                    .or_default()
                    .insert(reason.clone());
            }
            None => {
                unreadable
                    .entry(head.source.as_str())
                    .or_default()
                    .insert(format!("the rows of listing {} were not loaded", head.run_uuid));
            }
        }
    }

    let mut flagged: BTreeMap<&str, Vec<(&Page<'_>, &str, i64)>> = BTreeMap::new();
    let mut full: BTreeMap<&str, (BTreeSet<String>, Vec<String>)> = BTreeMap::new();

    for page in &pages {
        let Some((source, path, base_url)) = shared_coordinates(&page.chunks) else {
            continue;
        };
        if unreadable.contains_key(source) {
            continue;
        }
        let Some(&started) = judged.get(source).and_then(|m| m.get(&(base_url, path))) else {
            continue;
        };

        // The listings of this source that speak for the path.
        let covering: Vec<&ListingHead> = inputs
            .heads
            .iter()
            .filter(|head| head.source == source && head.base_url.as_deref() == base_url && protects(head, path))
            .collect();
        if covering.is_empty() {
            continue;
        }
        let present = covering
            .iter()
            .any(|head| matches!(inputs.entries.get(&head.run_uuid), Some(Ok(paths)) if paths.contains(path)));
        if present {
            continue;
        }
        let full_here: Vec<&FullScope> = inputs
            .full_scopes
            .iter()
            .filter(|f| f.source == source && path_under(&f.scope, path))
            .collect();
        if !full_here.is_empty() {
            let slot = full.entry(source).or_default();
            slot.0.extend(full_here.iter().map(|f| f.scope.clone()));
            slot.1.push(path.to_string());
            continue;
        }
        // The write fence: a page with a chunk inserted, or sent again unchanged, at or after the judging run's start
        // may have been re-added since. A run that records no listing cannot clear the judgment, and an unchanged
        // re-send moves only `last_ingested_at`. A chunk with no stamp predates every run.
        if page.chunks.iter().any(|c| {
            c.inserted_at.is_some_and(|at| at >= started) || c.last_ingested_at.is_some_and(|at| at >= started)
        }) {
            continue;
        }
        flagged.entry(source).or_default().push((page, path, started));
    }

    let mut outcome = PresenceOutcome::default();
    for (source, pages) in flagged {
        let live = live_pages.get(source).copied().unwrap_or(0);
        let cap = presence_cap(live);
        if pages.len() as u64 > cap && !inputs.force_sources.contains(source) {
            outcome.refusals.push(PresenceRefusal {
                source: source.to_string(),
                reason: PresenceRefusalReason::OverCap,
                paths: pages.iter().map(|(_, path, _)| path.to_string()).collect(),
                live_pages: live,
                cap,
            });
            continue;
        }
        for (page, path, started) in pages {
            outcome.page_count += 1;
            // Every chunk of the page goes, including one the high-water pass also flags. Whether that pass is held
            // back or not, the page is retired whole. Marking skips a chunk the first pass already marked.
            for chunk in &page.chunks {
                outcome.candidates.push(PresenceCandidate {
                    canonical_id: chunk.canonical_id.clone(),
                    page_key: page.page_key.to_string(),
                    source: source.to_string(),
                    path: path.to_string(),
                    judged_run_started_at_ms: started,
                });
            }
        }
    }
    for (source, (scopes, paths)) in full {
        let live = live_pages.get(source).copied().unwrap_or(0);
        outcome.refusals.push(PresenceRefusal {
            source: source.to_string(),
            reason: PresenceRefusalReason::FullSet {
                scopes: scopes.into_iter().collect(),
            },
            paths,
            live_pages: live,
            cap: presence_cap(live),
        });
    }
    for (source, reasons) in unreadable {
        let live = live_pages.get(source).copied().unwrap_or(0);
        outcome.refusals.push(PresenceRefusal {
            source: source.to_string(),
            reason: PresenceRefusalReason::Unreadable {
                reason: reasons.into_iter().collect::<Vec<_>>().join("; "),
            },
            paths: Vec::new(),
            live_pages: live,
            cap: presence_cap(live),
        });
    }
    outcome
        .refusals
        .sort_by(|a, b| a.source.cmp(&b.source).then(a.kind().cmp(b.kind())));
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    use elastane_core::Priority;
    use elastane_layer::SeparateDbLayer;

    const SOURCE: &str = "@corpus/wiki";

    fn layer_with_pages(count: usize) -> SeparateDbLayer {
        let layer = SeparateDbLayer::new_in_memory(LayerId::new("alice").unwrap(), Priority::new(0));
        for n in 0..count {
            let mut props = HashMap::new();
            props.insert(
                "canonical_id".to_owned(),
                Value::String(format!("ingest:doc:{SOURCE}:p{n}.md:intro").into()),
            );
            props.insert("_coord_source".to_owned(), Value::String(SOURCE.into()));
            props.insert("_coord_path".to_owned(), Value::String(format!("p{n}.md").into()));
            layer.insert_node_at("Memory", props, Some(10)).unwrap();
        }
        layer
    }

    fn head(run: &str) -> ListingHead {
        ListingHead {
            run_uuid: run.to_string(),
            principal: "p".to_string(),
            kind: "doc".to_string(),
            source: SOURCE.to_string(),
            scope: String::new(),
            revision: None,
            base_url: None,
            pages: 1,
            entries: 1,
            started_at_ms: 20,
            completed_at_ms: 21,
            extra: serde_json::Map::new(),
        }
    }

    fn record(path: &str) -> AbsenceRecord {
        AbsenceRecord {
            scope: String::new(),
            path: path.to_string(),
            started_at_ms: 20,
            base_url: None,
        }
    }

    #[test]
    fn unreadable_absence_records_refuse_the_source_once_without_naming_pages() {
        let layer = layer_with_pages(5);
        let inputs = PresenceInputs {
            heads: vec![head("r1")],
            absence_errors: BTreeMap::from([(SOURCE.to_string(), "stored absence records are corrupt".to_string())]),
            ..PresenceInputs::default()
        };

        let outcome = presence_check(&layer, &inputs).unwrap();

        assert!(outcome.candidates.is_empty());
        assert_eq!(outcome.refusals.len(), 1);
        let refusal = &outcome.refusals[0];
        assert_eq!(refusal.kind(), "unreadable");
        assert!(refusal.paths.is_empty(), "no page was judged, so none is named");
        let message = refusal.message("alice");
        assert!(
            message.contains("listing state") && message.contains("corrupt"),
            "{message}"
        );
        assert!(!message.contains("page(s)"), "{message}");
    }

    #[test]
    fn a_protecting_listing_whose_rows_were_not_read_refuses_the_source_even_for_other_pages() {
        let layer = layer_with_pages(5);
        let inputs = PresenceInputs {
            heads: vec![head("r1")],
            absences: BTreeMap::from([(SOURCE.to_string(), vec![record("p0.md")])]),
            entries: HashMap::from([("r1".to_string(), Err("over the budget".to_string()))]),
            ..PresenceInputs::default()
        };

        let outcome = presence_check(&layer, &inputs).unwrap();

        assert!(
            outcome.candidates.is_empty(),
            "p0 stays live: its protection is unknown"
        );
        assert_eq!(outcome.refusals.len(), 1);
        assert!(outcome.refusals[0].message("alice").contains("over the budget"));
    }

    #[test]
    fn the_cap_has_a_floor_and_rounds_up() {
        assert_eq!(presence_cap(0), 3);
        assert_eq!(presence_cap(5), 3);
        assert_eq!(presence_cap(30), 3);
        assert_eq!(presence_cap(31), 4);
        assert_eq!(presence_cap(100), 10);
        assert_eq!(presence_cap(101), 11);
    }
}
