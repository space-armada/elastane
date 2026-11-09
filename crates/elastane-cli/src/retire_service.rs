//! The operator retire service: the owning removal path for ingested content.
//!
//! The memory tools refuse ingested IDs, so removing a deleted or mistaken source page falls here. A retire
//! soft-marks through the same primitive GC marks with, so `db gc revive` undoes it. It names its own actor, built from
//! the verified operator identity, so a deliberate retire stays apart from the drift GC flags.
//!
//! The service takes a stack and does not open a database. The stack must carry a timeline. A retire on a stack with
//! none fails before it marks anything.
//!
//! Wiki pages are not retired here. `page_delete` removes a whole wiki page with version checks, and `db gc revive`
//! refuses wiki pages, so a retire would leave no undo.

use std::collections::HashMap;

use grafeo::Value;

use elastane_core::{
    COMMIT_CANONICAL_ID_PREFIX, COORDINATE_SOURCE_KEY, DOC_CANONICAL_ID_PREFIX, INGEST_ID_PREFIX, Layer, LayerId,
    PAGE_ID_PREFIX, PageNamespace, WIKI_PAGE_ID_PREFIX, derive_commit_source, parse_section_id,
};
use elastane_engine::{LayerStack, carries_sync_source, gc};

use crate::page_service;

/// The most nodes one admin retire marks. It is the bound on one `/memory/list` page, by construction.
pub(crate) const ADMIN_RETIRE_NODE_CAP: usize = crate::memory_list::HARD_MAX;

/// The prefix of the audit actor a retire records.
const RETIRE_ACTOR_PREFIX: &str = "retire:";

/// The audit actor of a retire by `identity`, the same shape as sync's `sync:{identity}`. It is never `system:gc:*`.
pub(crate) fn retire_actor(identity: &str) -> String {
    format!("{RETIRE_ACTOR_PREFIX}{identity}")
}

/// How to undo a retire. No remote revive exists, so the undo runs on the database's host.
pub(crate) const UNDO_HINT: &str =
    "Undo it on the database's host with `elastane db gc revive --layer <layer> <id>...`";

/// What a retire acts on.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RetireTarget<'a> {
    /// Every live section of one ingested page, by page key.
    Page(&'a str),
    /// Single ingested nodes, by canonical ID.
    Ids(&'a [String]),
    /// Every ingested chunk and every commit of one source, by the printed form `--force-source` takes.
    Source(&'a str),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RetireOptions {
    /// Retire. Without it the call previews and writes nothing.
    pub apply: bool,
    /// The most nodes one call may mark, or `None` for no bound.
    pub node_cap: Option<usize>,
    /// Override the layer cap of a source retire.
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetireReport {
    pub layer_id: LayerId,
    pub applied: bool,
    /// The live nodes the target names, sorted. A source retire lists doc chunks and commits together.
    pub matched_ids: Vec<String>,
    /// How many of `matched_ids` are `ingest:commit:` nodes. Only a source retire matches any.
    pub matched_commits: usize,
    pub retired: u64,
    pub already_retired: u64,
    /// Ingested document nodes of the layer that carry no source coordinates. A source retire cannot attribute them.
    /// Only a source retire counts them.
    pub without_coordinates: usize,
    /// Commits of the source whose stored `_coord_source` is not the one their own properties derive. The retire does
    /// not match them. `elastane db backfill-commit-sources` corrects the key.
    pub commits_disagreeing: usize,
    /// Commits of the source that hold no key yet and would match once the backfill stamps them.
    pub commits_awaiting_backfill: usize,
    /// Commits of the whole layer that derive no source, so no source retire can attribute them: no full SHA, a
    /// `repository` and SHA that do not rebuild the ID, an unusable or marker-prefixed `repository`, or a synced copy
    /// whose key is missing or wrong. `retire ids` is the way to remove them.
    pub commits_unmatched: usize,
}

impl RetireReport {
    /// The doc chunks `matched_ids` holds.
    pub(crate) fn matched_chunks(&self) -> usize {
        self.matched_ids.len() - self.matched_commits
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RetireError {
    /// The target is not one a retire acts on. Nothing was changed.
    Refused(String),
    /// The target names nothing live. Nothing was changed.
    NothingToRetire(String),
    /// A cap held the retire back. Nothing was changed.
    OverCap(String),
    Storage(String),
}

impl RetireError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Refused(m) | Self::NothingToRetire(m) | Self::OverCap(m) | Self::Storage(m) => m,
        }
    }
}

impl std::fmt::Display for RetireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<elastane_engine::Error> for RetireError {
    fn from(e: elastane_engine::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

impl From<elastane_core::Error> for RetireError {
    fn from(e: elastane_core::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

/// Retires the nodes `target` names in `layer_id`, or previews the retire.
///
/// The target is checked and the caps are applied before any write, so a refused retire changes nothing. An apply
/// commits in transactions of at most [`elastane_engine::WRITE_CHUNK_SIZE`] nodes. It stamps every node of a
/// transaction with that transaction's write time. A failure rolls its transaction back, and earlier ones stay
/// committed.
pub(crate) fn retire(
    stack: &mut LayerStack,
    layer_id: &LayerId,
    target: RetireTarget<'_>,
    actor: &str,
    options: &RetireOptions,
) -> Result<RetireReport, RetireError> {
    let layer = stack
        .get_layer(layer_id.as_str())
        .ok_or_else(|| RetireError::NothingToRetire(format!("layer `{}` not found", layer_id.as_str())))?;

    if let (Some(cap), RetireTarget::Ids(ids)) = (options.node_cap, target)
        && ids.len() > cap
    {
        // Checked before any lookup. The request body bounds the list only to a few megabytes, and each ID costs a
        // lookup under the manager lock.
        return Err(RetireError::OverCap(format!(
            "the call names {} IDs, over the cap of {cap} per call. Retire fewer IDs per call",
            ids.len()
        )));
    }

    let selection = match target {
        RetireTarget::Page(page_key) => SourceSelection::of_ids(select_page(layer, layer_id, page_key)?),
        RetireTarget::Ids(ids) => SourceSelection::of_ids(select_ids(layer, layer_id, ids)?),
        RetireTarget::Source(source) => {
            let selection = select_source(layer, layer_id, source)?;
            check_layer_cap(layer, layer_id, source, selection.matched.len(), options.force)?;
            selection
        }
    };

    if let Some(cap) = options.node_cap
        && selection.matched.len() > cap
    {
        return Err(RetireError::OverCap(format!(
            "the target names {} live nodes in layer `{}`, over the cap of {cap} per call. Retire fewer IDs per call",
            selection.matched.len(),
            layer_id.as_str()
        )));
    }

    if !options.apply {
        return Ok(selection.into_report(layer_id, false, 0, 0));
    }

    let mark = gc::retire_nodes(stack, layer_id, &selection.matched, actor).map_err(|error| retire_failure(&error))?;
    Ok(selection.into_report(layer_id, true, mark.marked, mark.already_retired))
}

/// A retire failure as the operator reads it. A retire that stopped partway left some nodes retired, and `db gc revive`
/// undoes exactly those. Other bulk writers have no such undo, so the shared error does not carry the hint.
fn retire_failure(error: &elastane_engine::Error) -> RetireError {
    match error {
        elastane_engine::Error::ChunkedWriteStopped { .. } => RetireError::Storage(format!(
            "{error}. Undo the committed retirements with `elastane db gc revive --layer <layer> <id>...` on the \
             database's host"
        )),
        _ => RetireError::Storage(error.to_string()),
    }
}

fn wiki_page_refusal(id: &str) -> String {
    format!(
        "`{id}` is a wiki page, and `elastane retire` does not touch wiki pages. Remove one with `page_delete` and \
         bring it back with `page_restore`. `db gc revive` refuses wiki pages, so a retire here would have no undo"
    )
}

fn page_node_refusal(id: &str) -> String {
    format!("`{id}` is a `page:` ID. Nothing writes `page:` IDs, so there is nothing to retire")
}

fn select_page(layer: &dyn Layer, layer_id: &LayerId, page_key: &str) -> Result<Vec<String>, RetireError> {
    if page_key.starts_with(WIKI_PAGE_ID_PREFIX) {
        return Err(RetireError::Refused(wiki_page_refusal(page_key)));
    }
    if page_key.starts_with(PAGE_ID_PREFIX) {
        return Err(RetireError::Refused(page_node_refusal(page_key)));
    }
    match parse_section_id(&format!("{page_key}:x")) {
        Some(parsed) if parsed.namespace == PageNamespace::IngestDoc && parsed.page_key == page_key => {}
        Some(parsed) if parsed.namespace == PageNamespace::IngestDoc => {
            return Err(RetireError::Refused(format!(
                "`{page_key}` is a section ID. Pass its page key `{}`, or retire the single section with `retire ids`",
                parsed.page_key
            )));
        }
        _ => {
            return Err(RetireError::Refused(format!(
                "`{page_key}` is not an ingested page key. A page key reads `{DOC_CANONICAL_ID_PREFIX}<source>:<path>`. \
                 Retire other ingested nodes, such as commits, with `retire ids`"
            )));
        }
    }

    let ids = page_service::live_chunk_ids(layer, page_key).map_err(RetireError::Storage)?;
    if ids.is_empty() {
        return Err(RetireError::NothingToRetire(format!(
            "layer `{}` holds no live section of page `{page_key}`",
            layer_id.as_str()
        )));
    }
    Ok(ids)
}

fn select_ids(layer: &dyn Layer, layer_id: &LayerId, ids: &[String]) -> Result<Vec<String>, RetireError> {
    if ids.is_empty() {
        return Err(RetireError::Refused("name at least one ID to retire".to_owned()));
    }

    let mut refused = Vec::new();
    for id in ids {
        if id.starts_with(WIKI_PAGE_ID_PREFIX) {
            refused.push(wiki_page_refusal(id));
        } else if id.starts_with(PAGE_ID_PREFIX) {
            refused.push(page_node_refusal(id));
        } else if !id.starts_with(INGEST_ID_PREFIX) {
            refused.push(format!(
                "`{id}` is not an ingested ID. `elastane retire` acts on `ingest:` IDs. Remove other memories with \
                 `memory delete`"
            ));
        }
    }
    if !refused.is_empty() {
        return Err(RetireError::Refused(refused.join("\n")));
    }

    let mut unique: Vec<String> = ids.to_vec();
    unique.sort();
    unique.dedup();

    let mut missing = Vec::new();
    for id in &unique {
        if layer.node_by_canonical_id(id)?.is_none() {
            missing.push(format!("`{id}`"));
        }
    }
    if !missing.is_empty() {
        return Err(RetireError::NothingToRetire(format!(
            "layer `{}` holds no live copy of {}. Nothing was retired",
            layer_id.as_str(),
            missing.join(", ")
        )));
    }
    Ok(unique)
}

/// What a retire found in a layer. Only a source retire fills the counts.
struct SourceSelection {
    /// The live nodes to retire, sorted: the doc chunks whose `_coord_source` is the source, and the commits whose
    /// stored key is the source and also the one their own properties derive.
    matched: Vec<String>,
    matched_commits: usize,
    /// Document chunks that carry no source coordinates.
    without_coordinates: usize,
    commits_disagreeing: usize,
    commits_awaiting_backfill: usize,
    commits_unmatched: usize,
}

impl SourceSelection {
    fn of_ids(matched: Vec<String>) -> Self {
        Self {
            matched,
            matched_commits: 0,
            without_coordinates: 0,
            commits_disagreeing: 0,
            commits_awaiting_backfill: 0,
            commits_unmatched: 0,
        }
    }

    fn into_report(self, layer_id: &LayerId, applied: bool, retired: u64, already_retired: u64) -> RetireReport {
        RetireReport {
            layer_id: layer_id.clone(),
            applied,
            matched_ids: self.matched,
            matched_commits: self.matched_commits,
            retired,
            already_retired,
            without_coordinates: self.without_coordinates,
            commits_disagreeing: self.commits_disagreeing,
            commits_awaiting_backfill: self.commits_awaiting_backfill,
            commits_unmatched: self.commits_unmatched,
        }
    }
}

/// What a source retire does with one commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitFate {
    /// The stored key is the source, and the commit's own properties derive it too.
    Matches,
    /// The commit belongs to another source, or is not this source's concern.
    Elsewhere,
    /// The stored key differs from the derived one, and one of the two is the source.
    Disagrees,
    /// The commit holds no key, and its own properties derive the source.
    AwaitsBackfill,
    /// The commit's own properties derive no source, or it is a synced copy the backfill leaves alone.
    Unmatched,
}

/// Decides one commit by the commit-source derivation rule. The stored key is never trusted on its own.
///
/// `properties` holds the node's `canonical_id`, `repository`, `commit_sha` and sync stamps. The rule reads those and
/// parses no ID. A synced copy matches only when its stored key already equals the derived one, since the backfill
/// does not stamp or correct a synced copy, and naming the backfill for it would send the operator nowhere.
fn commit_fate(properties: &HashMap<String, Value>, stored: Option<&str>, source: &str) -> CommitFate {
    let Ok(Some(derived)) = derive_commit_source(properties) else {
        return CommitFate::Unmatched;
    };

    if stored == Some(derived.as_str()) {
        return if derived == source {
            CommitFate::Matches
        } else {
            CommitFate::Elsewhere
        };
    }
    if carries_sync_source(properties) {
        return CommitFate::Unmatched;
    }
    match stored {
        Some(held) if held == source || derived == source => CommitFate::Disagrees,
        None if derived == source => CommitFate::AwaitsBackfill,
        _ => CommitFate::Elsewhere,
    }
}

fn text(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(text)) => Some(text.as_str()),
        _ => None,
    }
}

fn select_source(layer: &dyn Layer, layer_id: &LayerId, source: &str) -> Result<SourceSelection, RetireError> {
    let rows = layer.execute_query(&format!(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.{COORDINATE_SOURCE_KEY}, n.repository, \
         n.commit_sha, n._provenance_sync_source_instance, n._provenance_sync_source_db_id, \
         n._provenance_sync_source_layer"
    ))?;

    let mut selection = SourceSelection::of_ids(Vec::new());
    let mut sources_seen = std::collections::BTreeSet::new();
    for row in rows.rows() {
        let Some(Value::String(id)) = row.first() else {
            continue;
        };
        if !id.starts_with(INGEST_ID_PREFIX) {
            continue;
        }

        if id.starts_with(COMMIT_CANONICAL_ID_PREFIX) {
            let mut properties = HashMap::new();
            properties.insert("canonical_id".to_owned(), Value::String(id.clone()));
            for (key, index) in [
                ("repository", 2),
                ("commit_sha", 3),
                ("_provenance_sync_source_instance", 4),
                ("_provenance_sync_source_db_id", 5),
                ("_provenance_sync_source_layer", 6),
            ] {
                if let Some(value) = row.get(index).filter(|value| !matches!(value, Value::Null)) {
                    properties.insert(key.to_owned(), value.clone());
                }
            }
            match commit_fate(&properties, text(row.get(1)), source) {
                CommitFate::Matches => {
                    selection.matched.push(id.to_string());
                    selection.matched_commits += 1;
                }
                CommitFate::Elsewhere => {}
                CommitFate::Disagrees => selection.commits_disagreeing += 1,
                CommitFate::AwaitsBackfill => selection.commits_awaiting_backfill += 1,
                CommitFate::Unmatched => selection.commits_unmatched += 1,
            }
            continue;
        }

        match row.get(1) {
            Some(Value::String(found)) => {
                sources_seen.insert(found.to_string());
                if found.as_str() == source {
                    selection.matched.push(id.to_string());
                }
            }
            _ => selection.without_coordinates += 1,
        }
    }

    if selection.matched.is_empty() {
        let known: Vec<String> = sources_seen.iter().take(20).map(|s| format!("`{s}`")).collect();
        let hint = if known.is_empty() {
            "No ingested chunk in the layer carries source coordinates.".to_owned()
        } else {
            format!("Sources in the layer: {}.", known.join(", "))
        };
        let pending = selection.commits_awaiting_backfill + selection.commits_disagreeing;
        let backfill = if pending > 0 {
            format!(
                " {pending} commit(s) of the source hold no key, or one that their own repository and SHA do not give. \
                 Run `elastane db backfill-commit-sources` on the database's host, then retry."
            )
        } else {
            String::new()
        };
        return Err(RetireError::NothingToRetire(format!(
            "layer `{}` holds no live ingested chunk or commit of source `{source}`. {hint}{backfill}",
            layer_id.as_str()
        )));
    }
    selection.matched.sort();
    Ok(selection)
}

/// Holds a source retire to GC's layer cap. A source that is most of a layer needs `force`.
fn check_layer_cap(
    layer: &dyn Layer,
    layer_id: &LayerId,
    source: &str,
    matched: usize,
    force: bool,
) -> Result<(), RetireError> {
    if force {
        return Ok(());
    }
    let live = layer.node_count()?;
    let cap = gc::layer_mark_cap(live);
    if matched as u64 > cap {
        return Err(RetireError::OverCap(format!(
            "source `{source}` would retire {matched} of {live} live node(s) in layer `{}` (cap = {cap}); pass --force \
             to override",
            layer_id.as_str()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use elastane_core::Priority;
    use elastane_layer::SeparateDbLayer;
    use elastane_timeline::Timeline;

    use super::*;

    const LAYER: &str = "shared";
    const PAGE: &str = "ingest:doc:docs:guide.md";
    const SOURCE: &str = "@repo/github.com/org/web";

    fn s(text: &str) -> Value {
        Value::String(text.into())
    }

    /// Catches a retire that stopped partway and leaves the operator without the undo. Only the stopped-partway error
    /// gets the hint, because a failure with nothing committed has nothing to revive.
    #[test]
    fn a_retire_that_stopped_partway_tells_the_operator_how_to_undo_the_committed_part() {
        let stopped = elastane_engine::Error::ChunkedWriteStopped {
            committed: 500,
            total: 501,
            source: Box::new(elastane_engine::Error::Gc("injected".to_owned())),
        };
        let message = retire_failure(&stopped).message().to_owned();
        assert!(message.contains("500 of 501 items committed"), "{message}");
        assert!(message.contains("db gc revive"), "{message}");

        let bare = retire_failure(&elastane_engine::Error::Gc("injected".to_owned()));
        assert!(!bare.message().contains("revive"), "{bare}");
    }

    fn layer_id() -> LayerId {
        LayerId::new(LAYER).unwrap()
    }

    fn stack() -> (LayerStack, Arc<Timeline>) {
        let mut stack = LayerStack::in_memory_audited();
        stack.add_layer(Box::new(SeparateDbLayer::new_in_memory(layer_id(), Priority::new(0))));
        let timeline = stack.timeline().unwrap().unwrap();
        (stack, timeline)
    }

    fn put(stack: &LayerStack, id: &str, source: Option<&str>) {
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert("canonical_id".into(), s(id));
        props.insert("body".into(), s("text"));
        if let Some(source) = source {
            props.insert(COORDINATE_SOURCE_KEY.into(), s(source));
        }
        stack.get_layer(LAYER).unwrap().insert_node("Memory", props).unwrap();
    }

    fn live(stack: &LayerStack, id: &str) -> bool {
        stack
            .get_layer(LAYER)
            .unwrap()
            .node_by_canonical_id(id)
            .unwrap()
            .is_some()
    }

    fn apply() -> RetireOptions {
        RetireOptions {
            apply: true,
            node_cap: None,
            force: false,
        }
    }

    fn preview() -> RetireOptions {
        RetireOptions {
            apply: false,
            ..apply()
        }
    }

    fn do_retire(
        stack: &mut LayerStack,
        target: RetireTarget<'_>,
        options: &RetireOptions,
    ) -> Result<RetireReport, RetireError> {
        retire(stack, &layer_id(), target, "retire:alice", options)
    }

    #[test]
    fn an_id_list_over_the_node_cap_is_refused_before_any_lookup() {
        let (mut stack, _) = stack();
        // None of these exist. A lookup would report them missing, so an over-cap refusal proves none ran.
        let ids: Vec<String> = (0..4).map(|n| format!("ingest:doc:docs:nope.md:s{n}")).collect();
        let options = RetireOptions {
            node_cap: Some(3),
            ..apply()
        };

        let err = do_retire(&mut stack, RetireTarget::Ids(&ids), &options).unwrap_err();

        assert!(matches!(err, RetireError::OverCap(_)), "{err:?}");
        assert!(
            err.message().contains("4 IDs") && err.message().contains("cap of 3"),
            "{err}"
        );
    }

    #[test]
    fn a_page_retire_marks_every_live_section_and_only_that_page() {
        let (mut stack, _) = stack();
        put(&stack, &format!("{PAGE}:intro"), None);
        put(&stack, &format!("{PAGE}:usage#a1b2c3d4"), None);
        put(&stack, "ingest:doc:docs:other.md:intro", None);
        put(&stack, "notes:a", None);

        let report = do_retire(&mut stack, RetireTarget::Page(PAGE), &apply()).unwrap();

        assert_eq!(report.retired, 2);
        assert_eq!(
            report.matched_ids,
            [format!("{PAGE}:intro"), format!("{PAGE}:usage#a1b2c3d4")]
        );
        assert!(!live(&stack, &format!("{PAGE}:intro")));
        assert!(!live(&stack, &format!("{PAGE}:usage#a1b2c3d4")));
        assert!(live(&stack, "ingest:doc:docs:other.md:intro"));
        assert!(live(&stack, "notes:a"));
    }

    #[test]
    fn a_preview_writes_nothing() {
        let (mut stack, timeline) = stack();
        put(&stack, &format!("{PAGE}:intro"), None);

        let report = do_retire(&mut stack, RetireTarget::Page(PAGE), &preview()).unwrap();

        assert!(!report.applied);
        assert_eq!(report.matched_ids.len(), 1);
        assert_eq!(report.retired, 0);
        assert!(live(&stack, &format!("{PAGE}:intro")));
        assert!(timeline.query_entity(&format!("{PAGE}:intro")).unwrap().is_empty());
    }

    #[test]
    fn a_retire_records_its_own_actor_and_revive_undoes_it() {
        let (mut stack, timeline) = stack();
        let id = format!("{PAGE}:intro");
        put(&stack, &id, None);

        do_retire(&mut stack, RetireTarget::Page(PAGE), &apply()).unwrap();

        let entries = timeline.query_entity(&id).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].actor, "retire:alice");
        assert!(!entries[0].actor.starts_with("system:gc:"));
        assert!(!entries[0].audit_only, "an operator retire stays in the change feed");
        assert!(
            entries[0].outbox_key.is_some(),
            "the entry commits through the layer's outbox"
        );

        assert!(gc::revive_orphan(&mut stack, LAYER, &id).unwrap());
        assert!(live(&stack, &id));
    }

    #[test]
    fn the_actor_is_built_from_the_identity() {
        assert_eq!(retire_actor("alice@corp.com"), "retire:alice@corp.com");
    }

    #[test]
    fn a_retire_stamps_every_node_with_one_write_time() {
        let (mut stack, _) = stack();
        for anchor in ["a", "b", "c"] {
            put(&stack, &format!("{PAGE}:{anchor}"), None);
        }

        do_retire(&mut stack, RetireTarget::Page(PAGE), &apply()).unwrap();

        let rows = stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query("MATCH (n:Memory) WHERE n.retired_at IS NOT NULL RETURN n.retired_at")
            .unwrap();
        let times: std::collections::BTreeSet<i64> = rows
            .rows()
            .iter()
            .filter_map(|r| match r.first() {
                Some(Value::Int64(t)) => Some(*t),
                _ => None,
            })
            .collect();
        assert_eq!(rows.rows().len(), 3);
        assert_eq!(times.len(), 1, "{times:?}");
    }

    #[test]
    fn a_retire_stamps_only_the_live_copy() {
        let (mut stack, _) = stack();
        let id = format!("{PAGE}:intro");
        put(&stack, &id, None);
        stack
            .get_layer(LAYER)
            .unwrap()
            .remove_node_at(&id, Some(1_000))
            .unwrap();
        put(&stack, &id, None);

        do_retire(&mut stack, RetireTarget::Ids(std::slice::from_ref(&id)), &apply()).unwrap();

        let rows = stack
            .get_layer(LAYER)
            .unwrap()
            .execute_query("MATCH (n:Memory) RETURN n.retired_at")
            .unwrap();
        let mut times: Vec<i64> = rows
            .rows()
            .iter()
            .filter_map(|r| match r.first() {
                Some(Value::Int64(t)) => Some(*t),
                _ => None,
            })
            .collect();
        times.sort();
        assert_eq!(times.len(), 2);
        assert_eq!(times[0], 1_000, "the earlier copy keeps its own retire time");
        assert!(times[1] > 1_000);
    }

    #[test]
    fn ids_cover_commits_and_refuse_wiki_pages_page_nodes_and_plain_memories() {
        let (mut stack, _) = stack();
        put(&stack, "ingest:commit:repo:abc123", None);
        put(&stack, "wiki:page:notes:intro", None);
        put(&stack, "page:x", None);
        put(&stack, "notes:a", None);

        let ok = do_retire(
            &mut stack,
            RetireTarget::Ids(&["ingest:commit:repo:abc123".to_owned()]),
            &apply(),
        )
        .unwrap();
        assert_eq!(ok.retired, 1);

        let err = do_retire(
            &mut stack,
            RetireTarget::Ids(&[
                "wiki:page:notes:intro".to_owned(),
                "page:x".to_owned(),
                "notes:a".to_owned(),
            ]),
            &apply(),
        )
        .unwrap_err();
        let RetireError::Refused(message) = &err else {
            panic!("{err:?}");
        };
        assert!(
            message.contains("page_delete") && message.contains("page_restore"),
            "{message}"
        );
        assert!(message.contains("nothing to retire"), "{message}");
        assert!(message.contains("memory delete"), "{message}");
        assert!(live(&stack, "wiki:page:notes:intro"));
        assert!(live(&stack, "page:x"));
        assert!(live(&stack, "notes:a"));
    }

    #[test]
    fn an_id_list_with_a_missing_id_retires_nothing() {
        let (mut stack, _) = stack();
        put(&stack, &format!("{PAGE}:intro"), None);

        let err = do_retire(
            &mut stack,
            RetireTarget::Ids(&[format!("{PAGE}:intro"), format!("{PAGE}:typo")]),
            &apply(),
        )
        .unwrap_err();

        assert!(matches!(err, RetireError::NothingToRetire(_)), "{err:?}");
        assert!(err.message().contains(&format!("{PAGE}:typo")));
        assert!(live(&stack, &format!("{PAGE}:intro")));
    }

    #[test]
    fn a_page_key_must_be_an_ingested_page_key() {
        let (mut stack, _) = stack();
        put(&stack, &format!("{PAGE}:intro"), None);

        let section = format!("{PAGE}:intro");
        for (key, needle) in [
            ("wiki:page:notes", "page_delete"),
            ("page:x", "nothing to retire"),
            ("ingest:commit:repo:abc", "retire ids"),
            ("notes:a", "not an ingested page key"),
            (section.as_str(), PAGE),
        ] {
            let err = do_retire(&mut stack, RetireTarget::Page(key), &apply()).unwrap_err();
            assert!(matches!(err, RetireError::Refused(_)), "{key}: {err:?}");
            assert!(err.message().contains(needle), "{key}: {err}");
        }
        assert!(live(&stack, &format!("{PAGE}:intro")));
    }

    #[test]
    fn a_page_the_layer_does_not_hold_is_reported() {
        let (mut stack, _) = stack();

        let err = do_retire(&mut stack, RetireTarget::Page(PAGE), &apply()).unwrap_err();

        assert!(matches!(err, RetireError::NothingToRetire(_)), "{err:?}");
    }

    #[test]
    fn the_node_cap_refuses_a_call_over_it_with_the_count_and_changes_nothing() {
        let (mut stack, _) = stack();
        for n in 0..4 {
            put(&stack, &format!("{PAGE}:s{n}"), None);
        }
        let options = RetireOptions {
            node_cap: Some(3),
            ..apply()
        };

        let err = do_retire(&mut stack, RetireTarget::Page(PAGE), &options).unwrap_err();

        assert!(matches!(err, RetireError::OverCap(_)), "{err:?}");
        assert!(
            err.message().contains("4 live nodes") && err.message().contains("cap of 3"),
            "{err}"
        );
        assert!(live(&stack, &format!("{PAGE}:s0")));

        let ok = do_retire(
            &mut stack,
            RetireTarget::Page(PAGE),
            &RetireOptions {
                node_cap: Some(4),
                ..apply()
            },
        )
        .unwrap();
        assert_eq!(ok.retired, 4);
    }

    const WEB: &str = "github.com/org/web";
    const API: &str = "github.com/org/api";

    fn sha(n: u32) -> String {
        format!("{n:040x}")
    }

    fn commit_id(repository: &str, sha: &str) -> String {
        format!("ingest:commit:{repository}:{sha}")
    }

    /// Writes a commit through the stack, so the stack stamps it the way commit ingest does.
    fn put_commit(stack: &mut LayerStack, repository: &str, sha: &str) -> String {
        let id = commit_id(repository, sha);
        let props = HashMap::from([
            ("canonical_id".to_owned(), s(&id)),
            ("body".to_owned(), s("a commit")),
            ("commit_sha".to_owned(), s(sha)),
            ("repository".to_owned(), s(repository)),
        ]);
        let write = stack.begin_write(LAYER).unwrap();
        write.insert_node(LAYER, "Memory", props, "ingest-commits").unwrap();
        write.finish().unwrap();
        id
    }

    /// Writes a commit straight into the layer, bypassing the stamp. It carries exactly the keys given, which is how an
    /// old build, a rollback or a forged copy leaves one.
    fn put_raw_commit(
        stack: &LayerStack,
        id: &str,
        repository: Option<&str>,
        commit_sha: Option<&str>,
        stored_source: Option<&str>,
        synced: bool,
    ) {
        let mut props: HashMap<String, Value> = HashMap::new();
        props.insert("canonical_id".into(), s(id));
        props.insert("body".into(), s("a commit"));
        for (key, value) in [
            ("repository", repository),
            ("commit_sha", commit_sha),
            (COORDINATE_SOURCE_KEY, stored_source),
        ] {
            if let Some(value) = value {
                props.insert(key.into(), s(value));
            }
        }
        if synced {
            props.insert("_provenance_sync_source_instance".into(), s("local://origin"));
        }
        stack.get_layer(LAYER).unwrap().insert_node("Memory", props).unwrap();
    }

    /// Keeps a few retired nodes under the layer cap, which is a tenth of the live nodes.
    fn pad(stack: &LayerStack) {
        for n in 0..100 {
            put(stack, &format!("notes:pad{n}"), None);
        }
    }

    fn put_web_doc(stack: &LayerStack) {
        put(stack, "ingest:doc:@repo/github.com/org/web:p.md:intro", Some(SOURCE));
    }

    #[test]
    fn a_source_retire_matches_by_coordinates_and_counts_what_it_cannot_attribute() {
        let (mut stack, _) = stack();
        for n in 0..3 {
            put(
                &stack,
                &format!("ingest:doc:@repo/github.com/org/web:p{n}.md:intro"),
                Some(SOURCE),
            );
        }
        put(
            &stack,
            "ingest:doc:@repo/github.com/org/api:p.md:intro",
            Some("@repo/github.com/org/api"),
        );
        put(&stack, "ingest:doc:legacy:p.md:intro", None);
        put(&stack, "notes:a", Some(SOURCE));
        let web_commit = put_commit(&mut stack, WEB, &sha(1));
        let api_commit = put_commit(&mut stack, API, &sha(2));
        put_raw_commit(&stack, "ingest:commit:repo:abc123", None, None, None, false);
        pad(&stack);

        let report = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert_eq!(report.retired, 4, "three doc chunks and the repo's commit");
        assert_eq!(report.matched_commits, 1);
        assert_eq!(report.matched_chunks(), 3);
        assert_eq!(report.without_coordinates, 1);
        assert_eq!(
            report.commits_unmatched, 1,
            "a commit with no SHA is counted apart from chunks with no coordinates"
        );
        assert_eq!(report.commits_disagreeing, 0);
        assert_eq!(report.commits_awaiting_backfill, 0);
        assert!(!live(&stack, &web_commit));
        assert!(live(&stack, &api_commit), "another repo's commit stays");
        assert!(live(&stack, "ingest:commit:repo:abc123"));
        assert!(live(&stack, "ingest:doc:@repo/github.com/org/api:p.md:intro"));
        assert!(live(&stack, "ingest:doc:legacy:p.md:intro"));
        assert!(live(&stack, "notes:a"), "a plain memory is never part of a source");
    }

    /// Catches a source retire that leaves a repo's commits live. The commits are written through the stack, so each
    /// carries the source its repo's doc chunks carry.
    #[test]
    fn a_source_retire_of_a_repo_retires_its_commits() {
        let (mut stack, _) = stack();
        pad(&stack);
        let web_id = put_commit(&mut stack, WEB, &sha(1));
        let api_id = put_commit(&mut stack, API, &sha(1));
        put_web_doc(&stack);

        do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert!(!live(&stack, "ingest:doc:@repo/github.com/org/web:p.md:intro"));
        assert!(!live(&stack, &web_id), "the repo's commit retires with its docs");
        assert!(live(&stack, &api_id), "another repo's commit stays");
    }

    /// Catches a retire that trusts a stored key. A forged key names this source on another repo's commit, and a stale
    /// key names another source on this repo's commit. Neither matches. An unstamped commit that would match is counted
    /// and the report names the backfill.
    #[test]
    fn a_forged_or_stale_key_never_matches_and_is_counted_apart_from_an_unstamped_commit() {
        let (mut stack, _) = stack();
        pad(&stack);
        put_web_doc(&stack);
        let forged = commit_id(API, &sha(1));
        put_raw_commit(&stack, &forged, Some(API), Some(&sha(1)), Some(SOURCE), false);
        let stale = commit_id(WEB, &sha(2));
        put_raw_commit(
            &stack,
            &stale,
            Some(WEB),
            Some(&sha(2)),
            Some("@repo/github.com/org/old"),
            false,
        );
        let unstamped = commit_id(WEB, &sha(3));
        put_raw_commit(&stack, &unstamped, Some(WEB), Some(&sha(3)), None, false);

        let report = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert_eq!(report.matched_commits, 0);
        assert_eq!(report.commits_disagreeing, 2, "the forged key and the stale key");
        assert_eq!(report.commits_awaiting_backfill, 1);
        assert_eq!(report.commits_unmatched, 0);
        for id in [&forged, &stale, &unstamped] {
            assert!(live(&stack, id), "{id}");
        }
    }

    /// Catches a retire that matches a commit the derivation rule gives no source, or counts it as a chunk without coordinates.
    #[test]
    fn a_commit_that_derives_no_source_is_unmatched_whatever_it_stores() {
        let (mut stack, _) = stack();
        pad(&stack);
        put_web_doc(&stack);
        let short = commit_id(WEB, "abc1234");
        put_raw_commit(&stack, &short, Some(WEB), Some("abc1234"), Some(SOURCE), false);
        let rebuilt_wrong = commit_id(API, &sha(1));
        put_raw_commit(&stack, &rebuilt_wrong, Some(WEB), Some(&sha(1)), Some(SOURCE), false);
        let marker = commit_id("@repo/x", &sha(2));
        put_raw_commit(&stack, &marker, Some("@repo/x"), Some(&sha(2)), Some(SOURCE), false);
        let no_repository = commit_id(WEB, &sha(3));
        put_raw_commit(&stack, &no_repository, None, Some(&sha(3)), Some(SOURCE), false);

        let report = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert_eq!(report.matched_commits, 0);
        assert_eq!(report.commits_unmatched, 4);
        assert_eq!(report.commits_disagreeing, 0);
        assert_eq!(report.without_coordinates, 0);
        for id in [&short, &rebuilt_wrong, &marker, &no_repository] {
            assert!(live(&stack, id), "{id}");
        }
    }

    /// Catches a retire that matches or backfill-hints a synced copy the backfill leaves alone. A copy with the right
    /// key retires like a synced doc chunk. A copy without it is reported as unmatched.
    #[test]
    fn a_synced_commit_copy_matches_only_on_a_key_it_already_holds() {
        let (mut stack, _) = stack();
        pad(&stack);
        put_web_doc(&stack);
        let stamped = commit_id(WEB, &sha(1));
        put_raw_commit(&stack, &stamped, Some(WEB), Some(&sha(1)), Some(SOURCE), true);
        let unstamped = commit_id(WEB, &sha(2));
        put_raw_commit(&stack, &unstamped, Some(WEB), Some(&sha(2)), None, true);
        let wrong = commit_id(WEB, &sha(3));
        put_raw_commit(&stack, &wrong, Some(WEB), Some(&sha(3)), Some(API), true);

        let report = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert_eq!(report.matched_commits, 1);
        assert_eq!(report.commits_unmatched, 2);
        assert_eq!(report.commits_awaiting_backfill, 0);
        assert_eq!(report.commits_disagreeing, 0);
        assert!(!live(&stack, &stamped));
        assert!(live(&stack, &unstamped));
        assert!(live(&stack, &wrong));
    }

    /// A commit ingested under an older origin normalization passes the re-mint check, so it derives its old source
    /// and retires under that one. The current source never reaches it.
    #[test]
    fn a_commit_under_an_older_normalization_retires_under_its_old_source() {
        let (mut stack, _) = stack();
        pad(&stack);
        let old_repository = "github.com/org/web-old";
        let old_source = "@repo/github.com/org/web-old";
        let old = put_commit(&mut stack, old_repository, &sha(1));
        put_web_doc(&stack);

        let current = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();
        assert_eq!(current.matched_commits, 0);
        assert!(live(&stack, &old), "the current source does not reach the old one");

        put(
            &stack,
            "ingest:doc:@repo/github.com/org/web-old:p.md:intro",
            Some(old_source),
        );
        let under_old = do_retire(&mut stack, RetireTarget::Source(old_source), &apply()).unwrap();
        assert_eq!(under_old.matched_commits, 1);
        assert!(!live(&stack, &old));
    }

    #[test]
    fn a_source_retire_preview_and_apply_count_chunks_and_commits_apart() {
        let (mut stack, _) = stack();
        pad(&stack);
        put_web_doc(&stack);
        put(&stack, "ingest:doc:@repo/github.com/org/web:q.md:intro", Some(SOURCE));
        let first = put_commit(&mut stack, WEB, &sha(1));
        let second = put_commit(&mut stack, WEB, &sha(2));

        let previewed = do_retire(&mut stack, RetireTarget::Source(SOURCE), &preview()).unwrap();

        assert!(!previewed.applied);
        assert_eq!(previewed.matched_ids.len(), 4);
        assert_eq!(previewed.matched_commits, 2);
        assert_eq!(previewed.matched_chunks(), 2);
        assert_eq!(previewed.retired, 0);
        assert!(live(&stack, &first) && live(&stack, &second));

        let applied = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert!(applied.applied);
        assert_eq!(applied.retired, 4);
        assert_eq!(applied.matched_commits, 2);
        assert_eq!(applied.matched_chunks(), 2);
        assert!(!live(&stack, &first) && !live(&stack, &second));
    }

    /// Catches a layer cap that counts doc chunks and lets a source of commits retire most of a layer unforced.
    #[test]
    fn the_layer_cap_counts_commits_with_chunks() {
        let (mut stack, _) = stack();
        for n in 0..3 {
            put_commit(&mut stack, WEB, &sha(n));
        }
        for n in 0..7 {
            put(&stack, &format!("notes:filler{n}"), None);
        }

        let err = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap_err();

        assert!(matches!(err, RetireError::OverCap(_)), "{err:?}");
        assert!(err.message().contains("3 of 10"), "{err}");
    }

    #[test]
    fn a_source_with_only_unstamped_commits_matches_nothing_and_names_the_backfill() {
        let (mut stack, _) = stack();
        put_raw_commit(&stack, &commit_id(WEB, &sha(1)), Some(WEB), Some(&sha(1)), None, false);

        let err = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap_err();

        assert!(matches!(err, RetireError::NothingToRetire(_)), "{err:?}");
        assert!(err.message().contains("db backfill-commit-sources"), "{err}");
    }

    #[test]
    fn a_source_retire_over_the_layer_cap_needs_force() {
        let (mut stack, _) = stack();
        for n in 0..3 {
            put(
                &stack,
                &format!("ingest:doc:@repo/github.com/org/web:p{n}.md:intro"),
                Some(SOURCE),
            );
        }
        for n in 0..7 {
            put(&stack, &format!("notes:filler{n}"), None);
        }

        let err = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap_err();
        assert!(matches!(err, RetireError::OverCap(_)), "{err:?}");
        assert!(
            err.message().contains("3 of 10") && err.message().contains("cap = 1") && err.message().contains("--force"),
            "{err}"
        );
        assert!(live(&stack, "ingest:doc:@repo/github.com/org/web:p0.md:intro"));

        let forced = do_retire(
            &mut stack,
            RetireTarget::Source(SOURCE),
            &RetireOptions { force: true, ..apply() },
        )
        .unwrap();
        assert_eq!(forced.retired, 3);
    }

    #[test]
    fn an_unknown_source_lists_the_sources_the_layer_holds() {
        let (mut stack, _) = stack();
        put(&stack, "ingest:doc:@repo/github.com/org/web:p.md:intro", Some(SOURCE));

        let err = do_retire(&mut stack, RetireTarget::Source("@repo/github.com/org/typo"), &apply()).unwrap_err();

        assert!(matches!(err, RetireError::NothingToRetire(_)), "{err:?}");
        assert!(err.message().contains(SOURCE), "{err}");
    }

    #[test]
    fn a_missing_layer_is_reported() {
        let (mut stack, _) = stack();

        let err = retire(
            &mut stack,
            &LayerId::new("nope").unwrap(),
            RetireTarget::Page(PAGE),
            "retire:alice",
            &apply(),
        )
        .unwrap_err();

        assert!(matches!(err, RetireError::NothingToRetire(_)), "{err:?}");
    }
}
