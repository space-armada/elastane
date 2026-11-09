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

use grafeo::Value;

use elastane_core::{
    COMMIT_CANONICAL_ID_PREFIX, COORDINATE_SOURCE_KEY, DOC_CANONICAL_ID_PREFIX, INGEST_ID_PREFIX, Layer, LayerId,
    PAGE_ID_PREFIX, PageNamespace, WIKI_PAGE_ID_PREFIX, parse_section_id,
};
use elastane_engine::{LayerStack, gc};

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
    /// Every ingested chunk of one source, by the printed form `--force-source` takes.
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
    /// The live nodes the target names, sorted.
    pub matched_ids: Vec<String>,
    pub retired: u64,
    pub already_retired: u64,
    /// Ingested document nodes of the layer that carry no source coordinates. A source retire cannot attribute them.
    /// Only a source retire counts them.
    pub without_coordinates: usize,
    /// `ingest:commit:` nodes of the layer. A source retire never matches them, whatever they carry, because commit
    /// ingest writes no source coordinates. Only a source retire counts them.
    pub commit_nodes: usize,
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

    let (matched_ids, without_coordinates, commit_nodes) = match target {
        RetireTarget::Page(page_key) => (select_page(layer, layer_id, page_key)?, 0, 0),
        RetireTarget::Ids(ids) => (select_ids(layer, layer_id, ids)?, 0, 0),
        RetireTarget::Source(source) => {
            let selection = select_source(layer, layer_id, source)?;
            check_layer_cap(layer, layer_id, source, selection.matched.len(), options.force)?;
            (selection.matched, selection.without_coordinates, selection.commit_nodes)
        }
    };

    if let Some(cap) = options.node_cap
        && matched_ids.len() > cap
    {
        return Err(RetireError::OverCap(format!(
            "the target names {} live nodes in layer `{}`, over the cap of {cap} per call. Retire fewer IDs per call",
            matched_ids.len(),
            layer_id.as_str()
        )));
    }

    if !options.apply {
        return Ok(RetireReport {
            layer_id: layer_id.clone(),
            applied: false,
            matched_ids,
            retired: 0,
            already_retired: 0,
            without_coordinates,
            commit_nodes,
        });
    }

    let mark = gc::retire_nodes(stack, layer_id, &matched_ids, actor).map_err(|error| retire_failure(&error))?;
    Ok(RetireReport {
        layer_id: layer_id.clone(),
        applied: true,
        matched_ids,
        retired: mark.marked,
        already_retired: mark.already_retired,
        without_coordinates,
        commit_nodes,
    })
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

/// What a source retire found in a layer.
struct SourceSelection {
    /// The live ingested document chunks whose `_coord_source` is the source, sorted.
    matched: Vec<String>,
    /// Document chunks that carry no source coordinates.
    without_coordinates: usize,
    /// `ingest:commit:` nodes. They are never matched, so they are counted apart.
    commit_nodes: usize,
}

fn select_source(layer: &dyn Layer, layer_id: &LayerId, source: &str) -> Result<SourceSelection, RetireError> {
    let rows = layer.execute_query(&format!(
        "MATCH (n:Memory) WHERE n.retired_at IS NULL RETURN n.canonical_id, n.{COORDINATE_SOURCE_KEY}"
    ))?;

    let mut matched = Vec::new();
    let mut without_coordinates = 0;
    let mut commit_nodes = 0;
    let mut sources_seen = std::collections::BTreeSet::new();
    for row in rows.rows() {
        let Some(Value::String(id)) = row.first() else {
            continue;
        };
        if !id.starts_with(INGEST_ID_PREFIX) {
            continue;
        }
        if id.starts_with(COMMIT_CANONICAL_ID_PREFIX) {
            commit_nodes += 1;
            continue;
        }
        match row.get(1) {
            Some(Value::String(found)) => {
                sources_seen.insert(found.to_string());
                if found.as_str() == source {
                    matched.push(id.to_string());
                }
            }
            _ => without_coordinates += 1,
        }
    }

    if matched.is_empty() {
        let known: Vec<String> = sources_seen.iter().take(20).map(|s| format!("`{s}`")).collect();
        let hint = if known.is_empty() {
            "No ingested chunk in the layer carries source coordinates.".to_owned()
        } else {
            format!("Sources in the layer: {}.", known.join(", "))
        };
        return Err(RetireError::NothingToRetire(format!(
            "layer `{}` holds no live ingested chunk of source `{source}`. {hint}",
            layer_id.as_str()
        )));
    }
    matched.sort();
    Ok(SourceSelection {
        matched,
        without_coordinates,
        commit_nodes,
    })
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

    #[test]
    fn a_source_retire_matches_by_coordinates_and_counts_chunks_without_them() {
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
        put(&stack, "ingest:commit:repo:abc123", None);
        put(&stack, "ingest:commit:repo:def456", Some(SOURCE));
        for n in 0..20 {
            put(&stack, &format!("notes:filler{n}"), None);
        }

        let report = do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert_eq!(report.retired, 3);
        assert_eq!(report.without_coordinates, 1);
        assert_eq!(report.commit_nodes, 2, "commit nodes are counted apart");
        assert!(live(&stack, "ingest:commit:repo:abc123"));
        assert!(
            live(&stack, "ingest:commit:repo:def456"),
            "a commit node is never matched, whatever it carries"
        );
        assert!(live(&stack, "ingest:doc:@repo/github.com/org/api:p.md:intro"));
        assert!(live(&stack, "ingest:doc:legacy:p.md:intro"));
        assert!(live(&stack, "notes:a"), "a plain memory is never part of a source");
    }

    /// Catches a source retire that leaves a repo's commits live. The commits are written through the stack, so each
    /// carries the source its repo's doc chunks carry.
    #[test]
    #[ignore = "a source retire skips commit nodes until the retire matches them on their source"]
    fn a_source_retire_of_a_repo_retires_its_commits() {
        let (mut stack, _) = stack();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let commit = |repository: &str| -> (String, HashMap<String, Value>) {
            let id = format!("ingest:commit:{repository}:{sha}");
            let props = HashMap::from([
                ("canonical_id".to_owned(), s(&id)),
                ("body".to_owned(), s("a commit")),
                ("commit_sha".to_owned(), s(sha)),
                ("repository".to_owned(), s(repository)),
            ]);
            (id, props)
        };
        let (web_id, web) = commit("github.com/org/web");
        let (api_id, api) = commit("github.com/org/api");
        let write = stack.begin_write(LAYER).unwrap();
        write.insert_node(LAYER, "Memory", web, "ingest-commits").unwrap();
        write.insert_node(LAYER, "Memory", api, "ingest-commits").unwrap();
        write.finish().unwrap();
        put(&stack, "ingest:doc:@repo/github.com/org/web:p.md:intro", Some(SOURCE));

        do_retire(&mut stack, RetireTarget::Source(SOURCE), &apply()).unwrap();

        assert!(!live(&stack, "ingest:doc:@repo/github.com/org/web:p.md:intro"));
        assert!(!live(&stack, &web_id), "the repo's commit retires with its docs");
        assert!(live(&stack, &api_id), "another repo's commit stays");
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
