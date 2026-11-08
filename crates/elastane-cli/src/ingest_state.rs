//! Catch-up state of an ingestion target: the commit tips a layer has ingested and the document files it holds.
//!
//! A layer's registration owns these records. The route endpoint reads them, the add-batch endpoint writes them, and a
//! local run does both against the local registry. All of them go through this module, so server and local mode cannot
//! disagree about what a record means.
//!
//! Writing a record is a write to the layer, so the caller authorizes it first. The add-batch handler has already done
//! so for the batch the record rides on.

use elastane_core::{DocSkipEntry, DocSkipRecord, LayerId, LayerRegistry};
use elastane_engine::LayerStack;
use elastane_engine::form_migration::LiveDocFiles;
use elastane_protocol::{
    CatchUpQuery, CatchUpState, DocFileDone, DocPageKey, FormMigrationReport, FormMigrationRequest, IngestTipDto,
    IngestionRunMeta, MemoryAddRequest, MemoryAddResponse, TipAdd,
};

use crate::memory_ingest::IngestError;

/// Most doc files one batch may name.
const MAX_DOC_FILES: usize = 1000;
/// Most files one form-migration step may name. A longer listing goes in several requests.
pub(crate) const MAX_MIGRATION_FILES: usize = 1000;
/// Longest doc key or relative path, in bytes. A doc ID is capped at 2048.
const MAX_FIELD_BYTES: usize = 1024;
/// Longest relative path or page name, in bytes. Doc ID derivation caps the whole ID at 2048 and nothing narrower on
/// the path, so a path any shorter would let a file ingest and then refuse its own skip entry or migration.
const MAX_PATH_BYTES: usize = 2048;
/// Longest content hash, in bytes.
const MAX_HASH_BYTES: usize = 128;
/// Most page IDs one form-migration request may claim. A run's whole set rides on every request of the run.
pub(crate) const MAX_CLAIMED_PAGES: usize = 25_000;
/// Most bytes the claimed page IDs of one form-migration request may take once serialized as JSON.
const MAX_CLAIMED_BYTES: usize = 1024 * 1024;
/// Most bytes the files of one form-migration request may take once serialized as JSON. A client splits a long listing
/// by this as well as by count.
pub(crate) const MAX_MIGRATION_FILE_BYTES: usize = 512 * 1024;
/// The body limit the server's JSON extractor applies to a route that sets none, such as `/memory/add-batch`.
pub(crate) const JSON_BODY_LIMIT: usize = 2 * 1024 * 1024;
// A request at both caps must fit the body limit, with room for the batch's other fields.
const _: () = assert!(MAX_CLAIMED_BYTES + MAX_MIGRATION_FILE_BYTES + 256 * 1024 <= JSON_BODY_LIMIT);

/// The size of a value once serialized as JSON, in bytes.
pub(crate) fn json_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len())
}

/// Most doc keys one catch-up query may name.
const MAX_CATCH_UP_KEYS: usize = 64;

/// Refuses a catch-up query over the limits, before any record is read.
pub(crate) fn check_catch_up_query(query: &CatchUpQuery) -> Result<(), IngestError> {
    if query.doc_keys.len() > MAX_CATCH_UP_KEYS {
        return Err(IngestError::Invalid(format!(
            "{} doc keys exceed the limit of {MAX_CATCH_UP_KEYS} per query",
            query.doc_keys.len()
        )));
    }
    let too_long = query.doc_keys.iter().any(|key| key.len() > MAX_FIELD_BYTES)
        || query.repo.as_ref().is_some_and(|repo| repo.len() > MAX_FIELD_BYTES);
    if too_long {
        return Err(IngestError::Invalid(format!(
            "a catch-up repo or doc key is over the limit of {MAX_FIELD_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Reads the records a run asked for from the target layer's registration.
///
/// A layer that is not registered yet, such as a principal's own layer before its first write, has none.
///
/// A skip entry is served only when its file still has a live section in the layer. A chunk that was retired since,
/// by another form's migration or by an operator, makes its file changed. `live_files` reads the layer's live document
/// files. It runs once, and only when some entry was found.
pub(crate) fn load_catch_up(
    registry: &LayerRegistry,
    layer_id: &LayerId,
    query: &CatchUpQuery,
    live_files: impl FnOnce() -> Result<LiveDocFiles, IngestError>,
) -> Result<CatchUpState, IngestError> {
    let tips = match query.repo.as_deref() {
        Some(repo) => registry
            .list_ingest_tips(layer_id, repo)?
            .into_iter()
            .map(|tip| IngestTipDto {
                sha: tip.sha,
                known_missing: tip.known_missing,
            })
            .collect(),
        None => Vec::new(),
    };
    let mut held = Vec::with_capacity(query.doc_keys.len());
    for key in &query.doc_keys {
        held.push((key, registry.load_doc_skip(layer_id, key)?));
    }
    let live = if held.iter().any(|(_, entries)| !entries.is_empty()) {
        live_files()?
    } else {
        LiveDocFiles::default()
    };
    let mut doc_skip = std::collections::BTreeMap::new();
    let mut doc_skip_forms = std::collections::BTreeMap::new();
    let mut doc_skip_coordinate_versions = std::collections::BTreeMap::new();
    for (key, entries) in held {
        let mut hashes = std::collections::BTreeMap::new();
        let mut forms = std::collections::BTreeMap::new();
        let mut versions = std::collections::BTreeMap::new();
        for (relative_path, entry) in entries {
            if !live.serves(key, &relative_path, entry.form.is_some()) {
                continue;
            }
            if let Some(form) = entry.form {
                forms.insert(relative_path.clone(), form);
            }
            if let Some(version) = entry.coordinate_version {
                versions.insert(relative_path.clone(), version);
            }
            hashes.insert(relative_path, entry.hash);
        }
        if !forms.is_empty() {
            doc_skip_forms.insert(key.clone(), forms);
        }
        if !versions.is_empty() {
            doc_skip_coordinate_versions.insert(key.clone(), versions);
        }
        doc_skip.insert(key.clone(), hashes);
    }
    Ok(CatchUpState {
        tips,
        doc_skip,
        doc_skip_forms,
        doc_skip_coordinate_versions,
    })
}

/// What a batch asks the server to record, checked against the batch before any item is written.
///
/// The records belong to the routed layer, so a batch that asks for them must carry its routing input. A tip also needs
/// the run's block, since the tip must be the revision that block names.
pub(crate) fn check_request(
    tip: Option<&TipAdd>,
    doc_files: &[DocFileDone],
    form_migration: Option<&FormMigrationRequest>,
    item_count: usize,
    has_routing: bool,
    ingestion_run: Option<&IngestionRunMeta>,
) -> Result<(), IngestError> {
    if tip.is_none() && doc_files.is_empty() && form_migration.is_none() {
        return Ok(());
    }
    if !has_routing {
        return Err(IngestError::Invalid(
            "a batch that records catch-up state or migrates doc forms must carry its routing input".to_string(),
        ));
    }
    if let Some(migration) = form_migration {
        check_form_migration(migration)?;
    }
    if let Some(tip) = tip {
        if tip.repo.len() > MAX_FIELD_BYTES {
            return Err(IngestError::Invalid(format!(
                "the tip's repo is over the limit of {MAX_FIELD_BYTES} bytes"
            )));
        }
        let run = ingestion_run
            .ok_or_else(|| IngestError::Invalid("a tip needs the batch's `ingestion_run` block".to_string()))?;
        if run.source_repo_revision.as_deref() != Some(tip.sha.as_str()) {
            return Err(IngestError::Invalid(format!(
                "the tip `{}` is not the revision the run recorded ({})",
                tip.sha,
                run.source_repo_revision.as_deref().unwrap_or("none")
            )));
        }
    }
    if doc_files.len() > MAX_DOC_FILES {
        return Err(IngestError::Invalid(format!(
            "{} doc files exceed the limit of {MAX_DOC_FILES} per batch",
            doc_files.len()
        )));
    }
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(doc_files.len());
    for file in doc_files {
        if file.key.is_empty() || file.relative_path.is_empty() || file.content_hash.is_empty() {
            return Err(IngestError::Invalid(
                "a doc file needs a key, a path, and a content hash".to_string(),
            ));
        }
        if file.key.len() > MAX_FIELD_BYTES
            || file.relative_path.len() > MAX_PATH_BYTES
            || file.content_hash.len() > MAX_HASH_BYTES
        {
            return Err(IngestError::Invalid(format!(
                "doc file `{}` has a key, path, or hash over the limits ({MAX_FIELD_BYTES} bytes for a key, \
                 {MAX_PATH_BYTES} for a path, {MAX_HASH_BYTES} for a hash)",
                file.relative_path.chars().take(64).collect::<String>()
            )));
        }
        if file
            .alias_form
            .as_ref()
            .is_some_and(|form| form.is_empty() || form.len() > MAX_FIELD_BYTES)
        {
            return Err(IngestError::Invalid(format!(
                "doc file `{}` has an empty alias form or one over {MAX_FIELD_BYTES} bytes",
                file.relative_path.chars().take(64).collect::<String>()
            )));
        }
        if let Some(version) = file.coordinate_version
            && (version == 0 || version > elastane_core::COORDINATE_SCHEMA_VERSION)
        {
            return Err(IngestError::Invalid(format!(
                "doc file `{}` names coordinate version {version}, and this server speaks versions 1 to {}",
                file.relative_path.chars().take(64).collect::<String>(),
                elastane_core::COORDINATE_SCHEMA_VERSION
            )));
        }
        // A file with no chunks gets no entry. Sending it again costs nothing.
        if file.item_count == 0 {
            return Err(IngestError::Invalid(format!(
                "doc file `{}` names no items. A file with no chunks gets no skip entry",
                file.relative_path
            )));
        }
        let end = file.first_item.checked_add(file.item_count);
        match end {
            Some(end) if end <= item_count => ranges.push((file.first_item, end)),
            _ => {
                return Err(IngestError::Invalid(format!(
                    "doc file `{}` names items {}..+{}, but the batch holds {item_count}",
                    file.relative_path, file.first_item, file.item_count
                )));
            }
        }
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(IngestError::Invalid("doc files name overlapping items".to_string()));
    }
    Ok(())
}

/// Refuses a form-migration page that is empty, over the caps, or not colon-free.
///
/// A page key becomes a prefix of doc IDs, which are split on `:`. A key that holds one could name another page.
fn check_migration_page(key: &DocPageKey) -> Result<(), IngestError> {
    if key.namespace.is_empty() || key.name.is_empty() {
        return Err(IngestError::Invalid(
            "a form-migration page needs a namespace and a name".to_string(),
        ));
    }
    if key.namespace.len() > MAX_FIELD_BYTES || key.name.len() > MAX_PATH_BYTES {
        return Err(IngestError::Invalid(format!(
            "a form-migration page is over the limits ({MAX_FIELD_BYTES} bytes for a namespace, \
             {MAX_PATH_BYTES} for a name): `{}`",
            key.name.chars().take(64).collect::<String>()
        )));
    }
    if key.namespace.contains(':') || key.name.contains(':') {
        return Err(IngestError::Invalid(format!(
            "a form-migration page must be colon-free, since `:` separates doc ID segments: `{}`",
            key.name.chars().take(64).collect::<String>()
        )));
    }
    Ok(())
}

/// Refuses a form-migration step over the limits, before any page is read.
fn check_form_migration(migration: &FormMigrationRequest) -> Result<(), IngestError> {
    if migration.files.len() > MAX_MIGRATION_FILES {
        return Err(IngestError::Invalid(format!(
            "{} files exceed the form-migration limit of {MAX_MIGRATION_FILES} per request",
            migration.files.len()
        )));
    }
    for file in &migration.files {
        check_migration_page(&file.own)?;
        for key in file.legacy.iter().chain(&file.path) {
            check_migration_page(key)?;
        }
    }
    if migration.claimed.len() > MAX_CLAIMED_PAGES {
        return Err(IngestError::Invalid(format!(
            "{} claimed page IDs exceed the form-migration limit of {MAX_CLAIMED_PAGES} per request",
            migration.claimed.len()
        )));
    }
    for key in &migration.claimed {
        check_migration_page(key)?;
    }
    let claimed_bytes = json_len(&migration.claimed);
    if claimed_bytes > MAX_CLAIMED_BYTES {
        return Err(IngestError::Invalid(format!(
            "the claimed page IDs take {claimed_bytes} bytes, over the form-migration limit of {MAX_CLAIMED_BYTES}"
        )));
    }
    if migration
        .source_system
        .as_ref()
        .is_some_and(|system| system.is_empty() || system.len() > MAX_FIELD_BYTES)
    {
        return Err(IngestError::Invalid(format!(
            "a form-migration source system is empty or over the limit of {MAX_FIELD_BYTES} bytes"
        )));
    }
    Ok(())
}

/// The ID an item will be written under, as the item declares it.
fn declared_id(item: &MemoryAddRequest) -> Option<&str> {
    item.canonical_id.as_deref().or_else(|| {
        item.metadata
            .as_ref()
            .and_then(|metadata| metadata.get("canonical_id"))
            .and_then(serde_json::Value::as_str)
    })
}

/// The prefix of every doc ID that a skip key covers.
fn doc_id_prefix(key: &str) -> String {
    format!("ingest:doc:{key}:")
}

/// Confirms each named range holds that file's chunks and lands on the batch's default layer.
///
/// Without it, a principal who may write the layer could name another file's items, or a path the items do not carry,
/// and the server would record a hash for content it never wrote. Every item in a range must declare an ID under the
/// file's key, carry the file's path as `source_file`, and take no layer other than `default_layer`. When the file names
/// a coordinate version, each item must also carry coordinates. The caller runs it
/// after [`check_request`] and before any write.
pub(crate) fn check_doc_file_items(
    doc_files: &[DocFileDone],
    items: &[MemoryAddRequest],
    default_layer: &LayerId,
) -> Result<(), IngestError> {
    for file in doc_files {
        let prefix = doc_id_prefix(&file.key);
        let range = items
            .get(file.first_item..file.first_item + file.item_count)
            .unwrap_or_default();
        for item in range {
            let source_file = item
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("source_file"))
                .and_then(serde_json::Value::as_str);
            let own_layer = item.layer_id.as_ref().is_none_or(|layer| layer == default_layer);
            // A version records that the file's chunks gained coordinates, so each chunk must have sent them.
            let lacks_coordinates = file.coordinate_version.is_some() && item.coordinates.is_none();
            if !declared_id(item).is_some_and(|id| id.starts_with(&prefix))
                || source_file != Some(file.relative_path.as_str())
                || !own_layer
                || lacks_coordinates
            {
                return Err(IngestError::Invalid(format!(
                    "the items named for doc file `{}` are not all that file's chunks on layer `{default_layer}`",
                    file.relative_path
                )));
            }
        }
    }
    Ok(())
}

/// Confirms the run's `IngestionRun` node in the layer records the tip's revision.
///
/// The node exists once a batch has written an item. A batch with no items, such as one that only carries the tip, has
/// no node to read, and [`check_request`] has already compared the tip with the block the batch itself names.
pub(crate) fn check_run_revision(
    stack: &LayerStack,
    layer_id: &LayerId,
    run: &IngestionRunMeta,
    tip: &TipAdd,
) -> Result<(), IngestError> {
    let canonical_id = crate::memory_ingest::ingestion_run_canonical_id(&run.run_uuid, layer_id);
    // The routed layer must be in the stack. A missing one is an inconsistency, not a reason to skip the check.
    let layer = stack
        .get_layer(layer_id.as_str())
        .ok_or_else(|| IngestError::Message(format!("layer missing from stack: {layer_id}")))?;
    if layer.node_by_canonical_id(&canonical_id)?.is_none() {
        return Ok(());
    }
    let properties = layer.export_subgraph(&canonical_id)?.properties;
    let recorded = match properties.get("source_repo_revision") {
        Some(grafeo::Value::String(revision)) => Some(revision.as_ref()),
        _ => None,
    };
    if recorded != Some(tip.sha.as_str()) {
        return Err(IngestError::Invalid(format!(
            "the tip `{}` is not the revision recorded on run `{}` ({})",
            tip.sha,
            run.run_uuid,
            recorded.unwrap_or("none")
        )));
    }
    Ok(())
}

/// Runs a request's form-migration step against the batch's layer.
///
/// The server's add-batch handler and a local run both call it, so neither disagrees about what is retired. The caller
/// has authorized the write to `layer_id`. With `dry_run` it reports the targets and writes nothing.
///
/// A page the step retires loses its skip entry, so the file is read as changed if its old content comes back. So does
/// a file whose own page is not live.
pub(crate) fn migrate_forms(
    stack: &mut LayerStack,
    registry: &LayerRegistry,
    layer_id: &LayerId,
    migration: &FormMigrationRequest,
    dry_run: bool,
) -> Result<FormMigrationReport, IngestError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64;
    let outcome = elastane_engine::form_migration::migrate_forms(stack, layer_id.as_str(), migration, dry_run, now_ms)?;
    // The retire is done. One call per key clears its entries, since each call scans the key's rows.
    let mut by_key: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
    for clear in &outcome.clear_skip {
        by_key.entry(&clear.key).or_default().push(clear.relative_path.clone());
    }
    for (key, relative_paths) in by_key {
        registry.delete_doc_skips(layer_id, key, &relative_paths)?;
    }
    Ok(outcome.report)
}

/// What a batch recorded.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// The size of the repo's tip set after the add, when the batch carried a tip.
    pub tips: Option<usize>,
    /// How many files got a skip entry. A file with a rejected chunk gets none.
    pub doc_files: usize,
}

/// Records a finished batch's tip and doc skip entries in the layer's registration.
///
/// `results` is the batch's per-item answer, in item order. A file gets its skip entry only when none of its chunks was
/// rejected. A secret-rejected chunk is not an error for the run, but its file did not land whole.
pub(crate) fn record(
    registry: &LayerRegistry,
    layer_id: &LayerId,
    tip: Option<&TipAdd>,
    doc_files: &[DocFileDone],
    results: &[MemoryAddResponse],
) -> Result<Recorded, IngestError> {
    let mut recorded = Recorded::default();

    let landed: Vec<DocSkipRecord> = doc_files
        .iter()
        .filter(|file| {
            let prefix = doc_id_prefix(&file.key);
            results
                .get(file.first_item..file.first_item + file.item_count)
                .is_some_and(|chunks| {
                    !chunks.is_empty()
                        && chunks
                            .iter()
                            .all(|result| result.rejection.is_none() && result.canonical_id.starts_with(&prefix))
                })
        })
        .map(|file| DocSkipRecord {
            key: file.key.clone(),
            relative_path: file.relative_path.clone(),
            entry: DocSkipEntry {
                hash: file.content_hash.clone(),
                form: file.alias_form.clone(),
                coordinate_version: file.coordinate_version,
            },
        })
        .collect();
    if !landed.is_empty() {
        recorded.doc_files = registry.store_doc_skip(layer_id, &landed)?;
    }

    if let Some(tip) = tip {
        recorded.tips =
            Some(registry.add_ingest_tip(layer_id, &tip.repo, &tip.sha, &tip.rejected_shas, &tip.resolved_shas)?);
    }
    Ok(recorded)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use elastane_core::{TierConfigMap, TierHierarchy, TierName};
    use elastane_protocol::{DocPageKey, MemoryAddRejection, MigratedFile};

    use super::*;

    fn sha(digit: char) -> String {
        digit.to_string().repeat(40)
    }

    fn registry_with_layer() -> (LayerRegistry, LayerId) {
        let registry = LayerRegistry::in_memory().unwrap();
        let tier = TierName::new("user").unwrap();
        registry
            .store_hierarchy(&TierHierarchy::new(vec![tier.clone()]).unwrap(), &TierConfigMap::new())
            .unwrap();
        let layer = LayerId::new("alice").unwrap();
        registry
            .register_layer(&layer, "alice", &tier, None, &BTreeMap::new())
            .unwrap();
        (registry, layer)
    }

    fn done(key: &str, path: &str, first: usize, count: usize) -> DocFileDone {
        DocFileDone {
            key: key.to_string(),
            relative_path: path.to_string(),
            content_hash: format!("hash-of-{path}"),
            first_item: first,
            item_count: count,
            alias_form: None,
            coordinate_version: None,
        }
    }

    fn landed() -> MemoryAddResponse {
        MemoryAddResponse {
            canonical_id: "ingest:doc:docs:a.md:intro".to_string(),
            layer_id: LayerId::new("alice").unwrap(),
            extracted_facts: None,
            upsert_outcome: None,
            rejection: None,
        }
    }

    fn rejected() -> MemoryAddResponse {
        MemoryAddResponse {
            rejection: Some(MemoryAddRejection {
                rule_id: "aws-key".to_string(),
                item_index: Some(0),
                action: "rejected".to_string(),
                offset: Some(0),
                context: None,
                remediation: None,
            }),
            canonical_id: String::new(),
            ..landed()
        }
    }

    fn run(revision: Option<&str>) -> IngestionRunMeta {
        IngestionRunMeta {
            run_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            source_repo_revision: revision.map(str::to_string),
            argv: Vec::new(),
        }
    }

    fn tip(digit: char) -> TipAdd {
        TipAdd {
            repo: "github.com/o/r".to_string(),
            sha: sha(digit),
            rejected_shas: Vec::new(),
            resolved_shas: Vec::new(),
        }
    }

    #[test]
    fn a_skip_entry_is_written_only_for_a_file_whose_chunks_all_landed() {
        let (registry, layer) = registry_with_layer();
        let files = [done("docs", "clean.md", 0, 2), done("docs", "leaky.md", 2, 2)];
        let results = [landed(), landed(), landed(), rejected()];

        let recorded = record(&registry, &layer, None, &files, &results).unwrap();

        assert_eq!(recorded.doc_files, 1);
        let skip = registry.load_doc_skip(&layer, "docs").unwrap();
        assert!(skip.contains_key("clean.md"));
        assert!(!skip.contains_key("leaky.md"), "a rejected chunk blocks the skip entry");
    }

    #[test]
    fn a_skip_entry_records_the_alias_form_the_file_was_chunked_with() {
        let (registry, layer) = registry_with_layer();
        let file = DocFileDone {
            alias_form: Some("@repo/github.com/o/r".to_string()),
            ..done("docs", "a.md", 0, 1)
        };

        record(&registry, &layer, None, &[file], &[landed()]).unwrap();

        let held = registry.load_doc_skip(&layer, "docs").unwrap();
        assert_eq!(held["a.md"].form.as_deref(), Some("@repo/github.com/o/r"));
    }

    #[test]
    fn a_skip_entry_records_the_coordinate_version_and_a_catch_up_serves_it() {
        let (registry, layer) = registry_with_layer();
        let current = elastane_core::COORDINATE_SCHEMA_VERSION;
        let files = [
            DocFileDone {
                coordinate_version: Some(current),
                ..done("docs", "new.md", 0, 1)
            },
            done("docs", "old.md", 1, 1),
        ];
        record(&registry, &layer, None, &files, &[landed(), landed()]).unwrap();
        let live = LiveDocFiles::new(
            HashSet::from([
                ("docs".to_string(), "new.md".to_string()),
                ("docs".to_string(), "old.md".to_string()),
            ]),
            HashSet::new(),
        );

        let state = load_catch_up(&registry, &layer, &query(&["docs"]), || Ok(live)).unwrap();

        assert_eq!(state.doc_skip["docs"].len(), 2);
        assert_eq!(state.doc_skip_coordinate_versions["docs"]["new.md"], current);
        assert!(
            !state.doc_skip_coordinate_versions["docs"].contains_key("old.md"),
            "an entry written before coordinates existed has no version"
        );
    }

    #[test]
    fn a_coordinate_version_must_be_one_this_server_speaks_and_every_chunk_must_carry_coordinates() {
        let current = elastane_core::COORDINATE_SCHEMA_VERSION;
        let with_version = |version| DocFileDone {
            coordinate_version: Some(version),
            ..done("docs", "a.md", 0, 1)
        };
        assert!(check_request(None, &[with_version(current)], None, 1, true, None).is_ok());
        for bad in [0, current + 1] {
            assert!(matches!(
                check_request(None, &[with_version(bad)], None, 1, true, None),
                Err(IngestError::Invalid(_))
            ));
        }

        let layer = LayerId::new("alice").unwrap();
        let files = [with_version(current)];
        let bare = [chunk("ingest:doc:docs:a.md:intro", "a.md", None)];
        assert!(
            matches!(
                check_doc_file_items(&files, &bare, &layer),
                Err(IngestError::Invalid(_))
            ),
            "a version over chunks that carry none would record a backfill that never happened"
        );
        let carrying = [MemoryAddRequest {
            coordinates: Some(elastane_protocol::SourceCoordinates {
                source: "docs".to_string(),
                path: "a.md".to_string(),
                base_url: None,
            }),
            ..chunk("ingest:doc:docs:a.md:intro", "a.md", None)
        }];
        assert!(check_doc_file_items(&files, &carrying, &layer).is_ok());
    }

    #[test]
    fn a_file_with_no_chunks_gets_no_entry() {
        // The request check refuses it. The CLI never names such a file, since re-sending it costs nothing.
        let empty = [done("docs", "empty.md", 0, 0)];
        assert!(matches!(
            check_request(None, &empty, None, 0, true, None),
            Err(IngestError::Invalid(_))
        ));
        let (registry, layer) = registry_with_layer();
        assert_eq!(record(&registry, &layer, None, &empty, &[]).unwrap().doc_files, 0);
    }

    #[test]
    fn overlapping_and_oversized_doc_files_are_refused() {
        let overlap = [done("docs", "a.md", 0, 2), done("docs", "b.md", 1, 2)];
        assert!(matches!(
            check_request(None, &overlap, None, 3, true, None),
            Err(IngestError::Invalid(_))
        ));
        let touching = [done("docs", "a.md", 0, 2), done("docs", "b.md", 2, 1)];
        assert!(check_request(None, &touching, None, 3, true, None).is_ok());

        let long = done(&"k".repeat(MAX_FIELD_BYTES + 1), "a.md", 0, 1);
        assert!(matches!(
            check_request(None, &[long], None, 1, true, None),
            Err(IngestError::Invalid(_))
        ));
        let many: Vec<DocFileDone> = (0..=MAX_DOC_FILES)
            .map(|n| done("docs", &format!("{n}.md"), n, 1))
            .collect();
        assert!(matches!(
            check_request(None, &many, None, many.len(), true, None),
            Err(IngestError::Invalid(_))
        ));
    }

    #[test]
    fn catch_up_queries_and_tips_over_the_caps_are_refused() {
        let query = |repo: Option<String>, doc_keys: Vec<String>| CatchUpQuery { repo, doc_keys };
        assert!(check_catch_up_query(&query(Some("github.com/o/r".to_string()), vec!["docs".to_string()])).is_ok());
        let many = (0..=MAX_CATCH_UP_KEYS).map(|n| format!("k{n}")).collect();
        assert!(check_catch_up_query(&query(None, many)).is_err());
        assert!(check_catch_up_query(&query(None, vec!["k".repeat(MAX_FIELD_BYTES + 1)])).is_err());
        assert!(check_catch_up_query(&query(Some("r".repeat(MAX_FIELD_BYTES + 1)), Vec::new())).is_err());

        let sha = "a".repeat(40);
        let run = IngestionRunMeta {
            run_uuid: "00000000-0000-4000-8000-000000000000".to_string(),
            source_repo_revision: Some(sha.clone()),
            argv: Vec::new(),
        };
        let tip = TipAdd {
            repo: "r".repeat(MAX_FIELD_BYTES + 1),
            sha,
            rejected_shas: Vec::new(),
            resolved_shas: Vec::new(),
        };
        assert!(matches!(
            check_request(Some(&tip), &[], None, 0, true, Some(&run)),
            Err(IngestError::Invalid(_))
        ));
    }

    fn chunk(id: &str, file: &str, layer: Option<&str>) -> MemoryAddRequest {
        MemoryAddRequest {
            content: "body".to_string(),
            canonical_id: Some(id.to_string()),
            layer_id: layer.map(|l| LayerId::new(l).unwrap()),
            actor: "ingest-docs".to_string(),
            memory_type: None,
            metadata: Some(std::collections::HashMap::from([(
                "source_file".to_string(),
                serde_json::Value::String(file.to_string()),
            )])),
            infer: None,
            decree_strength: None,
            write_revision: None,
            coordinates: None,
        }
    }

    #[test]
    fn a_range_must_hold_that_files_chunks_on_the_default_layer() {
        let layer = LayerId::new("alice").unwrap();
        let files = [done("docs", "a.md", 0, 1)];
        let good = [chunk("ingest:doc:docs:a.md:intro", "a.md", None)];
        assert!(check_doc_file_items(&files, &good, &layer).is_ok());
        let own = [chunk("ingest:doc:docs:a.md:x", "a.md", Some("alice"))];
        assert!(check_doc_file_items(&files, &own, &layer).is_ok());

        let wrong = [
            // Another file's item.
            chunk("ingest:doc:docs:b.md:intro", "b.md", None),
            // A forged path: the item carries a different `source_file`.
            chunk("ingest:doc:docs:a.md:intro", "other.md", None),
            // Under another key's prefix.
            chunk("ingest:doc:elsewhere:a.md:intro", "a.md", None),
            // A per-item layer override elsewhere.
            chunk("ingest:doc:docs:a.md:intro", "a.md", Some("bob")),
        ];
        for item in wrong {
            let result = check_doc_file_items(&files, &[item], &layer);
            assert!(matches!(result, Err(IngestError::Invalid(_))));
        }
    }

    #[test]
    fn a_result_under_another_key_blocks_the_entry() {
        let (registry, layer) = registry_with_layer();
        let mut elsewhere = landed();
        elsewhere.canonical_id = "ingest:doc:elsewhere:a.md:intro".to_string();
        let recorded = record(&registry, &layer, None, &[done("docs", "a.md", 0, 1)], &[elsewhere]).unwrap();
        assert_eq!(recorded.doc_files, 0);
    }

    #[test]
    fn a_tip_is_recorded_with_its_rejected_commits() {
        let (registry, layer) = registry_with_layer();
        let mut add = tip('a');
        add.rejected_shas = vec![sha('1')];

        let recorded = record(&registry, &layer, Some(&add), &[], &[]).unwrap();

        assert_eq!(recorded.tips, Some(1));
        let state = load_catch_up(
            &registry,
            &layer,
            &CatchUpQuery {
                repo: Some("github.com/o/r".to_string()),
                doc_keys: vec!["docs".to_string()],
            },
            || panic!("no entry was found, so no liveness is read"),
        )
        .unwrap();
        assert_eq!(state.tips.len(), 1);
        assert_eq!(state.tips[0].known_missing, vec![sha('1')]);
        assert!(state.doc_skip["docs"].is_empty());
    }

    fn query(keys: &[&str]) -> CatchUpQuery {
        CatchUpQuery {
            repo: None,
            doc_keys: keys.iter().map(|key| key.to_string()).collect(),
        }
    }

    #[test]
    fn a_catch_up_serves_only_the_entries_whose_file_is_live() {
        let (registry, layer) = registry_with_layer();
        let formed = DocFileDone {
            alias_form: Some("@repo/r".to_string()),
            ..done("wiki", "gone.md", 1, 1)
        };
        let files = [done("docs", "live.md", 0, 1), formed, done("docs", "retired.md", 2, 1)];
        let wiki_chunk = MemoryAddResponse {
            canonical_id: "ingest:doc:wiki:P-1:intro".to_string(),
            ..landed()
        };
        record(&registry, &layer, None, &files, &[landed(), wiki_chunk, landed()]).unwrap();
        let live = LiveDocFiles::new(
            HashSet::from([("docs".to_string(), "live.md".to_string())]),
            HashSet::new(),
        );

        let state = load_catch_up(&registry, &layer, &query(&["docs", "wiki"]), || Ok(live)).unwrap();

        assert_eq!(state.doc_skip["docs"].keys().collect::<Vec<_>>(), ["live.md"]);
        assert!(state.doc_skip["wiki"].is_empty(), "a file with no live page is changed");
        assert!(state.doc_skip_forms.is_empty(), "a dropped entry leaves no form");

        let live = LiveDocFiles::new(
            HashSet::new(),
            HashSet::from([("wiki".to_string(), "gone.md".to_string())]),
        );
        let state = load_catch_up(&registry, &layer, &query(&["wiki"]), || Ok(live)).unwrap();
        assert_eq!(state.doc_skip_forms["wiki"]["gone.md"], "@repo/r");
    }

    #[test]
    fn a_form_migration_clears_the_skip_entry_of_each_page_it_retires() {
        use elastane_core::{Layer, LayerId as Id, Priority};
        use elastane_layer::SeparateDbLayer;

        let (registry, layer) = registry_with_layer();
        let files = [done("docs", "a.md", 0, 1), done("@repo/r", "docs/a.md", 1, 1)];
        let repo_chunk = MemoryAddResponse {
            canonical_id: "ingest:doc:@repo/r:docs/a.md:intro".to_string(),
            ..landed()
        };
        record(&registry, &layer, None, &files, &[landed(), repo_chunk]).unwrap();
        let grafeo_layer = SeparateDbLayer::new_in_memory(Id::new("alice").unwrap(), Priority::new(0));
        for id in ["ingest:doc:docs:a.md:intro", "ingest:doc:@repo/r:docs/a.md:intro"] {
            let props =
                std::collections::HashMap::from([("canonical_id".to_owned(), grafeo::Value::String(id.into()))]);
            grafeo_layer.insert_node("Memory", props).unwrap();
        }
        let mut stack = LayerStack::in_memory_audited();
        stack.add_layer(Box::new(grafeo_layer));
        let request = migration(vec![(page("@repo/r", "docs/a.md"), page("docs", "a.md"))]);

        let dry = migrate_forms(&mut stack, &registry, &layer, &request, true).unwrap();
        assert_eq!(dry.targets, 1);
        assert_eq!(
            registry.load_doc_skip(&layer, "docs").unwrap().len(),
            1,
            "a dry run clears nothing"
        );

        let report = migrate_forms(&mut stack, &registry, &layer, &request, false).unwrap();
        assert_eq!(report.retired_nodes, 1);
        assert!(registry.load_doc_skip(&layer, "docs").unwrap().is_empty());
        assert_eq!(
            registry.load_doc_skip(&layer, "@repo/r").unwrap().len(),
            1,
            "the live page keeps its entry"
        );
    }

    #[test]
    fn the_request_check_refuses_a_tip_that_is_not_the_runs_revision() {
        let ok = check_request(Some(&tip('a')), &[], None, 0, true, Some(&run(Some(&sha('a')))));
        assert!(ok.is_ok());

        let wrong = check_request(Some(&tip('a')), &[], None, 0, true, Some(&run(Some(&sha('b')))));
        assert!(matches!(wrong, Err(IngestError::Invalid(_))));
        let none = check_request(Some(&tip('a')), &[], None, 0, true, Some(&run(None)));
        assert!(matches!(none, Err(IngestError::Invalid(_))));
        let no_run = check_request(Some(&tip('a')), &[], None, 0, true, None);
        assert!(matches!(no_run, Err(IngestError::Invalid(_))));
    }

    #[test]
    fn the_request_check_needs_routing_and_in_range_files() {
        let files = [done("docs", "a.md", 0, 2)];
        assert!(check_request(None, &files, None, 2, true, None).is_ok());
        assert!(matches!(
            check_request(None, &files, None, 2, false, None),
            Err(IngestError::Invalid(_))
        ));
        assert!(matches!(
            check_request(None, &files, None, 1, true, None),
            Err(IngestError::Invalid(_))
        ));
        let huge = [done("docs", "a.md", usize::MAX, 2)];
        assert!(matches!(
            check_request(None, &huge, None, 2, true, None),
            Err(IngestError::Invalid(_))
        ));
        assert!(
            check_request(None, &[], None, 0, false, None).is_ok(),
            "no record, no routing needed"
        );
    }

    fn page(namespace: &str, name: &str) -> DocPageKey {
        DocPageKey {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }
    }

    fn migration(files: Vec<(DocPageKey, DocPageKey)>) -> FormMigrationRequest {
        FormMigrationRequest {
            files: files
                .into_iter()
                .map(|(own, legacy)| MigratedFile {
                    own,
                    legacy: Some(legacy),
                    path: None,
                })
                .collect(),
            claimed: Vec::new(),
            source_system: None,
        }
    }

    #[test]
    fn the_widened_fields_stay_within_the_limits() {
        let wide = |path: DocPageKey, claimed: Vec<DocPageKey>, source_system: Option<String>| FormMigrationRequest {
            files: vec![MigratedFile {
                own: page("wiki", "P-1"),
                legacy: None,
                path: Some(path),
            }],
            claimed,
            source_system,
        };
        let ok = wide(
            page("@repo/r", "a.md"),
            vec![page("wiki", "P-1")],
            Some("wiki".to_string()),
        );
        assert!(check_request(None, &[], Some(&ok), 0, true, None).is_ok());

        let at_cap: Vec<DocPageKey> = (0..MAX_CLAIMED_PAGES)
            .map(|n| page("wiki", &format!("P-{n}")))
            .collect();
        let at_cap = wide(page("@repo/r", "a.md"), at_cap, None);
        assert!(check_request(None, &[], Some(&at_cap), 0, true, None).is_ok());

        let over_count: Vec<DocPageKey> = (0..=MAX_CLAIMED_PAGES)
            .map(|n| page("wiki", &format!("P-{n}")))
            .collect();
        let over_bytes: Vec<DocPageKey> = (0..MAX_CLAIMED_BYTES / MAX_PATH_BYTES + 1)
            .map(|n| page("wiki", &format!("{n:0>w$}", w = MAX_PATH_BYTES)))
            .collect();
        // The cap is on the serialized size, so a set that fits by count can still be over.
        let at_byte_cap = |extra: usize| {
            let mut keys: Vec<DocPageKey> = Vec::new();
            while json_len(&keys) + 1024 < MAX_CLAIMED_BYTES {
                keys.push(page("wiki", &format!("{:0>w$}", keys.len(), w = 900)));
            }
            // Grow the last name until the serialized set sits exactly `extra` bytes past the cap.
            let slack = (MAX_CLAIMED_BYTES + extra) - json_len(&keys);
            let last = keys.last_mut().unwrap();
            last.name.push_str(&"x".repeat(slack));
            keys
        };
        let exactly_at = wide(page("@repo/r", "a.md"), at_byte_cap(0), None);
        assert_eq!(json_len(&exactly_at.claimed), MAX_CLAIMED_BYTES);
        assert!(check_request(None, &[], Some(&exactly_at), 0, true, None).is_ok());
        let one_past = wide(page("@repo/r", "a.md"), at_byte_cap(1), None);
        assert!(matches!(
            check_request(None, &[], Some(&one_past), 0, true, None),
            Err(IngestError::Invalid(_))
        ));
        for bad in [
            wide(page("@repo/r", "a:b.md"), vec![], None),
            wide(page("", "a.md"), vec![], None),
            wide(page("@repo/r", "a.md"), vec![page("wiki", "P:1")], None),
            wide(page("@repo/r", "a.md"), over_count, None),
            wide(page("@repo/r", "a.md"), over_bytes, None),
            wide(page("@repo/r", "a.md"), vec![], Some(String::new())),
        ] {
            assert!(
                matches!(
                    check_request(None, &[], Some(&bad), 0, true, None),
                    Err(IngestError::Invalid(_))
                ),
                "{:?}",
                bad.source_system
            );
        }
    }

    #[test]
    fn a_form_migration_needs_routing_and_stays_within_the_limits() {
        let ok = migration(vec![(page("@repo/github.com/o/r", "docs/a.md"), page("docs", "a.md"))]);
        assert!(check_request(None, &[], Some(&ok), 0, true, None).is_ok());
        assert!(
            matches!(
                check_request(None, &[], Some(&ok), 0, false, None),
                Err(IngestError::Invalid(_))
            ),
            "a migration without routing is refused"
        );

        let many = migration(
            (0..=MAX_MIGRATION_FILES)
                .map(|n| (page("@repo/r", &format!("{n}.md")), page("docs", &format!("{n}.md"))))
                .collect(),
        );
        assert!(matches!(
            check_request(None, &[], Some(&many), 0, true, None),
            Err(IngestError::Invalid(_))
        ));
        let limit = migration(
            (0..MAX_MIGRATION_FILES)
                .map(|n| (page("@repo/r", &format!("{n}.md")), page("docs", &format!("{n}.md"))))
                .collect(),
        );
        assert!(check_request(None, &[], Some(&limit), 0, true, None).is_ok());
    }

    #[test]
    fn a_path_the_id_derivation_accepts_is_accepted_by_the_migration_and_the_skip_entry() {
        // Doc IDs cap at 2048 bytes and nothing narrower on the path, so a 1500-byte path is a valid file.
        let long = "d/".repeat(750);
        let ok = migration(vec![(page("@repo/r", &long), page("docs", &long))]);
        assert!(check_request(None, &[], Some(&ok), 0, true, None).is_ok());
        let file = DocFileDone {
            content_hash: "h".to_string(),
            ..done("docs", &long, 0, 1)
        };
        assert!(check_request(None, &[file], None, 1, true, None).is_ok());
    }

    #[test]
    fn a_form_migration_page_must_be_colon_free_and_within_the_byte_cap() {
        for bad in [
            migration(vec![(page("", "a.md"), page("docs", "a.md"))]),
            migration(vec![(page("@repo/r", "a:b.md"), page("docs", "a.md"))]),
            migration(vec![(page("@repo/r", "a.md"), page("do:cs", "a.md"))]),
            migration(vec![(
                page("@repo/r", "a.md"),
                page("docs", &"x".repeat(MAX_PATH_BYTES + 1)),
            )]),
            migration(vec![(
                page(&"n".repeat(MAX_FIELD_BYTES + 1), "a.md"),
                page("docs", "a.md"),
            )]),
        ] {
            assert!(
                matches!(
                    check_request(None, &[], Some(&bad), 0, true, None),
                    Err(IngestError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
    }
}
