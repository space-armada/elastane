//! `elastane retire`: the operator path that removes ingested content.
//!
//! The memory tools refuse ingested IDs. This command replaces `memory delete` for them. It previews by default and
//! retires with `--confirm`. A retire is a soft mark, so `db gc revive` undoes it.
//!
//! A page or a list of IDs runs on either kind of instance. A local instance opens the database directly. A remote
//! instance calls the admin endpoint, which is bounded per call. A whole source is bulk, so it runs on the database's
//! host only.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::{LayerId, resolve_operator_identity};
use elastane_protocol::{AdminRetireRequest, AdminRetireResponse, AdminRetireTarget};

use crate::retire_service::{self, RetireError, RetireOptions, RetireReport, RetireTarget, UNDO_HINT};
use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

/// The most IDs a preview lists. The count is never cut.
const PREVIEW_LIST_BOUND: usize = 50;

#[derive(Debug, Subcommand)]
pub(crate) enum RetireAction {
    /// Retire every live section of one ingested page in a layer.
    ///
    /// Previews unless `--confirm` is passed. A wiki page is not retired here: remove it with `page_delete`.
    Page {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// The layer that holds the page.
        #[arg(long)]
        layer: String,

        /// Retire for real. Without it the command only previews.
        #[arg(long, default_value_t = false)]
        confirm: bool,

        /// The page key, such as `ingest:doc:docs:guide.md`.
        page_key: String,
    },

    /// Retire single ingested nodes by canonical ID, such as a section or an `ingest:commit:` node.
    ///
    /// Previews unless `--confirm` is passed. Every ID must have a live copy in the layer, or nothing is retired.
    Ids {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// The layer that holds the nodes.
        #[arg(long)]
        layer: String,

        /// Retire for real. Without it the command only previews.
        #[arg(long, default_value_t = false)]
        confirm: bool,

        /// One or more canonical IDs under `ingest:`.
        #[arg(required = true)]
        ids: Vec<String>,
    },

    /// Retire every ingested chunk and every commit of one source in a layer. Local only.
    ///
    /// The source is named as `--force-source` names it: `@repo/github.com/org/web`, `@corpus/wiki` or
    /// `confluence:ENG`. Previews unless `--confirm` is passed. A source that is more than a tenth of the layer needs
    /// `--force`. Chunks with no source coordinates are not retired. A commit retires only when its stored source
    /// matches the one its own repository and SHA give. A commit under an older repository normalization retires under
    /// its old source. Commits with no key or a wrong one are counted, and `elastane db backfill-commit-sources`
    /// fixes them. Commits that derive no source are counted too. Retire them by ID.
    Source {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override. A remote instance is refused.
        #[arg(short, long)]
        instance: Option<String>,

        /// The layer that holds the source.
        #[arg(long)]
        layer: String,

        /// Retire for real. Without it the command only previews.
        #[arg(long, default_value_t = false)]
        confirm: bool,

        /// Override the layer cap: a source that is more than a tenth of the layer's live nodes.
        #[arg(long, default_value_t = false)]
        force: bool,

        /// The source, in the printed form a GC refusal uses.
        source: String,
    },
}

pub(crate) fn run_retire(action: RetireAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_retire_async(action))
}

async fn run_retire_async(action: RetireAction) -> CliResult<()> {
    match action {
        RetireAction::Page {
            db_dir,
            project,
            instance,
            layer,
            confirm,
            page_key,
        } => {
            let layer_id = parse_layer(&layer)?;
            match resolve_target(db_dir, project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => retire_local(
                    &db_dir,
                    &layer_id,
                    RetireTarget::Page(&page_key),
                    RetireOptions {
                        apply: confirm,
                        node_cap: None,
                        force: false,
                    },
                ),
                AdminTarget::Remote(transport) => {
                    retire_remote(&transport, layer_id, AdminRetireTarget::Page { page_key }, confirm).await
                }
            }
        }
        RetireAction::Ids {
            db_dir,
            project,
            instance,
            layer,
            confirm,
            ids,
        } => {
            let layer_id = parse_layer(&layer)?;
            match resolve_target(db_dir, project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => retire_local(
                    &db_dir,
                    &layer_id,
                    RetireTarget::Ids(&ids),
                    RetireOptions {
                        apply: confirm,
                        node_cap: None,
                        force: false,
                    },
                ),
                AdminTarget::Remote(transport) => {
                    retire_remote(&transport, layer_id, AdminRetireTarget::Ids { ids }, confirm).await
                }
            }
        }
        RetireAction::Source {
            db_dir,
            project,
            instance,
            layer,
            confirm,
            force,
            source,
        } => {
            let layer_id = parse_layer(&layer)?;
            match resolve_target(db_dir, project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => retire_local(
                    &db_dir,
                    &layer_id,
                    RetireTarget::Source(&source),
                    RetireOptions {
                        apply: confirm,
                        node_cap: None,
                        force,
                    },
                ),
                AdminTarget::Remote(_) => Err(CliError::Validation {
                    reason: "retiring a whole source is bulk work, so it runs on the database's host only. Run \
                             `elastane retire source` there, or retire the pages of the source one at a time with \
                             `elastane retire page`"
                        .to_owned(),
                }),
            }
        }
    }
}

fn parse_layer(layer: &str) -> CliResult<LayerId> {
    LayerId::new(layer).map_err(|e| CliError::Validation {
        reason: format!("invalid --layer `{layer}`: {e}"),
    })
}

/// A `--db-dir` names a local database directly. Otherwise the instance decides local or remote.
async fn resolve_target(
    db_dir: Option<PathBuf>,
    project: Option<&Path>,
    instance: Option<&str>,
) -> CliResult<AdminTarget> {
    match db_dir {
        Some(db_dir) => Ok(AdminTarget::Local { db_dir }),
        None => connect_admin_transport(project, instance).await,
    }
}

fn refusal_to_cli(error: RetireError) -> CliError {
    match error {
        RetireError::Storage(reason) => CliError::Server { reason },
        other => CliError::Validation {
            reason: other.message().to_owned(),
        },
    }
}

fn retire_local(db_dir: &Path, layer_id: &LayerId, target: RetireTarget<'_>, options: RetireOptions) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let mut stack = manager.build_layer_stack()?;

    let actor = retire_service::retire_actor(&resolve_operator_identity(None).identity);
    let report = retire_service::retire(&mut stack, layer_id, target, &actor, &options).map_err(refusal_to_cli)?;
    print_report(&describe(&target), &report, &actor);
    Ok(())
}

async fn retire_remote(
    transport: &Transport,
    layer_id: LayerId,
    target: AdminRetireTarget,
    confirm: bool,
) -> CliResult<()> {
    let described = match &target {
        AdminRetireTarget::Page { page_key } => format!("page `{page_key}`"),
        AdminRetireTarget::Ids { ids } => format!("{} ID(s)", ids.len()),
    };
    let request = AdminRetireRequest {
        layer_id,
        target,
        confirm,
    };
    let body = post_json(transport, "/admin/retire", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminRetireResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin retire response: {e}"),
    })?;

    let report = RetireReport {
        layer_id: response.layer_id,
        applied: response.applied,
        matched_ids: response.matched_ids,
        retired: response.retired_count as u64,
        already_retired: response.already_retired_count as u64,
        matched_commits: 0,
        without_coordinates: 0,
        commits_disagreeing: 0,
        commits_awaiting_backfill: 0,
        commits_unmatched: 0,
    };
    print_report(&described, &report, &response.actor);
    Ok(())
}

fn describe(target: &RetireTarget<'_>) -> String {
    match target {
        RetireTarget::Page(key) => format!("page `{key}`"),
        RetireTarget::Ids(ids) => format!("{} ID(s)", ids.len()),
        RetireTarget::Source(source) => format!("source `{source}`"),
    }
}

fn print_report(described: &str, report: &RetireReport, actor: &str) {
    let layer = report.layer_id.as_str();
    let split = if report.matched_commits > 0 {
        format!(
            " ({} doc chunk(s) and {} commit(s))",
            report.matched_chunks(),
            report.matched_commits
        )
    } else {
        String::new()
    };
    if report.applied {
        println!(
            "Layer {layer}: retired {} node(s) of {described}{split} as {actor}, {} already retired.",
            report.retired, report.already_retired
        );
        println!("{}", UNDO_HINT.replace("<layer>", layer));
    } else {
        println!(
            "Layer {layer}: would retire {} node(s) of {described}{split}. Pass --confirm to retire.",
            report.matched_ids.len()
        );
        for id in report.matched_ids.iter().take(PREVIEW_LIST_BOUND) {
            println!("  {id}");
        }
        if report.matched_ids.len() > PREVIEW_LIST_BOUND {
            println!("  ... and {} more", report.matched_ids.len() - PREVIEW_LIST_BOUND);
        }
    }
    if report.without_coordinates > 0 {
        println!(
            "{} ingested chunk(s) in layer {layer} carry no source coordinates, so a source retire cannot attribute \
             them. Retire them by ID with `elastane retire ids`.",
            report.without_coordinates
        );
    }
    if report.commits_disagreeing > 0 {
        println!(
            "{} commit(s) of this source in layer {layer} store a source key that their own repository and SHA do not \
             give, so a source retire did not match them. Run `elastane db backfill-commit-sources` on the database's \
             host to correct the key, then retire again.",
            report.commits_disagreeing
        );
    }
    if report.commits_awaiting_backfill > 0 {
        println!(
            "{} commit(s) of this source in layer {layer} hold no source key yet, so a source retire did not match \
             them. Run `elastane db backfill-commit-sources` on the database's host to stamp them, then retire again.",
            report.commits_awaiting_backfill
        );
    }
    if report.commits_unmatched > 0 {
        println!(
            "{} `ingest:commit:` node(s) in layer {layer} derive no source, so no source retire can attribute them. \
             They have no full SHA, or their repository and SHA do not rebuild their ID, or their repository is \
             unusable, or they are synced copies without a matching key. Retire them by ID with `elastane retire ids`.",
            report.commits_unmatched
        );
    }
    if report.matched_commits > 0 {
        println!(
            "A commit retires under the source its own repository gave when it was ingested. A commit ingested under \
             an older repository normalization retires under that old source, not under this one."
        );
    }
}
