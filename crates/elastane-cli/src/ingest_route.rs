//! Routing for the ingest commands: branch detection, config lookup, and the pre-flight resolution.
//!
//! An ingest run learns its target layer once, before it reads a revision range, a doc skip set, or anything it
//! prints for a dry run. A remote run asks the server. A local run asks the local registry through the same
//! [`crate::routing`] function. Every batch the run then sends carries the routing input that resolution produced.
//!
//! A server that predates routing answers 404 to the resolve call. The run then ingests exactly as before and sends
//! no routing input.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

use elastane_core::auth::resolve_local_layer_actor;
use elastane_core::{LayerId, validate_branch_name};
use elastane_engine::LayerStack;
use elastane_protocol::{
    CatchUpQuery, CatchUpState, ListTiersRequest, ListTiersResponse, RouteResolveRequest, RouteResolveResponse,
    RouteSourceDto, RoutingInput, RoutingRuleDto,
};

use crate::routing::{RouteSource, resolve_local_route};
use crate::transport::{self, Transport, post_json, post_json_status};
use crate::{CliError, CliResult, project_config};

/// Which command a routing error belongs to, so the error carries the command's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunKind {
    Commits,
    Docs,
    Wiki,
}

impl RunKind {
    pub(crate) fn error(self, reason: impl Into<String>) -> CliError {
        let reason = reason.into();
        match self {
            Self::Commits => CliError::IngestCommits { reason },
            Self::Docs => CliError::IngestDocs { reason },
            Self::Wiki => CliError::IngestWiki { reason },
        }
    }
}

/// The routing overrides of one run. They conflict at the command line, so at most one is set.
#[derive(Debug, Clone, Default)]
pub(crate) struct RouteFlags {
    pub branch: Option<String>,
    pub target_tier: Option<String>,
}

impl RouteFlags {
    /// The flags as recorded in the run's audit argv.
    pub(crate) fn argv(&self) -> Vec<String> {
        let mut argv = Vec::new();
        if let Some(branch) = &self.branch {
            argv.push("--branch".to_string());
            argv.push(branch.clone());
        }
        if let Some(tier) = &self.target_tier {
            argv.push("--target-tier".to_string());
            argv.push(tier.clone());
        }
        argv
    }
}

// ---------------------------------------------------------------------------
// Git detection
// ---------------------------------------------------------------------------

/// What `HEAD` is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Head {
    Branch(String),
    Detached,
}

/// The git toplevel of the work tree that holds `dir`, or `None` outside any work tree.
///
/// Any other git failure is an error. A repo git refuses to read must not pass for a directory outside git, since
/// the run would then skip routing.
pub(crate) fn git_toplevel(dir: &Path) -> CliResult<Option<PathBuf>> {
    let output = match Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .output()
    {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::GitCommand {
                reason: format!("failed to run git: {e}"),
            });
        }
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        let top = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if top.is_empty() {
            return Ok(None);
        }
        // Canonical, so it compares equal to a canonical ingested directory.
        return Ok(Some(
            PathBuf::from(&top)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(top)),
        ));
    }
    if is_outside_work_tree(&stderr) {
        return Ok(None);
    }
    Err(CliError::GitCommand {
        reason: format!(
            "git rev-parse --show-toplevel failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            stderr.trim()
        ),
    })
}

/// Whether git's complaint means the directory is not in a work tree, rather than a repo it cannot read.
fn is_outside_work_tree(stderr: &str) -> bool {
    let lower = stderr.to_lowercase();
    lower.contains("not a git repository") || lower.contains("must be run in a work tree")
}

/// Reads `HEAD` with `git symbolic-ref -q HEAD`.
///
/// `rev-parse --abbrev-ref HEAD` is wrong here. It prints `heads/main` when a tag `main` also exists, and the literal
/// `HEAD` when detached. `symbolic-ref -q` exits 1 on a detached HEAD, which is the only exit code that means so.
pub(crate) fn detect_head(dir: &Path) -> CliResult<Head> {
    let output = Command::new("git")
        .args(["symbolic-ref", "-q", "HEAD"])
        .current_dir(dir)
        .output()
        .map_err(|e| CliError::GitCommand {
            reason: format!("failed to run git: {e}"),
        })?;
    classify_head(
        output.status.success(),
        output.status.code(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

fn classify_head(success: bool, code: Option<i32>, stdout: &str, stderr: &str) -> CliResult<Head> {
    if success {
        let reference = stdout.trim();
        return match reference.strip_prefix("refs/heads/") {
            Some(name) if !name.is_empty() => Ok(Head::Branch(name.to_string())),
            _ => Err(CliError::GitCommand {
                reason: format!("HEAD points at `{reference}`, which is not a branch under refs/heads/"),
            }),
        };
    }
    if code == Some(1) {
        return Ok(Head::Detached);
    }
    Err(CliError::GitCommand {
        reason: format!(
            "git symbolic-ref -q HEAD failed (exit {}): {}",
            code.unwrap_or(-1),
            stderr.trim()
        ),
    })
}

/// Clap value parser for `--branch`.
///
/// It refuses a value that names no branch: an empty one, `HEAD`, and any full ref such as `refs/remotes/origin/main`.
pub(crate) fn parse_branch_flag(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err("--branch must not be empty".to_string());
    }
    if value == "HEAD" {
        return Err("--branch HEAD names no branch. Pass the name of the branch the checkout is on".to_string());
    }
    if value.starts_with("refs/") {
        return Err(format!(
            "--branch takes a short branch name, not the ref `{value}`. Pass the name without `refs/...`"
        ));
    }
    validate_branch_name(value).map_err(|reason| format!("--branch `{value}` is not a branch name: {reason}"))?;
    Ok(value.to_string())
}

/// Clap value parser for `--target-tier`.
pub(crate) fn parse_target_tier_flag(value: &str) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err("--target-tier must not be empty".to_string());
    }
    Ok(value.to_string())
}

/// Refuses a `--branch` value that starts with one of the repo's remote names, such as `origin/main`.
///
/// A CI system that prints the remote-tracking name (Jenkins `GIT_BRANCH`) would otherwise miss a `main` rule and
/// write the identity layer without a word.
pub(crate) fn refuse_remote_tracking(kind: RunKind, dir: &Path, name: &str) -> CliResult<()> {
    let Ok(output) = Command::new("git").arg("remote").current_dir(dir).output() else {
        return Ok(());
    };
    if !output.status.success() {
        return Ok(());
    }
    let Some((first, rest)) = name.split_once('/') else {
        return Ok(());
    };
    let remotes = String::from_utf8_lossy(&output.stdout);
    if remotes.lines().any(|remote| remote.trim() == first) {
        return Err(kind.error(format!(
            "--branch `{name}` names the remote-tracking branch of remote `{first}`. Pass `--branch {rest}`"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Setup: source, config file, default branch
// ---------------------------------------------------------------------------

/// What a run knows about itself before it resolves a route.
#[derive(Debug)]
pub(crate) struct RunSetup {
    pub source: RouteSourceDto,
    /// The git toplevel, for a git source.
    pub toplevel: Option<PathBuf>,
    /// The `.elastane.toml` that supplies the selectors and `default_branch`, and for a git source the instance and
    /// `source_system` too. It may not exist.
    pub config_path: PathBuf,
    /// The `.elastane.toml` that may name the instance, the credential command, and `source_system`. It is
    /// `config_path` for a git source. Outside git it is the ingested directory's own file, even when
    /// `config_path` was found above it, so an unrelated ancestor file cannot redirect the run.
    pub instance_config: PathBuf,
    pub default_branch: Option<String>,
    /// The `[ingest.target]` table of `config_path`: one value per selector key. It chooses the layer inside a shared
    /// tier. Empty when the file has none.
    pub write_target: BTreeMap<String, String>,
    /// The ingested directory, for error text.
    pub directory: PathBuf,
}

/// Decides the source, the config file, and the default branch of a run that ingests `dir`.
pub(crate) fn plan_run(kind: RunKind, dir: &Path, flags: &RouteFlags) -> CliResult<RunSetup> {
    let toplevel = git_toplevel(dir)?;
    let source = choose_source(kind, dir, toplevel.as_deref(), flags)?;
    let config_path = locate_config(dir, toplevel.as_deref(), flags);
    let (default_branch, write_target) = if config_path.is_file() {
        (
            project_config::load_ingest_default_branch(&config_path)?,
            project_config::load_ingest_target(&config_path)?,
        )
    } else {
        (None, BTreeMap::new())
    };
    let instance_config = if toplevel.is_some() {
        config_path.clone()
    } else {
        dir.join(".elastane.toml")
    };
    Ok(RunSetup {
        source,
        toplevel,
        config_path,
        instance_config,
        default_branch,
        write_target,
        directory: dir.to_path_buf(),
    })
}

/// Decides the source of a connector run, which has no git checkout.
///
/// A connector sends `not-a-git-source` unless it names `--target-tier`. It reads the project config the CLI already
/// resolves for connectors, `config_path`.
pub(crate) fn plan_connector_run(config_path: &Path, flags: &RouteFlags) -> CliResult<RunSetup> {
    let source = match &flags.target_tier {
        Some(tier) => RouteSourceDto::TargetTier { tier: tier.clone() },
        None => RouteSourceDto::NotAGitSource,
    };
    let write_target = if config_path.is_file() {
        project_config::load_ingest_target(config_path)?
    } else {
        BTreeMap::new()
    };
    let directory = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default();
    Ok(RunSetup {
        source,
        toplevel: None,
        config_path: config_path.to_path_buf(),
        instance_config: config_path.to_path_buf(),
        default_branch: None,
        write_target,
        directory,
    })
}

/// Connects to `instance` and opens a session whose selectors come from the run's config file.
///
/// The instance and credential command come from [`RunSetup::instance_config`].
pub(crate) async fn connect(setup: &RunSetup, instance: &str) -> CliResult<(Transport, Option<String>)> {
    fn existing(path: &Path) -> Option<&Path> {
        path.is_file().then_some(path)
    }
    transport::connect_transport_with_selectors(
        existing(&setup.instance_config),
        Some(instance),
        existing(&setup.config_path),
    )
    .await
}

/// The source a run is routed from.
///
/// `--target-tier` skips the rules. `--branch` declares the branch whatever HEAD is. Otherwise HEAD decides.
pub(crate) fn choose_source(
    kind: RunKind,
    dir: &Path,
    toplevel: Option<&Path>,
    flags: &RouteFlags,
) -> CliResult<RouteSourceDto> {
    if let Some(tier) = &flags.target_tier {
        return Ok(RouteSourceDto::TargetTier { tier: tier.clone() });
    }
    if let Some(name) = &flags.branch {
        if toplevel.is_some() {
            refuse_remote_tracking(kind, dir, name)?;
        }
        return Ok(RouteSourceDto::Branch { name: name.clone() });
    }
    if toplevel.is_none() {
        return Ok(RouteSourceDto::NotAGitSource);
    }
    Ok(match detect_head(dir)? {
        Head::Branch(name) => RouteSourceDto::Branch { name },
        Head::Detached => RouteSourceDto::Detached,
    })
}

/// The config file a run reads.
///
/// A git source takes the nearest file at or above `dir`, stopping at the toplevel. One file supplies every field,
/// so a nested file carries its own `default_branch`. A run outside git keeps the file in `dir`. A `--target-tier`
/// run outside git, which finds none there, walks up for one. A shared tier's layer is chosen by those selectors.
/// The walked-up file supplies selectors only. The instance still comes from the file in `dir`
/// ([`RunSetup::instance_config`]).
pub(crate) fn locate_config(dir: &Path, toplevel: Option<&Path>, flags: &RouteFlags) -> PathBuf {
    let own = dir.join(".elastane.toml");
    match toplevel {
        Some(top) => project_config::find_nearest_config(dir, Some(top)).unwrap_or(own),
        None if flags.target_tier.is_some() && !own.is_file() => {
            project_config::find_nearest_config(dir, None).unwrap_or(own)
        }
        None => own,
    }
}

/// The error for a non-git run into a shared tier with no `.elastane.toml` to choose the layer.
fn missing_config_error(kind: RunKind, setup: &RunSetup, tier: &str) -> CliError {
    kind.error(format!(
        "--target-tier `{tier}` names a shared tier, and no `.elastane.toml` was found at or above `{}`. The \
         selectors in that file choose the tier's layer. Add the file, or run `{}` with --target-tier naming your \
         own tier",
        setup.directory.display(),
        match kind {
            RunKind::Commits => "ingest-commits",
            RunKind::Docs => "ingest-docs",
            RunKind::Wiki => "ingest-wiki",
        }
    ))
}

/// The tier a `--target-tier` run names, when it is outside git and has no config file.
fn unconfigured_target_tier(setup: &RunSetup) -> Option<&str> {
    match &setup.source {
        RouteSourceDto::TargetTier { tier } if setup.toplevel.is_none() && !setup.config_path.is_file() => {
            Some(tier.as_str())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The target a run reports
// ---------------------------------------------------------------------------

/// The layer and tier a run writes to, as the run summary names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TargetReport {
    pub layer_id: String,
    pub tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RoutingRuleDto>,
}

impl TargetReport {
    /// Prints the target for a text-mode run.
    pub(crate) fn announce(&self) {
        match &self.rule {
            Some(rule) => println!(
                "Target: layer `{}` in tier `{}` (rule {}: {})",
                self.layer_id,
                self.tier,
                rule.position,
                describe_rule(rule)
            ),
            None => println!("Target: layer `{}` in tier `{}`", self.layer_id, self.tier),
        }
    }
}

/// Names what a rule matches, for the target line and the route command's output.
pub(crate) fn describe_rule(rule: &RoutingRuleDto) -> String {
    match (rule.kind.as_str(), &rule.branch) {
        ("branch", Some(name)) => format!("branch `{name}`"),
        ("default-branch", _) => "the default branch".to_string(),
        ("catch-all", _) => "every named branch".to_string(),
        (kind, _) => kind.to_string(),
    }
}

/// Announces a resolved target in text mode. A run against a server that predates routing has none.
pub(crate) fn announce_target(target: Option<&TargetReport>, json: bool) {
    if json {
        return;
    }
    if let Some(target) = target {
        target.announce();
    }
}

// ---------------------------------------------------------------------------
// Remote pre-flight
// ---------------------------------------------------------------------------

/// The answer of a remote pre-flight.
#[derive(Debug)]
pub(crate) struct RemoteRoute {
    /// The routing input every batch carries. `None` against a server that predates routing.
    pub routing: Option<RoutingInput>,
    /// The resolved target. `None` against a server that predates routing.
    pub target: Option<TargetReport>,
    /// The target's catch-up records the run asked for. `None` when it asked for none, and against a server that
    /// predates routing. That server holds none, so the run keeps its client state files.
    pub catch_up: Option<CatchUpState>,
    /// Whether the target is the principal's own identity-tier layer. A server that predates routing writes there,
    /// so it counts as one. A response that does not say reads as a shared target.
    pub identity_target: bool,
    /// Whether the server mints and retires by the repo-scoped doc ID forms. A server that predates routing, and a
    /// response that does not say, read as `false`, so the run keeps the legacy form and sends no migration.
    pub repo_scoped_doc_ids: bool,
    /// Whether the server secret-scans the `cites` entries in chunk metadata. A server that predates routing, and a
    /// response that does not say, read as `false`, so the run writes no `cites`.
    pub scans_cites: bool,
    /// Whether the server runs the widened form-migration step and records the alias form of a skip entry. A server
    /// that predates it, and a response that does not say, read as `false`. The run then sends the narrower request,
    /// and sends no alias form.
    pub retires_identity_forms: bool,
    /// Whether the server writes the source coordinates an item carries and records the coordinate version of a skip
    /// entry. A server that predates it, and a response that does not say, read as `false`. The run then sends no
    /// coordinates and no version, and reads no missing version as a change.
    pub source_coordinates: bool,
    /// Whether the server takes the run-start and run-completion requests of a source listing. A server that predates
    /// them, and a response that does not say, read as `false`. The run then records no listing and warns once.
    pub source_listings: bool,
    /// Whether the server keeps listing history: lineages, the protecting set and absence records. A server that
    /// predates it, and a response that does not say, read as `false`. A git run then records no listing, since the
    /// server could not place it.
    pub listing_history: bool,
}

impl RemoteRoute {
    /// A route for a run that sends no routing input.
    pub(crate) fn unrouted() -> Self {
        Self {
            routing: None,
            target: None,
            catch_up: None,
            identity_target: true,
            repo_scoped_doc_ids: false,
            scans_cites: false,
            retires_identity_forms: false,
            source_coordinates: false,
            source_listings: false,
            listing_history: false,
        }
    }

    /// Whether the run can send a listing: the server resolved the route and says it takes one.
    pub(crate) fn takes_listings(&self) -> bool {
        self.source_listings && self.routing.is_some()
    }

    /// Whether the run can send a git listing: the server also keeps the history that places it.
    pub(crate) fn takes_git_listings(&self) -> bool {
        self.takes_listings() && self.listing_history
    }

    /// Whether the server holds this run's catch-up records. Only a server that resolved the route does.
    pub(crate) fn server_holds_state(&self) -> bool {
        self.routing.is_some()
    }
}

/// Resolves a run's route with the server, before the run writes anything.
///
/// A 404 means a server that predates routing. The run then falls back to today's behavior after one notice on
/// stderr, unless it named `--target-tier`, which that server cannot honor. Any other failure ends the run with the
/// server's text.
///
/// A `catch_up` query asks the server for the target's tips and doc skip entries in the same answer.
pub(crate) async fn resolve_remote(
    kind: RunKind,
    transport: &Transport,
    session_id: Option<&str>,
    setup: &RunSetup,
    catch_up: Option<&CatchUpQuery>,
) -> CliResult<RemoteRoute> {
    if let Some(tier) = unconfigured_target_tier(setup)
        && !is_identity_tier_remote(transport, session_id, tier).await
    {
        return Err(missing_config_error(kind, setup, tier));
    }

    let request = RouteResolveRequest {
        source: setup.source.clone(),
        default_branch: setup.default_branch.clone(),
        write_target: setup.write_target.clone(),
        catch_up: catch_up.cloned(),
    };
    match post_json_status(transport, "/route/resolve", &request, session_id).await {
        Ok(bytes) => {
            let response: RouteResolveResponse = serde_json::from_slice(&bytes)
                .map_err(|e| kind.error(format!("failed to parse /route/resolve response: {e}")))?;
            Ok(RemoteRoute {
                routing: Some(RoutingInput {
                    source: setup.source.clone(),
                    default_branch: setup.default_branch.clone(),
                    write_target: setup.write_target.clone(),
                    target_layer_id: response.layer_id.clone(),
                }),
                target: Some(TargetReport {
                    layer_id: response.layer_id.as_str().to_string(),
                    tier: response.tier,
                    rule: response.rule,
                }),
                catch_up: response.catch_up,
                identity_target: response.identity_target,
                repo_scoped_doc_ids: response.repo_scoped_doc_ids,
                scans_cites: response.scans_cites,
                retires_identity_forms: response.retires_identity_forms,
                source_coordinates: response.source_coordinates,
                source_listings: response.source_listings,
                listing_history: response.listing_history,
            })
        }
        Err(failure) if failure.status == Some(404) => {
            if let RouteSourceDto::TargetTier { tier } = &setup.source {
                return Err(kind.error(format!(
                    "--target-tier `{tier}` needs a server that supports ingestion routing, and this one predates \
                     it. Upgrade the server, or drop the flag to write to your own layer"
                )));
            }
            eprintln!(
                "note: this server predates ingestion routing, so routing rules are ignored and the run writes to \
                 your own layer"
            );
            Ok(RemoteRoute::unrouted())
        }
        // Only a refusal by the routing rules says the run was refused. Any other failure says what failed.
        Err(failure) if matches!(failure.status, Some(403 | 409 | 422)) => {
            Err(kind.error(format!("routing refused the run before any write: {}", failure.message)))
        }
        Err(failure) => Err(kind.error(format!(
            "could not resolve the run's target before any write: {}",
            failure.message
        ))),
    }
}

/// Whether `tier` is the identity tier, the last of the server's tiers. Any failure to find out counts as yes, and
/// the resolve call that follows reports the real problem.
async fn is_identity_tier_remote(transport: &Transport, session_id: Option<&str>, tier: &str) -> bool {
    let Ok(bytes) = post_json(transport, "/elastane/list-tiers", &ListTiersRequest {}, session_id).await else {
        return true;
    };
    let Ok(response) = serde_json::from_slice::<ListTiersResponse>(&bytes) else {
        return true;
    };
    response.tiers.last().is_none_or(|last| last.name == tier)
}

// ---------------------------------------------------------------------------
// Local pre-flight
// ---------------------------------------------------------------------------

/// The answer of a local pre-flight.
#[derive(Debug)]
pub(crate) struct LocalRoute {
    /// The routed layer, when it is not the principal's own. A write to it never goes through get-or-create.
    pub routed_layer: Option<LayerId>,
    pub target: TargetReport,
    /// The target's catch-up records the run asked for. Empty when it asked for none.
    pub catch_up: CatchUpState,
}

/// Resolves a run's route against the local registry.
///
/// A dry run on a database that does not exist yet has no rules to apply and resolves nothing. A `--target-tier` run
/// still opens the database, so it fails with the usual error.
///
/// A `catch_up` query reads the target's tips and doc skip entries from the same registry.
pub(crate) fn resolve_local(
    kind: RunKind,
    db_dir: &Path,
    setup: &RunSetup,
    catch_up: Option<&CatchUpQuery>,
) -> CliResult<Option<LocalRoute>> {
    let names_tier = matches!(setup.source, RouteSourceDto::TargetTier { .. });
    if !names_tier && !elastane_engine::registry_present(db_dir) {
        return Ok(None);
    }
    let manager = transport::open_existing(db_dir)?;

    if let Some(tier) = unconfigured_target_tier(setup) {
        let identity = manager.hierarchy().map(|h| h.identity_tier().as_str() == tier);
        if identity == Some(false) {
            return Err(missing_config_error(kind, setup, tier));
        }
    }

    let selectors = if setup.config_path.is_file() {
        project_config::load_full_project_config(&setup.config_path)?.0
    } else {
        Default::default()
    };
    let actor =
        resolve_local_layer_actor().map_err(|e| kind.error(format!("invalid actor identity for layer: {e}")))?;
    let own_layer = LayerId::new(&actor).map_err(|e| kind.error(format!("invalid actor identity for layer: {e}")))?;
    let source = RouteSource::from_dto(&setup.source).map_err(|r| kind.error(r.message()))?;

    let route = resolve_local_route(
        &manager,
        &selectors,
        &setup.write_target,
        &own_layer,
        &source,
        setup.default_branch.as_deref(),
    )
    .map_err(|r| kind.error(format!("routing refused the run before any write: {}", r.message())))?;

    let catch_up = match (catch_up, manager.registry()) {
        (Some(query), Some(registry)) => crate::ingest_state::load_catch_up(registry, &route.layer_id, query, || {
            let stack = manager.build_layer_stack()?;
            Ok(elastane_engine::form_migration::live_doc_files(
                &stack,
                route.layer_id.as_str(),
            )?)
        })
        .map_err(|e| kind.error(format!("failed to read the catch-up state: {e}")))?,
        _ => CatchUpState::default(),
    };

    let routed_layer = (!route.identity_target).then(|| route.layer_id.clone());
    let response = route.to_response();
    Ok(Some(LocalRoute {
        routed_layer,
        target: TargetReport {
            layer_id: response.layer_id.as_str().to_string(),
            tier: response.tier,
            rule: response.rule,
        },
        catch_up,
    }))
}

/// Declares the `Memory` text index on a routed layer that a local write reaches.
///
/// Server start declares it for every layer it finds. A shared layer created locally has none, so without this a local
/// routed write would be stored but never searchable. Local ingestion embeds nothing, so no vector index is declared.
pub(crate) fn declare_routed_layer_indexes(stack: &LayerStack, layer_id: &LayerId) {
    match stack.get_layer(layer_id.as_str()) {
        Some(layer) => {
            if let Err(e) = layer.create_text_index("Memory", "body") {
                tracing::warn!(layer_id = layer_id.as_str(), error = %e, "could not declare the Memory text index");
            }
        }
        None => tracing::warn!(layer_id = layer_id.as_str(), "routed layer is not in the layer stack"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .args([
                "-c",
                "user.email=t@t.invalid",
                "-c",
                "user.name=T",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn repo_with_commit() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "--quiet", "--initial-branch=main"]);
        fs::write(dir.path().join("a.txt"), "a").unwrap();
        git(dir.path(), &["add", "a.txt"]);
        git(dir.path(), &["commit", "--quiet", "-m", "first"]);
        dir
    }

    // -- detection ---------------------------------------------------------

    #[test]
    fn detects_the_named_branch() {
        let repo = repo_with_commit();
        assert_eq!(detect_head(repo.path()).unwrap(), Head::Branch("main".to_string()));
    }

    #[test]
    fn a_tag_named_like_the_branch_does_not_change_the_name() {
        let repo = repo_with_commit();
        git(repo.path(), &["tag", "main"]);
        assert_eq!(detect_head(repo.path()).unwrap(), Head::Branch("main".to_string()));
    }

    #[test]
    fn a_nested_branch_name_keeps_its_slashes() {
        let repo = repo_with_commit();
        git(repo.path(), &["checkout", "--quiet", "-b", "feature/x"]);
        assert_eq!(detect_head(repo.path()).unwrap(), Head::Branch("feature/x".to_string()));
    }

    #[test]
    fn detects_a_detached_head() {
        let repo = repo_with_commit();
        git(repo.path(), &["checkout", "--quiet", "--detach"]);
        assert_eq!(detect_head(repo.path()).unwrap(), Head::Detached);
    }

    #[test]
    fn an_unborn_branch_still_has_a_name() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "--quiet", "--initial-branch=trunk"]);
        assert_eq!(detect_head(dir.path()).unwrap(), Head::Branch("trunk".to_string()));
    }

    #[test]
    fn a_directory_outside_any_repo_has_no_toplevel() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(git_toplevel(dir.path()).unwrap(), None);
    }

    #[test]
    fn the_toplevel_of_a_subdirectory_is_the_repo_root() {
        let repo = repo_with_commit();
        fs::create_dir_all(repo.path().join("docs/deep")).unwrap();
        let top = git_toplevel(&repo.path().join("docs/deep")).unwrap().unwrap();
        assert_eq!(top, repo.path().canonicalize().unwrap());
    }

    #[test]
    fn classify_head_reads_the_exit_status_not_the_text() {
        assert_eq!(
            classify_head(true, Some(0), "refs/heads/main\n", "").unwrap(),
            Head::Branch("main".to_string())
        );
        assert_eq!(classify_head(false, Some(1), "", "").unwrap(), Head::Detached);
        assert!(classify_head(false, Some(128), "", "fatal: not a git repository").is_err());
        assert!(classify_head(true, Some(0), "refs/remotes/origin/main\n", "").is_err());
    }

    // -- flags -------------------------------------------------------------

    #[test]
    fn the_branch_flag_refuses_values_that_name_no_branch() {
        for bad in [
            "",
            "HEAD",
            "refs/heads/main",
            "refs/remotes/origin/main",
            "bad name",
            "a..b",
        ] {
            assert!(parse_branch_flag(bad).is_err(), "{bad:?} must be refused");
        }
        assert_eq!(parse_branch_flag("release/1.2").unwrap(), "release/1.2");
    }

    #[test]
    fn the_branch_flag_refuses_a_remote_tracking_name() {
        let repo = repo_with_commit();
        git(
            repo.path(),
            &["remote", "add", "origin", "https://example.invalid/o/r.git"],
        );
        let err = refuse_remote_tracking(RunKind::Commits, repo.path(), "origin/main").unwrap_err();
        assert!(err.to_string().contains("--branch main"), "{err}");
        assert!(refuse_remote_tracking(RunKind::Commits, repo.path(), "feature/x").is_ok());
        assert!(refuse_remote_tracking(RunKind::Commits, repo.path(), "main").is_ok());
    }

    #[test]
    fn the_target_tier_flag_refuses_an_empty_value() {
        assert!(parse_target_tier_flag(" ").is_err());
        assert_eq!(parse_target_tier_flag("project").unwrap(), "project");
    }

    #[test]
    fn flags_are_recorded_in_the_audit_argv() {
        let flags = RouteFlags {
            branch: Some("main".to_string()),
            target_tier: None,
        };
        assert_eq!(flags.argv(), vec!["--branch", "main"]);
        let flags = RouteFlags {
            branch: None,
            target_tier: Some("user".to_string()),
        };
        assert_eq!(flags.argv(), vec!["--target-tier", "user"]);
        assert!(RouteFlags::default().argv().is_empty());
    }

    // -- source and config -------------------------------------------------

    #[test]
    fn a_flag_overrides_what_head_says() {
        let repo = repo_with_commit();
        git(repo.path(), &["checkout", "--quiet", "--detach"]);
        let top = git_toplevel(repo.path()).unwrap();
        let flags = RouteFlags {
            branch: Some("main".to_string()),
            target_tier: None,
        };
        let source = choose_source(RunKind::Commits, repo.path(), top.as_deref(), &flags).unwrap();
        assert_eq!(
            source,
            RouteSourceDto::Branch {
                name: "main".to_string()
            }
        );
    }

    #[test]
    fn a_non_git_directory_is_not_a_git_source() {
        let dir = tempfile::tempdir().unwrap();
        let source = choose_source(RunKind::Docs, dir.path(), None, &RouteFlags::default()).unwrap();
        assert_eq!(source, RouteSourceDto::NotAGitSource);
    }

    #[test]
    fn a_git_source_inherits_the_root_file_and_its_default_branch() {
        let repo = repo_with_commit();
        fs::write(
            repo.path().join(".elastane.toml"),
            "[ingest]\ndefault_branch = \"main\"\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("docs")).unwrap();
        let setup = plan_run(
            RunKind::Docs,
            &repo.path().join("docs").canonicalize().unwrap(),
            &RouteFlags::default(),
        )
        .unwrap();
        assert_eq!(
            setup.config_path,
            repo.path().canonicalize().unwrap().join(".elastane.toml")
        );
        assert_eq!(setup.default_branch.as_deref(), Some("main"));
        assert_eq!(
            setup.source,
            RouteSourceDto::Branch {
                name: "main".to_string()
            }
        );
    }

    #[test]
    fn a_non_git_target_tier_run_takes_the_instance_only_from_its_own_directory() {
        let outer = tempfile::tempdir().unwrap();
        let top = outer.path().join(".elastane.toml");
        fs::write(&top, "[defaults]\ninstance = \"https://elsewhere.invalid\"\n").unwrap();
        let docs = outer.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let flags = RouteFlags {
            branch: None,
            target_tier: Some("project".to_string()),
        };
        let setup = plan_run(RunKind::Docs, &docs, &flags).unwrap();
        assert_eq!(setup.config_path, top, "selectors come from the walked-up file");
        assert_eq!(
            setup.instance_config,
            docs.join(".elastane.toml"),
            "the instance does not come from an ancestor"
        );
    }

    #[test]
    fn a_git_source_never_reads_a_file_above_the_toplevel() {
        let outer = tempfile::tempdir().unwrap();
        fs::write(
            outer.path().join(".elastane.toml"),
            "[ingest]\ndefault_branch = \"main\"\n",
        )
        .unwrap();
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "--quiet", "--initial-branch=main"]);
        let repo = repo.canonicalize().unwrap();
        let setup = plan_run(RunKind::Docs, &repo, &RouteFlags::default()).unwrap();
        assert_eq!(setup.config_path, repo.join(".elastane.toml"));
        assert_eq!(setup.default_branch, None);
    }

    #[test]
    fn a_non_git_run_keeps_the_lookup_in_its_own_directory() {
        let outer = tempfile::tempdir().unwrap();
        fs::write(outer.path().join(".elastane.toml"), "").unwrap();
        let docs = outer.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let path = locate_config(&docs, None, &RouteFlags::default());
        assert_eq!(path, docs.join(".elastane.toml"));
    }

    #[test]
    fn a_non_git_target_tier_run_walks_up_for_its_selectors() {
        let outer = tempfile::tempdir().unwrap();
        let top = outer.path().join(".elastane.toml");
        fs::write(&top, "").unwrap();
        let docs = outer.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let flags = RouteFlags {
            branch: None,
            target_tier: Some("project".to_string()),
        };
        assert_eq!(locate_config(&docs, None, &flags), top);
    }

    #[test]
    fn a_non_git_shared_tier_run_without_a_file_names_the_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let setup = RunSetup {
            source: RouteSourceDto::TargetTier {
                tier: "project".to_string(),
            },
            toplevel: None,
            config_path: dir.path().join(".elastane.toml"),
            instance_config: dir.path().join(".elastane.toml"),
            default_branch: None,
            write_target: BTreeMap::new(),
            directory: dir.path().to_path_buf(),
        };
        assert_eq!(unconfigured_target_tier(&setup), Some("project"));
        let message = missing_config_error(RunKind::Docs, &setup, "project").to_string();
        assert!(message.contains(".elastane.toml"), "{message}");
        assert!(message.contains(&dir.path().display().to_string()), "{message}");
    }

    // -- the typed 404 fallback --------------------------------------------

    /// Answers every request on a loopback port with a canned HTTP response, and returns the base URL.
    async fn canned_server(status: &str, body: &str) -> String {
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    /// Like [`canned_server`], and keeps the body of the last request it read.
    async fn recording_server(status: &str, body: &str) -> (String, std::sync::Arc<std::sync::Mutex<String>>) {
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let recorded = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = vec![0u8; 8192];
                // Read until the declared body has arrived.
                while let Ok(read) = socket.read(&mut buf).await {
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..read]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    let Some((head, payload)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let declared = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if payload.len() >= declared {
                        *recorded.lock().unwrap() = payload.to_string();
                        break;
                    }
                }
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn branch_setup() -> RunSetup {
        RunSetup {
            source: RouteSourceDto::Branch {
                name: "main".to_string(),
            },
            toplevel: None,
            config_path: PathBuf::from("/nowhere/.elastane.toml"),
            instance_config: PathBuf::from("/nowhere/.elastane.toml"),
            default_branch: Some("main".to_string()),
            write_target: BTreeMap::new(),
            directory: PathBuf::from("/nowhere"),
        }
    }

    #[tokio::test]
    async fn a_404_means_a_server_without_routing_and_the_run_goes_on_unrouted() {
        let base = canned_server("404 Not Found", "").await;
        let transport = Transport::remote_static(base, None);
        let route = resolve_remote(RunKind::Commits, &transport, Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.routing.is_none());
        assert!(route.target.is_none());
        assert!(!route.server_holds_state(), "a server without routing holds no state");
    }

    #[tokio::test]
    async fn a_server_that_does_not_say_it_reads_the_new_doc_ids_is_taken_not_to() {
        let transport = |base: String| Transport::remote_static(base, None);
        // A pre-routing server and a routing server whose answer lacks the capability both read as `false`.
        let base = canned_server("404 Not Found", "").await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(!route.repo_scoped_doc_ids);

        const WITHOUT: &str = r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"}}"#;
        let base = canned_server("200 OK", WITHOUT).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.server_holds_state());
        assert!(
            !route.repo_scoped_doc_ids,
            "an answer without the field keeps the legacy IDs"
        );

        const WITH: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"repo_scoped_doc_ids":true}"#;
        let base = canned_server("200 OK", WITH).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.repo_scoped_doc_ids);
    }

    #[tokio::test]
    async fn a_server_that_does_not_say_it_scans_cites_is_taken_not_to() {
        let transport = |base: String| Transport::remote_static(base, None);
        // A pre-routing server and a routing server whose answer lacks the field both read as `false`.
        let base = canned_server("404 Not Found", "").await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(!route.scans_cites);

        const WITHOUT: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"repo_scoped_doc_ids":true}"#;
        let base = canned_server("200 OK", WITHOUT).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.server_holds_state());
        assert!(!route.scans_cites, "an answer without the field writes no cites");

        const WITH: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"scans_cites":true}"#;
        let base = canned_server("200 OK", WITH).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.scans_cites);
    }

    #[tokio::test]
    async fn a_server_that_does_not_say_it_retires_identity_forms_is_taken_not_to() {
        let transport = |base: String| Transport::remote_static(base, None);
        let base = canned_server("404 Not Found", "").await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(!route.retires_identity_forms);

        const WITHOUT: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"repo_scoped_doc_ids":true}"#;
        let base = canned_server("200 OK", WITHOUT).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(
            !route.retires_identity_forms,
            "an answer without the field gets the narrow request and no alias form"
        );

        const WITH: &str =
            r#"{"layer_id":"alice","tier":"user","authorization":{"basis":"own-layer"},"retires_identity_forms":true}"#;
        let base = canned_server("200 OK", WITH).await;
        let route = resolve_remote(RunKind::Docs, &transport(base), Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.retires_identity_forms);
    }

    #[tokio::test]
    async fn the_write_target_rides_the_resolve_call_and_the_routing_input() {
        const BODY: &str = r#"{"layer_id":"@shared/project/project=web","tier":"project","authorization":{"basis":"service-only"},"repo_scoped_doc_ids":true}"#;
        let (base, seen) = recording_server("200 OK", BODY).await;
        let transport = Transport::remote_static(base, None);
        let mut setup = branch_setup();
        setup.write_target = BTreeMap::from([("project".to_string(), "web".to_string())]);

        let route = resolve_remote(RunKind::Docs, &transport, Some("s"), &setup, None)
            .await
            .unwrap();

        let sent: serde_json::Value = serde_json::from_str(&seen.lock().unwrap()).unwrap();
        assert_eq!(sent["write_target"]["project"], "web", "{sent}");
        let routing = route.routing.unwrap();
        assert_eq!(routing.write_target["project"], "web");

        // A repo with no target sends no field at all.
        let (base, seen) = recording_server("200 OK", BODY).await;
        resolve_remote(
            RunKind::Docs,
            &Transport::remote_static(base, None),
            Some("s"),
            &branch_setup(),
            None,
        )
        .await
        .unwrap();
        let sent: serde_json::Value = serde_json::from_str(&seen.lock().unwrap()).unwrap();
        assert!(sent.get("write_target").is_none(), "{sent}");
    }

    #[test]
    fn the_run_setup_reads_the_ingest_target_beside_the_default_branch() {
        let repo = repo_with_commit();
        fs::write(
            repo.path().join(".elastane.toml"),
            "[project.selectors]\nproject = [\"api\", \"web\"]\n\n[ingest]\ndefault_branch = \"main\"\n\n[ingest.target]\nproject = \"web\"\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("docs")).unwrap();
        let setup = plan_run(
            RunKind::Docs,
            &repo.path().join("docs").canonicalize().unwrap(),
            &RouteFlags::default(),
        )
        .unwrap();
        assert_eq!(setup.write_target["project"], "web");
        assert_eq!(setup.default_branch.as_deref(), Some("main"));

        // A bad target stops the run before it connects.
        fs::write(
            repo.path().join(".elastane.toml"),
            "[ingest.target]\nuser = \"alice\"\n",
        )
        .unwrap();
        let err = plan_run(
            RunKind::Docs,
            &repo.path().join("docs").canonicalize().unwrap(),
            &RouteFlags::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("never counts"), "{err}");
    }

    #[tokio::test]
    async fn a_404_fails_a_target_tier_run() {
        let base = canned_server("404 Not Found", "").await;
        let transport = Transport::remote_static(base, None);
        let mut setup = branch_setup();
        setup.source = RouteSourceDto::TargetTier {
            tier: "user".to_string(),
        };
        setup.toplevel = Some(PathBuf::from("/nowhere"));
        let err = resolve_remote(RunKind::Docs, &transport, Some("s"), &setup, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("predates"), "{err}");
    }

    #[tokio::test]
    async fn any_other_status_fails_the_run_with_the_servers_text() {
        let base = canned_server("409 Conflict", "detached head needs a name").await;
        let transport = Transport::remote_static(base, None);
        let err = resolve_remote(RunKind::Commits, &transport, Some("s"), &branch_setup(), None)
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("409"), "{text}");
        assert!(text.contains("detached head needs a name"), "{text}");
    }

    #[tokio::test]
    async fn a_resolved_route_becomes_the_routing_input_and_the_report() {
        const BODY: &str = r#"{"layer_id":"@shared/project/project=web","tier":"project","rule":{"position":1,"kind":"default-branch","target_tier":"project"},"authorization":{"basis":"service-only"}}"#;
        let base = canned_server("200 OK", BODY).await;
        let transport = Transport::remote_static(base, None);
        let route = resolve_remote(RunKind::Commits, &transport, Some("s"), &branch_setup(), None)
            .await
            .unwrap();
        assert!(route.server_holds_state());
        let routing = route.routing.unwrap();
        assert_eq!(routing.target_layer_id.as_str(), "@shared/project/project=web");
        assert_eq!(routing.default_branch.as_deref(), Some("main"));
        let target = route.target.unwrap();
        assert_eq!(target.tier, "project");
        assert_eq!(target.rule.unwrap().position, 1);
    }

    #[tokio::test]
    async fn the_servers_catch_up_records_ride_with_the_route() {
        let sha = "a".repeat(40);
        let body = format!(
            r#"{{"layer_id":"alice","tier":"user","authorization":{{"basis":"own-layer"}},"catch_up":{{"tips":[{{"sha":"{sha}","known_missing":["{sha}"]}}],"doc_skip":{{"docs":{{"a.md":"h1"}}}}}}}}"#
        );
        let base = canned_server("200 OK", &body).await;
        let transport = Transport::remote_static(base, None);
        let query = CatchUpQuery {
            repo: Some("github.com/o/r".to_string()),
            doc_keys: vec!["docs".to_string()],
        };

        let route = resolve_remote(RunKind::Commits, &transport, Some("s"), &branch_setup(), Some(&query))
            .await
            .unwrap();

        let state = route.catch_up.expect("the answer carries the records");
        assert_eq!(state.tips[0].sha, sha);
        assert_eq!(state.tips[0].known_missing, vec![sha]);
        assert_eq!(state.doc_skip["docs"]["a.md"], "h1");
    }
}
